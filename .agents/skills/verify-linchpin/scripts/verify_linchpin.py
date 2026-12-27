#!/usr/bin/env python3
"""verify-linchpin: compare `linchpin refs --require-complete` against gopls and tsserver
on Prometheus (e358251872) and TypeORM (a68efbacdf).

Exits non-zero if any answer marked `indexed_scope` (complete) misses a location
reported by gopls/tsserver, or if more than --max-partial-pct (default 20%) are partial.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import pathlib
import random
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

PROM_COMMIT = "e35825187246efe0da4728c9b1819c4392affcdc"
TYPEORM_COMMIT = "a68efbacdfceca3f2b76ffcbdf7de7c1ab8b09a5"
SCIP_GO_VERSION = "v0.2.10"
GOPLS_VERSION = "v0.25.0"
SCIP_TYPESCRIPT_VERSION = "0.6.2"
REPOS = {
    "prometheus": ("https://github.com/prometheus/prometheus", PROM_COMMIT),
    "typeorm": ("https://github.com/typeorm/typeorm", TYPEORM_COMMIT),
}
ROLE_DEFINITION = 0x1
ROLE_FORWARD_DEFINITION = 0x40


# ---------------------------------------------------------------------------
# Minimal pure-Python SCIP protobuf decoder (zero external dependencies)
# ---------------------------------------------------------------------------

def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    val = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _iter_fields(buf: bytes):
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        field_no = tag >> 3
        wire = tag & 0x7
        if wire == 0:
            val, pos = _read_varint(buf, pos)
            yield field_no, wire, val
        elif wire == 1:
            yield field_no, wire, buf[pos : pos + 8]
            pos += 8
        elif wire == 2:
            length, pos = _read_varint(buf, pos)
            yield field_no, wire, buf[pos : pos + length]
            pos += length
        elif wire == 5:
            yield field_no, wire, buf[pos : pos + 4]
            pos += 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")


def _to_i32(val: int) -> int:
    val &= 0xFFFFFFFF
    return val - 0x100000000 if val >= 0x80000000 else val


def _decode_packed_i32(buf: bytes) -> list[int]:
    out = []
    pos = 0
    while pos < len(buf):
        v, pos = _read_varint(buf, pos)
        out.append(_to_i32(v))
    return out


def _decode_single_line_range(buf: bytes) -> list[int]:
    line = start_c = end_c = 0
    for f, _, v in _iter_fields(buf):
        if f == 1:
            line = _to_i32(v)
        elif f == 2:
            start_c = _to_i32(v)
        elif f == 3:
            end_c = _to_i32(v)
    return [line, start_c, line, end_c]


def _decode_multi_line_range(buf: bytes) -> list[int]:
    sl = sc = el = ec = 0
    for f, _, v in _iter_fields(buf):
        if f == 1:
            sl = _to_i32(v)
        elif f == 2:
            sc = _to_i32(v)
        elif f == 3:
            el = _to_i32(v)
        elif f == 4:
            ec = _to_i32(v)
    return [sl, sc, el, ec]


def _decode_occurrence(buf: bytes) -> tuple[list[int] | None, str, int]:
    rng: list[int] = []
    single: list[int] | None = None
    multi: list[int] | None = None
    sym = ""
    roles = 0
    for f, w, v in _iter_fields(buf):
        if f == 1:
            if w == 2:
                rng.extend(_decode_packed_i32(v))
            else:
                rng.append(_to_i32(v))
        elif f == 2 and w == 2:
            sym = v.decode("utf-8", errors="replace")
        elif f == 3:
            roles = _to_i32(v)
        elif f == 8 and w == 2:
            single = _decode_single_line_range(v)
        elif f == 9 and w == 2:
            multi = _decode_multi_line_range(v)
    if single is not None:
        span = single
    elif multi is not None:
        span = multi
    elif len(rng) == 3:
        span = [rng[0], rng[1], rng[0], rng[2]]
    elif len(rng) == 4:
        span = rng
    else:
        span = None
    return span, sym, roles


def parse_scip_defs(scip_path: pathlib.Path) -> tuple[list[str], list[dict]]:
    data = scip_path.read_bytes()
    docs: list[str] = []
    defs: list[dict] = []
    seen_doc: set[str] = set()
    for f, w, v in _iter_fields(data):
        if f != 2 or w != 2:
            continue
        rel = ""
        enc = 0
        occs: list[tuple[list[int] | None, str, int]] = []
        for df, dw, dv in _iter_fields(v):
            if df == 1 and dw == 2:
                rel = dv.decode("utf-8", errors="replace")
            elif df == 2 and dw == 2:
                occs.append(_decode_occurrence(dv))
            elif df == 6:
                enc = int(dv)
        if not rel:
            continue
        if rel not in seen_doc:
            seen_doc.add(rel)
            docs.append(rel)
        for span, sym, roles in occs:
            if not span or not sym or sym.startswith("local ") or sym == "local":
                continue
            is_def = (roles & ROLE_DEFINITION) != 0 and (roles & ROLE_FORWARD_DEFINITION) == 0
            if not is_def:
                continue
            if span[0] < 0 or span[1] < 0:
                continue
            if span[0] == span[2] and span[1] == span[3]:
                continue
            defs.append(
                {
                    "file": rel,
                    "line": span[0] + 1,
                    "col": span[1] + 1,
                    "end_line": span[2] + 1,
                    "end_col": span[3] + 1,
                    "symbol": sym,
                    "encoding": enc,
                }
            )
    docs.sort()
    return docs, defs


# ---------------------------------------------------------------------------
# Toolchain & cache helpers
# ---------------------------------------------------------------------------

def find_go_bin() -> str:
    matches = sorted(glob.glob("/go/pkg/mod/golang.org/toolchain*/bin"))
    return matches[-1] if matches else "/usr/local/go/bin"


def make_go_env(cache_dir: pathlib.Path) -> dict[str, str]:
    env = os.environ.copy()
    go_bin = find_go_bin()
    env["PATH"] = f"{cache_dir / 'bin'}:{go_bin}:/go/bin:{env.get('PATH', '')}"
    env["GOWORK"] = "off"
    env["GOCACHE"] = str(cache_dir / "gocache")
    env["GOMODCACHE"] = str(cache_dir / "gomodcache")
    env["GOTOOLCHAIN"] = "local"
    return env


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_checkout(repo_key: str, cache_dir: pathlib.Path) -> None:
    """Fetch the pinned commit, or fail if the cached clone is at a different one."""
    url, commit = REPOS[repo_key]
    repo_dir = cache_dir / "repos" / repo_key
    if not repo_dir.is_dir():
        print(f"[verify-linchpin] fetching {repo_key}@{commit[:10]}...", flush=True)
        repo_dir.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=repo_dir.parent) as tmp:
            staged = pathlib.Path(tmp) / repo_key
            subprocess.run(["git", "init", "-q", str(staged)], check=True)
            subprocess.run(["git", "fetch", "-q", "--depth", "1", url, commit], cwd=staged, check=True)
            subprocess.run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=staged, check=True)
            staged.rename(repo_dir)
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True, capture_output=True, text=True
    ).stdout.strip()
    if head != commit:
        raise RuntimeError(f"{repo_dir} is at {head}, expected {commit}")


def ensure_go_tool(name: str, package: str, version: str, cache_dir: pathlib.Path) -> None:
    env = make_go_env(cache_dir)
    if shutil.which(name, path=env["PATH"]):
        return
    print(f"[verify-linchpin] installing {name} {version}...", flush=True)
    env["GOBIN"] = str(cache_dir / "bin")
    subprocess.run(["go", "install", f"{package}@{version}"], env=env, check=True)


def ensure_tools(repo_key: str, cache_dir: pathlib.Path) -> None:
    """Install the pinned indexer and language server. npm lifecycle scripts never run."""
    if repo_key == "prometheus":
        ensure_go_tool("scip-go", "github.com/scip-code/scip-go/cmd/scip-go", SCIP_GO_VERSION, cache_dir)
        ensure_go_tool("gopls", "golang.org/x/tools/gopls", GOPLS_VERSION, cache_dir)
        return
    tools = cache_dir / "tools"
    if not (tools / "node_modules" / ".bin" / "scip-typescript").exists():
        print(f"[verify-linchpin] installing scip-typescript {SCIP_TYPESCRIPT_VERSION}...", flush=True)
        tools.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "npm", "install", "--ignore-scripts", "--no-audit", "--no-fund",
                "--prefix", str(tools),
                f"@sourcegraph/scip-typescript@{SCIP_TYPESCRIPT_VERSION}",
            ],
            check=True,
        )
    repo_dir = cache_dir / "repos" / "typeorm"
    if not (repo_dir / "node_modules").is_dir():
        print("[verify-linchpin] installing typeorm dependencies...", flush=True)
        subprocess.run(
            ["pnpm", "install", "--frozen-lockfile", "--ignore-scripts"], cwd=repo_dir, check=True
        )


def ensure_index(repo_key: str, cache_dir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, str]:
    ensure_checkout(repo_key, cache_dir)
    ensure_tools(repo_key, cache_dir)
    if repo_key == "prometheus":
        repo_dir = cache_dir / "repos" / "prometheus"
        scip_path = cache_dir / "indexes" / "prometheus" / "index.scip"
        commit = PROM_COMMIT
        if not scip_path.is_file():
            scip_path.parent.mkdir(parents=True, exist_ok=True)
            print(f"[verify-linchpin] indexing prometheus@{commit[:10]} with scip-go...", flush=True)
            subprocess.run(
                [
                    "scip-go",
                    "index",
                    "--repository-remote=github.com/prometheus/prometheus",
                    f"--module-version={commit[:10]}",
                    f"--output={scip_path}",
                ],
                cwd=repo_dir,
                env=make_go_env(cache_dir),
                check=True,
            )
        return repo_dir, scip_path, commit

    if repo_key == "typeorm":
        repo_dir = cache_dir / "repos" / "typeorm" / "packages" / "typeorm"
        scip_path = cache_dir / "indexes" / "typeorm" / "index.scip"
        commit = TYPEORM_COMMIT
        if not scip_path.is_file():
            scip_path.parent.mkdir(parents=True, exist_ok=True)
            scip_ts = cache_dir / "tools" / "node_modules" / ".bin" / "scip-typescript"
            print(f"[verify-linchpin] indexing typeorm@{commit[:10]} with scip-typescript...", flush=True)
            subprocess.run(
                [
                    str(scip_ts),
                    "index",
                    "--no-progress-bar",
                    f"--output={scip_path}",
                ],
                cwd=repo_dir,
                check=True,
            )
        return repo_dir, scip_path, commit

    raise ValueError(f"unknown repo {repo_key}")


def _hardlink_or_copy(src: pathlib.Path, dst: pathlib.Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def build_manifest(
    view: str,
    repo_name: str,
    commit: str,
    target: str,
    indexer: str,
    repo_dir: pathlib.Path,
    scip_path: pathlib.Path,
    docs: list[str],
    out_path: pathlib.Path,
    include_all_sources: bool = True,
) -> None:
    work_root = out_path.parent
    staged_scip = work_root / "index.scip"
    staged_src = work_root / "src"
    _hardlink_or_copy(scip_path, staged_scip)
    checksums = {}
    doc_set = set(docs)
    for rel in docs:
        f = repo_dir / rel
        if f.is_file():
            checksums[rel] = sha256_file(f)
            _hardlink_or_copy(f, staged_src / rel)
    if include_all_sources:
        exts = {".go"} if target == "go" else {".ts", ".tsx", ".js", ".jsx", ".mts", ".cts"}
        skip_dirs = {".git", "node_modules", "vendor", "testdata", "dist", "build", "target"}
        for dirpath, dirnames, filenames in os.walk(repo_dir):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            for fn in filenames:
                is_go_mod = target == "go" and fn == "go.mod"
                if not is_go_mod and pathlib.Path(fn).suffix.lower() not in exts:
                    continue
                full = pathlib.Path(dirpath) / fn
                rel = str(full.relative_to(repo_dir)).replace("\\", "/")
                if rel not in doc_set:
                    _hardlink_or_copy(full, staged_src / rel)
    manifest = {
        "view": view,
        "targets": [
            {
                "repo": repo_name,
                "commit": commit,
                "target": target,
                "indexer": indexer,
                "status": "indexed",
                "verified": True,
                "scip": "index.scip",
                "sha256": sha256_file(staged_scip),
                "sources": "src",
                "checksums": checksums,
            }
        ],
    }
    out_path.write_text(json.dumps(manifest))


def byte_col_to_utf16(line_text: str, byte_col_0: int) -> int:
    raw = line_text.encode("utf-8")
    prefix = raw[:byte_col_0].decode("utf-8", errors="ignore")
    return len(prefix.encode("utf-16-le")) // 2


# ---------------------------------------------------------------------------
# gopls LSP client (stdio)
# ---------------------------------------------------------------------------

class GoplsClient:
    def __init__(self, repo_dir: pathlib.Path, cache_dir: pathlib.Path):
        self.repo_dir = repo_dir.resolve()
        self.env = make_go_env(cache_dir)
        self.proc = subprocess.Popen(
            ["gopls", "serve"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=str(self.repo_dir),
            env=self.env,
        )
        self._id = 0
        self._lock = threading.Lock()
        self._pending: dict[int, dict] = {}
        self._events: dict[int, threading.Event] = {}
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        self._opened: set[str] = set()
        self._lines: dict[str, list[str]] = {}
        self._initialize()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        stream = self.proc.stdout
        while True:
            headers = {}
            while True:
                line = stream.readline()
                if not line:
                    return
                if line in (b"\r\n", b"\n"):
                    break
                if b":" in line:
                    k, v = line.decode("ascii", errors="ignore").split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            cl = int(headers.get("content-length", "0"))
            if cl <= 0:
                continue
            body = stream.read(cl)
            if not body:
                return
            msg = json.loads(body.decode("utf-8"))
            if "id" in msg and ("result" in msg or "error" in msg):
                mid = int(msg["id"])
                with self._lock:
                    ev = self._events.get(mid)
                    if ev:
                        self._pending[mid] = msg
                        ev.set()

    def _send(self, payload: dict) -> None:
        assert self.proc.stdin is not None
        raw = json.dumps(payload).encode("utf-8")
        frame = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw
        self.proc.stdin.write(frame)
        self.proc.stdin.flush()

    def request(self, method: str, params: dict, timeout: float = 120.0):
        with self._lock:
            self._id += 1
            mid = self._id
            ev = threading.Event()
            self._events[mid] = ev
        self._send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params})
        if not ev.wait(timeout):
            raise TimeoutError(f"gopls timeout on {method}")
        with self._lock:
            msg = self._pending.pop(mid)
            self._events.pop(mid, None)
        if "error" in msg:
            raise RuntimeError(f"gopls error on {method}: {msg['error']}")
        return msg.get("result")

    def notify(self, method: str, params: dict) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def _initialize(self) -> None:
        root_uri = self.repo_dir.as_uri()
        self.request(
            "initialize",
            {
                "processId": os.getpid(),
                "rootUri": root_uri,
                "capabilities": {},
                "workspaceFolders": [{"uri": root_uri, "name": self.repo_dir.name}],
            },
            timeout=180.0,
        )
        self.notify("initialized", {})

    def _uri_to_rel(self, uri: str) -> str | None:
        parsed = urllib.parse.urlparse(uri)
        if parsed.scheme != "file":
            return None
        p = pathlib.Path(urllib.parse.unquote(parsed.path)).resolve()
        try:
            return str(p.relative_to(self.repo_dir)).replace("\\", "/")
        except ValueError:
            return None

    def _ensure_open(self, rel: str) -> list[str]:
        if rel not in self._opened:
            p = self.repo_dir / rel
            text = p.read_text(encoding="utf-8", errors="replace")
            self._lines[rel] = text.splitlines()
            self.notify(
                "textDocument/didOpen",
                {
                    "textDocument": {
                        "uri": p.resolve().as_uri(),
                        "languageId": "go",
                        "version": 1,
                        "text": text,
                    }
                },
            )
            self._opened.add(rel)
        return self._lines[rel]

    def refs_and_impls(self, rel: str, line1: int, col1: int, encoding: int) -> set[tuple[str, int, int]]:
        lines = self._ensure_open(rel)
        line_text = lines[line1 - 1] if 0 <= line1 - 1 < len(lines) else ""
        # gopls speaks UTF-16 by default; SCIP go uses UTF-8 byte offsets (encoding == 1).
        char0 = byte_col_to_utf16(line_text, col1 - 1) if encoding == 1 else col1 - 1
        uri = (self.repo_dir / rel).resolve().as_uri()
        pos = {"line": line1 - 1, "character": char0}
        out: set[tuple[str, int, int]] = set()
        for method, params in (
            (
                "textDocument/references",
                {
                    "textDocument": {"uri": uri},
                    "position": pos,
                    "context": {"includeDeclaration": False},
                },
            ),
            (
                "textDocument/implementation",
                {"textDocument": {"uri": uri}, "position": pos},
            ),
        ):
            try:
                res = self.request(method, params, timeout=60.0) or []
            except RuntimeError as exc:
                if method == "textDocument/implementation" and any(
                    msg in str(exc)
                    for msg in (
                        "not a type",
                        "not a method",
                        "denotes unknown object",
                        "does not implement",
                    )
                ):
                    continue
                raise
            if isinstance(res, dict):
                res = [res]
            for loc in res:
                lrel = self._uri_to_rel(loc.get("uri", ""))
                if not lrel or lrel.endswith("_test.go"):
                    continue
                rng = loc.get("range", {}).get("start", {})
                lno = int(rng.get("line", 0)) + 1
                c0 = int(rng.get("character", 0))
                # Normalize UTF-16 col back to UTF-8 byte col to match SCIP go ranges.
                tlines = self._lines.get(lrel)
                if tlines is None:
                    tp = self.repo_dir / lrel
                    if tp.is_file():
                        tlines = tp.read_text(encoding="utf-8", errors="replace").splitlines()
                        self._lines[lrel] = tlines
                    else:
                        tlines = []
                tl = tlines[lno - 1] if 0 <= lno - 1 < len(tlines) else ""
                byte_c1 = len(tl.encode("utf-16-le")[: c0 * 2].decode("utf-16-le", errors="ignore").encode("utf-8")) + 1
                out.add((lrel, lno, byte_c1))
        return out

    def close(self) -> None:
        try:
            self.request("shutdown", {}, timeout=5.0)
            self.notify("exit", {})
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5.0)
        except Exception:
            self.proc.kill()


# ---------------------------------------------------------------------------
# tsserver client (stdio JSON lines)
# ---------------------------------------------------------------------------

class TsServerClient:
    def __init__(self, repo_dir: pathlib.Path, cache_dir: pathlib.Path):
        self.repo_dir = repo_dir.resolve()
        candidates = [
            self.repo_dir / "node_modules" / "typescript" / "lib" / "tsserver.js",
            self.repo_dir.parent.parent / "node_modules" / "typescript" / "lib" / "tsserver.js",
            cache_dir / "tools" / "node_modules" / "typescript" / "lib" / "tsserver.js",
        ]
        tsserver_js = next((c for c in candidates if c.is_file()), None)
        if tsserver_js is None:
            raise FileNotFoundError(f"tsserver.js not found in {candidates}")
        self.proc = subprocess.Popen(
            ["node", str(tsserver_js)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=str(self.repo_dir),
        )
        self._seq = 0
        self._lock = threading.Lock()
        self._responses: dict[int, dict] = {}
        self._events: dict[int, threading.Event] = {}
        self._opened: set[str] = set()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        stream = self.proc.stdout
        while True:
            headers = {}
            while True:
                line = stream.readline()
                if not line:
                    return
                if line in (b"\r\n", b"\n"):
                    break
                if b":" in line:
                    k, v = line.decode("ascii", errors="ignore").split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            cl = int(headers.get("content-length", "0"))
            if cl <= 0:
                continue
            body = stream.read(cl)
            if not body:
                return
            msg = json.loads(body.decode("utf-8"))
            if msg.get("type") == "response":
                rseq = int(msg.get("request_seq", -1))
                with self._lock:
                    ev = self._events.get(rseq)
                    if ev:
                        self._responses[rseq] = msg
                        ev.set()

    def request(self, command: str, arguments: dict, timeout: float = 120.0) -> dict:
        assert self.proc.stdin is not None
        with self._lock:
            self._seq += 1
            seq = self._seq
            ev = threading.Event()
            self._events[seq] = ev
        payload = json.dumps(
            {"seq": seq, "type": "request", "command": command, "arguments": arguments}
        )
        self.proc.stdin.write((payload + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        if not ev.wait(timeout):
            raise TimeoutError(f"tsserver timeout on {command}")
        with self._lock:
            msg = self._responses.pop(seq)
            self._events.pop(seq, None)
        return msg

    def _ensure_open(self, rel: str) -> str:
        full = str((self.repo_dir / rel).resolve())
        if full not in self._opened:
            self.request("open", {"file": full})
            self._opened.add(full)
        return full

    def _get_lines_and_comments(self, rel: str) -> tuple[list[str], dict[int, list[tuple[int, int]]]]:
        if not hasattr(self, "_file_cache"):
            self._file_cache: dict[str, tuple[list[str], dict[int, list[tuple[int, int]]]]] = {}
        cached = self._file_cache.get(rel)
        if cached is not None:
            return cached
        p = self.repo_dir / rel
        if not p.is_file():
            res = ([], {})
            self._file_cache[rel] = res
            return res
        text = p.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        comments: dict[int, list[tuple[int, int]]] = {}
        i = 0
        n = len(text)
        line_no = 1
        col_u16 = 1
        state = "code"  # code | line_comment | block_comment | single | double | template
        while i < n:
            ch = text[i]
            nxt = text[i + 1] if i + 1 < n else ""
            if state == "code":
                if ch == "/" and nxt == "/":
                    start_c = col_u16
                    i += 2
                    col_u16 += 2
                    while i < n and text[i] != "\n":
                        col_u16 += 2 if ord(text[i]) > 0xFFFF else 1
                        i += 1
                    comments.setdefault(line_no, []).append((start_c, col_u16))
                    continue
                if ch == "/" and nxt == "*":
                    state = "block_comment"
                    c_start = col_u16
                    i += 2
                    col_u16 += 2
                    continue
                if ch == "'":
                    state = "single"
                elif ch == '"':
                    state = "double"
                elif ch == "`":
                    state = "template"
            elif state == "block_comment":
                if ch == "*" and nxt == "/":
                    i += 2
                    col_u16 += 2
                    comments.setdefault(line_no, []).append((c_start, col_u16))
                    state = "code"
                    continue
                if ch == "\n":
                    comments.setdefault(line_no, []).append((c_start, col_u16 + 1))
                    line_no += 1
                    col_u16 = 1
                    c_start = 1
                    i += 1
                    continue
            elif state in ("single", "double", "template"):
                if ch == "\\" and i + 1 < n:
                    if nxt == "\n":
                        line_no += 1
                        col_u16 = 1
                    else:
                        col_u16 += (2 if ord(ch) > 0xFFFF else 1) + (2 if ord(nxt) > 0xFFFF else 1)
                    i += 2
                    continue
                if (state == "single" and ch == "'") or (state == "double" and ch == '"') or (state == "template" and ch == "`"):
                    state = "code"
            if ch == "\n":
                line_no += 1
                col_u16 = 1
            else:
                col_u16 += 2 if ord(ch) > 0xFFFF else 1
            i += 1
        if state == "block_comment":
            comments.setdefault(line_no, []).append((c_start, col_u16 + 1))
        res = (lines, comments)
        self._file_cache[rel] = res
        return res

    def _in_comment(self, rel: str, line1: int, col1: int) -> bool:
        _, comments = self._get_lines_and_comments(rel)
        return any(s <= col1 < e for s, e in comments.get(line1, ()))

    def _char_at_utf16(self, rel: str, line1: int, col1: int) -> str:
        lines, _ = self._get_lines_and_comments(rel)
        if not (1 <= line1 <= len(lines)):
            return ""
        ln = lines[line1 - 1]
        cur = 1
        for ch in ln:
            if cur == col1:
                return ch
            cur += 2 if ord(ch) > 0xFFFF else 1
            if cur > col1:
                return ""
        return ""

    def _to_rel(self, file_path: str) -> str | None:
        try:
            return str(pathlib.Path(file_path).resolve().relative_to(self.repo_dir)).replace("\\", "/")
        except ValueError:
            return None

    def refs_and_impls(self, rel: str, line1: int, col1: int, _encoding: int) -> set[tuple[str, int, int]]:
        full = self._ensure_open(rel)
        out: set[tuple[str, int, int]] = set()
        r_resp = self.request("references", {"file": full, "line": line1, "offset": col1})
        for ref in (r_resp.get("body") or {}).get("refs", []):
            if ref.get("isDefinition"):
                continue
            lrel = self._to_rel(ref.get("file", ""))
            if not lrel or lrel.endswith(".d.ts"):
                continue
            st = ref.get("start", {})
            rl, rc = int(st.get("line", 0)), int(st.get("offset", 0))
            if self._in_comment(lrel, rl, rc):
                continue
            out.add((lrel, rl, rc))
        i_resp = self.request("implementation", {"file": full, "line": line1, "offset": col1})
        for loc in i_resp.get("body") or []:
            lrel = self._to_rel(loc.get("file", ""))
            if not lrel or lrel.endswith(".d.ts"):
                continue
            st = loc.get("start", {})
            il, ic = int(st.get("line", 0)), int(st.get("offset", 0))
            if self._char_at_utf16(lrel, il, ic) in ("[", "{"):
                continue
            out.add((lrel, il, ic))
        return out

    def close(self) -> None:
        try:
            self.request("exit", {}, timeout=5.0)
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5.0)
        except Exception:
            self.proc.kill()


# ---------------------------------------------------------------------------
# Linchpin query runner (supports pre-PR-2 and post-PR-2 C-5 response shapes)
# ---------------------------------------------------------------------------

def run_linchpin_refs(
    linchpin_bin: str,
    db_path: pathlib.Path,
    view: str,
    repo_name: str,
    rel_file: str,
    line1: int,
    col1: int,
) -> tuple[int, dict, float, set[tuple[str, int, int]]]:
    env = os.environ.copy()
    env["LINCHPIN_DB"] = str(db_path)
    env.pop("LINCHPIN_MANIFEST", None)
    locs: set[tuple[str, int, int]] = set()
    cursor = None
    total_ms = 0.0
    last_body: dict = {}
    last_rc = 0
    for _ in range(100):
        cmd = [
            linchpin_bin,
            "refs",
            "--view",
            view,
            "--repo",
            repo_name,
            "--file",
            rel_file,
            "--line",
            str(line1),
            "--column",
            str(col1),
            "--limit",
            "200",
            "--require-complete",
        ]
        if cursor:
            cmd.extend(["--cursor", cursor])
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
        total_ms += (time.perf_counter() - t0) * 1000.0
        last_rc = proc.returncode
        try:
            body = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return proc.returncode, {"error": proc.stderr or proc.stdout}, total_ms, locs
        last_body = body
        for row in body.get("results", []):
            locs.add((row["file"], int(row["line"]), int(row["column"])))
        next_cursor = body.get("next_cursor")
        if not next_cursor or next_cursor == cursor:
            break
        cursor = next_cursor
    return last_rc, last_body, total_ms, locs


def run_repo(
    repo_key: str,
    args: argparse.Namespace,
    cache_dir: pathlib.Path,
) -> dict:
    repo_dir, scip_path, commit = ensure_index(repo_key, cache_dir)
    if repo_key == "prometheus":
        repo_name, target, indexer = "prometheus/prometheus", "go", "scip-go"
    else:
        repo_name, target, indexer = "typeorm/typeorm", "ts", "scip-typescript"

    t_parse = time.perf_counter()
    docs, defs = parse_scip_defs(scip_path)
    parse_s = time.perf_counter() - t_parse
    print(f"[verify-linchpin] {repo_key}: parsed {len(docs)} docs, {len(defs)} global defs in {parse_s:.2f}s", flush=True)

    tmp_base = cache_dir / "tmp"
    tmp_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"linchpin-verify-{repo_key}-", dir=tmp_base) as tmp:
        tmp_path = pathlib.Path(tmp)
        manifest_path = tmp_path / "manifest.json"
        db_path = tmp_path / "db.sqlite"
        build_manifest(repo_key, repo_name, commit, target, indexer, repo_dir, scip_path, docs, manifest_path)

        env = os.environ.copy()
        env["LINCHPIN_DB"] = str(db_path)
        env.pop("LINCHPIN_MANIFEST", None)
        t0 = time.perf_counter()
        time_bin = shutil.which("time")
        if time_bin and pathlib.Path("/usr/bin/time").is_file():
            ing = subprocess.run(
                ["/usr/bin/time", "-f", "MAXRSS_KB=%M", args.bin, "ingest", str(manifest_path)],
                env=env,
                capture_output=True,
                text=True,
            )
            max_rss_kb = 0
            for ln in ing.stderr.splitlines():
                if ln.startswith("MAXRSS_KB="):
                    max_rss_kb = int(ln.split("=", 1)[1])
        else:
            ing = subprocess.run([args.bin, "ingest", str(manifest_path)], env=env, capture_output=True, text=True)
            max_rss_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        ingest_s = time.perf_counter() - t0
        if ing.returncode != 0:
            raise RuntimeError(f"ingest failed for {repo_key}: {ing.stderr or ing.stdout}")
        ing_json = json.loads(ing.stdout)
        db_mb = db_path.stat().st_size / (1024 * 1024)
        print(
            f"[verify-linchpin] {repo_key}: ingest {ingest_s:.2f}s, db={db_mb:.1f} MiB, "
            f"peak_rss={max_rss_kb/1024:.1f} MiB, ingest_gaps={len(ing_json.get('gaps', []))}",
            flush=True,
        )

        # Deterministic sampling (always include TSDBAdminStats.Delete for Prometheus).
        rng = random.Random(args.seed)
        pool = list(defs)
        chosen: list[dict] = []
        if repo_key == "prometheus":
            pinned = [
                d
                for d in pool
                if d["symbol"].endswith("/TSDBAdminStats#Delete.")
                or d["symbol"].endswith("/TSDBAdminStats#Delete().")
            ]
            if pinned:
                chosen.append(pinned[0])
                pool = [d for d in pool if d["symbol"] != pinned[0]["symbol"]]
            else:
                print("[verify-linchpin] WARN: TSDBAdminStats#Delete not found in SCIP defs", flush=True)
        for spec in args.extra_symbol:
            f, ln, co = spec.rsplit(":", 2)
            chosen.append({"file": f, "line": int(ln), "col": int(co), "symbol": f"extra:{spec}", "encoding": 1 if repo_key == "prometheus" else 2})
        rng.shuffle(pool)
        # Prefer unique non-test symbols so sampling matches reference comparison.
        seen_sym = {d["symbol"] for d in chosen}
        for d in pool:
            if len(chosen) >= args.samples:
                break
            if d["symbol"] in seen_sym:
                continue
            if repo_key == "prometheus" and d["file"].endswith("_test.go"):
                continue
            if repo_key == "typeorm" and (
                d["file"].endswith(".d.ts") or d["symbol"].endswith(":")
            ):
                continue
            seen_sym.add(d["symbol"])
            chosen.append(d)

        lsp = GoplsClient(repo_dir, cache_dir) if repo_key == "prometheus" else TsServerClient(repo_dir, cache_dir)
        diffs: list[dict] = []
        wrong_complete = 0
        partial_count = 0
        latencies: list[float] = []
        try:
            for idx, d in enumerate(chosen, 1):
                rc, body, ms, lp_locs = run_linchpin_refs(
                    args.bin, db_path, repo_key, repo_name, d["file"], d["line"], d["col"]
                )
                latencies.append(ms)
                cov = body.get("coverage", "error")
                is_partial = cov != "indexed_scope" or rc != 0
                if is_partial:
                    partial_count += 1
                try:
                    ref_locs = lsp.refs_and_impls(d["file"], d["line"], d["col"], d["encoding"])
                except Exception as exc:
                    print(f"[verify-linchpin] WARN {repo_key} [{idx}/{len(chosen)}] {d['file']}:{d['line']}:{d['col']} LSP error: {exc}", flush=True)
                    continue
                def_pos = (d["file"], d["line"], d["col"])
                ref_locs.discard(def_pos)
                lp_locs.discard(def_pos)
                missing = sorted(ref_locs - lp_locs)
                if missing:
                    is_wrong = not is_partial
                    if is_wrong:
                        wrong_complete += 1
                    diffs.append(
                        {
                            "symbol": d["symbol"],
                            "file": d["file"],
                            "line": d["line"],
                            "col": d["col"],
                            "coverage": cov,
                            "exit_code": rc,
                            "wrong_complete": is_wrong,
                            "missing_count": len(missing),
                            "missing_sample": [f"{f}:{l}:{c}" for f, l, c in missing[:5]],
                            "gap_codes": sorted({g.get("code", "") for g in body.get("gaps", [])}),
                        }
                    )
        finally:
            lsp.close()

    partial_pct = (100.0 * partial_count / len(chosen)) if chosen else 0.0
    latencies.sort()
    summary = {
        "repo": repo_key,
        "commit": commit[:10],
        "samples": len(chosen),
        "wrong_complete": wrong_complete,
        "partial_count": partial_count,
        "partial_pct": round(partial_pct, 2),
        "diff_count": len(diffs),
        "ingest_gaps": len(ing_json.get("gaps", [])),
        "db_mib": round(db_mb, 2),
        "ingest_s": round(ingest_s, 2),
        "peak_rss_mib": round(max_rss_kb / 1024.0, 2),
        "query_median_ms": round(statistics.median(latencies), 2) if latencies else 0.0,
        "query_min_ms": round(min(latencies), 2) if latencies else 0.0,
        "query_max_ms": round(max(latencies), 2) if latencies else 0.0,
        "diffs": diffs,
    }
    print(f"\n=== verify-linchpin: {repo_key}@{commit[:10]} ===")
    print(
        f"samples={summary['samples']} wrong_complete={wrong_complete} "
        f"partial={partial_count}/{summary['samples']} ({partial_pct:.1f}%) "
        f"ingest_gaps={summary['ingest_gaps']} db={summary['db_mib']} MiB "
        f"ingest={summary['ingest_s']}s peak_rss={summary['peak_rss_mib']} MiB "
        f"query_ms=median {summary['query_median_ms']} (range {summary['query_min_ms']}..{summary['query_max_ms']})"
    )
    for item in diffs[:30]:
        flag = "WRONG_COMPLETE" if item["wrong_complete"] else f"PARTIAL({item['coverage']})"
        print(
            f"  [{flag}] {item['file']}:{item['line']}:{item['col']} {item['symbol']} "
            f"missing={item['missing_count']} sample={item['missing_sample']} gaps={item['gap_codes']}"
        )
    if len(diffs) > 30:
        print(f"  ... ({len(diffs) - 30} more diffs omitted; use --json-out)")
    return summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", choices=["prometheus", "typeorm", "all"], default="all")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--samples", type=int, default=200)
    ap.add_argument("--cache-dir", default=os.environ.get("LINCHPIN_VERIFY_CACHE", str(pathlib.Path.home() / ".cache" / "linchpin-verify")))
    ap.add_argument("--bin", default="target/release/linchpin")
    ap.add_argument("--max-partial-pct", type=float, default=20.0)
    ap.add_argument("--extra-symbol", action="append", default=[])
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    cache_dir = pathlib.Path(args.cache_dir)
    repos = ["prometheus", "typeorm"] if args.repo == "all" else [args.repo]
    results = [run_repo(r, args, cache_dir) for r in repos]
    if args.json_out:
        pathlib.Path(args.json_out).write_text(json.dumps(results, indent=2))
    failed = False
    for res in results:
        if res["wrong_complete"] > 0 or res["partial_pct"] > args.max_partial_pct:
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
