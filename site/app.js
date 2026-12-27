(() => {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const GLYPHS = {
    L: ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    I: ["11111", "00100", "00100", "00100", "00100", "00100", "11111"],
    N: ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
    C: ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
    H: ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
    P: ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
    "0": ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
    "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
    O: ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
    K: ["10001", "10010", "10100", "11000", "10100", "10010", "10001"],
    G: ["01111", "10000", "10000", "10111", "10001", "10001", "01111"],
    A: ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    " ": ["00000", "00000", "00000", "00000", "00000", "00000", "00000"]
  };

  const makeSvg = (tag, attrs = {}) => {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) {
      node.setAttribute(key, String(value));
    }
    return node;
  };

  function drawDotText(svg, text, x0, y0, step, radius, fill, dim) {
    const group = makeSvg("g");
    let cx = x0;
    for (const ch of text) {
      const rows = GLYPHS[ch] || GLYPHS[" "];
      const cols = rows[0].length;
      if (ch === " ") {
        cx += 3.2 * step;
        continue;
      }
      rows.forEach((row, ry) => {
        for (let rx = 0; rx < cols; rx++) {
          const on = row[rx] === "1";
          group.appendChild(
            makeSvg("circle", {
              cx: (cx + rx * step).toFixed(2),
              cy: (y0 + ry * step).toFixed(2),
              r: on ? radius : Math.max(1.05, radius * 0.4),
              fill: on ? fill : dim
            })
          );
        }
      });
      cx += (cols + 1.15) * step;
    }
    svg.appendChild(group);
  }

  const wordmark = document.getElementById("wordmark-svg");
  if (wordmark) {
    drawDotText(wordmark, "LINCHPIN", 8, 8, 8.8, 3.75, "#121714", "#c8d3ca");
  }

  const SCENARIOS = {
    exact: {
      id: "CASE 01 // EXACT BUILD PIN",
      title: "demo/pricing@962cc0b → demo/shop",
      exit: "0",
      stamp: "EXIT 0",
      plateStatus: "INDEXED_SCOPE",
      codeWord: "0 OK",
      color: "#0d4a2a",
      dim: "#c9d9cc",
      coverage: "indexed_scope",
      http: "HTTP 200",
      gaps: "0 (none)",
      evidence: "5 spans (4 checkout.ts, 1 preview.ts, 0 decoy.ts)",
      cmd: "linchpin refs --view demo --repo demo/shop \\\n  --file checkout.ts --line 4 --column 10 \\\n  --encoding utf-16 --require-complete"
    },
    pin_mismatch: {
      id: "CASE 02 // UNINDEXED COMMIT PIN",
      title: "consumer pins unindexed sha",
      exit: "3",
      stamp: "EXIT 3",
      plateStatus: "PIN_MISMATCH",
      codeWord: "3 GAP",
      color: "#9e160f",
      dim: "#e4c4c1",
      coverage: "partial",
      http: "HTTP 409",
      gaps: "1 (PIN_MISMATCH)",
      evidence: "Reachable consumer pin missing; indexed older pins exit 0 in upgrade_impact",
      cmd: "linchpin diff demo head demo/pricing \\\n  --brief --require-complete  # -> PIN_MISMATCH"
    },
    implements: {
      id: "CASE 03 // SCIP IMPLEMENTATION LINKS",
      title: "Prometheus TSDBAdminStats.Delete @ e358251872",
      exit: "0",
      stamp: "EXIT 0",
      plateStatus: "INDEXED_SCOPE",
      codeWord: "0 OK",
      color: "#0d4a2a",
      dim: "#c9d9cc",
      coverage: "indexed_scope",
      http: "HTTP 200",
      gaps: "0 (none)",
      evidence: "1 caller + 5 implementers (incl. cmd/prometheus/main.go)",
      cmd: "linchpin refs --view prom --repo prom \\\n  --file tsdb/db.go --require-complete  # follows implements"
    },
    skipped: {
      id: "CASE 04 // SKIPPED SOURCE FILE MATCH",
      title: "Prometheus MaxHeadChunkFileSize @ e358251872",
      exit: "3",
      stamp: "EXIT 3",
      plateStatus: "SKIPPED_FILE_MATCH",
      codeWord: "3 GAP",
      color: "#9e160f",
      dim: "#e4c4c1",
      coverage: "partial",
      http: "HTTP 409",
      gaps: "1 (SKIPPED_FILE_MATCH)",
      evidence: "Windows-only file skipped on Linux matched symbol name scan",
      cmd: "linchpin refs --view prom \\\n  --symbol MaxHeadChunkFileSize --require-complete"
    },
    zero_oracle: {
      id: "CASE 05 // B5 ZERO-ORACLE AUTH",
      title: "Caller queries denied repo via CLI / HTTP / MCP",
      exit: "0",
      stamp: "EXIT 0",
      plateStatus: "SCOPE_RESTRICTED",
      codeWord: "0 OK",
      color: "#0d4a2a",
      dim: "#c9d9cc",
      coverage: "indexed_scope (scope_restricted: true)",
      http: "HTTP 200 (0 leaked)",
      gaps: "0 leaked identifiers",
      evidence: "Identical to absent repo; B8 release gate rejects scope_restricted: true",
      cmd: "LINCHPIN_AUTH_POLICY=policy.toml linchpin refs \\\n  --repo org/secret  # denied == absent"
    }
  };

  const slipMatrix = document.getElementById("slip-matrix");
  const stampPlate = document.getElementById("stamp-plate");
  const plateStatus = document.getElementById("plate-status");

  function setScenario(key) {
    const s = SCENARIOS[key];
    if (!s || !slipMatrix) return;

    document.getElementById("slip-id").textContent = s.id;
    document.getElementById("slip-title").textContent = s.title;
    const stamp = document.getElementById("exit-stamp");
    stamp.textContent = s.stamp;
    stamp.setAttribute("data-exit", s.exit);
    stampPlate.setAttribute("data-exit", s.exit);
    plateStatus.textContent = s.plateStatus;
    document.getElementById("slip-coverage").textContent = s.coverage;
    document.getElementById("slip-http").textContent = s.http;
    document.getElementById("slip-gaps").textContent = s.gaps;
    document.getElementById("slip-evidence").textContent = s.evidence;
    document.getElementById("slip-receipt").textContent = s.cmd;

    document.querySelectorAll(".case-btn").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.scenario === key));
    });

    slipMatrix.replaceChildren();
    const titleEl = makeSvg("title");
    titleEl.textContent = `${s.codeWord} — ${s.stamp} for ${s.title}`;
    slipMatrix.appendChild(titleEl);
    slipMatrix.setAttribute("aria-label", `${s.codeWord} dot matrix impact stamp for ${s.title}`);

    const x0 = s.codeWord.length === 4 ? 72 : 44;
    drawDotText(slipMatrix, s.codeWord, x0, 10, 8.8, 3.75, s.color, s.dim);
  }

  document.querySelectorAll(".case-btn").forEach((btn) => {
    btn.addEventListener("click", () => setScenario(btn.dataset.scenario));
  });
  setScenario("exact");

  // Accessible tabs with focusgroup progressive enhancement + roving-tabindex fallback + beforematch
  const tablist = document.querySelector("[role='tablist']");
  if (tablist) {
    const tabs = [...tablist.querySelectorAll("[role='tab']")];
    const panels = tabs.map((t) => document.querySelector(`[aria-labelledby='${t.id}']`));

    function selectTab(targetTab, moveFocus = false) {
      tabs.forEach((t, idx) => {
        const active = t === targetTab;
        t.setAttribute("aria-selected", String(active));
        t.toggleAttribute("focusgroupstart", active);
        t.tabIndex = active ? 0 : -1;
        const panel = panels[idx];
        if (panel) {
          if (active) {
            panel.removeAttribute("hidden");
            panel.tabIndex = 0;
          } else {
            panel.setAttribute("hidden", "until-found");
            panel.removeAttribute("tabindex");
          }
        }
      });
      if (moveFocus) targetTab.focus();
    }

    tabs.forEach((tab, idx) => {
      tab.tabIndex = idx === 0 ? 0 : -1;
      tab.addEventListener("click", () => selectTab(tab));
      tab.addEventListener("keydown", (e) => {
        if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(e.key)) return;
        e.preventDefault();
        const nextIdx =
          e.key === "Home"
            ? 0
            : e.key === "End"
              ? tabs.length - 1
              : (idx + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
        selectTab(tabs[nextIdx], true);
      });
    });

    panels.forEach((panel, idx) => {
      if (panel) {
        panel.addEventListener("beforematch", () => selectTab(tabs[idx]));
      }
    });
  }

  // Copy buttons
  document.querySelectorAll(".copy-btn[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.copy);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent);
        btn.textContent = "Copied";
      } catch {
        btn.textContent = "Select text";
      }
      setTimeout(() => {
        btn.textContent = "Copy";
      }, 1400);
    });
  });

  // Native <dialog> command palette
  const dialog = document.getElementById("cmd-dialog");
  const filter = document.getElementById("cmd-filter");
  const openBtn = document.getElementById("open-palette");
  const closeBtn = document.getElementById("close-palette");

  function filterCommands() {
    const q = filter.value.trim().toLowerCase();
    document.querySelectorAll("#cmd-list button").forEach((b) => {
      b.hidden = Boolean(q && !b.textContent.toLowerCase().includes(q));
    });
  }

  function openPalette() {
    if (!dialog || !filter) return;
    if (!dialog.open) dialog.showModal();
    filter.value = "";
    filterCommands();
    filter.focus();
  }

  if (openBtn && closeBtn && dialog && filter) {
    openBtn.addEventListener("click", openPalette);
    closeBtn.addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (e) => {
      if (e.target === dialog) dialog.close();
    });
    filter.addEventListener("input", filterCommands);
    document.querySelectorAll("#cmd-list button").forEach((b) => {
      b.addEventListener("click", () => {
        const [kind, val] = b.dataset.action.split(":");
        dialog.close();
        if (kind === "scenario") {
          setScenario(val);
          document.getElementById("exit-stamp")?.scrollIntoView({ block: "center" });
        } else if (kind === "jump") {
          document.querySelector(val)?.scrollIntoView();
        }
      });
    });
    document.addEventListener("keydown", (e) => {
      const tag = document.activeElement?.tagName;
      if ((e.key === "k" && (e.metaKey || e.ctrlKey)) || (e.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA")) {
        e.preventDefault();
        openPalette();
      }
    });
  }
})();
