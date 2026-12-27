(() => {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const GLYPHS = {
    L: ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    I: ["11111", "00100", "00100", "00100", "00100", "00100", "11111"],
    N: ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
    C: ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
    H: ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
    P: ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
    S: ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
    A: ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    F: ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
    E: ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    T: ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
    O: ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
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

  function dotTextWidth(text, step) {
    let cols = 0;
    for (let i = 0; i < text.length; i++) {
      cols += text[i] === " " ? 3.2 : 5 + (i < text.length - 1 ? 1.15 : 0);
    }
    return cols * step;
  }

  const wordmark = document.getElementById("wordmark-svg");
  if (wordmark) {
    drawDotText(wordmark, "LINCHPIN", 8, 8, 8.8, 3.75, "#121714", "#c8d3ca");
  }

  const SCENARIOS = {
    exact: {
      exit: "0",
      stamp: "EXIT 0 · SAFE",
      word: "SAFE",
      color: "#0d4a2a",
      dim: "#c9d9cc",
      situation: "You update quote() in pricing. Every repo that depends on it is indexed at the commit it pins.",
      normal: "Matches an unrelated quote() helper in decoy.ts alongside real calls.",
      linchpin: "Lists all 5 real call sites (4 in checkout.ts, 1 in preview.ts, 0 in decoy.ts) and exits 0.",
      cmd: "linchpin refs --view demo \\\n  --repo demo/shop --file checkout.ts \\\n  --line 4 --column 10 --require-complete"
    },
    stale_pin: {
      exit: "3",
      stamp: "EXIT 3 · STOP",
      word: "STOP",
      color: "#9e160f",
      dim: "#e4c4c1",
      situation: "A downstream service pins an older commit of pricing that hasn't been indexed yet.",
      normal: "Finds nothing for that service and lets CI pass green.",
      linchpin: "Refuses to mark the answer safe, exits 3 (HTTP 409), and names the unverified repo.",
      cmd: "linchpin diff demo head demo/pricing \\\n  --brief --require-complete  # exits 3"
    },
    implements: {
      exit: "0",
      stamp: "EXIT 0 · SAFE",
      word: "SAFE",
      color: "#0d4a2a",
      dim: "#c9d9cc",
      situation: "You change TSDBAdminStats.Delete in Prometheus.",
      normal: "Shows 1 direct caller and misses the types implementing the interface.",
      linchpin: "Follows implementation links and flags all 5 implementers (including cmd/prometheus/main.go) before the build breaks.",
      cmd: "linchpin refs --view prom \\\n  --repo prom --file tsdb/db.go \\\n  --require-complete"
    },
    skipped: {
      exit: "3",
      stamp: "EXIT 3 · STOP",
      word: "STOP",
      color: "#9e160f",
      dim: "#e4c4c1",
      situation: "You edit MaxHeadChunkFileSize on Linux, so the build never compiled Windows-only Go files.",
      normal: "Checks only the Linux index and reports no other callers.",
      linchpin: "Scans skipped source files for the symbol name, spots the Windows file, and exits 3 instead of passing blindly.",
      cmd: "linchpin refs --view prom \\\n  --symbol MaxHeadChunkFileSize \\\n  --require-complete  # exits 3"
    }
  };

  const slipMatrix = document.getElementById("slip-matrix");
  const stampPlate = document.getElementById("stamp-plate");

  function setScenario(key) {
    const s = SCENARIOS[key];
    if (!s || !slipMatrix) return;

    const stamp = document.getElementById("exit-stamp");
    stamp.textContent = s.stamp;
    stamp.setAttribute("data-exit", s.exit);
    stampPlate.setAttribute("data-exit", s.exit);

    document.getElementById("sc-situation").textContent = s.situation;
    document.getElementById("sc-normal").textContent = s.normal;
    document.getElementById("sc-linchpin").textContent = s.linchpin;
    document.getElementById("sc-cmd").textContent = s.cmd;

    document.querySelectorAll(".case-btn").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.scenario === key));
    });

    slipMatrix.replaceChildren();
    const titleEl = makeSvg("title");
    titleEl.textContent = `${s.word} — ${s.stamp}`;
    slipMatrix.appendChild(titleEl);
    slipMatrix.setAttribute("aria-label", `${s.word} dot matrix verdict`);

    const step = s.word.length >= 5 ? 8.2 : 8.8;
    const width = dotTextWidth(s.word, step);
    const x0 = Math.max(8, (320 - width) / 2);
    drawDotText(slipMatrix, s.word, x0, 10, step, 3.65, s.color, s.dim);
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

  // Native <dialog> navigation menu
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
