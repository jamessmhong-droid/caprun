"""Embedded single-file HTML/CSS/JS for the read-only caprun Live Visibility Board.

Design principles:
- 10-second human comprehension: 1-line summary -> Active agents first (grouped by agent_id
  with project & branch visible upfront) -> Agent-colored stacked resource bars -> Factual event feed.
- Keyed DOM reconciliation (updates in place by job_id so text selection, clicks, and Copy state
  never flicker or break).
- Inline log drawer beneath the clicked card with ANSI stripping, pinned-to-bottom auto-scroll,
  request-id race guard, and error display.
- Strictly read-only, nonce-protected CSP, textContent-only dynamic rendering, keyboard accessible.
"""

from __future__ import annotations

UI_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>caprun — Live Agent Compute Board</title>
<style nonce="__CSP_NONCE__">
  :root {
    --bg: #0b0f17;
    --panel: #121826;
    --panel-2: #182134;
    --border: #243047;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
    --ext: #475569;
    --free: #1e293b;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.45;
  }
  body.disconnected main { opacity: 0.65; }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 13px 22px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    z-index: 10;
    gap: 12px;
    flex-wrap: wrap;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 700;
    font-size: 16px;
    letter-spacing: -0.02em;
  }
  .brand-badge {
    font-size: 11px;
    font-weight: 600;
    color: var(--muted);
    border: 1px solid var(--border);
    padding: 2px 7px;
    border-radius: 999px;
  }
  .headline {
    font-size: 14px;
    font-weight: 600;
    color: var(--text);
  }
  .live-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--muted);
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--ok);
    box-shadow: 0 0 8px var(--ok);
  }
  .dot.stale { background: var(--warn); box-shadow: 0 0 8px var(--warn); }
  .dot.offline { background: var(--err); box-shadow: none; }
  .banner-err {
    max-width: 1280px;
    margin: 12px auto 0;
    padding: 8px 14px;
    background: rgba(239,68,68,0.14);
    border: 1px solid rgba(239,68,68,0.4);
    border-radius: 8px;
    color: #fca5a5;
    font-size: 13px;
  }
  .hidden { display: none; }
  main {
    max-width: 1280px;
    margin: 0 auto;
    padding: 18px 22px 48px;
    display: grid;
    grid-template-columns: 1fr 330px;
    gap: 18px;
  }
  @media (max-width: 960px) {
    main { grid-template-columns: 1fr; }
  }
  .stack { display: flex; flex-direction: column; gap: 16px; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
  }
  .section-title {
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--muted);
    margin: 0 0 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .target-header {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    margin-bottom: 11px;
    gap: 8px;
    flex-wrap: wrap;
  }
  .target-name { font-weight: 700; font-size: 15px; }
  .target-meta { font-size: 12px; color: var(--muted); font-family: var(--mono); }
  .target-stale { color: #fbbf24; font-weight: 600; }
  .bar-group { margin-bottom: 10px; }
  .bar-label {
    display: flex;
    justify-content: space-between;
    font-size: 12px;
    margin-bottom: 4px;
    color: var(--text);
  }
  .bar-label span.sub { color: var(--muted); font-family: var(--mono); }
  .bar-track {
    height: 15px;
    background: var(--free);
    border-radius: 6px;
    overflow: hidden;
    display: flex;
    border: 1px solid #1f2b40;
  }
  .bar-seg { height: 100%; transition: width 0.3s ease; min-width: 0; }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 6px;
    font-size: 12px;
    color: var(--muted);
  }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .swatch { width: 10px; height: 10px; border-radius: 3px; display: inline-block; flex-shrink: 0; }

  .lane {
    margin-bottom: 14px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }
  .lane:last-child { margin-bottom: 0; padding-bottom: 0; border-bottom: none; }
  .lane-head {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 8px;
    font-weight: 700;
    font-size: 13.5px;
  }
  .lane-sub { font-weight: 400; color: var(--muted); font-size: 12px; }
  .job-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--muted);
    border-radius: 9px;
    padding: 10px 12px;
    margin-bottom: 8px;
    cursor: pointer;
    outline: none;
  }
  .job-card:hover, .job-card:focus-visible { background: #1d2840; border-color: #3b4f75; }
  .job-card.selected { border-color: #60a5fa; background: #1b2842; }
  .job-context {
    font-size: 12px;
    color: #93c5fd;
    margin-bottom: 3px;
    display: flex;
    justify-content: space-between;
    gap: 8px;
  }
  .job-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .job-cmd {
    font-family: var(--mono);
    font-size: 13px;
    font-weight: 600;
    word-break: break-all;
  }
  .pill {
    display: inline-block;
    font-size: 11px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 999px;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  .pill-running, .pill-launching { background: rgba(34,197,94,0.16); color: #4ade80; }
  .pill-queued, .pill-stopping { background: rgba(245,158,11,0.16); color: #fbbf24; }
  .pill-succeeded { background: rgba(148,163,184,0.16); color: #cbd5e1; }
  .pill-failed, .pill-oom_killed, .pill-vram_killed, .pill-timed_out {
    background: rgba(239,68,68,0.18); color: #f87171;
  }
  .pill-canceled { background: rgba(148,163,184,0.14); color: #94a3b8; }
  .job-meta {
    margin-top: 5px;
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    font-size: 12.5px;
    color: var(--muted);
  }
  .wait-box {
    margin-top: 6px;
    padding: 6px 9px;
    background: rgba(245,158,11,0.10);
    border: 1px solid rgba(245,158,11,0.28);
    border-radius: 6px;
    color: #fcd34d;
    font-size: 12.5px;
  }
  .err-box {
    margin-top: 6px;
    padding: 6px 9px;
    background: rgba(239,68,68,0.10);
    border: 1px solid rgba(239,68,68,0.3);
    border-radius: 6px;
    color: #fca5a5;
    font-size: 12.5px;
  }
  .job-drawer {
    margin-top: 9px;
    padding-top: 9px;
    border-top: 1px dashed var(--border);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .drawer-meta { font-size: 12px; color: var(--muted); font-family: var(--mono); }
  .copy-row {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-family: var(--mono);
    font-size: 12px;
    background: #0d1320;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 4px 8px;
    width: fit-content;
    flex-wrap: wrap;
  }
  .copy-btn {
    background: #24324d;
    color: var(--text);
    border: none;
    border-radius: 4px;
    padding: 3px 8px;
    font-size: 11px;
    cursor: pointer;
  }
  .copy-btn:hover { background: #33476d; }
  .log-box {
    background: #070a10;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    font-family: var(--mono);
    font-size: 12px;
    max-height: 240px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
    color: #cbd5e1;
    margin: 0;
  }
  .event-item {
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    margin-bottom: 8px;
    font-size: 12.5px;
  }
  .event-item.alert {
    border-color: rgba(239,68,68,0.45);
    background: rgba(239,68,68,0.08);
  }
  .event-ts {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    margin-bottom: 2px;
  }
  .empty { color: var(--muted); font-size: 13px; padding: 4px 0; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>caprun</span>
    <span class="brand-badge">Read-Only Board</span>
  </div>
  <div id="headline" class="headline">Connecting to machines...</div>
  <div class="live-pill">
    <span id="liveDot" class="dot"></span>
    <span id="liveText">Connecting...</span>
  </div>
</header>

<div id="errorBanner" class="banner-err hidden"></div>

<main>
  <div class="stack">
    <div class="card">
      <div class="section-title">
        <span>Who Is Doing What Right Now</span>
        <span id="activeSummary">0 running · 0 queued</span>
      </div>
      <div id="lanesContainer"><div class="empty">Waiting for live snapshot...</div></div>
    </div>

    <div id="targetsContainer" class="stack"></div>

    <div class="card">
      <div class="section-title">
        <span>Recent Completed Jobs</span>
      </div>
      <div id="recentContainer"><div class="empty">No completed jobs yet.</div></div>
    </div>
  </div>

  <div class="stack">
    <div class="card">
      <div class="section-title">
        <span>Factual Event Feed</span>
      </div>
      <div id="eventsContainer"><div class="empty">No events yet.</div></div>
    </div>
  </div>
</main>

<script nonce="__CSP_NONCE__">
(function() {
  const AGENT_COLORS = {
    claude: "#f59e0b",
    gemini: "#06b6d4",
    antigravity: "#818cf8",
    codex: "#10b981",
    cursor: "#a855f7",
    opencode: "#14b8a6",
    hermes: "#ec4899",
    human: "#f472b6"
  };
  const TERMINAL = { succeeded: 1, failed: 1, oom_killed: 1, vram_killed: 1, timed_out: 1, canceled: 1 };
  const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]|\r/g;

  function agentColor(name, seed) {
    const key = (name || "human").toLowerCase();
    if (!seed && AGENT_COLORS[key]) return AGENT_COLORS[key];
    if (AGENT_COLORS[key] && (!seed || seed === key)) return AGENT_COLORS[key];
    let h = 0;
    const s = seed || key;
    for (let i = 0; i < s.length; i++) h = (h * 37 + s.charCodeAt(i)) % 360;
    return "hsl(" + h + ", 72%, 58%)";
  }

  function fmtBytes(n) {
    if (!n || n <= 0) return "0B";
    const units = ["B", "K", "M", "G", "T"];
    let v = Number(n);
    let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return i === 0 ? Math.round(v) + "B" : v.toFixed(1) + units[i];
  }

  function fmtDur(sec) {
    if (sec == null || isNaN(sec)) return "-";
    const s = Math.max(0, Math.floor(sec));
    if (s < 60) return s + "s";
    const m = Math.floor(s / 60);
    const r = s % 60;
    if (m < 60) return m + "m " + r + "s";
    return Math.floor(m / 60) + "h " + (m % 60) + "m";
  }

  function fmtTime(ts) {
    if (!ts) return "";
    return new Date(ts * 1000).toLocaleTimeString();
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function stripAnsi(s) {
    return String(s || "").replace(ANSI_RE, "");
  }

  let selected = null; // { target, job_id, state }
  let logCache = {};   // key -> { text, error, fetchedTerminal, lastFetch }
  let logReqSeq = 0;
  let lastRenderSig = "";
  let lastPayload = null;

  // Keyed card registry so existing DOM nodes are updated in-place without killing selection/clicks!
  const cardRegistry = new Map(); // "target:job_id" -> { root, refs }

  function jobKey(targetName, jobId) {
    return targetName + ":" + jobId;
  }

  function getOrCreateCard(targetName, job) {
    const key = jobKey(targetName, job.job_id);
    let entry = cardRegistry.get(key);
    if (entry) return entry;

    const root = el("div", "job-card");
    root.tabIndex = 0;
    root.setAttribute("role", "button");

    const ctx = el("div", "job-context");
    const ctxLeft = el("span", "");
    const ctxRight = el("span", "");
    ctx.appendChild(ctxLeft);
    ctx.appendChild(ctxRight);

    const top = el("div", "job-top");
    const cmd = el("span", "job-cmd");
    const pill = el("span", "pill");
    top.appendChild(cmd);
    top.appendChild(pill);

    const meta = el("div", "job-meta");
    const waitBox = el("div", "wait-box hidden");
    const errBox = el("div", "err-box hidden");

    const drawer = el("div", "job-drawer hidden");
    const drawerMeta = el("div", "drawer-meta");
    const copyRow = el("div", "copy-row hidden");
    const copyCode = el("span", "");
    const copyBtn = el("button", "copy-btn", "Copy");
    copyBtn.type = "button";
    copyRow.appendChild(copyCode);
    copyRow.appendChild(copyBtn);
    const logErr = el("div", "err-box hidden");
    const logBox = el("pre", "log-box", "(loading logs...)");
    drawer.appendChild(drawerMeta);
    drawer.appendChild(copyRow);
    drawer.appendChild(logErr);
    drawer.appendChild(logBox);

    root.appendChild(ctx);
    root.appendChild(top);
    root.appendChild(meta);
    root.appendChild(waitBox);
    root.appendChild(errBox);
    root.appendChild(drawer);

    copyBtn.addEventListener("click", function(ev) {
      ev.stopPropagation();
      const text = copyCode.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function() {
          copyBtn.textContent = "Copied";
          setTimeout(function() { copyBtn.textContent = "Copy"; }, 1400);
        }).catch(function() {
          copyBtn.textContent = "Copy failed";
          setTimeout(function() { copyBtn.textContent = "Copy"; }, 1400);
        });
      } else {
        copyBtn.textContent = "Select & Ctrl+C";
        setTimeout(function() { copyBtn.textContent = "Copy"; }, 1800);
      }
    });

    function toggleSelect() {
      const selStr = window.getSelection ? String(window.getSelection()) : "";
      if (selStr.length > 0) return; // Don't collapse when user is dragging to copy text!
      const isSame = selected && selected.target === targetName && selected.job_id === job.job_id;
      if (isSame) {
        selected = null;
      } else {
        selected = { target: targetName, job_id: job.job_id, state: job.state };
        fetchLogForSelected(true);
      }
      if (lastPayload) renderAll(lastPayload, true);
    }

    root.addEventListener("click", toggleSelect);
    root.addEventListener("keydown", function(ev) {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        toggleSelect();
      }
    });

    entry = {
      root: root,
      refs: { ctxLeft: ctxLeft, ctxRight: ctxRight, cmd: cmd, pill: pill, meta: meta, waitBox: waitBox, errBox: errBox, drawer: drawer, drawerMeta: drawerMeta, copyRow: copyRow, copyCode: copyCode, logErr: logErr, logBox: logBox }
    };
    cardRegistry.set(key, entry);
    return entry;
  }

  function updateCard(entry, targetName, job, snapTs) {
    const r = entry.refs;
    const isSel = !!(selected && selected.target === targetName && selected.job_id === job.job_id);
    if (isSel) selected.state = job.state;

    entry.root.className = "job-card" + (isSel ? " selected" : "");
    entry.root.style.borderLeftColor = agentColor(job.agent_name, job.agent_id);

    const proj = job.project_name || "workspace";
    const branch = job.git_branch ? " · " + job.git_branch + (job.git_dirty ? "*" : "") : "";
    r.ctxLeft.textContent = proj + branch + (job.preset ? " · preset: " + job.preset : "");
    r.ctxRight.textContent = "@" + targetName + " · #" + job.job_id.slice(0, 8);

    r.cmd.textContent = job.command_display;
    r.pill.className = "pill pill-" + job.state;
    r.pill.textContent = job.state.replace("_", " ");

    // Plain-English human metadata (using target snapTs to avoid clock skew!)
    const parts = [];
    parts.push("CPU " + job.req_cpu + (job.req_cpu === 1 ? " core" : " cores"));
    if (job.state === "running" || job.state === "launching" || job.state === "stopping") {
      const elapsed = snapTs - (job.started_at || job.created_at || snapTs);
      parts.push("RAM " + fmtBytes(job.cur_mem_bytes) + " / " + fmtBytes(job.req_mem_bytes) + " cap");
      if (job.assigned_gpus && job.assigned_gpus.length) {
        parts.push("GPU " + job.assigned_gpus.join(",") + " (" + fmtBytes(job.cur_vram_bytes) + ")");
      }
      parts.push("running " + fmtDur(elapsed));
    } else if (job.state === "queued") {
      const waited = snapTs - (job.created_at || snapTs);
      parts.push("RAM cap " + fmtBytes(job.req_mem_bytes));
      if (job.req_gpu_mem_bytes > 0) parts.push("GPU cap " + fmtBytes(job.req_gpu_mem_bytes));
      parts.push("waiting " + fmtDur(waited));
    } else {
      const dur = (job.finished_at && job.started_at) ? (job.finished_at - job.started_at) : null;
      parts.push("peak RAM " + fmtBytes(job.peak_mem_bytes));
      if (dur !== null) parts.push("took " + fmtDur(dur));
      if (job.exit_code !== null && job.exit_code !== undefined) parts.push("exit " + job.exit_code);
    }
    r.meta.textContent = parts.join("  ·  ");

    if (job.state === "queued" && job.wait_reason) {
      r.waitBox.textContent = job.wait_reason;
      r.waitBox.classList.remove("hidden");
    } else {
      r.waitBox.classList.add("hidden");
    }

    if (job.error_detail) {
      r.errBox.textContent = job.error_detail + (job.retry_hint ? " — " + job.retry_hint : "");
      r.errBox.classList.remove("hidden");
    } else {
      r.errBox.classList.add("hidden");
    }

    if (isSel) {
      r.drawer.classList.remove("hidden");
      const metaParts = [];
      if (job.git_commit) metaParts.push("commit " + job.git_commit);
      if (job.slot_id !== null && job.slot_id !== undefined) metaParts.push("warm slot #" + job.slot_id);
      metaParts.push("launcher: " + job.launcher);
      r.drawerMeta.textContent = metaParts.join(" · ");

      if (!TERMINAL[job.state]) {
        const tflag = targetName !== "local" ? "-t " + targetName + " " : "";
        r.copyCode.textContent = "caprun cancel --force " + tflag + job.job_id.slice(0, 8);
        r.copyRow.classList.remove("hidden");
      } else {
        r.copyRow.classList.add("hidden");
      }

      const lc = logCache[jobKey(targetName, job.job_id)];
      if (lc) {
        if (lc.error) {
          r.logErr.textContent = "Log fetch error: " + lc.error;
          r.logErr.classList.remove("hidden");
        } else {
          r.logErr.classList.add("hidden");
          const newText = lc.text || "(no output yet)";
          if (r.logBox.textContent !== newText) {
            const atBottom = (r.logBox.scrollHeight - r.logBox.scrollTop - r.logBox.clientHeight) < 28;
            r.logBox.textContent = newText;
            if (atBottom) r.logBox.scrollTop = r.logBox.scrollHeight;
          }
        }
      }
    } else {
      r.drawer.classList.add("hidden");
    }
  }

  function fetchLogForSelected(force) {
    if (!selected) return;
    const key = jobKey(selected.target, selected.job_id);
    const cached = logCache[key] || {};
    if (!force && cached.fetchedTerminal) return;
    const now = Date.now();
    if (!force && cached.lastFetch && (now - cached.lastFetch < 1800)) return;
    cached.lastFetch = now;
    logCache[key] = cached;

    const myReq = ++logReqSeq;
    const reqTarget = selected.target;
    const reqJob = selected.job_id;
    const url = "/api/logs?target=" + encodeURIComponent(reqTarget) + "&job_id=" + encodeURIComponent(reqJob);
    fetch(url)
      .then(function(r) { return r.json(); })
      .then(function(data) {
        if (myReq !== logReqSeq) return; // Discard stale response after switching selection!
        if (!selected || selected.target !== reqTarget || selected.job_id !== reqJob) return;
        const entry = logCache[key] || {};
        if (!data.ok) {
          entry.error = data.error || "failed to read logs";
        } else {
          entry.error = "";
          entry.text = stripAnsi(data.chunk || "");
          if (TERMINAL[data.state]) entry.fetchedTerminal = true;
        }
        logCache[key] = entry;
        if (lastPayload) renderAll(lastPayload, true);
      })
      .catch(function(err) {
        if (myReq !== logReqSeq) return;
        const entry = logCache[key] || {};
        entry.error = String(err);
        logCache[key] = entry;
        if (lastPayload) renderAll(lastPayload, true);
      });
  }

  function makeStackedBar(label, subText, total, slices) {
    const grp = el("div", "bar-group");
    const lbl = el("div", "bar-label");
    lbl.appendChild(el("span", "", label));
    lbl.appendChild(el("span", "sub", subText));
    grp.appendChild(lbl);
    const track = el("div", "bar-track");
    const denom = Math.max(1, total);
    slices.forEach(function(s) {
      if (!s.val || s.val <= 0) return;
      const pct = Math.min(100, (s.val / denom) * 100);
      const seg = el("div", "bar-seg");
      seg.style.width = pct.toFixed(2) + "%";
      seg.style.background = s.color;
      seg.title = s.label + ": " + s.display;
      track.appendChild(seg);
    });
    grp.appendChild(track);
    return grp;
  }

  function renderTargets(targets) {
    const box = document.getElementById("targetsContainer");
    box.textContent = "";
    const names = Object.keys(targets);
    if (names.length === 0) {
      box.appendChild(el("div", "card empty", "No machines configured."));
      return;
    }
    names.forEach(function(tname) {
      const snap = targets[tname] || {};
      const card = el("div", "card");
      const hdr = el("div", "target-header");
      const h = snap.host || {};
      hdr.appendChild(el("span", "target-name", tname + (h.hostname ? " (" + h.hostname + ")" : "")));
      const metaSpan = el("span", "target-meta");
      if (snap.connecting) {
        metaSpan.textContent = "connecting...";
      } else if (snap.error) {
        metaSpan.classList.add("target-stale");
        metaSpan.textContent = "ERROR: " + snap.error;
      } else if ((snap.age_s || 0) > 5.0) {
        metaSpan.classList.add("target-stale");
        metaSpan.textContent = "stale (" + Math.round(snap.age_s) + "s old) · " + (h.enforcement || "");
      } else {
        metaSpan.textContent = (h.enforcement || "") + " · load " + ((h.loadavg || []).join(" "));
      }
      hdr.appendChild(metaSpan);
      card.appendChild(hdr);

      if (!snap.host) {
        box.appendChild(card);
        return;
      }

      const legendAgents = new Set();

      // CPU stacked bar (consistent budget denominator!)
      const cpuSlices = [];
      let cpuUsed = 0;
      const cpuMap = h.cpu_by_agent || {};
      Object.keys(cpuMap).sort().forEach(function(ag) {
        const v = cpuMap[ag];
        cpuUsed += v;
        legendAgents.add(ag);
        cpuSlices.push({ label: ag, val: v, color: agentColor(ag), display: v + " cores" });
      });
      const cpuDenom = h.cpu_budget || h.cpu_total || 1;
      card.appendChild(makeStackedBar(
        "CPU Budget",
        cpuUsed + " / " + cpuDenom + " cores (host total " + h.cpu_total + "c)",
        cpuDenom,
        cpuSlices
      ));

      // RAM stacked bar
      const ramSlices = [];
      const ramMap = h.ram_by_agent_bytes || {};
      Object.keys(ramMap).sort().forEach(function(ag) {
        const v = ramMap[ag];
        legendAgents.add(ag);
        ramSlices.push({ label: ag, val: v, color: agentColor(ag), display: fmtBytes(v) });
      });
      if (h.ram_external_bytes > 0) {
        ramSlices.push({ label: "external", val: h.ram_external_bytes, color: "var(--ext)", display: fmtBytes(h.ram_external_bytes) });
      }
      const ramUsed = Math.max(0, (h.ram_total_bytes || 0) - (h.ram_available_bytes || 0));
      card.appendChild(makeStackedBar(
        "Memory (RAM)",
        fmtBytes(ramUsed) + " used / " + fmtBytes(h.ram_total_bytes) + " (" + fmtBytes(h.ram_available_bytes) + " free)",
        h.ram_total_bytes || 1,
        ramSlices
      ));

      // GPU bars
      (h.gpus || []).forEach(function(g) {
        const gSlices = [];
        const gMap = g.by_agent_bytes || {};
        Object.keys(gMap).sort().forEach(function(ag) {
          const v = gMap[ag];
          legendAgents.add(ag);
          gSlices.push({ label: ag, val: v, color: agentColor(ag), display: fmtBytes(v) });
        });
        if (g.external_bytes > 0) {
          gSlices.push({ label: "external (LLMs/OS)", val: g.external_bytes, color: "var(--ext)", display: fmtBytes(g.external_bytes) });
        }
        card.appendChild(makeStackedBar(
          "GPU " + g.index + " · " + g.name,
          fmtBytes(g.used_bytes) + " / " + fmtBytes(g.total_bytes) + " (" + fmtBytes(g.free_bytes) + " free)",
          g.total_bytes || 1,
          gSlices
        ));
      });

      const leg = el("div", "legend");
      Array.from(legendAgents).sort().forEach(function(ag) {
        const item = el("span", "legend-item");
        const sw = el("span", "swatch");
        sw.style.background = agentColor(ag);
        item.appendChild(sw);
        item.appendChild(document.createTextNode(ag));
        leg.appendChild(item);
      });
      const extItem = el("span", "legend-item");
      const extSw = el("span", "swatch");
      extSw.style.background = "var(--ext)";
      extItem.appendChild(extSw);
      extItem.appendChild(document.createTextNode("external (OS / LLMs)"));
      leg.appendChild(extItem);
      card.appendChild(leg);
      box.appendChild(card);
    });
  }

  function renderLanes(targets) {
    const box = document.getElementById("lanesContainer");
    const bySession = {};
    let runCnt = 0;
    let qCnt = 0;
    Object.keys(targets).forEach(function(tname) {
      const snap = targets[tname];
      if (!snap || !snap.host) return;
      const snapTs = snap.ts || (Date.now() / 1000);
      (snap.running || []).forEach(function(j) {
        runCnt++;
        const sid = j.agent_id || j.agent_name || "human";
        (bySession[sid] = bySession[sid] || { name: j.agent_name, items: [] }).items.push({ target: tname, job: j, snapTs: snapTs });
      });
      (snap.queued || []).forEach(function(j) {
        qCnt++;
        const sid = j.agent_id || j.agent_name || "human";
        (bySession[sid] = bySession[sid] || { name: j.agent_name, items: [] }).items.push({ target: tname, job: j, snapTs: snapTs });
      });
    });

    document.getElementById("activeSummary").textContent = runCnt + " running · " + qCnt + " queued";
    const sids = Object.keys(bySession).sort();
    document.getElementById("headline").textContent =
      sids.length === 0
        ? "All machines idle — ready for agent jobs"
        : sids.length + (sids.length === 1 ? " agent active" : " agents active") +
          " · " + runCnt + " running · " + qCnt + " waiting";

    // Rebuild lane containers while REUSING keyed job card DOM nodes!
    box.textContent = "";
    if (sids.length === 0) {
      box.appendChild(el("div", "empty", "Idle — no agents currently running or waiting."));
      return;
    }
    sids.forEach(function(sid) {
      const grp = bySession[sid];
      const lane = el("div", "lane");
      const head = el("div", "lane-head");
      const sw = el("span", "swatch");
      sw.style.background = agentColor(grp.name, sid);
      head.appendChild(sw);
      head.appendChild(el("span", "", sid));
      head.appendChild(el("span", "lane-sub", "(" + grp.items.length + (grp.items.length === 1 ? " job)" : " jobs)")));
      lane.appendChild(head);
      grp.items.forEach(function(it) {
        const entry = getOrCreateCard(it.target, it.job);
        updateCard(entry, it.target, it.job, it.snapTs);
        lane.appendChild(entry.root);
      });
      box.appendChild(lane);
    });
  }

  function renderRecent(targets) {
    const box = document.getElementById("recentContainer");
    const items = [];
    Object.keys(targets).forEach(function(tname) {
      const snap = targets[tname];
      if (!snap || !snap.host) return;
      const snapTs = snap.ts || (Date.now() / 1000);
      (snap.recent || []).forEach(function(j) {
        items.push({ target: tname, job: j, snapTs: snapTs });
      });
    });
    items.sort(function(a, b) { return (b.job.finished_at || 0) - (a.job.finished_at || 0); });
    box.textContent = "";
    if (items.length === 0) {
      box.appendChild(el("div", "empty", "No completed jobs yet."));
      return;
    }
    items.slice(0, 12).forEach(function(it) {
      const entry = getOrCreateCard(it.target, it.job);
      updateCard(entry, it.target, it.job, it.snapTs);
      box.appendChild(entry.root);
    });
  }

  function renderEvents(targets) {
    const box = document.getElementById("eventsContainer");
    const all = [];
    Object.keys(targets).forEach(function(tname) {
      const snap = targets[tname];
      if (!snap || !snap.host) return;
      (snap.events || []).forEach(function(e) { all.push({ target: tname, ev: e }); });
    });
    all.sort(function(a, b) { return (b.ev.ts || 0) - (a.ev.ts || 0); });
    box.textContent = "";
    if (all.length === 0) {
      box.appendChild(el("div", "empty", "No events recorded yet."));
      return;
    }
    all.slice(0, 30).forEach(function(item) {
      const isAlert = ["oom_killed", "vram_killed", "timed_out", "failed"].indexOf(item.ev.kind) >= 0;
      const div = el("div", "event-item" + (isAlert ? " alert" : ""));
      div.appendChild(el("div", "event-ts", fmtTime(item.ev.ts) + " · @" + item.target + " · " + item.ev.kind));
      div.appendChild(el("div", "", item.ev.message));
      box.appendChild(div);
    });
  }

  function renderAll(payload, force) {
    if (!payload) return;
    lastPayload = payload;
    const banner = document.getElementById("errorBanner");
    try {
      const targets = payload.targets || {};
      let anyStale = false;
      Object.keys(targets).forEach(function(k) {
        if ((targets[k].age_s || 0) > 5.0 || targets[k].error) anyStale = true;
      });
      if (!document.body.classList.contains("disconnected")) {
        document.getElementById("liveDot").className = anyStale ? "dot stale" : "dot";
        document.getElementById("liveText").textContent = anyStale ? "Degraded / stale target" : "Live (1Hz)";
      }

      // Skip full pass if payload unchanged and no active running timers
      const sig = JSON.stringify(targets);
      if (!force && sig === lastRenderSig) return;
      lastRenderSig = sig;

      renderLanes(targets);
      renderTargets(targets);
      renderRecent(targets);
      renderEvents(targets);
      if (selected && !TERMINAL[selected.state]) fetchLogForSelected(false);
      banner.classList.add("hidden");
    } catch (err) {
      banner.textContent = "Board render error: " + String(err);
      banner.classList.remove("hidden");
    }
  }

  const es = new EventSource("/api/events");
  es.onopen = function() {
    document.body.classList.remove("disconnected");
    document.getElementById("liveDot").className = "dot";
    document.getElementById("liveText").textContent = "Live (1Hz)";
  };
  es.onmessage = function(ev) {
    try {
      renderAll(JSON.parse(ev.data), false);
    } catch (err) {
      const b = document.getElementById("errorBanner");
      b.textContent = "Invalid stream payload: " + String(err);
      b.classList.remove("hidden");
    }
  };
  es.onerror = function() {
    document.body.classList.add("disconnected");
    document.getElementById("liveDot").className = "dot offline";
    document.getElementById("liveText").textContent = "Disconnected — reconnecting...";
  };
})();
</script>
</body>
</html>
"""
