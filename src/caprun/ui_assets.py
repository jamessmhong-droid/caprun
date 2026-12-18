"""Embedded single-file HTML/CSS/JS for the caprun Live Agent Task Manager & Seatbelt Board.

Design principles:
- 3-second human comprehension:
  1. Zero-config value immediately on first open: shows ALL live AI coding agents currently
     running on your Mac / Windows / Linux box (with project folder, CPU, RAM, active child,
     and Unprotected vs Protected badge).
  2. One-click 5-second OOM Protection Demo right in the header so anyone can SEE caprun
     stop a runaway agent while keeping a sibling agent untouched.
  3. Clean human-readable task labels ("Running tests", "Backtest", "OOM Demo") above raw
     commands, 1-click Stop button (CSRF-token protected), inline live logs, and auto EN/KO i18n.
- Keyed DOM reconciliation + textContent-only dynamic rendering (100% XSS-safe, nonce CSP).
"""

from __future__ import annotations

UI_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>caprun — AI Agent Task Manager &amp; Seatbelt</title>
<style nonce="__CSP_NONCE__">
  :root {
    --bg: #090d16;
    --panel: #111827;
    --panel-2: #172033;
    --panel-3: #1c2840;
    --border: #24324a;
    --border-hi: #364b70;
    --text: #eef4fc;
    --muted: #8ea0bc;
    --ok: #22c55e;
    --ok-soft: rgba(34, 197, 94, 0.14);
    --warn: #f59e0b;
    --warn-soft: rgba(245, 158, 11, 0.14);
    --err: #ef4444;
    --err-soft: rgba(239, 68, 68, 0.14);
    --accent: #3b82f6;
    --accent-soft: rgba(59, 130, 246, 0.16);
    --ext: #475569;
    --free: #1a2438;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Apple SD Gothic Neo", "Pretendard", "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: radial-gradient(1200px 600px at 15% -10%, rgba(59,130,246,0.10), transparent 60%), var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
  }
  body.disconnected main { opacity: 0.68; }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 22px;
    background: rgba(17, 24, 39, 0.92);
    backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    z-index: 20;
    gap: 14px;
    flex-wrap: wrap;
  }
  .brand-wrap {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .brand {
    font-weight: 800;
    font-size: 17px;
    letter-spacing: -0.03em;
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .brand-dot {
    width: 10px;
    height: 10px;
    border-radius: 3px;
    background: linear-gradient(135deg, #38bdf8, #3b82f6);
    display: inline-block;
  }
  .brand-sub {
    font-size: 12px;
    color: var(--muted);
    border-left: 1px solid var(--border);
    padding-left: 10px;
  }
  .headline {
    font-size: 13.5px;
    font-weight: 600;
    color: var(--text);
    background: var(--panel-2);
    border: 1px solid var(--border);
    padding: 5px 12px;
    border-radius: 999px;
  }
  .header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .btn {
    border: 1px solid var(--border-hi);
    background: var(--panel-2);
    color: var(--text);
    border-radius: 8px;
    padding: 6px 12px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    font-family: var(--sans);
    transition: background 0.15s, border-color 0.15s, transform 0.08s;
  }
  .btn:hover { background: var(--panel-3); border-color: #4f6b99; }
  .btn:active { transform: translateY(1px); }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-primary {
    background: linear-gradient(135deg, #2563eb, #1d4ed8);
    border-color: #3b82f6;
    color: #fff;
    box-shadow: 0 2px 10px rgba(37, 99, 235, 0.28);
  }
  .btn-primary:hover { background: linear-gradient(135deg, #3b82f6, #2563eb); border-color: #60a5fa; }
  .btn-danger {
    background: rgba(239, 68, 68, 0.14);
    border-color: rgba(239, 68, 68, 0.45);
    color: #fca5a5;
    padding: 4px 10px;
    font-size: 12px;
  }
  .btn-danger:hover { background: rgba(239, 68, 68, 0.26); border-color: #ef4444; color: #fff; }
  .btn-ghost {
    background: transparent;
    border-color: var(--border);
    color: var(--muted);
    padding: 5px 9px;
    font-size: 12px;
  }
  .btn-ghost:hover { color: var(--text); background: var(--panel-2); }
  .live-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--muted);
    padding-left: 4px;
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

  .toast {
    max-width: 1320px;
    margin: 12px auto 0;
    padding: 9px 14px;
    border-radius: 9px;
    font-size: 13px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .toast-info {
    background: var(--accent-soft);
    border: 1px solid rgba(59, 130, 246, 0.45);
    color: #bfdbfe;
  }
  .toast-err {
    background: var(--err-soft);
    border: 1px solid rgba(239, 68, 68, 0.45);
    color: #fca5a5;
  }
  .hidden { display: none !important; }

  .shell {
    max-width: 1320px;
    margin: 0 auto;
    padding: 16px 22px 52px;
  }

  /* Onboarding value strip (shown cleanly when 0 managed jobs have run) */
  .value-strip {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 12px;
    margin-bottom: 16px;
  }
  @media (max-width: 860px) { .value-strip { grid-template-columns: 1fr; } }
  .value-tile {
    background: linear-gradient(180deg, rgba(23, 32, 51, 0.92), rgba(17, 24, 39, 0.95));
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 13px 15px;
  }
  .value-tile-head {
    font-weight: 700;
    font-size: 13.5px;
    margin-bottom: 4px;
    color: var(--text);
  }
  .value-tile-body {
    font-size: 12.5px;
    color: var(--muted);
  }
  .inline-code {
    font-family: var(--mono);
    font-size: 12px;
    background: #0b1120;
    border: 1px solid var(--border);
    padding: 1px 6px;
    border-radius: 5px;
    color: #93c5fd;
  }

  /* Machine filter pills */
  .filter-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 14px;
    flex-wrap: wrap;
  }
  .chip {
    background: var(--panel);
    border: 1px solid var(--border);
    color: var(--muted);
    border-radius: 999px;
    padding: 4px 12px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    font-family: var(--sans);
  }
  .chip:hover { color: var(--text); border-color: var(--border-hi); }
  .chip.active { background: var(--accent-soft); border-color: #3b82f6; color: #dbeafe; }

  main {
    display: grid;
    grid-template-columns: 1fr 355px;
    gap: 18px;
  }
  @media (max-width: 980px) { main { grid-template-columns: 1fr; } }
  .stack { display: flex; flex-direction: column; gap: 16px; }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 13px;
    padding: 16px;
  }
  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
    flex-wrap: wrap;
  }
  .section-title {
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.02em;
    color: var(--text);
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .section-sub {
    font-size: 12px;
    color: var(--muted);
    font-weight: 500;
  }

  /* Detected live AI agents grid */
  .agent-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(275px, 1fr));
    gap: 10px;
  }
  .agent-tile {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--muted);
    border-radius: 10px;
    padding: 11px 13px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .agent-tile.working { border-color: rgba(34, 197, 94, 0.35); background: #162336; }
  .agent-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .agent-name-row {
    display: flex;
    align-items: center;
    gap: 7px;
    font-weight: 700;
    font-size: 13.5px;
  }
  .agent-folder {
    font-size: 12px;
    color: #93c5fd;
    background: rgba(59, 130, 246, 0.10);
    border: 1px solid rgba(59, 130, 246, 0.22);
    padding: 2px 8px;
    border-radius: 6px;
    width: fit-content;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .agent-child {
    font-family: var(--mono);
    font-size: 11.5px;
    color: #cbd5e1;
    background: #0b1120;
    border: 1px solid var(--border);
    padding: 4px 7px;
    border-radius: 6px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .agent-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 12px;
    color: var(--muted);
    flex-wrap: wrap;
  }
  .sub-group-label {
    margin: 13px 0 8px;
    font-size: 11.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
  }
  .desktop-strip {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .desktop-chip {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 6px 11px;
    font-size: 12.5px;
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  .desktop-chip .meta { color: var(--muted); font-family: var(--mono); font-size: 11.5px; }

  /* Protected caprun jobs */
  .job-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--ok);
    border-radius: 10px;
    padding: 12px 14px;
    margin-bottom: 9px;
    cursor: pointer;
    outline: none;
  }
  .job-card:last-child { margin-bottom: 0; }
  .job-card:hover, .job-card:focus-visible { background: var(--panel-3); border-color: var(--border-hi); }
  .job-card.selected { border-color: #60a5fa; background: #19263e; }
  .job-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .job-title {
    font-weight: 700;
    font-size: 14px;
    color: var(--text);
  }
  .job-cmd-raw {
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--muted);
    margin-top: 2px;
    word-break: break-all;
  }
  .job-head-right {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }
  .job-meta {
    margin-top: 7px;
    display: flex;
    gap: 12px;
    flex-wrap: wrap;
    font-size: 12.5px;
    color: var(--muted);
  }
  .mini-meter {
    margin-top: 7px;
    height: 6px;
    background: var(--free);
    border-radius: 999px;
    overflow: hidden;
    max-width: 340px;
  }
  .mini-meter-fill { height: 100%; background: var(--ok); transition: width 0.3s ease; }
  .mini-meter-fill.warn { background: var(--warn); }
  .mini-meter-fill.err { background: var(--err); }

  .pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 999px;
    letter-spacing: 0.02em;
    white-space: nowrap;
  }
  .pill-ok, .pill-running, .pill-launching { background: var(--ok-soft); color: #4ade80; }
  .pill-warn, .pill-queued, .pill-stopping { background: var(--warn-soft); color: #fbbf24; }
  .pill-err, .pill-failed, .pill-oom_killed, .pill-vram_killed, .pill-timed_out { background: var(--err-soft); color: #f87171; }
  .pill-muted, .pill-succeeded, .pill-canceled { background: rgba(148,163,184,0.14); color: #cbd5e1; }
  .pill-nocap { background: rgba(245, 158, 11, 0.12); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.25); }
  .pill-cap { background: rgba(34, 197, 94, 0.14); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.28); }

  .wait-box {
    margin-top: 7px;
    padding: 6px 10px;
    background: var(--warn-soft);
    border: 1px solid rgba(245,158,11,0.3);
    border-radius: 7px;
    color: #fcd34d;
    font-size: 12.5px;
  }
  .err-box {
    margin-top: 7px;
    padding: 6px 10px;
    background: var(--err-soft);
    border: 1px solid rgba(239,68,68,0.32);
    border-radius: 7px;
    color: #fca5a5;
    font-size: 12.5px;
  }
  .shield-box {
    margin-top: 7px;
    padding: 6px 10px;
    background: rgba(34, 197, 94, 0.10);
    border: 1px solid rgba(34, 197, 94, 0.30);
    border-radius: 7px;
    color: #86efac;
    font-size: 12.5px;
  }

  .job-drawer {
    margin-top: 10px;
    padding-top: 10px;
    border-top: 1px dashed var(--border);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .drawer-meta { font-size: 12px; color: var(--muted); font-family: var(--mono); }
  .log-box {
    background: #070b12;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    font-family: var(--mono);
    font-size: 12px;
    max-height: 230px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
    color: #cbd5e1;
    margin: 0;
  }

  /* Machine Health Bars */
  .machine-block {
    padding-bottom: 14px;
    margin-bottom: 14px;
    border-bottom: 1px solid var(--border);
  }
  .machine-block:last-child { padding-bottom: 0; margin-bottom: 0; border-bottom: none; }
  .target-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 10px;
    gap: 8px;
    flex-wrap: wrap;
  }
  .target-name { font-weight: 700; font-size: 14.5px; }
  .target-meta { font-size: 11.5px; color: var(--muted); font-family: var(--mono); }
  .bar-group { margin-bottom: 9px; }
  .bar-label {
    display: flex;
    justify-content: space-between;
    font-size: 12px;
    margin-bottom: 4px;
  }
  .bar-label .sub { color: var(--muted); font-family: var(--mono); font-size: 11.5px; }
  .bar-track {
    height: 13px;
    background: var(--free);
    border-radius: 6px;
    overflow: hidden;
    display: flex;
    border: 1px solid #1f2d45;
  }
  .bar-seg { height: 100%; transition: width 0.3s ease; min-width: 0; }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 9px;
    margin-top: 6px;
    font-size: 11.5px;
    color: var(--muted);
  }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .swatch { width: 9px; height: 9px; border-radius: 3px; display: inline-block; flex-shrink: 0; }

  /* Timeline events */
  .event-item {
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    margin-bottom: 8px;
    font-size: 12.5px;
  }
  .event-item:last-child { margin-bottom: 0; }
  .event-item.alert { border-color: rgba(239,68,68,0.45); background: rgba(239,68,68,0.09); }
  .event-item.good { border-color: rgba(34,197,94,0.32); }
  .event-ts { font-family: var(--mono); font-size: 11px; color: var(--muted); margin-bottom: 2px; }
  .empty { color: var(--muted); font-size: 13px; padding: 6px 0; }
  .setup-hint {
    margin-top: 10px;
    padding: 8px 11px;
    background: #0c1322;
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 12px;
    color: var(--muted);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
</style>
</head>
<body>
<header>
  <div class="brand-wrap">
    <div class="brand"><span class="brand-dot"></span><span>caprun</span></div>
    <span id="brandSub" class="brand-sub">AI Agent Task Manager &amp; Seatbelt</span>
  </div>
  <div id="headline" class="headline">Connecting...</div>
  <div class="header-actions">
    <button id="demoBtn" class="btn btn-primary hidden" type="button">Try 5s OOM Demo</button>
    <button id="langBtn" class="btn btn-ghost" type="button">한국어</button>
    <div class="live-pill">
      <span id="liveDot" class="dot"></span>
      <span id="liveText">Live</span>
    </div>
  </div>
</header>

<div id="toastBanner" class="toast toast-info hidden"></div>
<div id="errorBanner" class="toast toast-err hidden"></div>

<div class="shell">
  <section id="valueStrip" class="value-strip hidden">
    <div class="value-tile">
      <div id="vt1Head" class="value-tile-head"></div>
      <div id="vt1Body" class="value-tile-body"></div>
    </div>
    <div class="value-tile">
      <div id="vt2Head" class="value-tile-head"></div>
      <div id="vt2Body" class="value-tile-body"></div>
    </div>
    <div class="value-tile">
      <div id="vt3Head" class="value-tile-head"></div>
      <div id="vt3Body" class="value-tile-body"></div>
    </div>
  </section>

  <div id="filterBar" class="filter-bar hidden"></div>

  <main>
    <div class="stack">
      <section class="card" id="protectedSection">
        <div class="section-head">
          <div class="section-title">
            <span id="protectedTitle">Who Is Doing What Right Now</span>
            <span id="protectedBadge" class="pill pill-cap">0</span>
          </div>
          <span id="protectedSub" class="section-sub">Seatbelt Protected (RAM/CPU capped)</span>
        </div>
        <div id="protectedJobs"></div>
      </section>

      <section class="card" id="detectedSection">
        <div class="section-head">
          <div class="section-title">
            <span id="detectedTitle">Live AI Agents on Your Machines</span>
            <span id="detectedBadge" class="pill pill-muted">0</span>
          </div>
          <span id="detectedSub" class="section-sub">Auto-detected · Zero config</span>
        </div>
        <div id="detectedAgents"></div>
        <div id="setupHint" class="setup-hint">
          <span id="setupHintText"></span>
          <button id="copySetupBtn" class="btn btn-ghost" type="button"></button>
        </div>
      </section>

      <section class="card">
        <div class="section-head">
          <div class="section-title">
            <span id="recentTitle">Recent Protected Runs</span>
            <span id="recentBadge" class="pill pill-muted">0</span>
          </div>
          <span id="recentSub" class="section-sub">Click any card to inspect logs</span>
        </div>
        <div id="recentJobs"></div>
      </section>
    </div>

    <aside class="stack">
      <section class="card">
        <div class="section-head">
          <div class="section-title"><span id="machinesTitle">Machine Health</span></div>
          <span id="machinesSub" class="section-sub">CPU · RAM · GPU</span>
        </div>
        <div id="targetsContainer"></div>
      </section>

      <section class="card">
        <div class="section-head">
          <div class="section-title"><span id="eventsTitle">Protection Timeline</span></div>
        </div>
        <div id="eventsFeed"></div>
      </section>
    </aside>
  </main>
</div>

<script nonce="__CSP_NONCE__">
(function() {
  const SESSION_TOKEN = "__CAPRUN_TOKEN__";
  const READ_ONLY = "__CAPRUN_READONLY__" === "1";

  const I18N = {
    en: {
      brandSub: "AI Agent Task Manager & Seatbelt",
      demoBtn: "▶ Try 5s OOM Demo",
      demoRunning: "Running 5s demo...",
      langToggle: "한국어",
      live: "Live",
      reconnecting: "Reconnecting...",
      allMachines: "All Machines",
      vt1Head: "1. See every AI agent in 1 second",
      vt1Body: "Auto-detects Claude Code, Codex, Gemini, Cursor, Antigravity & Hermes — which folder, how much RAM/CPU, working or idle.",
      vt2Head: "2. Stop one runaway from freezing your PC",
      vt2Body: "Each protected job gets a real RAM/CPU cap. If one agent spikes memory, only that job stops — siblings stay untouched.",
      vt3Head: "3. Connect once, forget CLI flags",
      vt3Body: "Run `caprun setup` once in your terminal to wire Claude/Codex/Gemini automatically, or click the 5s Demo button above.",
      protectedTitle: "Who Is Doing What Right Now",
      protectedSub: "Protected by caprun seatbelt (RAM/CPU capped)",
      protectedEmpty: "No protected jobs running right now. Click 'Try 5s OOM Demo' above to watch caprun stop a runaway job live.",
      detectedTitle: "Live AI Agents on Your Machines",
      detectedSub: "Auto-detected without setup",
      detectedEmpty: "No running AI coding agents detected on monitored machines.",
      cliGroup: "Coding Agent Sessions",
      desktopGroup: "Desktop AI Apps (rolled up)",
      working: "Working",
      idle: "Idle",
      noCap: "No RAM Cap",
      capped: "Capped",
      procs: "procs",
      setupHint: "Tip: Put heavy agent runs under automatic RAM/CPU caps with one command: caprun setup",
      copySetup: "Copy `caprun setup`",
      copied: "Copied!",
      recentTitle: "Recent Protected Runs",
      recentSub: "Click any card to view output logs",
      recentEmpty: "No completed protected jobs yet.",
      machinesTitle: "Machine Health",
      eventsTitle: "Protection Timeline",
      eventsEmpty: "No protection events yet.",
      stopBtn: "Stop",
      stoppingBtn: "Stopping...",
      stopConfirm: "Stop this job now?",
      oomSaved: "Blocked runaway at RAM cap — sibling agents stayed safe",
      vramSaved: "Blocked runaway at VRAM cap — resident LLMs stayed safe",
      otherApps: "Other apps / Resident LLMs",
      free: "Free",
      stateLabels: {
        running: "Running",
        launching: "Starting",
        queued: "Queued",
        stopping: "Stopping",
        succeeded: "Done",
        failed: "Failed",
        oom_killed: "OOM Blocked",
        vram_killed: "VRAM Blocked",
        timed_out: "Timed Out",
        canceled: "Stopped"
      },
      headline: (agents, run, q) => {
        const parts = [];
        parts.push(agents + " AI agent" + (agents === 1 ? "" : "s") + " live");
        if (run > 0) parts.push(run + " protected running");
        if (q > 0) parts.push(q + " queued");
        if (run === 0 && q === 0) parts.push("seatbelt ready");
        return parts.join(" · ");
      },
      demoToast: (t) => "5s OOM Demo started on " + t + ": codex (64M cap, tries 150M) will be blocked while claude (128M) finishes safely!",
      loadingLogs: "Loading logs...",
      noLogs: "(no output yet)"
    },
    ko: {
      brandSub: "AI 에이전트 작업 관리자 · 폭주 안전벨트",
      demoBtn: "▶ 5초 OOM 방어 체험",
      demoRunning: "데모 실행 중...",
      langToggle: "EN",
      live: "실시간",
      reconnecting: "재연결 중...",
      allMachines: "전체 기기",
      vt1Head: "1. 지금 어떤 AI가 뭘 하는지 한눈에",
      vt1Body: "별도 설정 없이도 내 PC의 Claude·Codex·Gemini·Cursor·Antigravity가 어느 폴더에서 램·CPU를 얼마나 쓰는지 바로 보여줍니다.",
      vt2Head: "2. 한 놈이 폭주해도 내 PC와 다른 에이전트 보호",
      vt2Body: "안전벨트가 켜진 작업은 RAM/CPU 상한을 넘기면 그 작업만 즉시 차단되고, 같이 돌던 다른 에이전트는 끝까지 안전합니다.",
      vt3Head: "3. 한 번만 연결하면 명령어 신경 쓸 필요 없음",
      vt3Body: "터미널에서 `caprun setup` 한 번이면 자동 연결됩니다. 먼저 위 '5초 OOM 방어 체험' 버튼을 눌러 직접 확인해 보세요.",
      protectedTitle: "안전벨트 보호 작업 (실행 · 대기 중)",
      protectedSub: "RAM·CPU 상한이 실제로 적용되는 작업",
      protectedEmpty: "현재 보호 실행 중인 작업이 없습니다. 위 '▶ 5초 OOM 방어 체험'을 눌러 폭주 차단을 직접 확인해 보세요.",
      detectedTitle: "내 기기에서 실행 중인 AI 에이전트",
      detectedSub: "설정 없이 자동 감지됨",
      detectedEmpty: "모니터링 중인 기기에서 실행 중인 AI 에이전트가 감지되지 않았습니다.",
      cliGroup: "코딩 에이전트 세션",
      desktopGroup: "데스크톱 AI 앱 (하위 프로세스 합산)",
      working: "작업 중",
      idle: "대기 중",
      noCap: "제한 없음",
      capped: "안전벨트 ON",
      procs: "프로세스",
      setupHint: "팁: 터미널에서 `caprun setup` 한 번만 실행하면 무거운 테스트·빌드가 자동으로 RAM/CPU 제한을 받습니다.",
      copySetup: "`caprun setup` 복사",
      copied: "복사됨!",
      recentTitle: "최근 완료 · 차단 기록",
      recentSub: "카드를 클릭하면 출력 로그가 열립니다",
      recentEmpty: "아직 완료된 보호 작업이 없습니다.",
      machinesTitle: "기기 리소스 현황",
      eventsTitle: "보호 타임라인",
      eventsEmpty: "아직 기록된 이벤트가 없습니다.",
      stopBtn: "중지",
      stoppingBtn: "중지 중...",
      stopConfirm: "이 작업을 지금 중지할까요?",
      oomSaved: "메모리 폭주 차단됨 — 내 PC와 다른 에이전트 무영향",
      vramSaved: "GPU VRAM 폭주 차단됨 — 상주 LLM 무영향",
      otherApps: "기타 앱 / 상주 LLM",
      free: "여유",
      stateLabels: {
        running: "실행 중",
        launching: "시작 중",
        queued: "대기 중",
        stopping: "중지 중",
        succeeded: "완료",
        failed: "실패",
        oom_killed: "OOM 차단됨",
        vram_killed: "VRAM 차단됨",
        timed_out: "시간 초과",
        canceled: "중지됨"
      },
      headline: (agents, run, q) => {
        const parts = [];
        parts.push("AI 에이전트 " + agents + "개 감지");
        if (run > 0) parts.push("안전벨트 실행 " + run + "건");
        if (q > 0) parts.push("대기 " + q + "건");
        if (run === 0 && q === 0) parts.push("안전벨트 대기 중");
        return parts.join(" · ");
      },
      demoToast: (t) => t + "에서 5초 OOM 데모 시작: codex(64M 제한, 150M 시도)만 차단되고 claude(128M)는 안전하게 완주합니다!",
      loadingLogs: "로그 불러오는 중...",
      noLogs: "(출력 로그 없음)"
    }
  };

  let lang = (() => {
    try {
      const saved = localStorage.getItem("caprun_lang");
      if (saved === "ko" || saved === "en") return saved;
    } catch (_) {}
    return (navigator.language || "").toLowerCase().startsWith("ko") ? "ko" : "en";
  })();

  function t(key) { return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key; }

  const AGENT_COLORS = {
    claude: "#f97316",
    "claude-desktop": "#fb923c",
    codex: "#3b82f6",
    gemini: "#a855f7",
    antigravity: "#06b6d4",
    cursor: "#10b981",
    hermes: "#eab308",
    opencode: "#ec4899",
    aider: "#14b8a6",
    human: "#64748b"
  };

  function agentColor(name) {
    const key = String(name || "human").toLowerCase().split(/[@]/)[0];
    if (AGENT_COLORS[key]) return AGENT_COLORS[key];
    let h = 0;
    for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) % 360;
    return "hsl(" + h + ", 65%, 56%)";
  }

  function fmtBytes(n) {
    if (n == null || isNaN(n)) return "-";
    let v = Math.max(0, Number(n));
    const units = ["B", "K", "M", "G", "T"];
    for (const u of units) {
      if (v < 1024 || u === "T") return u === "B" ? Math.round(v) + "B" : v.toFixed(1) + u;
      v /= 1024;
    }
    return v.toFixed(1) + "T";
  }

  function fmtDur(sec) {
    if (sec == null || isNaN(sec)) return "-";
    const s = Math.max(0, Math.round(sec));
    if (s < 60) return s + "s";
    const m = Math.floor(s / 60), r = s % 60;
    if (m < 60) return m + "m " + r + "s";
    return Math.floor(m / 60) + "h " + (m % 60) + "m";
  }

  function fmtTime(ts) {
    if (!ts) return "";
    return new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
  }

  function stripAnsi(s) {
    return String(s || "").replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "");
  }

  function localizeEvent(msg) {
    const s = String(msg || "");
    if (lang !== "ko") return s;
    let m = s.match(/^(\S+)\s+job\s+([0-9a-f]+)\s+hit\s+(\S+)\s+(?:soft\s+)?(RAM|VRAM)\s+cap\s+and\s+stopped\s+—\s+(\d+)\s+other\s+job\(s\)\s+kept\s+running/i);
    if (m) return "🛡️ " + m[1] + " 작업(" + m[2] + ")이 " + m[3] + " " + m[4] + " 상한에 걸려 차단됨 — 다른 " + m[5] + "개 작업 무영향 유지";
    m = s.match(/^(\S+)\s+job\s+([0-9a-f]+)\s+finished\s+in\s+(\S+)\s+\(peak\s+(\S+)\)/i);
    if (m) return "✅ " + m[1] + " 작업(" + m[2] + ") 완료 (" + m[3] + ", 최대 RAM " + m[4] + ")";
    m = s.match(/^(\S+)\s+job\s+([0-9a-f]+)\s+failed\s+\(exit\s+(-?\d+)\)\s+in\s+(\S+)\s+\(peak\s+(\S+)\)/i);
    if (m) return "❌ " + m[1] + " 작업(" + m[2] + ") 실패 (exit " + m[3] + ", " + m[4] + ", 최대 RAM " + m[5] + ")";
    m = s.match(/^(\S+)\s+job\s+([0-9a-f]+)\s+canceled\s+by\s+(.+)$/i);
    if (m) return "⏹ " + m[1] + " 작업(" + m[2] + ") 중지됨 (" + m[3] + ")";
    m = s.match(/^(\S+)\s+job\s+([0-9a-f]+)\s+timed\s+out\s+after\s+(.+)$/i);
    if (m) return "⏱ " + m[1] + " 작업(" + m[2] + ") 시간 초과 (" + m[3] + ")";
    m = s.match(/^(\S+)\s+started\s+(.+?)\s+\(([^)]+)\)$/);
    if (m) return "▶ " + m[1] + " 시작 (" + m[3] + ")";
    return s;
  }

  function localizeWait(msg) {
    const s = String(msg || "");
    if (lang !== "ko") return s;
    let m = s.match(/^Waiting for GPU VRAM:\s*needs\s+(\S+),\s*max\s+(\S+)\s+free\s+\(([^)]+)\)/i);
    if (m) return "GPU VRAM 여유 대기 중: " + m[1] + " 필요, 현재 최대 " + m[2] + " 여유 (" + m[3].replace("external", "상주 앱") + ")";
    m = s.match(/^Waiting for RAM:\s*needs\s+(\S+),\s*(\S+)\s+available/i);
    if (m) return "RAM 여유 대기 중: " + m[1] + " 필요, 현재 " + m[2] + " 여유";
    m = s.match(/^Waiting for CPU:\s*(.+)$/i);
    if (m) return "CPU 여유 대기 중: " + m[1];
    m = s.match(/^Waiting for lock\s+(.+)$/i);
    if (m) return "공유 잠금 대기 중: " + m[1];
    return s;
  }

  function humanTaskLabel(job) {
    const cmd = String(job.command_display || "");
    const low = cmd.toLowerCase();
    const isKo = lang === "ko";
    if (job.preset === "demo") {
      if (low.includes("150")) return isKo ? "🛡️ 데모: 메모리 폭주 테스트 (64M 제한 → 150M 시도)" : "🛡️ Demo: Runaway memory test (150M in 64M cap)";
      return isKo ? "🛡️ 데모: 정상 에이전트 생존 테스트 (128M 제한)" : "🛡️ Demo: Healthy sibling agent (128M cap)";
    }
    if (low.includes("pytest") || low.includes("unittest")) return isKo ? "🧪 Python 테스트 실행" : "🧪 Running Python tests";
    if (low.includes("cargo test")) return isKo ? "🧪 Rust 테스트 실행" : "🧪 Running Rust tests";
    if (low.includes("cargo build") || low.includes("cargo check")) return isKo ? "🔨 Rust 빌드" : "🔨 Rust build";
    if (low.includes("vitest") || low.includes("jest") || low.includes("npm test")) return isKo ? "🧪 JS 테스트 실행" : "🧪 Running JS tests";
    if (low.includes("backtest") || low.includes("sweep")) return isKo ? "📈 백테스트 / 시뮬레이션" : "📈 Running backtest / sweep";
    if (low.includes("train")) return isKo ? "🧠 모델 학습" : "🧠 Model training";
    if (low.includes("make")) return isKo ? "🔨 Make 빌드" : "🔨 Make build";
    const first = cmd.split(/\s+/)[0] || "job";
    const base = first.replace(/\\/g, "/").split("/").pop();
    return (isKo ? "⚙️ 작업 실행 · " : "⚙️ Running · ") + base;
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = String(text);
    return node;
  }

  let latestPayload = null;
  let selectedTargetFilter = "ALL";
  let selectedKey = null;
  let logReqSeq = 0;
  let cachedLogs = { key: null, text: "", error: "" };

  const demoBtn = document.getElementById("demoBtn");
  const langBtn = document.getElementById("langBtn");
  const toastBanner = document.getElementById("toastBanner");
  const errorBanner = document.getElementById("errorBanner");

  function showToast(msg, isErr) {
    const box = isErr ? errorBanner : toastBanner;
    const other = isErr ? toastBanner : errorBanner;
    other.classList.add("hidden");
    box.textContent = msg;
    box.classList.remove("hidden");
    if (!isErr) {
      setTimeout(() => { if (box.textContent === msg) box.classList.add("hidden"); }, 7000);
    }
  }

  function applyStaticLabels() {
    document.documentElement.lang = lang;
    document.getElementById("brandSub").textContent = t("brandSub");
    demoBtn.textContent = t("demoBtn");
    if (!READ_ONLY && SESSION_TOKEN) demoBtn.classList.remove("hidden");
    langBtn.textContent = t("langToggle");
    document.getElementById("vt1Head").textContent = t("vt1Head");
    document.getElementById("vt1Body").textContent = t("vt1Body");
    document.getElementById("vt2Head").textContent = t("vt2Head");
    document.getElementById("vt2Body").textContent = t("vt2Body");
    document.getElementById("vt3Head").textContent = t("vt3Head");
    document.getElementById("vt3Body").textContent = t("vt3Body");
    document.getElementById("protectedTitle").textContent = t("protectedTitle");
    document.getElementById("protectedSub").textContent = t("protectedSub");
    document.getElementById("detectedTitle").textContent = t("detectedTitle");
    document.getElementById("detectedSub").textContent = t("detectedSub");
    document.getElementById("setupHintText").textContent = t("setupHint");
    document.getElementById("copySetupBtn").textContent = t("copySetup");
    document.getElementById("recentTitle").textContent = t("recentTitle");
    document.getElementById("recentSub").textContent = t("recentSub");
    document.getElementById("machinesTitle").textContent = t("machinesTitle");
    document.getElementById("eventsTitle").textContent = t("eventsTitle");
  }

  langBtn.addEventListener("click", () => {
    lang = (lang === "ko") ? "en" : "ko";
    try { localStorage.setItem("caprun_lang", lang); } catch (_) {}
    applyStaticLabels();
    if (latestPayload) renderAll(latestPayload);
  });

  document.getElementById("copySetupBtn").addEventListener("click", () => {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText("caprun setup").catch(() => {});
    }
    const b = document.getElementById("copySetupBtn");
    b.textContent = t("copied");
    setTimeout(() => { b.textContent = t("copySetup"); }, 1400);
  });

  demoBtn.addEventListener("click", async () => {
    if (READ_ONLY || !SESSION_TOKEN) return;
    const targets = Object.keys((latestPayload && latestPayload.targets) || {});
    const chosen = (selectedTargetFilter !== "ALL" && targets.includes(selectedTargetFilter))
      ? selectedTargetFilter
      : (targets[0] || "local");
    demoBtn.disabled = true;
    demoBtn.textContent = t("demoRunning");
    try {
      const r = await fetch("/api/action/demo", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Caprun-Token": SESSION_TOKEN },
        body: JSON.stringify({ target: chosen })
      });
      const data = await r.json();
      if (!r.ok || !data.ok) {
        showToast(data.error || "Demo failed", true);
      } else {
        showToast(t("demoToast")(chosen), false);
      }
    } catch (e) {
      showToast(String(e), true);
    } finally {
      setTimeout(() => {
        demoBtn.disabled = false;
        demoBtn.textContent = t("demoBtn");
      }, 1800);
    }
  });

  async function stopManagedJob(targetAlias, jobId, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    btn.disabled = true;
    btn.textContent = t("stoppingBtn");
    try {
      const r = await fetch("/api/action/cancel", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Caprun-Token": SESSION_TOKEN },
        body: JSON.stringify({ target: targetAlias, job_id: jobId })
      });
      const data = await r.json();
      if (!r.ok || !data.ok) {
        showToast(data.error || "Stop failed", true);
        btn.disabled = false;
        btn.textContent = t("stopBtn");
      }
    } catch (e) {
      showToast(String(e), true);
      btn.disabled = false;
      btn.textContent = t("stopBtn");
    }
  }

  async function fetchLogs(targetAlias, jobId) {
    const key = targetAlias + ":" + jobId;
    const seq = ++logReqSeq;
    try {
      const r = await fetch("/api/logs?target=" + encodeURIComponent(targetAlias) + "&job_id=" + encodeURIComponent(jobId));
      const data = await r.json();
      if (seq !== logReqSeq || selectedKey !== key) return;
      if (!data.ok) {
        cachedLogs = { key, text: "", error: data.error || "Failed to load logs" };
      } else {
        cachedLogs = { key, text: stripAnsi(data.text || ""), error: "" };
      }
      if (latestPayload) renderAll(latestPayload);
    } catch (e) {
      if (seq === logReqSeq && selectedKey === key) {
        cachedLogs = { key, text: "", error: String(e) };
        if (latestPayload) renderAll(latestPayload);
      }
    }
  }

  function renderStackedBar(label, subText, segments, total) {
    const grp = el("div", "bar-group");
    const lbl = el("div", "bar-label");
    lbl.appendChild(el("span", "", label));
    lbl.appendChild(el("span", "sub", subText));
    grp.appendChild(lbl);
    const track = el("div", "bar-track");
    const denom = Math.max(1, total);
    let usedPct = 0;
    for (const seg of segments) {
      if (!seg.value || seg.value <= 0) continue;
      let pct = (seg.value / denom) * 100;
      if (usedPct + pct > 100) pct = Math.max(0, 100 - usedPct);
      usedPct += pct;
      const sEl = el("div", "bar-seg");
      sEl.style.width = pct.toFixed(2) + "%";
      if (pct > 0 && pct < 1.2) sEl.style.minWidth = "3px";
      sEl.style.background = seg.color;
      sEl.title = seg.label + ": " + seg.display;
      track.appendChild(sEl);
    }
    grp.appendChild(track);
    return grp;
  }

  function renderJobCard(job, targetAlias, nowTs) {
    const key = targetAlias + ":" + job.job_id;
    const isSel = selectedKey === key;
    const isActive = ["running", "launching", "queued", "stopping"].includes(job.state);
    const card = el("div", "job-card" + (isSel ? " selected" : ""));
    card.style.borderLeftColor = agentColor(job.agent_name);
    card.tabIndex = 0;

    card.addEventListener("click", (ev) => {
      if (ev.target && ev.target.closest("button")) return;
      selectedKey = isSel ? null : key;
      if (selectedKey) {
        cachedLogs = { key: selectedKey, text: t("loadingLogs"), error: "" };
        fetchLogs(targetAlias, job.job_id);
      }
      if (latestPayload) renderAll(latestPayload);
    });

    const head = el("div", "job-head");
    const titleWrap = el("div");
    titleWrap.appendChild(el("div", "job-title", humanTaskLabel(job)));
    const ctxBits = [job.agent_id || job.agent_name, targetAlias];
    if (job.project_name) ctxBits.push("📁 " + job.project_name + (job.git_branch ? " (" + job.git_branch + ")" : ""));
    titleWrap.appendChild(el("div", "job-cmd-raw", ctxBits.join(" · ") + " — " + job.command_display));
    head.appendChild(titleWrap);

    const right = el("div", "job-head-right");
    const stLbl = (t("stateLabels") && t("stateLabels")[job.state]) || job.state;
    right.appendChild(el("span", "pill pill-" + job.state, stLbl));
    if (isActive && !READ_ONLY && SESSION_TOKEN) {
      const stopBtn = el("button", "btn btn-danger", t("stopBtn"));
      stopBtn.type = "button";
      stopBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        stopManagedJob(targetAlias, job.job_id, stopBtn);
      });
      right.appendChild(stopBtn);
    }
    head.appendChild(right);
    card.appendChild(head);

    const dur = job.started_at ? ((job.finished_at || nowTs) - job.started_at) : 0;
    const meta = el("div", "job-meta");
    meta.appendChild(el("span", "", "CPU " + job.req_cpu + "c"));
    const memCur = isActive ? job.cur_mem_bytes : job.peak_mem_bytes;
    meta.appendChild(el("span", "", "RAM " + fmtBytes(memCur) + " / " + fmtBytes(job.req_mem_bytes)));
    if (job.req_gpu_count > 0 || job.req_gpu_mem_bytes > 0) {
      meta.appendChild(el("span", "", "GPU " + (job.assigned_gpus && job.assigned_gpus.length ? "#" + job.assigned_gpus.join(",") : job.req_gpu_count) + " (" + fmtBytes(job.req_gpu_mem_bytes) + ")"));
    }
    meta.appendChild(el("span", "", "⏱ " + fmtDur(dur)));
    if (job.exit_code != null && !isActive) {
      meta.appendChild(el("span", "", "exit " + job.exit_code));
    }
    card.appendChild(meta);

    if (isActive && job.req_mem_bytes > 0) {
      const pct = Math.min(100, Math.round((Math.max(0, job.cur_mem_bytes || 0) / job.req_mem_bytes) * 100));
      const meter = el("div", "mini-meter");
      const fill = el("div", "mini-meter-fill" + (pct >= 85 ? " err" : pct >= 65 ? " warn" : ""));
      fill.style.width = Math.max(3, pct) + "%";
      meter.appendChild(fill);
      card.appendChild(meter);
    }

    if (job.wait_reason) {
      card.appendChild(el("div", "wait-box", "⏳ " + localizeWait(job.wait_reason)));
    }
    if (job.state === "oom_killed") {
      card.appendChild(el("div", "shield-box", "🛡️ " + t("oomSaved") + (job.retry_hint ? " · " + job.retry_hint : "")));
    } else if (job.state === "vram_killed") {
      card.appendChild(el("div", "shield-box", "🛡️ " + t("vramSaved") + (job.retry_hint ? " · " + job.retry_hint : "")));
    } else if (job.error_detail) {
      card.appendChild(el("div", "err-box", job.error_detail + (job.retry_hint ? " — " + job.retry_hint : "")));
    }

    if (isSel) {
      const dr = el("div", "job-drawer");
      dr.appendChild(el("div", "drawer-meta", "job=" + job.job_id + " · launcher=" + (job.launcher || "-") + (job.slot_id != null ? " · slot=" + job.slot_id : "")));
      if (cachedLogs.key === key && cachedLogs.error) {
        dr.appendChild(el("div", "err-box", cachedLogs.error));
      } else {
        const pre = el("pre", "log-box", (cachedLogs.key === key && cachedLogs.text) ? cachedLogs.text : t("noLogs"));
        dr.appendChild(pre);
      }
      card.appendChild(dr);
    }
    return card;
  }

  function renderDetectedAgents(entries) {
    const box = document.getElementById("detectedAgents");
    box.replaceChildren();
    document.getElementById("detectedBadge").textContent = String(entries.length);
    if (!entries.length) {
      box.appendChild(el("div", "empty", t("detectedEmpty")));
      return;
    }
    const cliItems = entries.filter(x => x.agent.kind === "cli");
    const deskItems = entries.filter(x => x.agent.kind !== "cli");

    if (cliItems.length) {
      box.appendChild(el("div", "sub-group-label", t("cliGroup") + " (" + cliItems.length + ")"));
      const grid = el("div", "agent-grid");
      for (const item of cliItems) {
        const a = item.agent;
        const tile = el("div", "agent-tile" + (a.activity === "working" ? " working" : ""));
        tile.style.borderLeftColor = agentColor(a.agent_name);

        const top = el("div", "agent-top");
        const nameRow = el("div", "agent-name-row");
        const sw = el("span", "swatch");
        sw.style.background = agentColor(a.agent_name);
        nameRow.appendChild(sw);
        nameRow.appendChild(el("span", "", a.display_name || a.agent_name));
        top.appendChild(nameRow);

        const pills = el("div", "job-head-right");
        pills.appendChild(el("span", "pill " + (a.activity === "working" ? "pill-ok" : "pill-muted"), a.activity === "working" ? t("working") : t("idle")));
        pills.appendChild(el("span", "pill pill-nocap", "⚠️ " + t("noCap")));
        top.appendChild(pills);
        tile.appendChild(top);

        if (a.project_name) {
          tile.appendChild(el("div", "agent-folder", "📁 " + a.project_name));
        }
        if (a.active_child) {
          tile.appendChild(el("div", "agent-child", "↳ " + a.active_child));
        }

        const foot = el("div", "agent-foot");
        foot.appendChild(el("span", "", "RAM " + fmtBytes(a.rss_bytes) + " · CPU " + Number(a.cpu_pct || 0).toFixed(1) + "%"));
        foot.appendChild(el("span", "", item.target + " · PID " + a.pid + " · " + a.proc_count + " " + t("procs")));
        tile.appendChild(foot);
        grid.appendChild(tile);
      }
      box.appendChild(grid);
    }

    if (deskItems.length) {
      box.appendChild(el("div", "sub-group-label", t("desktopGroup") + " (" + deskItems.length + ")"));
      const strip = el("div", "desktop-strip");
      for (const item of deskItems) {
        const a = item.agent;
        const ch = el("div", "desktop-chip");
        const sw = el("span", "swatch");
        sw.style.background = agentColor(a.agent_name);
        ch.appendChild(sw);
        ch.appendChild(el("strong", "", a.display_name || a.agent_name));
        ch.appendChild(el("span", "meta", fmtBytes(a.rss_bytes) + " · " + Number(a.cpu_pct || 0).toFixed(0) + "% · " + a.proc_count + "p"));
        if (a.activity === "working") {
          ch.appendChild(el("span", "pill pill-ok", t("working")));
        }
        strip.appendChild(ch);
      }
      box.appendChild(strip);
    }
  }

  function renderMachines(targetMap) {
    const box = document.getElementById("targetsContainer");
    box.replaceChildren();
    for (const [alias, snap] of Object.entries(targetMap)) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      const blk = el("div", "machine-block");
      const h = snap.host || {};
      const hdr = el("div", "target-header");
      hdr.appendChild(el("span", "target-name", alias + (h.hostname ? " (" + h.hostname + ")" : "")));
      const enf = h.enforcement || (snap.connecting ? "connecting" : "offline");
      const isHard = enf.includes("hard");
      hdr.appendChild(el("span", "pill " + (isHard ? "pill-cap" : "pill-muted"), (isHard ? "🔒 " : "⚡ ") + enf));
      blk.appendChild(hdr);

      if (!snap.ok && snap.error) {
        blk.appendChild(el("div", "err-box", snap.error));
        box.appendChild(blk);
        continue;
      }
      if (!h.hostname) {
        blk.appendChild(el("div", "empty", t("reconnecting")));
        box.appendChild(blk);
        continue;
      }

      // CPU bar (includes BOTH caprun protected jobs AND live detected AI agents!)
      const cpuMap = h.live_cpu_by_agent || h.cpu_by_agent || {};
      const cpuSegs = [];
      let cpuUsed = 0;
      const cpuEntries = Object.entries(cpuMap).sort((a, b) => Number(b[1]) - Number(a[1]));
      for (const [ag, v] of cpuEntries) {
        const fv = Number(v) || 0;
        if (fv <= 0) continue;
        cpuUsed += fv;
        cpuSegs.push({
          label: ag,
          value: fv,
          display: fv.toFixed(2) + "c (" + Math.round(fv * 100) + "%)",
          color: agentColor(ag)
        });
      }
      const cpuUsedTxt = cpuUsed >= 10 ? cpuUsed.toFixed(1) : (cpuUsed > 0 ? cpuUsed.toFixed(2) : "0");
      const cpuPctTxt = cpuUsed > 0 ? " (" + Math.round(cpuUsed * 100) + "%)" : "";
      blk.appendChild(renderStackedBar("CPU", cpuUsedTxt + " / " + (h.cpu_budget || h.cpu_total) + " cores" + cpuPctTxt, cpuSegs, h.cpu_total || 1));

      // RAM bar (includes BOTH caprun protected jobs AND live detected AI agents!)
      const ramMap = h.live_ram_by_agent_bytes || h.ram_by_agent_bytes || {};
      const ramExt = (h.live_ram_external_bytes != null) ? h.live_ram_external_bytes : h.ram_external_bytes;
      const ramSegs = [];
      const ramEntries = Object.entries(ramMap).sort((a, b) => Number(b[1]) - Number(a[1]));
      for (const [ag, v] of ramEntries) {
        const iv = Number(v) || 0;
        if (iv <= 0) continue;
        ramSegs.push({ label: ag, value: iv, display: fmtBytes(iv), color: agentColor(ag) });
      }
      if (ramExt > 0) {
        ramSegs.push({ label: t("otherApps"), value: ramExt, display: fmtBytes(ramExt), color: "var(--ext)" });
      }
      blk.appendChild(renderStackedBar(
        "RAM",
        fmtBytes(h.ram_available_bytes) + " " + t("free") + " / " + fmtBytes(h.ram_total_bytes),
        ramSegs,
        h.ram_total_bytes || 1
      ));

      // GPU bars (compact single-line name)
      for (const g of (h.gpus || [])) {
        const gSegs = [];
        for (const [ag, v] of Object.entries(g.by_agent_bytes || {})) {
          gSegs.push({ label: ag, value: v, display: fmtBytes(v), color: agentColor(ag) });
        }
        if (g.external_bytes > 0) {
          gSegs.push({ label: t("otherApps"), value: g.external_bytes, display: fmtBytes(g.external_bytes), color: "var(--ext)" });
        }
        const shortGpu = String(g.name || "GPU").replace(/^NVIDIA\s+GeForce\s+/i, "").replace(/^NVIDIA\s+/i, "");
        blk.appendChild(renderStackedBar(
          "GPU " + g.index + " · " + shortGpu,
          fmtBytes(g.free_bytes) + " " + t("free") + " / " + fmtBytes(g.total_bytes),
          gSegs,
          g.total_bytes || 1
        ));
      }

      const leg = el("div", "legend");
      for (const [ag, v] of ramEntries.slice(0, 5)) {
        const iv = Number(v) || 0;
        if (iv <= 0) continue;
        const item = el("span", "legend-item");
        const sw = el("span", "swatch"); sw.style.background = agentColor(ag);
        item.appendChild(sw);
        item.appendChild(document.createTextNode(ag + " " + fmtBytes(iv)));
        leg.appendChild(item);
      }
      const extItem = el("span", "legend-item");
      const swExt = el("span", "swatch"); swExt.style.background = "var(--ext)";
      extItem.appendChild(swExt); extItem.appendChild(document.createTextNode(t("otherApps")));
      leg.appendChild(extItem);
      const freeItem = el("span", "legend-item");
      const swFr = el("span", "swatch"); swFr.style.background = "var(--free)"; swFr.style.border = "1px solid #334155";
      freeItem.appendChild(swFr); freeItem.appendChild(document.createTextNode(t("free")));
      leg.appendChild(freeItem);
      blk.appendChild(leg);
      box.appendChild(blk);
    }
  }

  function renderFilterBar(targetMap) {
    const bar = document.getElementById("filterBar");
    const names = Object.keys(targetMap);
    if (names.length <= 1) {
      bar.classList.add("hidden");
      return;
    }
    bar.classList.remove("hidden");
    bar.replaceChildren();
    const makeChip = (id, label) => {
      const c = el("button", "chip" + (selectedTargetFilter === id ? " active" : ""), label);
      c.type = "button";
      c.addEventListener("click", () => {
        selectedTargetFilter = id;
        if (latestPayload) renderAll(latestPayload);
      });
      return c;
    };
    bar.appendChild(makeChip("ALL", t("allMachines") + " (" + names.length + ")"));
    for (const alias of names) {
      const h = (targetMap[alias] && targetMap[alias].host) || {};
      bar.appendChild(makeChip(alias, alias + (h.os ? " · " + h.os : "")));
    }
  }

  function renderAll(payload) {
    latestPayload = payload;
    const targetMap = payload.targets || {};
    const nowTs = payload.ts || (Date.now() / 1000);
    renderFilterBar(targetMap);

    const activeJobs = [];
    const recentJobs = [];
    const detectedEntries = [];
    const allEvents = [];
    let runningCnt = 0;
    let queuedCnt = 0;

    for (const [alias, snap] of Object.entries(targetMap)) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      for (const j of (snap.running || [])) { runningCnt++; activeJobs.push({ target: alias, job: j }); }
      for (const j of (snap.queued || [])) { queuedCnt++; activeJobs.push({ target: alias, job: j }); }
      for (const j of (snap.recent || [])) { recentJobs.push({ target: alias, job: j }); }
      for (const a of (snap.detected_agents || [])) { detectedEntries.push({ target: alias, agent: a }); }
      for (const ev of (snap.events || [])) { allEvents.push({ target: alias, ev }); }
    }

    document.getElementById("headline").textContent = t("headline")(detectedEntries.length, runningCnt, queuedCnt);

    // Show clean 3-tile value explainer when user hasn't run any protected jobs yet
    const strip = document.getElementById("valueStrip");
    if (activeJobs.length === 0 && recentJobs.length === 0) {
      strip.classList.remove("hidden");
    } else {
      strip.classList.add("hidden");
    }

    // 1. Protected active/queued jobs
    const protBox = document.getElementById("protectedJobs");
    protBox.replaceChildren();
    document.getElementById("protectedBadge").textContent = String(activeJobs.length);
    if (!activeJobs.length) {
      protBox.appendChild(el("div", "empty", t("protectedEmpty")));
    } else {
      for (const item of activeJobs) {
        protBox.appendChild(renderJobCard(item.job, item.target, nowTs));
      }
    }

    // 2. Detected live AI agents
    renderDetectedAgents(detectedEntries);

    // 3. Recent protected jobs
    recentJobs.sort((a, b) => (b.job.finished_at || 0) - (a.job.finished_at || 0));
    const recBox = document.getElementById("recentJobs");
    recBox.replaceChildren();
    document.getElementById("recentBadge").textContent = String(recentJobs.length);
    if (!recentJobs.length) {
      recBox.appendChild(el("div", "empty", t("recentEmpty")));
    } else {
      for (const item of recentJobs.slice(0, 12)) {
        recBox.appendChild(renderJobCard(item.job, item.target, nowTs));
      }
    }

    // 4. Machines & timeline
    renderMachines(targetMap);

    allEvents.sort((a, b) => (b.ev.ts || 0) - (a.ev.ts || 0));
    const evBox = document.getElementById("eventsFeed");
    evBox.replaceChildren();
    if (!allEvents.length) {
      evBox.appendChild(el("div", "empty", t("eventsEmpty")));
    } else {
      for (const item of allEvents.slice(0, 20)) {
        const k = item.ev.kind || "";
        const isAlert = ["oom_killed", "vram_killed", "timed_out", "failed"].includes(k);
        const isGood = k === "succeeded";
        const row = el("div", "event-item" + (isAlert ? " alert" : isGood ? " good" : ""));
        row.appendChild(el("div", "event-ts", fmtTime(item.ev.ts) + " · " + item.target));
        row.appendChild(el("div", "", localizeEvent(item.ev.message)));
        evBox.appendChild(row);
      }
    }
  }

  function setConnState(state) {
    const dot = document.getElementById("liveDot");
    const txt = document.getElementById("liveText");
    dot.className = "dot" + (state === "live" ? "" : state === "stale" ? " stale" : " offline");
    txt.textContent = state === "live" ? t("live") : t("reconnecting");
    document.body.classList.toggle("disconnected", state !== "live");
  }

  applyStaticLabels();

  // Initial snapshot + SSE live updates + periodic refresh of selected log drawer
  fetch("/api/snapshot").then(r => r.json()).then(d => { setConnState("live"); renderAll(d); }).catch(() => {});

  let es = null;
  function connectSSE() {
    es = new EventSource("/api/events");
    es.onopen = () => { setConnState("live"); errorBanner.classList.add("hidden"); };
    es.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        setConnState("live");
        renderAll(data);
      } catch (_) {}
    };
    es.onerror = () => {
      setConnState("offline");
    };
  }
  connectSSE();

  setInterval(() => {
    if (selectedKey) {
      const [alias, jid] = selectedKey.split(":", 2);
      if (alias && jid) fetchLogs(alias, jid);
    }
  }, 2000);
})();
</script>
</body>
</html>
"""
