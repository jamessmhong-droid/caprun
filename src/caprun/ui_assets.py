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
- Persistent toolbar controls, scroll/selection preservation, and textContent-only dynamic rendering (XSS-safe, nonce CSP).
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
    --bg: #070b12;
    --panel: #0e1421;
    --panel-2: #141c2d;
    --panel-3: #1b253b;
    --border: rgba(148, 163, 184, 0.14);
    --border-hi: rgba(148, 163, 184, 0.28);
    --text: #f1f5f9;
    --muted: #8b9db8;
    --ok: #22c55e;
    --ok-soft: rgba(34, 197, 94, 0.13);
    --warn: #f59e0b;
    --warn-soft: rgba(245, 158, 11, 0.13);
    --err: #ef4444;
    --err-soft: rgba(239, 68, 68, 0.14);
    --accent: #6366f1;
    --accent-soft: rgba(99, 102, 241, 0.16);
    --ext: #475569;
    --free: #172133;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: "Inter", -apple-system, BlinkMacSystemFont, "Apple SD Gothic Neo", "Pretendard", "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background:
      radial-gradient(900px 460px at 10% -8%, rgba(99, 102, 241, 0.12), transparent 58%),
      radial-gradient(760px 420px at 90% -10%, rgba(56, 189, 248, 0.08), transparent 55%),
      var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 13.5px;
    line-height: 1.5;
    font-variant-numeric: tabular-nums;
    -webkit-font-smoothing: antialiased;
  }
  body.disconnected main { opacity: 0.68; }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 11px 24px;
    background: rgba(10, 15, 25, 0.84);
    backdrop-filter: blur(14px);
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
    gap: 11px;
  }
  .brand {
    font-weight: 800;
    font-size: 17px;
    letter-spacing: -0.035em;
    display: flex;
    align-items: center;
    gap: 9px;
  }
  .brand-dot {
    width: 22px;
    height: 22px;
    border-radius: 6px;
    background: linear-gradient(135deg, #38bdf8 0%, #6366f1 100%);
    box-shadow: 0 2px 10px rgba(99, 102, 241, 0.38), inset 0 1px 0 rgba(255, 255, 255, 0.28);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    color: #fff;
  }
  .brand-sub {
    font-size: 12px;
    color: var(--muted);
    border-left: 1px solid var(--border);
    padding-left: 11px;
    font-weight: 500;
  }
  .headline {
    display: none;
  }
  .header-actions {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }
  .btn {
    border: 1px solid var(--border-hi);
    background: var(--panel-2);
    color: var(--text);
    border-radius: 8px;
    padding: 6px 11px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    font-family: var(--sans);
    transition: background 0.15s, border-color 0.15s, transform 0.08s;
  }
  .btn:hover { background: var(--panel-3); border-color: rgba(148, 163, 184, 0.42); }
  .btn:active { transform: translateY(1px); }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn-primary {
    background: linear-gradient(135deg, #4f46e5, #2563eb);
    border-color: rgba(129, 140, 248, 0.55);
    color: #fff;
    box-shadow: 0 2px 12px rgba(79, 70, 229, 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.18);
  }
  .btn-primary:hover { background: linear-gradient(135deg, #6366f1, #3b82f6); border-color: #818cf8; }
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

  /* Top 4-card KPI summary strip */
  .kpi-strip {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    margin-bottom: 16px;
  }
  @media (max-width: 900px) { .kpi-strip { grid-template-columns: repeat(2, 1fr); } }
  .kpi-card {
    background: linear-gradient(180deg, rgba(20, 28, 45, 0.92), rgba(14, 20, 33, 0.96));
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 12px 15px;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04), 0 4px 16px rgba(0, 0, 0, 0.18);
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .kpi-label {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .kpi-val {
    font-size: 20px;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: var(--text);
    line-height: 1.25;
  }
  .kpi-val.ok { color: #4ade80; }
  .kpi-val.err { color: #f87171; }
  .kpi-val.accent { color: #93c5fd; }
  .kpi-sub {
    font-size: 11.5px;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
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
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.035), 0 6px 24px rgba(0, 0, 0, 0.22);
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
    grid-template-columns: repeat(auto-fill, minmax(330px, 1fr));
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
    gap: 6px;
    flex-wrap: nowrap;
  }
  .agent-name-row {
    display: flex;
    align-items: center;
    gap: 6px;
    font-weight: 700;
    font-size: 13.5px;
    white-space: nowrap;
    flex-shrink: 0;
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
    flex-wrap: nowrap;
  }
  .job-title-wrap {
    min-width: 0;
    flex: 1;
  }
  .job-title {
    font-weight: 700;
    font-size: 13.5px;
    color: var(--text);
  }
  .job-cmd-raw {
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--muted);
    margin-top: 2px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 100%;
  }
  .drawer-cmd {
    font-family: var(--mono);
    font-size: 11px;
    color: #93c5fd;
    background: #080d18;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 8px;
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
  .pill-err, .pill-failed, .pill-oom_killed, .pill-vram_killed, .pill-timed_out, .pill-loop_stopped { background: var(--err-soft); color: #f87171; }
  .pill-cost { background: rgba(99, 102, 241, 0.14); color: #a5b4fc; border: 1px solid rgba(129, 140, 248, 0.28); font-family: var(--mono); }
  .guard-metrics {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
    margin-bottom: 10px;
  }
  @media (max-width: 720px) { .guard-metrics { grid-template-columns: 1fr; } }
  .guard-metric {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 8px 11px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .guard-metric-lbl { font-size: 10.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; font-weight: 700; }
  .guard-metric-val { font-size: 16px; font-weight: 800; font-family: var(--mono); color: var(--text); }
  .guard-metric-val.warn { color: #fbbf24; }
  .guard-metric-val.err { color: #f87171; }
  .guard-metric-val.ok { color: #4ade80; }
  .guard-metric-sub { font-size: 11px; color: var(--muted); }
  .guard-session {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 3px solid #6366f1;
    border-radius: 8px;
    padding: 8px 11px;
    margin-bottom: 7px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12px;
  }
  .guard-session:last-child { margin-bottom: 0; }
  .guard-session.risk { border-color: rgba(239, 68, 68, 0.45); border-left-color: #ef4444; background: rgba(239, 68, 68, 0.08); }
  .guard-session-main { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
  .guard-session-top { font-weight: 700; color: var(--text); display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .guard-session-sub { font-family: var(--mono); font-size: 11px; color: var(--muted); }
  .pill-muted, .pill-succeeded, .pill-canceled { background: rgba(148,163,184,0.14); color: #cbd5e1; }
  .pill-nocap { background: rgba(148, 163, 184, 0.10); color: #7d90ad; border: 1px solid rgba(148, 163, 184, 0.18); font-weight: 600; }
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
  /* Direct Control Bars & Local LLM Cards */
  .agent-controls {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    padding-top: 4px;
    border-top: 1px dashed rgba(36, 50, 74, 0.7);
  }
  .btn-xs {
    padding: 3px 8px;
    font-size: 11.5px;
    border-radius: 6px;
  }
  .btn-ok {
    background: var(--ok-soft);
    border-color: rgba(34, 197, 94, 0.45);
    color: #4ade80;
  }
  .btn-ok:hover { background: rgba(34, 197, 94, 0.24); color: #fff; }
  .btn-warn {
    background: var(--warn-soft);
    border-color: rgba(245, 158, 11, 0.45);
    color: #fcd34d;
  }
  .btn-warn:hover { background: rgba(245, 158, 11, 0.25); color: #fff; }
  .machine-ctrl-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin: 0 0 9px;
  }
  .budget-box {
    background: #0b1120;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 9px 10px;
    margin-bottom: 10px;
    display: flex;
    flex-direction: column;
    gap: 7px;
    font-size: 12px;
    color: var(--muted);
  }
  .budget-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .budget-field {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
  }
  .budget-input {
    width: 62px;
    background: var(--panel-2);
    border: 1px solid var(--border-hi);
    border-radius: 6px;
    color: var(--text);
    padding: 3px 6px;
    font-family: var(--mono);
    font-size: 12px;
  }
  .llm-item {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid #6366f1;
    border-radius: 9px;
    padding: 9px 11px;
    margin-bottom: 8px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .llm-item:last-child { margin-bottom: 0; }
  .llm-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-weight: 700;
    font-size: 13px;
  }
  .llm-model {
    font-family: var(--mono);
    font-size: 11.5px;
    color: #c7d2fe;
    word-break: break-all;
  }
  .llm-meta {
    font-size: 11.5px;
    color: var(--muted);
    display: flex;
    justify-content: space-between;
    gap: 6px;
    flex-wrap: wrap;
  }
  .agent-tile.paused {
    border-color: rgba(245, 158, 11, 0.55);
    background: rgba(245, 158, 11, 0.06);
  }
  .agent-tile.stale-idle {
    border-color: rgba(245, 158, 11, 0.32);
  }
  .uptime-stale { color: #fcd34d; font-weight: 600; }
  .agent-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 10px;
    padding-bottom: 9px;
    border-bottom: 1px solid rgba(36, 50, 74, 0.7);
  }
  .toolbar-group {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .chip-sm {
    padding: 3px 9px;
    font-size: 11.5px;
  }
  .sort-select {
    background: var(--panel-2);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 7px;
    padding: 3px 8px;
    font-size: 12px;
    font-family: var(--sans);
  }
  .doctor-box {
    background: #0b1120;
    border: 1px solid var(--border-hi);
    border-radius: 9px;
    padding: 10px 12px;
    margin-bottom: 11px;
    font-size: 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .doctor-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-weight: 700;
  }
  .doctor-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 5px 10px;
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--muted);
  }
  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(4, 8, 16, 0.74);
    backdrop-filter: blur(4px);
    z-index: 60;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
  }
  .modal-dialog {
    width: 100%;
    max-width: 680px;
    max-height: 88vh;
    background: var(--panel);
    border: 1px solid var(--border-hi);
    border-radius: 14px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 14px 18px;
    border-bottom: 1px solid var(--border);
    background: var(--panel-2);
  }
  .modal-title {
    font-size: 15px;
    font-weight: 700;
  }
  .modal-tabs {
    display: flex;
    gap: 6px;
    padding: 10px 18px;
    border-bottom: 1px solid var(--border);
    background: rgba(17, 24, 39, 0.7);
    flex-wrap: wrap;
  }
  .modal-body {
    padding: 16px 18px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 13px;
  }
  .modal-feedback {
    margin: 10px 18px 0;
  }
  .setup-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .setup-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .code-line {
    font-family: var(--mono);
    font-size: 12px;
    background: #070b12;
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 7px 10px;
    color: #93c5fd;
    word-break: break-all;
    white-space: pre-wrap;
    margin: 0;
  }
  .form-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .text-input {
    background: #0b1120;
    border: 1px solid var(--border-hi);
    border-radius: 7px;
    color: var(--text);
    padding: 6px 9px;
    font-family: var(--mono);
    font-size: 12.5px;
    flex: 1 1 150px;
    min-width: 120px;
  }
  .setup-card > .text-input {
    flex: 0 0 auto;
    width: 100%;
  }
  .dir-browser {
    background: #070b12;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 9px 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .dir-list {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    max-height: 150px;
    overflow-y: auto;
  }
  .chip-x {
    margin-left: 4px;
    opacity: 0.7;
    cursor: pointer;
  }
  .chip-x:hover { opacity: 1; color: #f87171; }
  .select-input {
    background: #0b1120;
    border: 1px solid var(--border-hi);
    border-radius: 7px;
    color: var(--text);
    padding: 6px 9px;
    font-family: var(--sans);
    font-size: 12.5px;
  }
  .field-label {
    font-size: 12px;
    color: var(--muted);
    font-weight: 600;
    min-width: 78px;
  }
  /* Security Shield & Pre-Flight Repo Scanner */
  .shield-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 10px;
    padding-bottom: 9px;
    border-bottom: 1px solid rgba(36, 50, 74, 0.7);
  }
  .sec-item {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--ok);
    border-radius: 9px;
    padding: 9px 12px;
    margin-bottom: 8px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 12.5px;
  }
  .sec-item:last-child { margin-bottom: 0; }
  .sec-item.blocked { border-left-color: #22c55e; }
  .sec-item.alert { border-left-color: #ef4444; background: rgba(239, 68, 68, 0.08); border-color: rgba(239, 68, 68, 0.35); }
  .sec-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .sec-who { font-weight: 700; color: var(--text); }
  .sec-target {
    font-family: var(--mono);
    font-size: 11.5px;
    color: #fca5a5;
    background: #070b12;
    border: 1px solid rgba(239, 68, 68, 0.25);
    border-radius: 6px;
    padding: 3px 7px;
    word-break: break-all;
  }
  .sec-cmd {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .scan-box {
    background: #0b1120;
    border: 1px solid var(--border-hi);
    border-radius: 10px;
    padding: 11px 13px;
    margin-bottom: 11px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  .scan-finding {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 7px 10px;
    font-size: 12px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .scan-finding.high { border-left: 3px solid var(--err); }
  .scan-finding.medium { border-left: 3px solid var(--warn); }
  .scan-finding.low { border-left: 3px solid var(--accent); }
</style>
</head>
<body>
<header>
  <div class="brand-wrap">
    <div class="brand"><span class="brand-dot">🛡</span><span>caprun</span></div>
    <span id="brandSub" class="brand-sub">AI Agent Control Tower &amp; Security Shield</span>
  </div>
  <div id="headline" class="headline">Connecting...</div>
  <div class="header-actions">
    <button id="launchBtn" class="btn btn-primary hidden" type="button">+ New Agent</button>
    <button id="demoBtn" class="btn btn-ghost hidden" type="button">▶ 5s OOM Demo</button>
    <button id="notifyBtn" class="btn btn-ghost" type="button">🔔 Alerts</button>
    <button id="setupBtn" class="btn btn-ghost" type="button">⚙️ Setup</button>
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
  <section id="kpiStrip" class="kpi-strip"></section>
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
        <div id="agentToolbar" class="agent-toolbar hidden"></div>
        <div id="detectedAgents"></div>
        <div id="setupHint" class="setup-hint">
          <span id="setupHintText"></span>
          <button id="copySetupBtn" class="btn btn-ghost" type="button"></button>
        </div>
      </section>

      <section class="card" id="guardSection">
        <div class="section-head">
          <div class="section-title">
            <span id="guardTitle">Loop &amp; API Cost Guard</span>
            <span id="guardSpendBadge" class="pill pill-cost">$0.00</span>
            <span id="guardRiskBadge" class="pill pill-err hidden">0</span>
          </div>
          <span id="guardSub" class="section-sub">Auto-Pause Runaway Loops · Est. API Spend Cap</span>
        </div>
        <div id="guardToolbar" class="shield-toolbar"></div>
        <div id="guardMetrics" class="guard-metrics"></div>
        <div id="guardSessions"></div>
      </section>

      <section class="card" id="shieldSection">
        <div class="section-head">
          <div class="section-title">
            <span id="shieldTitle">Data &amp; API Exfiltration Shield</span>
            <span id="shieldBlockedBadge" class="pill pill-cap">0</span>
            <span id="shieldAlertBadge" class="pill pill-err hidden">0</span>
          </div>
          <span id="shieldSub" class="section-sub">Credential Vault · Secret DLP · Live Watchdog</span>
        </div>
        <div id="shieldToolbar" class="shield-toolbar"></div>
        <div id="repoScanPanel" class="hidden"></div>
        <div id="shieldLiveAlerts"></div>
        <div id="shieldFeed"></div>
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
        <div id="budgetPanel" class="hidden"></div>
        <div id="doctorPanel" class="hidden"></div>
        <div id="targetsContainer"></div>
      </section>

      <section class="card" id="llmSection">
        <div class="section-head">
          <div class="section-title">
            <span id="llmTitle">Local LLM Servers</span>
            <span id="llmBadge" class="pill pill-muted">0</span>
          </div>
          <span id="llmSub" class="section-sub">Auto-detected</span>
        </div>
        <div id="llmContainer"></div>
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

<div id="setupModal" class="modal-backdrop hidden" role="dialog" aria-modal="true">
  <div class="modal-dialog">
    <div class="modal-header">
      <div id="setupModalTitle" class="modal-title">Setup &amp; Tools</div>
      <button id="setupCloseBtn" class="btn btn-ghost btn-xs" type="button">✕</button>
    </div>
    <div id="setupTabs" class="modal-tabs"></div>
    <div id="setupFeedback" class="modal-feedback hidden"></div>
    <div id="setupBody" class="modal-body"></div>
  </div>
</div>

<div id="launchModal" class="modal-backdrop hidden" role="dialog" aria-modal="true">
  <div class="modal-dialog">
    <div class="modal-header">
      <div id="launchModalTitle" class="modal-title">Open New AI Agent Terminal</div>
      <button id="launchCloseBtn" class="btn btn-ghost btn-xs" type="button">✕</button>
    </div>
    <div id="launchFeedback" class="modal-feedback hidden"></div>
    <div id="launchBody" class="modal-body"></div>
  </div>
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
      vt3Body: "Click '⚙️ Setup' above (or run `caprun setup`) to wire Claude/Codex/Gemini and SSH servers in one click, or try the 5s Demo.",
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
      setupHint: "Tip: Connect automatic RAM/CPU seatbelts for Claude, Codex, Gemini & SSH servers right from the browser.",
      copySetup: "⚙️ Open 1-Click Setup",
      copied: "Copied!",
      notifyOff: "🔔 Alerts",
      notifyOn: "🔔 Alerts ON",
      notifyEnabledToast: "Desktop alerts & gentle chime enabled (notifies when jobs finish, OOM blocks, or a working agent becomes idle).",
      notifyDisabledToast: "Alerts turned off.",
      setupBtn: "⚙️ Setup",
      launchBtn: "+ New Agent",
      launchModalTitle: "Open New AI Agent Terminal",
      launchPickMachine: "1. Choose machine",
      launchPickAgent: "2. Choose an installed coding agent",
      launchPickFolder: "3. Choose project folder",
      launchBrowseBtn: "+ Browse Folder",
      launchBrowseRemoteBtn: "+ Browse Remote",
      launchPinBtn: "★ Pin",
      launchUpBtn: "↑ Up",
      launchGoBtn: "🚀 Open in Native Terminal",
      launchGoRemoteBtn: (tgt) => "🚀 Open via SSH on " + tgt,
      launchTip: "Opens a real native Terminal window in the selected folder running only verified installed agents.",
      launchRemoteTip: (tgt) => "Opens a native Terminal connected via SSH to " + tgt + " in the chosen folder.",
      launchProbing: "Checking installed agents...",
      focusBtn: "↗ Focus",
      sshOpenBtn: "↗ SSH",
      folderBtn: "📁 Folder",
      setupModalTitle: "caprun Setup & Beginner Tools",
      tabSetup: "🛡️ 1-Click Setup",
      tabMachines: "🖥️ Machines",
      tabBuilder: "🧰 Command Builder",
      filterAll: "All",
      filterWorking: "Working",
      filterIdle: "Idle",
      sortDefault: "Sort: Status",
      sortRam: "Sort: RAM ↓",
      sortUptime: "Sort: Oldest ↓",
      longIdleTag: "💤 Long idle",
      doctorBtn: "🩺 Doctor",
      gcBtn: "🧹 Clean",
      confirmGcQ: "Clean >7d?",
      doctorTitle: "Machine Health Check",
      doctorOk: "No warnings — ready for protected runs.",
      closeBtn: "Close",
      copyBtn: "Copy",
      hookConnected: "Connected ✓",
      hookNotConnected: "Not connected",
      hookConnectBtn: "🛡️ Enable Claude Seatbelt",
      hookDisconnectBtn: "Disconnect Hook",
      hookDesc: "Automatically wraps heavy pytest, cargo, npm test, and backtest commands inside caprun RAM/CPU caps. Backs up ~/.claude/settings.json to .bak first.",
      appLauncherTitle: "Desktop App Icon (Dock / Start Menu)",
      appInstalled: "Installed ✓",
      appNotInstalled: "Not installed",
      appInstallBtn: "🚀 Install App Icon",
      appRemoveBtn: "Uninstall App",
      appDescMac: "Creates ~/Applications/caprun.app (drag onto your Dock or open from Spotlight). Click to open caprun with zero Terminal window.",
      appDescWin: "Adds caprun to Windows Start Menu (pin to Taskbar anytime) and launches silently with no console flash.",
      appDescLinux: "Adds caprun to your Linux Applications menu (~/.local/share/applications/caprun.desktop).",
      detectedToolsLbl: "Detected AI tools on this PC",
      otherAgentsLbl: "Connect other AI agents (1-click copy)",
      liveMachinesLbl: "Monitored machines (live hot-add / remove)",
      sshFoundLbl: "Discovered from ~/.ssh/config (click to add live)",
      sshNone: "No extra SSH hosts found in ~/.ssh/config.",
      addMachineLbl: "Add SSH machine manually",
      addBtn: "+ Add",
      removeBtn: "Remove",
      defaultTag: "Local",
      builderTargetLbl: "Machine",
      builderPresetLbl: "Preset",
      builderCmdLbl: "Command",
      builderPreviewLbl: "Copy & paste into your terminal or AI agent",
      builderTip: "Runs your command inside caprun's automatic RAM/CPU queue so it cannot freeze your machine.",
      presetTest: "test (4 cores / 8G RAM)",
      presetBacktest: "backtest (16 cores / 48G RAM)",
      presetGpu: "gpu (8 cores / 32G RAM / 1 GPU)",
      presetCustom: "Custom CPU / RAM",
      gcDone: (t, n) => n > 0 ? (t + ": cleaned " + n + " job record(s) older than 7d.") : (t + ": no finished job records older than 7d."),
      shieldTitle: "Data & API Exfiltration Shield",
      shieldSub: "Blocks ~/.ssh · ~/.aws · API key leaks & traces who tried",
      shieldDemoBtn: "🛡️ Try Shield Demo",
      shieldScanBtn: "🔍 Scan Repo",
      shieldClearBtn: "Clear log",
      shieldNetMonitor: "Net: Monitor (Default · DLP + Exfil Block)",
      shieldNetAllowlist: "Net: Strict Allowlist (Trusted Hosts Only)",
      shieldNetOff: "Net: Air-Gap (Offline Only)",
      shieldEmpty: "No blocked theft or exfiltration attempts recorded. Click '🛡️ Try Shield Demo' to test live blocking & attribution.",
      shieldBlockedTag: "🛡️ BLOCKED",
      shieldAlertTag: "🚨 ATTEMPT DETECTED",
      shieldDemoToast: (t) => "Shield Demo started on " + t + ": simulating ~/.ssh read, evil-exfil.invalid POST, API key DLP leak, and raw TCP bypass!",
      scanRunBtn: "Run Scan",
      scanPickBtn: "+ Pick Folder",
      scanClean: "✓ Clean — no install hooks, secret theft, or hidden prompt-injection patterns found.",
      builderNetLbl: "Network Shield",
      builderIsoLbl: "Isolation Sandbox",
      isoHost: "Host Shield (Default · Seatbelt / Landlock)",
      isoAuto: "Auto Strongest (--isolate auto)",
      isoDocker: "Docker Container (--isolate docker)",
      isoBwrap: "Linux Bubblewrap (--isolate bwrap · Rootless)",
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
      otherApps: "Other apps",
      localLlms: "Local LLMs",
      llmTitle: "Local LLM Servers",
      llmSub: "Auto-detected (RAM & GPU VRAM)",
      llmEmpty: "No local LLM servers detected (Ollama, LM Studio, llama.cpp, vLLM, MLX, Basalt).",
      paused: "Paused",
      pauseBtn: "⏸ Pause",
      resumeBtn: "▶ Resume",
      stopChildBtn: "🛑 Stop task",
      termBtn: "✕ End",
      confirmTermQ: "End agent?",
      confirmYes: "Confirm",
      confirmNo: "Cancel",
      retry2xBtn: "🔄 Retry (2× RAM)",
      queuePauseBtn: "⏸ Queue",
      queueResumeBtn: "▶ Resume",
      queuePausedTag: "Queue Paused",
      budgetBtn: "⚙️ Budget",
      budgetCpu: "Max CPU",
      budgetReserve: "RAM reserve",
      applyBtn: "Apply",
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
        loop_stopped: "Loop Blocked",
        timed_out: "Timed Out",
        canceled: "Stopped"
      },
      guardTitle: "Loop & API Cost Guard",
      guardSub: "Stops infinite retry loops · Est. API spend cap · Safe Pause (keeps context)",
      guardAutoPauseOn: "⏸ Auto-Pause: ON",
      guardAutoPauseOff: "🔔 Alert Only (Auto-Pause OFF)",
      guardDemoBtn: "🔁 Try Loop Demo",
      guardDemoToast: (t) => "3s Loop Guard Demo started on " + t + ": triggers API burst 429 & stops runaway retry loop!",
      guardEmpty: "No active local Claude/Codex sessions in the last 30m. Click 'Try Loop Demo' to test infinite-loop & API burst blocking.",
      loopSaved: "Loop Guard stopped runaway retry loop — sibling agents stayed safe",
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
      vt3Body: "위 '⚙️ 설정' 버튼 한 번으로 Claude·원격 SSH 서버를 바로 연결할 수 있습니다. 먼저 '5초 OOM 방어 체험'으로 직접 확인해 보세요.",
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
      setupHint: "팁: 터미널을 열지 않고도 Claude·Codex·Gemini 자동 안전벨트와 원격 SSH 서버를 버튼 한 번으로 연결할 수 있습니다.",
      copySetup: "⚙️ 브라우저에서 바로 설정",
      copied: "복사됨!",
      notifyOff: "🔔 알림",
      notifyOn: "🔔 알림 켜짐",
      notifyEnabledToast: "완료·차단 알림이 켜졌습니다 (작업 완료, OOM 방어, 작업 중이던 에이전트가 입력 대기로 바뀌면 알림).",
      notifyDisabledToast: "알림이 꺼졌습니다.",
      setupBtn: "⚙️ 설정",
      launchBtn: "+ 새 에이전트",
      launchModalTitle: "새 AI 에이전트 터미널 열기",
      launchPickMachine: "1. 실행할 기기 선택",
      launchPickAgent: "2. 실행할 코딩 에이전트 선택",
      launchPickFolder: "3. 작업할 프로젝트 폴더 선택",
      launchBrowseBtn: "+ 폴더 선택",
      launchBrowseRemoteBtn: "+ 원격 폴더 보기",
      launchPinBtn: "★ 즐겨찾기",
      launchUpBtn: "↑ 상위 폴더",
      launchGoBtn: "🚀 네이티브 터미널에서 열기",
      launchGoRemoteBtn: (tgt) => "🚀 " + tgt + " SSH 터미널에서 열기",
      launchTip: "브라우저 가짜 터미널이 아닌 실제 OS 터미널 새 창으로 선택한 폴더에서 바로 에이전트를 실행합니다.",
      launchRemoteTip: (tgt) => "로컬 터미널 새 창에서 " + tgt + "에 SSH로 연결해 선택한 폴더·에이전트를 바로 실행합니다.",
      launchProbing: "설치된 에이전트 확인 중...",
      focusBtn: "↗ 창으로 이동",
      sshOpenBtn: "↗ SSH 열기",
      folderBtn: "📁 폴더",
      setupModalTitle: "caprun 원클릭 설정 · 초보자 도구",
      tabSetup: "🛡️ 1클릭 연결",
      tabMachines: "🖥️ 기기 관리",
      tabBuilder: "🧰 명령어 조립기",
      filterAll: "전체",
      filterWorking: "작업 중",
      filterIdle: "대기 중",
      sortDefault: "정렬: 상태순",
      sortRam: "정렬: RAM 많은 순",
      sortUptime: "정렬: 오래된 순",
      longIdleTag: "💤 오래 대기",
      doctorBtn: "🩺 진단",
      gcBtn: "🧹 기록 정리",
      confirmGcQ: "7일 이상 기록 정리?",
      doctorTitle: "기기 상태 진단",
      doctorOk: "경고 없음 — 보호 실행 준비 완료.",
      closeBtn: "닫기",
      copyBtn: "복사",
      hookConnected: "연결됨 ✓",
      hookNotConnected: "미연결",
      hookConnectBtn: "🛡️ Claude 안전벨트 켜기",
      hookDisconnectBtn: "연결 해제",
      hookDesc: "Claude Code가 무거운 pytest·cargo·npm test·backtest 명령을 실행할 때 자동으로 caprun RAM/CPU 제한을 겁니다. 기존 ~/.claude/settings.json은 .bak 백업 후 안전하게 병합합니다.",
      appLauncherTitle: "데스크톱 앱 아이콘 (Dock · 시작 메뉴)",
      appInstalled: "설치됨 ✓",
      appNotInstalled: "미설치",
      appInstallBtn: "🚀 앱 아이콘 설치",
      appRemoveBtn: "앱 제거",
      appDescMac: "~/Applications/caprun.app을 생성합니다(Finder에서 Dock으로 드래그하거나 Spotlight로 바로 실행). 터미널 창 없이 클릭 한 번으로 열립니다.",
      appDescWin: "Windows 시작 메뉴에 caprun 바로가기를 설치합니다(작업 표시줄 고정 가능, 검은 콘솔 창 없이 실행).",
      appDescLinux: "리눅스 앱 메뉴(~/.local/share/applications/caprun.desktop)에 caprun 아이콘을 설치합니다.",
      detectedToolsLbl: "이 PC에서 감지된 AI 도구",
      otherAgentsLbl: "다른 AI 에이전트 연결 (1클릭 복사)",
      liveMachinesLbl: "현재 모니터링 중인 기기 (재시작 없이 추가/제거)",
      sshFoundLbl: "~/.ssh/config에서 발견된 서버 (클릭하면 즉시 추가)",
      sshNone: "~/.ssh/config에서 추가 가능한 SSH 서버를 찾지 못했습니다.",
      addMachineLbl: "원격 SSH 서버 직접 추가",
      addBtn: "+ 추가",
      removeBtn: "제거",
      defaultTag: "기본",
      builderTargetLbl: "실행 기기",
      builderPresetLbl: "안전벨트 프리셋",
      builderCmdLbl: "실행 명령어",
      builderPreviewLbl: "터미널이나 AI 에이전트에 그대로 복사해서 쓰세요",
      builderTip: "명령어를 외울 필요 없이 골라서 복사하면, RAM/CPU 상한이 걸린 상태로 안전하게 실행됩니다.",
      presetTest: "테스트 (4코어 / RAM 8G)",
      presetBacktest: "백테스트 (16코어 / RAM 48G)",
      presetGpu: "GPU 작업 (8코어 / RAM 32G / GPU 1)",
      presetCustom: "직접 CPU / RAM 지정",
      gcDone: (t, n) => n > 0 ? (t + ": 7일 지난 완료 작업 기록 " + n + "건을 정리했습니다.") : (t + ": 정리할 7일 이상 지난 완료 기록이 없습니다."),
      shieldTitle: "데이터·API 탈취 방어 & 추적 (Shield)",
      shieldSub: "~/.ssh·~/.aws·키 유출 차단 및 시도 주체 실시간 기록 (정상 클라우드 AI API 허용)",
      shieldDemoBtn: "🛡️ 5초 보안 방어 체험",
      shieldScanBtn: "🔍 오픈소스 사전 스캔",
      shieldClearBtn: "로그 비우기",
      shieldNetMonitor: "네트워크: 기본 감시 (키 유출·악성 도메인 차단)",
      shieldNetAllowlist: "네트워크: 엄격 화이트리스트 (허용 도메인만)",
      shieldNetOff: "네트워크: 완전 오프라인 (에어갭)",
      shieldEmpty: "감지되거나 차단된 데이터·API 탈취 시도가 없습니다. 위 '🛡️ 5초 보안 방어 체험'으로 실제 차단과 주체 추적을 확인해 보세요.",
      shieldBlockedTag: "🛡️ 차단됨",
      shieldAlertTag: "🚨 시도 감지",
      shieldDemoToast: (t) => t + "에서 보안 방어 체험 시작: ~/.ssh 읽기, 악성 호스트 전송, 허용 도메인 API 키 유출(DLP), raw TCP 우회 4단계를 실제 차단합니다!",
      scanRunBtn: "스캔 시작",
      scanPickBtn: "+ 폴더 선택",
      scanClean: "✓ 안전 — 자동 실행 훅, 키 탈취 코드, 숨김 유니코드 프롬프트 인젝션이 발견되지 않았습니다.",
      builderNetLbl: "네트워크 방패",
      builderIsoLbl: "강력 격리 샌드박스",
      isoHost: "호스트 방패 (기본 · Seatbelt / Landlock)",
      isoAuto: "자동 최강 격리 (--isolate auto)",
      isoDocker: "Docker 컨테이너 (--isolate docker)",
      isoBwrap: "Linux Bubblewrap (--isolate bwrap · 무권한 격리)",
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
      otherApps: "기타 앱",
      localLlms: "로컬 LLM",
      llmTitle: "로컬 LLM 서버",
      llmSub: "자동 감지 (RAM · GPU VRAM)",
      llmEmpty: "감지된 로컬 LLM 서버가 없습니다 (Ollama, oMLX, Basalt, llama.cpp, vLLM 등).",
      paused: "일시정지됨",
      pauseBtn: "⏸ 일시정지",
      resumeBtn: "▶ 재개",
      stopChildBtn: "🛑 작업만 중지",
      termBtn: "✕ 종료",
      confirmTermQ: "에이전트 종료?",
      confirmYes: "확인",
      confirmNo: "취소",
      retry2xBtn: "🔄 2배 RAM 재실행",
      queuePauseBtn: "⏸ 큐 일시정지",
      queueResumeBtn: "▶ 큐 재개",
      queuePausedTag: "큐 일시정지됨",
      budgetBtn: "⚙️ 예산",
      budgetCpu: "CPU 상한",
      budgetReserve: "RAM 여유예약",
      applyBtn: "적용",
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
        loop_stopped: "무한루프 차단됨",
        timed_out: "시간 초과",
        canceled: "중지됨"
      },
      guardTitle: "무한루프 · API 비용 브레이크",
      guardSub: "동일 명령 반복·API 폭주 차단 · 세션 컨텍스트 유지 안전 일시정지(Pause)",
      guardAutoPauseOn: "⏸ 자동 일시정지: ON",
      guardAutoPauseOff: "🔔 경고만 (자동 일시정지 OFF)",
      guardDemoBtn: "🔁 3초 무한루프 방어 체험",
      guardDemoToast: (t) => t + "에서 3초 무한루프 방어 체험 시작: API 폭주 429 차단 및 반복 출력 루프를 자동 정지합니다!",
      guardEmpty: "최근 30분 내 로컬 Claude/Codex 세션이 없습니다. 위 '3초 무한루프 방어 체험'으로 루프·API 폭주 차단을 테스트해 보세요.",
      loopSaved: "무한루프 브레이크가 폭주 반복 작업을 차단했습니다 — 다른 에이전트 무사",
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
    windsurf: "#14b8a6",
    kiro: "#8b5cf6",
    hermes: "#eab308",
    openclaw: "#f43f5e",
    pi: "#22d3ee",
    grok: "#e2e8f0",
    amp: "#fb7185",
    goose: "#34d399",
    qwen: "#60a5fa",
    droid: "#a3e635",
    cline: "#c084fc",
    roo: "#facc15",
    opencode: "#ec4899",
    aider: "#2dd4bf",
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

  function fmtUptime(sec) {
    if (sec == null || isNaN(sec) || Number(sec) <= 0) return "";
    const s = Math.floor(Number(sec));
    const ko = lang === "ko";
    if (s < 60) return ko ? "1분 미만" : "<1m";
    const m = Math.floor(s / 60);
    if (m < 60) return ko ? (m + "분") : (m + "m");
    const h = Math.floor(m / 60), rm = m % 60;
    if (h < 24) return ko ? (h + "시간" + (rm ? " " + rm + "분" : "")) : (h + "h" + (rm ? " " + rm + "m" : ""));
    const d = Math.floor(h / 24), rh = h % 24;
    return ko ? (d + "일" + (rh ? " " + rh + "시간" : "")) : (d + "d" + (rh ? " " + rh + "h" : ""));
  }

  function fmtTime(ts) {
    if (!ts) return "";
    return new Date(ts * 1000).toLocaleTimeString(lang === "ko" ? "ko-KR" : "en-US", { hour12: false });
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
    m = s.match(/^(\S+)\s+queued\s+(.+?)\s+\(([^)]+)\)$/);
    if (m) return "⏳ " + m[1] + " 대기 등록 (" + m[3] + ")";
    m = s.match(/^Paused\s+(.+?)\s+\(PID\s+(\d+),\s*(\d+)\s*proc\(s\)\)$/i);
    if (m) return "⏸ " + m[1] + " 일시정지됨 (PID " + m[2] + ", " + m[3] + "개 프로세스)";
    m = s.match(/^Resumed\s+(.+?)\s+\(PID\s+(\d+),\s*(\d+)\s*proc\(s\)\)$/i);
    if (m) return "▶ " + m[1] + " 재개됨 (PID " + m[2] + ")";
    m = s.match(/^Stopped child task \(PID (\d+)\) under (.+?) \(agent kept alive\)$/i);
    if (m) return "🛑 " + m[2] + " 하위 작업(PID " + m[1] + ")만 중지됨 (에이전트 유지)";
    m = s.match(/^Terminated\s+(.+?)\s+\(PID\s+(\d+)\)\s+by human control$/i);
    if (m) return "✕ " + m[1] + " 종료됨 (PID " + m[2] + ")";
    if (/^Queue paused by human/i.test(s)) return "⏸ 큐 일시정지됨 (새 작업 진입 대기)";
    if (/^Queue resumed by human/i.test(s)) return "▶ 큐 재개됨";
    return s;
  }

  function localizeDoctorWarn(msg) {
    const s = String(msg || "");
    if (lang !== "ko") return s;
    if (/macOS has no cgroups/i.test(s)) {
      return "macOS는 커널 cgroup이 없어 동시 실행 큐 + 소프트 RSS 감시기로 동작합니다 (하드 커널 RAM 제한은 Linux/Windows에서 지원).";
    }
    if (/loginctl linger is not enabled/i.test(s)) {
      return "loginctl linger가 꺼져 있어 SSH 연결이 끊기면 실행 중인 작업이 종료될 수 있습니다. 서버에서 1회 실행: loginctl enable-linger $(whoami)";
    }
    if (/User systemd cgroup v2 unavailable/i.test(s)) {
      return "사용자 systemd cgroup v2를 사용할 수 없어 소프트 POSIX 모드로 동작합니다 (" + s.replace(/^.*?\((.*?)\).*$/, "$1") + ").";
    }
    if (/cpu controller not delegated/i.test(s)) {
      return "cgroup v2 CPU 컨트롤러가 위임되지 않아 sched_setaffinity만 적용됩니다.";
    }
    return s;
  }

  function localizeWait(msg) {
    const s = String(msg || "");
    if (lang !== "ko") return s;
    if (/^Queue paused by user$/i.test(s)) return "사용자가 큐를 일시정지함 (재개 버튼 클릭 시 시작)";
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
    if (job.preset === "shield-demo") {
      return isKo ? "🛡️ 보안 방어 체험 (키·파일·우회 소켓 차단 테스트)" : "🛡️ Security Shield Demo (credential & exfil containment)";
    }
    if (job.preset === "loop-demo") {
      return isKo ? "🔁 무한루프 방어 체험 (API 폭주 429 · 반복 루프 차단)" : "🔁 Loop Guard Demo (API burst 429 & retry loop brake)";
    }
    if (job.preset === "demo") {
      const capS = fmtBytes(job.req_mem_bytes);
      if (low.includes("150")) return isKo ? "🛡️ 데모: 메모리 폭주 테스트 (" + capS + " 제한 → 150M 시도)" : "🛡️ Demo: Runaway memory test (150M in " + capS + " cap)";
      return isKo ? "🛡️ 데모: 정상 에이전트 생존 테스트 (" + capS + " 제한)" : "🛡️ Demo: Healthy sibling agent (" + capS + " cap)";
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
  let agentFilter = "all";
  let agentSort = "default";
  let selectedKey = null;
  let logReqSeq = 0;
  let cachedLogs = { key: null, text: "", loading: false, error: "" };
  let activeBudgetTarget = null;
  let activeDoctor = null; // { target, data }
  let confirmTermKey = null;
  let confirmGcTarget = null;
  let lastConnState = "live";
  let setupModalOpen = false;
  let setupTab = "setup";
  let setupData = null;
  let launchModalOpen = false;
  let launchTarget = "local";
  let launchData = null;
  let launchLoading = false;
  let launchReqSeq = 0;
  let remoteDirReqSeq = 0;
  let launchSelectedAgent = "claude";
  let launchFolder = "";
  let remoteDirOpen = false;
  let remoteDirData = null;
  let isPointerDown = false;
  let pendingRenderWhileDown = false;
  let agentToolbarEls = null;
  let shieldToolbarEls = null;
  let scanPanelOpen = false;
  let scanPath = "";
  let scanResult = null;
  let scanLoading = false;
  const agentIdleSince = new Map();

  document.addEventListener("pointerdown", () => { isPointerDown = true; }, true);
  function releasePointer() {
    if (!isPointerDown) return;
    isPointerDown = false;
    if (pendingRenderWhileDown && latestPayload) {
      pendingRenderWhileDown = false;
      setTimeout(() => { if (!isPointerDown && latestPayload) renderAll(latestPayload); }, 60);
    }
  }
  document.addEventListener("pointerup", releasePointer, true);
  document.addEventListener("pointercancel", releasePointer, true);
  let favFolders = (() => {
    try {
      const raw = JSON.parse(localStorage.getItem("caprun_fav_folders") || "{}");
      return (raw && typeof raw === "object") ? raw : {};
    } catch (_) { return {}; }
  })();
  function saveFavFolders() {
    try { localStorage.setItem("caprun_fav_folders", JSON.stringify(favFolders)); } catch (_) {}
  }
  function addFavFolder(target, fp) {
    const clean = String(fp || "").trim();
    if (!clean) return;
    const list = Array.isArray(favFolders[target]) ? favFolders[target].slice() : [];
    if (!list.includes(clean)) {
      list.unshift(clean);
      favFolders[target] = list.slice(0, 12);
      saveFavFolders();
    }
  }
  function removeFavFolder(target, fp) {
    const list = Array.isArray(favFolders[target]) ? favFolders[target] : [];
    favFolders[target] = list.filter(x => x !== fp);
    saveFavFolders();
  }
  let builderState = { target: "local", preset: "test", net: "monitor", isolate: "host", cpu: "4", mem: "8G", cmd: "pytest -q" };
  let notifyEnabled = (() => {
    try { return localStorage.getItem("caprun_notify") === "1"; } catch (_) { return false; }
  })();
  let seenInitialSnap = false;
  const prevJobStates = new Map();
  const prevAgentStates = new Map();

  const demoBtn = document.getElementById("demoBtn");
  const launchBtn = document.getElementById("launchBtn");
  const notifyBtn = document.getElementById("notifyBtn");
  const setupBtn = document.getElementById("setupBtn");
  const langBtn = document.getElementById("langBtn");
  const toastBanner = document.getElementById("toastBanner");
  const errorBanner = document.getElementById("errorBanner");

  function copyText(text, btn, restoreText) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    if (btn) {
      const old = restoreText || btn.textContent;
      btn.textContent = t("copied");
      setTimeout(() => { btn.textContent = old; }, 1300);
    }
  }

  function playChime(isAlert) {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const notes = isAlert ? [520, 390] : [587.3, 880];
      notes.forEach((freq, idx) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = "sine";
        osc.frequency.value = freq;
        const start = ctx.currentTime + idx * 0.13;
        gain.gain.setValueAtTime(0.001, start);
        gain.gain.exponentialRampToValueAtTime(0.06, start + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.22);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(start);
        osc.stop(start + 0.24);
      });
      setTimeout(() => { try { ctx.close(); } catch (_) {} }, 700);
    } catch (_) {}
  }

  function fireUserAlert(title, body, isAlert) {
    if (!notifyEnabled) return;
    playChime(isAlert);
    showToast(title + (body ? " — " + body : ""), false);
    try {
      if (typeof Notification !== "undefined" && Notification.permission === "granted") {
        new Notification(title, { body: body || "" });
      }
    } catch (_) {}
  }

  function checkNotifications(payload) {
    const targetMap = (payload && payload.targets) || {};
    const nowTs = Number((payload && payload.ts) || (Date.now() / 1000));
    const curJobs = new Map();
    const curAgents = new Map();
    for (const [alias, snap] of Object.entries(targetMap)) {
      for (const j of (snap.running || [])) curJobs.set(alias + ":" + j.job_id, { state: j.state, job: j, target: alias });
      for (const j of (snap.queued || [])) curJobs.set(alias + ":" + j.job_id, { state: j.state, job: j, target: alias });
      for (const j of (snap.recent || [])) curJobs.set(alias + ":" + j.job_id, { state: j.state, job: j, target: alias });
      for (const a of (snap.detected_agents || [])) {
        if (a.kind === "cli") {
          const ak = alias + ":" + a.pid;
          curAgents.set(ak, {
            activity: a.activity,
            paused: Boolean(a.paused || a.activity === "paused"),
            uptime_s: Number(a.uptime_s || 0),
            name: a.display_name || a.agent_name,
            project: a.project_name || "",
            target: alias
          });
          if (a.activity === "idle" && !a.paused) {
            if (!agentIdleSince.has(ak)) {
              // On initial open, approximate already-idle duration from uptime; on transitions, start fresh at 0s!
              const baseIdleStart = !seenInitialSnap ? (nowTs - Number(a.uptime_s || 0)) : nowTs;
              agentIdleSince.set(ak, baseIdleStart);
            }
          } else {
            agentIdleSince.delete(ak);
          }
        }
      }
    }
    for (const k of Array.from(agentIdleSince.keys())) {
      if (!curAgents.has(k)) agentIdleSince.delete(k);
    }
    if (!seenInitialSnap) {
      for (const [k, v] of curJobs) prevJobStates.set(k, v.state);
      for (const [k, v] of curAgents) prevAgentStates.set(k, v.activity);
      if (Object.keys(targetMap).length > 0) seenInitialSnap = true;
      return;
    }
    if (notifyEnabled) {
      const ko = lang === "ko";
      for (const [k, info] of curJobs) {
        const old = prevJobStates.get(k);
        if (old && old !== info.state) {
          const ag = info.job.agent_id || info.job.agent_name || "job";
          if (info.state === "succeeded") {
            fireUserAlert(ko ? ("✅ 작업 완료 · " + ag) : ("✅ Job finished · " + ag), info.target + " · " + humanTaskLabel(info.job), false);
          } else if (info.state === "oom_killed" || info.state === "vram_killed") {
            fireUserAlert(ko ? ("🛡️ 폭주 차단됨 · " + ag) : ("🛡️ Runaway blocked · " + ag), info.target + " · " + fmtBytes(info.job.req_mem_bytes), true);
          } else if (info.state === "failed" || info.state === "timed_out") {
            fireUserAlert(ko ? ("❌ 작업 실패 · " + ag) : ("❌ Job failed · " + ag), info.target + " · " + info.state, true);
          }
        }
      }
      for (const [k, info] of curAgents) {
        const old = prevAgentStates.get(k);
        if (old === "working" && info.activity === "idle") {
          fireUserAlert(
            ko ? ("🤖 " + info.name + " 작업 완료") : ("🤖 " + info.name + " finished task"),
            (info.project ? "📁 " + info.project + " · " : "") + info.target + (ko ? " (입력 대기 중)" : " (waiting for input)"),
            false
          );
        }
      }
    }
    prevJobStates.clear();
    for (const [k, v] of curJobs) prevJobStates.set(k, v.state);
    prevAgentStates.clear();
    for (const [k, v] of curAgents) prevAgentStates.set(k, v.activity);
  }

  function updateNotifyButton() {
    notifyBtn.textContent = notifyEnabled ? t("notifyOn") : t("notifyOff");
    notifyBtn.className = "btn " + (notifyEnabled ? "btn-ok" : "btn-ghost");
  }

  function showToast(msg, isErr) {
    if (launchModalOpen) {
      const lf = document.getElementById("launchFeedback");
      if (lf) {
        lf.className = "modal-feedback " + (isErr ? "err-box" : "shield-box");
        lf.textContent = msg;
        lf.classList.remove("hidden");
        setTimeout(() => { if (lf.textContent === msg) lf.classList.add("hidden"); }, 8000);
        return;
      }
    }
    if (setupModalOpen) {
      const sf = document.getElementById("setupFeedback");
      if (sf) {
        sf.className = "modal-feedback " + (isErr ? "err-box" : "shield-box");
        sf.textContent = msg;
        sf.classList.remove("hidden");
        setTimeout(() => { if (sf.textContent === msg) sf.classList.add("hidden"); }, 8000);
        return;
      }
    }
    const box = isErr ? errorBanner : toastBanner;
    const other = isErr ? toastBanner : errorBanner;
    other.classList.add("hidden");
    box.replaceChildren();
    box.appendChild(el("span", "", msg));
    const xBtn = el("button", "btn btn-xs btn-ghost", "✕");
    xBtn.type = "button";
    xBtn.addEventListener("click", () => box.classList.add("hidden"));
    box.appendChild(xBtn);
    box.classList.remove("hidden");
    setTimeout(() => { if (box.firstChild && box.firstChild.textContent === msg) box.classList.add("hidden"); }, isErr ? 9000 : 7000);
  }

  function applyStaticLabels() {
    document.documentElement.lang = lang;
    document.getElementById("brandSub").textContent = t("brandSub");
    demoBtn.textContent = t("demoBtn");
    launchBtn.textContent = t("launchBtn");
    document.getElementById("launchModalTitle").textContent = t("launchModalTitle");
    if (!READ_ONLY && SESSION_TOKEN) {
      demoBtn.classList.remove("hidden");
      launchBtn.classList.remove("hidden");
    }
    updateNotifyButton();
    setupBtn.textContent = t("setupBtn");
    document.getElementById("setupModalTitle").textContent = t("setupModalTitle");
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
    document.getElementById("guardTitle").textContent = t("guardTitle");
    document.getElementById("guardSub").textContent = t("guardSub");
    document.getElementById("shieldTitle").textContent = t("shieldTitle");
    document.getElementById("shieldSub").textContent = t("shieldSub");
    document.getElementById("recentTitle").textContent = t("recentTitle");
    document.getElementById("recentSub").textContent = t("recentSub");
    document.getElementById("machinesTitle").textContent = t("machinesTitle");
    document.getElementById("llmTitle").textContent = t("llmTitle");
    document.getElementById("llmSub").textContent = t("llmSub");
    document.getElementById("eventsTitle").textContent = t("eventsTitle");
    setConnState(lastConnState);
    renderBudgetPanel();
    renderDoctorPanel();
    if (setupModalOpen) renderSetupModal();
    if (launchModalOpen) renderLaunchModal();
  }

  notifyBtn.addEventListener("click", async () => {
    notifyEnabled = !notifyEnabled;
    try { localStorage.setItem("caprun_notify", notifyEnabled ? "1" : "0"); } catch (_) {}
    if (notifyEnabled) {
      try {
        if (typeof Notification !== "undefined" && Notification.permission === "default") {
          await Notification.requestPermission();
        }
      } catch (_) {}
      playChime(false);
      showToast(t("notifyEnabledToast"), false);
    } else {
      showToast(t("notifyDisabledToast"), false);
    }
    updateNotifyButton();
  });

  async function loadSetupStatus() {
    try {
      const r = await fetch("/api/setup/status");
      setupData = await r.json();
    } catch (e) {
      setupData = { ok: false, error: String(e), agents: {}, ssh_hosts: [], live_targets: [] };
    }
    if (setupModalOpen) renderSetupModal();
  }

  function openSetupModal(tab) {
    if (tab) setupTab = tab;
    setupModalOpen = true;
    document.getElementById("setupModal").classList.remove("hidden");
    renderSetupModal();
    loadSetupStatus();
  }

  function closeSetupModal() {
    setupModalOpen = false;
    document.getElementById("setupModal").classList.add("hidden");
    const sf = document.getElementById("setupFeedback");
    if (sf) { sf.classList.add("hidden"); sf.textContent = ""; }
  }

  setupBtn.addEventListener("click", () => openSetupModal());
  document.getElementById("setupCloseBtn").addEventListener("click", closeSetupModal);
  document.getElementById("setupModal").addEventListener("click", (ev) => {
    if (ev.target && ev.target.id === "setupModal") closeSetupModal();
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && setupModalOpen) closeSetupModal();
    if (ev.key === "Escape" && launchModalOpen) closeLaunchModal();
  });

  async function loadLaunchOptions(targetOverride) {
    if (targetOverride) launchTarget = targetOverride;
    const reqTarget = launchTarget;
    const seq = ++launchReqSeq;
    launchLoading = true;
    remoteDirOpen = false;
    remoteDirData = null;
    if (launchModalOpen) renderLaunchModal();
    try {
      const r = await fetch("/api/launch/options?target=" + encodeURIComponent(reqTarget));
      const data = await r.json();
      if (seq !== launchReqSeq) return;
      launchData = data;
      const installed = (launchData.agents || []).filter(a => a.installed);
      if (installed.length && !installed.some(a => a.key === launchSelectedAgent)) {
        launchSelectedAgent = installed[0].key;
      }
      const favs = Array.isArray(favFolders[reqTarget]) ? favFolders[reqTarget] : [];
      const recents = launchData.recent_folders || [];
      launchFolder = favs[0] || recents[0] || launchData.home_dir || "";
    } catch (e) {
      if (seq !== launchReqSeq) return;
      launchData = { ok: false, error: String(e), agents: [], recent_folders: [], targets: [] };
    } finally {
      if (seq === launchReqSeq) {
        launchLoading = false;
        if (launchModalOpen) renderLaunchModal();
      }
    }
  }

  async function loadRemoteDirs(path) {
    const reqTarget = launchTarget;
    const seq = ++remoteDirReqSeq;
    try {
      const r = await fetch("/api/dirs?target=" + encodeURIComponent(reqTarget) + "&path=" + encodeURIComponent(path || ""));
      const data = await r.json();
      if (seq !== remoteDirReqSeq || reqTarget !== launchTarget) return;
      remoteDirData = data;
      if (remoteDirData && remoteDirData.ok && remoteDirData.path && remoteDirData.path !== "__DRIVES__") {
        launchFolder = remoteDirData.path;
      }
    } catch (e) {
      if (seq !== remoteDirReqSeq || reqTarget !== launchTarget) return;
      remoteDirData = { ok: false, error: String(e), dirs: [] };
    }
    if (launchModalOpen) renderLaunchModal();
  }

  function openLaunchModal() {
    const availTargets = Object.keys((latestPayload && latestPayload.targets) || { local: {} });
    launchTarget = (selectedTargetFilter !== "ALL" && availTargets.includes(selectedTargetFilter))
      ? selectedTargetFilter
      : (availTargets[0] || "local");
    launchModalOpen = true;
    document.getElementById("launchModal").classList.remove("hidden");
    loadLaunchOptions(launchTarget);
  }

  function closeLaunchModal() {
    launchModalOpen = false;
    remoteDirOpen = false;
    document.getElementById("launchModal").classList.add("hidden");
    const lf = document.getElementById("launchFeedback");
    if (lf) { lf.classList.add("hidden"); lf.textContent = ""; }
  }

  launchBtn.addEventListener("click", openLaunchModal);
  document.getElementById("launchCloseBtn").addEventListener("click", closeLaunchModal);
  document.getElementById("launchModal").addEventListener("click", (ev) => {
    if (ev.target && ev.target.id === "launchModal") closeLaunchModal();
  });

  function renderLaunchModal() {
    const body = document.getElementById("launchBody");
    body.replaceChildren();

    // 1. Machine picker (local + remote Linux/Windows SSH targets)
    const liveTargets = (launchData && launchData.targets && launchData.targets.length)
      ? launchData.targets
      : Object.entries((latestPayload && latestPayload.targets) || { local: {} }).map(([al, sn]) => ({
          alias: al,
          os: (sn && sn.host && sn.host.os) || "",
          is_remote: al !== "local"
        }));
    const machCard = el("div", "setup-card");
    machCard.appendChild(el("strong", "", t("launchPickMachine")));
    const machRow = el("div", "toolbar-group");
    for (const tm of liveTargets) {
      const lbl = "🖥️ " + tm.alias + (tm.os ? " (" + tm.os + ")" : "");
      const ch = el("button", "chip" + (launchTarget === tm.alias ? " active" : ""), lbl);
      ch.type = "button";
      ch.addEventListener("click", () => {
        if (launchTarget !== tm.alias) loadLaunchOptions(tm.alias);
      });
      machRow.appendChild(ch);
    }
    machCard.appendChild(machRow);
    body.appendChild(machCard);

    if (launchLoading || !launchData) {
      body.appendChild(el("div", "empty", t("launchProbing")));
      return;
    }

    const isRemote = (launchData && launchData.is_remote != null) ? Boolean(launchData.is_remote) : (launchTarget !== "local");

    // 2. Installed coding agents on the selected machine
    const agCard = el("div", "setup-card");
    agCard.appendChild(el("strong", "", t("launchPickAgent")));
    const agRow = el("div", "toolbar-group");
    const installed = (launchData.agents || []).filter(a => a.installed);
    for (const ag of installed) {
      const ch = el("button", "chip" + (launchSelectedAgent === ag.key ? " active" : ""), ag.label);
      ch.type = "button";
      ch.addEventListener("click", () => { launchSelectedAgent = ag.key; renderLaunchModal(); });
      agRow.appendChild(ch);
    }
    agCard.appendChild(agRow);
    body.appendChild(agCard);

    // 3. Project folder picker (+ native OS picker on local, remote folder browser on SSH, plus favorites)
    const dirCard = el("div", "setup-card");
    dirCard.appendChild(el("strong", "", t("launchPickFolder")));
    const inRow = el("div", "form-row");
    const dirIn = document.createElement("input");
    dirIn.type = "text";
    dirIn.className = "text-input";
    dirIn.value = launchFolder;
    dirIn.placeholder = isRemote ? "/path/on/" + launchTarget : "/path/to/project";
    dirIn.addEventListener("input", () => { launchFolder = dirIn.value; });
    inRow.appendChild(dirIn);

    const browseBtn = el("button", "btn btn-xs btn-ok", isRemote ? t("launchBrowseRemoteBtn") : t("launchBrowseBtn"));
    browseBtn.type = "button";
    browseBtn.addEventListener("click", async () => {
      if (!isRemote) {
        browseBtn.disabled = true;
        try {
          const res = await postAction("/api/action/pick_folder", { initial_dir: dirIn.value.trim() });
          if (!res.ok) {
            showToast(res.error || "Folder picker failed", true);
          } else if (!res.cancelled && res.path) {
            launchFolder = res.path;
            addFavFolder(launchTarget, res.path);
            renderLaunchModal();
          }
        } catch (e) {
          showToast(String(e), true);
        } finally {
          browseBtn.disabled = false;
        }
      } else {
        remoteDirOpen = !remoteDirOpen;
        if (remoteDirOpen) {
          await loadRemoteDirs(dirIn.value.trim() || launchData.home_dir || "");
        } else {
          renderLaunchModal();
        }
      }
    });
    inRow.appendChild(browseBtn);

    const pinBtn = el("button", "btn btn-xs btn-ghost", t("launchPinBtn"));
    pinBtn.type = "button";
    pinBtn.addEventListener("click", () => {
      const val = dirIn.value.trim();
      if (!val) return;
      addFavFolder(launchTarget, val);
      renderLaunchModal();
    });
    inRow.appendChild(pinBtn);
    dirCard.appendChild(inRow);

    if (isRemote && remoteDirOpen) {
      const br = el("div", "dir-browser");
      const navRow = el("div", "setup-row");
      const navLeft = el("div", "toolbar-group");
      for (const qr of (launchData.quick_roots || [])) {
        const qb = el("button", "chip chip-sm", qr === launchData.home_dir ? "~" : qr);
        qb.type = "button";
        qb.addEventListener("click", () => loadRemoteDirs(qr));
        navLeft.appendChild(qb);
      }
      if (remoteDirData && remoteDirData.parent) {
        const upB = el("button", "btn btn-xs btn-ghost", t("launchUpBtn"));
        upB.type = "button";
        upB.addEventListener("click", () => loadRemoteDirs(remoteDirData.parent));
        navLeft.appendChild(upB);
      }
      navRow.appendChild(navLeft);
      const clB = el("button", "btn btn-xs btn-ghost", t("closeBtn"));
      clB.type = "button";
      clB.addEventListener("click", () => { remoteDirOpen = false; renderLaunchModal(); });
      navRow.appendChild(clB);
      br.appendChild(navRow);

      if (!remoteDirData) {
        br.appendChild(el("div", "section-sub", t("loadingLogs")));
      } else if (!remoteDirData.ok) {
        br.appendChild(el("div", "err-box", remoteDirData.error || "Cannot list folder"));
      } else {
        const dList = el("div", "dir-list");
        const subs = remoteDirData.dirs || [];
        if (!subs.length) {
          dList.appendChild(el("span", "section-sub", lang === "ko" ? "(하위 폴더 없음)" : "(no subfolders)"));
        } else {
          for (const sd of subs) {
            const db = el("button", "chip chip-sm", "📁 " + sd.name);
            db.type = "button";
            db.title = sd.path;
            db.addEventListener("click", () => loadRemoteDirs(sd.path));
            dList.appendChild(db);
          }
        }
        br.appendChild(dList);
        if (remoteDirData.truncated) {
          br.appendChild(el("div", "section-sub", lang === "ko" ? "(상위 80개 폴더만 표시됨 — 경로를 직접 입력할 수 있습니다)" : "(showing first 80 folders — you can type any path directly)"));
        }
      }
      dirCard.appendChild(br);
    }

    // Pinned favorite folders + recent active folders for this machine
    const favs = Array.isArray(favFolders[launchTarget]) ? favFolders[launchTarget] : [];
    const recents = (launchData.recent_folders || []).filter(fp => !favs.includes(fp));
    if (favs.length || recents.length) {
      const fRow = el("div", "toolbar-group");
      for (const fp of favs) {
        const shortName = fp.split(/[\\/]/).filter(Boolean).pop() || fp;
        const ch = el("button", "chip chip-sm" + (launchFolder === fp ? " active" : ""));
        ch.type = "button";
        ch.title = fp;
        ch.appendChild(document.createTextNode("★ " + shortName));
        const rmX = el("span", "chip-x", "×");
        rmX.addEventListener("click", (ev) => {
          ev.stopPropagation();
          removeFavFolder(launchTarget, fp);
          renderLaunchModal();
        });
        ch.appendChild(rmX);
        ch.addEventListener("click", () => { launchFolder = fp; dirIn.value = fp; renderLaunchModal(); });
        fRow.appendChild(ch);
      }
      for (const fp of recents.slice(0, 8)) {
        const shortName = fp.split(/[\\/]/).filter(Boolean).pop() || fp;
        const ch = el("button", "chip chip-sm" + (launchFolder === fp ? " active" : ""), "📁 " + shortName);
        ch.type = "button";
        ch.title = fp;
        ch.addEventListener("click", () => { launchFolder = fp; dirIn.value = fp; renderLaunchModal(); });
        fRow.appendChild(ch);
      }
      dirCard.appendChild(fRow);
    }
    body.appendChild(dirCard);

    const footRow = el("div", "setup-row");
    footRow.appendChild(el("span", "section-sub", isRemote ? t("launchRemoteTip")(launchTarget) : t("launchTip")));
    const goBtn = el("button", "btn btn-primary", isRemote ? t("launchGoRemoteBtn")(launchTarget) : t("launchGoBtn"));
    goBtn.type = "button";
    goBtn.addEventListener("click", async () => {
      goBtn.disabled = true;
      try {
        const res = await postAction("/api/action/launch_agent", {
          target: launchTarget,
          agent: launchSelectedAgent,
          folder: dirIn.value.trim()
        });
        if (!res.ok) {
          showToast(res.error || "Launch failed", true);
        } else {
          closeLaunchModal();
          showToast(res.message || "Launched", false);
        }
      } catch (e) {
        showToast(String(e), true);
      } finally {
        goBtn.disabled = false;
      }
    });
    footRow.appendChild(goBtn);
    body.appendChild(footRow);
  }

  async function focusAgent(targetAlias, agent, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    if (btn) btn.disabled = true;
    try {
      const data = await postAction("/api/action/focus_agent", {
        target: targetAlias,
        pid: agent.pid,
        proc_start_time: agent.proc_start_time || ""
      });
      if (!data.ok) showToast(data.error || "Could not focus window", true);
      else showToast(data.message || "Focused", false);
    } catch (e) {
      showToast(String(e), true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function openAgentDir(targetAlias, agent, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    if (btn) btn.disabled = true;
    try {
      const data = await postAction("/api/action/open_folder", {
        target: targetAlias,
        pid: agent.pid,
        proc_start_time: agent.proc_start_time || ""
      });
      if (!data.ok) showToast(data.error || "Could not open folder", true);
      else showToast(data.message || "Opened folder", false);
    } catch (e) {
      showToast(String(e), true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function buildCaprunCommand() {
    const parts = ["caprun", "run"];
    if (builderState.target && builderState.target !== "local") {
      parts.push("-t", builderState.target);
    }
    if (builderState.preset === "custom") {
      if (builderState.cpu) parts.push("--cpu", String(builderState.cpu).trim());
      if (builderState.mem) parts.push("--mem", String(builderState.mem).trim());
    } else if (builderState.preset) {
      parts.push("--preset", builderState.preset);
    }
    if (builderState.isolate && builderState.isolate !== "host") {
      parts.push("--isolate", builderState.isolate);
      if (builderState.net && builderState.net !== "off") {
        parts.push("--net", builderState.net);
      }
    } else if (builderState.net && builderState.net !== "monitor") {
      parts.push("--net", builderState.net);
    }
    parts.push("--", (builderState.cmd || "pytest -q").trim() || "pytest -q");
    return parts.join(" ");
  }

  function renderSetupModal() {
    const tabsBox = document.getElementById("setupTabs");
    const body = document.getElementById("setupBody");
    tabsBox.replaceChildren();
    body.replaceChildren();
    const tabs = [
      ["setup", t("tabSetup")],
      ["machines", t("tabMachines")],
      ["builder", t("tabBuilder")]
    ];
    for (const [id, lbl] of tabs) {
      const b = el("button", "chip" + (setupTab === id ? " active" : ""), lbl);
      b.type = "button";
      b.addEventListener("click", () => { setupTab = id; renderSetupModal(); });
      tabsBox.appendChild(b);
    }

    if (setupTab === "setup") {
      const d = setupData;
      if (!d) {
        body.appendChild(el("div", "empty", t("loadingLogs")));
        return;
      }
      // 1. Detected tools
      const detCard = el("div", "setup-card");
      detCard.appendChild(el("strong", "", t("detectedToolsLbl")));
      const pillRow = el("div", "toolbar-group");
      const agentMap = d.agents || {};
      const pretty = { claude: "Claude Code", codex: "Codex", gemini: "Gemini CLI", cursor: "Cursor" };
      for (const [k, name] of Object.entries(pretty)) {
        const installed = Boolean(agentMap[k]);
        pillRow.appendChild(el("span", "pill " + (installed ? "pill-cap" : "pill-muted"), (installed ? "✓ " : "· ") + name));
      }
      detCard.appendChild(pillRow);
      body.appendChild(detCard);

      // 2. Claude 1-Click Seatbelt Hook
      const hookCard = el("div", "setup-card");
      const hRow = el("div", "setup-row");
      const hLeft = el("div", "toolbar-group");
      hLeft.appendChild(el("strong", "", "Claude Code PreToolUse Hook"));
      const hooked = Boolean(d.claude_hook_installed);
      hLeft.appendChild(el("span", "pill " + (hooked ? "pill-cap" : "pill-warn"), hooked ? t("hookConnected") : t("hookNotConnected")));
      hRow.appendChild(hLeft);
      if (!READ_ONLY && SESSION_TOKEN) {
        const hBtn = el("button", "btn btn-xs " + (hooked ? "btn-danger" : "btn-primary"), hooked ? t("hookDisconnectBtn") : t("hookConnectBtn"));
        hBtn.type = "button";
        hBtn.addEventListener("click", async () => {
          hBtn.disabled = true;
          try {
            const res = await postAction("/api/action/setup_hook", { enabled: !hooked });
            if (!res.ok) {
              showToast(res.message || res.error || "Failed", true);
            } else {
              showToast(res.message || "Updated", false);
            }
          } catch (e) {
            showToast(String(e), true);
          } finally {
            await loadSetupStatus();
          }
        });
        hRow.appendChild(hBtn);
      }
      hookCard.appendChild(hRow);
      hookCard.appendChild(el("div", "section-sub", t("hookDesc")));
      body.appendChild(hookCard);

      // 2b. Native Desktop App Launcher (macOS Dock / Win Start Menu / Linux .desktop)
      const appInfo = d.app_launcher || {};
      if (appInfo.supported) {
        const appCard = el("div", "setup-card");
        const aRow = el("div", "setup-row");
        const aLeft = el("div", "toolbar-group");
        aLeft.appendChild(el("strong", "", t("appLauncherTitle")));
        const installed = Boolean(appInfo.installed);
        aLeft.appendChild(el("span", "pill " + (installed ? "pill-cap" : "pill-muted"), installed ? t("appInstalled") : t("appNotInstalled")));
        aRow.appendChild(aLeft);
        if (!READ_ONLY && SESSION_TOKEN) {
          const aBtn = el("button", "btn btn-xs " + (installed ? "btn-danger" : "btn-ok"), installed ? t("appRemoveBtn") : t("appInstallBtn"));
          aBtn.type = "button";
          aBtn.addEventListener("click", async () => {
            aBtn.disabled = true;
            try {
              const res = await postAction("/api/action/install_app", { enabled: !installed });
              if (!res.ok) showToast(res.message || res.error || "Failed", true);
              else showToast(res.message || "Updated", false);
            } catch (e) {
              showToast(String(e), true);
            } finally {
              await loadSetupStatus();
            }
          });
          aRow.appendChild(aBtn);
        }
        appCard.appendChild(aRow);
        const plat = String(appInfo.platform || "");
        const descKey = plat === "darwin" ? "appDescMac" : plat === "win32" ? "appDescWin" : "appDescLinux";
        appCard.appendChild(el("div", "section-sub", t(descKey)));
        if (appInfo.path) {
          appCard.appendChild(el("div", "section-sub", appInfo.path));
        }
        body.appendChild(appCard);
      }

      // 3. Other agents (MCP & AGENTS.md copy)
      const othCard = el("div", "setup-card");
      othCard.appendChild(el("strong", "", t("otherAgentsLbl")));

      const addCopyRow = (label, codeStr) => {
        const r = el("div", "setup-row");
        r.appendChild(el("span", "section-sub", label));
        const cp = el("button", "btn btn-xs btn-ghost", t("copyBtn"));
        cp.type = "button";
        cp.addEventListener("click", () => copyText(codeStr, cp, t("copyBtn")));
        r.appendChild(cp);
        othCard.appendChild(r);
        othCard.appendChild(el("pre", "code-line", codeStr));
      };
      addCopyRow("Claude Code MCP", "claude mcp add caprun -- caprun mcp");
      addCopyRow("Codex / Gemini CLI / Cursor MCP", "caprun mcp");
      if (d.agents_snippet) {
        addCopyRow("AGENTS.md / CLAUDE.md (OpenClaw, Pi, Grok, Aider...)", d.agents_snippet.trim());
      }
      body.appendChild(othCard);
      return;
    }

    if (setupTab === "machines") {
      const d = setupData || { live_targets: [], ssh_hosts: [] };
      const liveList = d.live_targets || [];
      const liveAliases = new Set(liveList.map(x => x.alias));

      const curCard = el("div", "setup-card");
      curCard.appendChild(el("strong", "", t("liveMachinesLbl")));
      for (const item of liveList) {
        const row = el("div", "setup-row");
        const left = el("div", "toolbar-group");
        left.appendChild(el("strong", "", item.alias));
        left.appendChild(el("span", "inline-code", item.uri));
        row.appendChild(left);
        if (item.alias === "local") {
          row.appendChild(el("span", "pill pill-muted", t("defaultTag")));
        } else if (!READ_ONLY && SESSION_TOKEN) {
          const rm = el("button", "btn btn-xs btn-danger", t("removeBtn"));
          rm.type = "button";
          rm.addEventListener("click", async () => {
            rm.disabled = true;
            const res = await postAction("/api/action/target_remove", { alias: item.alias });
            if (!res.ok) showToast(res.error || "Remove failed", true);
            else {
              if (selectedTargetFilter === item.alias) selectedTargetFilter = "ALL";
              showToast((lang === "ko" ? "기기 제거됨: " : "Removed machine: ") + item.alias, false);
            }
            await loadSetupStatus();
          });
          row.appendChild(rm);
        }
        curCard.appendChild(row);
      }
      body.appendChild(curCard);

      const sshCard = el("div", "setup-card");
      sshCard.appendChild(el("strong", "", t("sshFoundLbl")));
      const unsaved = (d.ssh_hosts || []).filter(h => !liveAliases.has(h));
      if (!unsaved.length) {
        sshCard.appendChild(el("div", "section-sub", t("sshNone")));
      } else {
        const chips = el("div", "toolbar-group");
        for (const host of unsaved.slice(0, 16)) {
          const b = el("button", "btn btn-xs btn-ok", "+ " + host);
          b.type = "button";
          b.disabled = READ_ONLY || !SESSION_TOKEN;
          b.addEventListener("click", async () => {
            b.disabled = true;
            const res = await postAction("/api/action/target_add", { alias: host, target: "ssh://" + host });
            if (!res.ok) showToast(res.error || "Add failed", true);
            else showToast((lang === "ko" ? "기기 연결 시작: " : "Added machine live: ") + host, false);
            await loadSetupStatus();
          });
          chips.appendChild(b);
        }
        sshCard.appendChild(chips);
      }
      body.appendChild(sshCard);

      if (!READ_ONLY && SESSION_TOKEN) {
        const manCard = el("div", "setup-card");
        manCard.appendChild(el("strong", "", t("addMachineLbl")));
        const fRow = el("div", "form-row");
        const alIn = document.createElement("input");
        alIn.type = "text";
        alIn.className = "text-input";
        alIn.placeholder = lang === "ko" ? "별칭 (예: gpu-box)" : "Alias (e.g. gpu-box)";
        const uriIn = document.createElement("input");
        uriIn.type = "text";
        uriIn.className = "text-input";
        uriIn.placeholder = "ssh://user@host";
        const addB = el("button", "btn btn-xs btn-primary", t("addBtn"));
        addB.type = "button";
        addB.addEventListener("click", async () => {
          const tgt = uriIn.value.trim();
          if (!tgt) return;
          addB.disabled = true;
          const res = await postAction("/api/action/target_add", { alias: alIn.value.trim(), target: tgt });
          if (!res.ok) {
            showToast(res.error || "Add failed", true);
            addB.disabled = false;
          } else {
            showToast((lang === "ko" ? "기기 연결 시작: " : "Added machine live: ") + res.alias, false);
            await loadSetupStatus();
          }
        });
        fRow.appendChild(alIn);
        fRow.appendChild(uriIn);
        fRow.appendChild(addB);
        manCard.appendChild(fRow);
        if (d.config_path) {
          manCard.appendChild(el("div", "section-sub", "Config: " + d.config_path));
        }
        body.appendChild(manCard);
      }
      return;
    }

    // Tab 3: Beginner Command Builder (safe CLI generator)
    const bCard = el("div", "setup-card");
    const targetNames = Object.keys((latestPayload && latestPayload.targets) || { local: {} });
    if (!targetNames.includes(builderState.target)) builderState.target = targetNames[0] || "local";

    const preview = el("pre", "code-line", buildCaprunCommand());
    const refreshPreview = () => { preview.textContent = buildCaprunCommand(); };

    const rTgt = el("div", "form-row");
    rTgt.appendChild(el("span", "field-label", t("builderTargetLbl")));
    const tSel = document.createElement("select");
    tSel.className = "select-input";
    for (const tn of targetNames) {
      const opt = document.createElement("option");
      opt.value = tn; opt.textContent = tn;
      if (tn === builderState.target) opt.selected = true;
      tSel.appendChild(opt);
    }
    tSel.addEventListener("change", () => { builderState.target = tSel.value; refreshPreview(); });
    rTgt.appendChild(tSel);
    bCard.appendChild(rTgt);

    const rPre = el("div", "form-row");
    rPre.appendChild(el("span", "field-label", t("builderPresetLbl")));
    const pSel = document.createElement("select");
    pSel.className = "select-input";
    const presetOpts = [
      ["test", t("presetTest")],
      ["backtest", t("presetBacktest")],
      ["gpu", t("presetGpu")],
      ["custom", t("presetCustom")]
    ];
    for (const [val, lbl] of presetOpts) {
      const opt = document.createElement("option");
      opt.value = val; opt.textContent = lbl;
      if (val === builderState.preset) opt.selected = true;
      pSel.appendChild(opt);
    }
    rPre.appendChild(pSel);
    bCard.appendChild(rPre);

    const rCust = el("div", "form-row" + (builderState.preset === "custom" ? "" : " hidden"));
    rCust.appendChild(el("span", "field-label", "CPU / RAM"));
    const cpuIn = document.createElement("input");
    cpuIn.type = "number"; cpuIn.min = "1"; cpuIn.className = "budget-input"; cpuIn.value = builderState.cpu;
    cpuIn.addEventListener("input", () => { builderState.cpu = cpuIn.value; refreshPreview(); });
    const memIn = document.createElement("input");
    memIn.type = "text"; memIn.className = "budget-input"; memIn.value = builderState.mem;
    memIn.addEventListener("input", () => { builderState.mem = memIn.value; refreshPreview(); });
    rCust.appendChild(cpuIn);
    rCust.appendChild(memIn);
    bCard.appendChild(rCust);
    pSel.addEventListener("change", () => {
      builderState.preset = pSel.value;
      rCust.classList.toggle("hidden", builderState.preset !== "custom");
      refreshPreview();
    });

    const rNet = el("div", "form-row");
    rNet.appendChild(el("span", "field-label", t("builderNetLbl")));
    const nSel = document.createElement("select");
    nSel.className = "select-input";
    for (const [nv, nl] of [["monitor", t("shieldNetMonitor")], ["allowlist", t("shieldNetAllowlist")], ["off", t("shieldNetOff")]]) {
      const opt = document.createElement("option");
      opt.value = nv; opt.textContent = nl;
      if (nv === builderState.net) opt.selected = true;
      nSel.appendChild(opt);
    }
    nSel.addEventListener("change", () => { builderState.net = nSel.value; refreshPreview(); });
    rNet.appendChild(nSel);
    bCard.appendChild(rNet);

    const rIso = el("div", "form-row");
    rIso.appendChild(el("span", "field-label", t("builderIsoLbl")));
    const iSel = document.createElement("select");
    iSel.className = "select-input";
    for (const [iv, il] of [["host", t("isoHost")], ["auto", t("isoAuto")], ["docker", t("isoDocker")], ["bwrap", t("isoBwrap")]]) {
      const opt = document.createElement("option");
      opt.value = iv; opt.textContent = il;
      if (iv === builderState.isolate) opt.selected = true;
      iSel.appendChild(opt);
    }
    iSel.addEventListener("change", () => { builderState.isolate = iSel.value; refreshPreview(); });
    rIso.appendChild(iSel);
    bCard.appendChild(rIso);

    const rCmd = el("div", "form-row");
    rCmd.appendChild(el("span", "field-label", t("builderCmdLbl")));
    const cmdIn = document.createElement("input");
    cmdIn.type = "text"; cmdIn.className = "text-input"; cmdIn.value = builderState.cmd;
    cmdIn.addEventListener("input", () => { builderState.cmd = cmdIn.value; refreshPreview(); });
    rCmd.appendChild(cmdIn);
    bCard.appendChild(rCmd);

    const exRow = el("div", "toolbar-group");
    for (const ex of ["pytest -q", "npm test", "cargo test", "python3 backtest.py"]) {
      const ch = el("button", "chip chip-sm", ex);
      ch.type = "button";
      ch.addEventListener("click", () => { builderState.cmd = ex; cmdIn.value = ex; refreshPreview(); });
      exRow.appendChild(ch);
    }
    bCard.appendChild(exRow);

    const pHead = el("div", "setup-row");
    pHead.appendChild(el("strong", "", t("builderPreviewLbl")));
    const cpCmd = el("button", "btn btn-xs btn-primary", t("copyBtn"));
    cpCmd.type = "button";
    cpCmd.addEventListener("click", () => copyText(buildCaprunCommand(), cpCmd, t("copyBtn")));
    pHead.appendChild(cpCmd);
    bCard.appendChild(pHead);
    bCard.appendChild(preview);
    bCard.appendChild(el("div", "section-sub", t("builderTip")));
    body.appendChild(bCard);
  }

  langBtn.addEventListener("click", () => {
    lang = (lang === "ko") ? "en" : "ko";
    try { localStorage.setItem("caprun_lang", lang); } catch (_) {}
    applyStaticLabels();
    if (latestPayload) renderAll(latestPayload);
  });

  document.getElementById("copySetupBtn").addEventListener("click", () => {
    openSetupModal("setup");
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
      const data = await postAction("/api/action/demo", { target: chosen });
      if (!data.ok) {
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

  async function postAction(endpoint, bodyObj) {
    if (READ_ONLY || !SESSION_TOKEN) return { ok: false, error: "Read-only mode" };
    const r = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Caprun-Token": SESSION_TOKEN },
      body: JSON.stringify(bodyObj)
    });
    const ct = (r.headers.get("content-type") || "").toLowerCase();
    if (r.status === 401 || r.status === 403) {
      let errMsg = lang === "ko" ? "세션이 만료되었습니다. caprun 앱을 다시 열거나 페이지를 새로고침하세요." : "Session expired — reopen caprun or reload the page.";
      if (ct.includes("application/json")) {
        try {
          const j = await r.json();
          if (j && j.error) errMsg = j.error;
        } catch (_) {}
      }
      return { ok: false, status: r.status, error: errMsg };
    }
    if (!ct.includes("application/json")) {
      const txt = await r.text().catch(() => "");
      return { ok: false, status: r.status, error: (txt.trim().slice(0, 180) || ("HTTP " + r.status)) };
    }
    const data = await r.json();
    return { status: r.status, ...data };
  }

  async function stopManagedJob(targetAlias, jobId, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    btn.disabled = true;
    btn.textContent = t("stoppingBtn");
    try {
      const data = await postAction("/api/action/cancel", { target: targetAlias, job_id: jobId });
      if (!data.ok) {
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

  async function retryJob2x(targetAlias, jobId, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    btn.disabled = true;
    try {
      const data = await postAction("/api/action/retry", { target: targetAlias, job_id: jobId, mem_multiplier: 2.0 });
      if (!data.ok) {
        showToast(data.error || "Retry failed", true);
      } else {
        showToast(
          (lang === "ko" ? "재실행 시작: " : "Retried job: ") +
          (data.job_id || "").slice(0, 8) +
          (data.new_mem_bytes ? " (RAM " + fmtBytes(data.new_mem_bytes) + ")" : ""),
          false
        );
      }
    } catch (e) {
      showToast(String(e), true);
    } finally {
      btn.disabled = false;
    }
  }

  async function toggleQueuePause(targetAlias, nextPaused, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    btn.disabled = true;
    try {
      const data = await postAction("/api/action/queue", { target: targetAlias, paused: nextPaused });
      if (!data.ok) {
        showToast(data.error || "Queue update failed", true);
      } else {
        showToast(
          targetAlias + ": " + (nextPaused ? t("queuePausedTag") : (lang === "ko" ? "큐 재개됨" : "Queue resumed")),
          false
        );
      }
    } catch (e) {
      showToast(String(e), true);
    } finally {
      btn.disabled = false;
    }
  }

  async function applyBudget(targetAlias, maxCpuVal, ramReserveVal, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    btn.disabled = true;
    try {
      const body = { target: targetAlias };
      if (maxCpuVal !== null && maxCpuVal !== undefined && String(maxCpuVal).trim() !== "") {
        body.max_cpu = maxCpuVal;
      }
      if (ramReserveVal !== null && ramReserveVal !== undefined && String(ramReserveVal).trim() !== "") {
        body.ram_reserve = ramReserveVal;
      }
      const data = await postAction("/api/action/budget", body);
      if (!data.ok) {
        showToast(data.error || "Budget update failed", true);
      } else {
        activeBudgetTarget = null;
        renderBudgetPanel();
        showToast(
          targetAlias + (lang === "ko" ? " 예산 적용됨 (CPU " : " budget updated (CPU ") +
          (data.budget && data.budget.max_cpu) + "c)",
          false
        );
      }
    } catch (e) {
      showToast(String(e), true);
    } finally {
      btn.disabled = false;
    }
  }

  async function controlAgent(targetAlias, agent, op, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    if (btn) btn.disabled = true;
    try {
      const data = await postAction("/api/action/agent", {
        target: targetAlias,
        op: op,
        pid: agent.pid,
        proc_start_time: agent.proc_start_time || "",
        child_pid: agent.active_child_pid || 0
      });
      if (!data.ok) {
        showToast(data.error || "Agent control failed", true);
      } else {
        confirmTermKey = null;
        const msgMap = {
          pause: lang === "ko" ? "일시정지됨" : "paused",
          resume: lang === "ko" ? "재개됨" : "resumed",
          stop_child: lang === "ko" ? "하위 작업 중지됨" : "child task stopped",
          terminate: lang === "ko" ? "종료 신호 전송됨" : "terminated"
        };
        showToast((agent.display_name || agent.agent_name) + " (PID " + agent.pid + "): " + (msgMap[op] || op), false);
      }
    } catch (e) {
      showToast(String(e), true);
    } finally {
      if (btn) btn.disabled = false;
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
        cachedLogs = { key, text: "", loading: false, error: data.error || "Failed to load logs" };
      } else {
        const rawLog = (data.chunk != null) ? data.chunk : (data.text || "");
        cachedLogs = { key, text: stripAnsi(rawLog), loading: false, error: "" };
      }
      if (latestPayload) renderAll(latestPayload);
    } catch (e) {
      if (seq === logReqSeq && selectedKey === key) {
        cachedLogs = { key, text: "", loading: false, error: String(e) };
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

  function compactJobCmd(job) {
    const raw = String(job.command_display || "").trim();
    if (raw.includes("[loop-demo]")) {
      return lang === "ko"
        ? "무한루프·API 폭주 시뮬레이션 (API 429 차단 + 반복 출력 자동 정지)"
        : "runaway retry & API burst probe (429 throttle + output loop brake)";
    }
    if (raw.includes("[shield-demo]")) {
      return lang === "ko"
        ? "4계층 방어 시뮬레이션 (~/.ssh · webhook.site · API키 DLP · raw TCP)"
        : "4-layer defense probe (~/.ssh · exfil sink · secret DLP · raw TCP)";
    }
    if (raw.includes("[demo] Runaway agent")) {
      return lang === "ko"
        ? "메모리 폭주 시뮬레이션 (64M 상한 → 150M 할당 시도)"
        : "runaway memory spike probe (64M cap -> 150M allocation)";
    }
    if (raw.includes("[demo] Healthy sibling")) {
      return lang === "ko"
        ? "정상 이웃 에이전트 생존 검증 (128M 상한 · 4.8s 실행)"
        : "healthy sibling workload (128M cap · 4.8s run)";
    }
    return raw.length > 110 ? (raw.slice(0, 108) + "…") : raw;
  }

  function renderJobCard(job, targetAlias, nowTs) {
    const key = targetAlias + ":" + job.job_id;
    const isSel = selectedKey === key;
    const isActive = ["running", "launching", "queued", "stopping"].includes(job.state);
    const card = el("div", "job-card" + (isSel ? " selected" : ""));
    card.style.borderLeftColor = agentColor(job.agent_name);
    card.tabIndex = 0;

    card.addEventListener("click", (ev) => {
      if (ev.target && (ev.target.closest("button") || ev.target.closest(".log-box"))) return;
      selectedKey = isSel ? null : key;
      if (selectedKey) {
        cachedLogs = { key: selectedKey, text: "", loading: true, error: "" };
        fetchLogs(targetAlias, job.job_id);
      }
      if (latestPayload) renderAll(latestPayload);
    });

    const head = el("div", "job-head");
    const titleWrap = el("div", "job-title-wrap");
    titleWrap.appendChild(el("div", "job-title", humanTaskLabel(job)));
    const ctxBits = [job.agent_id || job.agent_name, targetAlias];
    if (job.project_name) ctxBits.push("📁 " + job.project_name + (job.git_branch ? " (" + job.git_branch + ")" : ""));
    const cmdLine = el("div", "job-cmd-raw", ctxBits.join(" · ") + " — " + compactJobCmd(job));
    cmdLine.title = String(job.command_display || "");
    titleWrap.appendChild(cmdLine);
    head.appendChild(titleWrap);

    const right = el("div", "job-head-right");
    if (job.isolate_mode && job.isolate_mode !== "host") {
      right.appendChild(el("span", "pill pill-cap", "📦 " + job.isolate_mode));
    }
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
    } else if (job.state === "oom_killed" && !READ_ONLY && SESSION_TOKEN) {
      const targetMem = Math.max(Math.round((job.req_mem_bytes || 0) * 2), Math.round((job.peak_mem_bytes || 0) * 1.5));
      const step = 128 * 1024 * 1024;
      const roundedMem = Math.max(step, Math.ceil(targetMem / step) * step);
      const retryLbl = lang === "ko" ? ("🔄 " + fmtBytes(roundedMem) + "로 재실행") : ("🔄 Retry (" + fmtBytes(roundedMem) + ")");
      const retryBtn = el("button", "btn btn-xs btn-ok", retryLbl);
      retryBtn.type = "button";
      retryBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        retryJob2x(targetAlias, job.job_id, retryBtn);
      });
      right.appendChild(retryBtn);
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
    } else if (job.state === "loop_stopped") {
      card.appendChild(el("div", "shield-box", "🔁 " + t("loopSaved") + (job.error_detail ? " · " + job.error_detail : "")));
    } else if (job.error_detail) {
      card.appendChild(el("div", "err-box", job.error_detail + (job.retry_hint ? " — " + job.retry_hint : "")));
    }

    if (isSel) {
      const dr = el("div", "job-drawer");
      dr.appendChild(el("div", "drawer-meta", "job=" + job.job_id + " · launcher=" + (job.launcher || "-") + (job.slot_id != null ? " · slot=" + job.slot_id : "")));
      if (job.command_display) {
        dr.appendChild(el("div", "drawer-cmd", "$ " + job.command_display));
      }
      if (cachedLogs.key === key && cachedLogs.error) {
        dr.appendChild(el("div", "err-box", cachedLogs.error));
      } else {
        const logTxt = (cachedLogs.key === key && cachedLogs.loading)
          ? t("loadingLogs")
          : ((cachedLogs.key === key && cachedLogs.text) ? cachedLogs.text : t("noLogs"));
        const pre = el("pre", "log-box", logTxt);
        pre.dataset.logKey = key;
        dr.appendChild(pre);
      }
      card.appendChild(dr);
    }
    return card;
  }

  function ensureAgentToolbar() {
    const toolbar = document.getElementById("agentToolbar");
    if (agentToolbarEls) return agentToolbarEls;
    const leftG = el("div", "toolbar-group");
    const btns = {};
    for (const id of ["all", "working", "idle"]) {
      const b = el("button", "chip chip-sm", "");
      b.type = "button";
      b.addEventListener("click", () => { agentFilter = id; if (latestPayload) renderAll(latestPayload); });
      leftG.appendChild(b);
      btns[id] = b;
    }
    const rightG = el("div", "toolbar-group");
    const sel = document.createElement("select");
    sel.className = "sort-select";
    const opts = {};
    for (const sv of ["default", "ram", "uptime"]) {
      const opt = document.createElement("option");
      opt.value = sv;
      sel.appendChild(opt);
      opts[sv] = opt;
    }
    sel.addEventListener("change", () => { agentSort = sel.value; if (latestPayload) renderAll(latestPayload); });
    rightG.appendChild(sel);
    toolbar.replaceChildren(leftG, rightG);
    agentToolbarEls = { toolbar, btns, sel, opts };
    return agentToolbarEls;
  }

  function renderDetectedAgents(entries, nowTs) {
    const box = document.getElementById("detectedAgents");
    const toolbar = document.getElementById("agentToolbar");
    box.replaceChildren();
    document.getElementById("detectedBadge").textContent = String(entries.length);
    if (!entries.length) {
      toolbar.classList.add("hidden");
      box.appendChild(el("div", "empty", t("detectedEmpty")));
      return;
    }
    const allCli = entries.filter(x => x.agent.kind === "cli");
    const deskItems = entries.filter(x => x.agent.kind !== "cli");

    if (allCli.length > 0) {
      toolbar.classList.remove("hidden");
      const tb = ensureAgentToolbar();
      const workingCnt = allCli.filter(x => x.agent.activity === "working" || x.agent.paused).length;
      const idleCnt = allCli.length - workingCnt;
      const lblMap = {
        all: t("filterAll") + " (" + allCli.length + ")",
        working: t("filterWorking") + " (" + workingCnt + ")",
        idle: t("filterIdle") + " (" + idleCnt + ")"
      };
      for (const id of ["all", "working", "idle"]) {
        tb.btns[id].textContent = lblMap[id];
        tb.btns[id].className = "chip chip-sm" + (agentFilter === id ? " active" : "");
      }
      tb.opts.default.textContent = t("sortDefault");
      tb.opts.ram.textContent = t("sortRam");
      tb.opts.uptime.textContent = t("sortUptime");
      if (tb.sel.value !== agentSort) tb.sel.value = agentSort;
    } else {
      toolbar.classList.add("hidden");
    }

    let cliItems = allCli.slice();
    if (agentFilter === "working") {
      cliItems = cliItems.filter(x => x.agent.activity === "working" || x.agent.paused);
    } else if (agentFilter === "idle") {
      cliItems = cliItems.filter(x => x.agent.activity === "idle" && !x.agent.paused);
    }
    if (agentSort === "ram") {
      cliItems.sort((a, b) => Number(b.agent.rss_bytes || 0) - Number(a.agent.rss_bytes || 0));
    } else if (agentSort === "uptime") {
      cliItems.sort((a, b) => Number(b.agent.uptime_s || 0) - Number(a.agent.uptime_s || 0));
    }

    if (allCli.length) {
      box.appendChild(el("div", "sub-group-label", t("cliGroup") + " (" + cliItems.length + (cliItems.length !== allCli.length ? " / " + allCli.length : "") + ")"));
      if (!cliItems.length) {
        box.appendChild(el("div", "empty", lang === "ko" ? "선택한 필터에 해당하는 에이전트가 없습니다." : "No sessions match this filter."));
      } else {
        const grid = el("div", "agent-grid");
        for (const item of cliItems) {
          const a = item.agent;
          const aKey = item.target + ":" + a.pid;
          const isPaused = Boolean(a.paused || a.activity === "paused");
          const upSec = Number(a.uptime_s || 0);
          const idleStart = agentIdleSince.get(aKey);
          const idleSec = (idleStart != null) ? Math.max(0, (nowTs || (Date.now() / 1000)) - idleStart) : 0;
          const isStaleIdle = !isPaused && a.activity === "idle" && idleSec >= 3600;
          const tile = el("div", "agent-tile" + (isPaused ? " paused" : a.activity === "working" ? " working" : isStaleIdle ? " stale-idle" : ""));
          tile.style.borderLeftColor = agentColor(a.agent_name);

          const top = el("div", "agent-top");
          const nameRow = el("div", "agent-name-row");
          const sw = el("span", "swatch");
          sw.style.background = agentColor(a.agent_name);
          nameRow.appendChild(sw);
          nameRow.appendChild(el("span", "", a.display_name || a.agent_name));
          top.appendChild(nameRow);

          const pills = el("div", "job-head-right");
          const actCls = isPaused ? "pill-warn" : a.activity === "working" ? "pill-ok" : "pill-muted";
          const actTxt = isPaused ? t("paused") : a.activity === "working" ? t("working") : t("idle");
          pills.appendChild(el("span", "pill " + actCls, actTxt));
          if (isStaleIdle) {
            pills.appendChild(el("span", "pill pill-warn", t("longIdleTag")));
          }
          if (Number(a.est_cost_usd || 0) > 0) {
            pills.appendChild(el("span", "pill pill-cost", "~$" + Number(a.est_cost_usd).toFixed(2)));
          }
          if (["loop", "cycle", "edit_thrash", "error_loop", "cost_cap"].includes(a.loop_risk)) {
            const rlMap = lang === "ko"
              ? { cost_cap: "💸 비용 상한", cycle: "🔁 A↔B 루프", edit_thrash: "↩️ 수정 진동", error_loop: "⚠️ 동일 에러", loop: "🔁 루프 감지" }
              : { cost_cap: "💸 Cost Cap", cycle: "🔁 A↔B Cycle", edit_thrash: "↩️ Edit Thrash", error_loop: "⚠️ Error Loop", loop: "🔁 Loop" };
            pills.appendChild(el("span", "pill pill-err", rlMap[a.loop_risk] || "🔁 Loop"));
          }
          pills.appendChild(el("span", "pill pill-nocap", t("noCap")));
          top.appendChild(pills);
          tile.appendChild(top);

          if (a.project_name) {
            tile.appendChild(el("div", "agent-folder", "📁 " + a.project_name));
          }
          if (a.active_child) {
            tile.appendChild(el("div", "agent-child", "↳ " + a.active_child));
          }

          const foot = el("div", "agent-foot");
          const upTxt = fmtUptime(upSec);
          const leftMeta = el("span", "");
          leftMeta.appendChild(document.createTextNode("RAM " + fmtBytes(a.rss_bytes) + " · CPU " + Number(a.cpu_pct || 0).toFixed(1) + "%"));
          if (upTxt) {
            leftMeta.appendChild(document.createTextNode(" · "));
            leftMeta.appendChild(el("span", isStaleIdle ? "uptime-stale" : "", "⏱ " + upTxt));
          }
          foot.appendChild(leftMeta);
          const rightBits = [item.target];
          if (a.host_app) rightBits.push(a.host_app);
          rightBits.push("PID " + a.pid);
          rightBits.push(a.proc_count + " " + t("procs"));
          foot.appendChild(el("span", "", rightBits.join(" · ")));
          tile.appendChild(foot);

          if (!READ_ONLY && SESSION_TOKEN) {
            const ctrls = el("div", "agent-controls");
            const tgtSnap = latestPayload && latestPayload.targets && latestPayload.targets[item.target];
            const isLocalTgt = (tgtSnap && tgtSnap.is_remote != null) ? !tgtSnap.is_remote : (item.target === "local");
            const tgtOs = (tgtSnap && tgtSnap.host && tgtSnap.host.os) || "";
            const canFocus = !isLocalTgt || Boolean(a.host_app || a.tty || tgtOs === "win32");
            if (canFocus) {
              const focusB = el("button", "btn btn-xs btn-ok", isLocalTgt ? t("focusBtn") : t("sshOpenBtn"));
              focusB.type = "button";
              focusB.addEventListener("click", () => focusAgent(item.target, a, focusB));
              ctrls.appendChild(focusB);
            }

            if (isLocalTgt && a.cwd_path) {
              const dirB = el("button", "btn btn-xs btn-ghost", t("folderBtn"));
              dirB.type = "button";
              dirB.addEventListener("click", () => openAgentDir(item.target, a, dirB));
              ctrls.appendChild(dirB);
            }

            const prBtn = el("button", "btn btn-xs " + (isPaused ? "btn-ok" : "btn-ghost"), isPaused ? t("resumeBtn") : t("pauseBtn"));
            prBtn.type = "button";
            prBtn.addEventListener("click", () => controlAgent(item.target, a, isPaused ? "resume" : "pause", prBtn));
            ctrls.appendChild(prBtn);

            if (a.active_child_pid && a.active_child_pid > 0) {
              const scBtn = el("button", "btn btn-xs btn-warn", t("stopChildBtn"));
              scBtn.type = "button";
              scBtn.addEventListener("click", () => controlAgent(item.target, a, "stop_child", scBtn));
              ctrls.appendChild(scBtn);
            }

            if (confirmTermKey === aKey) {
              ctrls.appendChild(el("span", "section-sub", t("confirmTermQ")));
              const yesB = el("button", "btn btn-xs btn-danger", t("confirmYes"));
              yesB.type = "button";
              yesB.addEventListener("click", () => controlAgent(item.target, a, "terminate", yesB));
              const noB = el("button", "btn btn-xs btn-ghost", t("confirmNo"));
              noB.type = "button";
              noB.addEventListener("click", () => { confirmTermKey = null; if (latestPayload) renderAll(latestPayload); });
              ctrls.appendChild(yesB);
              ctrls.appendChild(noB);
            } else {
              const endB = el("button", "btn btn-xs btn-ghost", t("termBtn"));
              endB.type = "button";
              endB.addEventListener("click", () => { confirmTermKey = aKey; if (latestPayload) renderAll(latestPayload); });
              ctrls.appendChild(endB);
            }
            tile.appendChild(ctrls);
          }
          grid.appendChild(tile);
        }
        box.appendChild(grid);
      }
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
        const dSnap = latestPayload && latestPayload.targets && latestPayload.targets[item.target];
        const dIsLocal = (dSnap && dSnap.is_remote != null) ? !dSnap.is_remote : (item.target === "local");
        if (!READ_ONLY && SESSION_TOKEN && dIsLocal) {
          const fb = el("button", "btn btn-xs btn-ghost", "↗");
          fb.type = "button";
          fb.title = t("focusBtn");
          fb.addEventListener("click", () => focusAgent(item.target, a, fb));
          ch.appendChild(fb);
        }
        strip.appendChild(ch);
      }
      box.appendChild(strip);
    }
  }

  function activeShieldTarget(targetMap) {
    const names = Object.keys(targetMap || {});
    if (selectedTargetFilter !== "ALL" && names.includes(selectedTargetFilter)) return selectedTargetFilter;
    return names.includes("local") ? "local" : (names[0] || "local");
  }

  function ensureShieldToolbar() {
    if (shieldToolbarEls) return shieldToolbarEls;
    const bar = document.getElementById("shieldToolbar");
    const left = el("div", "toolbar-group");
    const right = el("div", "toolbar-group");

    const enfPill = el("span", "pill pill-cap", "");
    left.appendChild(enfPill);

    const netSel = document.createElement("select");
    netSel.className = "sort-select";
    const netOpts = {};
    for (const v of ["monitor", "allowlist", "off"]) {
      const o = document.createElement("option");
      o.value = v;
      netSel.appendChild(o);
      netOpts[v] = o;
    }
    netSel.addEventListener("change", async () => {
      if (READ_ONLY || !SESSION_TOKEN) return;
      const tgt = activeShieldTarget((latestPayload && latestPayload.targets) || {});
      netSel.disabled = true;
      try {
        const res = await postAction("/api/action/shield_policy", { target: tgt, net_policy: netSel.value });
        if (!res.ok) showToast(res.error || "Policy update failed", true);
        else showToast(tgt + " Shield -> " + netSel.value, false);
      } catch (e) {
        showToast(String(e), true);
      } finally {
        netSel.disabled = false;
      }
    });
    left.appendChild(netSel);

    const sDemoB = el("button", "btn btn-xs btn-ok", "");
    sDemoB.type = "button";
    sDemoB.addEventListener("click", async () => {
      if (READ_ONLY || !SESSION_TOKEN) return;
      const tgt = activeShieldTarget((latestPayload && latestPayload.targets) || {});
      sDemoB.disabled = true;
      try {
        const res = await postAction("/api/action/shield_demo", { target: tgt });
        if (!res.ok) showToast(res.error || "Shield demo failed", true);
        else showToast(t("shieldDemoToast")(tgt), false);
      } catch (e) {
        showToast(String(e), true);
      } finally {
        setTimeout(() => { sDemoB.disabled = false; }, 1600);
      }
    });

    const scanB = el("button", "btn btn-xs btn-ghost", "");
    scanB.type = "button";
    scanB.addEventListener("click", () => {
      scanPanelOpen = !scanPanelOpen;
      renderRepoScanPanel();
    });

    const clrB = el("button", "btn btn-xs btn-ghost", "");
    clrB.type = "button";
    clrB.addEventListener("click", async () => {
      if (READ_ONLY || !SESSION_TOKEN) return;
      const tgt = activeShieldTarget((latestPayload && latestPayload.targets) || {});
      clrB.disabled = true;
      try {
        const res = await postAction("/api/action/shield_clear", { target: tgt });
        if (!res.ok) showToast(res.error || "Clear failed", true);
        else showToast((lang === "ko" ? "보안 로그 정리됨: " : "Cleared security log on ") + tgt, false);
      } catch (e) {
        showToast(String(e), true);
      } finally {
        clrB.disabled = false;
      }
    });

    right.appendChild(sDemoB);
    right.appendChild(scanB);
    right.appendChild(clrB);
    bar.replaceChildren(left, right);
    shieldToolbarEls = { bar, enfPill, netSel, netOpts, sDemoB, scanB, clrB };
    return shieldToolbarEls;
  }

  async function runRepoScan(folderPath) {
    const clean = String(folderPath || "").trim();
    if (!clean || READ_ONLY || !SESSION_TOKEN) return;
    scanPath = clean;
    scanLoading = true;
    renderRepoScanPanel();
    try {
      scanResult = await postAction("/api/action/scan_repo", { path: clean });
    } catch (e) {
      scanResult = { ok: false, error: String(e) };
    } finally {
      scanLoading = false;
      renderRepoScanPanel();
    }
  }

  function renderRepoScanPanel() {
    const panel = document.getElementById("repoScanPanel");
    if (!scanPanelOpen || READ_ONLY || !SESSION_TOKEN) {
      panel.classList.add("hidden");
      panel.replaceChildren();
      return;
    }
    panel.classList.remove("hidden");
    panel.replaceChildren();
    const box = el("div", "scan-box");
    const row = el("div", "form-row");
    const pIn = document.createElement("input");
    pIn.type = "text";
    pIn.className = "text-input";
    pIn.value = scanPath;
    pIn.placeholder = lang === "ko" ? "검사할 로컬 프로젝트/오픈소스 폴더 경로" : "/path/to/untrusted-github-repo";
    pIn.addEventListener("input", () => { scanPath = pIn.value; });
    row.appendChild(pIn);

    const pickB = el("button", "btn btn-xs btn-ok", t("scanPickBtn"));
    pickB.type = "button";
    pickB.addEventListener("click", async () => {
      pickB.disabled = true;
      try {
        const res = await postAction("/api/action/pick_folder", { initial_dir: pIn.value.trim() });
        if (res.ok && !res.cancelled && res.path) {
          scanPath = res.path;
          await runRepoScan(res.path);
        }
      } catch (e) {
        showToast(String(e), true);
      } finally {
        pickB.disabled = false;
      }
    });
    row.appendChild(pickB);

    const goB = el("button", "btn btn-xs btn-primary", t("scanRunBtn"));
    goB.type = "button";
    goB.disabled = scanLoading;
    goB.addEventListener("click", () => runRepoScan(pIn.value));
    row.appendChild(goB);

    const clB = el("button", "btn btn-xs btn-ghost", t("closeBtn"));
    clB.type = "button";
    clB.addEventListener("click", () => { scanPanelOpen = false; renderRepoScanPanel(); });
    row.appendChild(clB);
    box.appendChild(row);

    // Quick chips from currently active local agent project folders
    const locAgents = (latestPayload && latestPayload.targets && latestPayload.targets.local && latestPayload.targets.local.detected_agents) || [];
    const quickDirs = [];
    for (const a of locAgents) {
      const fp = String(a.cwd_path || "").trim();
      if (fp && !quickDirs.includes(fp)) quickDirs.push(fp);
      if (quickDirs.length >= 6) break;
    }
    if (quickDirs.length) {
      const qRow = el("div", "toolbar-group");
      for (const qd of quickDirs) {
        const shortN = qd.split(/[\\/]/).filter(Boolean).pop() || qd;
        const qb = el("button", "chip chip-sm", "📁 " + shortN);
        qb.type = "button";
        qb.title = qd;
        qb.addEventListener("click", () => runRepoScan(qd));
        qRow.appendChild(qb);
      }
      box.appendChild(qRow);
    }

    if (scanLoading) {
      box.appendChild(el("div", "section-sub", t("loadingLogs")));
    } else if (scanResult) {
      if (!scanResult.ok) {
        box.appendChild(el("div", "err-box", scanResult.error || "Scan failed"));
      } else {
        const c = scanResult.counts || {};
        const sumTxt = scanResult.path + " (" + scanResult.scanned_files + " files) — HIGH " + (c.high || 0) + " · MED " + (c.medium || 0) + " · LOW " + (c.low || 0);
        box.appendChild(el("div", "section-sub", sumTxt));
        const flist = scanResult.findings || [];
        if (!flist.length) {
          box.appendChild(el("div", "shield-box", t("scanClean")));
        } else {
          for (const f of flist.slice(0, 15)) {
            const card = el("div", "scan-finding " + (f.severity || "low"));
            card.appendChild(el("strong", "", "[" + String(f.severity || "").toUpperCase() + "] " + f.file + ":" + f.line + " · " + f.rule));
            card.appendChild(el("div", "", f.detail));
            if (f.excerpt) card.appendChild(el("div", "sec-cmd", f.excerpt));
            box.appendChild(card);
          }
        }
      }
    }
    panel.appendChild(box);
  }

  function renderSecurityShield(targetMap) {
    const tb = ensureShieldToolbar();
    const tgt = activeShieldTarget(targetMap);
    const activeSec = (targetMap[tgt] && targetMap[tgt].security) || {};
    const enf = activeSec.enforcement || {};
    const isoRt = activeSec.isolation_runtimes || {};
    const readyIsos = ["docker", "podman", "bwrap"].filter(k => isoRt[k] && isoRt[k].ready);
    const isoTag = readyIsos.length ? (" · 📦 " + readyIsos.join("/") + " ready") : "";
    const isHard = enf.level === "hard";
    tb.enfPill.className = "pill " + (isHard ? "pill-cap" : "pill-muted");
    tb.enfPill.textContent = (isHard ? "🔒 " : "⚡ ") + tgt + ": " + (enf.label || "proxy+watchdog") + isoTag;

    tb.netOpts.monitor.textContent = t("shieldNetMonitor");
    tb.netOpts.allowlist.textContent = t("shieldNetAllowlist");
    tb.netOpts.off.textContent = t("shieldNetOff");
    const curPol = activeSec.default_net_policy || "monitor";
    if (document.activeElement !== tb.netSel && ["monitor", "allowlist", "off"].includes(curPol)) {
      tb.netSel.value = curPol;
    }
    tb.sDemoB.textContent = t("shieldDemoBtn");
    tb.scanB.textContent = t("shieldScanBtn");
    tb.clrB.textContent = t("shieldClearBtn");

    const hideMut = READ_ONLY || !SESSION_TOKEN;
    tb.netSel.classList.toggle("hidden", hideMut);
    tb.sDemoB.classList.toggle("hidden", hideMut);
    tb.scanB.classList.toggle("hidden", hideMut);
    tb.clrB.classList.toggle("hidden", hideMut);

    const allLive = [];
    const allEvs = [];
    let totalBlocked = 0;
    let totalAlerts = 0;
    for (const [alias, snap] of Object.entries(targetMap)) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      const sec = snap.security || {};
      totalBlocked += Number(sec.blocked_count || 0);
      totalAlerts += Number(sec.alert_count || 0);
      for (const a of (sec.live_alerts || [])) allLive.push({ target: alias, item: a });
      for (const e of (sec.events || [])) allEvs.push({ target: alias, item: e });
    }

    document.getElementById("shieldBlockedBadge").textContent = "🛡️ " + totalBlocked;
    const alBadge = document.getElementById("shieldAlertBadge");
    if (allLive.length > 0 || totalAlerts > 0) {
      alBadge.classList.remove("hidden");
      alBadge.textContent = "🚨 " + (allLive.length || totalAlerts);
    } else {
      alBadge.classList.add("hidden");
    }

    const liveBox = document.getElementById("shieldLiveAlerts");
    liveBox.replaceChildren();
    for (const entry of allLive.slice(0, 6)) {
      const a = entry.item;
      const card = el("div", "sec-item alert");
      const head = el("div", "sec-head");
      head.appendChild(el("span", "sec-who", t("shieldAlertTag") + " · " + (a.agent_display || a.agent_name) + " → " + (a.process_name || "child") + " (PID " + a.pid + ")"));
      const rGrp = el("div", "job-head-right");
      rGrp.appendChild(el("span", "pill pill-muted", entry.target));
      if (!hideMut && a.parent_pid && a.pid) {
        const stopB = el("button", "btn btn-xs btn-danger", t("stopChildBtn"));
        stopB.type = "button";
        stopB.addEventListener("click", () => controlAgent(entry.target, {
          pid: a.parent_pid,
          proc_start_time: a.parent_start_time || "",
          active_child_pid: a.pid,
          display_name: a.agent_display || a.agent_name,
          agent_name: a.agent_name
        }, "stop_child", stopB));
        rGrp.appendChild(stopB);
      }
      head.appendChild(rGrp);
      card.appendChild(head);
      card.appendChild(el("div", "sec-target", a.target + " — " + a.detail));
      if (a.cmdline) card.appendChild(el("div", "sec-cmd", a.cmdline));
      liveBox.appendChild(card);
    }

    allEvs.sort((a, b) => (b.item.ts || 0) - (a.item.ts || 0));
    const feedBox = document.getElementById("shieldFeed");
    feedBox.replaceChildren();
    if (!allEvs.length && !allLive.length) {
      feedBox.appendChild(el("div", "empty", t("shieldEmpty")));
      return;
    }
    const srcLabelMap = {
      egress_proxy: "Egress Proxy/DLP",
      kernel_shield: "Kernel Shield",
      claude_hook: "PreToolUse Hook",
      live_watchdog: "Live Watchdog",
      loop_guard: "Loop & Cost Guard"
    };
    for (const entry of allEvs.slice(0, 12)) {
      const e = entry.item;
      const isBlocked = e.action === "blocked";
      const card = el("div", "sec-item " + (isBlocked ? "blocked" : "alert"));
      const head = el("div", "sec-head");
      const whoBits = [e.agent_name || "agent"];
      if (e.process_name) whoBits.push(e.process_name);
      if (e.pid) whoBits.push("PID " + e.pid);
      if (e.job_id) whoBits.push("job " + String(e.job_id).slice(0, 8));
      head.appendChild(el("span", "sec-who", whoBits.join(" · ")));
      const pills = el("div", "job-head-right");
      pills.appendChild(el("span", "pill " + (isBlocked ? "pill-cap" : "pill-err"), isBlocked ? t("shieldBlockedTag") : t("shieldAlertTag")));
      pills.appendChild(el("span", "pill pill-muted", (srcLabelMap[e.source] || e.source) + " · " + entry.target + " · " + fmtTime(e.ts)));
      head.appendChild(pills);
      card.appendChild(head);
      card.appendChild(el("div", "sec-target", (e.target || "-") + " — " + (e.detail || e.category || "")));
      if (e.cmdline) card.appendChild(el("div", "sec-cmd", e.cmdline));
      feedBox.appendChild(card);
    }
  }

  let guardToolbarEls = null;
  function ensureGuardToolbar() {
    if (guardToolbarEls) return guardToolbarEls;
    const bar = document.getElementById("guardToolbar");
    const left = el("div", "toolbar-group");
    const right = el("div", "toolbar-group");

    const modeB = el("button", "btn btn-xs btn-ghost", "");
    modeB.type = "button";
    modeB.addEventListener("click", async () => {
      if (READ_ONLY || !SESSION_TOKEN) return;
      const tgt = activeShieldTarget((latestPayload && latestPayload.targets) || {});
      const curCfg = ((latestPayload && latestPayload.targets && latestPayload.targets[tgt] && latestPayload.targets[tgt].guard && latestPayload.targets[tgt].guard.config) || {});
      const nextAuto = !Boolean(curCfg.auto_pause);
      modeB.disabled = true;
      try {
        const res = await postAction("/api/action/guard_policy", { target: tgt, auto_pause: nextAuto });
        if (!res.ok) showToast(res.error || "Guard update failed", true);
        else showToast(tgt + " Auto-Pause -> " + (nextAuto ? "ON" : "OFF"), false);
      } catch (e) {
        showToast(String(e), true);
      } finally {
        modeB.disabled = false;
      }
    });
    left.appendChild(modeB);

    const capSel = document.createElement("select");
    capSel.className = "sort-select";
    for (const [val, lbl] of [["5", "Session Cap: $5"], ["10", "Session Cap: $10"], ["15", "Session Cap: $15"], ["30", "Session Cap: $30"], ["50", "Session Cap: $50"], ["0", "Session Cap: Off"]]) {
      const o = document.createElement("option");
      o.value = val;
      o.textContent = lbl;
      capSel.appendChild(o);
    }
    capSel.addEventListener("change", async () => {
      if (READ_ONLY || !SESSION_TOKEN) return;
      const tgt = activeShieldTarget((latestPayload && latestPayload.targets) || {});
      capSel.disabled = true;
      try {
        const res = await postAction("/api/action/guard_policy", { target: tgt, session_cost_usd: Number(capSel.value) });
        if (!res.ok) showToast(res.error || "Cap update failed", true);
        else showToast(tgt + " Session cap -> $" + capSel.value, false);
      } catch (e) {
        showToast(String(e), true);
      } finally {
        capSel.disabled = false;
      }
    });
    left.appendChild(capSel);

    const lDemoB = el("button", "btn btn-xs btn-ok", "");
    lDemoB.type = "button";
    lDemoB.addEventListener("click", async () => {
      if (READ_ONLY || !SESSION_TOKEN) return;
      const tgt = activeShieldTarget((latestPayload && latestPayload.targets) || {});
      lDemoB.disabled = true;
      try {
        const res = await postAction("/api/action/guard_demo", { target: tgt });
        if (!res.ok) showToast(res.error || "Loop demo failed", true);
        else showToast(t("guardDemoToast")(tgt), false);
      } catch (e) {
        showToast(String(e), true);
      } finally {
        setTimeout(() => { lDemoB.disabled = false; }, 1600);
      }
    });
    right.appendChild(lDemoB);

    bar.replaceChildren(left, right);
    guardToolbarEls = { bar, modeB, capSel, lDemoB };
    return guardToolbarEls;
  }

  function renderLoopGuard(targetMap) {
    const tb = ensureGuardToolbar();
    const tgt = activeShieldTarget(targetMap);
    const activeGuard = (targetMap[tgt] && targetMap[tgt].guard) || {};
    const cfg = activeGuard.config || {};
    const hideMut = READ_ONLY || !SESSION_TOKEN;

    const autoOn = Boolean(cfg.auto_pause);
    tb.modeB.textContent = autoOn ? t("guardAutoPauseOn") : t("guardAutoPauseOff");
    tb.modeB.className = "btn btn-xs " + (autoOn ? "btn-ok" : "btn-ghost");
    tb.lDemoB.textContent = t("guardDemoBtn");
    const capVal = String(Math.round(Number(cfg.session_cost_usd != null ? cfg.session_cost_usd : 15)));
    if (document.activeElement !== tb.capSel && ["0", "5", "10", "15", "30", "50"].includes(capVal)) {
      tb.capSel.value = capVal;
    }
    tb.modeB.classList.toggle("hidden", hideMut);
    tb.capSel.classList.toggle("hidden", hideMut);
    tb.lDemoB.classList.toggle("hidden", hideMut);

    let todayUsd = 0;
    let hourUsd = 0;
    let loopBlocked = 0;
    let atRisk = 0;
    const allSessions = [];
    for (const [alias, snap] of Object.entries(targetMap || {})) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      const g = snap.guard || {};
      todayUsd += Number(g.today_cost_usd || 0);
      hourUsd += Number(g.hourly_cost_usd || 0);
      loopBlocked += Number(g.loop_blocked_count || 0);
      atRisk += Number(g.at_risk_count || 0);
      for (const s of (g.active_sessions || [])) allSessions.push({ target: alias, sess: s });
    }

    document.getElementById("guardSpendBadge").textContent = "~$" + todayUsd.toFixed(2) + (lang === "ko" ? " 오늘" : " today");
    const rBadge = document.getElementById("guardRiskBadge");
    if (atRisk > 0) {
      rBadge.classList.remove("hidden");
      rBadge.textContent = "🔁 " + atRisk + (lang === "ko" ? " 위험" : " at risk");
    } else {
      rBadge.classList.add("hidden");
    }

    const mBox = document.getElementById("guardMetrics");
    mBox.replaceChildren();
    const isKo = lang === "ko";
    const mItems = [
      {
        lbl: isKo ? "오늘 추정 API 비용" : "Est. API Spend (Today)",
        val: "$" + todayUsd.toFixed(2),
        cls: todayUsd >= Number(cfg.hourly_cost_usd || 25) ? "warn" : "",
        sub: isKo ? ("최근 1시간 $" + hourUsd.toFixed(2) + " · 상한 $" + Number(cfg.hourly_cost_usd || 25).toFixed(0) + "/h") : ("$" + hourUsd.toFixed(2) + " last 1h · cap $" + Number(cfg.hourly_cost_usd || 25).toFixed(0) + "/h"),
      },
      {
        lbl: isKo ? "반복 루프 · API 폭주 브레이크" : "Loop & API Burst Caps",
        val: (cfg.max_repeat_cmd || 6) + "x · " + (cfg.max_llm_rpm || 45) + " rpm",
        cls: "ok",
        sub: isKo ? ("출력 반복 " + (cfg.max_output_repeat || 200) + "줄 정지 · 차단 " + loopBlocked + "건") : ("output flood " + (cfg.max_output_repeat || 200) + "L · " + loopBlocked + " caught"),
      },
      {
        lbl: isKo ? "제동 방식" : "Brake Action",
        val: autoOn ? (isKo ? "자동 Pause" : "Auto-Pause") : (isKo ? "경고 + 훅 차단" : "Alert + Hook"),
        cls: autoOn ? "ok" : "",
        sub: isKo ? "SIGSTOP으로 세션 컨텍스트 유지" : "Preserves full session context",
      },
    ];
    for (const mi of mItems) {
      const card = el("div", "guard-metric");
      card.appendChild(el("div", "guard-metric-lbl", mi.lbl));
      card.appendChild(el("div", "guard-metric-val" + (mi.cls ? " " + mi.cls : ""), mi.val));
      card.appendChild(el("div", "guard-metric-sub", mi.sub));
      mBox.appendChild(card);
    }

    const sBox = document.getElementById("guardSessions");
    sBox.replaceChildren();
    if (!allSessions.length) {
      sBox.appendChild(el("div", "empty", t("guardEmpty")));
      return;
    }
    for (const item of allSessions.slice(0, 6)) {
      const s = item.sess;
      const isRisk = ["loop", "cycle", "edit_thrash", "error_loop", "cost_cap"].includes(s.loop_risk);
      const row = el("div", "guard-session" + (isRisk ? " risk" : ""));
      const main = el("div", "guard-session-main");
      const top = el("div", "guard-session-top");
      top.appendChild(el("span", "", (s.agent_name || "agent") + " · " + (s.project_name || s.session_id.slice(0, 8))));
      top.appendChild(el("span", "pill pill-cost", "~$" + Number(s.cost_usd || 0).toFixed(2)));
      if (s.model) top.appendChild(el("span", "pill pill-muted", s.model));
      if (isRisk) {
        const sRiskMap = isKo
          ? { cost_cap: "💸 비용 상한 초과", cycle: "🔁 A↔B 핑퐁 루프", edit_thrash: "↩️ 수정 진동(Thrash)", error_loop: "⚠️ 동일 에러 반복", loop: "🔁 무한루프 감지" }
          : { cost_cap: "💸 Cost Cap Hit", cycle: "🔁 A↔B Cycle Loop", edit_thrash: "↩️ Edit Thrash", error_loop: "⚠️ Repeated Error", loop: "🔁 Loop Detected" };
        top.appendChild(el("span", "pill pill-err", sRiskMap[s.loop_risk] || "🔁 Loop Detected"));
      } else if (s.paused) {
        top.appendChild(el("span", "pill pill-warn", isKo ? "⏸ 일시정지됨" : "⏸ Paused"));
      }
      main.appendChild(top);
      const subBits = [item.target, "10m ~$" + Number(s.cost_10m_usd || 0).toFixed(2), "5m turns " + (s.turns_5m || 0)];
      if (s.repeat_hits >= 2) subBits.push("repeat " + s.repeat_hits + "x");
      if (s.loop_detail) subBits.push(s.loop_detail);
      main.appendChild(el("div", "guard-session-sub", subBits.join(" · ")));
      row.appendChild(main);

      if (!hideMut && s.matched_pid > 0) {
        const prB = el("button", "btn btn-xs " + (s.paused ? "btn-ok" : (isRisk ? "btn-danger" : "btn-ghost")), s.paused ? t("resumeBtn") : t("pauseBtn"));
        prB.type = "button";
        prB.addEventListener("click", () => controlAgent(item.target, {
          pid: s.matched_pid,
          proc_start_time: s.matched_start_time || "",
          display_name: s.agent_name || "agent",
          agent_name: s.agent_name || "agent"
        }, s.paused ? "resume" : "pause", prB));
        row.appendChild(prB);
      }
      sBox.appendChild(row);
    }
  }

  function renderLocalLlms(llmEntries) {
    const box = document.getElementById("llmContainer");
    box.replaceChildren();
    document.getElementById("llmBadge").textContent = String(llmEntries.length);
    if (!llmEntries.length) {
      box.appendChild(el("div", "empty", t("llmEmpty")));
      return;
    }
    for (const item of llmEntries) {
      const m = item.llm;
      const card = el("div", "llm-item");
      const head = el("div", "llm-head");
      const left = el("span", "", "🧠 " + (m.display_name || m.engine) + (m.port ? " :" + m.port : ""));
      head.appendChild(left);
      head.appendChild(el("span", "pill pill-muted", item.target));
      card.appendChild(head);
      if (m.model) {
        card.appendChild(el("div", "llm-model", m.model));
      }
      const meta = el("div", "llm-meta");
      const bits = ["RAM " + fmtBytes(m.rss_bytes)];
      if (m.vram_bytes > 0) {
        const gids = (m.gpus || []).map(g => "#" + g.index).join(",");
        bits.unshift("VRAM " + fmtBytes(m.vram_bytes) + (gids ? " (GPU " + gids + ")" : ""));
      }
      meta.appendChild(el("span", "", bits.join(" · ")));
      meta.appendChild(el("span", "", "CPU " + Number(m.cpu_pct || 0).toFixed(0) + "% · PID " + m.pid));
      card.appendChild(meta);
      box.appendChild(card);
    }
  }

  function fmtReserveInput(bytesVal) {
    if (bytesVal == null || isNaN(bytesVal)) return "2G";
    const b = Math.max(0, Number(bytesVal));
    if (b === 0) return "0";
    const gib = 1024 * 1024 * 1024;
    const mib = 1024 * 1024;
    if (b >= gib) {
      const g = b / gib;
      return (Math.abs(g - Math.round(g)) < 0.01 ? String(Math.round(g)) : g.toFixed(1)) + "G";
    }
    if (b >= mib) return Math.round(b / mib) + "M";
    return String(Math.round(b)) + "B";
  }

  function renderBudgetPanel() {
    const panel = document.getElementById("budgetPanel");
    if (!activeBudgetTarget || READ_ONLY || !SESSION_TOKEN) {
      panel.classList.add("hidden");
      panel.replaceChildren();
      return;
    }
    const targetMap = (latestPayload && latestPayload.targets) || {};
    const h = (targetMap[activeBudgetTarget] && targetMap[activeBudgetTarget].host) || {};
    panel.classList.remove("hidden");
    panel.replaceChildren();
    const alias = activeBudgetTarget;
    const bBox = el("div", "budget-box");
    const row1 = el("div", "budget-row");
    row1.appendChild(el("strong", "", alias));
    const fCpu = el("label", "budget-field");
    fCpu.appendChild(el("span", "", t("budgetCpu")));
    const cpuIn = document.createElement("input");
    cpuIn.type = "number";
    cpuIn.min = "1";
    cpuIn.max = String(h.cpu_total || 128);
    cpuIn.className = "budget-input";
    const initCpu = String(h.cpu_budget || h.cpu_total || 1);
    cpuIn.value = initCpu;
    fCpu.appendChild(cpuIn);
    row1.appendChild(fCpu);

    const fRam = el("label", "budget-field");
    fRam.appendChild(el("span", "", t("budgetReserve")));
    const ramIn = document.createElement("input");
    ramIn.type = "text";
    ramIn.className = "budget-input";
    const initRam = fmtReserveInput(h.ram_reserve_bytes != null ? h.ram_reserve_bytes : 2147483648);
    ramIn.value = initRam;
    fRam.appendChild(ramIn);
    row1.appendChild(fRam);
    bBox.appendChild(row1);

    const row2 = el("div", "budget-row");
    const applyB = el("button", "btn btn-xs btn-primary", t("applyBtn"));
    applyB.type = "button";
    applyB.addEventListener("click", () => {
      const cpuOut = (cpuIn.value.trim() !== initCpu) ? cpuIn.value.trim() : null;
      const ramOut = (ramIn.value.trim() !== initRam) ? ramIn.value.trim() : null;
      applyBudget(alias, cpuOut !== null ? cpuOut : cpuIn.value.trim(), ramOut, applyB);
    });
    row2.appendChild(applyB);

    const closeB = el("button", "btn btn-xs btn-ghost", t("confirmNo"));
    closeB.type = "button";
    closeB.addEventListener("click", () => { activeBudgetTarget = null; renderBudgetPanel(); });
    row2.appendChild(closeB);
    bBox.appendChild(row2);
    panel.appendChild(bBox);
  }

  async function runMachineDoctor(alias, btn) {
    if (btn) btn.disabled = true;
    try {
      const r = await fetch("/api/doctor?target=" + encodeURIComponent(alias));
      const data = await r.json();
      activeDoctor = { target: alias, data };
      renderDoctorPanel();
    } catch (e) {
      showToast(String(e), true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function runMachineGc(alias, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    if (btn) btn.disabled = true;
    try {
      const data = await postAction("/api/action/gc", { target: alias, days: 7, clean_slots: false });
      confirmGcTarget = null;
      if (!data.ok) {
        showToast(data.error || "Cleanup failed", true);
      } else {
        showToast(t("gcDone")(alias, Number(data.removed_jobs || 0)), false);
      }
      if (latestPayload) renderAll(latestPayload);
    } catch (e) {
      showToast(String(e), true);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function renderDoctorPanel() {
    const panel = document.getElementById("doctorPanel");
    if (!activeDoctor) {
      panel.classList.add("hidden");
      panel.replaceChildren();
      return;
    }
    panel.classList.remove("hidden");
    panel.replaceChildren();
    const d = activeDoctor.data || {};
    const box = el("div", "doctor-box");
    const head = el("div", "doctor-head");
    head.appendChild(el("span", "", "🩺 " + t("doctorTitle") + " · " + activeDoctor.target));
    const closeB = el("button", "btn btn-xs btn-ghost", t("closeBtn"));
    closeB.type = "button";
    closeB.addEventListener("click", () => { activeDoctor = null; renderDoctorPanel(); });
    head.appendChild(closeB);
    box.appendChild(head);
    if (!d.ok) {
      box.appendChild(el("div", "err-box", d.error || "Doctor failed"));
      panel.appendChild(box);
      return;
    }
    const grid = el("div", "doctor-grid");
    grid.appendChild(el("span", "", "OS: " + (d.os || "-")));
    grid.appendChild(el("span", "", "Python: " + (d.python || "-")));
    grid.appendChild(el("span", "", "Mode: " + (d.enforcement || "-")));
    grid.appendChild(el("span", "", "git/uv: " + (d.git_available ? "✓" : "✕") + " / " + (d.uv_available ? "✓" : "✕")));
    box.appendChild(grid);
    const warns = d.warnings || [];
    if (!warns.length) {
      box.appendChild(el("div", "shield-box", "✓ " + t("doctorOk")));
    } else {
      for (const w of warns) {
        const wb = el("div", "wait-box", "⚠️ " + localizeDoctorWarn(w));
        if (String(w).includes("enable-linger")) {
          const cp = el("button", "btn btn-xs btn-ghost", t("copyBtn"));
          cp.type = "button";
          cp.style.marginLeft = "8px";
          cp.addEventListener("click", () => copyText("loginctl enable-linger $(whoami)", cp, t("copyBtn")));
          wb.appendChild(cp);
        }
        box.appendChild(wb);
      }
    }
    panel.appendChild(box);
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

      const ctrlRow = el("div", "machine-ctrl-row");
      if (!READ_ONLY && SESSION_TOKEN) {
        const qPaused = Boolean(h.queue_paused);
        const qBtn = el("button", "btn btn-xs " + (qPaused ? "btn-ok" : "btn-ghost"), qPaused ? t("queueResumeBtn") : t("queuePauseBtn"));
        qBtn.type = "button";
        qBtn.addEventListener("click", () => toggleQueuePause(alias, !qPaused, qBtn));
        ctrlRow.appendChild(qBtn);

        const bBtn = el("button", "btn btn-xs btn-ghost", t("budgetBtn"));
        bBtn.type = "button";
        bBtn.addEventListener("click", () => {
          activeBudgetTarget = (activeBudgetTarget === alias) ? null : alias;
          renderBudgetPanel();
        });
        ctrlRow.appendChild(bBtn);

        if (confirmGcTarget === alias) {
          ctrlRow.appendChild(el("span", "section-sub", t("confirmGcQ")));
          const gcYes = el("button", "btn btn-xs btn-danger", t("confirmYes"));
          gcYes.type = "button";
          gcYes.addEventListener("click", () => runMachineGc(alias, gcYes));
          const gcNo = el("button", "btn btn-xs btn-ghost", t("confirmNo"));
          gcNo.type = "button";
          gcNo.addEventListener("click", () => { confirmGcTarget = null; if (latestPayload) renderAll(latestPayload); });
          ctrlRow.appendChild(gcYes);
          ctrlRow.appendChild(gcNo);
        } else {
          const gcB = el("button", "btn btn-xs btn-ghost", t("gcBtn"));
          gcB.type = "button";
          gcB.addEventListener("click", () => { confirmGcTarget = alias; if (latestPayload) renderAll(latestPayload); });
          ctrlRow.appendChild(gcB);
        }

        if (qPaused) {
          ctrlRow.appendChild(el("span", "pill pill-warn", t("queuePausedTag")));
        }
      }
      const docB = el("button", "btn btn-xs btn-ghost", t("doctorBtn"));
      docB.type = "button";
      docB.addEventListener("click", () => runMachineDoctor(alias, docB));
      ctrlRow.appendChild(docB);
      blk.appendChild(ctrlRow);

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
      const totalC = Math.max(1, Number(h.cpu_total || 1));
      const hostCpuPct = Math.min(100, Math.round((cpuUsed / totalC) * 100));
      const cpuPctTxt = cpuUsed > 0 ? " (" + hostCpuPct + "%)" : "";
      blk.appendChild(renderStackedBar("CPU", cpuUsedTxt + " / " + (h.cpu_budget || totalC) + " cores" + cpuPctTxt, cpuSegs, totalC));

      // RAM bar (protected + live agents + dedicated indigo Local LLM slice + gray other apps!)
      const ramMap = h.live_ram_by_agent_bytes || h.ram_by_agent_bytes || {};
      const ramLlm = Number(h.live_llm_ram_bytes || 0);
      const ramExt = (h.live_ram_external_bytes != null) ? h.live_ram_external_bytes : h.ram_external_bytes;
      const ramSegs = [];
      const ramEntries = Object.entries(ramMap).sort((a, b) => Number(b[1]) - Number(a[1]));
      for (const [ag, v] of ramEntries) {
        const iv = Number(v) || 0;
        if (iv <= 0) continue;
        ramSegs.push({ label: ag, value: iv, display: fmtBytes(iv), color: agentColor(ag) });
      }
      if (ramLlm > 0) {
        ramSegs.push({ label: t("localLlms"), value: ramLlm, display: fmtBytes(ramLlm), color: "#6366f1" });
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

      // GPU bars (compact single-line name + dedicated indigo Local LLM VRAM slice!)
      for (const g of (h.gpus || [])) {
        const gSegs = [];
        for (const [ag, v] of Object.entries(g.by_agent_bytes || {})) {
          gSegs.push({ label: ag, value: v, display: fmtBytes(v), color: agentColor(ag) });
        }
        if (g.llm_vram_bytes > 0) {
          gSegs.push({ label: t("localLlms"), value: g.llm_vram_bytes, display: fmtBytes(g.llm_vram_bytes), color: "#6366f1" });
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
      for (const [ag, v] of ramEntries.slice(0, 4)) {
        const iv = Number(v) || 0;
        if (iv <= 0) continue;
        const item = el("span", "legend-item");
        const sw = el("span", "swatch"); sw.style.background = agentColor(ag);
        item.appendChild(sw);
        item.appendChild(document.createTextNode(ag + " " + fmtBytes(iv)));
        leg.appendChild(item);
      }
      if (ramLlm > 0) {
        const llmItem = el("span", "legend-item");
        const swL = el("span", "swatch"); swL.style.background = "#6366f1";
        llmItem.appendChild(swL);
        llmItem.appendChild(document.createTextNode(t("localLlms") + " " + fmtBytes(ramLlm)));
        leg.appendChild(llmItem);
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

  function hasLogSelection() {
    try {
      const sel = window.getSelection();
      if (!sel || sel.isCollapsed || !sel.toString()) return false;
      const anchor = sel.anchorNode && (sel.anchorNode.nodeType === 3 ? sel.anchorNode.parentElement : sel.anchorNode);
      return Boolean(anchor && anchor.closest && anchor.closest(".log-box"));
    } catch (_) { return false; }
  }

  function renderKpiStrip(targetMap, detectedEntries, activeJobs, recentJobs) {
    const box = document.getElementById("kpiStrip");
    if (!box) return;
    let workingCnt = 0;
    for (const item of detectedEntries) {
      if (item.agent && item.agent.activity === "working") workingCnt++;
    }
    let blockedTotal = 0;
    let alertTotal = 0;
    let freeRam = 0;
    let totalRam = 0;
    let freeVram = 0;
    let totalVram = 0;
    let gpuCnt = 0;
    let machineCnt = 0;
    let readyIsos = new Set();
    for (const [alias, snap] of Object.entries(targetMap || {})) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      if (!snap || !snap.ok) continue;
      machineCnt++;
      const h = snap.host || {};
      freeRam += Number(h.ram_available_bytes != null ? h.ram_available_bytes : (h.ram_avail_bytes || 0));
      totalRam += Number(h.ram_total_bytes || 0);
      for (const g of (h.gpus || snap.gpus || [])) {
        gpuCnt++;
        freeVram += Number(g.free_bytes != null ? g.free_bytes : (g.free_vram_bytes || 0));
        totalVram += Number(g.total_bytes != null ? g.total_bytes : (g.total_vram_bytes || 0));
      }
      const sec = snap.security || {};
      blockedTotal += Number(sec.blocked_count || 0);
      alertTotal += Number(sec.alert_count || (sec.live_alerts || []).length || 0);
      const isoRt = sec.isolation_runtimes || {};
      for (const k of ["docker", "podman", "bwrap"]) {
        if (isoRt[k] && isoRt[k].ready) readyIsos.add(k);
      }
    }
    const oomSaved = recentJobs.filter(x => x.job && (x.job.state === "oom_killed" || x.job.state === "vram_killed")).length;
    const isKo = lang === "ko";
    const cards = [
      {
        label: isKo ? "실시간 에이전트" : "Live Agents",
        val: String(detectedEntries.length),
        cls: workingCnt > 0 ? "ok" : "",
        sub: isKo ? (workingCnt + "개 작업 중 · " + machineCnt + "대 기기") : (workingCnt + " working · " + machineCnt + (machineCnt === 1 ? " machine" : " machines")),
      },
      {
        label: isKo ? "안전벨트 보호 작업" : "Protected Jobs",
        val: activeJobs.length > 0 ? String(activeJobs.length) : (isKo ? "대기 중" : "Standby"),
        cls: activeJobs.length > 0 ? "accent" : "",
        sub: oomSaved > 0
          ? (isKo ? ("OOM 폭주 " + oomSaved + "건 차단 완료") : (oomSaved + " runaway OOM" + (oomSaved === 1 ? "" : "s") + " contained"))
          : (isKo ? ("최근 완료 " + recentJobs.length + "건") : (recentJobs.length + " recent runs")),
      },
      {
        label: isKo ? "데이터·API 방어 실드" : "Security Shield",
        val: blockedTotal > 0
          ? (isKo ? (blockedTotal + "건 차단") : (blockedTotal + " Blocked"))
          : (isKo ? "정상 방어 중" : "Armed"),
        cls: (blockedTotal > 0 || alertTotal > 0) ? "err" : "ok",
        sub: readyIsos.size > 0
          ? ((isKo ? "격리 가용: " : "Isolation ready: ") + Array.from(readyIsos).join(", "))
          : (isKo ? "자격증명 금고 · DLP 활성" : "Credential Vault · Secret DLP"),
      },
      {
        label: isKo ? "가용 리소스 여유" : "Cluster Headroom",
        val: totalRam > 0 ? (fmtBytes(freeRam) + " RAM") : "—",
        cls: "",
        sub: gpuCnt > 0
          ? (fmtBytes(freeVram) + " / " + fmtBytes(totalVram) + " VRAM (" + gpuCnt + " GPU)")
          : (totalRam > 0 ? (fmtBytes(totalRam) + (isKo ? " 전체 RAM" : " total RAM")) : ""),
      },
    ];
    box.replaceChildren();
    for (const c of cards) {
      const k = el("div", "kpi-card");
      k.appendChild(el("div", "kpi-label", c.label));
      k.appendChild(el("div", "kpi-val" + (c.cls ? " " + c.cls : ""), c.val));
      k.appendChild(el("div", "kpi-sub", c.sub));
      box.appendChild(k);
    }
  }

  function renderAll(payload) {
    latestPayload = payload;
    checkNotifications(payload);
    if (isPointerDown) {
      pendingRenderWhileDown = true;
      return;
    }
    const targetMap = payload.targets || {};
    const nowTs = payload.ts || (Date.now() / 1000);
    renderFilterBar(targetMap);

    const activeJobs = [];
    const recentJobs = [];
    const detectedEntries = [];
    const llmEntries = [];
    const allEvents = [];
    let runningCnt = 0;
    let queuedCnt = 0;

    for (const [alias, snap] of Object.entries(targetMap)) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      for (const j of (snap.running || [])) { runningCnt++; activeJobs.push({ target: alias, job: j }); }
      for (const j of (snap.queued || [])) { queuedCnt++; activeJobs.push({ target: alias, job: j }); }
      for (const j of (snap.recent || [])) { recentJobs.push({ target: alias, job: j }); }
      for (const a of (snap.detected_agents || [])) { detectedEntries.push({ target: alias, agent: a }); }
      for (const m of (snap.detected_llms || [])) { llmEntries.push({ target: alias, llm: m }); }
      for (const ev of (snap.events || [])) { allEvents.push({ target: alias, ev }); }
    }

    document.getElementById("headline").textContent = t("headline")(detectedEntries.length, runningCnt, queuedCnt);
    renderKpiStrip(targetMap, detectedEntries, activeJobs, recentJobs);

    // Show clean 3-tile value explainer when user hasn't run any protected jobs yet
    const strip = document.getElementById("valueStrip");
    if (activeJobs.length === 0 && recentJobs.length === 0) {
      strip.classList.remove("hidden");
    } else {
      strip.classList.add("hidden");
    }

    // Preserve .log-box scroll position and skip job-list rebuild while user selects log text!
    const selectingLogs = hasLogSelection();
    const savedLogScroll = new Map();
    for (const lb of document.querySelectorAll(".log-box[data-log-key]")) {
      savedLogScroll.set(lb.dataset.logKey, { top: lb.scrollTop, left: lb.scrollLeft });
    }

    // 1. Protected active/queued jobs
    document.getElementById("protectedBadge").textContent = String(activeJobs.length);
    if (!selectingLogs) {
      const protBox = document.getElementById("protectedJobs");
      protBox.replaceChildren();
      if (!activeJobs.length) {
        protBox.appendChild(el("div", "empty", t("protectedEmpty")));
      } else {
        for (const item of activeJobs) {
          protBox.appendChild(renderJobCard(item.job, item.target, nowTs));
        }
      }
    }

    // 2. Detected live AI agents
    renderDetectedAgents(detectedEntries, nowTs);

    // 2a. Loop & API Cost Guard
    renderLoopGuard(targetMap);

    // 2b. Data & API Exfiltration Shield + Audit Feed
    renderSecurityShield(targetMap);

    // 3. Recent protected jobs
    recentJobs.sort((a, b) => (b.job.finished_at || 0) - (a.job.finished_at || 0));
    document.getElementById("recentBadge").textContent = String(recentJobs.length);
    if (!selectingLogs) {
      const recBox = document.getElementById("recentJobs");
      recBox.replaceChildren();
      if (!recentJobs.length) {
        recBox.appendChild(el("div", "empty", t("recentEmpty")));
      } else {
        for (const item of recentJobs.slice(0, 12)) {
          recBox.appendChild(renderJobCard(item.job, item.target, nowTs));
        }
      }
      for (const lb of document.querySelectorAll(".log-box[data-log-key]")) {
        const sv = savedLogScroll.get(lb.dataset.logKey);
        if (sv) { lb.scrollTop = sv.top; lb.scrollLeft = sv.left; }
      }
    }

    // 4. Machines, Local LLMs & timeline
    renderMachines(targetMap);
    renderLocalLlms(llmEntries);

    allEvents.sort((a, b) => (b.ev.ts || 0) - (a.ev.ts || 0));
    const evBox = document.getElementById("eventsFeed");
    evBox.replaceChildren();
    if (!allEvents.length) {
      evBox.appendChild(el("div", "empty", t("eventsEmpty")));
    } else {
      for (const item of allEvents.slice(0, 20)) {
        const k = item.ev.kind || "";
        const isAlert = ["oom_killed", "vram_killed", "loop_stopped", "timed_out", "failed"].includes(k);
        const isGood = k === "succeeded";
        const row = el("div", "event-item" + (isAlert ? " alert" : isGood ? " good" : ""));
        row.appendChild(el("div", "event-ts", fmtTime(item.ev.ts) + " · " + item.target));
        row.appendChild(el("div", "", localizeEvent(item.ev.message)));
        evBox.appendChild(row);
      }
    }
  }

  function setConnState(state) {
    lastConnState = state;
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
      const idx = selectedKey.lastIndexOf(":");
      if (idx > 0) {
        const alias = selectedKey.slice(0, idx);
        const jid = selectedKey.slice(idx + 1);
        if (alias && jid) fetchLogs(alias, jid);
      }
    }
  }, 2000);
})();
</script>
</body>
</html>
"""
