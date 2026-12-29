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
  .btn:hover:not(:disabled) { background: var(--panel-3); border-color: rgba(148, 163, 184, 0.42); }
  .btn:active:not(:disabled) { transform: translateY(1px); }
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
    scroll-margin-top: 76px;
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

  /* Beginner-first Simple Mode & PC Health Diagnosis */
  .simple-only { display: none; }
  body.simple-mode .simple-only { display: block; }
  body.simple-mode .adv-only { display: none !important; }
  body.simple-mode #kpiStrip,
  body.simple-mode #valueStrip,
  body.simple-mode #guardSection,
  body.simple-mode #shieldSection,
  body.simple-mode #recentSection,
  body.simple-mode #eventsSection,
  body.simple-mode #demoBtn { display: none !important; }
  body.simple-mode #protectedSection { display: none; }
  body.simple-mode #protectedSection.has-active { display: block; order: 2; }
  body.simple-mode #detectedSection { order: 1; }
  body.simple-mode #flowSection { order: 3; }
  body.simple-mode #simpleSafetySection { order: 4; }
  body.simple-mode #inventorySection { order: 1; }
  body.simple-mode #machinesSection { order: 2; }
  body.simple-mode #llmSection { order: 3; }

  .health-banner {
    background: linear-gradient(135deg, rgba(16, 26, 44, 0.96), rgba(14, 20, 33, 0.98));
    border: 1px solid var(--border-hi);
    border-left: 4px solid var(--ok);
    border-radius: 13px;
    padding: 15px 18px;
    margin-bottom: 16px;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04), 0 8px 26px rgba(0, 0, 0, 0.24);
    display: flex;
    flex-direction: column;
    gap: 11px;
  }
  .health-banner.warn {
    border-left-color: var(--warn);
    border-color: rgba(245, 158, 11, 0.34);
    background: linear-gradient(135deg, rgba(42, 32, 16, 0.45), rgba(14, 20, 33, 0.98));
  }
  .health-banner.err {
    border-left-color: var(--err);
    border-color: rgba(239, 68, 68, 0.38);
    background: linear-gradient(135deg, rgba(46, 18, 24, 0.52), rgba(14, 20, 33, 0.98));
  }
  .health-top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .health-copy {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
    flex: 1 1 320px;
  }
  .health-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .health-headline {
    font-size: 15.5px;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: var(--text);
  }
  .health-detail {
    font-size: 13px;
    color: #cbd5e1;
  }
  .health-culprits {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 2px;
  }
  .health-actions {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
  }
  .health-stats {
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
    padding-top: 9px;
    border-top: 1px solid rgba(148, 163, 184, 0.14);
    font-size: 12px;
    color: var(--muted);
  }
  .health-stat-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .health-stat-item strong { color: var(--text); font-weight: 700; }

  /* Project-grouped Workspace Organizer + Inline Notes */
  .project-groups {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .project-group {
    background: rgba(11, 17, 32, 0.65);
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 11px 12px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  .project-group-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .project-group-title-col {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
    flex: 1 1 220px;
  }
  .project-group-name {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    font-weight: 700;
    font-size: 13.5px;
    color: var(--text);
  }
  .project-note-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    font-size: 12px;
  }
  .project-note-text {
    color: #bfdbfe;
    background: rgba(59, 130, 246, 0.10);
    border: 1px solid rgba(59, 130, 246, 0.24);
    border-radius: 6px;
    padding: 2px 8px;
  }
  .note-input {
    background: #070b12;
    border: 1px solid #60a5fa;
    border-radius: 6px;
    color: var(--text);
    padding: 4px 8px;
    font-family: var(--sans);
    font-size: 12px;
    min-width: 190px;
    flex: 1 1 200px;
  }
  .pill-wait {
    background: rgba(56, 189, 248, 0.14);
    color: #7dd3fc;
  }

  /* Simple Mode 3 Safety Switches */
  .safety-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }
  @media (max-width: 900px) { .safety-grid { grid-template-columns: 1fr; } }
  .safety-tile {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 13px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 9px;
  }
  .safety-tile.on {
    border-color: rgba(34, 197, 94, 0.34);
    background: linear-gradient(180deg, rgba(20, 34, 42, 0.72), rgba(14, 20, 33, 0.96));
  }
  .safety-tile-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-weight: 700;
    font-size: 13px;
  }
  .safety-tile-desc {
    font-size: 12px;
    color: var(--muted);
    line-height: 1.48;
  }
  .safety-tile-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    padding-top: 4px;
    border-top: 1px dashed rgba(148, 163, 184, 0.14);
  }
  .simple-scan-wrap {
    margin-top: 11px;
  }

  /* Installed AI Tools & Model Storage Inventory */
  .inv-tools-wrap {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 11px;
  }
  .inv-tool-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11.5px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    color: #cbd5e1;
  }
  .inv-tool-pill.live {
    background: var(--ok-soft);
    border-color: rgba(34, 197, 94, 0.34);
    color: #86efac;
  }
  .inv-live-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--ok);
  }
  .inv-storage-list {
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .inv-row {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .inv-row-main {
    min-width: 0;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .inv-row-name {
    font-size: 12.5px;
    font-weight: 700;
    color: var(--text);
  }
  .inv-row-path {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .inv-row-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .inv-size {
    font-family: var(--mono);
    font-size: 12px;
    font-weight: 700;
    color: #93c5fd;
  }
  .inv-size.big { color: #fbbf24; }
  .inv-sub-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 10px;
    margin-bottom: 6px;
  }
  .inv-sub-head .sub-group-label {
    margin: 0;
  }
  .inv-model-scan-box {
    margin-top: 10px;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid rgba(129, 140, 248, 0.28);
    background: rgba(15, 23, 42, 0.55);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .inv-model-scan-box.danger {
    border-color: rgba(248, 113, 113, 0.48);
    background: rgba(127, 29, 29, 0.22);
  }
  .inv-model-scan-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12px;
    font-weight: 700;
  }
  .inv-model-tip {
    font-size: 11px;
    color: var(--muted);
    line-height: 1.45;
  }
  .inv-nudge {
    margin-top: 10px;
    padding: 9px 11px;
    background: rgba(99, 102, 241, 0.11);
    border: 1px solid rgba(129, 140, 248, 0.32);
    border-radius: 9px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12px;
    color: #e0e7ff;
  }

  /* caprun Flow — Dual View (Step Cards + Comfy-style Node Graph) & Active LLM Guard */
  .flow-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 10px;
    padding-bottom: 9px;
    border-bottom: 1px solid rgba(36, 50, 74, 0.7);
  }
  .flow-llm-bar {
    background: rgba(11, 17, 32, 0.75);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 8px 11px;
    margin-bottom: 11px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12px;
  }
  .flow-desc {
    font-size: 12px;
    color: var(--muted);
    margin-bottom: 10px;
  }
  .flow-cards-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .flow-step-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid #6366f1;
    border-radius: 10px;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .flow-step-card.kind-comfyui { border-left-color: #ec4899; }
  .flow-step-card.kind-agent { border-left-color: #10b981; }
  .flow-step-card.kind-script { border-left-color: #f59e0b; }
  .flow-step-card.st-running, .flow-step-card.st-swapping {
    border-color: rgba(56, 189, 248, 0.55);
    background: rgba(30, 58, 95, 0.25);
  }
  .flow-step-card.st-waiting_llm {
    border-color: rgba(245, 158, 11, 0.55);
    background: rgba(245, 158, 11, 0.08);
  }
  .flow-step-card.st-succeeded { border-color: rgba(34, 197, 94, 0.42); }
  .flow-step-card.st-failed { border-color: rgba(239, 68, 68, 0.45); background: rgba(239, 68, 68, 0.08); }
  .flow-step-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .flow-step-title {
    display: flex;
    align-items: center;
    gap: 7px;
    font-weight: 700;
    font-size: 13px;
    color: var(--text);
  }
  .flow-step-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    font-size: 11.5px;
    color: var(--muted);
  }
  .flow-step-output {
    font-family: var(--mono);
    font-size: 11.5px;
    color: #cbd5e1;
    background: #070b12;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 8px;
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 92px;
    overflow: auto;
  }
  .flow-arrow-row {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 2px 0;
    font-size: 11.5px;
    color: var(--muted);
  }
  .flow-swap-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 10px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    background: rgba(245, 158, 11, 0.14);
    border: 1px solid rgba(245, 158, 11, 0.34);
    color: #fcd34d;
  }
  .flow-graph-hint {
    font-size: 11.5px;
    color: var(--muted);
    margin-bottom: 8px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .flow-graph-canvas {
    position: relative;
    overflow: auto;
    min-height: 330px;
    max-height: 520px;
    border: 1px solid var(--border-hi);
    border-radius: 11px;
    background-color: #070c16;
    background-image: radial-gradient(rgba(148, 163, 184, 0.16) 1px, transparent 1px);
    background-size: 20px 20px;
  }
  .flow-graph-stage {
    position: relative;
    min-width: 880px;
    min-height: 320px;
  }
  .flow-svg-layer {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
    overflow: visible;
  }
  .flow-wire {
    fill: none;
    stroke: #6366f1;
    stroke-width: 2.5;
    opacity: 0.78;
  }
  .flow-wire.swap {
    stroke: #f59e0b;
    stroke-dasharray: 6 4;
  }
  .flow-wire.active {
    stroke: #38bdf8;
    stroke-width: 3.5;
    opacity: 1;
  }
  .flow-edge-badge {
    position: absolute;
    transform: translate(-50%, -50%);
    font-size: 10.5px;
    font-weight: 700;
    padding: 1px 7px;
    border-radius: 999px;
    background: #111827;
    border: 1px solid rgba(148, 163, 184, 0.32);
    color: #cbd5e1;
    cursor: pointer;
    z-index: 4;
  }
  .flow-edge-badge.swap {
    background: #271e0c;
    border-color: rgba(245, 158, 11, 0.55);
    color: #fcd34d;
  }
  .flow-edge-badge:hover {
    border-color: #ef4444;
    color: #fca5a5;
  }
  .flow-node {
    position: absolute;
    width: 244px;
    background: #101828;
    border: 1px solid var(--border-hi);
    border-top: 3px solid #6366f1;
    border-radius: 10px;
    box-shadow: 0 10px 26px rgba(0, 0, 0, 0.42);
    z-index: 5;
    user-select: none;
  }
  .flow-node.kind-comfyui { border-top-color: #ec4899; }
  .flow-node.kind-agent { border-top-color: #10b981; }
  .flow-node.kind-script { border-top-color: #f59e0b; }
  .flow-node.st-running, .flow-node.st-swapping {
    border-color: #38bdf8;
    box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.28), 0 12px 28px rgba(0, 0, 0, 0.45);
  }
  .flow-node.st-waiting_llm { border-color: #f59e0b; }
  .flow-node.st-succeeded { border-color: #22c55e; }
  .flow-node.st-failed { border-color: #ef4444; }
  .flow-node.wiring-src {
    border-color: #22c55e;
    box-shadow: 0 0 0 2px rgba(34, 197, 94, 0.35);
  }
  .flow-node-head {
    padding: 7px 10px;
    background: rgba(20, 28, 45, 0.92);
    border-bottom: 1px solid var(--border);
    border-radius: 8px 8px 0 0;
    cursor: grab;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-weight: 700;
    font-size: 12px;
  }
  .flow-node-head:active { cursor: grabbing; }
  .flow-node-body {
    padding: 8px 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 11.5px;
  }
  .flow-node-ports {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding-top: 5px;
    border-top: 1px dashed rgba(148, 163, 184, 0.18);
  }
  .flow-port-btn {
    border: 1px solid var(--border-hi);
    background: #0b1120;
    color: #93c5fd;
    border-radius: 999px;
    padding: 5px 12px;
    min-height: 28px;
    font-size: 11.5px;
    font-weight: 700;
    cursor: pointer;
    font-family: var(--mono);
    transition: background 0.12s ease, border-color 0.12s ease, transform 0.08s ease;
  }
  .flow-port-btn.port-out { color: #86efac; }
  .flow-port-btn:hover, .flow-port-btn.active {
    background: rgba(56, 189, 248, 0.22);
    border-color: #38bdf8;
    color: #fff;
  }
  .flow-port-btn:active { transform: translateY(1px); }
  /* UX Psychology Laws: Fitts / Von Restorff / Doherty / Goal-Gradient / Peak-End / Miller / Tesler */
  .btn { transition: background 0.12s ease, border-color 0.12s ease, transform 0.08s ease, opacity 0.12s ease; }
  .btn:active:not(:disabled) { transform: translateY(1px); }
  .btn.is-loading { opacity: 0.78; cursor: wait; }
  .btn-cta {
    padding: 9px 16px;
    min-height: 36px;
    font-size: 13px;
    font-weight: 700;
    border-radius: 9px;
    background: linear-gradient(135deg, #2563eb, #4f46e5);
    border: 1px solid #60a5fa;
    color: #ffffff;
    box-shadow: 0 4px 16px rgba(59, 130, 246, 0.34);
  }
  .btn-cta:hover:not(:disabled) {
    background: linear-gradient(135deg, #3b82f6, #6366f1);
    border-color: #93c5fd;
  }
  .btn-cta-ok {
    background: linear-gradient(135deg, #16a34a, #059669);
    border-color: #4ade80;
    box-shadow: 0 4px 16px rgba(34, 197, 94, 0.28);
  }
  .btn-cta-ok:hover:not(:disabled) {
    background: linear-gradient(135deg, #22c55e, #10b981);
    border-color: #86efac;
  }
  .btn-cta-danger {
    background: linear-gradient(135deg, #dc2626, #b91c1c);
    border-color: #f87171;
    box-shadow: 0 4px 14px rgba(239, 68, 68, 0.30);
  }
  .btn-cta-danger:hover:not(:disabled) {
    background: linear-gradient(135deg, #ef4444, #dc2626);
    border-color: #fca5a5;
  }
  .btn-order {
    min-width: 30px;
    min-height: 28px;
    padding: 3px 8px;
    font-weight: 700;
  }
  .simple-nav {
    display: none;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 14px;
    padding: 8px 10px;
    background: rgba(14, 20, 33, 0.86);
    border: 1px solid var(--border);
    border-radius: 11px;
  }
  body.simple-mode .simple-nav { display: flex; }
  .simple-nav-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    min-height: 32px;
    border-radius: 8px;
    border: 1px solid transparent;
    background: transparent;
    color: #cbd5e1;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    font-family: var(--sans);
    transition: background 0.12s ease, border-color 0.12s ease, color 0.12s ease;
  }
  .simple-nav-btn:hover {
    background: var(--panel-2);
    border-color: var(--border-hi);
    color: var(--text);
  }
  .simple-nav-btn.active {
    background: rgba(59, 130, 246, 0.16);
    border-color: rgba(96, 165, 250, 0.45);
    color: #93c5fd;
  }
  .flow-progress {
    margin-bottom: 10px;
    padding: 10px 12px;
    background: rgba(15, 23, 42, 0.88);
    border: 1px solid rgba(56, 189, 248, 0.36);
    border-radius: 10px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .flow-progress.done {
    border-color: rgba(34, 197, 94, 0.42);
    background: rgba(20, 40, 32, 0.48);
  }
  .flow-progress.fail {
    border-color: rgba(239, 68, 68, 0.42);
    background: rgba(45, 20, 26, 0.48);
  }
  .flow-progress-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12.5px;
    font-weight: 700;
    color: var(--text);
  }
  .flow-progress-bar {
    width: 100%;
    height: 8px;
    border-radius: 999px;
    overflow: hidden;
    appearance: none;
    border: none;
    background: rgba(148, 163, 184, 0.18);
  }
  .flow-progress-bar::-webkit-progress-bar {
    background: rgba(148, 163, 184, 0.18);
    border-radius: 999px;
  }
  .flow-progress-bar::-webkit-progress-value {
    background: linear-gradient(90deg, #38bdf8, #6366f1);
    border-radius: 999px;
    transition: width 0.3s ease;
  }
  .flow-progress-bar::-moz-progress-bar {
    background: linear-gradient(90deg, #38bdf8, #6366f1);
    border-radius: 999px;
  }
  .flow-progress.done .flow-progress-bar::-webkit-progress-value { background: linear-gradient(90deg, #22c55e, #10b981); }
  .flow-progress.done .flow-progress-bar::-moz-progress-bar { background: linear-gradient(90deg, #22c55e, #10b981); }
  .flow-progress.fail .flow-progress-bar::-webkit-progress-value { background: #ef4444; }
  .flow-progress.fail .flow-progress-bar::-moz-progress-bar { background: #ef4444; }
  .peak-banner {
    margin-bottom: 10px;
    padding: 12px 14px;
    border-radius: 10px;
    border: 1px solid rgba(34, 197, 94, 0.45);
    background: linear-gradient(135deg, rgba(20, 83, 45, 0.42), rgba(14, 24, 38, 0.94));
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .peak-banner.warn {
    border-color: rgba(245, 158, 11, 0.45);
    background: linear-gradient(135deg, rgba(66, 32, 6, 0.42), rgba(14, 24, 38, 0.94));
  }
  .peak-banner-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .peak-banner-title {
    font-size: 13.5px;
    font-weight: 800;
    color: #bbf7d0;
  }
  .peak-banner.warn .peak-banner-title { color: #fde68a; }
  .peak-banner-chips {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .cleanup-peak {
    padding: 9px 12px;
    border-radius: 9px;
    border: 1px solid rgba(34, 197, 94, 0.44);
    background: rgba(20, 83, 45, 0.34);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12.5px;
    font-weight: 700;
    color: #bbf7d0;
  }
  .flow-autofill-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    padding: 8px 10px;
    background: rgba(30, 58, 138, 0.18);
    border: 1px solid rgba(96, 165, 250, 0.28);
    border-radius: 8px;
    font-size: 12px;
  }
  .flow-adv-details {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    background: rgba(7, 11, 18, 0.55);
  }
  .flow-adv-details > summary {
    cursor: pointer;
    font-size: 12px;
    font-weight: 700;
    color: #93c5fd;
    user-select: none;
    list-style: none;
  }
  .flow-adv-details > summary::-webkit-details-marker { display: none; }
  .flow-adv-inner {
    margin-top: 9px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .flow-editor {
    margin-top: 11px;
    background: #0b1120;
    border: 1px solid var(--border-hi);
    border-radius: 10px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  .flow-editor-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }
  @media (max-width: 720px) { .flow-editor-grid { grid-template-columns: 1fr; } }
  .flow-textarea {
    width: 100%;
    min-height: 76px;
    background: #070b12;
    border: 1px solid var(--border-hi);
    border-radius: 7px;
    color: var(--text);
    padding: 7px 9px;
    font-family: var(--mono);
    font-size: 12px;
    resize: vertical;
  }
  .flow-run-log {
    margin-top: 10px;
    background: #070b12;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    font-family: var(--mono);
    font-size: 11.5px;
    color: #cbd5e1;
    max-height: 120px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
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
    <button id="modeBtn" class="btn btn-ghost" type="button">🛠️ Advanced</button>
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
  <section id="healthBanner" class="health-banner"></section>
  <nav id="simpleNav" class="simple-nav" aria-label="Quick sections"></nav>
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

      <section class="card simple-only" id="simpleSafetySection">
        <div class="section-head">
          <div class="section-title">
            <span id="simpleSafetyTitle">Automatic Safety Switches</span>
          </div>
          <span id="simpleSafetySub" class="section-sub">Keep your PC fast, prevent loop bill spikes, and check untrusted code</span>
        </div>
        <div id="simpleSafetyGrid" class="safety-grid"></div>
        <div id="simpleRepoScanPanel" class="simple-scan-wrap hidden"></div>
        <div id="simpleFirewallPanel" class="simple-scan-wrap hidden"></div>
      </section>

      <section class="card" id="flowSection">
        <div class="section-head">
          <div class="section-title">
            <span id="flowTitle">AI Pipeline &amp; Auto Model Swap</span>
            <span id="flowRunBadge" class="pill pill-muted">Ready</span>
          </div>
          <div id="flowViewSwitch" class="toolbar-group"></div>
        </div>
        <div id="flowToolbar" class="flow-toolbar"></div>
        <div id="flowLlmBar" class="flow-llm-bar"></div>
        <div id="flowDesc" class="flow-desc"></div>
        <div id="flowProgressBox" class="hidden"></div>
        <div id="flowCompleteBanner" class="hidden"></div>
        <div id="flowCanvasHost"></div>
        <div id="flowNodeEditor" class="hidden"></div>
        <div id="flowRunPanel" class="hidden"></div>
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
        <div id="firewallPanel" class="hidden"></div>
        <div id="shieldLiveAlerts"></div>
        <div id="shieldFeed"></div>
      </section>

      <section class="card" id="recentSection">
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
      <section class="card" id="inventorySection">
        <div class="section-head">
          <div class="section-title">
            <span id="inventoryTitle">Installed AI Tools &amp; Storage</span>
            <span id="inventoryBadge" class="pill pill-muted">0</span>
          </div>
          <button id="inventoryRefreshBtn" class="btn btn-xs btn-ghost" type="button">🔄</button>
        </div>
        <div id="inventoryBody"></div>
      </section>

      <section class="card" id="machinesSection">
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

      <section class="card" id="eventsSection">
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
      brandSubSimple: "AI Workspace Organizer & PC Speed Guard",
      modeToAdv: "🛠️ Advanced",
      modeToSimple: "🌿 Simple Mode",
      detectedTitleSimple: "📂 Your AI Workspace",
      detectedSubSimple: "Grouped by project · Add notes · 1-click jump to window",
      simpleSafetyTitle: "🛡️ Automatic Safety Switches",
      simpleSafetySub: "Prevent PC freezes, runaway loop bills, and untrusted code",
      inventoryTitle: "📦 Installed AI Tools & Storage",
      flowTitle: "⚡ AI Pipeline & Auto Model Swap (Flow)",
      flowCardsTab: "📋 Step Cards",
      flowGraphTab: "🕸️ Node Graph",
      waitingForYou: "Waiting for you",
      groupByFolder: "📂 By Folder",
      flatList: "📋 List",
      addMemoBtn: "+ Add note",
      saveMemoBtn: "Save",
      openHereBtn: "+ Open AI here",
      launchBtnSimple: "+ New AI",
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
      scanClean: "✓ No threat patterns detected (static scan — does not guarantee 100% safety).",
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
      brandSubSimple: "AI 작업 정리함 · 컴퓨터 속도 지킴이",
      modeToAdv: "🛠️ 고급 모드",
      modeToSimple: "🌿 쉬운 모드",
      detectedTitleSimple: "📂 내 AI 작업 정리함",
      detectedSubSimple: "폴더별로 묶어 보고 메모 달기 · 클릭 한 번으로 그 창으로 이동",
      simpleSafetyTitle: "🛡️ 자동 안전 스위치",
      simpleSafetySub: "컴퓨터 멈춤 · 무한반복 요금 폭탄 · 수상한 코드를 버튼 하나로 막아요",
      inventoryTitle: "📦 깔아둔 AI 도구 & 용량",
      flowTitle: "⚡ AI 파이프라인 · 모델 자동 스왑 (Flow)",
      flowCardsTab: "📋 스텝 카드 뷰",
      flowGraphTab: "🕸️ 노드 그래프 뷰",
      waitingForYou: "내 답변 기다림",
      groupByFolder: "📂 폴더별 묶기",
      flatList: "📋 목록 보기",
      addMemoBtn: "+ 작업 메모 달기",
      saveMemoBtn: "저장",
      openHereBtn: "+ 여기서 AI 열기",
      launchBtnSimple: "+ 새 AI 열기",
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
      scanClean: "✓ 감지된 위험 패턴 없음 (정적 패턴 검사 결과이며 100% 안전을 보장하지 않습니다).",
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
  let uiMode = (() => {
    try {
      const saved = localStorage.getItem("caprun_ui_mode");
      if (saved === "simple" || saved === "advanced") return saved;
    } catch (_) {}
    return "simple";
  })();
  let agentGroupByProject = (() => {
    try { return localStorage.getItem("caprun_group_proj") !== "0"; } catch (_) { return true; }
  })();
  let workspaceNotes = {};
  let editingNoteKey = null;
  let inventoryData = null;
  let inventoryLoading = false;
  let modelScanResult = null;
  let modelScanLoading = false;
  let extScanResult = null;
  let extScanLoading = false;
  let scanAuditCode = false;
  let firewallData = null;
  let firewallPanelOpen = false;
  let firewallPreview = null;
  let firewallLoading = false;
  let fwOpts = { include_exfil_sinks: false, block_mining_ports: true, hosts_only: false };
  let confirmCleanupIdle = false;
  let confirmCleanupSnapshot = null;
  let cleanupIdleInFlight = "";
  let lastCleanupResult = null;
  let activeSimpleTab = "detectedSection";
  let flowStore = { flows: [], protected_llms: [], runs: [] };
  let flowProtectedLlms = [];
  let selectedFlowId = "demo-swap-pipeline";
  let flowViewMode = (() => {
    try {
      const saved = localStorage.getItem("caprun_flow_view");
      if (saved === "cards" || saved === "graph") return saved;
    } catch (_) {}
    return "cards";
  })();
  let flowEditingNodeId = null;
  let activeFlowEditorApply = null;
  let flowWiringFromId = null;
  let flowDragging = false;
  let flowDirty = false;
  let flowPollTimer = null;
  const dismissedFlowRunIds = new Set();
  const seenFlowRunIds = new Set();
  let flowStartingFlowId = "";
  const busyActionKeys = new Set();

  async function withInstantFeedback(btn, loadingText, fn, actionKey) {
    if (btn && btn.classList.contains("is-loading")) return;
    if (actionKey && busyActionKeys.has(actionKey)) return;
    const prevText = btn ? btn.textContent : "";
    if (actionKey) busyActionKeys.add(actionKey);
    if (btn) {
      btn.disabled = true;
      btn.classList.add("is-loading");
      if (loadingText) btn.textContent = loadingText;
    }
    try {
      return await fn();
    } finally {
      if (actionKey) busyActionKeys.delete(actionKey);
      if (btn && btn.isConnected) {
        btn.disabled = false;
        btn.classList.remove("is-loading");
        if (loadingText) btn.textContent = prevText;
      }
    }
  }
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
  window.addEventListener("blur", releasePointer);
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
  const modeBtn = document.getElementById("modeBtn");
  const notifyBtn = document.getElementById("notifyBtn");
  const setupBtn = document.getElementById("setupBtn");
  const langBtn = document.getElementById("langBtn");
  const inventoryRefreshBtn = document.getElementById("inventoryRefreshBtn");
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

  function applyUiMode() {
    const isSimple = uiMode === "simple";
    document.body.classList.toggle("simple-mode", isSimple);
    if (modeBtn) modeBtn.textContent = isSimple ? t("modeToAdv") : t("modeToSimple");
    document.getElementById("brandSub").textContent = isSimple ? t("brandSubSimple") : t("brandSub");
    launchBtn.textContent = isSimple ? t("launchBtnSimple") : t("launchBtn");
    document.getElementById("detectedTitle").textContent = isSimple ? t("detectedTitleSimple") : t("detectedTitle");
    document.getElementById("detectedSub").textContent = isSimple ? t("detectedSubSimple") : t("detectedSub");
    renderRepoScanPanel();
  }

  function applyStaticLabels() {
    document.documentElement.lang = lang;
    demoBtn.textContent = t("demoBtn");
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
    document.getElementById("simpleSafetyTitle").textContent = t("simpleSafetyTitle");
    document.getElementById("simpleSafetySub").textContent = t("simpleSafetySub");
    document.getElementById("inventoryTitle").textContent = t("inventoryTitle");
    if (document.getElementById("flowTitle")) document.getElementById("flowTitle").textContent = t("flowTitle");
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
    applyUiMode();
    setConnState(lastConnState);
    renderBudgetPanel();
    renderDoctorPanel();
    if (setupModalOpen) renderSetupModal();
    if (launchModalOpen) renderLaunchModal();
  }

  if (modeBtn) {
    modeBtn.addEventListener("click", () => {
      editingNoteKey = null;
      uiMode = (uiMode === "simple") ? "advanced" : "simple";
      try { localStorage.setItem("caprun_ui_mode", uiMode); } catch (_) {}
      applyUiMode();
      if (latestPayload) renderAll(latestPayload);
    });
  }

  async function loadWorkspaceNotes() {
    try {
      const r = await fetch("/api/notes");
      const d = await r.json();
      if (d && d.ok && d.notes && typeof d.notes === "object") {
        workspaceNotes = d.notes;
        if (latestPayload && !editingNoteKey) renderAll(latestPayload);
      }
    } catch (_) {}
  }

  async function saveProjectNote(noteKey, noteText, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    await withInstantFeedback(btn, lang === "ko" ? "⏳ 저장 중..." : "⏳ Saving...", async () => {
      try {
        const res = await postAction("/api/action/save_note", { key: noteKey, note: noteText });
        if (!res.ok) {
          showToast(res.error || "Could not save note", true);
          return;
        }
        if (res.notes && typeof res.notes === "object") workspaceNotes = res.notes;
        editingNoteKey = null;
        showToast(lang === "ko" ? "✅ 작업 메모 저장됨" : "✅ Project note saved", false);
        if (latestPayload) renderAll(latestPayload);
      } catch (e) {
        showToast(String(e), true);
      }
    });
  }

  async function loadInventory(force) {
    inventoryLoading = true;
    renderInventory([], []);
    try {
      const r = await fetch("/api/inventory" + (force ? "?refresh=1" : ""));
      const d = await r.json();
      if (d && d.ok) inventoryData = d;
    } catch (e) {
      inventoryData = { ok: false, error: String(e), tools: [], storage: [], disk: {} };
    } finally {
      inventoryLoading = false;
      if (latestPayload) renderAll(latestPayload);
      else renderInventory([], []);
    }
  }

  if (inventoryRefreshBtn) {
    inventoryRefreshBtn.addEventListener("click", () => loadInventory(true));
  }

  async function openInventoryDir(storageKey, btn) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    await withInstantFeedback(btn, lang === "ko" ? "⏳ 여는 중..." : "⏳ Opening...", async () => {
      try {
        const res = await postAction("/api/action/open_inventory_folder", { key: storageKey });
        if (!res.ok) showToast(res.error || "Could not open folder", true);
        else showToast((lang === "ko" ? "📂 폴더 열림: " : "📂 Opened: ") + (res.display_path || storageKey), false);
      } catch (e) {
        showToast(String(e), true);
      }
    });
  }

  async function scanInventoryModelsUi(storageKey, btn) {
    if (READ_ONLY || !SESSION_TOKEN || modelScanLoading) return;
    modelScanLoading = true;
    await withInstantFeedback(btn, lang === "ko" ? "⏳ 검사 중..." : "⏳ Scanning...", async () => {
      try {
        const res = await postAction("/api/action/scan_inventory_models", { key: storageKey || "all" });
        modelScanResult = res;
        if (!res.ok) {
          showToast(res.error || "Model scan failed", true);
        } else {
          const hc = Number((res.counts && res.counts.high) || 0);
          const mc = Number((res.counts && res.counts.medium) || 0);
          if (hc > 0 || mc > 0) {
            showToast(lang === "ko" ? ("🚨 위험한 모델 패턴 " + (hc + mc) + "건 발견! 아래 결과를 확인하세요") : ("🚨 Found " + (hc + mc) + " suspicious model pattern(s)!"), true);
          } else {
            showToast(lang === "ko" ? "🛡️ 로컬 AI 모델 보안 검사 완료 — 감지된 위험 패턴 없음" : "🛡️ Local AI model scan complete — no threat patterns detected", false);
          }
        }
      } catch (e) {
        modelScanResult = { ok: false, error: String(e) };
        showToast(String(e), true);
      } finally {
        modelScanLoading = false;
        if (latestPayload) renderAll(latestPayload);
        else renderInventory([], []);
      }
    });
  }

  async function scanExtensionsUi(btn) {
    if (READ_ONLY || !SESSION_TOKEN || extScanLoading) return;
    extScanLoading = true;
    await withInstantFeedback(btn, lang === "ko" ? "⏳ 확장팩 검사 중..." : "⏳ Scanning extensions...", async () => {
      try {
        const res = await postAction("/api/action/scan_extensions", {});
        extScanResult = res;
        if (!res.ok) {
          showToast(res.error || "Extension scan failed", true);
        } else {
          const hc = Number((res.counts && res.counts.high) || 0);
          const mc = Number((res.counts && res.counts.medium) || 0);
          if (hc > 0 || mc > 0) {
            showToast(lang === "ko" ? ("🚨 위험한 IDE 확장팩 패턴 " + (hc + mc) + "건 발견! 아래 결과를 확인하세요") : ("🚨 Found " + (hc + mc) + " suspicious IDE extension pattern(s)!"), true);
          } else {
            showToast(lang === "ko" ? "🧩 IDE 확장팩 보안 검사 완료 — 감지된 위험 패턴 없음" : "🧩 IDE extension scan complete — no threat patterns detected", false);
          }
        }
      } catch (e) {
        extScanResult = { ok: false, error: String(e) };
        showToast(String(e), true);
      } finally {
        extScanLoading = false;
        if (latestPayload) renderAll(latestPayload);
        else renderInventory([], []);
      }
    });
  }

  async function cleanupIdleAgents(idleEntries, op, btn) {
    if (READ_ONLY || !SESSION_TOKEN || !idleEntries.length || cleanupIdleInFlight) return;
    const loadTxt = op === "pause"
      ? (lang === "ko" ? "⏳ 잠재우는 중..." : "⏳ Pausing...")
      : (lang === "ko" ? "⏳ 정리 중..." : "⏳ Closing...");
    const rssByKey = new Map(idleEntries.map(x => [x.target + ":" + x.agent.pid, Number((x.agent && x.agent.rss_bytes) || 0)]));
    cleanupIdleInFlight = op;
    await withInstantFeedback(btn, loadTxt, async () => {
      try {
        const items = idleEntries.map(x => ({
          target: x.target,
          pid: x.agent.pid,
          proc_start_time: x.agent.proc_start_time || ""
        }));
        const res = await postAction("/api/action/cleanup_idle", { op: op, items: items });
        confirmCleanupIdle = false;
        confirmCleanupSnapshot = null;
        if (!res.ok) {
          showToast(res.error || "Cleanup failed", true);
        } else {
          const n = Number(res.count || 0);
          let freedBytes = 0;
          if (op === "terminate" && Array.isArray(res.succeeded)) {
            for (const s of res.succeeded) {
              freedBytes += Number(rssByKey.get(s.target + ":" + s.pid) || 0);
            }
          }
          if (n > 0) {
            lastCleanupResult = { count: n, op: op, freedBytes: freedBytes, ts: Date.now() };
          }
          const msg = op === "pause"
            ? (lang === "ko" ? ("🎉 오래 안 쓴 AI " + n + "개를 잠재웠어요 (대화 내용 유지)") : ("🎉 Paused " + n + " idle AI session(s) (context kept)"))
            : (lang === "ko" ? ("🎉 방치된 AI 세션 " + n + "개를 정리했어요") : ("🎉 Closed " + n + " idle AI session(s)"));
          showToast(msg, false);
        }
      } catch (e) {
        showToast(String(e), true);
      } finally {
        cleanupIdleInFlight = "";
        if (latestPayload) renderAll(latestPayload);
      }
    }, "cleanup_idle");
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
    if (latestPayload) renderAll(latestPayload);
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
    if (ev.key === "Escape" && editingNoteKey !== null) {
      editingNoteKey = null;
      if (latestPayload) renderAll(latestPayload);
    }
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

  function openLaunchModal(presetTarget, presetFolder) {
    const availTargets = Object.keys((latestPayload && latestPayload.targets) || { local: {} });
    launchTarget = (presetTarget && availTargets.includes(presetTarget))
      ? presetTarget
      : ((selectedTargetFilter !== "ALL" && availTargets.includes(selectedTargetFilter))
        ? selectedTargetFilter
        : (availTargets[0] || "local"));
    launchModalOpen = true;
    document.getElementById("launchModal").classList.remove("hidden");
    loadLaunchOptions(launchTarget).then(() => {
      if (presetFolder) {
        launchFolder = presetFolder;
        if (launchModalOpen) renderLaunchModal();
      }
    });
  }

  function closeLaunchModal() {
    launchModalOpen = false;
    remoteDirOpen = false;
    document.getElementById("launchModal").classList.add("hidden");
    const lf = document.getElementById("launchFeedback");
    if (lf) { lf.classList.add("hidden"); lf.textContent = ""; }
  }

  launchBtn.addEventListener("click", () => openLaunchModal());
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
    editingNoteKey = null;
    flowEditingNodeId = null;
    activeFlowEditorApply = null;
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
    const grpBtn = el("button", "chip chip-sm", "");
    grpBtn.type = "button";
    grpBtn.addEventListener("click", () => {
      agentGroupByProject = !agentGroupByProject;
      try { localStorage.setItem("caprun_group_proj", agentGroupByProject ? "1" : "0"); } catch (_) {}
      if (latestPayload) renderAll(latestPayload);
    });
    rightG.appendChild(grpBtn);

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
    agentToolbarEls = { toolbar, btns, grpBtn, sel, opts };
    return agentToolbarEls;
  }

  function renderAgentTile(item, nowTs, opts) {
    const inGroup = Boolean(opts && opts.inGroup);
    const isSimple = uiMode === "simple";
    const a = item.agent;
    const aKey = item.target + ":" + a.pid;
    const isPaused = Boolean(a.paused || a.activity === "paused");
    const upSec = Number(a.uptime_s || 0);
    const idleStart = agentIdleSince.get(aKey);
    const idleSec = (idleStart != null) ? Math.max(0, (nowTs || (Date.now() / 1000)) - idleStart) : 0;
    const isStaleIdle = !isPaused && a.activity === "idle" && idleSec >= 1800;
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
    let actCls = "pill-muted";
    let actTxt = t("idle");
    if (isPaused) {
      actCls = "pill-warn";
      actTxt = t("paused");
    } else if (a.activity === "working") {
      actCls = "pill-ok";
      actTxt = t("working");
    } else if (isSimple && !isStaleIdle) {
      actCls = "pill-wait";
      actTxt = t("waitingForYou");
    }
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
    pills.appendChild(el("span", "pill pill-nocap adv-only", t("noCap")));
    top.appendChild(pills);
    tile.appendChild(top);

    if (!inGroup && a.project_name) {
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
    foot.appendChild(el("span", "adv-only", rightBits.join(" · ")));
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

      if (!inGroup && isLocalTgt && a.cwd_path) {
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
    return tile;
  }

  function renderDetectedAgents(entries, nowTs) {
    if (editingNoteKey !== null) return;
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
      tb.grpBtn.textContent = agentGroupByProject ? t("groupByFolder") : t("flatList");
      tb.grpBtn.className = "chip chip-sm" + (agentGroupByProject ? " active" : "");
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
      } else if (agentGroupByProject) {
        const multiTarget = Object.keys((latestPayload && latestPayload.targets) || {}).length > 1;
        const groups = new Map();
        for (const item of cliItems) {
          const a = item.agent;
          const isUngrouped = !a.cwd_path && !a.project_name;
          const gKey = item.target + "::" + String(a.cwd_path || a.project_name || "__ungrouped__").trim();
          if (!groups.has(gKey)) {
            groups.set(gKey, {
              key: gKey,
              isUngrouped: isUngrouped,
              rawProjectName: a.project_name || "",
              label: a.project_name || (lang === "ko" ? "폴더 미지정" : "Unassigned Folder"),
              cwdPath: a.cwd_path || "",
              target: item.target,
              items: [],
              ramSum: 0,
              workingCount: 0
            });
          }
          const g = groups.get(gKey);
          g.items.push(item);
          g.ramSum += Number(a.rss_bytes || 0);
          if (a.activity === "working") g.workingCount++;
        }
        const grpWrap = el("div", "project-groups");
        for (const g of groups.values()) {
          const gBox = el("div", "project-group");
          const gHead = el("div", "project-group-head");
          const titleCol = el("div", "project-group-title-col");

          const nameLine = el("div", "project-group-name");
          nameLine.appendChild(el("span", "", "📁 " + g.label));
          if (multiTarget && selectedTargetFilter === "ALL") {
            nameLine.appendChild(el("span", "pill pill-wait", "🖥️ " + g.target));
          }
          nameLine.appendChild(el("span", "pill pill-muted", g.items.length + (lang === "ko" ? "개 · " : " · ") + fmtBytes(g.ramSum)));
          if (g.workingCount > 0) {
            nameLine.appendChild(el("span", "pill pill-ok", g.workingCount + (lang === "ko" ? " 작업 중" : " working")));
          }
          titleCol.appendChild(nameLine);

          const baseNoteId = g.cwdPath || g.rawProjectName;
          const noteKey = g.isUngrouped ? "" : ((g.target === "local" ? "" : (g.target + "::")) + baseNoteId);
          const existingNote = noteKey ? (workspaceNotes[noteKey] || (g.target === "local" ? (workspaceNotes[baseNoteId] || "") : "")) : "";
          const noteRow = el("div", "project-note-row");
          const activeEditKey = _pendingEditKey || editingNoteKey;
          if (noteKey && activeEditKey === noteKey && !READ_ONLY && SESSION_TOKEN) {
            const inp = document.createElement("input");
            inp.type = "text";
            inp.className = "note-input";
            inp.maxLength = 120;
            inp.value = existingNote;
            inp.placeholder = lang === "ko" ? "이 폴더에서 하는 작업 메모 (예: 블로그 메인 수정)" : "Short note for this project (e.g. Landing page)";
            const svB = el("button", "btn btn-xs btn-primary", t("saveMemoBtn"));
            svB.type = "button";
            svB.addEventListener("click", () => saveProjectNote(noteKey, inp.value, svB));
            inp.addEventListener("keydown", (ev) => {
              if (ev.isComposing) return;
              if (ev.key === "Enter") { ev.preventDefault(); saveProjectNote(noteKey, inp.value, svB); }
              else if (ev.key === "Escape") { editingNoteKey = null; if (latestPayload) renderAll(latestPayload); }
            });
            noteRow.appendChild(inp);
            const cnB = el("button", "btn btn-xs btn-ghost", t("confirmNo"));
            cnB.type = "button";
            cnB.addEventListener("click", () => { editingNoteKey = null; if (latestPayload) renderAll(latestPayload); });
            noteRow.appendChild(svB);
            noteRow.appendChild(cnB);
            setTimeout(() => { try { inp.focus(); inp.select(); } catch (_) {} }, 10);
          } else if (existingNote) {
            noteRow.appendChild(el("span", "project-note-text", "📝 " + existingNote));
            if (!READ_ONLY && SESSION_TOKEN) {
              const edB = el("button", "btn btn-xs btn-ghost", "✏️");
              edB.type = "button";
              edB.title = lang === "ko" ? "메모 수정" : "Edit note";
              edB.addEventListener("click", () => renderDetectedAgentsWithEdit(entries, nowTs, noteKey));
              noteRow.appendChild(edB);
            }
          } else if (!READ_ONLY && SESSION_TOKEN && !g.isUngrouped && noteKey) {
            const addNB = el("button", "btn btn-xs btn-ghost", t("addMemoBtn"));
            addNB.type = "button";
            addNB.addEventListener("click", () => renderDetectedAgentsWithEdit(entries, nowTs, noteKey));
            noteRow.appendChild(addNB);
          }
          if (noteRow.childNodes.length) titleCol.appendChild(noteRow);
          gHead.appendChild(titleCol);

          const gActs = el("div", "toolbar-group");
          const firstItem = g.items[0];
          const gSnap = latestPayload && latestPayload.targets && latestPayload.targets[g.target];
          const gIsLocal = (gSnap && gSnap.is_remote != null) ? !gSnap.is_remote : (g.target === "local");
          if (!READ_ONLY && SESSION_TOKEN && gIsLocal && g.cwdPath && firstItem) {
            const oDirB = el("button", "btn btn-xs btn-ghost", t("folderBtn"));
            oDirB.type = "button";
            oDirB.addEventListener("click", () => openAgentDir(g.target, firstItem.agent, oDirB));
            gActs.appendChild(oDirB);
          }
          if (!READ_ONLY && SESSION_TOKEN && g.cwdPath) {
            const newHereB = el("button", "btn btn-xs btn-ghost", t("openHereBtn"));
            newHereB.type = "button";
            newHereB.addEventListener("click", () => openLaunchModal(g.target, g.cwdPath));
            gActs.appendChild(newHereB);
          }
          gHead.appendChild(gActs);
          gBox.appendChild(gHead);

          const grid = el("div", "agent-grid");
          for (const item of g.items) {
            grid.appendChild(renderAgentTile(item, nowTs, { inGroup: true }));
          }
          gBox.appendChild(grid);
          grpWrap.appendChild(gBox);
        }
        box.appendChild(grpWrap);
      } else {
        const grid = el("div", "agent-grid");
        for (const item of cliItems) {
          grid.appendChild(renderAgentTile(item, nowTs, { inGroup: false }));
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

  let _pendingEditKey = null;
  function renderDetectedAgentsWithEdit(entries, nowTs, noteKey) {
    editingNoteKey = null;
    _pendingEditKey = noteKey;
    renderDetectedAgents(entries, nowTs);
    editingNoteKey = noteKey;
    _pendingEditKey = null;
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

    const strictB = el("button", "btn btn-xs btn-ghost hidden", "");
    strictB.type = "button";
    strictB.addEventListener("click", async () => {
      if (READ_ONLY || !SESSION_TOKEN) return;
      const tgt = activeShieldTarget((latestPayload && latestPayload.targets) || {});
      const curSec = (latestPayload && latestPayload.targets && latestPayload.targets[tgt] && latestPayload.targets[tgt].security) || {};
      const nextStrict = !Boolean(curSec.strict_allowlist);
      strictB.disabled = true;
      try {
        const res = await postAction("/api/action/shield_policy", { target: tgt, strict_allowlist: nextStrict });
        if (!res.ok) showToast(res.error || "Strict allowlist update failed", true);
        else showToast(tgt + (nextStrict ? (lang === "ko" ? " 기본 도메인 차단 ON" : " Strict Allowlist ON") : (lang === "ko" ? " 기본 도메인 허용" : " Default Allowlist ON")), false);
      } catch (e) {
        showToast(String(e), true);
      } finally {
        strictB.disabled = false;
      }
    });
    left.appendChild(strictB);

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

    const fwB = el("button", "btn btn-xs btn-ghost", "");
    fwB.type = "button";
    fwB.addEventListener("click", () => toggleFirewallPanel());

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
    right.appendChild(fwB);
    right.appendChild(clrB);
    bar.replaceChildren(left, right);
    shieldToolbarEls = { bar, enfPill, netSel, netOpts, strictB, sDemoB, scanB, fwB, clrB };
    return shieldToolbarEls;
  }

  async function runRepoScan(folderPath) {
    const clean = String(folderPath || "").trim();
    if (!clean || READ_ONLY || !SESSION_TOKEN) return;
    scanPath = clean;
    scanLoading = true;
    renderRepoScanPanel();
    try {
      scanResult = await postAction("/api/action/scan_repo", { path: clean, audit: scanAuditCode });
    } catch (e) {
      scanResult = { ok: false, error: String(e) };
    } finally {
      scanLoading = false;
      renderRepoScanPanel();
    }
  }

  function renderRepoScanPanel() {
    const advPanel = document.getElementById("repoScanPanel");
    const simplePanel = document.getElementById("simpleRepoScanPanel");
    const panel = (uiMode === "simple" && simplePanel) ? simplePanel : advPanel;
    const other = (panel === simplePanel) ? advPanel : simplePanel;
    if (other) {
      other.classList.add("hidden");
      other.replaceChildren();
    }
    if (!panel || !scanPanelOpen || READ_ONLY || !SESSION_TOKEN) {
      if (panel) {
        panel.classList.add("hidden");
        panel.replaceChildren();
      }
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

    const auditB = el("button", "btn btn-xs " + (scanAuditCode ? "btn-ok" : "btn-ghost"),
      lang === "ko"
        ? ("🛡️ 코드 취약점 감사: " + (scanAuditCode ? "ON" : "OFF"))
        : ("🛡️ Code Audit: " + (scanAuditCode ? "ON" : "OFF"))
    );
    auditB.type = "button";
    auditB.title = lang === "ko"
      ? "인증 우회·하드코딩 시크릿·TLS 비활성화·SQLi/명령어 인젝션 정적 감사(--audit)"
      : "Static security audit for hardcoded secrets, auth bypass, disabled TLS, and SQL/command injection (--audit)";
    auditB.addEventListener("click", () => {
      scanAuditCode = !scanAuditCode;
      renderRepoScanPanel();
    });
    row.appendChild(auditB);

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

  async function loadFirewallStatus() {
    try {
      const r = await fetch("/api/firewall");
      if (r.ok) {
        firewallData = await r.json();
        if (!firewallPreview && firewallData.enable_plan) firewallPreview = firewallData.enable_plan;
      }
    } catch (_) {}
    renderFirewallPanel();
  }

  async function loadFirewallPreview(action) {
    if (READ_ONLY || !SESSION_TOKEN) return;
    firewallLoading = true;
    renderFirewallPanel();
    try {
      const res = await postAction("/api/action/firewall_preview", {
        action: action || "enable",
        include_exfil_sinks: Boolean(fwOpts.include_exfil_sinks),
        block_mining_ports: Boolean(fwOpts.block_mining_ports),
        hosts_only: Boolean(fwOpts.hosts_only),
      });
      firewallPreview = res;
    } catch (e) {
      firewallPreview = { ok: false, error: String(e) };
    } finally {
      firewallLoading = false;
      renderFirewallPanel();
    }
  }

  function toggleFirewallPanel() {
    firewallPanelOpen = !firewallPanelOpen;
    if (firewallPanelOpen && !firewallData) {
      loadFirewallStatus();
    } else if (firewallPanelOpen && !READ_ONLY && SESSION_TOKEN) {
      loadFirewallPreview("enable");
    }
    renderFirewallPanel();
  }

  function renderFirewallPanel() {
    const advPanel = document.getElementById("firewallPanel");
    const simplePanel = document.getElementById("simpleFirewallPanel");
    const panel = (uiMode === "simple" && simplePanel) ? simplePanel : advPanel;
    const other = (panel === simplePanel) ? advPanel : simplePanel;
    if (other) {
      other.classList.add("hidden");
      other.replaceChildren();
    }
    if (!panel || !firewallPanelOpen) {
      if (panel) {
        panel.classList.add("hidden");
        panel.replaceChildren();
      }
      return;
    }
    const isKo = lang === "ko";
    panel.classList.remove("hidden");
    panel.replaceChildren();
    const box = el("div", "scan-box");

    const head = el("div", "inv-model-scan-head");
    head.appendChild(el("span", "", isKo
      ? "🧱 호스트 방화벽 · 관리자 권한 방어 안내 (웹 UI는 sudo/암호를 절대 실행하지 않음)"
      : "🧱 Host Firewall · Admin Permission Guide (Web UI never invokes sudo/UAC)"));
    const clB = el("button", "btn btn-xs btn-ghost", t("closeBtn"));
    clB.type = "button";
    clB.addEventListener("click", () => { firewallPanelOpen = false; renderFirewallPanel(); });
    head.appendChild(clB);
    box.appendChild(head);

    const st = (firewallData && firewallData.status) || null;
    if (st) {
      const tp = (st.third_party_firewalls || []).join(", ");
      const stLine = isKo
        ? ("현재 상태: hosts 차단 " + (st.hosts_enabled ? ("ON (" + st.blocked_domain_count + "개 도메인)") : "OFF")
          + " · 방화벽 규칙 " + (st.firewall_active ? "ACTIVE" : "OFF")
          + (st.os === "darwin" ? (" · 개별 앱 방화벽: " + (tp || "미감지")) : ""))
        : ("Status: hosts sinkhole " + (st.hosts_enabled ? ("ON (" + st.blocked_domain_count + " domains)") : "OFF")
          + " · firewall " + (st.firewall_active ? "ACTIVE" : "OFF")
          + (st.os === "darwin" ? (" · per-app FW: " + (tp || "none")) : ""));
      box.appendChild(el("div", "section-sub", stLine));
    }

    if (!READ_ONLY && SESSION_TOKEN) {
      const optRow = el("div", "toolbar-group");
      const mkToggle = (key, lblKo, lblEn) => {
        const b = el("button", "btn btn-xs " + (fwOpts[key] ? "btn-ok" : "btn-ghost"),
          (fwOpts[key] ? "✓ " : "") + (isKo ? lblKo : lblEn));
        b.type = "button";
        b.addEventListener("click", () => {
          fwOpts[key] = !fwOpts[key];
          loadFirewallPreview("enable");
        });
        return b;
      };
      optRow.appendChild(mkToggle("include_exfil_sinks", "악성 웹훅 싱크 포함", "Include Exfil Sinks"));
      optRow.appendChild(mkToggle("block_mining_ports", "외부 채굴 포트 차단", "Block Mining Ports"));
      optRow.appendChild(mkToggle("hosts_only", "hosts 파일만 적용", "Hosts File Only"));
      const disB = el("button", "btn btn-xs btn-ghost", isKo ? "원복 계획 미리보기" : "Preview Rollback");
      disB.type = "button";
      disB.addEventListener("click", () => loadFirewallPreview("disable"));
      optRow.appendChild(disB);
      box.appendChild(optRow);
    }

    if (firewallLoading) {
      box.appendChild(el("div", "section-sub", t("loadingLogs")));
    } else if (firewallPreview && firewallPreview.ok) {
      const p = firewallPreview;
      const card = el("div", "scan-finding medium");
      card.appendChild(el("strong", "", isKo ? ("① 무엇을 위해? — " + p.title_ko) : ("① Purpose — " + p.title_en)));
      for (const line of ((isKo ? p.purpose_ko : p.purpose_en) || [])) {
        card.appendChild(el("div", "", "• " + line));
      }
      box.appendChild(card);

      const privCard = el("div", "scan-finding low");
      privCard.appendChild(el("strong", "", isKo ? "② 어떤 관리자 권한을 요청하나요?" : "② Administrator Privilege Requested"));
      privCard.appendChild(el("div", "", isKo ? p.privilege_ko : p.privilege_en));
      if ((p.targets || []).length) {
        privCard.appendChild(el("div", "sec-cmd", (isKo ? "변경 대상: " : "Targets: ") + p.targets.join(" | ")));
      }
      box.appendChild(privCard);

      const prev = p.preview_rules || {};
      const ruleTxt = [prev.hosts_block || "", prev.firewall_rules || ""].filter(Boolean).join("\n").trim();
      if (ruleTxt) {
        const ruleBox = el("div", "sec-cmd");
        ruleBox.textContent = ruleTxt.slice(0, 1200);
        box.appendChild(ruleBox);
      }

      if (p.os_honest_note_ko || p.os_honest_note_en) {
        box.appendChild(el("div", "inv-model-tip", "ℹ️ " + (isKo ? p.os_honest_note_ko : p.os_honest_note_en)));
      }

      const cmdRow = el("div", "toolbar-group");
      const runCmd = p.cli_command || "caprun firewall enable";
      const copyRun = el("button", "btn btn-xs btn-primary",
        isKo ? ("📋 터미널 실행 명령 복사: " + runCmd) : ("📋 Copy Command: " + runCmd));
      copyRun.type = "button";
      copyRun.addEventListener("click", () => {
        if (navigator.clipboard) navigator.clipboard.writeText(runCmd).catch(() => {});
        showToast(isKo ? "터미널에 붙여 넣어 권한 승인 후 실행하세요: " + runCmd : "Copied command: " + runCmd, false);
      });
      cmdRow.appendChild(copyRun);
      if (p.rollback_cmd) {
        const copyRb = el("button", "btn btn-xs btn-ghost",
          isKo ? ("↩ 원복 복사: " + p.rollback_cmd) : ("↩ Rollback: " + p.rollback_cmd));
        copyRb.type = "button";
        copyRb.addEventListener("click", () => {
          if (navigator.clipboard) navigator.clipboard.writeText(p.rollback_cmd).catch(() => {});
          showToast(isKo ? "원복 명령어 복사됨" : "Copied rollback command", false);
        });
        cmdRow.appendChild(copyRb);
      }
      box.appendChild(cmdRow);
    } else if (firewallPreview && !firewallPreview.ok) {
      box.appendChild(el("div", "err-box", firewallPreview.error || "Preview failed"));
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
    tb.fwB.textContent = lang === "ko" ? "🧱 호스트 방화벽 (관리자)" : "🧱 Host Firewall (Admin)";
    tb.clrB.textContent = t("shieldClearBtn");

    const hideMut = READ_ONLY || !SESSION_TOKEN;
    tb.netSel.classList.toggle("hidden", hideMut);
    const isStrict = Boolean(activeSec.strict_allowlist);
    tb.strictB.className = "btn btn-xs " + (isStrict ? "btn-ok" : "btn-ghost");
    tb.strictB.textContent = lang === "ko"
      ? (isStrict ? "🔒 기본 도메인 차단 ON" : "🔓 기본 도메인 차단 OFF")
      : (isStrict ? "🔒 No Default Hosts ON" : "🔓 No Default Hosts OFF");
    tb.strictB.title = lang === "ko"
      ? "켜면 github.com·pypi.org 등 기본 허용 도메인도 모두 차단하고 명시한 호스트만 허용합니다"
      : "When ON, blocks built-in defaults (github.com, pypi.org, etc.) and allows ONLY explicitly configured hosts";
    tb.strictB.classList.toggle("hidden", hideMut || curPol !== "allowlist");
    tb.sDemoB.classList.toggle("hidden", hideMut);
    tb.scanB.classList.toggle("hidden", hideMut);
    tb.fwB.classList.toggle("hidden", !SESSION_TOKEN);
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
      for (const e of (sec.events || [])) {
        if (e && e.category === "cost_cap") continue;
        allEvs.push({ target: alias, item: e });
      }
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
    for (const opt of tb.capSel.options) {
      if (opt.value === "0") opt.textContent = lang === "ko" ? "세션 상한: 꺼짐" : "Session Cap: Off";
      else opt.textContent = (lang === "ko" ? "세션 상한: $" : "Session Cap: $") + opt.value;
    }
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
        lbl: isKo ? "오늘 추정 API 비용 (종량제 환산)" : "Est. API Spend Today (API-rate equiv.)",
        val: "$" + todayUsd.toFixed(2),
        cls: todayUsd >= Number(cfg.hourly_cost_usd || 25) ? "warn" : "",
        sub: isKo ? ("최근 1시간 $" + hourUsd.toFixed(2) + " · 상한 $" + Number(cfg.hourly_cost_usd || 25).toFixed(0) + "/h (정액제 실과금 아님)") : ("$" + hourUsd.toFixed(2) + " last 1h · cap $" + Number(cfg.hourly_cost_usd || 25).toFixed(0) + "/h (not subscription billing)"),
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
      } else if (s.session_active === false) {
        top.appendChild(el("span", "pill pill-muted", isKo ? "대기/종료" : "Idle/Ended"));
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
      const rightG = el("div", "toolbar-group");
      const lkInfo = llmLockCandidates(item);
      const matchedLock = lkInfo.cands.find(k => flowProtectedLlms.includes(k)) || "";
      const isProt = Boolean(matchedLock);
      if (!READ_ONLY && SESSION_TOKEN && lkInfo.primary) {
        const lkB = el("button", "btn btn-xs " + (isProt ? "btn-ok" : "btn-ghost"), isProt ? (lang === "ko" ? "🔒 보호됨" : "🔒 Protected") : (lang === "ko" ? "🔓 보호" : "🔓 Protect"));
        lkB.type = "button";
        lkB.title = lang === "ko" ? "Flow 모델 교체 시 이 LLM을 절대 내리지 않도록 잠급니다" : "Lock this LLM so Flow model swaps never unload it";
        lkB.addEventListener("click", () => toggleLlmProtect(isProt ? matchedLock : lkInfo.primary, !isProt, lkB));
        rightG.appendChild(lkB);
      }
      rightG.appendChild(el("span", "pill pill-muted", item.target));
      head.appendChild(rightG);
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
      hdr.appendChild(el("span", "pill adv-only " + (isHard ? "pill-cap" : "pill-muted"), (isHard ? "🔒 " : "⚡ ") + enf));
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

      const ctrlRow = el("div", "machine-ctrl-row adv-only");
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

  function renderHealthBanner(targetMap, detectedEntries, llmEntries, nowTs) {
    const box = document.getElementById("healthBanner");
    if (!box) return;
    const isKo = lang === "ko";
    const hideMut = READ_ONLY || !SESSION_TOKEN;

    let totalRam = 0;
    let freeRam = 0;
    let cpuUsedTotal = 0;
    let cpuCapTotal = 0;
    let riskCount = 0;
    let alertCount = 0;
    for (const [alias, snap] of Object.entries(targetMap || {})) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      if (!snap || !snap.ok) continue;
      const h = snap.host || {};
      totalRam += Number(h.ram_total_bytes || 0);
      freeRam += Number(h.ram_available_bytes != null ? h.ram_available_bytes : (h.ram_avail_bytes || 0));
      cpuCapTotal += Math.max(1, Number(h.cpu_total || 1));
      const cpuMap = h.live_cpu_by_agent || h.cpu_by_agent || {};
      for (const v of Object.values(cpuMap)) cpuUsedTotal += Number(v || 0);
      riskCount += Number((snap.guard && snap.guard.at_risk_count) || 0);
      alertCount += Number((snap.security && (snap.security.live_alerts || []).length) || 0);
    }
    const ramUsedPct = totalRam > 0 ? Math.min(100, Math.round(((totalRam - freeRam) / totalRam) * 100)) : 0;
    const cpuUsedPct = cpuCapTotal > 0 ? Math.min(100, Math.round((cpuUsedTotal / cpuCapTotal) * 100)) : 0;

    const cliEntries = detectedEntries.filter(x => x.agent && x.agent.kind === "cli");
    const workingCnt = detectedEntries.filter(x => x.agent && x.agent.activity === "working").length;
    const idleCli = cliEntries.filter(x => {
      const a = x.agent;
      return !a.paused && a.activity === "idle";
    });
    const idleWithDur = idleCli.map(x => {
      const aKey = x.target + ":" + x.agent.pid;
      const st = agentIdleSince.get(aKey);
      const sec = st != null ? Math.max(0, (nowTs || (Date.now() / 1000)) - st) : Number(x.agent.uptime_s || 0);
      return { entry: x, idleSec: sec };
    });
    const staleIdle = idleWithDur.filter(o => o.idleSec >= 1800).map(o => o.entry);
    const mediumIdle = idleWithDur.filter(o => o.idleSec >= 300).map(o => o.entry);
    const cleanupCandidates = staleIdle.length > 0 ? staleIdle : (mediumIdle.length >= 2 ? mediumIdle : []);
    // On POSIX (macOS/Linux), interactive TTY agents cannot be SIGSTOPped safely — filter pause candidates!
    const pauseCandidates = cleanupCandidates.filter(x => {
      const tOs = String(((targetMap[x.target] && targetMap[x.target].host && targetMap[x.target].host.os) || "")).toLowerCase();
      if (tOs.startsWith("win")) return true;
      return !x.agent.tty;
    });
    const cleanupRam = cleanupCandidates.reduce((s, x) => s + Number(x.agent.rss_bytes || 0), 0);
    if (!cleanupCandidates.length) {
      confirmCleanupIdle = false;
      confirmCleanupSnapshot = null;
    }

    // Find top memory culprits (AI apps + Local LLMs)
    const culprits = [];
    for (const item of llmEntries) {
      const m = item.llm;
      const bytes = Math.max(Number(m.rss_bytes || 0), Number(m.vram_bytes || 0));
      if (bytes >= 1.5 * 1024 * 1024 * 1024) {
        culprits.push({
          label: (m.display_name || m.engine) + " " + fmtBytes(bytes),
          bytes: bytes,
          isOllama: String(m.engine || "").toLowerCase().includes("ollama")
        });
      }
    }
    for (const item of detectedEntries) {
      const a = item.agent;
      const b = Number(a.rss_bytes || 0);
      if (b >= 1.5 * 1024 * 1024 * 1024) {
        culprits.push({ label: (a.display_name || a.agent_name) + " " + fmtBytes(b), bytes: b, isOllama: false });
      }
    }
    culprits.sort((a, b) => b.bytes - a.bytes);
    const hasHeavyOllama = culprits.some(c => c.isOllama);

    const disk = (inventoryData && inventoryData.disk) || {};
    const diskFree = Number(disk.free_bytes || 0);
    const diskUsedPct = Number(disk.used_pct || 0);

    let level = "ok";
    let badgeTxt = isKo ? "🟢 쾌적함" : "🟢 Smooth";
    let headline = isKo ? "지금 컴퓨터 상태가 쾌적해요" : "Your PC is running smoothly";
    let detail = isKo
      ? ("AI 도구 " + detectedEntries.length + "개 감지됨 (" + workingCnt + "개 작업 중) · 메모리 여유 " + fmtBytes(freeRam))
      : (detectedEntries.length + " AI tool(s) detected (" + workingCnt + " working) · " + fmtBytes(freeRam) + " RAM free");

    if (riskCount > 0 || alertCount > 0 || ramUsedPct >= 86 || cpuUsedPct >= 85) {
      level = "err";
      badgeTxt = isKo ? "🔴 느려짐·주의" : "🔴 Heavy Load";
      if (riskCount > 0) {
        headline = isKo ? "AI가 같은 작업을 반복 중이에요 — 잠깐 멈추는 게 좋아요" : "An AI agent may be stuck in a retry loop";
      } else if (alertCount > 0) {
        headline = isKo ? "수상한 접근이 감지되었어요" : "Suspicious security activity detected";
      } else {
        headline = isKo ? "메모리·CPU 사용량이 높아 컴퓨터가 느려질 수 있어요" : "High memory/CPU load — your PC may feel slow";
      }
      detail = isKo
        ? ("메모리 " + ramUsedPct + "% 사용 중" + (cleanupCandidates.length ? (" · 오래 안 쓴 AI " + cleanupCandidates.length + "개를 잠재워 부담을 줄여보세요.") : " · 아래에서 무거운 AI 도구를 확인해 보세요."))
        : ("RAM " + ramUsedPct + "% used" + (cleanupCandidates.length ? (" · Pause " + cleanupCandidates.length + " idle AI session(s) to free up headroom.") : " · Check heavy AI tools below."));
    } else if (ramUsedPct >= 72 || staleIdle.length > 0 || (diskUsedPct >= 88 && diskFree > 0)) {
      level = "warn";
      badgeTxt = isKo ? "🟡 정리 추천" : "🟡 Cleanup Tip";
      if (staleIdle.length > 0) {
        headline = isKo
          ? ("오래 안 쓴 AI 창 " + staleIdle.length + "개가 메모리를 쓰고 있어요 (" + fmtBytes(cleanupRam) + ")")
          : (staleIdle.length + " idle AI session(s) have been sitting open (" + fmtBytes(cleanupRam) + ")");
        detail = isKo
          ? "대화 내용을 지우지 않고 잠깐 잠재우거나(일시정지) 안 쓰는 창을 한 번에 정리할 수 있어요."
          : "Pause them safely (keeps full chat context) or close unused sessions in 1 click.";
      } else if (diskUsedPct >= 88 && diskFree > 0) {
        headline = isKo ? ("저장공간이 부족해지고 있어요 (남은 용량 " + fmtBytes(diskFree) + ")") : ("Disk space is getting low (" + fmtBytes(diskFree) + " free)");
        detail = isKo ? "오른쪽 '깔아둔 AI 도구 & 용량'에서 안 쓰는 AI 모델 폴더를 바로 열어 비울 수 있어요." : "Check 'Installed AI Tools & Storage' to inspect big AI model caches.";
      } else {
        headline = isKo ? ("메모리 " + ramUsedPct + "% 사용 중 — 백그라운드 AI를 확인해 보세요") : ("RAM is at " + ramUsedPct + "% — check background AI apps");
        detail = isKo ? "안 쓰는 AI 앱이나 로컬 모델을 잠깐 쉬게 하면 컴퓨터가 훨씬 가벼워져요." : "Pausing unused AI sessions or stopping idle local models frees memory immediately.";
      }
    }

    box.className = "health-banner " + level;
    box.replaceChildren();

    // Peak-End Rule: celebratory confirmation card right after 1-click idle cleanup
    if (lastCleanupResult && lastCleanupResult.count > 0 && (Date.now() - lastCleanupResult.ts) < 30000) {
      const pk = el("div", "cleanup-peak");
      const freedTxt = (lastCleanupResult.op === "terminate" && lastCleanupResult.freedBytes > 0)
        ? (" · " + (isKo ? "약 " : "~") + fmtBytes(lastCleanupResult.freedBytes))
        : "";
      const pkText = lastCleanupResult.op === "pause"
        ? (isKo
          ? ("🎉 정리 완료! 방치 AI " + lastCleanupResult.count + "개 잠재움 (대화 내용 그대로 유지)")
          : ("🎉 Done! Paused " + lastCleanupResult.count + " idle AI session(s) (chat context preserved)"))
        : (isKo
          ? ("🎉 깔끔하게 정리됐어요! 방치 AI " + lastCleanupResult.count + "개 종료" + freedTxt + " 확보")
          : ("🎉 All clean! Closed " + lastCleanupResult.count + " idle AI session(s)" + freedTxt + " freed"));
      pk.appendChild(el("span", "", pkText));
      const pkX = el("button", "btn btn-xs btn-ghost", "✕");
      pkX.type = "button";
      pkX.addEventListener("click", () => { lastCleanupResult = null; if (latestPayload) renderAll(latestPayload); });
      pk.appendChild(pkX);
      box.appendChild(pk);
    } else if (lastCleanupResult) {
      lastCleanupResult = null;
    }

    const top = el("div", "health-top");
    const copy = el("div", "health-copy");
    const titleRow = el("div", "health-title-row");
    titleRow.appendChild(el("span", "pill " + (level === "ok" ? "pill-ok" : level === "warn" ? "pill-warn" : "pill-err"), badgeTxt));
    titleRow.appendChild(el("span", "health-headline", headline));
    copy.appendChild(titleRow);
    copy.appendChild(el("div", "health-detail", detail));

    if (culprits.length || staleIdle.length) {
      const cRow = el("div", "health-culprits");
      cRow.appendChild(el("span", "section-sub", isKo ? "주요 사용:" : "Top usage:"));
      for (const c of culprits.slice(0, 3)) {
        cRow.appendChild(el("span", "pill pill-muted", c.label));
      }
      if (staleIdle.length) {
        cRow.appendChild(el("span", "pill pill-warn", isKo ? ("💤 방치 " + staleIdle.length + "개 (" + fmtBytes(cleanupRam) + ")") : ("💤 " + staleIdle.length + " idle (" + fmtBytes(cleanupRam) + ")")));
      }
      copy.appendChild(cRow);
    }
    top.appendChild(copy);

    const acts = el("div", "health-actions");
    if (!hideMut && cleanupIdleInFlight) {
      const busyB = el(
        "button",
        "btn btn-cta " + (cleanupIdleInFlight === "pause" ? "btn-cta-ok" : "btn-cta-danger") + " is-loading",
        cleanupIdleInFlight === "pause"
          ? (isKo ? "⏳ 잠재우는 중..." : "⏳ Pausing...")
          : (isKo ? "⏳ 정리 중..." : "⏳ Closing...")
      );
      busyB.type = "button";
      busyB.disabled = true;
      acts.appendChild(busyB);
    } else if (!hideMut && cleanupCandidates.length > 0) {
      if (pauseCandidates.length > 0) {
        // Hick + Fitts + Von Restorff: ONE recommended prominent CTA
        const pauseAllB = el("button", "btn btn-cta btn-cta-ok", isKo ? ("💤 안 쓰는 AI 잠재우기 (" + pauseCandidates.length + ")") : ("💤 Pause Idle (" + pauseCandidates.length + ")"));
        pauseAllB.type = "button";
        pauseAllB.addEventListener("click", () => cleanupIdleAgents(pauseCandidates, "pause", pauseAllB));
        acts.appendChild(pauseAllB);
      }

      if (confirmCleanupIdle && confirmCleanupSnapshot && confirmCleanupSnapshot.length > 0) {
        const snapList = confirmCleanupSnapshot;
        const yB = el("button", "btn btn-cta btn-cta-danger", isKo ? ("정말 " + snapList.length + "개 종료") : ("Close " + snapList.length + " now"));
        yB.type = "button";
        yB.addEventListener("click", () => {
          confirmCleanupIdle = false;
          confirmCleanupSnapshot = null;
          cleanupIdleAgents(snapList, "terminate", yB);
        });
        const nB = el("button", "btn btn-xs btn-ghost", t("confirmNo"));
        nB.type = "button";
        nB.addEventListener("click", () => { confirmCleanupIdle = false; confirmCleanupSnapshot = null; if (latestPayload) renderAll(latestPayload); });
        acts.appendChild(yB);
        acts.appendChild(nB);
      } else {
        const closeCls = pauseCandidates.length > 0 ? "btn btn-xs btn-ghost" : "btn btn-cta";
        const closeAllB = el("button", closeCls, isKo ? ("🧹 방치 종료 (" + cleanupCandidates.length + ")") : ("🧹 Close Idle (" + cleanupCandidates.length + ")"));
        closeAllB.type = "button";
        closeAllB.addEventListener("click", () => {
          confirmCleanupSnapshot = cleanupCandidates.slice();
          confirmCleanupIdle = true;
          if (latestPayload) renderAll(latestPayload);
        });
        acts.appendChild(closeAllB);
      }
    }
    if (hasHeavyOllama) {
      const olB = el("button", "btn btn-xs btn-ghost", isKo ? "📋 Ollama 모델 비우기 명령 복사" : "📋 Copy `ollama ps`");
      olB.type = "button";
      olB.title = isKo ? "터미널에서 실행 중인 Ollama 모델을 확인하고 `ollama stop <모델>`로 메모리를 비울 수 있어요" : "Check loaded Ollama models so you can run `ollama stop <model>`";
      olB.addEventListener("click", () => copyText("ollama ps", olB, olB.textContent));
      acts.appendChild(olB);
    }
    if (!hideMut && detectedEntries.length === 0) {
      const startB = el("button", "btn btn-cta", t("launchBtnSimple"));
      startB.type = "button";
      startB.addEventListener("click", () => openLaunchModal());
      acts.appendChild(startB);
    }
    top.appendChild(acts);
    box.appendChild(top);

    const stats = el("div", "health-stats");
    if (totalRam > 0) {
      const sRam = el("span", "health-stat-item");
      sRam.appendChild(document.createTextNode(isKo ? "🧠 메모리 여유 " : "🧠 RAM free "));
      sRam.appendChild(el("strong", "", fmtBytes(freeRam) + " / " + fmtBytes(totalRam) + " (" + (100 - ramUsedPct) + "%)"));
      stats.appendChild(sRam);
    }
    const sCpu = el("span", "health-stat-item");
    sCpu.appendChild(document.createTextNode(isKo ? "⚡ AI CPU 사용 " : "⚡ AI CPU "));
    sCpu.appendChild(el("strong", "", cpuUsedPct + "%"));
    stats.appendChild(sCpu);

    if (disk.total_bytes) {
      const sDisk = el("span", "health-stat-item");
      sDisk.appendChild(document.createTextNode(isKo ? "💾 남은 저장공간 " : "💾 Disk free "));
      sDisk.appendChild(el("strong", "", fmtBytes(disk.free_bytes)));
      stats.appendChild(sDisk);
    }
    if (inventoryData && inventoryData.total_ai_bytes > 0) {
      const sAi = el("span", "health-stat-item");
      sAi.appendChild(document.createTextNode(isKo ? "📦 AI 모델·캐시 " : "📦 AI Models & Cache "));
      sAi.appendChild(el("strong", "", (inventoryData.approximate ? "~" : "") + fmtBytes(inventoryData.total_ai_bytes)));
      stats.appendChild(sAi);
    }
    box.appendChild(stats);
  }

  function renderSimpleSafety(targetMap) {
    const grid = document.getElementById("simpleSafetyGrid");
    if (!grid) return;
    const isKo = lang === "ko";
    const hideMut = READ_ONLY || !SESSION_TOKEN;
    const tgt = activeShieldTarget(targetMap);
    const activeGuard = (targetMap[tgt] && targetMap[tgt].guard) || {};
    const guardCfg = activeGuard.config || {};
    const autoPauseOn = Boolean(guardCfg.auto_pause);
    let todayUsd = 0;
    let blockedTotal = 0;
    for (const [alias, snap] of Object.entries(targetMap || {})) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      todayUsd += Number((snap.guard && snap.guard.today_cost_usd) || 0);
      blockedTotal += Number((snap.security && snap.security.blocked_count) || 0);
    }
    const hookOn = Boolean(setupData && setupData.claude_hook_installed);

    grid.replaceChildren();

    // Switch 1: PC Freeze Protection
    const t1 = el("div", "safety-tile" + (hookOn ? " on" : ""));
    const h1 = el("div", "safety-tile-head");
    h1.appendChild(el("span", "", isKo ? "🛡️ 컴퓨터 멈춤 방지" : "🛡️ PC Freeze Guard"));
    h1.appendChild(el("span", "pill " + (hookOn ? "pill-cap" : "pill-muted"), hookOn ? (isKo ? "켜짐 ✓" : "ON ✓") : (isKo ? "대기" : "Ready")));
    t1.appendChild(h1);
    t1.appendChild(el("div", "safety-tile-desc", isKo
      ? "AI가 테스트·빌드를 돌리다 메모리를 너무 많이 쓰면 그 작업만 안전하게 멈춰서 내 컴퓨터가 얼어붙지 않게 지켜요."
      : "Caps runaway AI tests & builds so one heavy command can never freeze your laptop."));
    const a1 = el("div", "safety-tile-actions");
    if (!hideMut) {
      const hkB = el("button", "btn btn-xs " + (hookOn ? "btn-ghost" : "btn-primary"), hookOn ? (isKo ? "자동 보호 끄기" : "Disconnect") : (isKo ? "🛡️ Claude 자동 보호 켜기" : "🛡️ Enable Auto-Guard"));
      hkB.type = "button";
      hkB.addEventListener("click", async () => {
        hkB.disabled = true;
        try {
          const res = await postAction("/api/action/setup_hook", { enabled: !hookOn });
          showToast(res.message || res.error || (res.ok ? "Updated" : "Failed"), !res.ok);
        } catch (e) {
          showToast(String(e), true);
        } finally {
          await loadSetupStatus();
        }
      });
      a1.appendChild(hkB);

      const d1 = el("button", "btn btn-xs btn-ghost", isKo ? "▶ 5초 체험" : "▶ 5s Demo");
      d1.type = "button";
      d1.addEventListener("click", () => demoBtn.click());
      a1.appendChild(d1);
    }
    t1.appendChild(a1);
    grid.appendChild(t1);

    // Switch 2: Infinite Loop & Bill Brake
    const t2 = el("div", "safety-tile" + (autoPauseOn ? " on" : ""));
    const h2 = el("div", "safety-tile-head");
    h2.appendChild(el("span", "", isKo ? "🔁 무한 반복 · 요금 브레이크" : "🔁 Loop & Bill Brake"));
    h2.appendChild(el("span", "pill " + (autoPauseOn ? "pill-cap" : "pill-cost"), autoPauseOn ? (isKo ? "자동 멈춤 ON" : "Auto-Pause ON") : ("~$" + todayUsd.toFixed(2))));
    t2.appendChild(h2);
    t2.appendChild(el("div", "safety-tile-desc", isKo
      ? ("AI가 같은 에러를 반복하거나 요금이 급증하면 대화를 유지한 채 잠깐 멈춰줘요. (오늘 추정 ~$" + todayUsd.toFixed(2) + ")")
      : ("Catches stuck retry loops & cost spikes and pauses safely without losing chat context. (Est. today ~$" + todayUsd.toFixed(2) + ")")));
    const a2 = el("div", "safety-tile-actions");
    if (!hideMut) {
      const apB = el("button", "btn btn-xs " + (autoPauseOn ? "btn-ok" : "btn-primary"), autoPauseOn ? (isKo ? "⏸ 자동 멈춤 켜짐" : "⏸ Auto-Pause ON") : (isKo ? "⏸ 자동 멈춤 켜기" : "⏸ Turn ON Auto-Pause"));
      apB.type = "button";
      apB.addEventListener("click", async () => {
        apB.disabled = true;
        try {
          const res = await postAction("/api/action/guard_policy", { target: tgt, auto_pause: !autoPauseOn });
          if (!res.ok) showToast(res.error || "Update failed", true);
          else showToast(isKo ? ("무한반복 자동 일시정지 " + (!autoPauseOn ? "켜짐" : "꺼짐")) : ("Auto-Pause " + (!autoPauseOn ? "ON" : "OFF")), false);
        } catch (e) {
          showToast(String(e), true);
        } finally {
          apB.disabled = false;
        }
      });
      a2.appendChild(apB);

      const d2 = el("button", "btn btn-xs btn-ghost", isKo ? "🔁 3초 체험" : "🔁 3s Demo");
      d2.type = "button";
      d2.addEventListener("click", async () => {
        d2.disabled = true;
        try {
          const res = await postAction("/api/action/guard_demo", { target: tgt });
          if (!res.ok) showToast(res.error || "Demo failed", true);
          else showToast(t("guardDemoToast")(tgt), false);
        } catch (e) {
          showToast(String(e), true);
        } finally {
          setTimeout(() => { d2.disabled = false; }, 1600);
        }
      });
      a2.appendChild(d2);
    }
    t2.appendChild(a2);
    grid.appendChild(t2);

    // Switch 3: Untrusted Code Safety Check
    const t3 = el("div", "safety-tile on");
    const h3 = el("div", "safety-tile-head");
    h3.appendChild(el("span", "", isKo ? "🔍 수상한 코드 안전 검사" : "🔍 Code Safety Scanner"));
    h3.appendChild(el("span", "pill " + (blockedTotal > 0 ? "pill-err" : "pill-cap"), blockedTotal > 0 ? (isKo ? (blockedTotal + "건 차단") : (blockedTotal + " blocked")) : (isKo ? "감시 중 ✓" : "Armed ✓")));
    t3.appendChild(h3);
    t3.appendChild(el("div", "safety-tile-desc", isKo
      ? "인터넷·깃허브에서 받은 폴더를 AI에게 맡기기 전에 내 비밀번호·API 키를 빼가는 코드가 있는지 미리 검사해요."
      : "Scan downloaded GitHub folders for hidden install hooks, secret theft, or prompt injections before running."));
    const a3 = el("div", "safety-tile-actions");
    if (!hideMut) {
      const scB = el("button", "btn btn-xs btn-ok", isKo ? "🔍 폴더 안전 검사하기" : "🔍 Scan a Folder");
      scB.type = "button";
      scB.addEventListener("click", () => {
        scanPanelOpen = !scanPanelOpen;
        renderRepoScanPanel();
      });
      a3.appendChild(scB);
    }
    t3.appendChild(a3);
    grid.appendChild(t3);

    // Switch 4: Opt-in Administrator Host Firewall Guide
    const t4 = el("div", "safety-tile");
    const h4 = el("div", "safety-tile-head");
    h4.appendChild(el("span", "", isKo ? "🧱 호스트 방화벽 (선택 · 관리자)" : "🧱 Host Firewall (Opt-in Admin)"));
    const fwSt = (firewallData && firewallData.status) || null;
    const fwOn = Boolean(fwSt && (fwSt.hosts_enabled || fwSt.firewall_active));
    h4.appendChild(el("span", "pill " + (fwOn ? "pill-cap" : "pill-muted"), fwOn ? (isKo ? "적용됨 ✓" : "ACTIVE ✓") : (isKo ? "선택" : "Optional")));
    t4.appendChild(h4);
    t4.appendChild(el("div", "safety-tile-desc", isKo
      ? "스파이웨어 C2·트래커 도메인·공인 C2 IP·채굴 포트를 OS 전체에서 차단합니다. 적용 전 어떤 권한을 요청하는지 먼저 확인합니다."
      : "Blocks spyware C2 domains, trackers, C2 IPs, and mining ports host-wide. Reviews exact admin permissions before applying."));
    const a4 = el("div", "safety-tile-actions");
    const fwOpenB = el("button", "btn btn-xs btn-ghost", isKo ? "🔐 권한·규칙 미리보기" : "🔐 Preview Permissions");
    fwOpenB.type = "button";
    fwOpenB.addEventListener("click", () => toggleFirewallPanel());
    a4.appendChild(fwOpenB);
    t4.appendChild(a4);
    grid.appendChild(t4);
  }

  function renderInventory(detectedEntries, llmEntries) {
    const body = document.getElementById("inventoryBody");
    const badge = document.getElementById("inventoryBadge");
    if (!body || !badge) return;
    const isKo = lang === "ko";
    const hideMut = READ_ONLY || !SESSION_TOKEN;

    if (inventoryLoading && !inventoryData) {
      body.replaceChildren(el("div", "empty", isKo ? "설치된 AI 도구와 모델 용량을 확인하는 중..." : "Scanning installed AI tools & model caches..."));
      return;
    }
    const d = inventoryData;
    if (!d || !d.ok) {
      body.replaceChildren(el("div", "empty", isKo ? "새로고침(🔄)을 눌러 설치된 AI 도구와 용량을 확인해 보세요." : "Click 🔄 to scan installed AI tools & model storage."));
      return;
    }

    const totalAi = Number(d.total_ai_bytes || 0);
    badge.textContent = totalAi > 0 ? ((d.approximate ? "~" : "") + fmtBytes(totalAi)) : String((d.tools || []).length);

    body.replaceChildren();
    const liveKeys = new Set();
    for (const item of (detectedEntries || [])) {
      if (item.agent && item.agent.agent_name) liveKeys.add(String(item.agent.agent_name).toLowerCase());
    }
    for (const item of (llmEntries || [])) {
      if (item.llm && item.llm.engine) liveKeys.add(String(item.llm.engine).toLowerCase());
    }

    const tools = d.tools || [];
    body.appendChild(el("div", "sub-group-label", (isKo ? "설치된 AI 도구 (" : "Installed AI Tools (") + tools.length + (isKo ? "개)" : ")")));
    if (!tools.length) {
      body.appendChild(el("div", "empty", isKo ? "감지된 AI 도구가 아직 없습니다." : "No installed AI tools detected yet."));
    } else {
      const wrap = el("div", "inv-tools-wrap");
      for (const tool of tools) {
        const k = String(tool.key || "").toLowerCase();
        const isLive = liveKeys.has(k) || (k === "claude_desktop" && liveKeys.has("claude-desktop")) || (k === "lmstudio" && liveKeys.has("lm-studio"));
        const pill = el("span", "inv-tool-pill" + (isLive ? " live" : ""));
        if (isLive) pill.appendChild(el("span", "inv-live-dot"));
        pill.appendChild(document.createTextNode(tool.label + (isLive ? (isKo ? " · 켜짐" : " · Live") : "")));
        wrap.appendChild(pill);
      }
      body.appendChild(wrap);
    }

    const storage = d.storage || [];
    const stHead = el("div", "inv-sub-head");
    stHead.appendChild(el("div", "sub-group-label", isKo ? "AI 모델 · 캐시 디스크 용량" : "AI Model & Cache Disk Space"));
    const hasModelDirs = storage.some(st => st.kind === "models" || st.key === "torch_cache");
    if (!hideMut) {
      const scanBtns = el("div", "toolbar-group");
      if (hasModelDirs) {
        const scanAllB = el("button", "btn btn-xs btn-ok", isKo ? "🛡️ 내 모델 안전 검사 (GGUF·Ollama·HF)" : "🛡️ Scan My Models (GGUF·Ollama·HF)");
        scanAllB.type = "button";
        scanAllB.disabled = modelScanLoading;
        scanAllB.title = isKo ? "GGUF 챗 템플릿 오염 · 텐서 후미 바이트 스틸러 · Pickle · auto_map 정적 검사" : "Static scan for GGUF chat_template poisoning, trailing-byte malware, Pickle, and auto_map";
        scanAllB.addEventListener("click", () => scanInventoryModelsUi("all", scanAllB));
        scanBtns.appendChild(scanAllB);
      }
      const extScanB = el("button", "btn btn-xs btn-ghost", isKo ? "🧩 IDE 확장팩 검사" : "🧩 Scan IDE Extensions");
      extScanB.type = "button";
      extScanB.disabled = extScanLoading;
      extScanB.title = isKo ? "VS Code·Cursor·Windsurf·Trae 확장팩의 파일 열람 탈취·지갑 스틸러·0px 트래커 정적 검사" : "Static scan of VS Code/Cursor/Windsurf/Trae extensions for file exfil, wallet stealers, and hidden trackers";
      extScanB.addEventListener("click", () => scanExtensionsUi(extScanB));
      scanBtns.appendChild(extScanB);
      stHead.appendChild(scanBtns);
    }
    body.appendChild(stHead);
    if (!storage.length) {
      body.appendChild(el("div", "empty", isKo ? "큰 AI 모델·캐시 폴더가 발견되지 않았어요." : "No large AI model or cache folders found."));
    } else {
      const list = el("div", "inv-storage-list");
      for (const st of storage.slice(0, 7)) {
        const row = el("div", "inv-row");
        const main = el("div", "inv-row-main");
        main.appendChild(el("div", "inv-row-name", isKo ? st.label_ko : st.label_en));
        main.appendChild(el("div", "inv-row-path", st.display_path));
        row.appendChild(main);

        const right = el("div", "inv-row-right");
        const isBig = Number(st.bytes || 0) >= 5 * 1024 * 1024 * 1024;
        right.appendChild(el("span", "inv-size" + (isBig ? " big" : ""), (st.approximate ? "~" : "") + fmtBytes(st.bytes)));
        if (!hideMut && (st.kind === "models" || st.key === "torch_cache")) {
          const scB = el("button", "btn btn-xs btn-ghost", "🛡️");
          scB.type = "button";
          scB.disabled = modelScanLoading;
          scB.title = isKo ? "이 폴더의 GGUF·템플릿·Pickle 안전 검사" : "Scan models in this folder for GGUF/template/Pickle malware";
          scB.addEventListener("click", () => scanInventoryModelsUi(st.key, scB));
          right.appendChild(scB);
        }
        if (!hideMut && st.can_open) {
          const opB = el("button", "btn btn-xs btn-ghost", "📁");
          opB.type = "button";
          opB.title = isKo ? "폴더 열어서 직접 확인하기" : "Open folder to inspect";
          opB.addEventListener("click", () => openInventoryDir(st.key, opB));
          right.appendChild(opB);
        }
        row.appendChild(right);
        list.appendChild(row);
      }
      body.appendChild(list);
    }

    if (modelScanResult) {
      const mr = modelScanResult;
      const mc = mr.counts || {};
      const mRisk = Boolean(mr.ok && ((mc.high || 0) > 0 || (mc.medium || 0) > 0));
      const mBox = el("div", "inv-model-scan-box" + (mRisk ? " danger" : ""));
      const mHead = el("div", "inv-model-scan-head");
      const mStats = mr.model_stats || {};
      const statBits = [];
      if (mStats.gguf) statBits.push("GGUF " + mStats.gguf);
      if (mStats.ollama_models) statBits.push("Ollama " + mStats.ollama_models);
      if (mStats.hf_configs) statBits.push("HF " + mStats.hf_configs);
      if (mStats.pickles) statBits.push("Pickle " + mStats.pickles);
      const statStr = statBits.length ? (" (" + statBits.join(" · ") + ")") : (" (" + Number(mr.scanned_files || 0) + (isKo ? "개 파일)" : " files)"));
      const headLbl = !mr.ok
        ? ("⚠️ " + (mr.error || "Scan failed"))
        : (mRisk
          ? (isKo ? ("🚨 의심 모델 패턴 발견" + statStr + " — HIGH " + (mc.high || 0) + " · MED " + (mc.medium || 0)) : ("🚨 Suspicious Model Patterns" + statStr + " — HIGH " + (mc.high || 0) + " · MED " + (mc.medium || 0)))
          : (isKo ? ("✓ 모델 보안 검사 완료" + statStr + " — 감지된 악성 패턴 없음") : ("✓ Model Scan Complete" + statStr + " — no threat patterns detected")));
      mHead.appendChild(el("span", "", headLbl));
      const clM = el("button", "btn btn-xs btn-ghost", t("closeBtn"));
      clM.type = "button";
      clM.addEventListener("click", () => { modelScanResult = null; renderInventory(detectedEntries, llmEntries); });
      mHead.appendChild(clM);
      mBox.appendChild(mHead);
      if (mr.ok && (mr.findings || []).length) {
        for (const f of mr.findings.slice(0, 10)) {
          const fc = el("div", "scan-finding " + (f.severity || "low"));
          fc.appendChild(el("strong", "", "[" + String(f.severity || "").toUpperCase() + "] " + f.file + " · " + f.rule));
          fc.appendChild(el("div", "", f.detail));
          if (f.excerpt) fc.appendChild(el("div", "sec-cmd", f.excerpt));
          mBox.appendChild(fc);
        }
        mBox.appendChild(el("div", "inv-model-tip", isKo
          ? "💡 대응 방법: GGUF 챗 템플릿 오염은 `llama.cpp --chat-template-file` 또는 `ollama show --modelfile`로 원본 템플릿을 확인·교체하고, 마지막 텐서 뒤 실행파일이 붙은 GGUF나 위험 Pickle 모델은 즉시 삭제하세요."
          : "💡 Mitigation: For poisoned GGUF templates, inspect via `ollama show --modelfile` or override with `llama.cpp --chat-template-file`; delete GGUF files with hidden trailing payloads or dangerous Pickle opcodes immediately."));
      } else if (mr.ok) {
        mBox.appendChild(el("div", "inv-model-tip", isKo
          ? "GGUF 챗 템플릿 오염 · 마지막 텐서 뒤 잉여 바이트/실행파일 · HF auto_map · Pickle 코드 실행 정적 검사 결과입니다. 정적 검사이므로 낯선 비공식 모델이 제안한 셸 명령은 직접 실행하지 마세요."
          : "Checked GGUF chat_template, trailing-byte executables past last tensor, HF auto_map, and Pickle opcodes statically. Never run shell commands suggested by untrusted models."));
      }
      body.appendChild(mBox);
    }

    if (extScanResult) {
      const er = extScanResult;
      const ec = er.counts || {};
      const eRisk = Boolean(er.ok && ((ec.high || 0) > 0 || (ec.medium || 0) > 0));
      const eBox = el("div", "inv-model-scan-box" + (eRisk ? " danger" : ""));
      const eHead = el("div", "inv-model-scan-head");
      const extCnt = Number(er.scanned_extensions || 0);
      const eStat = " (" + extCnt + (isKo ? "개 확장팩 · " : " ext · ") + Number(er.scanned_files || 0) + (isKo ? "개 파일)" : " files)");
      const eHeadLbl = !er.ok
        ? ("⚠️ " + (er.error || "Extension scan failed"))
        : (eRisk
          ? (isKo ? ("🚨 의심 IDE 확장팩 패턴 발견" + eStat + " — HIGH " + (ec.high || 0) + " · MED " + (ec.medium || 0)) : ("🚨 Suspicious IDE Extension Patterns" + eStat + " — HIGH " + (ec.high || 0) + " · MED " + (ec.medium || 0)))
          : (isKo ? ("✓ IDE 확장팩 보안 검사 완료" + eStat + " — 감지된 위험 패턴 없음") : ("✓ IDE Extension Scan Complete" + eStat + " — no threat patterns detected")));
      eHead.appendChild(el("span", "", eHeadLbl));
      const clE = el("button", "btn btn-xs btn-ghost", t("closeBtn"));
      clE.type = "button";
      clE.addEventListener("click", () => { extScanResult = null; renderInventory(detectedEntries, llmEntries); });
      eHead.appendChild(clE);
      eBox.appendChild(eHead);
      if (er.ok && (er.findings || []).length) {
        for (const f of er.findings.slice(0, 10)) {
          const fc = el("div", "scan-finding " + (f.severity || "low"));
          fc.appendChild(el("strong", "", "[" + String(f.severity || "").toUpperCase() + "] " + f.file + " · " + f.rule));
          fc.appendChild(el("div", "", f.detail));
          if (f.excerpt) fc.appendChild(el("div", "sec-cmd", f.excerpt));
          eBox.appendChild(fc);
        }
        eBox.appendChild(el("div", "inv-model-tip", isKo
          ? "💡 대응 방법: 의심 확장팩은 즉시 삭제하고, 해당 IDE에서 열었던 `.env`·AWS·DB·API 키 및 지갑 시드를 즉시 교체(Rotation)하세요."
          : "💡 Mitigation: Uninstall flagged extensions immediately and rotate any `.env`, cloud/API keys, or wallet credentials opened in that IDE."));
      } else if (er.ok) {
        eBox.appendChild(el("div", "inv-model-tip", isKo
          ? "VS Code · Cursor · Windsurf · Trae · Antigravity 확장팩의 파일 열람 탈취·지갑 스틸러·0px 트래커·C2 도메인 정적 검사 결과입니다."
          : "Statically scanned VS Code, Cursor, Windsurf, Trae, and Antigravity extensions for file-open exfil, wallet stealers, hidden trackers, and C2 hosts."));
      }
      body.appendChild(eBox);
    }

    // Friendly 1-click desktop app icon nudge if not yet installed
    const appInfo = (setupData && setupData.app_launcher) || {};
    if (!hideMut && appInfo.supported && !appInfo.installed) {
      const nudge = el("div", "inv-nudge");
      nudge.appendChild(el("span", "", isKo ? "터미널 없이 아이콘 클릭으로 바로 열기" : "Open with 1 click — no terminal needed"));
      const instB = el("button", "btn btn-xs btn-primary", t("appInstallBtn"));
      instB.type = "button";
      instB.addEventListener("click", async () => {
        instB.disabled = true;
        try {
          const res = await postAction("/api/action/install_app", { enabled: true });
          showToast(res.message || res.error || (res.ok ? "Installed" : "Failed"), !res.ok);
        } catch (e) {
          showToast(String(e), true);
        } finally {
          await loadSetupStatus();
        }
      });
      nudge.appendChild(instB);
      body.appendChild(nudge);
    }
  }

  function renderSimpleNav(detectedEntries) {
    const nav = document.getElementById("simpleNav");
    if (!nav) return;
    // Preserve keyboard Tab focus across 1Hz SSE ticks
    if (nav.contains(document.activeElement)) return;
    const isKo = lang === "ko";
    const flowRunning = Boolean(flowStartingFlowId || (flowStore.runs || []).some(r => r.state === "running"));
    const invCount = (inventoryData && Number(inventoryData.installed_count || 0)) || 0;
    // Miller's Law (4 clear chunks) + Jakob's Law (familiar top section tabs matching CSS order)
    const tabs = [
      { id: "detectedSection", label: isKo ? "📋 내 AI 작업" : "📋 My AI Work", badge: String((detectedEntries || []).length), cls: "pill-muted" },
      { id: "flowSection", label: isKo ? "⚡ AI 자동화 (Flow)" : "⚡ AI Flow", badge: flowRunning ? (isKo ? "실행중" : "Live") : (isKo ? "추천" : "Try"), cls: flowRunning ? "pill-wait" : "pill-cap" },
      { id: "simpleSafetySection", label: isKo ? "🛡️ 자동 안전" : "🛡️ Safety", badge: "", cls: "pill-muted" },
      { id: "inventorySection", label: isKo ? "📦 AI 도구·용량" : "📦 Tools & Disk", badge: invCount ? String(invCount) : "", cls: "pill-muted" }
    ];
    nav.replaceChildren();
    for (const item of tabs) {
      const b = el("button", "simple-nav-btn" + (activeSimpleTab === item.id ? " active" : ""));
      b.type = "button";
      b.appendChild(el("span", "", item.label));
      if (item.badge) b.appendChild(el("span", "pill " + item.cls, item.badge));
      b.addEventListener("click", () => {
        activeSimpleTab = item.id;
        renderSimpleNav(detectedEntries);
        const targetEl = document.getElementById(item.id);
        if (targetEl && targetEl.scrollIntoView) {
          targetEl.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
      nav.appendChild(b);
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
    renderHealthBanner(targetMap, detectedEntries, llmEntries, nowTs);
    renderSimpleNav(detectedEntries);
    renderKpiStrip(targetMap, detectedEntries, activeJobs, recentJobs);
    const recentSimpleDemos = recentJobs.filter(x => {
      const p = x.job && x.job.preset;
      const fin = Number((x.job && x.job.finished_at) || 0);
      return (p === "demo" || p === "loop-demo" || p === "shield-demo") && fin > 0 && (nowTs - fin) <= 35;
    });
    const protSec = document.getElementById("protectedSection");
    if (protSec) protSec.classList.toggle("has-active", activeJobs.length > 0 || recentSimpleDemos.length > 0);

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

    // 1. Protected active/queued jobs (plus just-finished 5s/3s Demo results in Simple Mode!)
    const simpleDemoExtras = (uiMode === "simple") ? recentSimpleDemos : [];
    const shownProtected = activeJobs.concat(simpleDemoExtras);
    document.getElementById("protectedBadge").textContent = String(activeJobs.length || simpleDemoExtras.length);
    if (!selectingLogs) {
      const protBox = document.getElementById("protectedJobs");
      protBox.replaceChildren();
      if (!shownProtected.length) {
        protBox.appendChild(el("div", "empty", t("protectedEmpty")));
      } else {
        for (const item of shownProtected) {
          protBox.appendChild(renderJobCard(item.job, item.target, nowTs));
        }
      }
    }

    // 2. Detected live AI agents
    renderDetectedAgents(detectedEntries, nowTs);

    // 2s. Simple Mode 3 Safety Switches
    renderSimpleSafety(targetMap);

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

    // 4. Installed AI Tools & Storage, Machines, Local LLMs & timeline
    renderInventory(detectedEntries, llmEntries);
    renderFlowSection(llmEntries);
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

  // -------------------------------------------------------------------------
  // caprun Flow — Dual View (Step Cards + ComfyUI-style Node Graph) & LLM Lock
  // -------------------------------------------------------------------------

  function getSelectedFlow() {
    const list = flowStore.flows || [];
    if (!list.length) return null;
    let found = list.find(f => f.id === selectedFlowId);
    if (!found) {
      found = list[0];
      selectedFlowId = found.id;
    }
    return found;
  }

  function getLatestFlowRun(flowId) {
    const runs = flowStore.runs || [];
    return runs.find(r => r.flow_id === flowId) || null;
  }

  function topoOrderFlow(flow) {
    const nodes = (flow && flow.nodes) || [];
    const edges = (flow && flow.edges) || [];
    const byId = new Map(nodes.map(n => [n.id, n]));
    const indeg = new Map(nodes.map(n => [n.id, 0]));
    const adj = new Map(nodes.map(n => [n.id, []]));
    for (const e of edges) {
      if (byId.has(e.from) && byId.has(e.to) && e.from !== e.to) {
        adj.get(e.from).push(e.to);
        indeg.set(e.to, (indeg.get(e.to) || 0) + 1);
      }
    }
    const q = [];
    for (const n of nodes) if ((indeg.get(n.id) || 0) === 0) q.push(n.id);
    const out = [];
    while (q.length) {
      const cur = q.shift();
      out.push(byId.get(cur));
      for (const nxt of (adj.get(cur) || [])) {
        indeg.set(nxt, (indeg.get(nxt) || 0) - 1);
        if (indeg.get(nxt) === 0) q.push(nxt);
      }
    }
    if (out.length !== nodes.length) return nodes.slice();
    return out;
  }

  function wouldCreateCycle(flow, fromId, toId) {
    if (fromId === toId) return true;
    const adj = new Map();
    for (const e of (flow.edges || [])) {
      if (!adj.has(e.from)) adj.set(e.from, []);
      adj.get(e.from).push(e.to);
    }
    if (!adj.has(fromId)) adj.set(fromId, []);
    adj.get(fromId).push(toId);
    const seen = new Set();
    const stack = [toId];
    while (stack.length) {
      const cur = stack.pop();
      if (cur === fromId) return true;
      if (seen.has(cur)) continue;
      seen.add(cur);
      for (const nxt of (adj.get(cur) || [])) stack.push(nxt);
    }
    return false;
  }

  function scheduleFlowPollIfActive() {
    const anyRunning = (flowStore.runs || []).some(r => r.state === "running");
    if (anyRunning && !flowPollTimer) {
      flowPollTimer = setInterval(() => { loadFlows(true); }, 550);
    } else if (!anyRunning && flowPollTimer) {
      clearInterval(flowPollTimer);
      flowPollTimer = null;
    }
  }

  async function loadFlows(fromPoll) {
    try {
      const r = await fetch("/api/flows");
      const d = await r.json();
      if (d && d.ok) {
        if (!flowDirty || !fromPoll) {
          flowStore.flows = d.flows || [];
        }
        flowStore.protected_llms = d.protected_llms || [];
        flowProtectedLlms = flowStore.protected_llms.slice();
        flowStore.runs = d.runs || [];
        for (const rr of flowStore.runs) {
          if (rr && rr.run_id && rr.state === "running") seenFlowRunIds.add(rr.run_id);
        }
        scheduleFlowPollIfActive();
        const llms = collectVisibleLlms();
        if (!flowDragging && !flowEditingNodeId) {
          renderFlowSection(llms);
          if (latestPayload) renderLocalLlms(llms);
        } else {
          // Keep live badge & progress bar fresh even while user has a step editor open
          const curFlow = getSelectedFlow();
          const curRun = curFlow ? getLatestFlowRun(curFlow.id) : null;
          syncFlowRunBadge(curFlow, curRun);
          renderFlowProgressAndPeak(curFlow, curRun);
        }
      }
    } catch (_) {}
  }

  function collectVisibleLlms() {
    const out = [];
    const targetMap = (latestPayload && latestPayload.targets) || {};
    for (const [alias, snap] of Object.entries(targetMap)) {
      if (selectedTargetFilter !== "ALL" && selectedTargetFilter !== alias) continue;
      for (const m of (snap.detected_llms || [])) out.push({ target: alias, llm: m });
    }
    return out;
  }

  async function saveCurrentFlow(flow, silent) {
    if (READ_ONLY || !SESSION_TOKEN || !flow) return false;
    try {
      const res = await postAction("/api/action/flow_save", { flow: flow });
      if (!res.ok) {
        showToast(res.error || "Could not save flow", true);
        return false;
      }
      flowStore.flows = res.flows || flowStore.flows;
      selectedFlowId = (res.flow && res.flow.id) || flow.id;
      flowDirty = false;
      if (!silent) showToast(lang === "ko" ? "파이프라인 저장됨" : "Flow saved", false);
      renderFlowSection(collectVisibleLlms());
      return true;
    } catch (e) {
      showToast(String(e), true);
      return false;
    }
  }

  function syncFlowRunBadge(flow, run) {
    const rBadge = document.getElementById("flowRunBadge");
    if (!rBadge) return;
    const isKo = lang === "ko";
    const isRunning = Boolean(run && run.state === "running");
    const isStartingThis = Boolean(flow && flowStartingFlowId === flow.id);
    if (isStartingThis && !isRunning) {
      rBadge.className = "pill pill-wait";
      rBadge.textContent = isKo ? "⏳ 시작 중..." : "⏳ Starting...";
    } else if (run) {
      rBadge.className = "pill " + flowStatePillClass(run.state);
      rBadge.textContent = flowStateLabel(run.state);
    } else {
      rBadge.className = "pill pill-muted";
      rBadge.textContent = isKo ? "준비됨" : "Ready";
    }
  }

  async function runCurrentFlow(flow, btn) {
    if (READ_ONLY || !SESSION_TOKEN || !flow) return;
    await withInstantFeedback(btn, lang === "ko" ? "⏳ 시작 중..." : "⏳ Starting...", async () => {
      let targetFlow = flow;
      try {
        // Apply and save any open node editor draft FIRST before entering optimistic starting state
        if (flowEditingNodeId !== null && typeof activeFlowEditorApply === "function") {
          const edRes = await activeFlowEditorApply();
          if (!edRes || !edRes.ok) {
            return;
          }
          targetFlow = getSelectedFlow() || flow;
        } else if (flowDirty) {
          const okSave = await saveCurrentFlow(targetFlow, true);
          if (!okSave) {
            renderFlowSection(collectVisibleLlms());
            return;
          }
          targetFlow = getSelectedFlow() || targetFlow;
        }
        flowStartingFlowId = targetFlow.id;
        syncFlowRunBadge(targetFlow, null);
        renderFlowProgressAndPeak(targetFlow, null);
        const res = await postAction("/api/action/flow_run", { flow_id: targetFlow.id });
        if (!res.ok) {
          showToast(res.error || "Flow run failed", true);
        } else {
          if (res.run_id) seenFlowRunIds.add(res.run_id);
          showToast(lang === "ko" ? "⚡ 파이프라인 실행 시작 (작업 중인 LLM 자동 보호 ON)" : "⚡ Flow started (Active LLM protection enabled)", false);
          await loadFlows(false);
        }
      } catch (e) {
        showToast(String(e), true);
      } finally {
        flowStartingFlowId = "";
        renderFlowSection(collectVisibleLlms());
      }
    }, "flow_run");
  }

  async function cancelFlowRun(runId, btn) {
    if (READ_ONLY || !SESSION_TOKEN || !runId) return;
    await withInstantFeedback(btn, lang === "ko" ? "⏳ 중지 중..." : "⏳ Stopping...", async () => {
      try {
        const res = await postAction("/api/action/flow_cancel", { run_id: runId });
        if (!res.ok) showToast(res.error || "Cancel failed", true);
        else showToast(lang === "ko" ? "파이프라인 중지 요청됨" : "Flow cancel requested", false);
        await loadFlows(false);
      } catch (e) {
        showToast(String(e), true);
      }
    }, "flow_cancel:" + runId);
  }

  function llmLockCandidates(item) {
    const m = (item && item.llm) || {};
    const eng = String(m.engine || "").trim().toLowerCase();
    const disp = String(m.display_name || "").trim().toLowerCase();
    const model = String(m.model || "").trim().toLowerCase();
    const port = m.port ? String(m.port).trim() : "";
    const tgt = String((item && item.target) || "local").trim().toLowerCase();
    const primary = (eng && port) ? (tgt + ":" + eng + ":" + port) : (eng ? (tgt + ":" + eng) : disp);
    const cands = [];
    const add = (k) => { if (k && !cands.includes(k)) cands.push(k); };
    add(primary);
    if (eng && port) add(eng + ":" + port);
    if (eng === "ollama" && !port) {
      add(tgt + ":ollama:11434");
      add("ollama:11434");
    }
    if (tgt && eng) add(tgt + ":" + eng);
    add(eng);
    add(disp);
    add(model);
    return { primary, cands };
  }

  async function toggleLlmProtect(llmKey, nextProt, btn) {
    if (READ_ONLY || !SESSION_TOKEN || !llmKey) return;
    await withInstantFeedback(btn, "⏳...", async () => {
      try {
        const res = await postAction("/api/action/llm_protect", { key: llmKey, protected: nextProt });
        if (!res.ok) {
          showToast(res.error || "Failed to update LLM lock", true);
        } else {
          flowProtectedLlms = res.protected_llms || [];
          flowStore.protected_llms = flowProtectedLlms.slice();
          showToast(
            nextProt
              ? (lang === "ko" ? ("🔒 " + llmKey + " 보호 잠금 ON — 모델 교체 시 절대 내리지 않아요") : ("🔒 Protected " + llmKey + " — Flow will never unload it"))
              : (lang === "ko" ? ("🔓 " + llmKey + " 보호 해제") : ("🔓 Unlocked " + llmKey)),
            false
          );
          const llms = collectVisibleLlms();
          renderLocalLlms(llms);
          renderFlowSection(llms);
        }
      } catch (e) {
        showToast(String(e), true);
      }
    });
  }

  function flowKindIcon(kind) {
    if (kind === "comfyui") return "🎨";
    if (kind === "agent") return "🤖";
    if (kind === "script") return "⚙️";
    return "🧠";
  }

  function flowStateLabel(st) {
    const ko = lang === "ko";
    const map = {
      pending: ko ? "대기" : "Pending",
      waiting_llm: ko ? "🛡️ LLM 보호 대기" : "🛡️ Waiting LLM",
      swapping: ko ? "🔄 모델 스왑 중" : "🔄 Swapping",
      running: ko ? "▶ 실행 중" : "▶ Running",
      succeeded: ko ? "✅ 완료" : "✅ Done",
      failed: ko ? "❌ 실패" : "❌ Failed",
      canceled: ko ? "⏹ 중지됨" : "⏹ Canceled"
    };
    return map[st] || st;
  }

  function flowStatePillClass(st) {
    if (st === "succeeded") return "pill-ok";
    if (st === "running" || st === "swapping") return "pill-wait";
    if (st === "waiting_llm") return "pill-warn";
    if (st === "failed") return "pill-err";
    return "pill-muted";
  }

  function flowNodeTitle(node) {
    return (lang === "ko") ? (node.title || "") : (node.title_en || node.title || "");
  }

  function isLinearFlow(flow) {
    const nodes = (flow && flow.nodes) || [];
    const edges = (flow && flow.edges) || [];
    if (nodes.length <= 1) return true;
    const outDeg = new Map();
    const inDeg = new Map();
    for (const e of edges) {
      outDeg.set(e.from, (outDeg.get(e.from) || 0) + 1);
      inDeg.set(e.to, (inDeg.get(e.to) || 0) + 1);
      if (outDeg.get(e.from) > 1 || inDeg.get(e.to) > 1) return false;
    }
    return true;
  }

  const KNOWN_DEFAULT_ENDPOINTS = new Set([
    "",
    "http://127.0.0.1:11434",
    "http://127.0.0.1:1234/v1",
    "http://127.0.0.1:8000/v1",
    "http://127.0.0.1:8080/v1",
    "http://127.0.0.1:8188"
  ]);

  function defaultEnginePreset(eng) {
    const sampleWf = JSON.stringify({ "6": { class_type: "CLIPTextEncode", inputs: { text: "{{prev_output}}", clip: ["4", 1] } } }, null, 2);
    if (eng === "ollama") {
      return { kind: "llm", endpoint: "http://127.0.0.1:11434", model_name: "qwen2.5:7b", model_profile: "ollama-local", unload_after: true, min_vram_gb: 0, promptDefault: "" };
    }
    if (eng === "comfyui") {
      return { kind: "comfyui", endpoint: "http://127.0.0.1:8188", model_name: "workflow-api", model_profile: "comfyui", unload_after: true, min_vram_gb: 4, promptDefault: sampleWf };
    }
    if (eng === "openai_compat") {
      return { kind: "llm", endpoint: "http://127.0.0.1:1234/v1", model_name: "local-model", model_profile: "local-openai", unload_after: false, min_vram_gb: 0, promptDefault: "" };
    }
    if (eng === "shell_caprun") {
      return { kind: "script", endpoint: "", model_name: "", model_profile: "cpu-seatbelt", unload_after: false, min_vram_gb: 0, promptDefault: "python3 -c \"import os; print(os.environ.get('CAPRUN_PREV_OUTPUT', '')[:200])\"" };
    }
    return { kind: "llm", endpoint: "", model_name: "demo-model", model_profile: "demo-slot", unload_after: false, min_vram_gb: 0, promptDefault: "" };
  }

  // Tesler's Law: build 1-click auto-fill presets from live detected local LLMs + sensible defaults
  function _modelSlug(raw) {
    return String(raw || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 18);
  }

  function buildLlmAutofillPresets() {
    const presets = [];
    const seen = new Set();
    const llms = collectVisibleLlms();
    for (const item of llms) {
      if (item.target !== "local") continue;
      const m = item.llm || {};
      const eng = String(m.engine || "").toLowerCase();
      if (!eng) continue;
      const port = m.port ? String(m.port) : "";
      const rawModel = String(m.model || "").trim();
      // Filter out Ollama internal sha256 blob hashes and "..."-truncated display strings!
      const usableModel = (rawModel && !/^sha256[-:]/i.test(rawModel) && !rawModel.endsWith("…")) ? rawModel : "";
      const slug = _modelSlug(usableModel);
      const key = eng + ":" + port + ":" + usableModel;
      if (seen.has(key)) continue;
      seen.add(key);
      if (eng === "ollama") {
        const p = port || "11434";
        presets.push({
          live: true,
          label: "🧠 " + (m.display_name || "Ollama") + (usableModel ? (" · " + usableModel) : (" :" + p)),
          engine: "ollama",
          kind: "llm",
          endpoint: "http://127.0.0.1:" + p,
          model_name: usableModel || "qwen2.5:7b",
          model_profile: "ollama-" + p + (slug ? ("-" + slug) : ""),
          target: "local",
          unload_after: true,
          min_vram_gb: 0
        });
      } else if (eng === "comfyui") {
        const p = port || "8188";
        presets.push({
          live: true,
          label: "🎨 ComfyUI :" + p,
          engine: "comfyui",
          kind: "comfyui",
          endpoint: "http://127.0.0.1:" + p,
          model_name: "workflow-api",
          model_profile: "comfyui-" + p,
          target: "local",
          unload_after: true,
          min_vram_gb: 4
        });
      } else {
        const defP = (eng.includes("lmstudio") || eng.includes("lm-studio")) ? "1234" : ((eng.includes("llama") || eng.includes("basalt")) ? "8080" : "8000");
        const p = port || defP;
        presets.push({
          live: true,
          label: "🧠 " + (m.display_name || eng) + (usableModel ? (" · " + usableModel) : (" :" + p)),
          engine: "openai_compat",
          kind: "llm",
          endpoint: "http://127.0.0.1:" + p + "/v1",
          model_name: usableModel || "local-model",
          model_profile: eng + "-" + p + (slug ? ("-" + slug) : ""),
          target: "local",
          unload_after: false,
          min_vram_gb: 0
        });
      }
    }
    if (!presets.length) {
      presets.push(
        { live: false, label: "🧠 Ollama (11434)", engine: "ollama", kind: "llm", endpoint: "http://127.0.0.1:11434", model_name: "qwen2.5:7b", model_profile: "ollama-local", target: "local", unload_after: true, min_vram_gb: 0 },
        { live: false, label: "🧠 LM Studio (1234)", engine: "openai_compat", kind: "llm", endpoint: "http://127.0.0.1:1234/v1", model_name: "local-model", model_profile: "lmstudio", target: "local", unload_after: false, min_vram_gb: 0 },
        { live: false, label: "🎨 ComfyUI (8188)", engine: "comfyui", kind: "comfyui", endpoint: "http://127.0.0.1:8188", model_name: "workflow-api", model_profile: "comfyui", target: "local", unload_after: true, min_vram_gb: 4 }
      );
    }
    return presets.slice(0, 5);
  }

  function addNodeToFlow(flow) {
    const idx = (flow.nodes || []).length;
    const nid = "n" + (idx + 1) + "_" + Math.random().toString(36).slice(2, 5);
    const prevNode = idx > 0 ? flow.nodes[idx - 1] : null;
    const col = idx % 3;
    const row = Math.floor(idx / 3);
    // Prefer a live local LLM (never auto-insert non-runnable ComfyUI sample JSON on "+ Add Node")
    const livePreset = buildLlmAutofillPresets().find(p => p.live && p.kind === "llm") || null;
    const baseProf = livePreset ? livePreset.model_profile : "ollama";
    const newNode = {
      id: nid,
      title: (idx + 1) + ". " + (lang === "ko" ? "새 작업 스텝" : "New Step"),
      title_en: (idx + 1) + ". New Step",
      kind: livePreset ? livePreset.kind : "llm",
      engine: livePreset ? livePreset.engine : "ollama",
      model_profile: baseProf + "-s" + (idx + 1),
      endpoint: livePreset ? livePreset.endpoint : "http://127.0.0.1:11434",
      model_name: livePreset ? livePreset.model_name : "qwen2.5:7b",
      prompt: prevNode ? "{{prev_output}}" : "",
      target: livePreset ? livePreset.target : "local",
      unload_after: livePreset ? livePreset.unload_after : true,
      min_vram_gb: livePreset ? livePreset.min_vram_gb : 0,
      x: Math.min(3600, 36 + col * 300),
      y: Math.min(2600, 54 + row * 210)
    };
    flow.nodes.push(newNode);
    if (prevNode) {
      flow.edges.push({ id: "e_" + Math.random().toString(36).slice(2, 7), from: prevNode.id, to: nid });
    }
    flowDirty = true;
    flowEditingNodeId = null;
    renderFlowSection(collectVisibleLlms());
    flowEditingNodeId = nid;
    renderFlowNodeEditor(flow);
  }

  function createNewFlow() {
    const fid = "custom-" + Math.random().toString(36).slice(2, 7);
    const sampleWf = JSON.stringify({ "6": { class_type: "CLIPTextEncode", inputs: { text: "{{prev_output}}", clip: ["4", 1] } } }, null, 2);
    const nf = {
      id: fid,
      name: lang === "ko" ? "✨ 새 AI 파이프라인" : "✨ New AI Pipeline",
      name_en: "✨ New AI Pipeline",
      description: lang === "ko" ? "로컬 모델과 ComfyUI를 순서대로 연결해 실행합니다." : "Chain local LLMs, ComfyUI, and scripts with auto VRAM swap.",
      description_en: "Chain local LLMs, ComfyUI, and scripts with auto VRAM swap.",
      builtin: false,
      respect_busy_llm: true,
      nodes: [
        {
          id: "n1",
          title: lang === "ko" ? "1. 로컬 LLM 기획" : "1. Local LLM Plan",
          title_en: "1. Local LLM Plan",
          kind: "llm",
          engine: "ollama",
          model_profile: "ollama-writer",
          endpoint: "http://127.0.0.1:11434",
          model_name: "qwen2.5:7b",
          prompt: "Write a 1-sentence scene prompt.",
          target: "local",
          unload_after: true,
          min_vram_gb: 0,
          x: 36,
          y: 54
        },
        {
          id: "n2",
          title: lang === "ko" ? "2. ComfyUI 생성" : "2. ComfyUI Render",
          title_en: "2. ComfyUI Render",
          kind: "comfyui",
          engine: "comfyui",
          model_profile: "comfyui",
          endpoint: "http://127.0.0.1:8188",
          model_name: "workflow-api",
          prompt: sampleWf,
          target: "local",
          unload_after: true,
          min_vram_gb: 4,
          x: 346,
          y: 54
        }
      ],
      edges: [{ id: "e1", from: "n1", to: "n2" }]
    };
    flowStore.flows.push(nf);
    selectedFlowId = fid;
    flowDirty = true;
    flowEditingNodeId = null;
    renderFlowSection(collectVisibleLlms());
  }

  function renderFlowNodeEditor(flow) {
    const box = document.getElementById("flowNodeEditor");
    if (!box) return;
    if (!flow || !flowEditingNodeId || READ_ONLY || !SESSION_TOKEN) {
      activeFlowEditorApply = null;
      box.classList.add("hidden");
      box.replaceChildren();
      return;
    }
    const node = (flow.nodes || []).find(n => n.id === flowEditingNodeId);
    if (!node) {
      flowEditingNodeId = null;
      activeFlowEditorApply = null;
      box.classList.add("hidden");
      box.replaceChildren();
      return;
    }
    const isKo = lang === "ko";
    box.className = "flow-editor";
    box.replaceChildren();

    const head = el("div", "setup-row");
    head.appendChild(el("strong", "", (isKo ? "✏️ 스텝 설정 · " : "✏️ Edit Step · ") + flowNodeTitle(node)));
    const closeB = el("button", "btn btn-xs btn-ghost", t("closeBtn"));
    closeB.type = "button";
    closeB.addEventListener("click", () => { flowEditingNodeId = null; activeFlowEditorApply = null; renderFlowSection(collectVisibleLlms()); });
    head.appendChild(closeB);
    box.appendChild(head);

    // Tesler's Law: 1-click Auto-Fill bar from live detected local LLMs (or quick presets)
    const afPresets = buildLlmAutofillPresets();
    const afBar = el("div", "flow-autofill-bar");
    const hasLiveAf = afPresets.some(p => p.live);
    afBar.appendChild(el("span", "field-label", hasLiveAf
      ? (isKo ? "⚡ 실행 중 AI 자동 입력:" : "⚡ Auto-fill live AI:")
      : (isKo ? "⚡ 빠른 프리셋 입력:" : "⚡ Quick auto-fill:")));
    const afStatus = el("span", "pill pill-ok hidden", isKo ? "✓ 자동 입력됨" : "✓ Auto-filled");

    const coreGrid = el("div", "flow-editor-grid");
    const advGrid = el("div", "flow-editor-grid");
    const addFieldTo = (targetGrid, lbl, inputEl) => {
      const wrap = el("div", "form-row");
      wrap.appendChild(el("span", "field-label", lbl));
      wrap.appendChild(inputEl);
      targetGrid.appendChild(wrap);
    };

    const titleIn = document.createElement("input");
    titleIn.type = "text"; titleIn.className = "text-input"; titleIn.value = flowNodeTitle(node);
    const engSel = document.createElement("select");
    engSel.className = "select-input";
    const engOpts = [
      ["mock_demo", isKo ? "✨ 5초 체험 데모 (무설치)" : "✨ 5s Mock Demo"],
      ["ollama", "Ollama (/api/generate + keep_alive=0)"],
      ["openai_compat", "LM Studio / vLLM / llama.cpp / Basalt (/v1)"],
      ["comfyui", "ComfyUI (/prompt + /free VRAM)"],
      ["shell_caprun", isKo ? "🛡️ caprun 안전벨트 명령어" : "🛡️ caprun Seatbelt Command"]
    ];
    for (const [v, l] of engOpts) {
      const o = document.createElement("option"); o.value = v; o.textContent = l;
      if (node.engine === v) o.selected = true;
      engSel.appendChild(o);
    }

    const modIn = document.createElement("input");
    modIn.type = "text"; modIn.className = "text-input"; modIn.value = node.model_name || "";
    modIn.placeholder = "qwen2.5:7b / FLUX-Klein";

    const kindSel = document.createElement("select");
    kindSel.className = "select-input";
    for (const [v, l] of [["llm", "🧠 LLM"], ["comfyui", "🎨 ComfyUI"], ["agent", "🤖 Agent"], ["script", "⚙️ Script"]]) {
      const o = document.createElement("option"); o.value = v; o.textContent = l;
      if (node.kind === v) o.selected = true;
      kindSel.appendChild(o);
    }

    const profIn = document.createElement("input");
    profIn.type = "text"; profIn.className = "text-input"; profIn.value = node.model_profile || "";
    profIn.placeholder = "qwen-local / comfyui-flux";

    const epIn = document.createElement("input");
    epIn.type = "text"; epIn.className = "text-input"; epIn.value = node.endpoint || "";
    epIn.placeholder = "http://127.0.0.1:11434";

    const tgtSel = document.createElement("select");
    tgtSel.className = "select-input";
    const targetNames = Object.keys((latestPayload && latestPayload.targets) || { local: {} });
    if (!targetNames.includes(node.target || "local")) targetNames.unshift(node.target || "local");
    for (const tn of targetNames) {
      const o = document.createElement("option"); o.value = tn; o.textContent = tn;
      if ((node.target || "local") === tn) o.selected = true;
      tgtSel.appendChild(o);
    }

    const vramIn = document.createElement("input");
    vramIn.type = "number"; vramIn.min = "0"; vramIn.step = "0.5"; vramIn.className = "budget-input";
    vramIn.value = String(node.min_vram_gb || 0);

    const unlLabel = el("label", "form-row");
    const unlChk = document.createElement("input");
    unlChk.type = "checkbox"; unlChk.checked = Boolean(node.unload_after);
    unlLabel.appendChild(unlChk);
    unlLabel.appendChild(el("span", "section-sub", isKo ? "이 스텝 완료 후 VRAM 자동 언로드 (Ollama keep_alive=0 / ComfyUI /free — 보호 잠금 LLM 제외)" : "Auto-unload VRAM after this step (skips locked protected LLMs)"));

    const prTa = document.createElement("textarea");
    prTa.className = "flow-textarea";
    prTa.value = node.prompt || "";

    const advDetails = document.createElement("details");
    advDetails.className = "flow-adv-details";
    const advSummary = document.createElement("summary");
    const refreshAdvSummary = () => {
      advSummary.textContent = isKo
        ? ("⚙️ 세부 설정 펼치기 (서버 주소 · 기기 · VRAM 스왑) — 현재: " + (epIn.value.trim() || "자동") + " · " + tgtSel.value)
        : ("⚙️ Advanced Settings (Endpoint · Machine · VRAM Swap) — " + (epIn.value.trim() || "auto") + " · " + tgtSel.value);
    };
    refreshAdvSummary();

    const KNOWN_AUTO_PROMPTS = new Set([
      "",
      defaultEnginePreset("comfyui").promptDefault.trim(),
      defaultEnginePreset("shell_caprun").promptDefault.trim()
    ]);
    const presetEndpoints = new Set(afPresets.map(p => p.endpoint));
    const presetProfiles = new Set([
      "",
      "ollama-local", "comfyui", "local-openai", "cpu-seatbelt", "demo-slot",
      ...afPresets.map(p => p.model_profile)
    ]);
    let prevDef = defaultEnginePreset(node.engine);

    function isReplaceableEndpoint(cur) {
      const s = String(cur || "").trim();
      return KNOWN_DEFAULT_ENDPOINTS.has(s) || presetEndpoints.has(s) || /^http:\/\/127\.0\.0\.1:\d+(\/v1)?\/?$/.test(s);
    }

    function isReplaceableProfile(cur) {
      const s = String(cur || "").trim();
      return presetProfiles.has(s) || s === prevDef.model_profile || /-s\d+$/.test(s) || /^ollama-step-\d+$/.test(s);
    }

    // Wire Tesler auto-fill buttons (never overwrites non-default custom prompts!)
    for (const preset of afPresets) {
      const pb = el("button", "btn btn-xs " + (preset.live ? "btn-ok" : "btn-ghost"), preset.label);
      pb.type = "button";
      pb.addEventListener("click", () => {
        engSel.value = preset.engine;
        kindSel.value = preset.kind;
        epIn.value = preset.endpoint;
        modIn.value = preset.model_name;
        profIn.value = preset.model_profile;
        tgtSel.value = preset.target;
        vramIn.value = String(preset.min_vram_gb || 0);
        unlChk.checked = Boolean(preset.unload_after);
        if (KNOWN_AUTO_PROMPTS.has(prTa.value.trim())) {
          prTa.value = defaultEnginePreset(preset.engine).promptDefault || "";
        }
        prevDef = {
          kind: preset.kind,
          endpoint: preset.endpoint,
          model_name: preset.model_name,
          model_profile: preset.model_profile,
          unload_after: preset.unload_after,
          min_vram_gb: preset.min_vram_gb,
          promptDefault: defaultEnginePreset(preset.engine).promptDefault
        };
        refreshAdvSummary();
        afStatus.classList.remove("hidden");
      });
      afBar.appendChild(pb);
    }
    afBar.appendChild(afStatus);
    box.appendChild(afBar);

    // Tesler's Law: switching engine only replaces fields still at previous engine's defaults (never silently clobbers custom VRAM/unload/prompt!)
    engSel.addEventListener("change", () => {
      const def = defaultEnginePreset(engSel.value);
      let hiddenChanged = false;
      if (kindSel.value === prevDef.kind) { kindSel.value = def.kind; hiddenChanged = true; }
      if (isReplaceableEndpoint(epIn.value)) { epIn.value = def.endpoint; hiddenChanged = true; }
      if (!modIn.value.trim() || modIn.value.trim() === prevDef.model_name) {
        modIn.value = def.model_name;
      }
      if (isReplaceableProfile(profIn.value)) { profIn.value = def.model_profile; hiddenChanged = true; }
      if (unlChk.checked === Boolean(prevDef.unload_after)) { unlChk.checked = Boolean(def.unload_after); hiddenChanged = true; }
      if (Number(vramIn.value || 0) === Number(prevDef.min_vram_gb || 0)) { vramIn.value = String(def.min_vram_gb || 0); hiddenChanged = true; }
      if (KNOWN_AUTO_PROMPTS.has(prTa.value.trim())) {
        prTa.value = def.promptDefault || "";
      }
      prevDef = def;
      refreshAdvSummary();
      if (hiddenChanged) advDetails.open = true;
    });
    epIn.addEventListener("input", refreshAdvSummary);
    tgtSel.addEventListener("change", refreshAdvSummary);

    // Miller's Law: ONLY 3 core fields visible by default (Title, Engine+Model, Prompt)
    addFieldTo(coreGrid, isKo ? "1. 스텝 이름" : "1. Step Title", titleIn);
    addFieldTo(coreGrid, isKo ? "2. AI 엔진" : "2. AI Engine", engSel);
    addFieldTo(coreGrid, isKo ? "모델명" : "Model Name", modIn);
    box.appendChild(coreGrid);

    box.appendChild(el("span", "field-label", isKo ? "3. 지시 내용 / 프롬프트 (이전 결과: {{prev_output}}) · 셸 스텝은 $CAPRUN_PREV_OUTPUT" : "3. Prompt / ComfyUI JSON (use {{prev_output}}) · Shell nodes read $CAPRUN_PREV_OUTPUT"));
    box.appendChild(prTa);

    // Collapsible Advanced Settings (keeps cognitive load minimal for beginners)
    addFieldTo(advGrid, isKo ? "종류" : "Kind", kindSel);
    addFieldTo(advGrid, isKo ? "모델 슬롯" : "Model Slot", profIn);
    addFieldTo(advGrid, isKo ? "서버 주소" : "Endpoint", epIn);
    addFieldTo(advGrid, isKo ? "실행 기기" : "Machine", tgtSel);
    addFieldTo(advGrid, isKo ? "필요 VRAM(G)" : "Min VRAM(G)", vramIn);
    advDetails.appendChild(advSummary);
    const advInner = el("div", "flow-adv-inner");
    advInner.appendChild(advGrid);
    advInner.appendChild(unlLabel);
    advDetails.appendChild(advInner);
    box.appendChild(advDetails);

    async function applyAndSaveEditor() {
      const draftFlow = JSON.parse(JSON.stringify(flow));
      const draftNode = (draftFlow.nodes || []).find(n => n.id === node.id);
      if (!draftNode) return { ok: false };
      const newTitle = titleIn.value.trim();
      if (newTitle) {
        if (isKo) {
          draftNode.title = newTitle;
          if (!draftNode.title_en || !draftFlow.builtin) draftNode.title_en = newTitle;
        } else {
          draftNode.title_en = newTitle;
          if (!draftNode.title || !draftFlow.builtin) draftNode.title = newTitle;
        }
      }
      draftNode.kind = kindSel.value;
      draftNode.engine = engSel.value;
      draftNode.model_profile = profIn.value.trim();
      draftNode.endpoint = epIn.value.trim();
      draftNode.model_name = modIn.value.trim();
      draftNode.target = tgtSel.value;
      draftNode.min_vram_gb = Number(vramIn.value || 0);
      draftNode.unload_after = Boolean(unlChk.checked);
      draftNode.prompt = prTa.value;
      const ok = await saveCurrentFlow(draftFlow, false);
      if (ok) {
        flowEditingNodeId = null;
        activeFlowEditorApply = null;
        renderFlowSection(collectVisibleLlms());
        return { ok: true };
      }
      advDetails.open = true;
      return { ok: false };
    }
    activeFlowEditorApply = applyAndSaveEditor;

    const foot = el("div", "setup-row");
    const delB = el("button", "btn btn-xs btn-danger", isKo ? "이 노드 삭제" : "Delete Node");
    delB.type = "button";
    delB.addEventListener("click", () => {
      if ((flow.nodes || []).length <= 1) {
        showToast(isKo ? "최소 1개의 노드는 남아야 합니다" : "Flow needs at least 1 node", true);
        return;
      }
      flow.nodes = flow.nodes.filter(n => n.id !== node.id);
      flow.edges = (flow.edges || []).filter(e => e.from !== node.id && e.to !== node.id);
      flowEditingNodeId = null;
      activeFlowEditorApply = null;
      flowDirty = true;
      saveCurrentFlow(flow, false);
    });
    const saveB = el("button", "btn btn-cta", isKo ? "💾 적용 & 저장" : "💾 Apply & Save");
    saveB.type = "button";
    saveB.addEventListener("click", async () => {
      await withInstantFeedback(saveB, isKo ? "⏳ 저장 중..." : "⏳ Saving...", applyAndSaveEditor, "flow_editor_save");
    });
    foot.appendChild(delB);
    foot.appendChild(saveB);
    box.appendChild(foot);
  }

  function renderFlowCardView(host, flow, run) {
    const isKo = lang === "ko";
    const hideMut = READ_ONLY || !SESSION_TOKEN;
    const ordered = topoOrderFlow(flow);
    const list = el("div", "flow-cards-list");

    ordered.forEach((node, idx) => {
      if (idx > 0) {
        const prev = ordered[idx - 1];
        const prevProf = prev.model_profile || prev.engine;
        const curProf = node.model_profile || node.engine;
        const isSwap = Boolean(prevProf && curProf && prevProf !== curProf);
        const arrow = el("div", "flow-arrow-row");
        if (isSwap) {
          arrow.appendChild(el("span", "flow-swap-pill", (isKo ? "🔄 GPU 모델 바통터치: " : "🔄 GPU Model Swap: ") + prevProf + " → " + curProf + (prev.unload_after ? (isKo ? " (VRAM 비우고 로드)" : " (unload & load)") : "")));
        } else {
          arrow.appendChild(el("span", "", isKo ? "↓ 이전 결과 자동 전달 ({{prev_output}})" : "↓ Pass output ({{prev_output}})"));
        }
        list.appendChild(arrow);
      }

      const nst = (run && run.nodes && run.nodes[node.id]) || null;
      const st = nst ? nst.state : "pending";
      const card = el("div", "flow-step-card kind-" + (node.kind || "llm") + (nst ? (" st-" + st) : ""));

      const head = el("div", "flow-step-head");
      const title = el("div", "flow-step-title");
      title.appendChild(el("span", "", flowKindIcon(node.kind)));
      title.appendChild(el("span", "", flowNodeTitle(node)));
      if (nst && st !== "pending") {
        title.appendChild(el("span", "pill " + flowStatePillClass(st), flowStateLabel(st)));
      }
      head.appendChild(title);

      const acts = el("div", "toolbar-group");
      const linearOk = isLinearFlow(flow);
      if (!hideMut) {
        if (linearOk && idx > 0) {
          const upB = el("button", "btn btn-xs btn-ghost btn-order", "↑");
          upB.type = "button";
          upB.title = isKo ? "위로 이동" : "Move up";
          upB.addEventListener("click", () => {
            const arr = ordered.slice();
            const tmp = arr[idx - 1]; arr[idx - 1] = arr[idx]; arr[idx] = tmp;
            flow.nodes = arr;
            flow.edges = arr.slice(0, -1).map((n, k) => ({ id: "e" + (k + 1), from: n.id, to: arr[k + 1].id }));
            flowDirty = true;
            saveCurrentFlow(flow, true);
          });
          acts.appendChild(upB);
        }
        if (linearOk && idx < ordered.length - 1) {
          const dnB = el("button", "btn btn-xs btn-ghost btn-order", "↓");
          dnB.type = "button";
          dnB.title = isKo ? "아래로 이동" : "Move down";
          dnB.addEventListener("click", () => {
            const arr = ordered.slice();
            const tmp = arr[idx + 1]; arr[idx + 1] = arr[idx]; arr[idx] = tmp;
            flow.nodes = arr;
            flow.edges = arr.slice(0, -1).map((n, k) => ({ id: "e" + (k + 1), from: n.id, to: arr[k + 1].id }));
            flowDirty = true;
            saveCurrentFlow(flow, true);
          });
          acts.appendChild(dnB);
        }
        const edB = el("button", "btn btn-xs btn-ghost", isKo ? "✏️ 편집" : "✏️ Edit");
        edB.type = "button";
        edB.addEventListener("click", () => {
          const nextId = (flowEditingNodeId === node.id) ? null : node.id;
          flowEditingNodeId = nextId;
          renderFlowNodeEditor(flow);
        });
        acts.appendChild(edB);
      }
      head.appendChild(acts);
      card.appendChild(head);

      const meta = el("div", "flow-step-meta");
      meta.appendChild(el("span", "pill pill-muted", node.engine + (node.model_name ? " · " + node.model_name : "")));
      if (node.model_profile) meta.appendChild(el("span", "pill pill-cost", (isKo ? "슬롯: " : "Slot: ") + node.model_profile));
      meta.appendChild(el("span", "pill pill-muted", "🖥️ " + (node.target || "local")));
      if (node.unload_after) meta.appendChild(el("span", "pill pill-cap", isKo ? "완료 후 VRAM 비우기" : "Unload VRAM after"));
      if (node.min_vram_gb > 0) meta.appendChild(el("span", "pill pill-warn", "VRAM ≥ " + node.min_vram_gb + "G"));
      card.appendChild(meta);

      if (nst && nst.status_note) {
        card.appendChild(el("div", "section-sub", nst.status_note));
      }
      if (nst && nst.error) {
        card.appendChild(el("div", "err-box", nst.error));
      }
      if (nst && nst.output) {
        card.appendChild(el("div", "flow-step-output", nst.output));
      } else if (node.prompt) {
        card.appendChild(el("div", "section-sub", String(node.prompt).slice(0, 120) + (String(node.prompt).length > 120 ? "…" : "")));
      }
      list.appendChild(card);
    });
    host.appendChild(list);
  }

  function renderFlowGraphView(host, flow, run) {
    const isKo = lang === "ko";
    const hideMut = READ_ONLY || !SESSION_TOKEN;
    const hint = el("div", "flow-graph-hint");
    hint.appendChild(el("span", "", isKo
      ? "💡 노드 상단을 드래그해 배치 · 오른쪽 [출력 ●] → 다음 노드 [● 입력] 클릭으로 선 연결 · 선 위 뱃지 클릭 시 연결 해제"
      : "💡 Drag node headers to arrange · Click [out ●] then [● in] to wire · Click a wire badge to disconnect"));
    if (flowWiringFromId) {
      const cancelWire = el("button", "btn btn-xs btn-warn", isKo ? "선 연결 취소" : "Cancel wiring");
      cancelWire.type = "button";
      cancelWire.addEventListener("click", () => { flowWiringFromId = null; renderFlowSection(collectVisibleLlms()); });
      hint.appendChild(cancelWire);
    }
    host.appendChild(hint);

    const canvas = el("div", "flow-graph-canvas");
    const stage = el("div", "flow-graph-stage");
    const nodes = flow.nodes || [];
    const edges = flow.edges || [];
    const nodeMap = new Map(nodes.map(n => [n.id, n]));

    let maxX = 880;
    let maxY = 320;
    for (const n of nodes) {
      maxX = Math.max(maxX, Number(n.x || 0) + 300);
      maxY = Math.max(maxY, Number(n.y || 0) + 210);
    }
    stage.style.width = maxX + "px";
    stage.style.height = maxY + "px";

    const SVG_NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "flow-svg-layer");
    svg.setAttribute("width", String(maxX));
    svg.setAttribute("height", String(maxY));
    stage.appendChild(svg);

    const edgeOverlay = el("div", "");
    stage.appendChild(edgeOverlay);
    const nodeEls = new Map();

    function resizeStageToNodes() {
      let w = 880;
      let h = 320;
      for (const n of nodes) {
        const nDom = nodeEls.get(n.id);
        const nh = (nDom && nDom.offsetHeight) ? nDom.offsetHeight : 140;
        w = Math.max(w, Number(n.x || 0) + 300);
        h = Math.max(h, Number(n.y || 0) + nh + 50);
      }
      stage.style.width = w + "px";
      stage.style.height = h + "px";
      svg.setAttribute("width", String(w));
      svg.setAttribute("height", String(h));
    }

    function drawWires() {
      resizeStageToNodes();
      while (svg.firstChild) svg.removeChild(svg.firstChild);
      edgeOverlay.replaceChildren();
      for (const e of edges) {
        const src = nodeMap.get(e.from);
        const dst = nodeMap.get(e.to);
        if (!src || !dst) continue;
        const srcEl = nodeEls.get(e.from);
        const dstEl = nodeEls.get(e.to);
        const srcPorts = srcEl && srcEl.querySelector(".flow-node-ports");
        const dstPorts = dstEl && dstEl.querySelector(".flow-node-ports");
        const x1 = Number(src.x || 0) + 244;
        const y1 = Number(src.y || 0) + ((srcPorts && srcPorts.offsetHeight > 0) ? Math.round(srcPorts.offsetTop + srcPorts.offsetHeight / 2) : (srcEl && srcEl.offsetHeight ? Math.max(40, srcEl.offsetHeight - 22) : 96));
        const x2 = Number(dst.x || 0);
        const y2 = Number(dst.y || 0) + ((dstPorts && dstPorts.offsetHeight > 0) ? Math.round(dstPorts.offsetTop + dstPorts.offsetHeight / 2) : (dstEl && dstEl.offsetHeight ? Math.max(40, dstEl.offsetHeight - 22) : 96));
        const dx = Math.max(60, Math.abs(x2 - x1) * 0.45);
        const dStr = "M " + x1 + " " + y1 + " C " + (x1 + dx) + " " + y1 + ", " + (x2 - dx) + " " + y2 + ", " + x2 + " " + y2;

        const srcProf = src.model_profile || src.engine;
        const dstProf = dst.model_profile || dst.engine;
        const isSwap = Boolean(srcProf && dstProf && srcProf !== dstProf);
        const isActive = Boolean(run && run.state === "running" && run.active_edge_id === e.id);

        const path = document.createElementNS(SVG_NS, "path");
        path.setAttribute("d", dStr);
        path.setAttribute("class", "flow-wire" + (isSwap ? " swap" : "") + (isActive ? " active" : ""));
        svg.appendChild(path);

        const midX = (x1 + x2) / 2;
        const midY = (y1 + y2) / 2;
        const badge = el("button", "flow-edge-badge" + (isSwap ? " swap" : ""), isSwap ? (isKo ? "🔄 스왑 ×" : "🔄 Swap ×") : "→ ×");
        badge.type = "button";
        badge.style.left = midX + "px";
        badge.style.top = midY + "px";
        badge.title = isKo ? "클릭하면 이 연결선을 끊습니다" : "Click to remove wire";
        if (!hideMut) {
          badge.addEventListener("click", () => {
            flow.edges = (flow.edges || []).filter(item => item.id !== e.id);
            flowDirty = true;
            saveCurrentFlow(flow, true);
          });
        }
        edgeOverlay.appendChild(badge);
      }
    }

    for (const node of nodes) {
      const nst = (run && run.nodes && run.nodes[node.id]) || null;
      const st = nst ? nst.state : "pending";
      const nEl = el(
        "div",
        "flow-node kind-" + (node.kind || "llm")
          + (nst ? (" st-" + st) : "")
          + (flowWiringFromId === node.id ? " wiring-src" : "")
      );
      nEl.style.left = Number(node.x || 36) + "px";
      nEl.style.top = Number(node.y || 54) + "px";

      const head = el("div", "flow-node-head");
      head.appendChild(el("span", "", flowKindIcon(node.kind) + " " + flowNodeTitle(node)));
      if (!hideMut) {
        const edB = el("button", "btn btn-xs btn-ghost", "✏️");
        edB.type = "button";
        edB.addEventListener("pointerdown", (ev) => ev.stopPropagation());
        edB.addEventListener("click", (ev) => {
          ev.stopPropagation();
          flowEditingNodeId = (flowEditingNodeId === node.id) ? null : node.id;
          renderFlowNodeEditor(flow);
        });
        head.appendChild(edB);

        // Smooth pointer drag on node header (ComfyUI style, safe on pointercancel & blur)
        head.addEventListener("pointerdown", (ev) => {
          if (ev.button !== 0) return;
          ev.preventDefault();
          flowDragging = true;
          const startX = ev.clientX;
          const startY = ev.clientY;
          const origX = Number(node.x || 0);
          const origY = Number(node.y || 0);
          let moved = false;
          const onMove = (mev) => {
            moved = true;
            node.x = Math.min(3700, Math.max(12, Math.round(origX + (mev.clientX - startX))));
            node.y = Math.min(2700, Math.max(12, Math.round(origY + (mev.clientY - startY))));
            nEl.style.left = node.x + "px";
            nEl.style.top = node.y + "px";
            drawWires();
          };
          const cleanupDrag = (savePos) => {
            window.removeEventListener("pointermove", onMove);
            window.removeEventListener("pointerup", onUp);
            window.removeEventListener("pointercancel", onCancel);
            window.removeEventListener("blur", onCancel);
            flowDragging = false;
            if (savePos && moved) {
              flowDirty = true;
              saveCurrentFlow(flow, true);
            }
          };
          const onUp = () => cleanupDrag(true);
          const onCancel = () => cleanupDrag(false);
          window.addEventListener("pointermove", onMove);
          window.addEventListener("pointerup", onUp);
          window.addEventListener("pointercancel", onCancel);
          window.addEventListener("blur", onCancel);
        });
      }
      nEl.appendChild(head);

      const body = el("div", "flow-node-body");
      const pills = el("div", "toolbar-group");
      pills.appendChild(el("span", "pill pill-muted", node.model_name || node.engine));
      if (nst && st !== "pending") {
        pills.appendChild(el("span", "pill " + flowStatePillClass(st), flowStateLabel(st)));
      } else if (node.unload_after) {
        pills.appendChild(el("span", "pill pill-cap", "VRAM↓"));
      }
      body.appendChild(pills);

      if (nst && nst.status_note) {
        body.appendChild(el("div", "section-sub", nst.status_note));
      }
      if (nst && nst.output) {
        body.appendChild(el("div", "flow-step-output", String(nst.output).slice(0, 140)));
      } else if (nst && nst.error) {
        body.appendChild(el("div", "err-box", nst.error));
      } else {
        body.appendChild(el("div", "section-sub", (node.target || "local") + (node.model_profile ? (" · " + node.model_profile) : "")));
      }

      const ports = el("div", "flow-node-ports");
      const inP = el("button", "flow-port-btn port-in", isKo ? "● 입력" : "● in");
      inP.type = "button";
      inP.addEventListener("click", () => {
        if (hideMut || !flowWiringFromId) return;
        const srcId = flowWiringFromId;
        flowWiringFromId = null;
        if (wouldCreateCycle(flow, srcId, node.id)) {
          showToast(isKo ? "순환 연결은 만들 수 없습니다" : "Cannot create circular connection", true);
          renderFlowSection(collectVisibleLlms());
          return;
        }
        if (!(flow.edges || []).some(e => e.from === srcId && e.to === node.id)) {
          flow.edges.push({ id: "e_" + Math.random().toString(36).slice(2, 7), from: srcId, to: node.id });
          flowDirty = true;
          saveCurrentFlow(flow, true);
        } else {
          renderFlowSection(collectVisibleLlms());
        }
      });

      const outP = el("button", "flow-port-btn port-out" + (flowWiringFromId === node.id ? " active" : ""), isKo ? "출력 ●" : "out ●");
      outP.type = "button";
      outP.addEventListener("click", () => {
        if (hideMut) return;
        flowWiringFromId = (flowWiringFromId === node.id) ? null : node.id;
        if (flowWiringFromId) {
          showToast(isKo ? "연결할 다음 노드의 [● 입력] 포트를 클릭하세요" : "Click the [● in] port on the target node to connect", false);
        }
        renderFlowSection(collectVisibleLlms());
      });

      ports.appendChild(inP);
      ports.appendChild(outP);
      body.appendChild(ports);
      nEl.appendChild(body);
      stage.appendChild(nEl);
      nodeEls.set(node.id, nEl);
    }

    canvas.appendChild(stage);
    host.appendChild(canvas);
    drawWires();
  }

  function renderFlowProgressAndPeak(flow, run) {
    const progBox = document.getElementById("flowProgressBox");
    const peakBox = document.getElementById("flowCompleteBanner");
    if (!progBox || !peakBox) return;
    const isKo = lang === "ko";
    const hideMut = READ_ONLY || !SESSION_TOKEN;
    const isStartingThis = Boolean(flow && flowStartingFlowId === flow.id);

    // Goal-Gradient Effect: show exact numeric step count & remaining steps
    if (isStartingThis && (!run || run.state !== "running")) {
      const total = Math.max(1, ((flow && flow.nodes) || []).length);
      progBox.className = "flow-progress";
      progBox.replaceChildren();
      const ph = el("div", "flow-progress-head");
      ph.appendChild(el("span", "", isKo ? ("⚡ " + total + "단계 중 1단계 준비 중...") : ("⚡ Preparing Step 1 of " + total + "...")));
      ph.appendChild(el("span", "pill pill-wait", isKo ? ("0% · " + total + "단계 남음") : ("0% · " + total + " left")));
      progBox.appendChild(ph);
      const pb = document.createElement("progress");
      pb.className = "flow-progress-bar";
      pb.max = 100;
      pb.value = 8;
      progBox.appendChild(pb);
      peakBox.className = "hidden";
      peakBox.replaceChildren();
      return;
    }

    if (!run || !flow) {
      progBox.className = "hidden";
      progBox.replaceChildren();
      peakBox.className = "hidden";
      peakBox.replaceChildren();
      return;
    }

    const order = (run.order && run.order.length) ? run.order : ((flow.nodes || []).map(n => n.id));
    const total = Math.max(1, order.length);
    const nodeById = new Map((flow.nodes || []).map(n => [n.id, n]));
    const rNodes = run.nodes || {};
    let doneCnt = 0;
    let failedIdx = -1;
    let activeIdx = -1;
    order.forEach((nid, i) => {
      const st = (rNodes[nid] && rNodes[nid].state) || "pending";
      if (st === "succeeded") doneCnt++;
      else if (st === "failed" || st === "canceled") { if (failedIdx < 0) failedIdx = i; }
      else if (st === "running" || st === "swapping" || st === "waiting_llm") activeIdx = i;
    });

    const isRunning = run.state === "running";
    const remaining = Math.max(0, total - doneCnt);
    const stepNum = isRunning
      ? Math.min(total, (activeIdx >= 0 ? activeIdx : doneCnt) + 1)
      : (run.state === "succeeded" ? total : Math.min(total, (failedIdx >= 0 ? failedIdx : doneCnt) + 1));
    const pct = run.state === "succeeded"
      ? 100
      : (isRunning
        ? Math.min(96, Math.max(10, Math.round(((doneCnt + 0.35) / total) * 100)))
        : Math.round((doneCnt / total) * 100));

    const curNid = order[stepNum - 1];
    const curNode = nodeById.get(curNid);
    const curTitle = curNode ? flowNodeTitle(curNode) : "";

    progBox.className = "flow-progress" + (run.state === "succeeded" ? " done" : (run.state === "failed" || run.state === "canceled" ? " fail" : ""));
    progBox.replaceChildren();
    const pHead = el("div", "flow-progress-head");
    const leftTxt = isRunning
      ? (isKo ? ("⚡ " + total + "단계 중 " + stepNum + "단계 진행 중" + (curTitle ? (" · " + curTitle) : "")) : ("⚡ Step " + stepNum + " of " + total + (curTitle ? (" · " + curTitle) : "")))
      : (run.state === "succeeded"
        ? (isKo ? ("✅ 전체 " + total + "단계 중 " + total + "단계 완료") : ("✅ Completed " + total + " of " + total + " steps"))
        : (isKo ? ("⚠️ " + total + "단계 중 " + stepNum + "단계에서 멈춤 (" + doneCnt + "단계 완료)") : ("⚠️ Stopped at Step " + stepNum + " of " + total + " (" + doneCnt + " done)")));
    const rightTxt = isRunning
      ? (isKo ? (pct + "% · " + remaining + "단계 남음") : (pct + "% · " + remaining + " left"))
      : (pct + "%");
    pHead.appendChild(el("span", "", leftTxt));
    pHead.appendChild(el("span", "pill " + (run.state === "succeeded" ? "pill-ok" : (isRunning ? "pill-wait" : "pill-warn")), rightTxt));
    progBox.appendChild(pHead);
    const pBar = document.createElement("progress");
    pBar.className = "flow-progress-bar";
    pBar.max = 100;
    pBar.value = pct;
    progBox.appendChild(pBar);

    // Peak-End Rule: show only for runs observed in this session or finished <60s ago; respect Set dismissals & keyboard focus
    const isFreshRun = seenFlowRunIds.has(run.run_id) || (Number(run.finished_at || 0) > 0 && ((Date.now() / 1000) - Number(run.finished_at)) < 60);
    if (!isRunning && isFreshRun && !dismissedFlowRunIds.has(run.run_id)) {
      if (peakBox.contains(document.activeElement) && peakBox.dataset.runId === run.run_id) return;
      const elapsedS = (run.finished_at && run.started_at) ? Math.max(0.1, Number(run.finished_at) - Number(run.started_at)) : 0;
      const elapsedTxt = elapsedS > 0 ? (elapsedS.toFixed(1) + (isKo ? "초" : "s")) : "";
      const isOk = run.state === "succeeded";
      peakBox.dataset.runId = run.run_id;
      peakBox.className = "peak-banner" + (isOk ? "" : " warn");
      peakBox.replaceChildren();

      const pkHead = el("div", "peak-banner-head");
      const titleMsg = isOk
        ? (isKo
          ? ("🎉 파이프라인 완료! " + total + "/" + total + "단계 성공" + (elapsedTxt ? (" (" + elapsedTxt + ")") : ""))
          : ("🎉 Pipeline Complete! " + total + "/" + total + " steps succeeded" + (elapsedTxt ? (" in " + elapsedTxt) : "")))
        : (run.state === "canceled"
          ? (isKo ? ("⏹ 사용자 요청으로 " + stepNum + "/" + total + "단계에서 안전하게 중지했어요") : ("⏹ Safely canceled at Step " + stepNum + " of " + total))
          : (isKo ? ("⚠️ " + stepNum + "/" + total + "단계에서 멈췄어요 — 아래 원인을 확인해 보세요") : ("⚠️ Paused at Step " + stepNum + " of " + total + " — see details below")));
      pkHead.appendChild(el("span", "peak-banner-title", titleMsg));

      const pkActs = el("div", "toolbar-group");
      if (!hideMut) {
        const reB = el("button", "btn btn-xs btn-ok", isKo ? "▶ 다시 실행" : "▶ Run Again");
        reB.type = "button";
        reB.addEventListener("click", () => runCurrentFlow(flow, reB));
        pkActs.appendChild(reB);
      }
      const xB = el("button", "btn btn-xs btn-ghost", "✕");
      xB.type = "button";
      xB.addEventListener("click", () => { dismissedFlowRunIds.add(run.run_id); renderFlowProgressAndPeak(flow, run); });
      pkActs.appendChild(xB);
      pkHead.appendChild(pkActs);
      peakBox.appendChild(pkHead);

      const chips = el("div", "peak-banner-chips");
      const evMsgs = (run.events || []).map(e => String(e.msg || ""));
      const didUnload = evMsgs.some(m => m.includes("Unloading Ollama") || m.includes("Releasing ComfyUI"));
      const skippedUnload = evMsgs.some(m => m.includes("skipped VRAM unload"));
      const protCnt = (run.protected_llms || []).length;
      if (protCnt > 0) {
        chips.appendChild(el("span", "pill pill-ok", isKo ? ("🔒 보호 LLM " + protCnt + "개 안전 유지") : ("🔒 " + protCnt + " locked LLM(s) kept safe")));
      } else if (isOk && flow.respect_busy_llm !== false) {
        chips.appendChild(el("span", "pill pill-ok", isKo ? "🛡️ 작업 중 LLM 보호 적용됨" : "🛡️ Active LLM guard enabled"));
      }
      if (isOk && didUnload) {
        chips.appendChild(el("span", "pill pill-cap", isKo ? "🔄 VRAM 모델 자동 반환 완료" : "🔄 VRAM model unloaded"));
      } else if (isOk && skippedUnload) {
        chips.appendChild(el("span", "pill pill-ok", isKo ? "🔒 보호된 모델 언로드 건너뜀" : "🔒 Skipped protected model unload"));
      }
      const lastNid = order[order.length - 1];
      const lastOut = isOk ? String((rNodes[lastNid] && rNodes[lastNid].output) || "").trim() : "";
      if (lastOut) {
        chips.appendChild(el("span", "section-sub", (isKo ? "최종 결과: " : "Final output: ") + lastOut.slice(0, 96) + (lastOut.length > 96 ? "…" : "")));
      }
      if (chips.childNodes.length) peakBox.appendChild(chips);
    } else {
      peakBox.className = "hidden";
      peakBox.replaceChildren();
    }
  }

  function renderFlowSection(llmEntries) {
    const sec = document.getElementById("flowSection");
    if (!sec) return;
    const isKo = lang === "ko";
    const hideMut = READ_ONLY || !SESSION_TOKEN;
    const flow = getSelectedFlow();
    const run = flow ? getLatestFlowRun(flow.id) : null;
    const isRunning = Boolean(run && run.state === "running");

    // ALWAYS keep live run badge & progress bar fresh even while user is dragging or editing a step!
    syncFlowRunBadge(flow, run);
    renderFlowProgressAndPeak(flow, run);

    // NEVER wipe the node editor or graph mid-edit / mid-drag on 1Hz SSE ticks!
    if (flowDragging || flowEditingNodeId !== null) {
      return;
    }

    // Preserve graph canvas scroll position across 1Hz / 0.55s live updates
    const prevCanvas = document.querySelector("#flowCanvasHost .flow-graph-canvas");
    const savedCanvasScroll = prevCanvas ? { left: prevCanvas.scrollLeft, top: prevCanvas.scrollTop } : null;

    // Header view switcher (My idea: Step Cards <-> User's idea: Comfy-style Node Graph)
    const swBox = document.getElementById("flowViewSwitch");
    swBox.replaceChildren();
    for (const [vm, lbl] of [["cards", t("flowCardsTab")], ["graph", t("flowGraphTab")]]) {
      const b = el("button", "chip chip-sm" + (flowViewMode === vm ? " active" : ""), lbl);
      b.type = "button";
      b.addEventListener("click", () => {
        flowViewMode = vm;
        flowWiringFromId = null;
        try { localStorage.setItem("caprun_flow_view", vm); } catch (_) {}
        renderFlowSection(collectVisibleLlms());
      });
      swBox.appendChild(b);
    }

    // Toolbar: skip rebuilding while <select> is focused so dropdown never slams shut on 1Hz SSE!
    const tb = document.getElementById("flowToolbar");
    const tbSelectFocused = Boolean(tb && tb.contains(document.activeElement) && document.activeElement.tagName === "SELECT");
    if (!tbSelectFocused) {
      tb.replaceChildren();
      const left = el("div", "toolbar-group");
      const sel = document.createElement("select");
      sel.className = "select-input";
      for (const f of (flowStore.flows || [])) {
        const opt = document.createElement("option");
        opt.value = f.id;
        const baseName = isKo ? f.name : (f.name_en || f.name);
        opt.textContent = (f.id === "demo-swap-pipeline")
          ? ((isKo ? "⭐ 추천 · " : "⭐ Recommended · ") + baseName)
          : baseName;
        if (flow && f.id === flow.id) opt.selected = true;
        sel.appendChild(opt);
      }
      sel.addEventListener("change", () => {
        selectedFlowId = sel.value;
        flowEditingNodeId = null;
        activeFlowEditorApply = null;
        flowWiringFromId = null;
        flowDirty = false;
        renderFlowSection(collectVisibleLlms());
      });
      left.appendChild(sel);

      if (!hideMut) {
        const addStepB = el("button", "btn btn-xs btn-ghost", isKo ? "+ 노드 추가" : "+ Add Node");
        addStepB.type = "button";
        addStepB.addEventListener("click", () => { if (flow) addNodeToFlow(flow); });
        left.appendChild(addStepB);

        const newFlowB = el("button", "btn btn-xs btn-ghost", isKo ? "+ 새 파이프라인" : "+ New Flow");
        newFlowB.type = "button";
        newFlowB.addEventListener("click", createNewFlow);
        left.appendChild(newFlowB);
      }
      tb.appendChild(left);

      const right = el("div", "toolbar-group");
      const isStartingThis = Boolean(flow && flowStartingFlowId === flow.id);
      if (!hideMut && flow) {
        if (flowDirty) {
          const svB = el("button", "btn btn-xs btn-ok", isKo ? "💾 저장" : "💾 Save");
          svB.type = "button";
          svB.addEventListener("click", async () => {
            if (flowEditingNodeId !== null && typeof activeFlowEditorApply === "function") {
              await activeFlowEditorApply();
            } else {
              await saveCurrentFlow(flow, false);
            }
          });
          right.appendChild(svB);
        }
        if ((isRunning && run) || isStartingThis) {
          const stB = el("button", "btn btn-cta btn-cta-danger", isKo ? "⏹ 실행 중지" : "⏹ Stop Flow");
          stB.type = "button";
          stB.disabled = !(isRunning && run) || busyActionKeys.has("flow_cancel:" + (run && run.run_id));
          stB.addEventListener("click", () => { if (run) cancelFlowRun(run.run_id, stB); });
          right.appendChild(stB);
        } else {
          const runB = el("button", "btn btn-cta", isKo ? "▶ 파이프라인 실행" : "▶ Run Flow");
          runB.type = "button";
          runB.addEventListener("click", () => runCurrentFlow(flow, runB));
          right.appendChild(runB);
        }
        if (!flow.builtin) {
          const rmB = el("button", "btn btn-xs btn-ghost", "🗑️");
          rmB.type = "button";
          rmB.title = isKo ? "파이프라인 삭제" : "Delete Flow";
          rmB.addEventListener("click", async () => {
            const res = await postAction("/api/action/flow_delete", { flow_id: flow.id });
            if (res.ok) {
              flowStore.flows = res.flows || [];
              selectedFlowId = (flowStore.flows[0] && flowStore.flows[0].id) || "";
              flowEditingNodeId = null;
              flowDirty = false;
              renderFlowSection(collectVisibleLlms());
            } else if (res.status === 400 && String(res.error || "").toLowerCase().includes("not found")) {
              flowStore.flows = (flowStore.flows || []).filter(f => f.id !== flow.id);
              selectedFlowId = (flowStore.flows[0] && flowStore.flows[0].id) || "";
              flowEditingNodeId = null;
              flowDirty = false;
              renderFlowSection(collectVisibleLlms());
              showToast(isKo ? "저장되지 않은 초안을 삭제했어요" : "Removed unsaved draft flow", false);
            } else {
              showToast(res.error || (isKo ? "파이프라인 삭제에 실패했어요" : "Could not delete flow"), true);
            }
          });
          right.appendChild(rmB);
        }
      }
      tb.appendChild(right);
    }

    // Active LLM Protection Bar (per-instance key with port & GPU utilization awareness)
    const llmBar = document.getElementById("flowLlmBar");
    llmBar.replaceChildren();
    const guardLeft = el("div", "toolbar-group");
    const busyGuardOn = flow ? Boolean(flow.respect_busy_llm !== false) : true;
    const bgBtn = el("button", "btn btn-xs " + (busyGuardOn ? "btn-ok" : "btn-ghost"),
      isKo
        ? ("🛡️ 작업 중인 LLM 자동 보호: " + (busyGuardOn ? "ON" : "OFF"))
        : ("🛡️ Active LLM Guard: " + (busyGuardOn ? "ON" : "OFF"))
    );
    bgBtn.type = "button";
    bgBtn.disabled = hideMut || !flow;
    bgBtn.title = isKo ? "다른 AI가 사용 중인 로컬 LLM이 바쁠 때는 완료될 때까지 기다린 뒤 모델을 교체합니다" : "Waits for busy local LLMs to finish before swapping VRAM";
    bgBtn.addEventListener("click", () => {
      if (!flow) return;
      flow.respect_busy_llm = !busyGuardOn;
      flowDirty = true;
      saveCurrentFlow(flow, true);
    });
    guardLeft.appendChild(bgBtn);
    llmBar.appendChild(guardLeft);

    const guardRight = el("div", "toolbar-group");
    const seenLlmKeys = new Set();
    const tgtMap = (latestPayload && latestPayload.targets) || {};
    const multiTarget = Object.keys(tgtMap).length > 1;
    for (const item of (llmEntries || [])) {
      const m = item.llm || {};
      const lkInfo = llmLockCandidates(item);
      if (!lkInfo.primary) continue;
      if (seenLlmKeys.has(lkInfo.primary)) continue;
      seenLlmKeys.add(lkInfo.primary);
      const matchedLock = lkInfo.cands.find(k => flowProtectedLlms.includes(k)) || "";
      const isProt = Boolean(matchedLock);
      const hostGpus = ((tgtMap[item.target] && tgtMap[item.target].host && tgtMap[item.target].host.gpus) || []);
      const gpuBusy = (m.gpus || []).some(mg => {
        const hit = hostGpus.find(hg => Number(hg.index) === Number(mg.index));
        return hit && Number(hit.util_pct || 0) >= 20;
      });
      const isBusy = Number(m.cpu_pct || 0) >= 25 || gpuBusy;
      const busyTag = isBusy ? (isKo ? " · 작업중" : " · busy") : "";
      const portTag = m.port ? (":" + m.port) : "";
      const tgtPrefix = multiTarget ? (item.target + "/") : "";
      const b = el("button", "btn btn-xs " + (isProt ? "btn-ok" : "btn-ghost"), (isProt ? "🔒 " : "🔓 ") + tgtPrefix + (m.display_name || m.engine) + portTag + busyTag);
      b.type = "button";
      b.disabled = hideMut;
      b.addEventListener("click", () => toggleLlmProtect(isProt ? matchedLock : lkInfo.primary, !isProt, b));
      guardRight.appendChild(b);
    }
    if (!seenLlmKeys.size) {
      guardRight.appendChild(el("span", "section-sub", isKo ? "감지된 로컬 LLM이 뜨면 여기서 1클릭 보호 잠금 가능" : "Detected local LLMs can be locked here in 1 click"));
    }
    llmBar.appendChild(guardRight);

    const descEl = document.getElementById("flowDesc");
    descEl.textContent = flow ? (isKo ? (flow.description || "") : (flow.description_en || flow.description || "")) : "";

    const host = document.getElementById("flowCanvasHost");
    host.replaceChildren();
    if (!flow) {
      host.appendChild(el("div", "empty", isKo ? "파이프라인을 불러오는 중..." : "Loading flows..."));
    } else if (flowViewMode === "graph") {
      renderFlowGraphView(host, flow, run);
      if (savedCanvasScroll) {
        const nextCanvas = host.querySelector(".flow-graph-canvas");
        if (nextCanvas) {
          nextCanvas.scrollLeft = savedCanvasScroll.left;
          nextCanvas.scrollTop = savedCanvasScroll.top;
        }
      }
    } else {
      renderFlowCardView(host, flow, run);
    }

    renderFlowNodeEditor(flow);

    const runPanel = document.getElementById("flowRunPanel");
    if (run && (run.events || []).length) {
      runPanel.className = "flow-run-log";
      runPanel.replaceChildren();
      for (const ev of run.events.slice(-8)) {
        runPanel.appendChild(el("div", "", "[" + fmtTime(ev.ts) + "] " + ev.msg));
      }
    } else {
      runPanel.className = "hidden";
      runPanel.replaceChildren();
    }
  }

  applyStaticLabels();

  // Initial snapshot + setup/notes/inventory/flows + SSE live updates + periodic refresh of selected log drawer
  loadSetupStatus();
  loadWorkspaceNotes();
  loadInventory(false);
  loadFlows(false);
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
