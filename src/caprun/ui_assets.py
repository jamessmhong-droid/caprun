"""Embedded single-file HTML/CSS/JS for the read-only caprun Live Visibility Board.

Security invariants:
- Strictly read-only UI (no mutation endpoints; copyable `caprun cancel <id>` only).
- All dynamic values rendered via DOM textContent (never innerHTML with untrusted data).
- One EventSource (SSE) connection per browser tab.
"""

from __future__ import annotations

UI_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>caprun — Live Agent Compute Board</title>
<style>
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
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 22px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    z-index: 10;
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
  .dot.offline { background: var(--err); box-shadow: none; }
  main {
    max-width: 1280px;
    margin: 0 auto;
    padding: 20px 22px 48px;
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
    margin-bottom: 12px;
    gap: 8px;
    flex-wrap: wrap;
  }
  .target-name { font-weight: 700; font-size: 15px; }
  .target-meta { font-size: 12px; color: var(--muted); font-family: var(--mono); }
  .bar-group { margin-bottom: 11px; }
  .bar-label {
    display: flex;
    justify-content: space-between;
    font-size: 12px;
    margin-bottom: 5px;
    color: var(--text);
  }
  .bar-label span.sub { color: var(--muted); font-family: var(--mono); }
  .bar-track {
    height: 16px;
    background: var(--free);
    border-radius: 6px;
    overflow: hidden;
    display: flex;
    border: 1px solid #1f2b40;
  }
  .bar-seg {
    height: 100%;
    transition: width 0.35s ease;
    min-width: 0;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 8px;
    font-size: 12px;
    color: var(--muted);
  }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .swatch { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }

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
    font-size: 13px;
  }
  .job-card {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 4px solid var(--muted);
    border-radius: 9px;
    padding: 10px 12px;
    margin-bottom: 8px;
    cursor: pointer;
    transition: border-color 0.15s ease, background 0.15s ease;
  }
  .job-card:hover { background: #1d2840; border-color: #3b4f75; }
  .job-card.selected { border-color: #60a5fa; background: #1b2842; }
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
  .pill-running { background: rgba(34,197,94,0.16); color: #4ade80; }
  .pill-queued { background: rgba(245,158,11,0.16); color: #fbbf24; }
  .pill-succeeded { background: rgba(148,163,184,0.16); color: #cbd5e1; }
  .pill-failed, .pill-oom_killed, .pill-vram_killed, .pill-timed_out {
    background: rgba(239,68,68,0.18); color: #f87171;
  }
  .pill-canceled { background: rgba(148,163,184,0.14); color: #94a3b8; }
  .job-meta {
    margin-top: 5px;
    display: flex;
    gap: 12px;
    flex-wrap: wrap;
    font-size: 12px;
    color: var(--muted);
    font-family: var(--mono);
  }
  .wait-box {
    margin-top: 6px;
    padding: 5px 8px;
    background: rgba(245,158,11,0.10);
    border: 1px solid rgba(245,158,11,0.28);
    border-radius: 6px;
    color: #fcd34d;
    font-size: 12px;
  }
  .err-box {
    margin-top: 6px;
    padding: 5px 8px;
    background: rgba(239,68,68,0.10);
    border: 1px solid rgba(239,68,68,0.3);
    border-radius: 6px;
    color: #fca5a5;
    font-size: 12px;
  }
  .job-details {
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px dashed var(--border);
    font-size: 12px;
    color: var(--muted);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .copy-row {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-family: var(--mono);
    background: #0d1320;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 4px 8px;
    width: fit-content;
  }
  .copy-btn {
    background: #24324d;
    color: var(--text);
    border: none;
    border-radius: 4px;
    padding: 2px 7px;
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
    max-height: 260px;
    overflow: auto;
    white-space: pre-wrap;
    word-break: break-word;
    color: #cbd5e1;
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
  .empty { color: var(--muted); font-size: 13px; padding: 6px 0; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>caprun</span>
    <span class="brand-badge">Read-Only Local Board</span>
  </div>
  <div class="live-pill">
    <span id="liveDot" class="dot"></span>
    <span id="liveText">Connecting...</span>
  </div>
</header>

<main>
  <div class="stack">
    <div id="targetsContainer" class="stack"></div>

    <div class="card">
      <div class="section-title">
        <span>Active &amp; Queued Jobs by Agent</span>
        <span id="activeSummary">0 running · 0 queued</span>
      </div>
      <div id="lanesContainer"><div class="empty">Waiting for live snapshot...</div></div>
    </div>

    <div id="logPanel" class="card" style="display:none;">
      <div class="section-title">
        <span id="logTitle">Job Log Tail</span>
        <span id="logState"></span>
      </div>
      <pre id="logContent" class="log-box"></pre>
    </div>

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

<script>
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

  function agentColor(name) {
    const key = (name || "human").toLowerCase();
    if (AGENT_COLORS[key]) return AGENT_COLORS[key];
    let h = 0;
    for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) % 360;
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
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString();
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  let selectedJob = null; // {target, job_id}
  let lastLogFetch = 0;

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
      box.appendChild(el("div", "card empty", "No targets connected."));
      return;
    }
    names.forEach(function(tname) {
      const snap = targets[tname];
      const card = el("div", "card");
      const hdr = el("div", "target-header");
      const h = (snap && snap.host) || {};
      hdr.appendChild(el("span", "target-name", tname + (h.hostname ? " (" + h.hostname + ")" : "")));
      const metaStr = snap && snap.error
        ? "ERROR: " + snap.error
        : (h.enforcement || "connecting") + " · load " + ((h.loadavg || []).join(" "));
      hdr.appendChild(el("span", "target-meta", metaStr));
      card.appendChild(hdr);
      if (!snap || snap.error || !snap.host) {
        box.appendChild(card);
        return;
      }

      const legendAgents = new Set();

      // CPU stacked bar
      const cpuSlices = [];
      let cpuUsed = 0;
      const cpuMap = h.cpu_by_agent || {};
      Object.keys(cpuMap).sort().forEach(function(ag) {
        const v = cpuMap[ag];
        cpuUsed += v;
        legendAgents.add(ag);
        cpuSlices.push({ label: ag, val: v, color: agentColor(ag), display: v + "c" });
      });
      card.appendChild(makeStackedBar(
        "CPU Budget",
        cpuUsed + " / " + (h.cpu_budget || h.cpu_total) + " cores (host " + h.cpu_total + "c)",
        h.cpu_total || 1,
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
        ramSlices.push({
          label: "external",
          val: h.ram_external_bytes,
          color: "var(--ext)",
          display: fmtBytes(h.ram_external_bytes)
        });
      }
      const ramUsed = Math.max(0, (h.ram_total_bytes || 0) - (h.ram_available_bytes || 0));
      card.appendChild(makeStackedBar(
        "RAM",
        fmtBytes(ramUsed) + " used / " + fmtBytes(h.ram_total_bytes) + " total (" + fmtBytes(h.ram_available_bytes) + " free)",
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
          gSlices.push({
            label: "external (LLMs / OS)",
            val: g.external_bytes,
            color: "var(--ext)",
            display: fmtBytes(g.external_bytes)
          });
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
      extItem.appendChild(document.createTextNode("external"));
      leg.appendChild(extItem);
      card.appendChild(leg);

      box.appendChild(card);
    });
  }

  function makeJobCard(targetName, job, nowTs) {
    const isSel = selectedJob && selectedJob.job_id === job.job_id && selectedJob.target === targetName;
    const card = el("div", "job-card" + (isSel ? " selected" : ""));
    card.style.borderLeftColor = agentColor(job.agent_name);

    const top = el("div", "job-top");
    top.appendChild(el("span", "job-cmd", job.command_display));
    const pill = el("span", "pill pill-" + job.state, job.state.replace("_", " "));
    top.appendChild(pill);
    card.appendChild(top);

    const meta = el("div", "job-meta");
    meta.appendChild(el("span", "", "#" + job.job_id.slice(0, 8)));
    meta.appendChild(el("span", "", "@" + targetName));
    if (job.preset) meta.appendChild(el("span", "", "preset:" + job.preset));
    meta.appendChild(el("span", "", job.req_cpu + "c / " + fmtBytes(job.req_mem_bytes)));
    if (job.state === "running") {
      const elapsed = nowTs - (job.started_at || job.created_at || nowTs);
      meta.appendChild(el("span", "", "elapsed " + fmtDur(elapsed)));
      if (job.cur_mem_bytes > 0) meta.appendChild(el("span", "", "rss " + fmtBytes(job.cur_mem_bytes)));
      if (job.assigned_gpus && job.assigned_gpus.length) {
        meta.appendChild(el("span", "", "gpu:" + job.assigned_gpus.join(",")));
      }
    } else if (job.finished_at && job.started_at) {
      meta.appendChild(el("span", "", "dur " + fmtDur(job.finished_at - job.started_at)));
      meta.appendChild(el("span", "", "peak " + fmtBytes(job.peak_mem_bytes)));
      if (job.exit_code !== null && job.exit_code !== undefined) {
        meta.appendChild(el("span", "", "exit " + job.exit_code));
      }
    }
    card.appendChild(meta);

    if (job.state === "queued" && job.wait_reason) {
      card.appendChild(el("div", "wait-box", job.wait_reason));
    }
    if (job.error_detail) {
      const msg = job.error_detail + (job.retry_hint ? " · " + job.retry_hint : "");
      card.appendChild(el("div", "err-box", msg));
    }

    if (isSel) {
      const det = el("div", "job-details");
      const infoParts = [];
      if (job.git_branch) infoParts.push("branch=" + job.git_branch);
      if (job.git_commit) infoParts.push("commit=" + job.git_commit);
      if (job.slot_id !== null && job.slot_id !== undefined) infoParts.push("slot=" + job.slot_id);
      infoParts.push("launcher=" + job.launcher);
      det.appendChild(el("div", "", infoParts.join("  ·  ")));

      if (job.state === "running" || job.state === "queued") {
        const cancelCmd = "caprun cancel -t " + targetName + " " + job.job_id.slice(0, 8);
        const row = el("div", "copy-row");
        row.appendChild(el("span", "", cancelCmd));
        const btn = el("button", "copy-btn", "Copy");
        btn.addEventListener("click", function(ev) {
          ev.stopPropagation();
          if (navigator.clipboard) navigator.clipboard.writeText(cancelCmd);
          btn.textContent = "Copied";
          setTimeout(function() { btn.textContent = "Copy"; }, 1200);
        });
        row.appendChild(btn);
        det.appendChild(row);
      }
      card.appendChild(det);
    }

    card.addEventListener("click", function() {
      if (isSel) {
        selectedJob = null;
        document.getElementById("logPanel").style.display = "none";
      } else {
        selectedJob = { target: targetName, job_id: job.job_id };
        fetchSelectedLog(true);
      }
      renderAll(window.__lastPayload);
    });
    return card;
  }

  function renderLanes(targets, nowTs) {
    const box = document.getElementById("lanesContainer");
    box.textContent = "";
    const byAgent = {};
    let runCnt = 0;
    let qCnt = 0;
    Object.keys(targets).forEach(function(tname) {
      const snap = targets[tname];
      if (!snap || snap.error) return;
      (snap.running || []).forEach(function(j) {
        runCnt++;
        const ag = j.agent_name || "human";
        (byAgent[ag] = byAgent[ag] || []).push({ target: tname, job: j });
      });
      (snap.queued || []).forEach(function(j) {
        qCnt++;
        const ag = j.agent_name || "human";
        (byAgent[ag] = byAgent[ag] || []).push({ target: tname, job: j });
      });
    });
    document.getElementById("activeSummary").textContent = runCnt + " running · " + qCnt + " queued";
    const agents = Object.keys(byAgent).sort();
    if (agents.length === 0) {
      box.appendChild(el("div", "empty", "Idle — no agents currently running or waiting."));
      return;
    }
    agents.forEach(function(ag) {
      const lane = el("div", "lane");
      const head = el("div", "lane-head");
      const sw = el("span", "swatch");
      sw.style.background = agentColor(ag);
      head.appendChild(sw);
      head.appendChild(el("span", "", ag + " (" + byAgent[ag].length + ")"));
      lane.appendChild(head);
      byAgent[ag].forEach(function(entry) {
        lane.appendChild(makeJobCard(entry.target, entry.job, nowTs));
      });
      box.appendChild(lane);
    });
  }

  function renderRecent(targets, nowTs) {
    const box = document.getElementById("recentContainer");
    box.textContent = "";
    const items = [];
    Object.keys(targets).forEach(function(tname) {
      const snap = targets[tname];
      if (!snap || snap.error) return;
      (snap.recent || []).forEach(function(j) {
        items.push({ target: tname, job: j });
      });
    });
    items.sort(function(a, b) {
      return (b.job.finished_at || 0) - (a.job.finished_at || 0);
    });
    if (items.length === 0) {
      box.appendChild(el("div", "empty", "No completed jobs yet."));
      return;
    }
    items.slice(0, 12).forEach(function(entry) {
      box.appendChild(makeJobCard(entry.target, entry.job, nowTs));
    });
  }

  function renderEvents(targets) {
    const box = document.getElementById("eventsContainer");
    box.textContent = "";
    const all = [];
    Object.keys(targets).forEach(function(tname) {
      const snap = targets[tname];
      if (!snap || snap.error) return;
      (snap.events || []).forEach(function(e) {
        all.push({ target: tname, ev: e });
      });
    });
    all.sort(function(a, b) { return (b.ev.ts || 0) - (a.ev.ts || 0); });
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

  function fetchSelectedLog(force) {
    if (!selectedJob) return;
    const now = Date.now();
    if (!force && now - lastLogFetch < 1500) return;
    lastLogFetch = now;
    const url = "/api/logs?target=" + encodeURIComponent(selectedJob.target) +
      "&job_id=" + encodeURIComponent(selectedJob.job_id);
    fetch(url).then(function(r) { return r.json(); }).then(function(data) {
      const panel = document.getElementById("logPanel");
      panel.style.display = "block";
      document.getElementById("logTitle").textContent =
        "Log Tail · @" + selectedJob.target + " #" + selectedJob.job_id.slice(0, 8);
      document.getElementById("logState").textContent = data.state || "";
      document.getElementById("logContent").textContent = data.chunk || "(no output yet)";
    }).catch(function() {});
  }

  function renderAll(payload) {
    if (!payload) return;
    window.__lastPayload = payload;
    const nowTs = payload.ts || (Date.now() / 1000);
    const targets = payload.targets || {};
    renderTargets(targets);
    renderLanes(targets, nowTs);
    renderRecent(targets, nowTs);
    renderEvents(targets);
    if (selectedJob) fetchSelectedLog(false);
  }

  const es = new EventSource("/api/events");
  es.onopen = function() {
    document.getElementById("liveDot").className = "dot";
    document.getElementById("liveText").textContent = "Live (1Hz SSE)";
  };
  es.onmessage = function(ev) {
    try {
      renderAll(JSON.parse(ev.data));
    } catch (_) {}
  };
  es.onerror = function() {
    document.getElementById("liveDot").className = "dot offline";
    document.getElementById("liveText").textContent = "Reconnecting...";
  };
})();
</script>
</body>
</html>
"""
