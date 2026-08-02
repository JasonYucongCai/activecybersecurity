#!/usr/bin/env python3
"""ActiveCyberDefense Live v0.2 — Unified Dashboard with Agentic Chat"""

from __future__ import annotations

import http.server, json, os, platform, socket, sys, threading, time, webbrowser
from datetime import datetime
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

# ── Decentralized database service (own process) ────────────
try:
    from database.client import ensure_server as _db_ensure
except Exception:
    _db_ensure = None

from ui.tiers import (
    standard_once, standard_monitor, standard_stop,
    agentic_once, agentic_monitor, agentic_stop,
    advanced_once, advanced_monitor, advanced_stop,
    load_env, get_monitor_status,
)
from database import get_full_state, get_system_state, clear_all, STATUS_FILE, upsert_finding, get_findings, save_monitor_status

# ── Streaming agent jobs (live activity in the chat) ─────────
try:
    from ui import agent_stream
except Exception:
    agent_stream = None
_defense_job = {"job": None}   # one active defense-agent job at a time

# ── IPP tier operation tools + dataset sub-tool ──────────────
try:
    import agentic_check.tier_tools  # noqa: F401 — registers tier/db tools
except Exception:
    pass

# ── ActiveCyberOffense portal (127.0.0.2:8766) ───────────────
try:
    from cyberoffensetools.server import create_server as _aco_create_server
    _ACO_PORT = 8766
except Exception:
    _aco_create_server = None

TIERS = {
    "standard": {"id":"s","name":"Standard","emoji":"🛡️","once":standard_once,"mon":standard_monitor,"stop":standard_stop},
    "agentic":  {"id":"a","name":"Agentic","emoji":"🤖","once":agentic_once,"mon":agentic_monitor,"stop":agentic_stop},
    "advanced": {"id":"x","name":"Advanced","emoji":"🚀","once":advanced_once,"mon":advanced_monitor,"stop":advanced_stop},
}

_state: Dict[str, Any] = {"cfg": {}, "results": {}}
_lock = threading.Lock()

HTML = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ActiveCyberDefense Live</title>
<style>
:root{--bg:#0d1117;--fg:#c9d1d9;--card:#161b22;--border:#30363d;--blue:#58a6ff;--orange:#f0883e;--green:#3fb950;--red:#f85149;--yellow:#d29922}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--fg);min-height:100vh}

/* ── Row 1: System Header ── */
.r1{background:var(--card);border-bottom:1px solid var(--border);padding:6px 16px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:4px}
.r1 h1{color:var(--blue);font-size:15px;white-space:nowrap}
.sys-mets{display:flex;gap:8px;flex-wrap:wrap;align-items:center;font-size:10px;color:#8b949e}
.sys-mets .v{color:var(--fg);font-weight:600}
.dot{width:6px;height:6px;border-radius:50%;display:inline-block;margin-right:2px}
.dg{background:var(--green)}.dy{background:var(--yellow)}.dr{background:var(--red)}.dx{background:#484f58}

/* ── Row 2: Risk + DB Bar ── */
.r2{background:var(--bg);border-bottom:1px solid var(--border);padding:4px 16px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;font-size:10px}
.risk-badge{padding:2px 10px;border-radius:8px;font-weight:600;color:#fff;font-size:10px}
.db-info{display:flex;gap:8px;align-items:center;color:#8b949e}
.db-info .db{background:var(--card);padding:2px 7px;border-radius:6px;border:1px solid var(--border)}
.l1{color:var(--yellow)}.l2{color:var(--orange)}.l3{color:var(--red)}.fp{color:var(--green)}

/* ── Row 3: Action Cards ── */
.r3{display:flex;gap:8px;padding:8px 16px;background:var(--card);border-bottom:1px solid var(--border)}
.tcard{flex:1;background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:8px;text-align:center}
.tcard .tn{font-size:12px;font-weight:700;color:var(--blue);margin-bottom:4px}
.tcard .td{font-size:9px;color:#8b949e;margin-bottom:4px}
.btn{padding:4px 10px;border-radius:4px;cursor:pointer;font-size:10px;font-weight:500;border:1px solid var(--border);transition:all .15s;text-decoration:none;display:inline-block;margin:2px}
.btn-go{background:#0d4429;color:var(--green);border-color:var(--green)}.btn-go:hover{background:#115533}
.btn-mon{background:#3d2a00;color:var(--orange);border-color:var(--orange)}.btn-mon.on{background:#3d1f1f;color:var(--red);border-color:var(--red)}
.mon-st{font-size:9px;color:#8b949e;margin-top:2px}
.live-dot{animation:pulse 2s infinite;color:var(--green)}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.6}}

/* ── Row 4: Agentic Chat Panel ── */
.r4{background:var(--bg);border-bottom:1px solid var(--border);padding:6px 16px}
.chat-hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:4px}
.chat-hdr span{color:var(--orange);font-size:11px;font-weight:600;cursor:pointer}
.chat-box{background:var(--card);border:1px solid var(--border);border-radius:6px;max-height:200px;overflow-y:auto;padding:6px;margin-bottom:4px;font-size:10px}
.chat-msg{margin:3px 0;padding:4px 8px;border-radius:4px;max-width:90%}
.chat-user{background:#0d4429;color:var(--fg);margin-left:auto;text-align:right}
.chat-bot{background:var(--bg);color:var(--fg);border:1px solid var(--border)}
.chat-input-row{display:flex;gap:4px}
.chat-input{flex:1;background:var(--card);border:1px solid var(--border);border-radius:4px;color:var(--fg);padding:4px 8px;font-size:10px;font-family:inherit}
.chat-input:focus{outline:none;border-color:var(--blue)}

/* ── Agent live-activity stream (one foldable process container) ── */
.agent-process{background:var(--card);border:1px solid var(--border);border-radius:6px;margin:4px 0;overflow:hidden}
.agent-process>summary{cursor:pointer;padding:5px 8px;color:var(--blue);font-weight:600;font-size:10px;list-style:none;user-select:none;background:rgba(56,139,253,.08)}
.agent-process>summary::before{content:"▸ ";color:#8b949e}
.agent-process[open]>summary::before{content:"▾ "}
.agent-process>summary .proc-state{color:#8b949e;font-weight:400;margin-left:6px}
.agent-process-body{padding:4px 8px 8px}
.agent-spinner{color:var(--yellow);font-style:italic;margin:2px 0;font-size:10px}
.agent-think{background:rgba(177,99,252,.06);border-left:2px solid #b163fc;border-radius:3px;margin:3px 0;overflow:hidden}
.agent-think summary{cursor:pointer;padding:3px 8px;color:#c9a4f7;font-weight:600;font-size:9px;list-style:none;user-select:none}
.agent-think summary::before{content:"▸ ";color:#8b949e}
.agent-think[open] summary::before{content:"▾ "}
.agent-think-body{white-space:pre-wrap;word-break:break-word;color:#b8a3cf;font-family:Consolas,monospace;font-size:9px;padding:2px 8px 6px;max-height:240px;overflow:auto}
.agent-msg{white-space:pre-wrap;word-break:break-word;color:var(--fg);margin:3px 0;font-size:10px}
.agent-tool{background:var(--bg);border:1px solid var(--border);border-radius:4px;margin:3px 0;overflow:hidden}
.agent-tool summary{cursor:pointer;padding:4px 8px;color:var(--blue);font-weight:600;list-style:none;user-select:none}
.agent-tool summary::before{content:"▸ ";color:#8b949e}
.agent-tool[open] summary::before{content:"▾ "}
.agent-tool summary .agent-args{color:#8b949e;font-weight:400;font-family:Consolas,monospace;font-size:9px;margin-left:4px;word-break:break-all}
.agent-tool pre.agent-out{margin:0;padding:4px 8px;border-top:1px solid #21262d;white-space:pre-wrap;word-break:break-word;color:var(--fg);font-family:Consolas,monospace;font-size:9px;max-height:220px;overflow:auto}
.agent-tool .agent-ok{color:var(--green);font-size:9px;margin-left:6px}
.agent-tool .agent-err{color:var(--red);font-size:9px;margin-left:6px}
.chat-stream{min-height:14px}

/* ── Markdown rendering in agent chat replies ── */
.chat-msg.chat-bot{white-space:normal}
.chat-msg .md-table{border-collapse:collapse;margin:4px 0;width:100%;font-size:10px}
.chat-msg .md-table th,.chat-msg .md-table td{border:1px solid var(--border);padding:2px 6px;text-align:left}
.chat-msg .md-table th{background:rgba(56,139,253,.12);font-weight:600}
.chat-msg h1,.chat-msg h2,.chat-msg h3,.chat-msg h4,.chat-msg h5,.chat-msg h6{margin:6px 0 3px;line-height:1.3}
.chat-msg h1{font-size:14px}.chat-msg h2{font-size:13px}.chat-msg h3{font-size:12px}
.chat-msg h4,.chat-msg h5,.chat-msg h6{font-size:11px}
.chat-msg .md-code{display:block;background:#0d1117;border:1px solid var(--border);border-radius:4px;padding:6px 8px;margin:4px 0;overflow-x:auto;font-family:Consolas,monospace;font-size:9px;white-space:pre-wrap}
.chat-msg .md-inline{background:#21262d;border-radius:3px;padding:0 4px;font-family:Consolas,monospace;font-size:9px}
.chat-msg ul,.chat-msg ol{margin:3px 0 3px 16px;padding:0}
.chat-msg li{margin:1px 0}
.chat-msg hr{border:none;border-top:1px solid var(--border);margin:6px 0}
.chat-msg a{color:var(--blue);text-decoration:underline}

/* ── Row 5: Unified Findings Table ── */
.r5{padding:8px 16px;background:var(--bg);border-bottom:1px solid var(--border)}
.uf-hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px}
.uf-hdr span{color:var(--orange);font-size:12px;font-weight:600}
.unified-table{width:100%;border-collapse:collapse;font-size:9px}
.unified-table th{background:var(--card);color:#8b949e;text-align:left;padding:3px 5px;border-bottom:2px solid var(--border);position:sticky;top:0}
.unified-table td{padding:3px 5px;border-bottom:1px solid #21262d;word-break:break-all}
.unified-table .col-s{width:40px;text-align:center}.col-a{width:40px;text-align:center}.col-x{width:40px;text-align:center}
.flag-S{background:#3d2a00;color:var(--yellow);padding:1px 4px;border-radius:3px;font-size:8px;font-weight:600}
.flag-A-ok{background:#0d4429;color:var(--green);padding:1px 4px;border-radius:3px;font-size:8px}
.flag-A-conf{background:#3d2a00;color:var(--orange);padding:1px 4px;border-radius:3px;font-size:8px}
.flag-X{background:#0d2a44;color:var(--blue);padding:1px 4px;border-radius:3px;font-size:8px}
.flag-X-crit{background:#3d1f1f;color:var(--red);padding:1px 4px;border-radius:3px;font-size:8px}

/* ── Row 6: Tabbed Detail Panels ── */
.r6{padding:0 16px 12px}
.rtabs{display:flex;gap:0;margin-top:6px;border-bottom:2px solid var(--border)}
.rtab{padding:6px 16px;background:var(--bg);border:1px solid var(--border);border-bottom:none;border-radius:5px 5px 0 0;color:#8b949e;cursor:pointer;font-size:11px;font-weight:600;transition:all .15s}
.rtab:hover{color:var(--fg)}
.rtab.on{background:var(--card);color:var(--blue);border-color:var(--border);border-bottom:2px solid var(--card);margin-bottom:-2px;z-index:1;position:relative}
.rpanel{display:none;background:var(--card);border:1px solid var(--border);border-top:none;border-radius:0 0 6px 6px;padding:12px}
.rpanel.on{display:block}
.sec{margin-bottom:12px}
.stitle{color:var(--orange);font-size:11px;margin-bottom:6px;padding-bottom:4px;border-bottom:1px solid var(--border)}

.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:4px;margin-bottom:6px}
.met{background:var(--bg);border:1px solid var(--border);border-radius:4px;padding:6px}
.met .ml{color:#8b949e;font-size:8px;text-transform:uppercase}
.met .mv{font-size:14px;font-weight:600;margin:1px 0}
.met .ms{font-size:9px;color:#8b949e}
table{width:100%;border-collapse:collapse;font-size:9px;margin-top:3px}
th{background:var(--bg);color:#8b949e;text-align:left;padding:2px 5px;border-bottom:2px solid var(--border)}
td{padding:2px 5px;border-bottom:1px solid #21262d;word-break:break-all}
.fg{color:var(--orange)}

.loading{color:var(--yellow);font-size:10px}
.empty{color:#8b949e;font-size:10px;font-style:italic;padding:3px 0}

/* ── Top-Level Mode Tabs: Defense ↔ Offense ── */
.modebar{display:flex;gap:4px;background:var(--card);border-bottom:1px solid var(--border);padding:6px 16px;align-items:center}
.mode-tab{padding:6px 18px;border-radius:6px;cursor:pointer;font-size:12px;font-weight:600;border:1px solid var(--border);background:var(--bg);color:#8b949e;transition:all .15s}
.mode-tab:hover{color:var(--fg)}
.mode-tab.on-def{background:var(--card);color:var(--blue);border-color:var(--blue)}
.mode-tab.on-off{background:var(--card);color:var(--red);border-color:var(--red)}
.mode-sub{margin-left:auto;font-size:9px;color:#8b949e}
.view{display:none}
.view.on{display:block}
.aco-iframe{width:100%;height:calc(100vh - 96px);border:0;background:var(--bg)}

footer{text-align:center;padding:8px;color:#8b949e;font-size:8px}
</style></head><body>

<!-- MODE TABS -->
<div class="modebar">
  <span class="mode-tab on-def" id="tab-defense" onclick="switchMode('defense')">🛡️ activecyberdefense</span>
  <span class="mode-tab" id="tab-offense" onclick="switchMode('offense')">⚔️ activecyberoffense</span>
  <span class="mode-sub" id="aco-status">offense portal: offline</span>
</div>

<!-- VIEW: DEFENSE -->
<div class="view on" id="view-defense">

<!-- ROW 1: System Header -->
<div class="r1">
  <h1>🛡️ ActiveCyberDefense</h1>
  <div class="sys-mets" id="sysm"><span class="loading">Loading...</span></div>
  <span style="font-size:9px;color:#8b949e" id="clock">--</span>
</div>

<!-- ROW 2: Risk + DB Bar -->
<div class="r2">
  <span style="display:flex;gap:8px;align-items:center">
    <span>Status:</span>
    <span id="risk-badge" class="risk-badge" style="background:#484f58">NO DATA</span>
    <span id="flags-total" style="color:#8b949e">—</span>
  </span>
  <span class="db-info" id="db-bar"><span class="loading">Loading DB...</span></span>
  <button class="btn" style="background:var(--card);color:var(--red);border-color:var(--red);font-size:9px" onclick="clearDB()">🗑️ Clear</button>
</div>

<!-- ROW 3: Action Cards -->
<div class="r3">
  <div class="tcard">
    <div class="tn">🛡️ Standard</div><div class="td">5-layer hygiene</div>
    <button class="btn btn-go" onclick="runOnce('standard')">🔬 One-Time</button>
    <button class="btn btn-mon" id="mon-standard" onclick="toggleMon('standard')">▶ Monitor</button>
    <div class="mon-st" id="mon-st-standard"></div>
  </div>
  <div class="tcard">
    <div class="tn">🤖 Agentic</div><div class="td">7-layer + LLM review</div>
    <button class="btn btn-go" onclick="runOnce('agentic')">🔬 One-Time</button>
    <button class="btn btn-mon" id="mon-agentic" onclick="toggleMon('agentic')">▶ Monitor</button>
    <div class="mon-st" id="mon-st-agentic"></div>
  </div>
  <div class="tcard">
    <div class="tn">🚀 Advanced</div><div class="td">8 forensic modules</div>
    <button class="btn btn-go" onclick="runOnce('advanced')">🔬 One-Time</button>
    <button class="btn btn-mon" id="mon-advanced" onclick="toggleMon('advanced')">▶ Monitor</button>
    <div class="mon-st" id="mon-st-advanced"></div>
  </div>
</div>

<!-- ROW 4: Agentic Chat Panel -->
<div class="r4">
  <div class="chat-hdr">
    <span onclick="toggleChat()">🤖 Agentic Chat — Review Findings</span>
    <span style="font-size:9px;color:#8b949e" id="chat-badge"></span>
  </div>
  <div id="chat-body">
    <div class="chat-box" id="chat-box">
      <div class="chat-msg chat-bot">🤖 Hello! I am the ActiveCyberDefense agent. I can review your flagged findings using the DeepSeek LLM. Try: "review all findings" or "show top 5 suspicious" or "what is pid 1234?"</div>
    </div>
    <div class="chat-input-row">
      <input class="chat-input" id="chat-input" placeholder="Type a command... (e.g. review all findings)" onkeydown="if(event.key==='Enter')sendChat()">
      <button class="btn btn-go" onclick="sendChat()" style="font-size:10px">Send</button>
    </div>
  </div>
</div>

<!-- ROW 5: Unified Findings Table -->
<div class="r5">
  <div class="uf-hdr">
    <span>📊 Unified Cross-Tier Findings</span>
    <span style="font-size:9px;color:#8b949e">🛡️ Standard → 🤖 Agentic → 🚀 Advanced</span>
  </div>
  <div style="max-height:300px;overflow-y:auto">
    <table class="unified-table" id="unified-table">
      <thead><tr><th>Category</th><th>Detail</th><th class="col-s">🛡️ S</th><th class="col-a">🤖 A</th><th class="col-x">🚀 X</th><th>Notes</th></tr></thead>
      <tbody><tr><td colspan="6" class="empty">No findings yet — run Standard Check first.</td></tr></tbody>
    </table>
  </div>
</div>

<!-- ROW 6: Tabbed Detail Panels -->
<div class="r6">
  <div class="rtabs">
    <div class="rtab on" onclick="switchTab('standard')">🛡️ Standard Details</div>
    <div class="rtab" onclick="switchTab('agentic')">🤖 Agentic Details</div>
    <div class="rtab" onclick="switchTab('advanced')">🚀 Advanced Details</div>
  </div>

  <div class="rpanel on" id="panel-standard">
    <div class="sec"><div class="stitle">One-Time Results</div>
      <div id="s-once" class="metrics"><div class="met"><div class="ml">Status</div><div class="mv" style="font-size:11px">Not run</div></div></div>
      <div id="s-tbl"><div class="empty">Click Standard One-Time above.</div></div>
    </div>
    <div class="sec"><div class="stitle">Live Monitor</div>
      <div id="s-mon-mets" class="metrics"><div class="met"><div class="ml">Status</div><div class="mv" style="font-size:11px">Not monitoring</div></div></div>
    </div>
  </div>

  <div class="rpanel" id="panel-agentic">
    <div class="sec"><div class="stitle">One-Time Results</div>
      <div id="a-once" class="metrics"><div class="met"><div class="ml">Status</div><div class="mv" style="font-size:11px">Not run</div></div></div>
      <div id="a-tbl"><div class="empty">Click Agentic One-Time above.</div></div>
    </div>
    <div class="sec"><div class="stitle">Live Monitor</div>
      <div id="a-mon-mets" class="metrics"><div class="met"><div class="ml">Status</div><div class="mv" style="font-size:11px">Not monitoring</div></div></div>
    </div>
  </div>

  <div class="rpanel" id="panel-advanced">
    <div class="sec"><div class="stitle">One-Time Results</div>
      <div id="x-once" class="metrics"><div class="met"><div class="ml">Status</div><div class="mv" style="font-size:11px">Not run</div></div></div>
      <div id="x-tbl"><div class="empty">Click Advanced One-Time above.</div></div>
    </div>
    <div class="sec"><div class="stitle">Live Monitor</div>
      <div id="x-mon-mets" class="metrics"><div class="met"><div class="ml">Status</div><div class="mv" style="font-size:11px">Not monitoring</div></div></div>
    </div>
  </div>
</div>

 <footer>ActiveCyberDefense v0.2 | <span id="ftime">--</span></footer>
</div><!-- /view-defense -->

<!-- VIEW: OFFENSE (portal to 127.0.0.2:8766) -->
<div class="view" id="view-offense">
  <iframe class="aco-iframe" id="aco-frame" src="http://127.0.0.2:8766" title="ActiveCyberOffense"></iframe>
</div>

<script>
let mon={standard:false,agentic:false,advanced:false};
let lr={standard:null,agentic:null,advanced:null};
let pr={standard:'s',agentic:'a',advanced:'x'};
function e(s){return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}

// ── Tabs ──
function switchTab(t){document.querySelectorAll('.rtab').forEach(x=>x.classList.remove('on'));document.querySelectorAll('.rpanel').forEach(x=>x.classList.remove('on'));document.querySelector('.rtab[onclick*="'+t+'"]').classList.add('on');document.getElementById('panel-'+t).classList.add('on');}

// ── Mode: Defense ↔ Offense ──
// NOTE: the offense iframe is NOT reloaded on tab switch — it stays alive
// in the DOM (just hidden), so the portal's chat history persists.
function switchMode(m){
  document.getElementById('tab-defense').classList.toggle('on-def',m==='defense');
  document.getElementById('tab-defense').classList.toggle('on-off',m!=='defense');
  document.getElementById('tab-offense').classList.toggle('on-off',m==='offense');
  document.getElementById('tab-offense').classList.toggle('on-def',m!=='offense');
  document.getElementById('view-defense').classList.toggle('on',m==='defense');
  document.getElementById('view-offense').classList.toggle('on',m==='offense');
}
function pollAco(){
  fetch('http://127.0.0.2:8766/api/health').then(r=>r.json()).then(d=>{
    document.getElementById('aco-status').textContent='⚔️ offense portal: online ('+d.portal+')';
  }).catch(()=>{
    document.getElementById('aco-status').textContent='offense portal: offline';
  });
}

// ── Chat Toggle ──
function toggleChat(){let b=document.getElementById('chat-body');b.style.display=b.style.display==='none'?'block':'none';}

// ── Shared header ──
function refreshHdr(){fetch('/api/system').then(r=>r.json()).then(s=>{if(!s.hostname)return;let h='';h+='<span><span class="dot dg"></span> <span class="v">'+e(s.hostname)+'</span></span>';h+='<span>CPU: <span class="v">'+(s.cpu_cores||'?')+'c</span></span>';let rp=s.ram_pct||0;h+='<span>RAM: <span class="v">'+(s.ram_gb||'?')+'GB</span> <span style="font-size:8px;color:'+(rp>85?'var(--red)':rp>60?'var(--yellow)':'var(--green)')+'">'+rp+'%</span></span>';h+='<span>Procs: <span class="v">'+(s.processes||'?')+'</span></span>';if(s.disks)for(let d of s.disks)h+='<span>'+d.device+': <span class="v">'+d.pct+'%</span></span>';h+='<span>Boot: <span class="v">'+(s.boot||'?')+'</span></span>';document.getElementById('sysm').innerHTML=h;}).catch(()=>{});}

// ── Risk + DB bar ──
function refreshBars(){fetch('/api/db').then(r=>r.json()).then(d=>{let s=d.stats||{};let b='';b+='<span class="db l1">L1: <b>'+(s.by_level['1']||0)+'</b></span>';b+='<span class="db l2">L2: <b>'+(s.by_level['2']||0)+'</b></span>';b+='<span class="db l3">L3: <b>'+(s.by_level['3']||0)+'</b></span>';let fp=(s.by_status||{})['false_positive']||0;if(fp>0)b+='<span class="db fp">✅ <b>'+fp+'</b> cleared</span>';document.getElementById('db-bar').innerHTML=b;renderUnified(d.findings||[]);}).catch(()=>{});}

// ── Unified Table ──
function renderUnified(findings){
  if(!findings||findings.length===0){document.getElementById('unified-table').querySelector('tbody').innerHTML='<tr><td colspan="6" class="empty">No findings — run Standard Check first.</td></tr>';return;}
  let rows='';
  for(let f of findings.slice(0,100)){
    let tr=f.tier_results||{};
    let std=tr.standard||{}; let agt=tr.agentic||{}; let adv=tr.advanced||{};
    let detail=std.detail||{};
    let cat=f.category||'?';
    let name=detail.name||detail.remote||detail.source||f.key||'?';
    
    // Standard column
    let sCol='—';
    if(std.flags&&std.flags.length>0) sCol='<span class="flag-S">FLAG</span>';
    
    // Agentic column
    let aCol='—';
    if(agt.status==='false_positive') aCol='<span class="flag-A-ok">✓ FP</span>';
    else if(agt.status==='confirmed') aCol='<span class="flag-A-conf">CONF</span>';
    
    // Advanced column
    let xCol='—';
    if(adv.status==='escalated') xCol='<span class="flag-X-crit">ESC</span>';
    else if(adv.status==='confirmed') xCol='<span class="flag-X">ANA</span>';
    
    // Notes
    let notes='';
    if(agt.detail&&agt.detail.reason) notes = (agt.detail.reason||'').substring(0,60);
    if(adv.detail&&adv.detail.pe_risk) notes += ' PE risk:'+(adv.detail.pe_risk||0).toFixed(1);
    
    rows += '<tr><td>'+e(cat)+'</td><td>'+e(String(name).substring(0,50))+'</td><td class="col-s">'+sCol+'</td><td class="col-a">'+aCol+'</td><td class="col-x">'+xCol+'</td><td style="font-size:8px;color:#8b949e">'+e(notes)+'</td></tr>';
  }
  document.getElementById('unified-table').querySelector('tbody').innerHTML=rows;
  
  // Risk badge
  let flags=0; for(let f of findings){if(f.tier_results&&f.tier_results.standard&&f.tier_results.standard.flags)flags++;}
  let b=document.getElementById('risk-badge');
  if(flags>10){b.textContent='HIGH RISK';b.style.background='var(--red)';}
  else if(flags>3){b.textContent='MEDIUM RISK';b.style.background='var(--yellow)';}
  else if(flags>0){b.textContent='LOW RISK';b.style.background='var(--green)';}
  document.getElementById('flags-total').textContent='Total flags: '+flags;
}

// ── One-time run ──
function runOnce(t){
  let p=pr[t];
  document.getElementById(p+'-once').innerHTML='<div class="met"><div class="ml">Running</div><div class="mv loading">Scanning...</div></div>';
  document.getElementById(p+'-tbl').innerHTML='<div class="loading">Running '+t+' check...</div>';
  fetch('/api/run?tier='+t+'&mode=once').then(r=>r.json()).then(d=>{
    if(d.error){document.getElementById(p+'-once').innerHTML='<div class="met"><div class="ml">Error</div><div class="mv" style="color:var(--red)">Failed</div></div>';return;}
    lr[t]=d; renderOnce(t,d); refreshHdr(); refreshBars();
  }).catch(e=>{document.getElementById(p+'-once').innerHTML='<div class="met"><div class="ml">Error</div><div class="mv" style="color:var(--red)">Failed</div></div>';});
}

function renderOnce(t,d){
  let p=pr[t]; let layers=d.layers||[], modules=d.modules||[], flags=d.total_flags||0, elapsed=d.elapsed||0;
  let sys=layers.length>0?layers[0]:{};
  let m='';
  if(sys.hostname)m+='<div class="met"><div class="ml">Host</div><div class="mv" style="font-size:11px">'+sys.hostname+'</div></div>';
  m+='<div class="met"><div class="ml">Flags</div><div class="mv" style="color:'+(flags>10?'var(--red)':flags>3?'var(--yellow)':'var(--green)')+'">'+flags+'</div><div class="ms">'+elapsed+'s</div></div>';
  if(sys.processes)m+='<div class="met"><div class="ml">Processes</div><div class="mv">'+sys.processes+'</div></div>';
  document.getElementById(p+'-once').innerHTML=m;

  let rows='';
  if(layers.length>0){rows+='<table><tr><th>Layer</th><th>Detail</th><th>Flag</th></tr>';
    for(let l of layers){if(l.disks)for(let d of l.disks)rows+='<tr><td>Disk '+d.device+'</td><td>'+d.total_gb+'GB</td><td>'+d.pct+'%</td></tr>';
    else if(l.details)for(let d of l.details.slice(0,5))rows+='<tr><td>'+e(d.name||d.status||'?')+'</td><td>'+e((d.cmd||d.remote||'').substring(0,50))+'</td><td class="fg">'+(d.flags||[]).join(', ')+'</td></tr>';
    else if(l.processes)for(let p of l.processes)rows+='<tr><td>'+p.name+'.exe</td><td>PID '+p.pid+'</td><td>'+(p.found?'OK':'MISSING')+'</td></tr>';
    else if(l.run_keys)for(let r of l.run_keys.slice(0,3))rows+='<tr><td>'+r.source+'</td><td>'+e(r.name)+'</td></tr>';
    else if(l.count!==undefined)rows+='<tr><td>'+l.name+'</td><td>'+l.count+' programs</td></tr>';
    else if(l.failed_logins_24h!==undefined){rows+='<tr><td>Failed Logins (24h)</td><td>'+l.failed_logins_24h+'</td></tr>';rows+='<tr><td>New Users (30d)</td><td>'+l.new_users_30d+'</td></tr>';}}
    rows+='</table>';}
  else if(modules.length>0){rows+='<table><tr><th>Module</th><th>Result</th><th>Status</th></tr>';
    for(let m of modules){let x='';if(m.anomalies!==undefined)x=m.anomalies+' anomalies';else if(m.techniques!==undefined)x=m.techniques+' techniques';else if(m.findings!==undefined)x=m.findings+' findings';else if(m.rules_loaded!==undefined)x=m.rules_loaded+' rules';else if(m.connected!==undefined)x=(m.connected?'Y':'N');else if(m.risk!==undefined)x='risk='+m.risk;else if(m.error)x=m.error.substring(0,30);
      let c=m.status==='ok'?'var(--green)':m.status==='skipped'?'var(--yellow)':'var(--red)';
      rows+='<tr><td>'+m.name+'</td><td>'+x+'</td><td style="color:'+c+'">'+m.status+'</td></tr>';}rows+='</table>';}
  document.getElementById(p+'-tbl').innerHTML=rows||'<div class="empty">No data.</div>';
}

// ── Monitor ──
function toggleMon(t){if(mon[t]){stopMon(t);}else{startMon(t);}}
function startMon(t){fetch('/api/run?tier='+t+'&mode=continuous').then(r=>r.json()).then(d=>{if(d.ok){mon[t]=true;updateMonBtn(t);}});}
function stopMon(t){fetch('/api/run?tier='+t+'&mode=stop').then(r=>r.json()).then(d=>{mon[t]=false;updateMonBtn(t);document.getElementById(pr[t]+'-mon-mets').innerHTML='<div class="met"><div class="ml">Status</div><div class="mv" style="font-size:11px">Stopped</div></div>';});}
function updateMonBtn(t){let b=document.getElementById('mon-'+t);if(mon[t]){b.textContent='⏹ Stop';b.classList.add('on');}else{b.textContent='▶ Monitor';b.classList.remove('on');}}

// ── Agentic Chat (streaming — shows agent activity as it happens) ──
const QUICK_CMDS=/^(clear|status|stats|count|help)\b/i;
function appendBot(box,html){box.innerHTML+=html;box.scrollTop=box.scrollHeight;}

// ── Lightweight markdown renderer (agent replies are markdown) ──
function md(src){
  if(!src)return '';
  let s=String(src);
  // escape HTML first
  s=s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  // fenced code blocks → protect
  var blocks=[];
  s=s.replace(/```(\w*)[ \t]*\n?([\s\S]*?)```/g,function(m,lang,code){
    blocks.push('<pre class="md-code"><code>'+code.replace(/\n$/,'')+'</code></pre>');
    return '\u0000B'+(blocks.length-1)+'\u0000';
  });
  // headings + hr
  s=s.replace(/^###### (.*)$/gm,'<h6>$1</h6>');
  s=s.replace(/^##### (.*)$/gm,'<h5>$1</h5>');
  s=s.replace(/^#### (.*)$/gm,'<h4>$1</h4>');
  s=s.replace(/^### (.*)$/gm,'<h3>$1</h3>');
  s=s.replace(/^## (.*)$/gm,'<h2>$1</h2>');
  s=s.replace(/^# (.*)$/gm,'<h1>$1</h1>');
  s=s.replace(/^[ \t]*(---+|\*\*\*+)[ \t]*$/gm,'<hr>');
  // inline code (after escapes so ` stays)
  s=s.replace(/`([^`]+)`/g,'<code class="md-inline">$1</code>');
  // bold+italic, bold, italic
  s=s.replace(/\*\*\*([^*]+)\*\*\*/g,'<b><i>$1</i></b>');
  s=s.replace(/\*\*([^*]+)\*\*/g,'<b>$1</b>');
  s=s.replace(/\*([^*]+)\*/g,'<i>$1</i>');
  // links
  s=s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g,'<a href="$2" target="_blank" rel="noopener">$1</a>');
  // line processing: tables, lists, block grouping
  var lines=s.split('\n'), out=[], inUl=false, inOl=false;
  var isSep=function(c){return /^:?-{2,}:?$/.test(c);};
  for(var i=0;i<lines.length;i++){
    var ln=lines[i];
    // table block: line starts with | and next lines also do
    if(/^\s*\|/.test(ln)){
      var tbl=[ln], j=i+1;
      while(j<lines.length && /^\s*\|/.test(lines[j])){tbl.push(lines[j]);j++;}
      // only a table if there's a separator row (|--|)
      var hasSep=tbl.some(function(r){return r.split('|').filter(Boolean).every(isSep);});
      if(hasSep){
        var h='<table class="md-table">';
        for(var k=0;k<tbl.length;k++){
          var cells=tbl[k].replace(/^\s*\|\s*/,'').replace(/\s*\|\s*$/,'').split('|').map(function(c){return c.trim();});
          if(k===1&&cells.every(isSep))continue; // skip separator
          h+='<tr>';
          cells.forEach(function(c){h+=(k===0?'<th>':'<td>')+c+(k===0?'</th>':'</td>');});
          h+='</tr>';
        }
        h+='</table>';
        out.push(h);
        i=j-1; // consume all table lines
        continue;
      }
    }
    var um=ln.match(/^[ \t]*[-*] (.*)$/);
    var om=ln.match(/^[ \t]*\d+[.)] (.*)$/);
    if(um){ if(!inUl){out.push('<ul>');inUl=true;} if(inOl){out.push('</ol>');inOl=false;} out.push('<li>'+um[1]+'</li>'); }
    else if(om){ if(!inOl){out.push('<ol>');inOl=true;} if(inUl){out.push('</ul>');inUl=false;} out.push('<li>'+om[1]+'</li>'); }
    else{ if(inUl){out.push('</ul>');inUl=false;} if(inOl){out.push('</ol>');inOl=false;} out.push(ln); }
  }
  if(inUl)out.push('</ul>');
  if(inOl)out.push('</ol>');
  s=out.join('\n');
  // restore code blocks
  s=s.replace(/\u0000B(\d+)\u0000/g,function(m,i){return blocks[+i]||'';});
  // newlines → <br>
  s=s.split('\n').map(function(ln){
    if(/^\s*(<pre|<table|<ul|<ol|<h[1-6]|<hr|<\/)/.test(ln))return ln;
    if(ln.trim()==='')return '<br>';
    return ln;
  }).join('\n');
  s=s.replace(/([^\n])\n(?![<\n])/g,'$1<br>');
  return s;
}
function renderBot(box,el,mdtext){
  // renders markdown into a chat-bot bubble (safe: md() escapes HTML first)
  el.innerHTML=md(mdtext);
  box.scrollTop=box.scrollHeight;
}

function sendChat(){
  let inp=document.getElementById('chat-input'); let msg=inp.value.trim(); if(!msg)return;
  let box=document.getElementById('chat-box');
  appendBot(box,'<div class="chat-msg chat-user">'+e(msg)+'</div>');
  inp.value=''; box.scrollTop=box.scrollHeight;

  // Quick local commands stay instant (no agent round-trip)
  if(QUICK_CMDS.test(msg)){
    fetch('/api/chat',{method:'POST',body:JSON.stringify({message:msg}),headers:{'Content-Type':'application/json'}})
      .then(r=>r.json()).then(d=>{
        let qb=document.createElement('div'); qb.className='chat-msg chat-bot';
        renderBot(box,qb,d.reply||'No response');
        box.appendChild(qb);
        if(d.db_updated)refreshBars();
      }).catch(err=>appendBot(box,'<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(err.message)+'</div>'));
    return;
  }

  // Streaming agent job — start it
  let badge=document.getElementById('chat-badge');
  fetch('/api/agent/start',{method:'POST',body:JSON.stringify({message:msg}),headers:{'Content-Type':'application/json'}})
    .then(r=>r.json()).then(d=>{
      if(!d.ok||!d.job_id){appendBot(box,'<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(d.error||'Failed to start agent')+'</div>');return;}
      let jobId=d.job_id, since=0, done=false, sawError=false, lastErr='', finalTxt='';

      // ── ONE foldable container wraps the ENTIRE agent process ──
      // (thinking · messages · tools — like ChatGPT/Copilot)
      let proc=document.createElement('details'); proc.className='agent-process'; proc.open=true;
      proc.innerHTML='<summary>⚙️ Agent process <span class="proc-state">working…</span></summary>';
      box.appendChild(proc);
      let body=document.createElement('div'); body.className='agent-process-body';
      proc.appendChild(body);
      let spin=document.createElement('div'); spin.className='agent-spinner';
      spin.textContent='⚙️ defense agent working…';
      body.appendChild(spin);
      let thinkEl=null, msgEl=null, toolCount=0;
      if(badge)badge.textContent='⏳ working…';
      box.scrollTop=box.scrollHeight;

      (async function poll(){
        let evd=null;
        while(!done){
          try{
            evd=await fetch('/api/agent/events?job_id='+encodeURIComponent(jobId)+'&since='+since).then(r=>r.json());
            if(!evd.ok){appendBot(box,'<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(evd.error||'poll failed')+'</div>');break;}
            since=evd.since;
            for(let ev of evd.events||[]){
              if(ev.type==='thinking'){
                // foldable thinking block
                if(!thinkEl){
                  thinkEl=document.createElement('details'); thinkEl.className='agent-think'; thinkEl.open=true;
                  thinkEl.innerHTML='<summary>💭 Thinking</summary><div class="agent-think-body"></div>';
                  body.appendChild(thinkEl);
                }
                thinkEl.querySelector('.agent-think-body').textContent+=(ev.content||'');
              }else if(ev.type==='text'){
                // interim message (preamble before tools)
                if(!msgEl){msgEl=document.createElement('div'); msgEl.className='agent-msg'; body.appendChild(msgEl);}
                msgEl.textContent+=(ev.content||'');
              }else if(ev.type==='tool_call'){
                toolCount++;
                let det=document.createElement('details'); det.className='agent-tool'; det.open=true;
                let argsTxt=ev.args||''; if(argsTxt.length>220)argsTxt=argsTxt.slice(0,220)+'…';
                det.innerHTML='<summary>⚙️ '+e(ev.tool||'?')+'<span class="agent-args">'+e(argsTxt)+'</span></summary><pre class="agent-out">…</pre>';
                body.appendChild(det);
              }else if(ev.type==='tool_result'){
                let pres=body.querySelectorAll('details.agent-tool pre');
                if(pres.length){
                  let pre=pres[pres.length-1];
                  pre.textContent=(ev.content||'');
                  let okish=!/"ok"\s*:\s*false|\[ERROR\]|\[DENIED\]|\[TIMEOUT\]/.test(pre.textContent.slice(0,400));
                  let tag=document.createElement('span');
                  tag.className=okish?'agent-ok':'agent-err';
                  tag.textContent=okish?'✓':'✗';
                  pre.closest('details').querySelector('summary').appendChild(tag);
                  pre.closest('details').open=false;   // fold after result
                }
              }else if(ev.type==='final'){
                finalTxt=ev.content||'';
              }else if(ev.type==='error'){
                sawError=true; lastErr=ev.error||'agent error';
                if(!msgEl){msgEl=document.createElement('div'); msgEl.className='agent-msg'; body.appendChild(msgEl);}
                msgEl.textContent+='\n❌ '+lastErr;
              }
              box.scrollTop=box.scrollHeight;
            }
            done=evd.done;
            if(!done)await new Promise(r=>setTimeout(r,400));
          }catch(err){done=true;appendBot(box,'<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(err.message)+'</div>');}
        }
        // finalize: fold the process container, then output the final answer
        // as a NORMAL chat message (outside the foldable process)
        if(spin)spin.remove();
        let ps=proc.querySelector('.proc-state');
        if(ps)ps.textContent=(sawError||(evd&&evd.error))?'✗ error · '+toolCount+' tools':'✓ done · '+toolCount+' tools';
        proc.open=false;   // the whole process folds away; expand to re-read
        if(!finalTxt && evd && evd.reply)finalTxt=evd.reply;
        if(!finalTxt && sawError)finalTxt='❌ '+lastErr;
        if(!finalTxt && evd && evd.error)finalTxt='❌ '+evd.error;
        if(finalTxt){
          let fb=document.createElement('div'); fb.className='chat-msg chat-bot';
          renderBot(box,fb,finalTxt);   // markdown → styled HTML
          box.appendChild(fb);
        }
        if(badge)badge.textContent=(sawError||(evd&&evd.error))?'✗ error':'✓ done';
        refreshBars();
      })();
    })
    .catch(err=>appendBot(box,'<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(err.message)+'</div>'));
}

function clearDB(){if(!confirm('Clear all findings?'))return;fetch('/api/clear').then(r=>r.json()).then(()=>{refreshBars();refreshHdr();});}

// ── Polling ──
function pollMon(){fetch('/api/status').then(r=>r.json()).then(s=>{for(let t of['standard','agentic','advanced']){let p=pr[t],st=s[t]||{},mode=st.mode||'idle',rl=st.last_results;if(mode==='continuous'){mon[t]=true;updateMonBtn(t);}else{mon[t]=false;updateMonBtn(t);}let sd=document.getElementById('mon-st-'+t);if(mode==='continuous'&&rl){sd.innerHTML='<span class="live-dot">● LIVE</span> #'+(rl.cycle||0)+' | '+(rl.flags||0)+' flags';document.getElementById(p+'-mon-mets').innerHTML='<div class="met"><div class="ml">Cycle</div><div class="mv">#'+(rl.cycle||0)+'</div><div class="ms">'+(rl.elapsed||'?')+'s</div></div><div class="met"><div class="ml">Flags</div><div class="mv">'+(rl.flags||0)+'</div></div>';}else{sd.innerHTML='';document.getElementById(p+'-mon-mets').innerHTML='<div class="met"><div class="ml">Status</div><div class="mv" style="font-size:11px">Not monitoring</div></div>';}}})}

// ── Init ──
fetch('/api/results').then(r=>r.json()).then(d=>{for(let t of['standard','agentic','advanced']){if(d[t]){lr[t]=d[t];renderOnce(t,d[t]);}}}).catch(()=>{});
refreshHdr();refreshBars();
setInterval(()=>{let n=new Date();document.getElementById('clock').textContent=n.toLocaleString();document.getElementById('ftime').textContent=n.toLocaleString();},1000);
setInterval(pollMon,3000);setInterval(refreshHdr,10000);setInterval(refreshBars,5000);
setInterval(pollAco,5000);
pollMon();pollAco();
</script></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,f,*a):pass
    def _j(self,d,s=200):self.send_response(s);self.send_header("Content-type","application/json");self.send_header("Access-Control-Allow-Origin","*");self.end_headers();self.wfile.write(json.dumps(d,default=str).encode())
    def _h(self,h):self.send_response(200);self.send_header("Content-type","text/html; charset=utf-8");self.end_headers();self.wfile.write(h.encode())

    def do_POST(self):
        if self.path=="/api/chat":
            length=int(self.headers.get("Content-Length",0))
            body=json.loads(self.rfile.read(length)) if length>0 else {}
            msg=body.get("message","").strip()
            reply=_handle_chat(msg)
            self._j(reply)
            return
        if self.path=="/api/agent/start":
            length=int(self.headers.get("Content-Length",0))
            body=json.loads(self.rfile.read(length)) if length>0 else {}
            msg=body.get("message","").strip()
            if not msg:
                self._j({"ok":False,"error":"Empty message."},400);return
            # one active defense-agent job at a time (shared engine memory)
            if _defense_job.get("job") is not None and not _defense_job["job"].done:
                self._j({"ok":False,"error":"Agent busy — wait for the previous task."},409);return
            try:
                factory=agent_stream.defense_chat_factory(msg)
            except Exception as e:
                self._j({"ok":False,"error":f"Cannot start defense agent: {e}"},500);return
            job=agent_stream.start(factory)
            _defense_job["job"]=job
            self._j({"ok":True,"job_id":job.job_id})
            return
        self.send_response(405);self.end_headers()

    def do_GET(self):
        global _state
        p=self.path.split("?")[0]
        if p=="/api/agent/events":
            qs=parse_qs(self.path.split("?")[1] if "?" in self.path else "")
            jid=qs.get("job_id",[""])[0]
            try:since=int(qs.get("since",["0"])[0] or 0)
            except ValueError:since=0
            job=agent_stream.get(jid)
            if job is None:
                self._j({"ok":False,"error":"Unknown job"},404);return
            snap=job.snapshot(since)
            snap["ok"]=True
            self._j(snap)
            return
        if p=="/api/run":
            qs=parse_qs(self.path.split("?")[1] if "?" in self.path else "")
            tier=qs.get("tier",[""])[0];mode=qs.get("mode",[""])[0];info=TIERS.get(tier)
            if not info:self._j({"error":f"Unknown: {tier}"},400);return
            if mode=="once":
                try:r=info["once"]();[_state["results"].__setitem__(tier,r) for _ in[0]if _lock];self._j(r)
                except Exception as e:self._j({"error":str(e)},500)
            elif mode=="continuous":info["mon"](30);self._j({"ok":True,"tier":tier})
            elif mode=="stop":info["stop"]();self._j({"ok":True,"tier":tier})
            else:self._j({"error":f"Bad: {mode}"},400)
            return
        if p=="/api/status":self._j(get_monitor_status());return
        if p=="/api/results":self._j(dict(_state.get("results",{})));return
        if p=="/api/db":self._j(get_full_state());return
        if p=="/api/system":self._j(get_system_state());return
        if p=="/api/clear":clear_all();self._j({"ok":True});return
        self._h(HTML)


def _handle_chat(msg: str) -> dict:
    """Process agentic chat commands against the findings database."""
    msg_lower = msg.lower()
    db_updated = False
    reply = ""

    try:
        import sys; sys.path.insert(0, str(PROJECT_ROOT / "agentic_check"))
        from LLMs.api import DeepSeekProvider
        provider = DeepSeekProvider()
    except Exception:
        provider = None

    # Command: review all findings
    if "review" in msg_lower and ("all" in msg_lower or "finding" in msg_lower):
        findings = get_findings(status="unreviewed")
        if not findings:
            findings = get_findings()
        if not findings:
            return {"reply": "No findings in the database. Run Standard Check first.", "db_updated": False}
        
        count = len(findings[:20])
        if provider:
            # Build review prompt
            items = []
            for f in findings[:20]:
                detail = f.get("tier_results", {}).get("standard", {}).get("detail", {})
                items.append({"cat": f["category"], "name": detail.get("name", f["key"]), "flags": f.get("tier_results",{}).get("standard",{}).get("flags",[])})
            
            prompt = f"""Review these {len(items)} flagged findings from a Windows 10 endpoint scan. For each, determine if false_positive or confirmed. Respond ONLY with a JSON array of {{"index":0,"status":"false_positive"|"confirmed","severity":"low"|"medium"|"high","reason":"brief"}}. Findings: {json.dumps(items,default=str)}"""
            try:
                result = provider.create_completion(messages=[{"role":"user","content":prompt}], temperature=0.2, max_tokens=2048)
                text = result.choices[0].message.content if hasattr(result,'choices') else ""
                import re; match = re.search(r'\[.*\]', text, re.DOTALL)
                reviews = json.loads(match.group(0)) if match else []
            except Exception:
                reviews = []
            
            for review in reviews:
                idx = review.get("index", 0)
                if idx < len(findings[:20]):
                    f = findings[idx]
                    upsert_finding("agentic", f["category"], f["key"], flag_level=2, status=review.get("status","confirmed"), severity=review.get("severity","medium"), detail={"llm_chat_reviewed":True,"reason":review.get("reason","")})
            db_updated = True
            reply = f"✅ Reviewed {len(reviews)} findings via DeepSeek LLM. Verdicts applied to database."
        else:
            reply = f"📋 {count} findings in database. DeepSeek API not configured — cannot review."

    # Command: top / show suspicious
    elif "top" in msg_lower or "suspicious" in msg_lower or "show" in msg_lower:
        findings = get_findings()
        if not findings:
            return {"reply": "No findings in database. Run Standard Check first.", "db_updated": False}
        lines = []
        for f in findings[:10]:
            detail = f.get("tier_results",{}).get("standard",{}).get("detail",{})
            name = detail.get("name", detail.get("remote", f.get("key","?")))
            st = f.get("status","?")
            sev = f.get("severity","?")
            lines.append(f"• [{sev}] {st}: {str(name)[:60]}")
        reply = "Top findings:\n" + "\n".join(lines)

    # Command: status / stats
    elif "stat" in msg_lower or "status" in msg_lower or "count" in msg_lower:
        s = get_full_state().get("stats", {})
        reply = f"📊 Database: {s.get('total',0)} findings | L1:{s.get('by_level',{}).get('1',0)} L2:{s.get('by_level',{}).get('2',0)} L3:{s.get('by_level',{}).get('3',0)} | FP:{s.get('by_status',{}).get('false_positive',0)} Confirmed:{s.get('by_status',{}).get('confirmed',0)}"

    # Command: clear
    elif "clear" in msg_lower:
        clear_all()
        db_updated = True
        reply = "🗑️ Database cleared."

    # Default: help
    else:
        reply = "🤖 Available commands:\n• 'review all findings' — LLM reviews every flagged item\n• 'show top suspicious' — list top findings\n• 'status' — database statistics\n• 'clear' — reset database\n\nI use the DeepSeek V4 LLM to analyze processes, network connections, and persistence entries."

    return {"reply": reply, "db_updated": db_updated}


def main():
    import argparse;ap=argparse.ArgumentParser();ap.add_argument("--port",type=int,default=8765);ap.add_argument("--no-browser",action="store_true");args=ap.parse_args()
    global _state;_state["cfg"]=load_env();_state["results"]={}
    STATUS_FILE.parent.mkdir(parents=True,exist_ok=True)
    STATUS_FILE.write_text('{"standard":{"mode":"idle"},"agentic":{"mode":"idle"},"advanced":{"mode":"idle"}}')
    ds=bool(_state["cfg"].get("DEEPSEEK_API_KEY"))

    # ── Ensure the decentralized database service is running ──
    db_on = False
    if _db_ensure is not None:
        try:
            db_on = _db_ensure()
        except Exception:
            db_on = False

    # ── Reset DB monitor_status to idle (stale "continuous" from a previous
    #    server run must not leave the Monitor buttons stuck on "Stop"). ──
    if db_on:
        for _tier in ("standard", "agentic", "advanced"):
            try:
                save_monitor_status(_tier, "idle", None)
            except Exception:
                pass

    # ── Start ActiveCyberOffense portal on 127.0.0.2:8766 ──
    if _aco_create_server is not None:
        try:
            _aco = _aco_create_server("127.0.0.2", _ACO_PORT)
            threading.Thread(target=_aco.serve_forever, daemon=True).start()
            aco_on = True
        except Exception:
            aco_on = False
    else:
        aco_on = False

    print("="*60)
    print("  ACTIVE CYBER DEFENSE LIVE v0.2")
    print("="*60)
    print(f"  http://127.0.0.1:{args.port}  |  {socket.gethostname()}  |  DeepSeek: {'ON' if ds else 'OFF'}")
    print(f"  Database: 127.0.0.1:8767 (SQLite, own process) | {'ONLINE' if db_on else 'OFFLINE'}")
    print(f"  Offense: http://127.0.0.2:{_ACO_PORT}  |  {'ONLINE' if aco_on else 'OFFLINE'}")
    print(f"  Rows: System → Risk → Actions → Chat → Unified Table → Tabs")
    print()
    url=f"http://127.0.0.1:{args.port}"
    if not args.no_browser:threading.Timer(1.0,lambda:webbrowser.open(url)).start()
    print(f"  Ctrl+C to stop\n")
    # ThreadingHTTPServer — one request per thread, so a long-running scan
    # (e.g. agentic one-time ≈ 5 min) can never block the monitor buttons,
    # status polling, or the agent chat on the same portal.
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    try: server.serve_forever()
    except KeyboardInterrupt: print("\n  Done.")

if __name__=="__main__":main()
