#!/usr/bin/env python3
"""
ActiveCyberOffense — Counter-Strike Command Portal
==================================================
Self-contained web portal. Binds to http://127.0.0.2:8766 and exposes:

  GET  /                 portal SPA (embedded iframe target for defense tab)
  GET  /api/status       engine status + DB summary + targets
  GET  /api/targets      confirmed attacker IPs from shared defense DB
  GET  /api/log          recent strike audit log
  GET  /api/health       simple health check
  POST /api/strike       run one-click counter-strike
                         body: {"action":"block|sinkhole|report|enrich|
                                       contact|tarpit_start|tarpit_stop|
                                       full_strike|targets","target":"IP","note":"..."}
  POST /api/agent        agentic counter-strike chat (DeepSeek Flash)
                         body: {"message":"strike 1.2.3.4"}

Legal active-defense only — see cyberoffensetools/README.md.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs

from . import engine as eng

# ── Agentic offense agent (lazy — imported on first use) ────
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))
_agent_lock = threading.Lock()
_agent = None
_offense_job = {"job": None}   # one active offense-agent job at a time


def _get_ipp_status() -> dict:
    """Aggregate IPP (Information Processing Protocol) platform status."""
    try:
        from ipp.api import platform_status
        import agentic_offense  # ensure weapons + agent are registered
        st = platform_status()
        st["ipp"]["composition"] = {
            "findings_in_kg": st["ipp"]["kg"].get("nodes", 0),
            "references": st["ipp"]["rp"].get("count", 0),
        }
        return st
    except Exception as e:
        return {"ipp": {"error": str(e)}}


def _get_agent():
    """Lazily construct the shared OffenseAgent (thread-safe)."""
    global _agent
    with _agent_lock:
        if _agent is None:
            from agentic_offense import OffenseAgent
            _agent = OffenseAgent()
        return _agent

HOST = "127.0.0.2"
PORT = 8766

HTML = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ActiveCyberOffense</title>
<style>
:root{--bg:#0d1117;--fg:#c9d1d9;--card:#161b22;--border:#30363d;--red:#f85149;--orange:#f0883e;--green:#3fb950;--blue:#58a6ff;--yellow:#d29922}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--fg);min-height:100vh;font-size:12px}
.r1{background:var(--card);border-bottom:1px solid var(--border);padding:8px 16px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px}
.r1 h1{color:var(--red);font-size:16px}
.chip{background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:2px 8px;font-size:10px;color:#8b949e}
.banner{background:#3d1f1f;color:var(--red);border-bottom:1px solid var(--red);padding:4px 16px;font-size:10px}
.wrap{padding:12px 16px;display:flex;gap:12px;flex-wrap:wrap;align-items:flex-start}
.col{flex:1;min-width:340px}
.card{background:var(--card);border:1px solid var(--border);border-radius:6px;padding:10px;margin-bottom:10px}
.stitle{color:var(--orange);font-size:11px;font-weight:600;margin-bottom:8px;border-bottom:1px solid var(--border);padding-bottom:4px}
label{font-size:10px;color:#8b949e;display:block;margin-bottom:3px}
input,select{background:var(--bg);border:1px solid var(--border);border-radius:4px;color:var(--fg);padding:5px 8px;font-size:12px;font-family:inherit;width:100%;margin-bottom:8px}
input:focus,select:focus{outline:none;border-color:var(--blue)}
.row{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px}
.btn{padding:6px 12px;border-radius:4px;cursor:pointer;font-size:11px;font-weight:600;border:1px solid var(--border);background:var(--bg);color:var(--fg);transition:all .15s}
.btn:hover{filter:brightness(1.2)}
.btn-red{background:#3d1f1f;color:var(--red);border-color:var(--red)}
.btn-orange{background:#3d2a00;color:var(--orange);border-color:var(--orange)}
.btn-green{background:#0d4429;color:var(--green);border-color:var(--green)}
.btn-blue{background:#0d2a44;color:var(--blue);border-color:var(--blue)}
table{width:100%;border-collapse:collapse;font-size:10px}
th{background:var(--bg);color:#8b949e;text-align:left;padding:3px 5px;border-bottom:2px solid var(--border)}
td{padding:3px 5px;border-bottom:1px solid #21262d;word-break:break-all}
.strike-btn{color:var(--red);background:#3d1f1f;border:1px solid var(--red);border-radius:3px;padding:1px 6px;cursor:pointer;font-size:9px}
.strike-btn:hover{background:#581d1d}
#out{white-space:pre-wrap;font-family:Consolas,monospace;font-size:10px;background:var(--bg);border:1px solid var(--border);border-radius:4px;padding:8px;max-height:300px;overflow:auto}
.chat-box{background:var(--bg);border:1px solid var(--border);border-radius:4px;max-height:220px;overflow-y:auto;padding:6px;margin-bottom:6px;font-size:11px}
.chat-msg{margin:3px 0;padding:4px 8px;border-radius:4px;max-width:92%;white-space:pre-wrap;word-break:break-word}
.chat-bot{background:var(--card);color:var(--fg);border:1px solid var(--border)}
.chat-user{background:#3d1f1f;color:var(--red);margin-left:auto;text-align:right;border:1px solid var(--red)}
.chat-row{display:flex;gap:6px}
.chat-input{flex:1;background:var(--bg);border:1px solid var(--border);border-radius:4px;color:var(--fg);padding:5px 8px;font-size:11px;font-family:inherit;margin-bottom:0}
.chat-input:focus{outline:none;border-color:var(--red)}

/* ── Agent live-activity stream (one foldable process container) ── */
.agent-process{background:var(--card);border:1px solid var(--border);border-radius:6px;margin:4px 0;overflow:hidden}
.agent-process>summary{cursor:pointer;padding:5px 8px;color:var(--red);font-weight:600;font-size:10px;list-style:none;user-select:none;background:rgba(248,81,73,.08)}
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
.agent-tool summary{cursor:pointer;padding:4px 8px;color:var(--red);font-weight:600;list-style:none;user-select:none}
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
.chat-msg .md-table th{background:rgba(248,81,73,.12);font-weight:600}
.chat-msg h1,.chat-msg h2,.chat-msg h3,.chat-msg h4,.chat-msg h5,.chat-msg h6{margin:6px 0 3px;line-height:1.3}
.chat-msg h1{font-size:14px}.chat-msg h2{font-size:13px}.chat-msg h3{font-size:12px}
.chat-msg h4,.chat-msg h5,.chat-msg h6{font-size:11px}
.chat-msg .md-code{display:block;background:#0d1117;border:1px solid var(--border);border-radius:4px;padding:6px 8px;margin:4px 0;overflow-x:auto;font-family:Consolas,monospace;font-size:9px;white-space:pre-wrap}
.chat-msg .md-inline{background:#21262d;border-radius:3px;padding:0 4px;font-family:Consolas,monospace;font-size:9px}
.chat-msg ul,.chat-msg ol{margin:3px 0 3px 16px;padding:0}
.chat-msg li{margin:1px 0}
.chat-msg hr{border:none;border-top:1px solid var(--border);margin:6px 0}
.chat-msg a{color:var(--blue);text-decoration:underline}
.met{background:var(--bg);border:1px solid var(--border);border-radius:4px;padding:5px 8px;margin:2px 0;font-size:10px;color:#8b949e}
.met b{color:var(--fg)}
.ok{color:var(--green)}.err{color:var(--red)}.warn{color:var(--yellow)}
footer{text-align:center;padding:10px;color:#8b949e;font-size:9px}
</style></head><body>

<div class="r1">
  <h1>⚔️ ActiveCyberOffense — Counter-Strike Command</h1>
  <span style="display:flex;gap:6px;flex-wrap:wrap" id="chips"><span class="chip">…</span></span>
</div>
<div class="banner">⚖️ LEGAL ACTIVE-DEFENSE ONLY — firewall blocks, DNS sinkholes, abuse reports, OSINT &amp; deception. No unauthorized access to third-party systems.</div>

<div class="wrap">
  <div class="col">
    <div class="card">
      <div class="stitle">🤖 Agentic Offense Chat — DeepSeek Flash
        <button class="btn" onclick="clearAgentChat()" style="float:right;padding:1px 8px;font-size:9px">🗑 Clear</button>
      </div>
      <div id="agent-box" class="chat-box">
        <div class="chat-msg chat-bot">⚔️ I am the ActiveCyberOffense agent (deepseek-v4-flash). I can run counter-strikes and PowerShell on this host. Try: "strike 85.203.45.37", "list targets", "recon processes", or "enrich <url>"</div>
      </div>
      <div class="chat-row">
        <input class="chat-input" id="agent-input" placeholder="Command the strike agent… (Enter to send)"
               onkeydown="if(event.key==='Enter')sendAgent()">
        <button class="btn btn-red" onclick="sendAgent()">⚔️ Send</button>
      </div>
      <div class="met" id="agent-meta" style="display:none"></div>
    </div>

    <div class="card">
      <div class="stitle">🎯 Strike Console</div>
      <label>Attacker IP / domain / URL</label>
      <div class="row">
        <input id="target" placeholder="e.g. 85.203.45.37  or  evil.example.com">
        <select id="action" style="width:160px">
          <option value="full_strike">🧨 FULL COUNTER-STRIKE</option>
          <option value="enrich">🔍 Enrich (OSINT)</option>
          <option value="block">🚫 Block IP (Firewall)</option>
          <option value="sinkhole">🌀 Sinkhole Domain</option>
          <option value="report">📧 Abuse Report</option>
          <option value="contact">🏢 Find Abuse Contact</option>
          <option value="unblock">✅ Unblock IP</option>
          <option value="unsinkhole">✅ Unsinkhole Domain</option>
        </select>
      </div>
      <label>Note / evidence (optional)</label>
      <input id="note" placeholder="e.g. brute-force from event 4625">
      <div class="row">
        <button class="btn btn-red" onclick="strike()">💥 EXECUTE</button>
        <button class="btn btn-orange" onclick="tarpit(true)">🪤 Tarpit ON</button>
        <button class="btn" onclick="tarpit(false)">🪤 Tarpit OFF</button>
        <button class="btn btn-blue" onclick="loadTargets()">📡 Refresh Targets</button>
      </div>
      <div id="out">Awaiting command…</div>
    </div>

    <div class="card">
      <div class="stitle">📡 Attacker Targets (from Defense DB)</div>
      <table id="ttbl"><tr><td class="err">Loading…</td></tr></table>
    </div>
  </div>

  <div class="col">
    <div class="card">
      <div class="stitle">🛡️ Countermeasure Status</div>
      <div id="status">Loading…</div>
    </div>
    <div class="card">
      <div class="stitle">📜 Strike Audit Log</div>
      <table id="ltbl"><tr><td class="err">Loading…</td></tr></table>
    </div>
  </div>
</div>

<footer>ActiveCyberOffense v0.2 | portal 127.0.0.2:8766 | permissive-licensed tools only</footer>

<script>
function e(s){return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
async function api(path, opts={}){
  let r=await fetch(path,opts);
  if(!r.ok) throw new Error('HTTP '+r.status);
  return r.json();
}
// ── Lightweight markdown renderer (agent replies are markdown) ──
function md(src){
  if(!src)return '';
  let s=String(src);
  s=s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  var blocks=[];
  s=s.replace(/```(\w*)[ \t]*\n?([\s\S]*?)```/g,function(m,lang,code){
    blocks.push('<pre class="md-code"><code>'+code.replace(/\n$/,'')+'</code></pre>');
    return '\u0000B'+(blocks.length-1)+'\u0000';
  });
  s=s.replace(/^###### (.*)$/gm,'<h6>$1</h6>');
  s=s.replace(/^##### (.*)$/gm,'<h5>$1</h5>');
  s=s.replace(/^#### (.*)$/gm,'<h4>$1</h4>');
  s=s.replace(/^### (.*)$/gm,'<h3>$1</h3>');
  s=s.replace(/^## (.*)$/gm,'<h2>$1</h2>');
  s=s.replace(/^# (.*)$/gm,'<h1>$1</h1>');
  s=s.replace(/^[ \t]*(---+|\*\*\*+)[ \t]*$/gm,'<hr>');
  s=s.replace(/`([^`]+)`/g,'<code class="md-inline">$1</code>');
  s=s.replace(/\*\*\*([^*]+)\*\*\*/g,'<b><i>$1</i></b>');
  s=s.replace(/\*\*([^*]+)\*\*/g,'<b>$1</b>');
  s=s.replace(/\*([^*]+)\*/g,'<i>$1</i>');
  s=s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g,'<a href="$2" target="_blank" rel="noopener">$1</a>');
  var lines=s.split('\n'), out=[], inUl=false, inOl=false;
  var isSep=function(c){return /^:?-{2,}:?$/.test(c);};
  for(var i=0;i<lines.length;i++){
    var ln=lines[i];
    if(/^\s*\|/.test(ln)){
      var tbl=[ln], j=i+1;
      while(j<lines.length && /^\s*\|/.test(lines[j])){tbl.push(lines[j]);j++;}
      var hasSep=tbl.some(function(r){return r.split('|').filter(Boolean).every(isSep);});
      if(hasSep){
        var h='<table class="md-table">';
        for(var k=0;k<tbl.length;k++){
          var cells=tbl[k].replace(/^\s*\|\s*/,'').replace(/\s*\|\s*$/,'').split('|').map(function(c){return c.trim();});
          if(k===1&&cells.every(isSep))continue;
          h+='<tr>';
          cells.forEach(function(c){h+=(k===0?'<th>':'<td>')+c+(k===0?'</th>':'</td>');});
          h+='</tr>';
        }
        h+='</table>';
        out.push(h);
        i=j-1;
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
  s=s.replace(/\u0000B(\d+)\u0000/g,function(m,i){return blocks[+i]||'';});
  s=s.split('\n').map(function(ln){
    if(/^\s*(<pre|<table|<ul|<ol|<h[1-6]|<hr|<\/)/.test(ln))return ln;
    if(ln.trim()==='')return '<br>';
    return ln;
  }).join('\n');
  s=s.replace(/([^\n])\n(?![<\n])/g,'$1<br>');
  return s;
}
function renderBot(box,el,mdtext){el.innerHTML=md(mdtext);box.scrollTop=box.scrollHeight;}
async function strike(){
  let target=document.getElementById('target').value.trim();
  let action=document.getElementById('action').value;
  let note=document.getElementById('note').value.trim();
  if(!target && action!=='tarpit_start' && action!=='tarpit_stop'){document.getElementById('out').textContent='⚠️ Enter an attacker IP or domain first.';return;}
  let out=document.getElementById('out');
  out.textContent='⏳ Executing '+action+' on '+target+'…';
  try{
    let d=await api('/api/strike',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,target,note})});
    out.textContent=JSON.stringify(d,null,2);
    refreshAll();
  }catch(err){out.textContent='❌ '+err.message;}
}
async function tarpit(on){
  let out=document.getElementById('out');
  try{
    let d=await api('/api/strike',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:on?'tarpit_start':'tarpit_stop'})});
    out.textContent=JSON.stringify(d,null,2);refreshAll();
  }catch(err){out.textContent='❌ '+err.message;}
}
async function loadTargets(){
  try{
    let d=await api('/api/targets');
    let rows='<tr><th>IP</th><th>Status</th><th>Level</th><th>Category</th><th></th></tr>';
    for(let t of d.targets.slice(0,40)){
      rows+='<tr><td>'+e(t.ip)+'</td><td>'+e(t.status)+'</td><td>L'+e(t.flag_level)+'</td><td>'+e(t.category)+'</td><td><button class="strike-btn" onclick="quickStrike(\''+e(t.ip)+'\')">💥 STRIKE</button></td></tr>';
    }
    document.getElementById('ttbl').innerHTML=rows||'<tr><td class="empty">No confirmed targets.</td></tr>';
  }catch(err){document.getElementById('ttbl').innerHTML='<tr><td class="err">'+e(err.message)+'</td></tr>';}
}
function quickStrike(ip){
  document.getElementById('target').value=ip;
  document.getElementById('action').value='full_strike';
  strike();
}async function sendAgent(){
  let inp=document.getElementById('agent-input');
  let msg=inp.value.trim(); if(!msg)return;
  let box=document.getElementById('agent-box');
  box.innerHTML+='<div class="chat-msg chat-user">'+e(msg)+'</div>';
  saveChat();
  inp.value=''; box.scrollTop=box.scrollHeight;
  let meta=document.getElementById('agent-meta');
  meta.style.display='block';
  meta.innerHTML='<span class="warn">⚔️ strike agent working… (deepseek-v4-flash)</span>';

  // Start the streaming agent job
  let jobId=null;
  try{
    let s=await api('/api/agent/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:msg})});
    if(!s.ok||!s.job_id){box.innerHTML+='<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(s.error||'Failed to start agent')+'</div>';meta.innerHTML='';saveChat();return;}
    jobId=s.job_id;
  }catch(err){
    box.innerHTML+='<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(err.message)+'</div>';
    meta.innerHTML='';saveChat();return;
  }

  // ── ONE foldable container wraps the ENTIRE agent process ──
  // (thinking · messages · weapons — like ChatGPT/Copilot)
  let proc=document.createElement('details'); proc.className='agent-process'; proc.open=true;
  proc.innerHTML='<summary>⚔️ Strike process <span class="proc-state">working…</span></summary>';
  box.appendChild(proc);
  let body=document.createElement('div'); body.className='agent-process-body';
  proc.appendChild(body);
  let spin=document.createElement('div'); spin.className='agent-spinner';
  spin.textContent='⚔️ agent executing weapons…';
  body.appendChild(spin);
  let thinkEl=null, msgEl=null, toolCount=0;
  box.scrollTop=box.scrollHeight;

  let since=0, done=false, last=null, sawError=false, lastErr='', finalTxt='';
  (async function poll(){
    while(!done){
      try{
        last=await api('/api/agent/events?job_id='+encodeURIComponent(jobId)+'&since='+since);
        if(!last.ok){box.innerHTML+='<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(last.error||'poll failed')+'</div>';break;}
        since=last.since;
        for(let ev of last.events||[]){
          if(ev.type==='thinking'){
            if(!thinkEl){
              thinkEl=document.createElement('details'); thinkEl.className='agent-think'; thinkEl.open=true;
              thinkEl.innerHTML='<summary>💭 Thinking</summary><div class="agent-think-body"></div>';
              body.appendChild(thinkEl);
            }
            thinkEl.querySelector('.agent-think-body').textContent+=(ev.content||'');
          }else if(ev.type==='text'){
            if(!msgEl){msgEl=document.createElement('div'); msgEl.className='agent-msg'; body.appendChild(msgEl);}
            msgEl.textContent+=(ev.content||'');
          }else if(ev.type==='tool_call'){
            toolCount++;
            let det=document.createElement('details'); det.className='agent-tool'; det.open=true;
            let argsTxt=ev.args||''; if(argsTxt.length>220)argsTxt=argsTxt.slice(0,220)+'…';
            det.innerHTML='<summary>⚔️ '+e(ev.tool||'?')+'<span class="agent-args">'+e(argsTxt)+'</span></summary><pre class="agent-out">…</pre>';
            body.appendChild(det);
          }else if(ev.type==='tool_result'){
            let pres=body.querySelectorAll('details.agent-tool pre');
            if(pres.length){
              let pre=pres[pres.length-1];
              let txt=ev.content||'';
              let okish=!/"ok"\s*:\s*false|\[ERROR\]|\[DENIED\]|\[TIMEOUT\]/.test(txt.slice(0,400));
              pre.textContent=txt;
              pre.closest('details').open=false;   // fold after result
              let tag=document.createElement('span');
              tag.className=okish?'agent-ok':'agent-err';
              tag.textContent=okish?'✓':'✗';
              pre.closest('details').querySelector('summary').appendChild(tag);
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
        done=last.done;
        if(!done)await new Promise(r=>setTimeout(r,400));
      }catch(err){done=true;box.innerHTML+='<div class="chat-msg chat-bot" style="color:var(--red)">❌ '+e(err.message)+'</div>';}
    }
    // finalize: fold the process, then output the final answer normally
    if(spin)spin.remove();
    let ps=proc.querySelector('.proc-state');
    if(ps)ps.textContent=(sawError||(last&&last.error))?'✗ error · '+toolCount+' weapons':'✓ done · '+toolCount+' weapons';
    proc.open=false;
    if(!finalTxt && last && last.reply)finalTxt=last.reply;
    if(!finalTxt && sawError)finalTxt='❌ '+lastErr;
    if(!finalTxt && last && last.error)finalTxt='❌ '+last.error;
    if(finalTxt){
      let fb=document.createElement('div'); fb.className='chat-msg chat-bot';
      renderBot(box,fb,finalTxt);   // markdown → styled HTML
      box.appendChild(fb);
    }
    let usage=null;
    if(last)for(let ev of last.events||[]){if(ev.usage){usage=ev.usage;}}
    meta.innerHTML=(sawError||(last&&last.error))
      ?'<span class="err">✗ agent error</span>'
      :'<span class="ok">✓ done · model deepseek-v4-flash'+(usage&&usage.session?' · tokens '+usage.session:'')+'</span>';
    saveChat();
    refreshAll();
  })();
}
// ── Chat persistence (survives tab switches AND full refreshes) ──
const CHAT_KEY='aco_agent_chat';
function saveChat(){
  try{localStorage.setItem(CHAT_KEY,document.getElementById('agent-box').innerHTML);}catch(_e){}
}
function restoreChat(){
  try{
    let saved=localStorage.getItem(CHAT_KEY);
    if(saved && saved.trim()){
      document.getElementById('agent-box').innerHTML=saved;
      let box=document.getElementById('agent-box');
      box.scrollTop=box.scrollHeight;
    }
  }catch(_e){}
}
function clearAgentChat(){
  if(!confirm('Clear the offense agent chat history?'))return;
  try{localStorage.removeItem(CHAT_KEY);}catch(_e){}
  document.getElementById('agent-box').innerHTML='<div class="chat-msg chat-bot">⚔️ I am the ActiveCyberOffense agent (deepseek-v4-flash). I can run counter-strikes and PowerShell on this host. Try: "strike 85.203.45.37", "list targets", "recon processes", or "enrich <url>"</div>';
}async function loadStatus(){
  try{
    let s=await api('/api/status');
    let h='';
    h+='<div class="met">Firewall blocks: <b>'+s.firewall_blocks.count+'</b> '+(s.firewall_blocks.rules||[]).join(', ')+'</div>';
    h+='<div class="met">Sinkholed domains: <b>'+s.sinkholes.count+'</b> '+(s.sinkholes.domains||[]).join(', ')+'</div>';
    h+='<div class="met">Tarpit: <b class="'+(s.tarpit?'ok':'warn')+'">'+(s.tarpit?'RUNNING on '+s.tarpit_port:'off')+'</b></div>';
    h+='<div class="met">DB targets: <b>'+s.targets_in_db.total_remote_ips+'</b> remote IPs ('+s.targets_in_db.confirmed+' confirmed)</div>';
    document.getElementById('status').innerHTML=h;
    document.getElementById('chips').innerHTML='<span class="chip">🧨 Blocks: '+s.firewall_blocks.count+'</span><span class="chip">🌀 Sinkholes: '+s.sinkholes.count+'</span><span class="chip">🪤 Tarpit: '+(s.tarpit?'ON':'OFF')+'</span><span class="chip">📡 DB targets: '+s.targets_in_db.total_remote_ips+'</span>';
  }catch(err){document.getElementById('status').innerHTML='<div class="err">'+e(err.message)+'</div>';}
}
async function loadLog(){
  try{
    let d=await api('/api/log');
    let rows='<tr><th>Time</th><th>Action</th><th>Target</th><th>Result</th></tr>';
    for(let l of d.log.slice(0,30)){
      let ok=l.ok!==false;
      let msg=(l.message||l.error||'').toString();
      let target=l.target||l.ip||l.original_target||'';
      if(ok){
        rows+='<tr><td>'+e((l.at||'').slice(5,19))+'</td><td>'+e(l.action)+'</td><td>'+e(target)+'</td><td class="ok">✓</td></tr>';
      }else{
        rows+='<tr><td>'+e((l.at||'').slice(5,19))+'</td><td>'+e(l.action)+'</td><td>'+e(target)+'</td><td class="err" title="'+e(msg)+'">✗ '+e((msg||'failed').substring(0,46))+'</td></tr>';
      }
    }
    document.getElementById('ltbl').innerHTML=rows||'<tr><td class="empty">No strikes yet.</td></tr>';
  }catch(err){document.getElementById('ltbl').innerHTML='<tr><td class="err">'+e(err.message)+'</td></tr>';}
}
function refreshAll(){loadStatus();loadLog();loadTargets();}
setInterval(refreshAll,8000);
restoreChat();
refreshAll();
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes, ctype: str = "application/json"):
        self.send_response(code)
        self.send_header("Content-type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: Dict[str, Any], code: int = 200):
        self._send(code, json.dumps(obj, default=str).encode())

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api/agent/events":
            qs = parse_qs(self.path.split("?")[1] if "?" in self.path else "")
            jid = qs.get("job_id", [""])[0]
            try:
                since = int(qs.get("since", ["0"])[0] or 0)
            except ValueError:
                since = 0
            try:
                from ui import agent_stream as _as
            except Exception:
                self._json({"ok": False, "error": "agent_stream unavailable"}, 500)
                return
            job = _as.get(jid)
            if job is None:
                self._json({"ok": False, "error": "Unknown job"}, 404)
                return
            snap = job.snapshot(since)
            snap["ok"] = True
            self._json(snap)
            return
        if path == "/api/status":
            self._json(eng.run_action("status"))
        elif path == "/api/targets":
            self._json(eng.run_action("targets"))
        elif path == "/api/log":
            self._json({"ok": True, "log": eng.get_log(50)})
        elif path == "/api/ipp":
            self._json(_get_ipp_status())
        elif path == "/api/health":
            self._json({"ok": True, "service": "activecyberoffense",
                        "portal": f"http://{HOST}:{PORT}"})
        elif path == "/":
            self._send(200, HTML.encode(), "text/html; charset=utf-8")
        else:
            self._json({"ok": False, "message": f"Not found: {path}"}, 404)

    def do_POST(self):
        if self.path.split("?")[0] == "/api/agent/start":
            try:
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length)) if length else {}
            except Exception:
                body = {}
            message = (body.get("message") or "").strip()
            if not message:
                self._json({"ok": False, "error": "Empty message."}, 400)
                return
            # one active offense-agent job at a time (shared engine memory)
            if _offense_job.get("job") is not None and not _offense_job["job"].done:
                self._json({"ok": False, "error": "Agent busy — wait for the previous task."}, 409)
                return
            try:
                from ui import agent_stream as _as
                agent = _get_agent()
                job = _as.start(_as.offense_chat_factory(agent, message))
                _offense_job["job"] = job
                self._json({"ok": True, "job_id": job.job_id})
            except Exception as ex:
                self._json({"ok": False, "error": f"Cannot start offense agent: {ex}"}, 500)
            return
        if self.path.split("?")[0] == "/api/agent":
            try:
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length)) if length else {}
            except Exception:
                body = {}
            message = (body.get("message") or "").strip()
            if not message:
                self._json({"ok": False, "reply": "Empty message."}, 400)
                return
            try:
                agent = _get_agent()
                # Run the agent turn; portal requests are serialized by the lock.
                reply = agent.chat(message)
                self._json({"ok": True, "reply": reply,
                            "model": agent.engine.model,
                            "tokens": agent.tokens_used})
            except Exception as ex:
                self._json({"ok": False, "reply": f"Agent error: {ex}"}, 500)
            return
        if self.path.split("?")[0] != "/api/strike":
            self._json({"ok": False, "message": "Not found"}, 404)
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length)) if length else {}
        except Exception:
            body = {}
        action = body.get("action", "")
        target = body.get("target", "").strip()
        note = body.get("note", "").strip()
        with_tarpit = bool(body.get("with_tarpit"))
        try:
            result = eng.run_action(action, target=target, note=note,
                                    with_tarpit=with_tarpit)
            # A playbook (full_strike) is a structured report — return 200
            # even when some steps need admin rights; only hard errors 400/500.
            if result.get("action") == "full_strike" and isinstance(result.get("steps"), list):
                self._json(result, 200)
            elif result.get("ok", False):
                self._json(result, 200)
            else:
                self._json(result, 400)
        except Exception as ex:  # never crash the portal
            self._json({"ok": False, "action": action, "message": str(ex)}, 500)


def create_server(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def start_server(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    """Start the offense portal (call from run_ui.py or standalone)."""
    return create_server(host, port)


def main():
    ap = argparse.ArgumentParser(description="ActiveCyberOffense portal")
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    server = create_server(args.host, args.port)
    print("=" * 60)
    print("  ACTIVE CYBER OFFENSE v0.2")
    print("=" * 60)
    print(f"  Portal: http://{args.host}:{args.port}")
    print("  Actions: full_strike | block | sinkhole | report | enrich | tarpit")
    print("  Ctrl+C to stop\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Done.")


if __name__ == "__main__":
    main()
