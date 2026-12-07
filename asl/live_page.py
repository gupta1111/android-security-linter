"""The single-page dashboard served by asl.live_dashboard (HTML, CSS and JavaScript in one string).
__TOKEN__ is replaced with a per-run secret that the page sends with every action request."""

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="asl-token" content="__TOKEN__">
<title>ASL Live</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2330;--mut:#667085;--line:#e3e6eb;--accent:#2f6fed;
--critical:#7c3aed;--high:#dc2626;--medium:#ea8a00;--low:#b59a00;--info:#6b7280;--ok:#16a34a;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#10141b;--card:#171c26;--fg:#e8ecf3;--mut:#93a0b4;--line:#283042;
--accent:#6b9bff;--critical:#a78bfa;--high:#f87171;--medium:#fbad3b;--low:#e3c84a;--info:#9aa3b2;--ok:#4ade80;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;gap:14px;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);background:var(--card)}
h1{font-size:17px;margin:0;font-weight:650}.sub{color:var(--mut);font-size:12px;overflow-wrap:anywhere}
.dot{width:9px;height:9px;border-radius:50%;background:var(--info);display:inline-block;margin-right:6px}.dot.on{background:var(--ok)}
.score{display:flex;align-items:center;gap:12px;padding:6px 14px;border:1px solid var(--line);border-radius:12px;cursor:help}
.score .num{font-size:34px;font-weight:750;line-height:1}.num.gA,.num.gB{color:var(--ok)}.num.gC{color:var(--medium)}.num.gD,.num.gF{color:var(--high)}
.score .g{font-weight:650}.score svg{display:block}
main{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:16px;padding:16px 20px;max-width:1400px;margin:0 auto}
@media (max-width:900px){main{grid-template-columns:minmax(0,1fr);padding:12px}header{padding:10px 12px}th,td{padding:8px}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px}
.chips{display:flex;flex-wrap:wrap;gap:8px;padding:12px}
.chip{border:1px solid var(--line);background:transparent;color:var(--fg);border-radius:999px;padding:5px 12px;cursor:pointer;font:inherit}
.chip b{margin-left:6px}.chip.off{opacity:.4}.chip[data-s=critical] b{color:var(--critical)}.chip[data-s=high] b{color:var(--high)}
.chip[data-s=medium] b{color:var(--medium)}.chip[data-s=low] b{color:var(--low)}.chip[data-s=info] b{color:var(--info)}
input[type=search],input.reason{border:1px solid var(--line);border-radius:8px;padding:6px 10px;background:var(--bg);color:var(--fg);font:inherit}
input[type=search]{flex:1;min-width:160px}input.reason{flex:1;min-width:160px}
.btn{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:8px;padding:6px 12px;cursor:pointer;font:inherit;list-style:none}
.btn:hover{border-color:var(--accent)}.btn.sm{padding:4px 10px;font-size:13px}.btn.danger:hover{border-color:var(--high)}
summary.btn::-webkit-details-marker{display:none}
.menu{position:relative}.pop{position:absolute;right:0;top:110%;z-index:5;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:6px;min-width:150px;box-shadow:0 6px 24px rgba(0,0,0,.18)}
.pop a{display:block;padding:7px 10px;border-radius:6px;color:var(--fg);text-decoration:none}.pop a:hover{background:var(--bg)}
.tablewrap{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 12px;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600;font-size:12px}tr.row{cursor:pointer}tr.row:hover{background:var(--bg)}
.sev{font-weight:650;text-transform:capitalize}.sev.critical{color:var(--critical)}.sev.high{color:var(--high)}.sev.medium{color:var(--medium)}.sev.low{color:var(--low)}.sev.info{color:var(--info)}
code{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}
td:nth-child(4){min-width:200px}
.detail td{background:var(--bg);color:var(--mut)}.detail b{color:var(--fg)}
.actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:10px}
.feed{padding:4px 0;max-height:70vh;overflow:auto}.ev{padding:8px 14px;border-top:1px solid var(--line);font-size:13px}.ev:first-child{border-top:0}
.ev .k{font-weight:700;margin-right:6px}.ev.new .k{color:var(--high)}.ev.fixed .k{color:var(--ok)}.ev.ignored .k{color:var(--mut)}
.ev small{display:block;color:var(--mut);overflow-wrap:anywhere}
.stack{display:flex;flex-direction:column;gap:16px;min-width:0}.stack .feed{max-height:42vh}
.oc{display:grid;grid-template-columns:34px minmax(0,1fr) 38px 24px;gap:8px;align-items:center;width:100%;border:0;border-top:1px solid var(--line);background:transparent;color:var(--fg);font:inherit;text-align:left;padding:7px 14px;cursor:pointer}
.oc:first-of-type{border-top:0}.oc:hover{background:var(--bg)}.oc.sel{background:var(--bg);box-shadow:inset 3px 0 0 var(--accent)}.oc.zero{color:var(--mut)}
.oc .id{font-weight:700;font-size:12px}.oc .nm{font-size:12.5px;line-height:1.25;overflow-wrap:anywhere}.oc b{text-align:right;font-variant-numeric:tabular-nums}
.oc .bar{height:6px;border-radius:3px;background:var(--line);overflow:hidden}.oc .bar i{display:block;height:100%;background:var(--accent)}
.note{padding:8px 14px 12px;font-size:11.5px;color:var(--mut);border-top:1px solid var(--line)}
.tag{display:inline-block;margin-left:6px;padding:0 6px;border:1px solid var(--line);border-radius:6px;font-size:11px;font-weight:700;color:var(--mut)}
.empty{padding:28px;text-align:center;color:var(--mut)}h2{font-size:13px;margin:0;padding:12px 14px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
#toast{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:10px 14px;border-radius:10px;display:flex;gap:12px;align-items:center;max-width:90vw;box-shadow:0 8px 28px rgba(0,0,0,.3);z-index:20}
#toast[hidden]{display:none}#toast button{background:transparent;color:inherit;border:1px solid currentColor;border-radius:6px;padding:2px 10px;cursor:pointer;font:inherit}
</style></head><body>
<header><div><h1>ASL Live</h1><div class="sub" id="root"></div></div>
<div class="score" id="score" title=""><div class="num" id="snum">-</div>
<div><div class="g" id="sgrade">Security score</div><div class="sub" id="sdelta"></div></div><svg id="spark" width="150" height="38" viewBox="0 0 150 38" aria-label="score trend"></svg></div>
<div class="sub"><span class="dot" id="dot"></span><span id="live">connecting…</span><br><span id="meta"></span></div>
<div style="flex:1"></div>
<details class="menu"><summary class="btn">Export ▾</summary><div class="pop">
<a href="/export?fmt=md" download>Markdown (.md)</a><a href="/export?fmt=json" download>JSON</a>
<a href="/export?fmt=csv" download>CSV (Excel)</a><a href="/export?fmt=sarif" download>SARIF (GitHub)</a></div></details>
<button class="btn" id="alerts">Enable alerts</button></header>
<main><section class="card"><div class="chips" id="chips"></div>
<div class="chips" style="padding-top:0"><input type="search" id="q" placeholder="Filter by file, rule, text…"></div>
<div class="tablewrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Code</th></tr></thead><tbody id="rows"></tbody></table></div>
<div class="empty" id="empty" hidden>No findings. Nice.</div></section>
<aside class="stack"><section class="card"><h2>OWASP Mobile Top 10 (2024)</h2><div id="owasp"></div><div class="note" id="onote"></div></section><section class="card"><h2>Activity</h2><div class="feed" id="feed"></div></section></aside></main>
<div id="toast" hidden><span id="tmsg"></span><button id="tundo" hidden>Undo</button></div>
<script>
const SEV=["critical","high","medium","low","info"];
let S=null,active=new Set(SEV),q="",openFp=new Set(),lastN=null,reasons={},toastTimer=null,owaspSel=null;
const TOKEN=document.querySelector('meta[name="asl-token"]').content;
const $=id=>document.getElementById(id);
function el(t,c,x){const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e}
function ago(t){const s=Math.max(0,Math.round(Date.now()/1000-t));return s<60?s+"s ago":s<3600?Math.floor(s/60)+"m ago":Math.floor(s/3600)+"h ago"}
async function post(path,body){
 const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-ASL-Token":TOKEN},body:JSON.stringify(body||{})});
 let j={};try{j=await r.json()}catch(e){}
 if(!r.ok||!j.ok)throw new Error(j.error||("HTTP "+r.status));return j}
function toast(msg,undo){$("tmsg").textContent=msg;$("tundo").hidden=!undo;$("toast").hidden=false;
 clearTimeout(toastTimer);toastTimer=setTimeout(()=>{$("toast").hidden=true},undo?15000:6000)}
$("tundo").onclick=async()=>{try{await post("/api/undo");toast("Undone. The comment was removed.")}catch(e){toast(e.message)}};
function openEditor(f){
 if(S.editor){post("/api/open",{file:f.file,line:f.line}).catch(e=>toast(e.message));return}
 const a=document.createElement("a");a.href="vscode://file"+(f.abs.startsWith("/")?f.abs:"/"+f.abs)+":"+(f.line||1);
 document.body.appendChild(a);a.click();a.remove();toast("Asking your browser to open VS Code. Start asl-live with --editor to use another editor.")}
async function ignoreIt(f){
 try{const r=await post("/api/ignore",{fp:f.fp,reason:reasons[f.fp]||""});
  toast("Added “"+r.comment+"” above "+r.file+":"+r.line,true)}catch(e){toast(e.message)}}
async function load(){try{const r=await fetch("/api/state",{cache:"no-store"});S=await r.json();render();notify()}catch(e){}}
function notify(){if(!S)return;const top=S.events.length?S.events[0].n:0;
 if(lastN!==null&&"Notification" in window&&Notification.permission==="granted"){
  S.events.filter(e=>e.n>lastN&&e.kind==="new"&&(e.severity==="high"||e.severity==="critical")).reverse()
   .forEach(e=>new Notification("New "+e.severity+" finding: "+e.id,{body:e.title+"\n"+e.file+":"+e.line}))}
 lastN=Math.max(top,lastN||0)}
function spark(h){
 const svg=$("spark");svg.textContent="";const NS="http://www.w3.org/2000/svg";
 if(!h||h.length<2){svg.style.display="none";return}svg.style.display="block";
 const W=150,H=38,n=h.length;const X=i=>2+i*(W-4)/(n-1),Y=v=>H-3-(v/100)*(H-6);
 const base=document.createElementNS(NS,"line");base.setAttribute("x1",2);base.setAttribute("x2",W-2);base.setAttribute("y1",Y(90));base.setAttribute("y2",Y(90));
 base.setAttribute("stroke","currentColor");base.setAttribute("stroke-opacity",".18");base.setAttribute("stroke-dasharray","3 3");svg.appendChild(base);
 const pl=document.createElementNS(NS,"polyline");pl.setAttribute("fill","none");pl.setAttribute("stroke","var(--accent)");pl.setAttribute("stroke-width","2");
 pl.setAttribute("stroke-linejoin","round");pl.setAttribute("points",h.map((p,i)=>X(i).toFixed(1)+","+Y(p[1]).toFixed(1)).join(" "));svg.appendChild(pl);
 const c=document.createElementNS(NS,"circle");c.setAttribute("cx",X(n-1));c.setAttribute("cy",Y(h[n-1][1]));c.setAttribute("r",3.5);c.setAttribute("fill","var(--accent)");svg.appendChild(c)}
function renderScore(){
 $("snum").textContent=S.score;$("snum").className="num g"+S.grade;$("sgrade").textContent="Grade "+S.grade+" · security score";
 const h=S.history||[];let d="";
 if(h.length<2)d="first scan";else{const diff=S.score-h[0][1];d=(diff>0?"▲ +"+diff:diff<0?"▼ "+diff:"no change")+" since first recorded"}
 $("sdelta").textContent=d;spark(h);
 $("score").title="Score = 100 × 0.99^penalty. Penalty per finding: critical 15, high 8, medium 3, low 1. Grades: A 90+, B 75+, C 60+, D 40+, F below. A lint score, not a guarantee of security."}
function renderOwasp(){
 const box=$("owasp");box.textContent="";const cats=S.owasp.categories;const max=Math.max(1,...cats.map(c=>c.count));
 cats.forEach(c=>{const b=el("button","oc"+(c.count?"":" zero")+(owaspSel===c.id?" sel":""));
  b.title=c.name+" · what a static scan can usually see: "+c.visibility;
  b.appendChild(el("span","id",c.id));b.appendChild(el("span","nm",c.name));
  const bar=el("span","bar");const i=document.createElement("i");i.style.width=(c.count/max*100)+"%";bar.appendChild(i);b.appendChild(bar);
  b.appendChild(el("b","",String(c.count)));
  b.onclick=()=>{owaspSel=owaspSel===c.id?null:c.id;render()};box.appendChild(b)});
 $("onote").textContent="Click a category to filter. Zero does not mean safe: M3, M6 and M7 are mostly invisible to static checks."+(S.owasp.unmapped?" "+S.owasp.unmapped+" finding(s) have no category yet (see docs/OWASP.md).":"")}
function render(){
 $("root").textContent=S.root;
 document.title=(S.total?"("+S.total+") ":"")+"ASL Live · "+S.score;
 $("meta").textContent=S.scanned_files+(S.scanned_files===1?" file":" files")+" · "+S.rules+" extra rules · last scan "+S.last_scan_ms+" ms · full scan: "+S.asl_status+(S.suppressed?" · "+S.suppressed+" baselined":"");
 renderScore();renderOwasp();
 const chips=$("chips");chips.textContent="";
 SEV.forEach(s=>{const b=el("button","chip"+(active.has(s)?"":" off"),s);b.dataset.s=s;b.appendChild(el("b","",String(S.counts[s]||0)));
  b.onclick=()=>{active.has(s)?active.delete(s):active.add(s);render()};chips.appendChild(b)});
 if(owaspSel){const p=el("button","chip","OWASP "+owaspSel+" ✕");p.title="Clear the OWASP filter";p.onclick=()=>{owaspSel=null;render()};chips.appendChild(p)}
 const rows=$("rows");rows.textContent="";const needle=q.toLowerCase();let shown=0;
 S.findings.forEach(f=>{if(!active.has(f.severity))return;
  if(owaspSel&&f.owasp!==owaspSel)return;
  if(needle&&!(f.file+" "+f.id+" "+f.title+" "+f.text).toLowerCase().includes(needle))return;shown++;
  const tr=el("tr","row");tr.appendChild(el("td","sev "+f.severity,f.severity));
  const c2=el("td");const idl=el("div","",f.id);if(f.owasp){const tg=el("span","tag",f.owasp);tg.title="OWASP Mobile Top 10 2024: "+f.owasp_name;idl.appendChild(tg)}c2.appendChild(idl);c2.appendChild(el("div","sub",f.title));tr.appendChild(c2);
  const c3=el("td");const segs=f.file.split("/");const short=segs.length>3?"…/"+segs.slice(-2).join("/"):f.file;
  const pc=el("code","",short+":"+f.line);pc.title=f.file+":"+f.line;c3.appendChild(pc);tr.appendChild(c3);
  const c4=el("td");c4.appendChild(el("code","",f.text));tr.appendChild(c4);
  tr.onclick=()=>{openFp.has(f.fp)?openFp.delete(f.fp):openFp.add(f.fp);render()};rows.appendChild(tr);
  if(openFp.has(f.fp)){const d=el("tr","detail");const td=el("td");td.colSpan=4;
   td.appendChild(el("b","","File: "));td.appendChild(document.createTextNode(f.file+":"+f.line));td.appendChild(document.createElement("br"));
   if(f.owasp){td.appendChild(el("b","","OWASP Mobile Top 10: "));td.appendChild(document.createTextNode(f.owasp+" "+f.owasp_name));td.appendChild(document.createElement("br"))}
   td.appendChild(el("b","","Why it matters: "));td.appendChild(document.createTextNode(f.title+(f.cwe?" ("+f.cwe+")":"")));
   if(f.fix){td.appendChild(document.createElement("br"));td.appendChild(el("b","","How to fix: "));td.appendChild(document.createTextNode(f.fix))}
   td.appendChild(document.createElement("br"));td.appendChild(el("span","sub","Source: "+(f.source==="asl"?"full ASL scan":"extra rule pack")));
   const act=el("div","actions");
   const ob=el("button","btn sm","Open in editor");ob.disabled=!f.exists;ob.onclick=e=>{e.stopPropagation();openEditor(f)};act.appendChild(ob);
   const inp=el("input","reason");inp.placeholder="Reason for ignoring (optional)";inp.value=reasons[f.fp]||"";
   inp.onclick=e=>e.stopPropagation();inp.oninput=()=>{reasons[f.fp]=inp.value};act.appendChild(inp);
   const ib=el("button","btn sm danger","Ignore this finding");ib.disabled=!f.exists||!f.line;ib.title="Adds an asl-ignore comment above the line (you can undo it)";
   ib.onclick=e=>{e.stopPropagation();ignoreIt(f)};act.appendChild(ib);
   td.appendChild(act);d.appendChild(td);rows.appendChild(d)}});
 $("empty").hidden=shown!==0;
 const feed=$("feed");feed.textContent="";
 if(!S.events.length)feed.appendChild(el("div","empty","Waiting for changes. Save a file."));
 S.events.slice(0,60).forEach(e=>{const d=el("div","ev "+e.kind);d.appendChild(el("span","k",e.kind.toUpperCase()));
  d.appendChild(document.createTextNode(e.severity+" "+e.id));d.appendChild(el("small","",e.file+":"+e.line+" · "+ago(e.t)));feed.appendChild(d)})}
$("q").oninput=e=>{q=e.target.value;if(S)render()};
$("alerts").onclick=async()=>{if("Notification" in window){const p=await Notification.requestPermission();$("alerts").textContent=p==="granted"?"Alerts on":"Alerts blocked"}};
if("Notification" in window&&Notification.permission==="granted")$("alerts").textContent="Alerts on";
document.addEventListener("click",e=>{const m=document.querySelector("details.menu");if(m&&m.open&&(!m.contains(e.target)||e.target.closest(".pop a")))m.open=false});
function connect(){const es=new EventSource("/events");es.onopen=()=>{$("dot").className="dot on";$("live").textContent="live"};
 es.onmessage=load;es.onerror=()=>{$("dot").className="dot";$("live").textContent="reconnecting…"}}
load();connect();setInterval(()=>{if(S)render()},30000);
</script></body></html>
"""
