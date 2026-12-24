const $ = (id) => document.getElementById(id);
const palette = ["#176b4b","#e5b45e","#7d91b0","#c5d4ca"];
let events = [];
let findings = [];
let visibleLimit = 8;

const sample = [
["2026-12-24T09:01:12Z","login_failed","j.smith","198.51.100.24","Invalid password"],
["2026-12-24T09:01:34Z","login_failed","j.smith","198.51.100.24","Invalid password"],
["2026-12-24T09:01:55Z","login_failed","j.smith","198.51.100.24","Invalid password"],
["2026-12-24T09:02:18Z","login_failed","j.smith","198.51.100.24","Invalid password"],
["2026-12-24T09:04:02Z","login_success","j.smith","198.51.100.24","Authentication accepted"],
["2026-12-24T09:06:41Z","file_access","j.smith","198.51.100.24","Sensitive folder accessed"],
["2026-12-24T09:12:03Z","firewall_block","unknown","203.0.113.77","Outbound connection blocked"],
["2026-12-24T09:16:30Z","process_alert","svc-backup","10.0.0.18","Unusual script interpreter"],
["2026-12-24T09:21:08Z","login_success","m.lee","10.0.0.22","Authentication accepted"],
["2026-12-24T09:23:51Z","file_access","m.lee","10.0.0.22","Project document opened"],
["2026-12-24T09:30:11Z","login_failed","admin","192.0.2.66","Invalid password"],
["2026-12-24T09:30:29Z","login_failed","admin","192.0.2.66","Invalid password"],
["2026-12-24T09:30:48Z","login_failed","admin","192.0.2.66","Invalid password"],
["2026-12-24T09:35:10Z","firewall_block","unknown","203.0.113.77","Port scan pattern blocked"],
["2026-12-24T09:40:00Z","login_success","a.patel","10.0.0.31","Authentication accepted"]
].map(([timestamp,type,user,source_ip,detail])=>({timestamp,type,user,source_ip,detail}));

function escapeHTML(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function analyze(data){
  const byIP = {};
  data.forEach(e=>{(byIP[e.source_ip] ||= []).push(e);});
  const out=[];
  Object.entries(byIP).forEach(([ip,arr])=>{
    const fails=arr.filter(e=>e.type==="login_failed").length;
    const success=arr.filter(e=>e.type==="login_success").length;
    const blocked=arr.filter(e=>e.type==="firewall_block").length;
    const process=arr.filter(e=>e.type==="process_alert").length;
    if(fails>=3) out.push({severity:"HIGH",name:"Repeated failed authentication",ip,count:fails,recommendation:"Review account activity; verify whether the sign-in was expected."});
    if(fails>=3 && success>=1) out.push({severity:"HIGH",name:"Failed logins followed by success",ip,count:fails+success,recommendation:"Validate the successful session and check account activity."});
    if(blocked>=2) out.push({severity:"MEDIUM",name:"Repeated firewall blocks",ip,count:blocked,recommendation:"Review firewall context and confirm whether the source is expected."});
    if(process>=1) out.push({severity:"MEDIUM",name:"Endpoint process alert",ip,count:process,recommendation:"Review process ancestry, command line and endpoint context."});
  });
  return out;
}
function countType(type){return events.filter(e=>e.type===type).length;}
function render(){
  findings=analyze(events);
  $("totalEvents").textContent=events.length;
  $("flaggedEvents").textContent=findings.reduce((n,f)=>n+f.count,0);
  $("uniqueSources").textContent=new Set(events.map(e=>e.source_ip)).size;
  $("failedLogins").textContent=countType("login_failed");
  $("donutTotal").textContent=events.length;
  $("findingCount").textContent=`${findings.length} findings`;
  const types=["login_failed","login_success","file_access","firewall_block","process_alert"];
  const counts=types.map(t=>countType(t));
  const total=counts.reduce((a,b)=>a+b,0)||1;
  let start=0; const segments=counts.map((n,i)=>{const a=start;start+=n/total*100;return `${palette[i]} ${a}% ${start}%`;});
  $("donut").style.background=`conic-gradient(${segments.join(",")})`;
  $("legend").innerHTML=types.map((t,i)=>`<div class="legend-row"><span class="legend-label"><i class="dot" style="background:${palette[i]}"></i>${t.replaceAll("_"," ")}</span><b>${counts[i]}</b></div>`).join("");
  const grouped=[
    ["Repeated failed logins",events.filter(e=>e.type==="login_failed").length,"⌁"],
    ["Successful authentications",countType("login_success"),"✓"],
    ["Firewall blocks",countType("firewall_block"),"⊘"],
    ["Endpoint process alerts",countType("process_alert"),"⌘"]
  ];
  $("summaryList").innerHTML=grouped.map(([name,n,sym])=>`<div class="summary-item"><span class="summary-symbol">${sym}</span><div><strong>${name}</strong><small>Observed in loaded dataset</small></div><span class="summary-number">${n}</span></div>`).join("");
  $("findingsBody").innerHTML=findings.length?findings.map(f=>`<tr><td><span class="severity ${f.severity==="HIGH"?"sev-high":"sev-medium"}">${f.severity}</span></td><td><b>${escapeHTML(f.name)}</b></td><td>${escapeHTML(f.ip)}</td><td>${f.count}</td><td>${escapeHTML(f.recommendation)}</td></tr>`).join(""):`<tr><td colspan="5" class="empty">No rule matches in the current dataset.</td></tr>`;
  renderEvents();
}
function renderEvents(){
  const q=$("searchInput").value.toLowerCase();
  const type=$("typeFilter").value;
  const filtered=events.filter(e=>(type==="all"||e.type===type)&&Object.values(e).join(" ").toLowerCase().includes(q));
  const shown=filtered.slice(0,visibleLimit);
  $("eventsBody").innerHTML=shown.length?shown.map(e=>`<tr><td>${escapeHTML(e.timestamp)}</td><td><b>${escapeHTML(e.type)}</b></td><td>${escapeHTML(e.user)}</td><td>${escapeHTML(e.source_ip)}</td><td>${escapeHTML(e.detail)}</td><td><span class="severity ${e.type==="login_failed"||e.type==="process_alert"?"sev-medium":"sev-low"}">${e.type==="login_failed"||e.type==="process_alert"?"REVIEW":"RECORDED"}</span></td></tr>`).join(""):`<tr><td colspan="6" class="empty">No matching events.</td></tr>`;
  $("eventCountLabel").textContent=`Showing ${shown.length} of ${filtered.length} events`;
}
function toast(msg){const t=$("toast");t.textContent=msg;t.classList.add("show");setTimeout(()=>t.classList.remove("show"),2600);}
function csvParse(text){
  const lines=text.trim().split(/\r?\n/); if(lines.length<2) throw new Error("CSV needs a header and at least one data row.");
  const headers=lines[0].split(",").map(x=>x.trim().toLowerCase());
  const required=["timestamp","type","user","source_ip","detail"];
  if(!required.every(h=>headers.includes(h))) throw new Error("CSV must include: timestamp,type,user,source_ip,detail");
  return lines.slice(1).filter(Boolean).map(line=>{
    const cols=line.split(","); const obj={};headers.forEach((h,i)=>obj[h]=(cols[i]||"").trim());
    return Object.fromEntries(required.map(k=>[k,obj[k]||"unknown"]));
  });
}
$("fileInput").addEventListener("change",async e=>{
  const file=e.target.files[0];if(!file)return;
  try{const text=await file.text();events=csvParse(text);visibleLimit=8;render();toast(`Loaded ${events.length} events from ${file.name}`);}
  catch(err){toast(err.message);}
  e.target.value="";
});
$("searchInput").addEventListener("input",renderEvents);
$("typeFilter").addEventListener("change",renderEvents);
$("showAll").addEventListener("click",()=>{visibleLimit=visibleLimit===8?events.length:8;renderEvents();$("showAll").textContent=visibleLimit===8?"Show all events":"Show fewer events";});
function download(name,content,type="text/plain"){const blob=new Blob([content],{type});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download=name;a.click();URL.revokeObjectURL(a.href);}
$("downloadReport").addEventListener("click",()=>{
 const lines=["SENTINELLOG SECURITY INVESTIGATION SUMMARY",`Generated: ${new Date().toISOString()}`,`Total events: ${events.length}`,`Unique source IPs: ${new Set(events.map(e=>e.source_ip)).size}`,`Failed logins: ${countType("login_failed")}`,"","DETECTION FINDINGS",...findings.map(f=>`${f.severity} | ${f.name} | ${f.ip} | events=${f.count} | Review: ${f.recommendation}`),"","ANALYST NOTE: Rule matches are leads for investigation, not proof of compromise. Validate context and authorization before response."];
 download("sentinel-log-investigation-report.txt",lines.join("\n"));toast("Investigation report exported.");
});
$("exportFindings").addEventListener("click",()=>{
 const rows=[["severity","detection","source_ip","events","recommendation"],...findings.map(f=>[f.severity,f.name,f.ip,f.count,f.recommendation])];
 download("sentinel-log-findings.csv",rows.map(r=>r.map(v=>`"${String(v).replaceAll('"','""')}"`).join(",")).join("\n"),"text/csv");toast("Findings exported.");
});
$("todayLabel").textContent=new Intl.DateTimeFormat(undefined,{dateStyle:"medium"}).format(new Date()).toUpperCase();
events=sample;render();
