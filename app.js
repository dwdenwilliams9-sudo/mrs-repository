/* MRS Repository – app logic.
   Everything in this repository is encrypted (AES-256-GCM): the document list (library.enc.json) and every document (files/<section>/<id>.bin).
   keys.json holds no access codes, only the repository key locked under each person's code (PBKDF2-SHA256, 400,000 rounds). */
"use strict";
{
/* ---------- sections (tabs) ---------- */
const CATS=[
 {id:"course-manuals",name:"Course Manuals",blurb:"Course manuals and learner guides for MRS training courses.",
  ic:'<path d="M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2V5z"/><path d="M4 19a2 2 0 0 1 2-2h13v4H6a2 2 0 0 1-2-2z"/><path d="M8 7h7M8 10h5"/>'},
 {id:"mrs-code",name:"MRS Code",blurb:"The MRS Code and related rules and standards.",
  ic:'<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5l8-3z"/><path d="M8.5 12l2.5 2.5L16 9.5"/>'},
 {id:"qm-forms",name:"QM Forms",blurb:"Quality management forms, registers and templates.",
  ic:'<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 3v3h6V3"/><path d="M8.5 11h7M8.5 15h7"/>'},
 {id:"agreements",name:"Agreements",blurb:"Agreements and contracts with member mines and other parties.",
  ic:'<path d="M3 12l4-4 5 3 5-3 4 4-9 7-9-7z"/><path d="M12 11v8"/>'}
];
const ROLE={admin:"Administrator",input:"Data input",view:"View only"};
const SVG=p=>`<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${p}</svg>`;
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const $=s=>document.querySelector(s);
const LS={get(k){try{return localStorage.getItem("mrsrep."+k)}catch(e){return null}},set(k,v){try{v==null?localStorage.removeItem("mrsrep."+k):localStorage.setItem("mrsrep."+k,v)}catch(e){}}};
const SS={get(k){try{return sessionStorage.getItem("mrsrep."+k)}catch(e){return null}},set(k,v){try{v==null?sessionStorage.removeItem("mrsrep."+k):sessionStorage.setItem("mrsrep."+k,v)}catch(e){}}};

/* ---------- crypto ---------- */
const ub=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const b64=buf=>{const u=buf instanceof Uint8Array?buf:new Uint8Array(buf);let s="";for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s)};
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
let KEYS=null,K=null,KRAW=null,ME=null,LIB={updated:"",docs:[]},CUR="home",Q="",QUEUE=[];
async function wrapKey(code,salt,iter){
 const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(code),"PBKDF2",false,["deriveKey"]);
 return crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:iter,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
async function unlock(u,code){
 const wk=await wrapKey(code,ub(u.s),KEYS.iter);
 const raw=await crypto.subtle.decrypt({name:"AES-GCM",iv:ub(u.i)},wk,ub(u.w));
 return new Uint8Array(raw);
}
async function lockFor(code){ /* repository key locked under a new code */
 const s=rnd(16),i=rnd(12),wk=await wrapKey(code,s,KEYS.iter);
 return {s:b64(s),i:b64(i),w:b64(await crypto.subtle.encrypt({name:"AES-GCM",iv:i},wk,KRAW))};
}
const useKey=async raw=>{KRAW=raw;K=await crypto.subtle.importKey("raw",raw,"AES-GCM",false,["encrypt","decrypt"])};
const enc=async bytes=>{const i=rnd(12),c=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:i},K,bytes)),o=new Uint8Array(12+c.length);o.set(i);o.set(c,12);return o};
const dec=async buf=>{const u=new Uint8Array(buf);return crypto.subtle.decrypt({name:"AES-GCM",iv:u.subarray(0,12)},K,u.subarray(12))};

/* ---------- load ---------- */
/* This repository is public, so anyone can download the locked files and try codes on them. Only a long code keeps them shut. */
const weak=c=>c.length<12||!/[a-z]/i.test(c)||!/\d/.test(c)||new Set(c.toLowerCase()).size<6;
let OFFCOPY=false;   // true when the list or the access codes shown are the copy on this device: nothing may be saved over the real ones then
const getJSON=async p=>{const r=await fetch(p+"?t="+Date.now(),{cache:"no-store"});if(!r.ok)throw new Error(p+" "+r.status);if(r.headers.get("X-Offline-Copy"))OFFCOPY=true;return r.json()};
async function loadLib(){
 try{const e=await getJSON("library.enc.json");LIB=JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:ub(e.i)},K,ub(e.d))))}
 catch(e){if(!/ 404$/.test(e.message))OFFCOPY=true;LIB={updated:"",docs:[]}}
 LIB.docs=Array.isArray(LIB.docs)?LIB.docs:[];
 LIB.people=LIB.people&&typeof LIB.people==="object"?LIB.people:{};
 if(!OFFCOPY&&navigator.serviceWorker)navigator.serviceWorker.ready.then(r=>r.active&&r.active.postMessage({type:"keep",files:LIB.docs.map(d=>`files/${d.cat}/${d.id}.bin`)})).catch(()=>{});
}
const canInput=()=>ME&&(ME.r==="admin"||ME.r==="input");
const isAdmin=()=>ME&&ME.r==="admin";
const busy=on=>$("#busy").style.display=on?"block":"none";

/* ---------- lock screen ---------- */
function lockScreen(msg){
 K=KRAW=ME=null;$("#nav").hidden=true;$("#who").innerHTML="";
 let pick=LS.get("name")||"";
 if(!KEYS.users.some(u=>u.n===pick))pick="";
 $("#main").innerHTML=`<div class="card lock"><h2>Open MRS Repository</h2><p class="hint">Choose your name and enter your access code.</p>
 <div class="names" role="group" aria-label="Your name">${KEYS.users.map(u=>`<button type="button" data-n="${esc(u.n)}" aria-pressed="${u.n===pick}">${esc(u.n)}</button>`).join("")}</div>
 <form id="lf"><input type="password" id="code" class="code" autocomplete="current-password" placeholder="••••••" aria-label="Access code">
 <div class="err" id="lerr" style="color:var(--bad);font-weight:600;min-height:1.4em;margin:8px 0">${esc(msg||"")}</div>
 <button class="b pri" style="width:100%;justify-content:center">Open</button></form>
 <p style="margin:14px 0 0"><button type="button" class="b sm" id="chg">Change my access code</button></p></div>`;
 $("#chg").onclick=()=>changeCode(pick);
 $("#main").querySelectorAll(".names button").forEach(b=>b.onclick=()=>{pick=b.dataset.n;$("#main").querySelectorAll(".names button").forEach(x=>x.setAttribute("aria-pressed",x===b));$("#code").focus()});
 $("#lf").onsubmit=async e=>{e.preventDefault();
  const code=$("#code").value.trim(),u=KEYS.users.find(x=>x.n===pick);
  if(!u){$("#lerr").textContent="Choose your name first.";return}
  if(!code){$("#lerr").textContent="Enter your access code.";return}
  busy(true);$("#lerr").textContent="Checking…";
  try{await useKey(await unlock(u,code));ME={n:u.n,r:u.r||"view"};LS.set("name",u.n);SS.set("k",b64(KRAW));SS.set("me",JSON.stringify(ME));await start()}
  catch(x){$("#lerr").textContent="That code is not right. Try again.";$("#code").value=""}
  finally{busy(false)}};
}
/* ---------- change my own access code (login screen) ---------- */
function changeCode(pick){
 const hasKey=!!gh().key;
 $("#main").innerHTML=`<div class="card lock"><h2>Change access code</h2><p class="hint">Choose your name, enter your current code and a new one (at least 12 characters, with letters and digits). The new code works on every device within about a minute.</p>
 <div class="names" role="group" aria-label="Your name">${KEYS.users.map(u=>`<button type="button" data-n="${esc(u.n)}" aria-pressed="${u.n===pick}">${esc(u.n)}</button>`).join("")}</div>
 <form id="cf"><label class="f">Current access code<input type="password" id="c0" class="code" autocomplete="current-password"></label>
 <label class="f" style="margin-top:8px">New access code<input type="password" id="c1" class="code" autocomplete="new-password"></label>
 <label class="f" style="margin-top:8px">New access code again<input type="password" id="c2" class="code" autocomplete="new-password"></label>
 ${hasKey?"":'<p class="hint" style="margin-top:10px">This device has no GitHub access key, so it cannot save a new code. Ask Den (or another administrator) to set a new code for you in <b>Data Input → Access</b>.</p>'}
 <div class="err" id="cerr" style="color:var(--bad);font-weight:600;min-height:1.4em;margin:8px 0"></div><div id="cok"></div>
 <div class="row"><button class="b pri"${hasKey?"":" disabled"}>Save new code</button><button type="button" class="b" id="cbk">Back</button></div></form></div>`;
 $("#main").querySelectorAll(".names button").forEach(b=>b.onclick=()=>{pick=b.dataset.n;$("#main").querySelectorAll(".names button").forEach(x=>x.setAttribute("aria-pressed",x===b))});
 $("#cbk").onclick=()=>{K=KRAW=null;lockScreen()};
 $("#cf").onsubmit=async e=>{e.preventDefault();const err=$("#cerr"),c0=$("#c0").value.trim(),c1=$("#c1").value.trim(),c2=$("#c2").value.trim();err.textContent="";
  const u0=KEYS.users.find(x=>x.n===pick);
  if(!u0){err.textContent="Choose your name first.";return}
  if(weak(c1)){err.textContent="Use at least 12 characters, with letters and digits, for example three or four words and a number.";return}
  if(c1!==c2){err.textContent="The two new codes do not match.";return}
  if(c1===c0){err.textContent="The new code is the same as the current one.";return}
  busy(true);
  try{let raw;try{raw=await unlock(u0,c0)}catch(x){throw new Error("That name and current code do not match.")}
   KRAW=raw;KEYS=await getJSON("keys.json").catch(()=>KEYS);const u=KEYS.users.find(x=>x.n===pick);if(!u)throw new Error("Your name is no longer in the list.");
   const prev={...u};Object.assign(u,await lockFor(c1));
   try{await saveKeys(`Access code changed for ${u.n} (by themselves)`)}catch(x){Object.assign(u,prev);throw new Error("Could not save: "+x.message)}
   ["c0","c1","c2"].forEach(id=>$("#"+id).value="");$("#cok").innerHTML='<div class="msg ok">Saved. Use your new code from now on; your old code no longer opens the app.</div>'}
  catch(x){err.textContent=x.message}
  finally{K=KRAW=null;busy(false)}};
}
async function start(){
 await loadLib();
 $("#who").innerHTML=`<span class="nm"><b>${esc(ME.n)}</b></span><button class="b sm" id="lo">Lock</button>`;
 $("#lo").onclick=()=>{SS.set("k",null);SS.set("me",null);lockScreen()};
 $("#nav").hidden=false;CUR=LS.get("tab")||"home";
 if(!tabsList().some(t=>t.id===CUR))CUR="home";
 tabs();render();
}

/* ---------- tabs ---------- */
const tabsList=()=>[{id:"home",name:"Overview"},...CATS,...(canInput()?[{id:"input",name:"Data Input"}]:[])];
const count=c=>LIB.docs.filter(d=>d.cat===c).length;
function tabs(){
 $("#tabs").innerHTML=tabsList().map(t=>`${t.id==="input"?'<span class="sep"></span>':""}<button role="tab" data-t="${t.id}" aria-selected="${t.id===CUR}">${esc(t.name)}${CATS.includes(t)?`<span class="n">${count(t.id)}</span>`:""}</button>`).join("");
 $("#tabs").querySelectorAll("button").forEach(b=>b.onclick=()=>go(b.dataset.t));
 const a=$("#tabs [aria-selected=true]");if(a)a.scrollIntoView({block:"nearest",inline:"nearest"});
}
function go(t){CUR=t;Q="";LS.set("tab",t);tabs();render();window.scrollTo(0,0)}
function render(){
 $("#upd").textContent=LIB.updated?"· updated "+fdate(LIB.updated):"";
 if(CUR==="home")return home();
 if(CUR==="input")return input();
 section(CATS.find(c=>c.id===CUR));
}
const ext=f=>(String(f).split(".").pop()||"").toLowerCase();
const kind=f=>{const e=ext(f);return e==="pdf"?["pdf","PDF"]:/^docx?$/.test(e)?["doc","DOC"]:/^(xlsx?|xlsm|csv)$/.test(e)?["xls","XLS"]:/^pptx?$/.test(e)?["ppt","PPT"]:["","FILE"]};
const size=b=>!b?"":b>1048576?(b/1048576).toFixed(1)+" MB":Math.max(1,Math.round(b/1024))+" KB";
const fdate=d=>{if(!d)return"";const x=new Date(d);return isNaN(x)?esc(d):x.toLocaleDateString("en-ZA",{day:"numeric",month:"short",year:"numeric"})};
const match=(d,q)=>[d.title,d.ref,d.group,d.version,d.file].join(" ").toLowerCase().includes(q);

/* ---------- overview ---------- */
function home(){
 const recent=[...LIB.docs].sort((a,b)=>String(b.added||"").localeCompare(String(a.added||""))).slice(0,6);
 $("#main").innerHTML=`<div class="head"><div><h2>MRS Repository</h2><p>One place for MRS course manuals, the MRS Code, QM forms and agreements. Choose a section to open or download a document.</p></div>
 <input type="search" class="search" id="gq" placeholder="Search all documents…" aria-label="Search all documents"></div>
 <div class="tiles">${CATS.map(c=>`<button class="tile" data-t="${c.id}"><span class="ti">${SVG(c.ic)}</span><span><b>${esc(c.name)}</b><span>${count(c.id)} document${count(c.id)===1?"":"s"}</span></span></button>`).join("")}</div>
 <div id="res">${recent.length?`<div class="grp">Recently added</div><div class="docs">${recent.map(d=>card(d,true)).join("")}</div>`
  :`<div class="card empty"><div class="big">${SVG('<path d="M12 5v14M5 12h14"/>')}</div><h3>The repository is ready for documents</h3><p>No documents have been loaded yet.${canInput()?" Add them on the <b>Data Input</b> tab.":""}</p>${canInput()?'<button class="b pri" id="toin">Go to Data Input</button>':""}</div>`}</div>`;
 $("#main").querySelectorAll(".tile").forEach(b=>b.onclick=()=>go(b.dataset.t));
 const ti=$("#toin");if(ti)ti.onclick=()=>go("input");
 $("#gq").oninput=e=>{const q=e.target.value.trim().toLowerCase();
  if(!q){home();return}
  const hit=LIB.docs.filter(d=>match(d,q));
  $("#res").innerHTML=hit.length?`<div class="grp">${hit.length} found</div><div class="docs">${hit.map(d=>card(d,true)).join("")}</div>`:`<p class="hint">No documents match “${esc(q)}”.</p>`;bindCards()};
 bindCards();
}

/* ---------- a section ---------- */
function section(c){
 const all=LIB.docs.filter(d=>d.cat===c.id);
 $("#main").innerHTML=`<div class="head"><div><h2>${esc(c.name)}</h2><p>${esc(c.blurb)}</p></div>
 ${all.length?`<input type="search" class="search" id="q" placeholder="Search ${esc(c.name)}…" aria-label="Search ${esc(c.name)}">`:""}</div><div id="list"></div>`;
 const draw=()=>{
  if(!all.length){$("#list").innerHTML=`<div class="card empty"><div class="big">${SVG(c.ic)}</div><h3>No ${esc(c.name)} yet</h3><p>Documents for this section will appear here once they are loaded through <b>Data Input</b>.</p></div>`;return}
  const q=Q.toLowerCase(),list=all.filter(d=>!q||match(d,q)).sort((a,b)=>String(a.group||"").localeCompare(String(b.group||""))||String(a.title).localeCompare(String(b.title),undefined,{numeric:true}));
  if(!list.length){$("#list").innerHTML=`<p class="hint">No documents match “${esc(Q)}”.</p>`;return}
  const groups=[...new Set(list.map(d=>d.group||""))];
  $("#list").innerHTML=groups.map(g=>`${groups.length>1||g?`<div class="grp">${esc(g||"General")}</div>`:""}<div class="docs">${list.filter(d=>(d.group||"")===g).map(d=>card(d)).join("")}</div>`).join("");
  bindCards();
 };
 draw();
 const qi=$("#q");if(qi)qi.oninput=e=>{Q=e.target.value.trim();draw()};
}
function card(d,showCat){
 const [k,l]=kind(d.file),cat=CATS.find(c=>c.id===d.cat);
 return `<article class="doc"><div class="ic ${k}">${l}</div><h3>${esc(d.title)}</h3>
 <div class="meta">${showCat&&cat?`<span><b>${esc(cat.name)}</b></span>`:""}${d.ref?`<span>Ref <b>${esc(d.ref)}</b></span>`:""}${d.version?`<span>Version <b>${esc(d.version)}</b></span>`:""}${d.date?`<span>${fdate(d.date)}</span>`:""}${d.size?`<span>${size(d.size)}</span>`:""}</div>
 <div class="act">${k==="pdf"?`<button class="b sm pri" data-open="${esc(d.id)}">Open</button>`:""}<button class="b sm${k==="pdf"?"":" pri"}" data-dl="${esc(d.id)}">Download</button></div></article>`;
}
const MIME={pdf:"application/pdf",doc:"application/msword",docx:"application/vnd.openxmlformats-officedocument.wordprocessingml.document",xls:"application/vnd.ms-excel",xlsx:"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",xlsm:"application/vnd.ms-excel.sheet.macroEnabled.12",csv:"text/csv",ppt:"application/vnd.ms-powerpoint",pptx:"application/vnd.openxmlformats-officedocument.presentationml.presentation",txt:"text/plain",png:"image/png",jpg:"image/jpeg",jpeg:"image/jpeg"};
const BLOBS={};
async function blobFor(d){
 if(BLOBS[d.id])return BLOBS[d.id];
 const r=await fetch(`files/${d.cat}/${d.id}.bin`);if(!r.ok)throw new Error("not found ("+r.status+")");
 const url=URL.createObjectURL(new Blob([await dec(await r.arrayBuffer())],{type:MIME[ext(d.file)]||"application/octet-stream"}));
 return BLOBS[d.id]=url;
}
function bindCards(){
 $("#main").querySelectorAll("[data-open],[data-dl]").forEach(b=>b.onclick=async()=>{
  const id=b.dataset.open||b.dataset.dl,d=LIB.docs.find(x=>x.id===id);if(!d)return;
  const w=b.dataset.open?window.open("","_blank"):null;
  busy(true);const t=b.textContent;b.textContent="Opening…";
  try{const url=await blobFor(d);
   if(w){w.location.href=url}else{const a=document.createElement("a");a.href=url;a.download=d.file;document.body.appendChild(a);a.click();a.remove()}}
  catch(e){if(w)w.close();note("Could not open the document: "+e.message)}
  finally{busy(false);b.textContent=t}});
}
function note(t){$("#ovl").innerHTML=`<div class="dlg"><div class="card"><p>${esc(t)}</p><button class="b pri" id="okx">OK</button></div></div>`;$("#okx").onclick=()=>$("#ovl").innerHTML=""}
function ask(t,yes){$("#ovl").innerHTML=`<div class="dlg"><div class="card"><p>${t}</p><div class="row"><button class="b pri" id="yx">Yes</button><button class="b" id="nx">Cancel</button></div></div></div>`;$("#nx").onclick=()=>$("#ovl").innerHTML="";$("#yx").onclick=()=>{$("#ovl").innerHTML="";yes()}}

/* ---------- GitHub (Data Input) ---------- */
function gh(){
 const m=location.hostname.match(/^([^.]+)\.github\.io$/i),p=location.pathname.split("/").filter(Boolean)[0];
 return {owner:m?m[1]:"dwdenwilliams9-sudo",repo:m&&p?p:"mrs-repository",key:LS.get("key")||""};
}
const encPath=p=>p.split("/").map(encodeURIComponent).join("/");
async function api(path,opt){
 if(OFFCOPY&&opt&&opt.method&&opt.method!=="GET")throw new Error("This is the offline copy of the repository. Reload the app while online, then make the change");
 const g=gh();
 const r=await fetch(`https://api.github.com/repos/${g.owner}/${g.repo}/contents/${encPath(path)}`,Object.assign({},opt,{headers:{Authorization:"Bearer "+g.key,Accept:"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"}}));
 if(r.status===404&&(!opt||!opt.method))return null;
 if(!r.ok){let m=r.status+"";try{m=(await r.json()).message||m}catch(e){}throw new Error(m)}
 return r.json();
}
async function putFile(path,bytes,msg){const ex=await api(path);return api(path,{method:"PUT",body:JSON.stringify({message:msg,content:b64(bytes),sha:ex&&ex.sha})})}
async function saveLib(msg){
 LIB.updated=new Date().toISOString();
 const i=rnd(12),d=await crypto.subtle.encrypt({name:"AES-GCM",iv:i},K,new TextEncoder().encode(JSON.stringify(LIB)));
 await putFile("library.enc.json",new TextEncoder().encode(JSON.stringify({i:b64(i),d:b64(d)})),msg);
}
async function saveKeys(msg){await putFile("keys.json",new TextEncoder().encode(JSON.stringify(KEYS,null,1)+"\n"),msg)}

/* ---------- data input ---------- */
const say=(cls,t)=>$("#qmsg").innerHTML=`<div class="msg ${cls}">${t}</div>`;
function input(){
 const g=gh();
 $("#main").innerHTML=`<div class="head"><div><h2>Data Input</h2><p>Add documents to the repository. Choose the section, drop in the files, check the titles and press <b>Add to repository</b>. Each document is encrypted on this device before it is saved. A document with the same file name in the same section is replaced, never doubled.</p></div></div>
 <div class="card">
  <div class="fgrid"><label class="f">Section<select id="cat">${CATS.map(c=>`<option value="${c.id}">${esc(c.name)}</option>`).join("")}</select></label>
  <label class="f">Group (optional)<input type="text" id="grp" list="grps" placeholder="e.g. Rescue Team Member"></label></div>
  <datalist id="grps">${[...new Set(LIB.docs.map(d=>d.group).filter(Boolean))].map(x=>`<option value="${esc(x)}">`).join("")}</datalist>
  <div class="drop" id="drop" tabindex="0" role="button" aria-label="Choose files" style="margin-top:14px">${SVG('<path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>')}<b>Drop files here or tap to choose</b><span class="hint">PDF, Word, Excel or PowerPoint – several at once</span></div>
  <input type="file" id="file" multiple hidden accept=".pdf,.doc,.docx,.xls,.xlsx,.xlsm,.csv,.ppt,.pptx,.txt,.png,.jpg,.jpeg">
  <div id="queue"></div><div id="qmsg"></div>
 </div>
 <div class="card"><h3>Documents in the repository</h3><div id="man"></div></div>
 ${isAdmin()?`<div class="card"><h3>Access codes</h3><p class="hint">Set or change a person's access code, or add someone new. Changes are saved to GitHub and apply on every device.</p><div id="acc"></div></div>`:""}
 <div class="card"><h3>GitHub access key (this device)</h3>
  <p class="hint">Saving to the repository <b>${esc(g.owner)}/${esc(g.repo)}</b> needs a GitHub access key. Enter it once on each device you use for Data Input; it is kept on this device only.</p>
  <div class="fgrid"><label class="f">Access key<input type="password" id="key" autocomplete="off" placeholder="${g.key?"Saved on this device":"github_pat_…"}"></label></div>
  <div class="row" style="margin-top:12px"><button class="b pri" id="savek">Save key</button>${g.key?'<button class="b" id="clrk">Remove key from this device</button>':""}<span class="pill">${g.key?"Key saved":"No key yet"}</span></div>
 </div>`;
 const fi=$("#file"),dr=$("#drop");
 dr.onclick=()=>fi.click();dr.onkeydown=e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();fi.click()}};
 dr.ondragover=e=>{e.preventDefault();dr.classList.add("on")};dr.ondragleave=()=>dr.classList.remove("on");
 dr.ondrop=e=>{e.preventDefault();dr.classList.remove("on");queue(e.dataTransfer.files)};
 fi.onchange=()=>{queue(fi.files);fi.value=""};
 $("#savek").onclick=()=>{const v=$("#key").value.trim();if(!v)return;LS.set("key",v);input()};
 const ck=$("#clrk");if(ck)ck.onclick=()=>{LS.set("key",null);input()};
 drawQueue();manage();if(isAdmin())access();
}
function queue(files){
 for(const f of files)QUEUE.push({f,title:f.name.replace(/\.[^.]+$/,"").replace(/_+/g," ").trim(),ref:"",version:"",date:new Date().toLocaleDateString("en-CA")});
 drawQueue();
}
function drawQueue(){
 if(!QUEUE.length){$("#queue").innerHTML="";return}
 $("#queue").innerHTML=QUEUE.map((q,i)=>`<div class="qrow"><div class="row" style="justify-content:space-between"><span class="fn">${esc(q.f.name)} <span class="hint">(${size(q.f.size)})</span></span><button class="b sm" data-x="${i}">Remove</button></div>
 <div class="fgrid" style="margin-top:8px"><label class="f">Title<input type="text" data-i="${i}" data-k="title" value="${esc(q.title)}"></label><label class="f">Reference no.<input type="text" data-i="${i}" data-k="ref" value="${esc(q.ref)}"></label><label class="f">Version / revision<input type="text" data-i="${i}" data-k="version" value="${esc(q.version)}"></label><label class="f">Document date<input type="date" data-i="${i}" data-k="date" value="${esc(q.date)}"></label></div></div>`).join("")
 +`<div class="row" style="margin-top:14px"><button class="b pri" id="go">Add ${QUEUE.length} document${QUEUE.length===1?"":"s"} to repository</button><button class="b" id="clr">Clear</button></div>`;
 $("#queue").querySelectorAll("input[data-i]").forEach(el=>el.oninput=()=>QUEUE[el.dataset.i][el.dataset.k]=el.value);
 $("#queue").querySelectorAll("[data-x]").forEach(b=>b.onclick=()=>{QUEUE.splice(+b.dataset.x,1);drawQueue()});
 $("#clr").onclick=()=>{QUEUE=[];drawQueue()};
 $("#go").onclick=upload;
}
const hex=u=>[...u].map(x=>x.toString(16).padStart(2,"0")).join("");
async function upload(){
 if(!gh().key){say("bad","Enter the GitHub access key at the bottom of this page first.");return}
 const cat=$("#cat").value,grp=$("#grp").value.trim();
 $("#go").disabled=true;busy(true);let done=0;
 try{
  for(const q of QUEUE){
   say("info",`Encrypting and uploading ${done+1} of ${QUEUE.length}: ${esc(q.f.name)}…`);
   const old=LIB.docs.find(d=>d.cat===cat&&d.file===q.f.name),id=old?old.id:hex(rnd(12));
   await putFile(`files/${cat}/${id}.bin`,await enc(new Uint8Array(await q.f.arrayBuffer())),`Add document to ${cat}`);
   LIB.docs=LIB.docs.filter(d=>d!==old);
   LIB.docs.push({id,cat,file:q.f.name,title:q.title||q.f.name,ref:q.ref,version:q.version,date:q.date,group:grp,size:q.f.size,added:new Date().toISOString(),by:ME.n});
   delete BLOBS[id];done++;
  }
  await saveLib(`Repository: ${done} document${done===1?"":"s"} added to ${cat}`);
  QUEUE=[];tabs();input();
  say("ok",`${done} document${done===1?"":"s"} added. Everyone will see ${done===1?"it":"them"} within about a minute.`);
 }catch(e){say("bad",`Stopped after ${done} document${done===1?"":"s"}: ${esc(e.message)}. Check the access key and try again.`);if(done){try{await saveLib("Repository: partial upload")}catch(x){}}}
 finally{busy(false);const b=$("#go");if(b)b.disabled=false}
}
function manage(){
 if(!LIB.docs.length){$("#man").innerHTML='<p class="hint">No documents yet.</p>';return}
 const rows=[...LIB.docs].sort((a,b)=>a.cat.localeCompare(b.cat)||String(a.title).localeCompare(String(b.title)));
 $("#man").innerHTML=`<div class="scroll"><table><thead><tr><th>Section</th><th>Title</th><th>Group</th><th>File</th><th></th></tr></thead><tbody>${rows.map(d=>`<tr><td>${esc((CATS.find(c=>c.id===d.cat)||{}).name||d.cat)}</td><td>${esc(d.title)}</td><td>${esc(d.group||"")}</td><td>${esc(d.file)}</td><td><button class="b sm" data-del="${esc(d.id)}">Remove</button></td></tr>`).join("")}</tbody></table></div>`;
 $("#man").querySelectorAll("[data-del]").forEach(b=>b.onclick=()=>{
  if(!gh().key){say("bad","Enter the GitHub access key at the bottom of this page first.");return}
  const d=LIB.docs.find(x=>x.id===b.dataset.del);if(!d)return;
  ask(`Remove “${esc(d.title)}” from the repository?`,async()=>{
   busy(true);
   try{const p=`files/${d.cat}/${d.id}.bin`,ex=await api(p);
    if(ex)await api(p,{method:"DELETE",body:JSON.stringify({message:"Remove document",sha:ex.sha})});
    LIB.docs=LIB.docs.filter(x=>x!==d);await saveLib("Repository: document removed");tabs();input();say("ok","Document removed.")}
   catch(e){say("bad","Could not remove: "+esc(e.message))}finally{busy(false)}});
 });
}
function access(){
 $("#acc").innerHTML=`<div class="scroll"><table><thead><tr><th>Name</th><th>Email</th><th>Access</th><th></th></tr></thead><tbody>${KEYS.users.map((u,i)=>`<tr><td><b>${esc(u.n)}</b></td><td>${esc(LIB.people[u.n]||"")}</td><td><select data-r="${i}" style="min-height:36px;width:auto">${Object.entries(ROLE).map(([k,v])=>`<option value="${k}"${(u.r||"view")===k?" selected":""}>${v}</option>`).join("")}</select></td><td><div class="row"><button class="b sm" data-c="${i}">Set code</button>${u.n===ME.n?"":`<button class="b sm" data-rm="${i}">Remove</button>`}</div></td></tr>`).join("")}</tbody></table></div>
 <div class="row" style="margin-top:12px"><button class="b" id="addu">Add a person</button></div><div id="amsg"></div>`;
 const amsg=(c,t)=>$("#amsg").innerHTML=`<div class="msg ${c}">${t}</div>`;
 const commit=async(msg,ok)=>{if(!gh().key){amsg("bad","Enter the GitHub access key at the bottom of this page first.");return false}
  busy(true);try{await saveKeys(msg);amsg("ok",ok);return true}catch(e){amsg("bad","Could not save: "+esc(e.message));return false}finally{busy(false)}};
 const codeDlg=(title,withName,cb)=>{
  $("#ovl").innerHTML=`<div class="dlg"><div class="card"><h3>${esc(title)}</h3>${withName?'<label class="f">Name<input type="text" id="dn" autocomplete="off"></label><label class="f" style="margin-top:8px">Email address<input type="text" id="dm" autocomplete="off" inputmode="email"></label>':""}
  <label class="f" style="margin-top:8px">New access code (at least 12 characters, with letters and digits)<input type="text" id="dc" class="code" autocomplete="off"></label>
  <div class="err" id="de" style="color:var(--bad);font-weight:600;min-height:1.4em;margin:8px 0"></div><div class="row"><button class="b pri" id="dok">Save</button><button class="b" id="dno">Cancel</button></div></div></div>`;
  $("#dno").onclick=()=>$("#ovl").innerHTML="";
  $("#dok").onclick=async()=>{const c=$("#dc").value.trim(),n=withName?$("#dn").value.trim().toUpperCase():"",m=withName?$("#dm").value.trim().toLowerCase():"";
   if(withName&&(!n||KEYS.users.some(u=>u.n===n))){$("#de").textContent=n?"That name is already in the list.":"Enter a name.";return}
   if(weak(c)){$("#de").textContent="Use at least 12 characters, with letters and digits, for example three or four words and a number.";return}
   $("#ovl").innerHTML="";await cb(c,n,m)};
 };
 $("#acc").querySelectorAll("[data-c]").forEach(b=>b.onclick=()=>{const u=KEYS.users[+b.dataset.c];
  codeDlg("Access code for "+u.n,false,async c=>{const prev={...u};Object.assign(u,await lockFor(c));if(!await commit(`Access code changed for ${u.n}`,`${esc(u.n)}'s new code is saved. Give it to them; it works on every device within about a minute.`))Object.assign(u,prev);access()})});
 $("#acc").querySelectorAll("[data-r]").forEach(s=>s.onchange=async()=>{const u=KEYS.users[+s.dataset.r],prev=u.r;u.r=s.value;if(!await commit(`Access level changed for ${u.n}`,`${esc(u.n)} is now ${ROLE[u.r]}.`))u.r=prev;access()});
 $("#acc").querySelectorAll("[data-rm]").forEach(b=>b.onclick=()=>{const i=+b.dataset.rm,u=KEYS.users[i];
  ask(`Remove ${esc(u.n)}'s access? Their code will stop working.`,async()=>{KEYS.users.splice(i,1);if(await commit(`Access removed for ${u.n}`,`${esc(u.n)} removed.`)){delete LIB.people[u.n];try{await saveLib("Repository: person removed")}catch(e){}}else KEYS.users.splice(i,0,u);access()})});
 $("#addu").onclick=()=>codeDlg("Add a person",true,async(c,n,m)=>{const u={n,r:"view",...await lockFor(c)};KEYS.users.push(u);if(await commit(`Access added for ${n}`,`${esc(n)} added with view-only access.`)){if(m){LIB.people[n]=m;try{await saveLib("Repository: person added")}catch(e){}}}else KEYS.users.pop();access()});
}

/* ---------- start ---------- */
(async()=>{
 try{KEYS=await getJSON("keys.json")}catch(e){$("#main").innerHTML='<div class="card lock"><h2>Could not load</h2><p class="hint">Check your internet connection and open the app again.</p></div>';return}
 const k=SS.get("k"),me=SS.get("me");
 if(k&&me){try{ME=JSON.parse(me);const u=KEYS.users.find(x=>x.n===ME.n);if(!u)throw 0;ME.r=u.r||"view";await useKey(ub(k));await start();return}catch(e){SS.set("k",null);SS.set("me",null)}}
 lockScreen();
})();
if("serviceWorker" in navigator&&isSecureContext)navigator.serviceWorker.register("sw.js").catch(()=>{});
}
