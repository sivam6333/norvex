var CFG={API:'/api'};
var token='';
var sessionOk=false,lastReport=null,curRoute='';
var $=function(s){return document.querySelector(s)},$$=function(s){return[].slice.call(document.querySelectorAll(s))};
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function num(v){return v==null||v===''||isNaN(Number(v))?'—':Number(v).toLocaleString()}
function fdate(s){if(!s)return'Not recorded';var d=new Date(s);return isNaN(d.getTime())?String(s):d.toLocaleString()}
function jsonInit(body){return{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}}

/* ---------- network + error adapters ---------- */
function netErr(){var e=new Error('Cannot reach the Norvex backend at '+CFG.API+'. Check that it is running.');e.status=0;return e}
function fmtDetail(d,st){
 if(typeof d==='string'&&d)return d;
 if(Array.isArray(d)&&d.length)return d.map(function(x){var loc=(x.loc||[]).slice(1).join('.');return(loc?loc+': ':'')+(x.msg||'invalid value')}).join('; ');
 return'Server error (HTTP '+st+')'}
async function parse(r){var d=null;try{var t=await r.text();d=t?JSON.parse(t):{}}catch(e){d=null}
 if(!r.ok){var err=new Error(fmtDetail(d&&d.detail,r.status));err.status=r.status;throw err}
 if(d===null){var e2=new Error('The server returned an unreadable response.');e2.status=r.status;throw e2}
 return d}
async function request(path,init){
 
 init=init||{};var r;
 try{r=await fetch(CFG.API+path,Object.assign({},init,{headers:Object.assign({Authorization:'Bearer '+token},init.headers||{})}))}catch(e){throw netErr()}
 return parse(r)}

/* ---------- the ONLY place that talks to the backend ---------- */
var api={
 health:async function(){var r;try{r=await fetch(CFG.API+'/health')}catch(e){throw netErr()}return parse(r)},
 login:async function(username,password){var r;try{r=await fetch(CFG.API+'/auth/login',jsonInit({username:username,password:password}))}catch(e){throw netErr()}return parse(r)},
 me:function(){return request('/auth/me')},
 stats:function(){return request('/stats')},
 ingestCsv:function(file){return request('/ingest/csv',{method:'POST',headers:{'Content-Type':'text/csv'},body:file})},
 cases:function(p){return request('/cases?'+new URLSearchParams(p))},
 saveVerdict:function(id,verdict,reason){return request('/cases/'+encodeURIComponent(id)+'/verdict',jsonInit({verdict:verdict,reason:reason}))},
 memorySearch:function(q){return request('/memory/search?q='+encodeURIComponent(q))},
 consolidate:function(){return request('/memory/consolidate?limit=200',{method:'POST'})},
 investigate:function(query){return request('/investigate',jsonInit({query:query,top_k:10,max_hops:2}))},
 audit:function(){return request('/audit?limit=100')}};

/* ---------- helpers ---------- */
function showErr(m){var e=$('#err');e.hidden=!m;e.textContent=m||''}
function msg(id,t,warn){var e=$(id);e.hidden=!t;e.className='msg'+(warn?' w':'');e.textContent=t||''}
function loginMsg(t){var e=$('#le');e.hidden=!t;e.textContent=t||''}
function clearSession(){token='';sessionOk=false;lastReport=null;
 ['#clist','#mr','#ir','#ar','#gp'].forEach(function(s){$(s).innerHTML=''});['#im','#cm','#cn'].forEach(function(s){msg(s,'')});showErr('')}
function expire(m){clearSession();loginMsg(m||'Your session has expired. Please sign in again.');if(location.hash==='#signin')route();else location.hash='signin'}
async function guard(btn,label,fn){var t=btn.textContent;btn.disabled=true;if(label)btn.textContent=label;showErr('');
 try{return await fn()}catch(e){if(e.status===401){expire();return null}showErr(e.message);return null}finally{btn.disabled=false;btn.textContent=t}}
async function ensureSession(){if(sessionOk)return true;
 try{await api.me();sessionOk=true;return true}catch(e){if(e.status===401||e.status===403)expire();else showErr(e.message);return false}}
function preview(v){var raw=typeof v==='string'?v:JSON.stringify(v==null?'No data':v,null,2),p=null;
 if(v&&typeof v==='object')p=v;else if(typeof v==='string'){var i=v.indexOf('{');if(i>=0)try{p=JSON.parse(v.slice(i))}catch(e){}}
 var en=p&&typeof p==='object'&&!Array.isArray(p)?Object.entries(p).slice(0,8):[];
 var lab=function(k){return k.replace(/_/g,' ').replace(/\b\w/g,function(c){return c.toUpperCase()})};
 return(en.length?'<div class="fields">'+en.map(function(e){var x=e[1];return'<div><small>'+esc(lab(e[0]))+'</small>'+esc(x==null||x===''?'Not available':typeof x==='object'?JSON.stringify(x):x)+'</div>'}).join('')+'</div>':'<p class="sub" style="margin:0">'+esc(raw)+'</p>')+'<details><summary>View original stored data</summary><pre>'+esc(p?JSON.stringify(p,null,2):raw)+'</pre></details>'}
function vtag(v){return'<span class="tg'+(v==='malicious'?' b':v==='suspicious'||v==='inconclusive'?' s':'')+'">'+esc(v||'No verdict')+'</span>'}
function idList(label,ids){ids=ids||[];return ids.length?'<details><summary>'+esc(label)+' ('+ids.length+')</summary><pre>'+esc(ids.join('\n'))+'</pre></details>':''}

/* ---------- health + stats ---------- */
function showHealth(h,fail){var ok=!!(h&&h.ready),det=h?'API '+h.api+' · Postgres '+h.postgres+' · Neo4j '+h.neo4j:(fail||'Backend unreachable');
 $$('[data-health-dot]').forEach(function(d){d.classList.toggle('ok',ok)});
 $$('[data-health-text]').forEach(function(d){d.textContent=ok?'All systems operational':det});
 $$('[data-health-conn]').forEach(function(d){d.textContent=ok?'Connected':(h?'Degraded':'Unreachable');d.title=det});
 $$('[data-health-label]').forEach(function(d){d.textContent=ok?'Healthy':(h?'Degraded':'Unreachable');d.title=det;d.style.color=ok?'var(--acc)':'var(--warn)'})}
async function refresh(){var h=null,f='';
 try{h=await api.health()}catch(e){f=e.message}
 showHealth(h,f);
 if(token&&sessionOk){try{var s=await api.stats();$$('[data-stat]').forEach(function(el){el.textContent=num(s[el.dataset.stat])});showErr('')}
  catch(e){if(e.status===401){expire();return}showErr(e.message);$$('[data-stat]').forEach(function(el){el.textContent='—'})}}}
$('#rf').addEventListener('click',function(){var id=curRoute;refresh();if(loaders[id]&&id!=='overview')loaders[id]()});

/* ---------- auth ---------- */
$('#lf').addEventListener('submit',function(e){e.preventDefault();
 guard($('#lb'),'Signing in…',async function(){loginMsg('');
  try{var d=await api.login($('#u').value,$('#p').value);token=d.access_token;sessionOk=false;$('#p').value='';location.hash='overview'}
  catch(x){loginMsg(x.message)}})});
$('#so').addEventListener('click',async function(){try{await request('/auth/logout',{method:'POST'})}finally{clearSession();location.replace(location.pathname)}});

/* ---------- datasets ---------- */
var file=null;
$('#f').addEventListener('change',function(e){file=e.target.files[0]||null;$('#fn').textContent=file?file.name+' · '+(file.size/1048576).toFixed(2)+' MiB':'';$('#imp').disabled=!file;msg('#im','')});
function n0(v){return v==null?'n/a':num(v)}
$('#imp').addEventListener('click',function(){if(!file)return;
 if(!/\.csv$/i.test(file.name)){msg('#im','Only .csv files are supported.',1);return}
 if(file.size>8*1048576){msg('#im','This file is larger than the 8 MiB limit.',1);return}
 guard(this,'Importing…',async function(){var r=await api.ingestCsv(file);
  msg('#im','Imported '+n0(r.ingested)+' new rows. Skipped '+n0(r.duplicates_skipped)+' duplicates. Cases touched: '+n0(r.cases_touched)+'. Evidence created: '+n0(r.evidence_created)+'. Memory records created: '+n0(r.memory_records_created)+'. Synthetic rows: '+n0(r.synthetic_records)+'. '+(r.message||''));
  await refresh()})});

/* ---------- cases ---------- */
var cs={offset:0,total:0};
async function loadCases(){
 var lim=Number($('#cl').value);$('#cc').textContent='Loading cases…';
 var d=await guard($('#cr'),null,function(){return api.cases({q:$('#cq').value,verdict:$('#cv').value,status:$('#cs').value,limit:lim,offset:cs.offset})});
 if(!d){$('#cc').textContent='Cases could not be loaded.';return}
 cs.total=Number(d.total||0);var items=d.items||[];
 $('#cc').textContent=num(cs.total)+' matching cases';
 $('#clist').innerHTML=items.length?items.map(function(c){return'<div class="item"><div class="head"><b>'+esc(c.title||'Untitled case')+'</b><span>'+esc((c.status||'Unknown status')+' · '+(c.severity||'Unknown severity')+' · '+(c.verdict||'No verdict')+' · '+fdate(c.created_at))+'</span></div>'+(c.synthetic?'<div><span class="tg s">Synthetic case</span></div>':'')+preview(c.description||'No description available.')+'<div class="uu">Case UUID <code>'+esc(c.case_uuid)+'</code><button class="btn sm cpy" data-id="'+esc(c.case_uuid)+'">Copy ID</button></div><div class="vf"><select aria-label="Verdict"><option value="" selected disabled>Select verdict</option><option>benign</option><option>suspicious</option><option>malicious</option><option>inconclusive</option></select><input placeholder="Reason for analyst decision (at least 3 characters)" aria-label="Reason"><button class="btn sm sv" data-id="'+esc(c.case_uuid)+'">Save verdict</button></div></div>'}).join(''):'<div class="item"><b style="font-weight:500">No matching cases found.</b><span class="sub">Try changing your search or filters.</span></div>';
 var pages=Math.max(1,Math.ceil(cs.total/lim));$('#cpg').textContent=cs.total?'Page '+(Math.floor(cs.offset/lim)+1)+' of '+pages:'';
 $('#cp').disabled=cs.offset===0;$('#cn2').disabled=cs.offset+lim>=cs.total}
['cq','cv','cs','cl'].forEach(function(i){$('#'+i).addEventListener('input',function(){cs.offset=0;loadCases()})});
$('#cr').addEventListener('click',loadCases);
$('#cp').addEventListener('click',function(){cs.offset=Math.max(0,cs.offset-Number($('#cl').value));loadCases()});
$('#cn2').addEventListener('click',function(){cs.offset+=Number($('#cl').value);loadCases()});
$('#clist').addEventListener('click',function(e){var b=e.target.closest('button');if(!b)return;
 if(b.classList.contains('cpy')){try{navigator.clipboard.writeText(b.dataset.id)}catch(x){}b.textContent='Copied'}
 if(b.classList.contains('sv')){var box=b.parentNode,v=box.querySelector('select').value,inp=box.querySelector('input'),reason=inp.value.trim();
  if(!v){msg('#cm','Choose a verdict before saving. Verdicts are never applied automatically.',1);return}
  if(reason.length<3){msg('#cm','Enter a reason of at least 3 characters.',1);inp.focus();return}
  guard(b,'Saving…',async function(){var r=await api.saveVerdict(b.dataset.id,v,reason);msg('#cm','Saved '+r.verdict+' verdict for case '+r.case_uuid+'. '+(r.note||''));await loadCases();await refresh()})}});

/* ---------- memory ---------- */
function modeLabel(m){return m==='hybrid'?'Hybrid (exact indicators + semantic)':m==='keyword_fallback'?'Keyword fallback (semantic search unavailable)':String(m||'Unknown')}
function memSearch(){var q=$('#mq').value.trim();if(!q){msg('#cn','Enter an IP address, port or search phrase.',1);return}msg('#cn','');
 guard($('#ms'),'Searching…',async function(){var d=await api.memorySearch(q),r=d.results||[],terms=(d.filters&&d.filters.exact_terms)||[];
 $('#mr').innerHTML='<div class="cols3" style="margin:18px 0"><div class="panel glass" style="padding:14px 18px"><small class="sub">Search mode</small><br><b style="font-weight:500">'+esc(modeLabel(d.mode))+'</b></div><div class="panel glass" style="padding:14px 18px"><small class="sub">Retrieved records</small><br><b style="font-weight:500">'+r.length+'</b></div>'+(terms.length?'<div class="panel glass" style="padding:14px 18px"><small class="sub">Indicator terms used</small><br><b class="mono" style="font-weight:500;overflow-wrap:anywhere">'+esc(terms.join(', '))+'</b></div>':'')+'</div>'+
 (r.length?r.map(function(m){var ex=m.match_type==='exact',sem=m.match_type==='semantic',ver=m.verification_status==='verified'&&m.confidence!=null;
  return'<div class="item"><div class="head"><b>'+esc(String(m.memory_type||'Memory').replace(/_/g,' '))+'</b><span class="tg'+(ex?'':' s')+'">'+(ex?'Indicator text match':sem?'Semantic retrieval match':esc(m.match_type||'Match type unknown'))+'</span></div><div class="fields">'+(sem?'<div><small>Retrieval similarity</small>'+Number(m.score).toFixed(3)+'</div>':'')+'<div><small>Verification</small>'+esc(m.verification_status||'Unknown')+'</div><div><small>Confidence</small>'+(ver?Number(m.confidence).toFixed(2):'Not assessed')+'</div></div>'+preview(m.content)+
  '<div class="uu">Memory <code>'+esc(m.memory_uuid)+'</code></div><div class="uu">Case '+(m.case_uuid?'<code>'+esc(m.case_uuid)+'</code>':'<span>not provided by this backend version</span>')+'</div>'+(Array.isArray(m.source_references)?(m.source_references.length?idList('Source event IDs',m.source_references):'<div class="uu">Source events: none recorded</div>'):'<div class="uu">Source events: not provided by this backend version</div>')+'</div>'}).join(''):'<p class="sub">No matching memory records found.</p>')+
 '<p class="tiny">Similarity shows how closely the search text matches stored memory. It is not a probability of malicious activity or a threat-confidence score. Indicator text matching is a text search, so short values such as ports can match unrelated text.</p>'})}
$('#ms').addEventListener('click',memSearch);$('#mq').addEventListener('keydown',function(e){if(e.key==='Enter')memSearch()});
$('#con').addEventListener('click',function(){guard(this,'Consolidating…',async function(){var r=await api.consolidate();msg('#cn','Processed '+n0(r.processed)+'; remaining '+n0(r.remaining)+'. '+(r.message||''))})});

/* ---------- graph (shared by Investigation and Knowledge Graph) ---------- */

function drawGraph(sid,did,gr){
 var el=$('#'+sid),de=$('#'+did),sel=null,CAP=60;
 var all=gr.nodes||[],allE=gr.edges||[];
 var ns=all.slice(0,CAP),ids={};

 ns.forEach(function(n){ids[String(n.id)]=1});

 var es=allE.filter(function(e){
  return ids[String(e.source)]&&ids[String(e.target)];
 });
 var omitted=allE.length-es.length;
 var capped=all.length>ns.length;
 var warn=capped||omitted>0;

 var note=(capped?
  'Showing the first '+ns.length+' of '+all.length+' nodes. ':
  'Showing all '+all.length+' nodes. ')+
  (omitted?
  omitted+' of '+allE.length+' edges omitted because an endpoint is not displayed.':
  'Showing all available connections.');

 var noteHtml='<p class="tiny" style="color:'+
  (warn?'var(--warn)':'var(--mute)')+'">'+esc(note)+'</p>';

 var W=2200,H=2200;
 var cx=W/2,cy=H/2;
 var pos={};
 var degree={};

 ns.forEach(function(n){
  degree[String(n.id)]=0;
 });

 // Count actual connections for each entity
 es.forEach(function(e){
  degree[String(e.source)]++;
  degree[String(e.target)]++;
 });

 // Select the most-connected entity as the central hub.
 // Prefer an IP address when connection counts are equal.
 var hub=ns.slice().sort(function(a,b){
  var diff=degree[String(b.id)]-degree[String(a.id)];
  if(diff!==0)return diff;

  var aip=String(a.type||'').toLowerCase()==='ip'||
   /^\d{1,3}(\.\d{1,3}){3}$/.test(String(a.value||''));
  var bip=String(b.type||'').toLowerCase()==='ip'||
   /^\d{1,3}(\.\d{1,3}){3}$/.test(String(b.value||''));

  return Number(bip)-Number(aip);
 })[0];

 if(!hub){
  el.innerHTML='<p class="sub">No graph entities available.</p>';
  return;
 }

 var hubId=String(hub.id);

 // Keep the hub in the centre.
 pos[hubId]={x:cx,y:cy};

 // Arrange all remaining entities in concentric rings.
 var remaining=ns.filter(function(n){
  return String(n.id)!==hubId;
 });

 // Put highly connected entities closer to the centre.
 remaining.sort(function(a,b){
  return degree[String(b.id)]-degree[String(a.id)];
 });

 var rings=[
 {radius:280,capacity:8},
 {radius:520,capacity:16},
 {radius:760,capacity:24},
 {radius:980,capacity:32}
 ];

 var cursor=0;

 rings.forEach(function(ring,ringIndex){
  var count=Math.min(
   ring.capacity,
   remaining.length-cursor
  );

  if(count<=0)return;

  for(var i=0;i<count;i++){
   var n=remaining[cursor+i];

   // Distribute nodes evenly around the ring.
   var angle=-Math.PI/2+
    (2*Math.PI*i/count)+
    (ringIndex%2)*Math.PI/count;

   pos[String(n.id)]={
    x:cx+Math.cos(angle)*ring.radius,
    y:cy+Math.sin(angle)*ring.radius
   };
  }

  cursor+=count;
 });

 function lbl(e){
  return e.type||e.label||e.relationship||'';
 }

 function near(a,b){
  return a===b||es.some(function(e){
   return(
    (String(e.source)===String(a)&&String(e.target)===String(b))||
    (String(e.target)===String(a)&&String(e.source)===String(b))
   );
  });
 }

 function paint(){
  var s='<svg viewBox="0 0 '+W+' '+H+
   '" role="img" aria-label="Radial entity relationship graph">';

  // Draw actual relationships without cluttering the graph
  es.forEach(function(e){
   var a=pos[String(e.source)];
   var b=pos[String(e.target)];

   if(!a||!b)return;

   var connected=sel!==null&&
    (String(sel)===String(e.source)||
     String(sel)===String(e.target));

   var dim=sel!==null&&!connected;

   s+='<g class="'+(dim?'dim':'')+'">'+
    '<line x1="'+a.x+'" y1="'+a.y+
    '" x2="'+b.x+'" y2="'+b.y+'" '+
    'style="'+(connected?
     'stroke:var(--acc);stroke-width:2.5;':
     '')+'"/>'+
    '</g>';
  });

  // Draw all entity nodes
  ns.forEach(function(n){
   var id=String(n.id);
   var p=pos[id];
   if(!p)return;

   var isHub=id===hubId;
   var isSelected=String(sel)===id;
   var connected=sel===null||near(String(sel),id);
   var v=String(n.value||n.id);
   var cls=(n.historical_match?'':'n')+
    (isSelected?' sel':'');
   var radius=isHub?26:20;
   var labelVisible=isHub||isSelected;
   var shortLabel=v.length>28?v.slice(0,25)+'…':v;

   s+='<g class="'+(connected?'':'dim')+'">'+
    '<circle data-id="'+esc(id)+'" tabindex="0" '+
    'role="button" aria-label="'+esc(v)+'" '+
    'class="'+cls+'" cx="'+p.x+'" cy="'+p.y+
    '" r="'+radius+'">'+
    '<title>'+esc(v)+' ('+esc(n.type||'entity')+')</title>'+
    '</circle>'+
    (labelVisible?
     '<text x="'+p.x+'" y="'+(p.y+(isHub?-38:36))+
     '" text-anchor="middle" '+
     'style="font-size:'+(isHub?'15':'13')+
     'px;font-weight:'+(isHub?'600':'500')+
     ';paint-order:stroke;stroke:rgba(0,0,0,.85);stroke-width:4px;stroke-linejoin:round">'+
     esc(shortLabel)+
     '</text>':'')+
    '</g>';
  });

  // Central hub label
  s+='<text x="'+cx+'" y="'+(cy+48)+
   '" text-anchor="middle" class="ty">'+
   'INVESTIGATED ENTITY</text>';

  s+='</svg>';

  if(matchMedia('(max-width:820px)').matches){
   var count=ns.length, loc={}, side=320, high=count>6?Math.ceil(count/3)*99+18:308;
   ns.forEach(function(n,i){
    var t=2*Math.PI*i/count-Math.PI/2;
    loc[n.id]=count>6?[54+106*(i%3),44+99*Math.floor(i/3)]:
      count===1?[160,142]:[160+100*Math.cos(t),141+100*Math.sin(t)];
   });
   s='<svg class="compactGraph" viewBox="0 0 320 '+high+'" aria-label="Connected entities">';
   es.forEach(function(e){
    var a=loc[e.source],b=loc[e.target];
    s+='<path stroke="#e5a17f" stroke-width="1.6" d="M'+a.join(' ')+' L'+b.join(' ')+'"/>';
   });
   ns.forEach(function(n){
    var p=loc[n.id], on=String(n.id)===String(sel),v=String(n.value||n.id);
    s+='<g transform="translate('+p.join(' ')+')"><circle role="button" tabindex="0" aria-label="'+esc(v)+'" data-id="'+esc(n.id)+'" r="29" style="stroke:#ff9b61;fill:'+(on?'#ff9b61':'#302622')+'"/><text text-anchor="middle" y="5" style="font-size:14px;pointer-events:none;fill:'+(on?'#161514':'#fff6ec')+'">'+esc(String(n.type).slice(0,5))+'</text><text text-anchor="middle" y="46" style="font-size:13px;paint-order:stroke;stroke:#171717;stroke-width:4px;pointer-events:none">'+esc(v.length>13?v.slice(0,11)+'…':v)+'</text></g>';
   });
   s+='</svg>';
  }
  el.innerHTML=s;

  // Preserve existing entity detail functionality
  var n=ns.filter(function(x){
   return String(x.id)===String(sel);
  })[0];

  if(n){
   var mine=es.filter(function(e){
    return String(e.source)===String(n.id)||
     String(e.target)===String(n.id);
   });

   var ev=[];

   mine.forEach(function(e){
    if(e.evidence_event_uuid&&
     ev.indexOf(e.evidence_event_uuid)<0){
     ev.push(e.evidence_event_uuid);
    }
   });

   de.innerHTML=
    '<h2 class="h">Entity details</h2>'+
    '<p class="sub" style="margin:0">Entity type</p>'+
    '<b style="font-weight:500">'+esc(n.type)+'</b>'+
    '<p class="sub" style="margin:10px 0 0">Entity value</p>'+
    '<b class="mono" style="overflow-wrap:anywhere">'+
    esc(n.value)+'</b>'+
    '<p class="sub" style="margin:10px 0 0">Memory status</p>'+
    '<span class="tg'+(n.historical_match?'':' s')+'">'+
    (n.historical_match?'Historical entity':'New query entity')+
    '</span>'+
    (n.graph_traversal==='disabled'?
     '<p class="tiny">Graph traversal was disabled for this investigation.</p>':'')+
    '<p class="sub" style="margin:10px 0 0">Relationships</p>'+
    '<div class="chips">'+
    (mine.map(function(e){
     return '<span class="chip mono">'+
      esc((lbl(e)||'related')+
       (e.origin?' · '+String(e.origin).replace(/_/g,' '):''))+
      '</span>';
    }).join('')||'None')+
    '</div>'+
    idList('Evidence event IDs',ev)+noteHtml;

  }else{
   de.innerHTML=
    '<h2 class="h">Entity details</h2>'+
    '<p class="sub">Select an entity to see its details. '+
    'Direct connections stay highlighted.</p>'+
    '<p><span class="tg">Historical entity</span></p>'+
    '<p><span class="tg s">New query entity</span></p>'+
    noteHtml;
  }
 }

 function pick(id){
  sel=String(sel)===String(id)?null:id;
  paint();
 }

 el.onclick=function(e){
  var c=e.target.closest('circle[data-id]');
  if(c)pick(c.getAttribute('data-id'));
 };

 el.onkeydown=function(e){
  if((e.key==='Enter'||e.key===' ')&&
   e.target.getAttribute&&
   e.target.getAttribute('data-id')){
   e.preventDefault();
   pick(e.target.getAttribute('data-id'));
  }
 };

 paint();
}

/* ---------- investigation ---------- */
function mtag(c){var m=c.match_type,s=Number(c.score);
 if(m==='exact')return'<span class="tg">Exact indicator match</span>';
 if(m==='semantic')return'<span class="tg s">Retrieval similarity '+s.toFixed(3)+'</span>';
 if(m==='keyword')return'<span class="tg s">Keyword match, no similarity score</span>';
 return'<span class="tg s">Match type not provided by this backend version</span>'}
$('#run').addEventListener('click',function(){var q=$('#iq').value.trim();if(q.length<3){showErr('Describe the investigation in at least 3 characters.');return}
 guard(this,'Investigating…',async function(){$('#ir').innerHTML='';var r=await api.investigate(q);lastReport=r;
  var g=r.graph||{nodes:[],edges:[]},hc=r.historical_cases||[],mi=r.matched_indicators||[],ui=r.unmatched_indicators||[],rt=r.retrieval||{};
  $('#ir').innerHTML='<div class="panel glass"><div class="msg w"><b style="font-weight:500">'+esc(r.assessment)+'</b><br><span class="sub">'+esc(r.summary)+'</span></div>'+
  '<div class="stats c4 glass" style="margin-top:14px;background:var(--glass)"><div><small>Historical cases</small><strong>'+hc.length+'</strong></div><div><small>Graph nodes</small><strong>'+g.nodes.length+'</strong></div><div><small>Graph edges</small><strong>'+g.edges.length+'</strong></div><div><small>Unmatched indicators</small><strong>'+ui.length+'</strong></div></div>'+
  '<h2 class="h" style="margin-top:20px">Indicators</h2><div class="chips">'+(mi.map(function(x){return'<span class="chip h mono">'+esc(x)+'</span>'}).join('')+ui.map(function(x){return'<span class="chip mono" title="Not found in historical memory">'+esc(x)+' (new)</span>'}).join('')||'<span class="sub">No supported indicators were extracted from this query.</span>')+'</div>'+
  (r.retrieval?'<div class="fields" style="margin-top:12px"><div><small>Semantic results considered</small>'+esc(rt.vector_results==null?'n/a':rt.vector_results)+'</div><div><small>Graph hops requested</small>'+esc(rt.graph_hops_requested==null?'n/a':rt.graph_hops_requested)+'</div><div><small>Graph node limit</small>'+esc(rt.graph_limit==null?'n/a':rt.graph_limit)+'</div></div>':'')+
  '<h2 class="h" style="margin-top:20px">Entity graph results</h2>'+(g.nodes.length?'<div class="gw"><div class="gc" id="gs2"></div><div class="panel glass" id="gd2" style="padding:18px"></div></div>':'<p class="sub">No graph entities were returned for this query.</p>')+
  '<h2 class="h" style="margin-top:20px">Historical cases</h2>'+(hc.length?hc.map(function(c){return'<div class="item"><div class="head"><div><b>'+esc(c.title||'Untitled case')+'</b><br><code>'+esc(c.case_uuid)+'</code></div>'+mtag(c)+'</div><div class="fields"><div><small>Severity</small>'+esc(c.severity||'Unknown')+'</div><div><small>Analyst verdict</small>'+esc(c.verdict||'No verdict recorded')+'</div></div>'+preview(c.description||'No description available.')+'</div>'}).join(''):'<p class="sub">No matching historical cases found.</p>')+
  '<p class="tiny">Historical similarity is a retrieval signal, not proof of malicious activity. Verify the original evidence before reaching a conclusion.</p></div>';
  if(g.nodes.length)drawGraph('gs2','gd2',g)})});
function graphPage(){var gp=$('#gp'),g=lastReport&&lastReport.graph;
 if(g&&g.nodes&&g.nodes.length){gp.innerHTML='<div class="gw"><div class="gc" id="gs"></div><div class="panel glass" id="gd" style="padding:18px"></div></div>';drawGraph('gs','gd',g)}
 else gp.innerHTML='<div class="panel glass empty"><h2 class="h">Graph is query-driven</h2><p class="sub">Norvex displays entities and relationships returned by the investigation API. It will not fabricate edges to make the graph look connected.</p><a class="btn go" href="#investigate">Open investigation</a></div>'}

/* ---------- audit ---------- */
async function loadAudit(){var d=await guard($('#rf'),null,function(){return api.audit()});if(!d){$('#ar').innerHTML='';return}
 var it=d.items||[],vd=d.verdicts||[];
 $('#ar').innerHTML='<div class="panel glass"><h2 class="h">Ingested events</h2><p class="sub">Latest '+it.length+' events (the API returns at most 100 here).</p><div class="wrap"><table class="tbl"><tr><th>Event type</th><th>Origin</th><th>Occurred</th><th>Ingested</th><th>Source dataset</th><th>Actor</th><th>SHA-256</th></tr>'+(it.length?it.map(function(r){return'<tr><td>'+esc(r.event_type)+'</td><td><span class="tg'+(r.synthetic?' s':'')+'">'+(r.synthetic?'Synthetic':'Imported')+'</span></td><td>'+esc(fdate(r.occurred_at))+'</td><td>'+esc(fdate(r.ingested_at))+'</td><td>'+esc(r.source_dataset)+'</td><td>'+esc(r.actor||'Not recorded')+'</td><td><code title="'+esc(r.record_sha256)+'">'+esc(String(r.record_sha256||'').slice(0,20))+'…</code></td></tr>'}).join(''):'<tr><td colspan="7">No audit events recorded yet.</td></tr>')+'</table></div></div>'+
 '<div class="panel glass"><h2 class="h">Analyst verdict history</h2><div class="wrap"><table class="tbl"><tr><th>Verdict</th><th>Analyst</th><th>Reason</th><th>Case</th><th>Recorded</th></tr>'+(vd.length?vd.map(function(r){return'<tr><td>'+vtag(r.verdict)+'</td><td>'+esc(r.analyst)+'</td><td>'+esc(r.reason)+'</td><td><code>'+esc(r.case_uuid)+'</code></td><td>'+esc(fdate(r.created_at))+'</td></tr>'}).join(''):'<tr><td colspan="5">No analyst verdicts recorded yet.</td></tr>')+'</table></div></div>'}

/* ---------- router (hash based; landing sections use ids starting l-) ---------- */
var titles={overview:'Overview',datasets:'Dataset Manager',cases:'Case Explorer',memory:'Memory Search',graph:'Knowledge Graph',investigate:'Investigation',audit:'Audit History'};
var loaders={overview:refresh,cases:loadCases,graph:graphPage,audit:loadAudit};
function route(){var id=(location.hash||'#home').slice(1);curRoute=id;
 if(id.indexOf('l-')===0){document.body.dataset.mode='home';var t=document.getElementById(id);if(t)t.scrollIntoView();return}
 if(id==='signin'){document.body.dataset.mode='signin';document.title='Norvex: Sign in';window.scrollTo(0,0);return}
 if(titles[id]){if(!token){loginMsg('');location.hash='signin';return}
  document.body.dataset.mode='app';
  $$('main>.view').forEach(function(v){v.classList.toggle('on',v.id==='v-'+id)});
  $$('.side a,.tabs a').forEach(function(a){a.classList.toggle('on',a.getAttribute('href')==='#'+id)});
  document.title='Norvex: '+titles[id];window.scrollTo(0,0);showErr('');
  ensureSession().then(function(ok){if(ok&&curRoute===id){if(id!=='overview')refresh();if(loaders[id])loaders[id]()}});return}
 document.body.dataset.mode='home';document.title='Norvex: investigative memory for SOC teams';window.scrollTo(0,0)}

window.addEventListener('hashchange',route);route();

const artControl=document.getElementById('pauseArt');
let still=matchMedia('(prefers-reduced-motion: reduce)').matches;
function updateArt(){
 document.querySelector('.nx-wire').style.animationPlayState=still?'paused':'running';
 artControl.textContent=still?'Play motion':'Pause motion';
}
artControl.onclick=()=>{still=!still;updateArt()};
updateArt();
