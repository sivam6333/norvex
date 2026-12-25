import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Activity, Archive, BrainCircuit, ChartNoAxesCombined, CircleAlert, Database, FileSearch, GitBranch, Network, RefreshCw, Search, Shield, Upload, Users, CheckCircle2, XCircle } from 'lucide-react';
import {
 ReactFlow,
 Background,
 Controls,
 MiniMap,
 Handle,
 Position,
 MarkerType,
 useNodesState,
 useEdgesState,
 type Node,
 type Edge
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
const API='http://127.0.0.1:8000/api';
type Stats=Record<string,number>;

function DataPreview({value}:any){
 const raw=typeof value==='string'?value:JSON.stringify(value??'No data',null,2);
 let parsed:any=null;

 if(typeof value==='object'&&value!==null){
  parsed=value;
 }else if(typeof value==='string'){
  const start=value.indexOf('{');
  if(start>=0){
   try{
    parsed=JSON.parse(value.slice(start));
   }catch{
    parsed=null;
   }
  }
 }

 const entries=parsed&&typeof parsed==='object'&&!Array.isArray(parsed)
  ?Object.entries(parsed)
  :[];

 function label(key:string){
  return key
   .replace(/_/g,' ')
   .replace(/\b\w/g,c=>c.toUpperCase());
 }

 function display(value:any){
  if(value===null||value===undefined||value==='')return 'Not available';
  if(typeof value==='object')return JSON.stringify(value);
  return String(value);
 }

 return (
  <div className="data-preview">
   {entries.length>0?(
    <div className="data-grid">
     {entries.slice(0,8).map(([key,val]:any)=>(
      <div className="data-field" key={key}>
       <span>{label(key)}</span>
       <b>{display(val)}</b>
      </div>
     ))}
    </div>
   ):(
    <p className="data-description">{raw}</p>
   )}

   <details className="record-raw">
    <summary>View original stored data</summary>
    <pre>{parsed?JSON.stringify(parsed,null,2):raw}</pre>
   </details>
  </div>
 );
}

type Investigation={assessment:string;summary:string;historical_cases:any[];graph:{nodes:any[];edges:any[]};matched_indicators:string[];unmatched_indicators:string[]};
export default function App(){
 const [token,setToken]=useState(localStorage.getItem('norvex_token')||''); const [stats,setStats]=useState<Stats>({}); const [health,setHealth]=useState<any>(null); const [query,setQuery]=useState('Investigate suspicious network traffic involving 192.0.2.45'); const [report,setReport]=useState<Investigation|null>(null); const [busy,setBusy]=useState(false); const [error,setError]=useState(''); const [username,setUsername]=useState(''); const [password,setPassword]=useState(''); const [section,setSection]=useState('Overview'); const [file,setFile]=useState<File|null>(null); const [uploadMsg,setUploadMsg]=useState('');
 const headers=useMemo(()=>({'Authorization':`Bearer ${token}`}),[token]);
 async function request(path:string,init:RequestInit={}){const r=await fetch(API+path,{...init,headers:{...headers,...(init.headers||{})}}); const data=await r.json().catch(()=>({detail:'Invalid server response'})); if(!r.ok) throw new Error(data.detail||`HTTP ${r.status}`); return data;}
 async function refresh(){try{const [h,s]=await Promise.all([fetch(API+'/health').then(r=>r.json()),request('/stats')]);setHealth(h);setStats(s);setError('')}catch(e:any){setError(e.message);}}
 useEffect(()=>{if(token)refresh();else fetch(API+'/health').then(r=>r.json()).then(setHealth).catch(()=>{});},[token]);
 async function login(e:FormEvent){e.preventDefault();setBusy(true);setError('');try{const r=await fetch(API+'/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password})});const d=await r.json();if(!r.ok)throw new Error(d.detail||'Login failed');localStorage.setItem('norvex_token',d.access_token);setToken(d.access_token);setPassword('');}catch(e:any){setError(e.message)}finally{setBusy(false)}}
 async function investigate(){setBusy(true);setError('');setReport(null);try{setReport(await request('/investigate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query,top_k:10,max_hops:2})}));}catch(e:any){setError(e.message)}finally{setBusy(false)}}
 async function upload(){if(!file)return;setBusy(true);setUploadMsg('');setError('');try{const f=new FormData();f.append('file',file);const r=await request('/ingest/csv',{method:'POST',body:f});setUploadMsg(`Imported ${r.ingested} rows. Synthetic rows: ${r.synthetic_records}.`);setFile(null);await refresh()}catch(e:any){setError(e.message)}finally{setBusy(false)}}
 const nav=[['Overview',Activity],['Dataset Manager',Database],['Case Explorer',FileSearch],['Memory Search',BrainCircuit],['Knowledge Graph',Network],['Investigation',Search],['Audit History',Archive]] as const;
 if(!token)return <div className="login-page"><div className="login-card"><div className="brand-mark"><Shield size={26}/></div><p className="eyebrow">PERSISTENT SOC MEMORY</p><h1>Welcome to <span>Norvex</span></h1><p className="muted">Sign in to access your investigation workspace.</p><form onSubmit={login}><label>Username</label><input value={username} onChange={e=>setUsername(e.target.value)}/><label>Password</label><input type="password" value={password} onChange={e=>setPassword(e.target.value)} placeholder="Enter admin password"/><button className="primary full" disabled={busy}>{busy?'Signing inÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦':'Sign in'}</button></form>{error&&<p className="error">{error}</p>}<p className="tiny">Local development environment Ãƒâ€šÃ‚Â· Change the default password before use</p></div></div>;
 return <div className="shell"><aside className="sidebar"><div className="brand"><div className="brand-mark"><Shield size={21}/></div><div><b>NORVEX</b><small>INVESTIGATIVE MEMORY</small></div></div><div className="nav-label">WORKSPACE</div>{nav.map(([name,Icon])=><button key={name} className={'nav-item '+(section===name?'active':'')} onClick={()=>setSection(name)}><Icon size={17}/>{name}</button>)}<div className="side-bottom"><div className="system-status"><span className={health?.ready?'dot green':'dot amber'}/><span>{health?.ready?'All systems operational':'Checking services'}</span></div><button className="nav-item" onClick={()=>{localStorage.removeItem('norvex_token');setToken('')}}>Sign out</button></div></aside><main className="main"><header className="topbar"><div><p className="eyebrow">SECURITY OPERATIONS / MEMORY PLATFORM</p><h2>{section}</h2></div><div className="top-actions"><span className="status-pill"><span className={health?.ready?'dot green':'dot amber'}/>{health?.ready?'Connected':'Services unavailable'}</span><button className="icon-btn" onClick={refresh} title="Refresh"><RefreshCw size={17}/></button><div className="avatar">AD</div></div></header>{error&&<div className="alert"><CircleAlert size={17}/>{error}</div>}
 {section==='Overview'&&<><div className="welcome"><div><p className="eyebrow">INVESTIGATION CONTEXT THAT PERSISTS</p><h1>Remember more.<br/><span>Investigate smarter.</span></h1><p className="muted">Norvex connects historical cases, observable entities and analyst decisions to support evidence-led investigations.</p></div><div className="welcome-icon"><BrainCircuit size={62}/><div className="orbit o1"/><div className="orbit o2"/></div></div><div className="stats-grid">{[['Audit events',stats.audit_events,'Database'],['Investigation cases',stats.cases,'Cases'],['Entities',stats.entities,'Graph nodes'],['Relationships',stats.relationships,'Graph edges'],['Evidence',stats.evidence,'Evidence records'],['Analyst verdicts',stats.analyst_verdicts,'Feedback']].map(([label,value,sub])=><div className="stat-card" key={String(label)}><div className="stat-top"><span>{label}</span><Activity size={16}/></div><strong>{Number(value||0).toLocaleString()}</strong><small>{sub}</small></div>)}</div><div className="two-col"><div className="panel"><div className="panel-head"><div><h3>Memory lifecycle</h3><p className="muted">How Norvex turns events into reusable knowledge</p></div><BrainCircuit/></div><div className="lifecycle">{['Ingest raw security events','Preserve immutable audit records','Extract and normalize entities','Consolidate semantic and graph memory','Retrieve context for investigation','Record analyst feedback'].map((s,i)=><div className="life-step" key={s}><span>{String(i+1).padStart(2,'0')}</span>{s}</div>)}</div></div><div className="panel"><div className="panel-head"><div><h3>Data integrity</h3><p className="muted">Actual records, not demo counters</p></div><Shield/></div><div className="integrity-row"><span>Real imported events</span><b>{(stats.real_events||0).toLocaleString()}</b></div><div className="integrity-row"><span>Synthetic events</span><b>{(stats.synthetic_events||0).toLocaleString()}</b></div><div className="integrity-row"><span>Backend</span><b className={health?.ready?'good':'warn'}>{health?.ready?'Healthy':'Check connection'}</b></div><p className="tiny">Statistics are queried from PostgreSQL. Graph and vector services are checked independently.</p></div></div></>}
 {section==='Dataset Manager'&&<div className="panel wide"><div className="panel-head"><div><h3>Import security events</h3><p className="muted">CSV upload is parsed by the backend and stored with source provenance.</p></div><Upload/></div><div className="upload-zone"><Upload size={30}/><h3>Choose a CSV dataset</h3><p className="muted">Maximum 50 MB and 5,000 rows per request. Larger datasets use the batch generator/importer.</p><input type="file" accept=".csv" onChange={e=>setFile(e.target.files?.[0]||null)}/>{file&&<p className="file-name">{file.name} Ãƒâ€šÃ‚Â· {(file.size/1024/1024).toFixed(2)} MB</p>}<button className="primary" disabled={!file||busy} onClick={upload}>{busy?'ImportingÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦':'Validate and import CSV'}</button></div>{uploadMsg&&<div className="success"><CheckCircle2 size={17}/>{uploadMsg}</div>}<p className="tiny">CSV columns are preserved in the raw record. Known IP, host, user, domain, hash and port fields are extracted where present. Missing fields remain unknown.</p></div>}
 {section==='Investigation'&&<div className="panel wide"><div className="panel-head"><div><h3>Investigation workbench</h3><p className="muted">Semantic case retrieval plus exact-indicator graph expansion.</p></div><Search/></div><textarea value={query} onChange={e=>setQuery(e.target.value)} rows={4}/><div className="action-row"><span className="tiny">Historical similarity is not proof of malicious activity.</span><button className="primary" disabled={busy||query.trim().length<3} onClick={investigate}>{busy?'InvestigatingÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦':'Run investigation'}</button></div>{report&&<><div className="assessment"><b>{report.assessment}</b><p>{report.summary}</p></div><div className="stats-grid compact"><div className="stat-card"><span>Historical cases</span><strong>{report.historical_cases.length}</strong></div><div className="stat-card"><span>Graph nodes</span><strong>{report.graph.nodes.length}</strong></div><div className="stat-card"><span>Graph edges</span><strong>{report.graph.edges.length}</strong></div><div className="stat-card"><span>Unmatched Indicators</span><strong>{report.unmatched_indicators.length}</strong></div></div><h3 className="section-title">Entity graph results</h3>{report.graph.nodes.length?<><GraphCanvas graph={report.graph}/><div className="node-list">{report.graph.nodes.map(n=><div className="node" key={n.id}><span className="node-type">{n.type}</span><b>{n.value}</b><small>{n.historical_match?'Historical entity':'New query entity'}</small></div>)}</div></>:<p className="muted">No supported entities were extracted from this query.</p>}
<h3 className="section-title">Historical Cases</h3>

{report.historical_cases.length?(
 <div className="investigation-cases">
  {report.historical_cases.map((c:any)=>(
   <div className="investigation-case" key={c.case_uuid}>
    <div className="investigation-case-head">
     <div>
      <b>{c.title||'Untitled case'}</b>
      <small>{c.case_uuid}</small>
     </div>
     <span className="match-semantic">
      Retrieval similarity: {Number(c.score).toFixed(3)}
     </span>
    </div>

    <div className="memory-meta">
     <div>
      <span>Severity</span>
      <b>{c.severity||'Unknown'}</b>
     </div>
     <div>
      <span>Analyst verdict</span>
      <b>{c.verdict||'No verdict recorded'}</b>
     </div>
    </div>

    <DataPreview value={c.description||'No description available.'}/>
   </div>
  ))}
 </div>
):(
 <p className="muted">No matching historical cases found.</p>
)}

<p className="tiny">
 Historical similarity is a retrieval signal, not proof of malicious activity.
 Verify the original evidence before reaching a conclusion.
</p>
</>}</div>}
 {section==='Knowledge Graph'&&<div className="panel wide"><div className="panel-head"><div><h3>Knowledge graph</h3><p className="muted">Use Investigation to extract query indicators and explore their observed connections.</p></div><GitBranch/></div><div className="empty-state"><Network size={42}/><h3>Graph is query-driven</h3><p>Norvex displays entities and relationships returned by the investigation API. It will not fabricate edges to make the graph look connected.</p><button className="primary" onClick={()=>setSection('Investigation')}>Open investigation</button></div></div>}
 {section==='Memory Search'&&<MemorySearch request={request}/>} {section==='Case Explorer'&&<CaseExplorer request={request}/>} {section==='Audit History'&&<AuditHistory request={request}/>}</main></div>
}

function MemorySearch({request}:any){
 const [q,setQ]=useState('suspicious network traffic');
 const [data,setData]=useState<any>(null);
 const [err,setErr]=useState('');
 const [busy,setBusy]=useState(false);
 const [consolidation,setConsolidation]=useState('');

 async function run(){
  setBusy(true);
  setErr('');
  try{
   setData(await request('/memory/search?q='+encodeURIComponent(q)));
  }catch(e:any){
   setErr(e.message);
  }finally{
   setBusy(false);
  }
 }

 async function consolidate(){
  setBusy(true);
  setErr('');
  setConsolidation('');
  try{
   const r=await request('/memory/consolidate?limit=200',{method:'POST'});
   setConsolidation(`Processed ${r.processed}; remaining ${r.remaining}. ${r.message}`);
  }catch(e:any){
   setErr(e.message);
  }finally{
   setBusy(false);
  }
 }

 return (
  <div className="panel wide">
   <h3>Persistent Memory Search</h3>
   <p className="muted">
    Retrieve historical memory records using exact indicators and semantic similarity.
   </p>

   <div className="search-row">
    <input
     value={q}
     onChange={e=>setQ(e.target.value)}
     onKeyDown={e=>e.key==='Enter'&&run()}
     placeholder="Enter an IP address, port or search phrase"
    />
    <button className="primary" onClick={run} disabled={busy}>
     {busy?'Searching...':'Search Memory'}
    </button>
    <button className="secondary" onClick={consolidate} disabled={busy}>
     Consolidate
    </button>
   </div>

   {err&&<p className="error">{err}</p>}
   {consolidation&&<p className="success">{consolidation}</p>}

   {data&&(
    <>
     <div className="memory-summary">
      <div>
       <span>Search mode</span>
       <b>{data.mode}</b>
      </div>
      <div>
       <span>Retrieved records</span>
       <b>{data.results.length}</b>
      </div>
     </div>

     {data.results.length===0&&(
      <p className="muted">No matching memory records found.</p>
     )}

     {data.results.map((r:any)=>(
      <div className="memory-card" key={r.memory_uuid}>
       <div className="memory-card-head">
        <div>
         <b>{String(r.memory_type||'Memory').replace(/_/g,' ')}</b>
         <small>{r.match_type==='exact'?'Exact indicator match':'Semantic retrieval match'}</small>
        </div>
        <span className={r.match_type==='exact'?'match-exact':'match-semantic'}>
         {r.match_type==='exact'?'EXACT':'SEMANTIC'}
        </span>
       </div>

       <div className="memory-meta">
        {r.match_type==='semantic'&&(
         <div>
          <span>Retrieval similarity</span>
          <b>{Number(r.score).toFixed(3)}</b>
         </div>
        )}
        <div>
         <span>Verification</span>
         <b>{r.verification_status||'Unknown'}</b>
        </div>
        <div>
         <span>Confidence field</span>
         <b>{Number(r.confidence??0).toFixed(2)}</b>
        </div>
       </div>

       <DataPreview value={r.content}/>

       <div className="memory-id">
        Memory ID: <code>{r.memory_uuid}</code>
       </div>
      </div>
     ))}

     <p className="tiny">
      Similarity measures how closely the search text matches stored memory.
      It is not a probability of malicious activity or a threat-confidence score.
     </p>
    </>
   )}
  </div>
 );
}

function CaseExplorer({request}:any){
 const [data,setData]=useState<any>(null);
 const [err,setErr]=useState('');
 const [verdicts,setVerdicts]=useState<Record<string,string>>({});
 const [reasons,setReasons]=useState<Record<string,string>>({});
 const [message,setMessage]=useState('');
 const [busy,setBusy]=useState(false);

 const [q,setQ]=useState('');
 const [verdict,setVerdict]=useState('');
 const [status,setStatus]=useState('');
 const [limit,setLimit]=useState(25);
 const [offset,setOffset]=useState(0);

 async function load(){
  setBusy(true);
  setErr('');

  try{
   const params=new URLSearchParams({
    q,
    verdict,
    status,
    limit:String(limit),
    offset:String(offset)
   });

   const result=await request('/cases?'+params.toString());
   setData(result);
  }catch(e:any){
   setErr(e.message);
  }finally{
   setBusy(false);
  }
 }

 useEffect(()=>{
  load();
 },[q,verdict,status,limit,offset]);

 async function submit(id:string){
  setBusy(true);
  setMessage('');
  setErr('');

  try{
    const selectedVerdict = verdicts[id] || 'inconclusive';
    const selectedReason = reasons[id] || 'Analyst review recorded.';

    console.log('Submitting analyst verdict:', {
      case_uuid: id,
      verdict: selectedVerdict,
      reason: selectedReason
    });

    const r=await request(`/cases/${id}/verdict`,{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({
        verdict:selectedVerdict,
        reason:selectedReason
      })
    });

    setMessage(`Saved ${r.verdict} verdict for case ${id}.`);
    await load();
  }catch(e:any){
    setErr(e.message);
  }finally{
    setBusy(false);
  }
 } 

 const total=Number(data?.total||0);
 const currentPage=Math.floor(offset/limit)+1;
 const totalPages=Math.max(1,Math.ceil(total/limit));

 return (
  <div className="panel wide">
   <div className="panel-head">
    <div>
     <h3>Case Explorer</h3>
     <p className="muted">
      Search and review persisted investigation cases.
      Analyst verdicts are stored as separate feedback records.
     </p>
    </div>
    <FileSearch/>
   </div>

   <div className="case-toolbar">
    <div className="case-search">
     <label>Search cases</label>
     <input
      value={q}
      onChange={e=>{
       setQ(e.target.value);
       setOffset(0);
      }}
      placeholder="Search UUID, title, description, severity..."
     />
    </div>

    <div className="case-filter">
     <label>Verdict</label>
     <select
      value={verdict}
      onChange={e=>{
       setVerdict(e.target.value);
       setOffset(0);
      }}
     >
      <option value="">All verdicts</option>
      <option value="benign">Benign</option>
      <option value="suspicious">Suspicious</option>
      <option value="malicious">Malicious</option>
      <option value="inconclusive">Inconclusive</option>
     </select>
    </div>

    <div className="case-filter">
     <label>Status</label>
     <input
      value={status}
      onChange={e=>{
       setStatus(e.target.value);
       setOffset(0);
      }}
      placeholder="Any status"
     />
    </div>

    <div className="case-filter">
     <label>Rows per page</label>
     <select
      value={limit}
      onChange={e=>{
       setLimit(Number(e.target.value));
       setOffset(0);
      }}
     >
      <option value={25}>25</option>
      <option value={50}>50</option>
      <option value={100}>100</option>
     </select>
    </div>
   </div>

   {err&&<p className="error">{err}</p>}
   {message&&<p className="success">{message}</p>}

   <div className="case-results-info">
    <span>
     {busy?'Loading cases...':`${total.toLocaleString()} matching cases`}
    </span>
    <button className="secondary" onClick={load} disabled={busy}>
     <RefreshCw size={14}/> Refresh
    </button>
   </div>

   {!busy&&data?.items?.length===0&&(
    <div className="empty-state">
     <FileSearch size={35}/>
     <p>No matching cases found.</p>
     <small>Try changing your search or filters.</small>
    </div>
   )}

   {data?.items?.map((c:any)=>(
    <div className="case-row case-expanded" key={c.case_uuid}>
     <div className="case-head">
      <b>{c.title||'Untitled case'}</b>
      <span>
       {c.status||'Unknown status'} · {c.severity||'Unknown severity'} · {c.verdict||'No verdict'}
      </span>
     </div>

     <DataPreview value={c.description||'No description available.'}/>

     <div className="case-uuid">
      <span>Case UUID</span>
      <code>{c.case_uuid}</code>
      <button
       className="secondary"
       onClick={()=>navigator.clipboard.writeText(c.case_uuid)}
      >
       Copy ID
      </button>
     </div>

     <div className="verdict-form">
      <select
       value={verdicts[c.case_uuid] ?? 'inconclusive'}
       onChange={e=>setVerdicts(v=>({
        ...v,
        [c.case_uuid]:e.target.value
       }))}
      >
       <option value="benign">Benign</option>
       <option value="suspicious">Suspicious</option>
       <option value="malicious">Malicious</option>
       <option value="inconclusive">Inconclusive</option>
      </select>

      <input
       placeholder="Reason for analyst decision"
       value={reasons[c.case_uuid]||''}
       onChange={e=>setReasons(v=>({
        ...v,
        [c.case_uuid]:e.target.value
       }))}
      />

      <button
       className="secondary"
       disabled={busy}
       onClick={()=>submit(c.case_uuid)}
      >
       Save verdict
      </button>
     </div>
    </div>
   ))}

   {total>0&&(
    <div className="case-pagination">
     <span>
      Page {currentPage} of {totalPages}
     </span>

     <div>
      <button
       className="secondary"
       disabled={offset===0||busy}
       onClick={()=>setOffset(Math.max(0,offset-limit))}
      >
       Previous
      </button>

      <button
       className="secondary"
       disabled={offset+limit>=total||busy}
       onClick={()=>setOffset(offset+limit)}
      >
       Next
      </button>
     </div>
    </div>
   )}
  </div>
 );
}

function AuditHistory({request}:any){const [data,setData]=useState<any>(null);const [err,setErr]=useState('');useEffect(()=>{request('/audit?limit=100').then(setData).catch((e:any)=>setErr(e.message))},[]);return <div className="panel wide"><h3>Audit history</h3><p className="muted">Append-only record of ingested source events.</p>{err&&<p className="error">{err}</p>}<h3 className="section-title">Ingested events</h3>{data?.items?.map((r:any)=><div className="case-row" key={r.event_uuid}><b>{r.event_type}</b><span>{r.synthetic?'Synthetic':'Imported'}</span><small>{r.source_dataset} Ãƒâ€šÃ‚Â· {r.record_sha256?.slice(0,20)}ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â¦</small></div>)}<h3 className="section-title">Analyst verdict history</h3>{data?.verdicts?.map((r:any)=><div className="case-row" key={r.verdict_uuid}><b>{r.verdict}</b><span>{r.analyst}</span><small>{r.reason} Ãƒâ€šÃ‚Â· Case {r.case_uuid}</small></div>)}</div>}



function GraphCanvas({graph}:any){
 const [selected,setSelected]=useState<any>(null);
 const [selectedEdge,setSelectedEdge]=useState<any>(null);
 const [showAll,setShowAll]=useState(false);

 const layout=useMemo(()=>{
  const rawNodes=(graph.nodes||[]).slice(0,60);
  const ids=new Set(rawNodes.map((n:any)=>String(n.id)));
  const rawEdges=(graph.edges||[])
   .filter((e:any)=>ids.has(String(e.source))&&ids.has(String(e.target)));

  const groups=new Map<string,any[]>();
  rawNodes.forEach((n:any)=>{
   const type=String(n.type||'other');
   if(!groups.has(type))groups.set(type,[]);
   groups.get(type)!.push(n);
  });

  const types=Array.from(groups.keys()).sort();
  const positions=new Map<string,{x:number,y:number}>();

  const maxRows=Math.max(1,...types.map(t=>groups.get(t)!.length));
  const canvasHeight=Math.max(900,maxRows*190+200);

  types.forEach((type:string,column:number)=>{
   const items=groups.get(type)!;
   const totalHeight=(items.length-1)*190;
   const startY=(canvasHeight-totalHeight)/2;

   items.forEach((n:any,row:number)=>{
    positions.set(String(n.id),{
     x:180+column*330,
     y:startY+row*190
    });
   });
  });

  const degree=new Map<string,number>();
  rawEdges.forEach((e:any)=>{
   const a=String(e.source),b=String(e.target);
   degree.set(a,(degree.get(a)||0)+1);
   degree.set(b,(degree.get(b)||0)+1);
  });

  const ranked=[...rawEdges].sort((a:any,b:any)=>{
   const score=(e:any)=>(degree.get(String(e.source))||0)+(degree.get(String(e.target))||0);
   return score(b)-score(a);
  });

  const kept=new Set<any>();
  const counts=new Map<string,number>();

  ranked.forEach((e:any)=>{
   const a=String(e.source),b=String(e.target);
   if((counts.get(a)||0)>=3||(counts.get(b)||0)>=3)return;
   kept.add(e);
   counts.set(a,(counts.get(a)||0)+1);
   counts.set(b,(counts.get(b)||0)+1);
  });

  return {
   rawNodes,rawEdges,positions,types,canvasHeight,
   importantEdges:rawEdges.filter((e:any)=>kept.has(e))
  };
 },[graph]);

 const selectedId=selected?String(selected.id):null;
 const visibleEdges=showAll?layout.rawEdges:layout.importantEdges;

 const nodes:Node[]=useMemo(()=>layout.rawNodes.map((n:any)=>{
  const id=String(n.id);
  const active=selectedId===id;
  const historical=Boolean(n.historical_match);
  const color=historical?'#42c9ed':'#a78bfa';

  return {
   id,
   position:layout.positions.get(id)!,
   data:{
    label:String(n.value),
    entityType:n.type,
    history:n.historical_match
   },
   style:{
    width:124,
    height:124,
    borderRadius:'50%',
    display:'flex',
    alignItems:'center',
    justifyContent:'center',
    textAlign:'center',
    padding:12,
    overflow:'hidden',
    background:active?'#172c50':'#101d35',
    color:'#e8f5ff',
    border:`2px solid ${active?'#ffffff':color}`,
    boxShadow:active
     ?`0 0 12px ${color},0 0 35px ${color}88`
     :`0 0 12px ${color}66,inset 0 0 18px ${color}22`,
    fontSize:11,
    fontWeight:650,
    opacity:selectedId&&!active?.3:1
   }
  };
 }),[layout,selectedId]);

 const edges:Edge[]=useMemo(()=>visibleEdges.map((e:any,i:number)=>{
  const source=String(e.source);
  const target=String(e.target);
  const connected=selectedId!==null&&(source===selectedId||target===selectedId);

  return {
   id:`neural-edge-${i}`,
   source,
   target,
   type:'default',
   data:{
    relationshipType:e.type,
    origin:e.origin,
    evidenceEventUuid:e.evidence_event_uuid
},
   animated:connected||(!selectedId&&i%4===0),
   style:{
    stroke:connected?'#56e4ff':'#8174cf',
    strokeWidth:connected?2.8:1.1,
    opacity:selectedId&&!connected?.04:connected?1:.38,
    filter:connected?'drop-shadow(0 0 5px #56e4ff)':'none'
   }
  };
 }),[visibleEdges,selectedId]);

 const [flowNodes,setNodes,onNodesChange]=useNodesState(nodes);
 const [flowEdges,setEdges,onEdgesChange]=useEdgesState(edges);

 useEffect(()=>{
  setNodes(nodes);
  setEdges(edges);
 },[nodes,edges,setNodes,setEdges]);

 return <div className="norvex-flow-layout neural-layout">
  <div className="norvex-flow neural-flow">
   <div className="norvex-graph-toolbar neural-toolbar">
    <span>{nodes.length} neurons · {edges.length} synaptic connections</span>
    <button className="neural-toggle" onClick={()=>setShowAll(v=>!v)}>
     {showAll?'Show key connections':'Show all connections'}
    </button>
   </div>
   <div className="norvex-flow-canvas neural-canvas">
    <ReactFlow
     nodes={flowNodes}
     edges={flowEdges}
     onNodesChange={onNodesChange}
     onEdgesChange={onEdgesChange}
     onNodeClick={(_event:React.MouseEvent,node:Node)=>{
        setSelected(node);
        setSelectedEdge(null);
     }}
     onEdgeClick={(_event:React.MouseEvent,edge:Edge)=>{
        setSelected(null);
        setSelectedEdge(edge);
     }}
     fitView
     fitViewOptions={{padding:.2}}
     minZoom={.06}
     maxZoom={2.5}
     nodesDraggable
     nodesConnectable={false}
     onlyRenderVisibleElements
     colorMode="dark"
    >
     <Background color="#253a5d" gap={30} size={1}/>
     <Controls showInteractive={false}/>
     <MiniMap
      nodeColor={(n)=>n.data.history?'#42c9ed':'#a78bfa'}
      maskColor="rgba(3,9,22,.75)"
      style={{background:'#0b1428'}}
     />
    </ReactFlow>
   </div>
  </div>

  
<div className="norvex-node-details neural-details">
 {selectedEdge?<>
  <div className="panel-head">
   <h3>Connection details</h3>
   <button className="neural-toggle" onClick={()=>setSelectedEdge(null)}>Close</button>
  </div>

  <p className="tiny">Relationship type</p>
  <b>{selectedEdge.data?.relationshipType||'Unknown'}</b>

  <p className="tiny">Relationship origin</p>
  <span>{selectedEdge.data?.origin||'Not recorded'}</span>

  <p className="tiny">Evidence event UUID</p>
  <b className="entity-value">
   {selectedEdge.data?.evidenceEventUuid||'No evidence reference'}
  </b>

  <p className="tiny">Evidence provenance</p>
  <span>
   {selectedEdge.data?.evidenceEventUuid
    ?'This connection references a supporting event.'
    :'No supporting event reference is attached.'}
  </span>
 </>:selected?<>
  <div className="panel-head">
   <h3>Neuron details</h3>
   <button className="neural-toggle" onClick={()=>setSelected(null)}>Close</button>
  </div>

  <p className="tiny">Entity type</p>
  <b>{selected.data.entityType}</b>

  <p className="tiny">Entity value</p>
  <b className="entity-value">{selected.data.label}</b>

  <p className="tiny">Memory status</p>
  <span>{selected.data.history?'Historical entity':'New query entity'}</span>

  <p className="tiny">Connections</p>
  <span>Direct connections are highlighted.</span>
 </>:<>
  <Network size={28}/>
  <h3>Neural memory map</h3>
  <p>Select a neuron or connection to inspect its details.</p>

  <div className="neural-legend">
   <span className="legend-cyan"/> Historical entity
  </div>

  <div className="neural-legend">
   <span className="legend-purple"/> New query entity
  </div>

  <p className="tiny">Entity layers</p>
  {layout.types.map((type:string)=>
   <div className="neural-layer" key={type}>{type}</div>
  )}
 </>}
</div>
</div>
}
