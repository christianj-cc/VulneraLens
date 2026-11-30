import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { Badge, ErrorMsg, inputCls } from './ui.jsx';
const blank = v => v === null || v === undefined || String(v).trim() === '' ? 'Not captured in scan evidence.' : v;
const storedList = value => {
  if (Array.isArray(value)) return value;
  if (!value) return [];
  try { const parsed = JSON.parse(value); return Array.isArray(parsed) ? parsed : [String(parsed)]; }
  catch { return String(value).split(/\r?\n/).map(x => x.trim()).filter(Boolean); }
};
function dvwaModuleUrl(f) {
  const allowed = new Set(['localhost', '127.0.0.1', 'dvwa']);
  try {
    const u = new URL(f.affected_url);
    if (['http:', 'https:'].includes(u.protocol) && allowed.has(u.hostname.toLowerCase())) {
      if (u.hostname.toLowerCase() === 'dvwa') return `http://localhost:8080${u.pathname}${u.search}${u.hash}`;
      return u.toString();
    }
  } catch { /* Use a known DVWA module route when the scanner did not save a full URL. */ }
  const t = `${f.title || ''} ${f.category || ''}`.toLowerCase();
  const route = /sql.?injection|sqli/.test(t) ? 'sqli' :
    /stored.?xss/.test(t) ? 'xss_s' :
    /xss|cross.?site/.test(t) ? 'xss_r' :
    /command.?injection/.test(t) ? 'exec' :
    /file.?inclusion|lfi|rfi/.test(t) ? 'fi' :
    /file.?upload/.test(t) ? 'upload' :
    /csrf/.test(t) ? 'csrf' :
    /brute.?force|login/.test(t) ? 'brute' :
    /weak.?session|session.?id/.test(t) ? 'weak_id' : '';
  return route ? `http://localhost:8080/vulnerabilities/${route}/` : '';
}
export default function GlobalFindings() {
  const [items,setItems]=useState([]),[error,setError]=useState(''),[archived,setArchived]=useState(false),[expanded,setExpanded]=useState(null),[recreate,setRecreate]=useState(null),[busy,setBusy]=useState(null),[reviewing,setReviewing]=useState(null),[filter,setFilter]=useState('');
  async function load(){try{setItems(await api(`/findings${archived?'?archived=1':''}`));setError('')}catch(e){setError(e.message)}}
  useEffect(()=>{load()},[archived]);
  async function toggleArchive(f){setBusy(f.id);try{await api(`/findings/${f.id}/${archived?'restore':'archive'}`,{method:'POST'});await load()}catch(e){setError(e.message)}finally{setBusy(null)}}
  const filteredItems = items.filter(f => `${f.title||''} ${f.affected_url||''} ${f.description||''} ${f.source_tool||''}`.toLowerCase().includes(filter.toLowerCase()));
  const groupedItems = filteredItems.reduce((groups,f)=>{const site=siteLabel(f.affected_url);(groups[site] ||= []).push(f);return groups;},{});
  async function reanalyze(f){setBusy(f.id);try{await api(`/findings/${f.id}/analyze`,{method:'POST',body:{}});await load()}catch(e){setError(e.message)}finally{setBusy(null)}}
  return <div className="space-y-4"><ErrorMsg message={error}/><div className="flex items-center justify-between"><div><h2 className="font-semibold">{archived?'Archived findings':'All findings'} <span className="record-count">{items.length}</span></h2><p className="helper-text">Findings across assessments, linked to their original scan and target.</p></div><div className="flex gap-2 items-center"><input className={inputCls} placeholder="Search title, URL, or description" value={filter} onChange={e=>setFilter(e.target.value)}/><button className="text-button" onClick={()=>setArchived(v=>!v)}>{archived?'Active findings':'View archive'}</button></div></div>
    {Object.entries(groupedItems).map(([site,siteFindings])=><section className="panel p-3 space-y-3" key={site}><h3 className="font-semibold border-b border-line pb-2">{site} <span className="record-count">{siteFindings.length} findings</span></h3>{siteFindings.map(f=><article className="finding-card space-y-2" key={f.id}><div className="flex flex-wrap items-center gap-2"><Badge kind="severity" value={f.severity}/><Badge value={f.status}/><strong className="finding-title">{f.title}</strong><span className="ml-auto text-xs text-ink/50">{f.source_tool||f.scanner_type||'Source unavailable'}</span></div><p className="text-xs font-mono break-all">{f.affected_url||'Affected URL not captured'}</p><p className="text-sm">{f.description||'No scanner description available.'}</p><div className="flex flex-wrap gap-2"><button className="text-button" onClick={()=>setExpanded(expanded===f.id?null:f.id)}>{expanded===f.id?'Hide details':'Expand details'}</button><button className="text-button" onClick={()=>setRecreate(recreate===f.id?null:f.id)}>Recreate vulnerability</button><button className="text-button" onClick={()=>setReviewing(reviewing===f.id?null:f.id)}>Review</button><button className="text-button" disabled={busy===f.id} onClick={()=>reanalyze(f)}>{busy===f.id?'Working…':'Re-analyze'}</button><button className="text-button" disabled={busy===f.id} onClick={()=>toggleArchive(f)}>{archived?'Restore':'Archive'}</button></div>
      {reviewing===f.id&&<Review finding={f} onDone={load} onError={setError} />}
      {expanded===f.id&&<div className="border-t border-line pt-3 space-y-2 text-sm"><Detail label="Assessment" value={f.assessment_name||`Assessment #${f.assessment_id||'unknown'}`}/><Detail label="Scan" value={`Scan #${f.scan_id} · ${f.scanner_type||'scanner not recorded'}`}/><Detail label="Detection timestamp" value={f.created_at?new Date(f.created_at).toLocaleString():'Not recorded'}/><Detail label="HTTP method" value={blank(f.http_method)}/><Detail label="Parameter" value={blank(f.affected_parameter)}/><Detail label="Payload" value={blank(f.payload)}/><Detail label="Request evidence" value={blank(f.request_evidence||f.evidence)}/><Detail label="Response evidence" value={blank(f.response_evidence)}/><Detail label="AI explanation" value={blank(f.ai_explanation)}/><Detail label="Likely root cause" value={blank(f.ai_root_cause)}/><Detail label="AI affected location" value={blank(f.ai_affected_location)}/><Detail label="AI triggered fields" value={storedList(f.ai_triggered_fields).join(', ') || 'No specific field established.'}/><Detail label="AI reproduction steps" value={storedList(f.ai_reproduction_steps).join('\\n') || 'Not generated.'}/><Detail label="Remediation" value={blank(f.ai_remediation||f.remediation)}/><Detail label="References" value={blank(f.references_text)}/></div>}
      {recreate===f.id&&<div className="border-t border-line pt-3 space-y-2"><h3 className="font-semibold">Reproduction walkthrough</h3>{dvwaModuleUrl(f)&&<a className="inline-flex border border-line px-3 py-2 text-sm font-semibold text-accent" href={dvwaModuleUrl(f)} target="_blank" rel="noopener noreferrer">Open affected DVWA page ↗</a>}<ol className="list-decimal pl-5 text-sm space-y-1"><li>Confirm DVWA is running at the configured target and use an authorized test account.</li><li>Open the finding's affected URL: <code>{f.affected_url||'URL not captured'}</code>.</li><li>Navigate to the vulnerable feature or endpoint associated with this finding.</li><li>Use the affected parameter/input: <code>{f.affected_parameter||'Not captured'}</code>.</li><li>Use the captured payload only if it exists: <code>{f.payload||'No payload recorded; inspect the scan evidence before attempting reproduction.'}</code>.</li><li>Compare the actual response with the expected secure behavior. Evidence recorded: <code>{f.response_evidence||f.evidence||'No response evidence recorded.'}</code>.</li></ol><div className="text-sm space-y-1"><p><b>Why it was raised:</b> {f.ai_root_cause||f.ai_explanation||f.description||'The recorded scanner alert requires manual verification.'}</p><p><b>Request:</b> {f.request_evidence||'Not captured'}</p><p><b>Response:</b> {f.response_evidence||'Not captured'}</p><p><b>Triggered fields:</b> {storedList(f.ai_triggered_fields).join(', ')||f.affected_parameter||'Not established'}</p><p><b>Remediation:</b> {f.ai_remediation||f.remediation||'Review the issue-specific evidence and apply a suitable fix, then retest.'}</p></div></div>}
    </article>)}</section>)}{filteredItems.length===0&&<div className="panel empty-cell">{archived?'No archived findings.':'No findings recorded yet.'}</div>}</div>;
}
function siteLabel(raw){try{return new URL(raw).host||'Site/target not recorded'}catch{return 'Site/target not recorded'}}
function Detail({label,value}){return <div><div className="field-kicker">{label}</div><div className="whitespace-pre-wrap break-words">{value}</div></div>}

function Review({finding,onDone,onError}){const [decision,setDecision]=useState('confirmed'),[remarks,setRemarks]=useState(''),[severity,setSeverity]=useState('');async function submit(e){e.preventDefault();try{await api(`/findings/${finding.id}/reviews`,{method:'POST',body:{decision,remarks,...(severity?{severity}:{})}});setRemarks('');await onDone()}catch(e){onError(e.message)}}return <form onSubmit={submit} className="border-t border-line pt-3 flex flex-wrap gap-2"><select className={inputCls} value={decision} onChange={e=>setDecision(e.target.value)}><option value="confirmed">Confirm</option><option value="false_positive">Reject as false positive</option><option value="needs_retest">Needs retesting</option><option value="mitigated">Mark mitigated</option></select><select className={inputCls} value={severity} onChange={e=>setSeverity(e.target.value)}><option value="">Keep severity</option>{['info','low','medium','high','critical'].map(x=><option key={x} value={x}>{x}</option>)}</select><input className="input-field flex-1" value={remarks} onChange={e=>setRemarks(e.target.value)} placeholder="Review notes" required/><button className="text-button">Submit review</button></form>}
