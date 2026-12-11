"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Archive, Bytes, Finding, Manifest, checkManifest, compare, csv, encode, fingerprint, manifest, parseFiles, report, spec, validate, verify } from "../lib/engine";
import { sample } from "../lib/sample";
import conformance from "../contracts/conformance.json";

const screens = ["Overview", "Archive Explorer", "Profile Inspector", "Validation Lab", "Integrity Studio", "Provenance / Reports"];
const numbers = ["01", "02", "03", "04", "05", "06"];
function download(name: string, value: unknown, asCsv = false) {
  const blob = new Blob([asCsv ? String(value) : JSON.stringify(value, null, 2)], { type: asCsv ? "text/csv;charset=utf-8" : "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function Plot({ profile, comparison, zoom }: { profile?: Record<string, unknown>; comparison?: Record<string, unknown>; zoom: number }) {
  const xs = Array.isArray(profile?.coordinates) ? profile.coordinates : [];
  const ys = Array.isArray(profile?.values) ? profile.values : [];
  const otherX = Array.isArray(comparison?.coordinates) ? comparison.coordinates : [];
  const otherY = Array.isArray(comparison?.values) ? comparison.values : [];
  const finite = (n: unknown): n is number => typeof n === "number" && Number.isFinite(n);
  const points = xs.map((x, i) => ({x, y: ys[i]})).filter(p => finite(p.x) && finite(p.y) && p.x <= zoom) as {x:number;y:number}[];
  const other = otherX.map((x, i) => ({x, y: otherY[i]})).filter(p => finite(p.x) && finite(p.y) && p.x <= zoom) as {x:number;y:number}[];
  const all = [...points, ...other];
  const xMin = Math.min(0,...all.map(p=>p.x)), xMax = Math.max(zoom,...all.map(p=>p.x));
  const low = Math.min(0,...all.map(p=>p.y)), high = Math.max(1,...all.map(p=>p.y));
  const x = (n:number) => 62 + (n-xMin)/(xMax-xMin || 1)*620;
  const y = (n:number) => 290-(n-low)/(high-low || 1)*240;
  return <svg className="plot" viewBox="0 0 740 350" role="img" aria-label={`${String(profile?.quantity ?? "Profile")} against normalized radius; coral primary, moss comparison`}>
    <defs><linearGradient id="area" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#C85C43" stopOpacity=".18"/><stop offset="100%" stopColor="#C85C43" stopOpacity="0"/></linearGradient></defs>
    {[0,1,2,3,4].map(i=><g key={i}><line x1="62" x2="682" y1={50+i*60} y2={50+i*60} stroke="#deddd4" strokeDasharray="3 5"/><text x="48" y={54+i*60} textAnchor="end">{(high-(high-low)*i/4).toPrecision(2)}</text></g>)}
    {[0,.2,.4,.6,.8,1].filter(n=>n<=zoom).map(n=><g key={n}><line x1={x(n)} x2={x(n)} y1="50" y2="290" stroke="#e9e6de"/><text x={x(n)} y="313" textAnchor="middle">{n.toFixed(1)}</text></g>)}
    <text x="62" y="25">{String(profile?.unit ?? "—")}</text><text x="370" y="342" textAnchor="middle">NORMALIZED RADIUS · ρ [1]</text>
    {points.length>0&&<path d={`M${x(points[0].x)},290 ${points.map(p=>`L${x(p.x)},${y(p.y)}`).join(" ")} L${x(points[points.length-1].x)},290 Z`} fill="url(#area)"/>}
    <polyline points={points.map(p=>`${x(p.x)},${y(p.y)}`).join(" ")} fill="none" stroke="#C85C43" strokeWidth="3"/>
    <polyline points={other.map(p=>`${x(p.x)},${y(p.y)}`).join(" ")} fill="none" stroke="#66735B" strokeWidth="2" strokeDasharray="7 5"/>
    {points.map((p,i)=><circle key={i} cx={x(p.x)} cy={y(p.y)} r="4" fill="#F1EEE7" stroke="#C85C43" strokeWidth="2"><title>{`ρ ${p.x} · ${p.y} ${String(profile?.unit)}`}</title></circle>)}
  </svg>;
}

export default function Workbench() {
  const [screen,setScreen] = useState("Overview");
  const [archive,setArchive] = useState<Archive>(sample);
  const [bytes,setBytes] = useState<Bytes>(encode(sample));
  const [hashes,setHashes] = useState<Manifest>();
  const [baseline,setBaseline] = useState<Manifest>();
  const [fp,setFp] = useState("");
  const [selected,setSelected] = useState("profiles/electron-temperature.json");
  const [comparison,setComparison] = useState("profiles/ion-temperature.json");
  const [zoom,setZoom] = useState(1);
  const [query,setQuery] = useState("");
  const [severity,setSeverity] = useState("all");
  const [issue,setIssue] = useState(0);
  const [notice,setNotice] = useState("Synthetic demonstration loaded. No experimental data.");
  const [busy,setBusy] = useState(false);
  const [before,setBefore] = useState<Archive>(sample);
  const [beforeBytes,setBeforeBytes] = useState<Bytes>(encode(sample));
  const [beforeHashes,setBeforeHashes] = useState<Manifest>();
  const [beforeFp,setBeforeFp] = useState("");
  const upload = useRef<HTMLInputElement>(null), directory = useRef<HTMLInputElement>(null), baselineInput = useRef<HTMLInputElement>(null), compareInput = useRef<HTMLInputElement>(null);
  const generation = useRef(0);
  const profiles = Object.keys(archive).filter(p=>p!=="metadata.json").sort();
  const profile = archive[selected] ?? archive[profiles[0]];
  const selectedFile = archive[selected] ? selected : profiles[0] ?? "metadata.json";
  const structural = useMemo(()=>validate(archive),[archive]);
  const integrity = useMemo(()=>hashes&&baseline?verify(hashes,baseline):[],[hashes,baseline]);
  const findings = [...structural,...integrity];
  const errors = findings.filter(f=>f.severity==="error").length;
  const warnings = findings.filter(f=>f.severity==="warning").length;
  const filtered = findings.filter(f=>(severity==="all"||f.severity===severity)&&`${f.rule} ${f.file} ${f.field} ${f.message}`.toLowerCase().includes(query.toLowerCase()));
  const activeIssue = filtered[Math.min(issue,filtered.length-1)];
  const metadata = archive["metadata.json"];
  const events = Array.isArray(metadata?.provenance)?metadata.provenance:[];
  const changes = useMemo(()=>compare(before,archive),[before,archive]);
  const fileChanges = useMemo(()=>hashes&&beforeHashes?verify(hashes,beforeHashes):[],[hashes,beforeHashes]);
  const values = (Array.isArray(profile?.values)?profile.values:[]).filter((n):n is number=>typeof n==="number"&&Number.isFinite(n));
  useEffect(()=>{
    let active=true;setBeforeHashes(undefined);setBeforeFp("");
    manifest(beforeBytes).then(async m=>{const f=await fingerprint(m);if(active){setBeforeHashes(m);setBeforeFp(f);}}).catch(()=>{});
    return ()=>{active=false;};
  },[beforeBytes]);
  useEffect(()=>{
    directory.current?.setAttribute("webkitdirectory","");
  },[]);
  useEffect(()=>{
    let active=true; setHashes(undefined);setFp("");
    manifest(bytes).then(async m=>{const f=await fingerprint(m);if(active){setHashes(m);setFp(f);}}).catch(()=>{if(active)setNotice("Hashing unavailable. Use localhost or HTTPS with Web Crypto.");});
    return ()=>{active=false;};
  },[bytes]);
  function load(a: Archive, b: Bytes, message: string) { setArchive(a);setBytes(b);setNotice(message);setIssue(0); }
  async function filesToBytes(files: FileList, folder: boolean): Promise<Bytes> {
    if (!files.length || files.length>spec.limits.files) throw Error("Select 1–128 individual JSON files");
    const b: Bytes={};let total=0;
    for(const f of Array.from(files)){
      total+=f.size;
      if(f.size>spec.limits.fileBytes||total>spec.limits.totalBytes)throw Error("Upload exceeds 1 MiB/file or 8 MiB/archive");
      const path=folder?f.webkitRelativePath.split("/").slice(1).join("/"):f.name;
      if(Object.hasOwn(b,path))throw Error(`Duplicate filename: ${path}. Use folder selection for nested archives.`);
      b[path]=new Uint8Array(await f.arrayBuffer());
    }
    return b;
  }
  async function ingest(files: FileList|null, folder=false, forCompare=false) {
    if(!files)return;const id=++generation.current;setBusy(true);
    try {const b=await filesToBytes(files,folder);const a=parseFiles(b);if(id!==generation.current)return;
      if(forCompare){setBefore(a);setBeforeBytes(b);setNotice("Comparison reference loaded; current archive unchanged.");setScreen("Archive Explorer");}
      else load(a,b,"Local archive loaded. No data leaves this browser.");
    }catch(e){setNotice(`Input rejected: ${e instanceof Error?e.message:String(e)}`);}finally{setBusy(false);}
  }
  function corrupt() {
    const a=structuredClone(sample);
    const c=conformance.cases.find(c=>c.name==="measurements")!;
    for(const [p,patch] of Object.entries(c.changes)) Object.assign(a[p],patch);
    a["metadata.json"].created_at="2025-02-30T00:00:00Z";
    a["profiles/ion-temperature.json"].unit="Celsius";
    load(a,encode(a),"Corruption experiment: invalid timestamp, measurement and unit. Compare with the clean reference.");
  }
  function exportReport(asCsv=false){
    if(!hashes){setNotice("Wait for hashing before exporting a reproducible report.");return;}
    const r=report(archive,hashes,fp,findings);
    const identity={archive_id:r.archive_id,validator_version:r.validator_version,rule_version:r.rule_version,input_fingerprint:fp};
    download(asCsv?"archive-findings.csv":"archive-report.json",asCsv?csv(findings.length?findings.map(f=>({...identity,...f})):[{...identity,status:"no findings"}]):r,asCsv);
  }
  function renderFinding(f:Finding,i:number){return <button key={`${f.rule}-${f.file}-${i}`} className={`finding ${i===issue?"selected":""}`} onClick={()=>setIssue(i)}><span className={`severity ${f.severity}`}>{f.severity==="error"?"!":"△"}</span><span><b>{f.rule}</b> {f.message}<small>{f.file} → {f.field}</small></span><span>↗</span></button>;}
  return <div className="workbench">
    <a className="skip" href="#content">Skip to workbench</a>
    <aside className="sidebar">
      <a href="/archive/" className="brand"><span className="brand-icon">◈</span><span>PROFILE<span>ARCHIVE</span></span></a>
      <div className="workspace-label">RESEARCH WORKSPACE <span>v1.0</span></div>
      <nav aria-label="Workbench screens">{screens.map((s,i)=><button key={s} aria-label={s} onClick={()=>setScreen(s)} aria-current={screen===s?"page":undefined} className={screen===s?"active":""}><span className="nav-number" aria-hidden="true">{numbers[i]}</span>{s}<span className="nav-arrow" aria-hidden="true">↗</span></button>)}</nav>
      <div className="sidebar-bottom"><span className="live-dot"/> LOCAL-FIRST ENGINE<p>Files stay on your machine.<br/>No accounts. No remote processing.</p><div className="sidebar-note">SYNTHETIC RESEARCH EDITION<br/>Not IMAS / ITER certified.</div></div>
    </aside>
    <div className="main-shell">
      <header className="topbar"><div><span className="breadcrumb">WORKBENCH</span><span className="slash">/</span>{screen}</div><span className="private"><span className="live-dot"/> Browser-local session</span></header>
      <main id="content">
        <div className="page-heading"><div><div className="eyebrow">SCIENTIFIC DATA · INTEGRITY EXPLORER</div><h1>{screen==="Overview"?"A clearer view of your archive.":screen==="Profile Inspector"?"The shape of the signal.":screen==="Validation Lab"?"Evidence before conclusions.":screen==="Integrity Studio"?"Trust the baseline. Verify the bytes.":screen==="Archive Explorer"?"Every record, connected.":"Trace the record. Share the evidence."}</h1><p className="lede">{screen==="Overview"?"Inspect structure, investigate profiles, and verify what changed.":screen==="Profile Inspector"?"Inspect radial profiles, numerical quality and compatible comparisons.":screen==="Integrity Studio"?"SHA-256 detects change. It does not establish authorship or authenticity.":"Deterministic checks. Recorded context. Reproducible, local evidence."}</p></div><div className="heading-actions"><button className="button secondary" onClick={()=>exportReport()}>↧ Export report</button><button className="button primary" disabled={busy} onClick={()=>directory.current?.click()}>＋ Open archive</button></div></div>
        <input hidden ref={directory} aria-label="Open archive directory" type="file" multiple onChange={e=>{void ingest(e.target.files,true);e.target.value="";}}/>
        <input hidden ref={upload} aria-label="Open individual JSON records" type="file" multiple accept=".json" onChange={e=>{void ingest(e.target.files);e.target.value="";}}/>
        <input hidden ref={compareInput} aria-label="Load comparison archive directory" type="file" multiple onClick={e=>e.currentTarget.setAttribute("webkitdirectory","")} onChange={e=>{void ingest(e.target.files,true,true);e.target.value="";}}/>
        <input hidden ref={baselineInput} aria-label="Load baseline manifest" type="file" accept=".json" onChange={async e=>{const f=e.target.files?.[0];e.target.value="";if(!f)return;try{if(f.size>spec.limits.fileBytes)throw Error("Manifest is too large");const m=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(await f.arrayBuffer()));checkManifest(m);setBaseline(m);setNotice("Baseline loaded. Origin and authenticity are not verified.");}catch(err){setNotice(`Baseline rejected: ${String(err)}`);}}}/>
        <div className="archive-bar"><div className="archive-emblem">⌘</div><div><span className="mono archive-id">{String(metadata?.run_id??"UNKNOWN ARCHIVE")}</span><span className="tag">SYNTHETIC / UNVERIFIED</span><p>{String(metadata?.title??"Missing metadata")} <span className="muted"> · schema {spec.version}</span></p></div><div className="archive-status"><span className={`status-dot ${errors?"bad":""}`}/>{errors?`${errors} errors detected`:warnings?`${warnings} warnings`:"Structure consistent"}<small>{Object.keys(archive).length} records · {Object.values(bytes).reduce((s,b)=>s+b.length,0).toLocaleString("en-US")} bytes</small></div></div>
        <div className="notice" role="status"><span>◎</span> {notice}<div><button onClick={()=>upload.current?.click()}>Open files</button><button onClick={()=>{generation.current++;load(structuredClone(sample),encode(sample),"Clean synthetic demonstration restored.");}}>Reset sample</button><button onClick={corrupt}>Try corruption</button></div></div>

        {screen==="Overview"&&<>
          <div className="stats-grid">
            {[["ARCHIVE RECORDS",String(Object.keys(archive).length),"Individual JSON files","↗"],["SCIENTIFIC PROFILES",String(profiles.length),"Temperature & density","⌁"],["VALIDATION FINDINGS",String(findings.length),`${errors} errors · ${warnings} warnings`,"⊙"],["BASELINE INTEGRITY",!hashes?"Hashing…":!baseline?"Not set":integrity.length?"Changed":"Matches",!baseline?"Generate or load a baseline":`${integrity.length} file differences`,"◈"]].map(([label,value,detail,icon])=><section className="stat" key={label}><div>{label}<span>{icon}</span></div><strong>{value}</strong><p>{detail}</p></section>)}
          </div>
          <div className="overview-grid"><section className="panel profile-panel"><div className="panel-heading"><div><span className="eyebrow">PROFILE PREVIEW</span><h2>Across the plasma radius</h2></div><button className="text-button" onClick={()=>setScreen("Profile Inspector")}>Investigate profile ↗</button></div><div className="legend"><span><i className="coral"/> Electron temperature</span><span><i className="moss"/> Ion temperature</span><span className="tag">SYNTHETIC</span></div><Plot profile={archive["profiles/electron-temperature.json"]??profile} comparison={archive["profiles/ion-temperature.json"]} zoom={1}/><div className="panel-footer">Normalized radius ρ · illustrative profiles only<span>6 sample locations in clean fixture</span></div></section>
          <section className="panel validation-summary"><div className="panel-heading"><div><span className="eyebrow">DETERMINISTIC VALIDATION</span><h2>Know where you stand.</h2></div><span className="round-icon">↗</span></div><div className={`validation-seal ${errors?"has-errors":""}`}><span>{errors?"!":"✓"}</span><h3>{errors?"Review required":"Structure consistent"}</h3><p>{errors?"The engine found issues in this archive.":"No blocking structural findings."}</p></div><div className="rule-summary">{spec.rules.slice(0,8).map(r=><div key={r.id}><span>{r.id}</span><span className={structural.some(f=>f.rule===r.id)?"coral-text":"moss-text"}>{structural.some(f=>f.rule===r.id)?"REVIEW":"PASS"}</span></div>)}</div><button className="button secondary full" onClick={()=>setScreen("Validation Lab")}>Open validation lab <span>→</span></button></section></div>
          <div className="bottom-grid"><section className="panel compact"><span className="eyebrow">ARCHIVE MAP</span><h2>Connected, not just collected.</h2><div className="relationship"><span>metadata.json</span><b>→</b><span>{profiles.length} profile records</span><b>→</b><span>Recorded provenance</span></div><button className="text-button" onClick={()=>setScreen("Archive Explorer")}>Explore relationships ↗</button></section><section className="panel compact dark-card"><span className="eyebrow">A NOTE ON TRUST</span><h2>Integrity is not authenticity.</h2><p>A matching hash confirms byte consistency against a baseline — not who created the data.</p><button className="text-button" onClick={()=>setScreen("Integrity Studio")}>Inspect the integrity model ↗</button></section></div>
        </>}

        {screen==="Archive Explorer"&&<>
          <div className="two-column"><section className="panel"><div className="panel-heading"><h2>Archive tree</h2><span className="tag">{Object.keys(archive).length} FILES</span></div><div className="file-tree">{Object.keys(archive).sort().map(p=><button key={p} className={selected===p?"selected":""} onClick={()=>setSelected(p)}><span>↳</span>{p}<small>{bytes[p]?.length??0} B</small></button>)}</div><div className="panel-footer">Only individual JSON records. Never archive extraction.</div></section><section className="panel"><div className="panel-heading"><h2>Record inspector</h2><button className="text-button" onClick={()=>download("record.json",archive[selected]??metadata)}>Export record ↧</button></div><div className="record-path">{archive[selected]?selected:"metadata.json"}</div><pre>{JSON.stringify(archive[selected]??metadata,null,2)}</pre></section></div>
          <section className="panel comparison-panel"><div className="panel-heading"><div><span className="eyebrow">ARCHIVE COMPARISON</span><h2>Field-level change ledger</h2></div><button className="button secondary" onClick={()=>compareInput.current?.click()}>Load reference folder</button></div><p className="inset">Comparing reference → active archive. Clean synthetic sample is the initial reference. {hashes&&beforeHashes?`${fileChanges.length} added / removed / byte-changed files.`:"File hashes pending."}</p>{fileChanges.length>0&&<div className="inset">{fileChanges.map(f=><p className="mono" key={f.file}>{f.message==="new"?"ADDED":f.message==="missing"?"REMOVED":"CHANGED"} · {f.file}</p>)}</div>}<div className="table-scroll"><table><thead><tr><th>File / field</th><th>Before</th><th>After</th></tr></thead><tbody>{changes.map((c,i)=><tr key={i}><td><span className="mono">{c.file}</span><small>{c.field}</small></td><td>{JSON.stringify(c.before)}</td><td>{JSON.stringify(c.after)}</td></tr>)}</tbody></table>{!changes.length&&<p className="empty">No field or value changes.</p>}</div><div className="panel-footer"><button className="text-button" disabled={!hashes||!beforeHashes} onClick={()=>download("archive-comparison.json",{archive_id:metadata?.run_id,validator_version:spec.validator,rule_version:spec.version,input_fingerprint:fp,before_fingerprint:beforeFp,files:fileChanges,changes})}>Export comparison JSON ↧</button><button className="text-button" disabled={!hashes||!beforeHashes} onClick={()=>download("archive-comparison.csv",csv((changes.length?changes:[{file:"",field:"",before:null,after:null}]).map(c=>({archive_id:metadata?.run_id,validator_version:spec.validator,rule_version:spec.version,input_fingerprint:fp,before_fingerprint:beforeFp,...c}))),true)}>Export comparison CSV ↧</button></div></section>
        </>}

        {screen==="Profile Inspector"&&<>
          <section className="panel"><div className="panel-heading"><div><span className="eyebrow">RADIAL PROFILE</span><h2>{String(profile?.quantity??"No profile").replaceAll("_"," ")}</h2></div><label>Primary profile<select value={selectedFile} onChange={e=>setSelected(e.target.value)}>{profiles.map(p=><option key={p} value={p}>{p.split("/").at(-1)}</option>)}</select></label></div><div className="plot-toolbar"><label>Compare with<select value={comparison} onChange={e=>setComparison(e.target.value)}><option value="">None</option>{profiles.filter(p=>p!==selectedFile&&archive[p].unit===profile?.unit).map(p=><option key={p} value={p}>{p.split("/").at(-1)}</option>)}</select></label><label>Radius window <input type="range" min=".2" max="1" step=".2" value={zoom} onChange={e=>setZoom(Number(e.target.value))}/><span className="mono">0 – {zoom.toFixed(1)}</span></label></div><div className="legend inset"><span><i className="coral"/> Primary</span><span><i className="moss"/> Compatible comparison</span></div><Plot profile={profile} comparison={archive[comparison]?.unit===profile?.unit?archive[comparison]:undefined} zoom={zoom}/><div className="profile-stat-row"><span>FINITE SAMPLES <b>{values.length}</b></span><span>MINIMUM <b>{values.length?Math.min(...values).toPrecision(3):"—"}</b></span><span>MAXIMUM <b>{values.length?Math.max(...values).toPrecision(3):"—"}</b></span><span>UNIT <b>{String(profile?.unit??"—")}</b></span></div></section>
          <section className="panel comparison-panel"><div className="panel-heading"><h2>Measurements & quality</h2><span className="tag">NO INTERPOLATION</span></div><div className="table-scroll"><table><thead><tr><th>Sample</th><th>ρ [1]</th><th>Value [{String(profile?.unit)}]</th><th>Quality</th></tr></thead><tbody>{(Array.isArray(profile?.values)?profile.values:[]).slice(0,200).map((v,i)=><tr key={i}><td>{String(i).padStart(3,"0")}</td><td>{String(Array.isArray(profile?.coordinates)?profile.coordinates[i]:"missing")}</td><td>{JSON.stringify(v)}</td><td>{typeof v==="number"&&Number.isFinite(v)?"Finite":"INVALID MEASUREMENT"}</td></tr>)}</tbody></table></div><div className="panel-footer">Table displays first 200 samples. Plot omits invalid numeric pairs; validation retains every finding.</div></section>
        </>}

        {screen==="Validation Lab"&&<><div className="lab-toolbar"><label className="search-label">Search findings<input placeholder="Rule, file, field or message…" value={query} onChange={e=>{setQuery(e.target.value);setIssue(0);}}/></label><label>Severity<select value={severity} onChange={e=>{setSeverity(e.target.value);setIssue(0);}}><option value="all">All severities</option><option value="error">Errors</option><option value="warning">Warnings</option></select></label><span className="mono">{filtered.length} findings</span></div><div className="two-column"><section className="panel"><div className="panel-heading"><h2>Findings ledger</h2><span className="tag">RULE SET {spec.version}</span></div>{filtered.map(renderFinding)}{!filtered.length&&<div className="empty"><span className="large-check">✓</span><h3>No matching findings</h3><p>Use “Try corruption” to explore deterministic failures.</p></div>}</section><section className="panel"><div className="panel-heading"><h2>Finding inspector</h2></div>{activeIssue?<div className="issue-detail"><span className="tag">{activeIssue.rule} · {activeIssue.severity}</span><h3>{activeIssue.message}</h3><dl><dt>Record</dt><dd>{activeIssue.file}</dd><dt>Field location</dt><dd>{activeIssue.field}</dd><dt>Remediation</dt><dd>{activeIssue.remediation}</dd></dl><button className="button secondary" onClick={()=>{setSelected(activeIssue.file);setScreen("Archive Explorer");}}>Inspect record →</button></div>:<p className="empty">Select a finding to inspect its location and remediation.</p>}</section></div><section className="panel comparison-panel"><div className="panel-heading"><h2>Versioned rule registry</h2></div><div className="table-scroll"><table><thead><tr><th>Rule</th><th>Check</th><th>State</th></tr></thead><tbody>{spec.rules.map(r=><tr key={r.id}><td className="mono">{r.id}</td><td>{r.title}</td><td>{r.id==="INT-001"&&!baseline?"NOT ASSESSED":findings.some(f=>f.rule===r.id)?"REVIEW":"PASS"}</td></tr>)}</tbody></table></div></section></>}

        {screen==="Integrity Studio"&&<>
          <div className="integrity-banner"><span>◈</span><div><h2>{!hashes?"Computing SHA-256…":!baseline?"No baseline. No integrity conclusion.":integrity.length?"Content differs from baseline.":"All file bytes match the baseline."}</h2><p>A baseline generated now records current bytes; it cannot detect earlier tampering. Protect baselines independently.</p></div></div><div className="toolbar"><button className="button primary" disabled={!hashes} onClick={()=>{setBaseline(hashes);setNotice("Session baseline recorded from current bytes. Not an authenticity claim.");}}>Record current baseline</button><button className="button secondary" onClick={()=>baselineInput.current?.click()}>Load baseline</button><button className="button secondary" disabled={!hashes} onClick={()=>download("sha256-manifest.json",hashes)}>Export current manifest ↧</button>{baseline&&<button className="text-button" onClick={()=>download("baseline-manifest.json",baseline)}>Export baseline ↧</button>}</div><section className="panel"><div className="panel-heading"><h2>Byte-level evidence</h2><span className="tag">SHA-256</span></div><div className="table-scroll"><table><thead><tr><th>File</th><th>Current SHA-256</th><th>Baseline result</th></tr></thead><tbody>{[...new Set([...Object.keys(hashes?.files??{}),...Object.keys(baseline?.files??{})])].sort().map(p=><tr key={p}><td className="mono">{p}</td><td className="hash">{hashes?.files[p]??"MISSING"}</td><td><span className="tag">{!baseline?"NOT ASSESSED":integrity.find(f=>f.file===p)?.message.toUpperCase()??"MATCH"}</span></td></tr>)}</tbody></table></div></section><section className="panel compact comparison-panel"><span className="eyebrow">INPUT FINGERPRINT</span><p className="hash">{fp||"Pending Web Crypto"}</p><p>SHA-256 of sorted path ↦ file-digest lines. Whitespace changes in source files alter the fingerprint.</p></section>
        </>}

        {screen==="Provenance / Reports"&&<div className="two-column"><section className="panel"><div className="panel-heading"><div><span className="eyebrow">RECORDED, NOT AUTHENTICATED</span><h2>The archive&apos;s paper trail.</h2></div></div><div className="timeline">{events.map((event,i)=>{const e=event&&typeof event==="object"?event as Record<string,unknown>:{};return <article key={i}><span className="timeline-dot"/><time>{String(e.timestamp??"Invalid timestamp")}</time><h3>{String(e.actor??"Unknown actor")}</h3><p>{String(e.action??"Missing action")}</p></article>;})}{!events.length&&<p>No recorded provenance events.</p>}</div><div className="panel-footer">Events are untrusted metadata. Editing is not offered in this workbench; reports preserve recorded values.</div></section><section className="panel"><div className="panel-heading"><h2>Reproducible report</h2><span className="tag">v{spec.validator}</span></div><div className="issue-detail"><p>Includes archive ID, rule and validator versions, exact input fingerprint, SHA-256 manifest and field-level findings.</p><div className="toolbar"><button className="button primary" disabled={!hashes} onClick={()=>exportReport()}>JSON report ↧</button><button className="button secondary" disabled={!hashes} onClick={()=>exportReport(true)}>Safe CSV ↧</button></div><p className="muted">Formula-like CSV cells are prefixed with an apostrophe. Input fields are included verbatim as text: review sensitive metadata before sharing.</p></div><pre className="report-preview">{JSON.stringify({archive_id:metadata?.run_id,validator_version:spec.validator,rule_version:spec.version,input_fingerprint:fp,findings:findings.length,integrity:baseline?`${integrity.length} differences`:"not assessed"},null,2)}</pre></section></div>}
        <footer><span>PROFILE ARCHIVE / RESEARCH WORKBENCH</span><span>RULE SET {spec.version} <b>·</b> SYNTHETIC DATA ONLY <b>·</b> NO AUTHENTICITY CLAIM</span></footer>
      </main>
    </div>
  </div>;
}
