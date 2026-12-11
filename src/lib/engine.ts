import spec from "../contracts/rules.json";
export { spec };
export type RecordData = Record<string, unknown>;
export type Archive = Record<string, RecordData>;
export type Bytes = Record<string, Uint8Array>;
export type Finding = { rule: string; severity: string; file: string; field: string; message: string; remediation: string };
export type Manifest = { version: string; algorithm: "SHA-256"; files: Record<string, string> };
export const safePath = (p: string) => p.length <= 240 && p.endsWith(".json") && /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*\.json$/.test(p) && p.split("/").every(x => x !== "." && x !== "..");
export function boundValue(value: unknown) {
  const pending: [unknown,number][] = [[value,0]];let count=0;
  while(pending.length){
    const [v,depth]=pending.pop()!;
    if(depth>32||++count>100000||(Array.isArray(v)&&v.length>spec.limits.samples))throw Error("JSON nesting, array or node limit exceeded");
    if(v&&typeof v==="object")for(const item of Object.values(v))pending.push([item,depth+1]);
  }
}
export function timestamp(x: unknown): boolean {
  return typeof x === "string" && Number(x.slice(0,4)) >= 1 && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(x) && Number.isFinite(Date.parse(x)) && new Date(x).toISOString().replace(".000Z", "Z") === x;
}
const text = (x: unknown) => typeof x === "string" && x.trim().length > 0;
const numeric = (x: unknown): x is number => typeof x === "number" && Number.isFinite(x);
export function validate(a: Archive): Finding[] {
  const findings: Finding[] = [];
  function add(rule: string, file: string, field: string, message: string) {
    const r = spec.rules.find(r => r.id === rule)!;
    findings.push({ rule, severity: r.severity, file, field, message, remediation: r.remediation });
  }
  const m = a["metadata.json"];
  if (!m || !text(m.run_id) || !text(m.title) || !timestamp(m.created_at) || !Array.isArray(m.profiles) || !m.profiles.length) add("ARC-001", "metadata.json", "$", "Missing or invalid required metadata / UTC timestamp");
  if (m && (!Array.isArray(m.provenance) || !m.provenance.length || m.provenance.some(e => !e || typeof e !== "object" || !text(e.actor) || !text(e.action) || !timestamp(e.timestamp)))) add("PRV-001", "metadata.json", "provenance", "Incomplete recorded provenance");
  const refs = m && Array.isArray(m.profiles) ? m.profiles : [];
  const seen = new Set<string>();
  for (const p of refs) {
    if (typeof p !== "string" || !safePath(p) || p === "metadata.json" || !a[p] || seen.has(p)) add("REF-001", "metadata.json", "profiles", `Invalid, duplicate or missing reference: ${String(p)}`);
    if (typeof p === "string") seen.add(p);
  }
  for (const file of Object.keys(a).sort()) {
    if (file === "metadata.json") continue;
    if (m && !seen.has(file)) add("REF-001", file, "$", "Orphan record is not referenced by metadata");
    const p = a[file];
    if (m && p.run_id !== m.run_id) add("ARC-002", file, "run_id", "Run identifier differs from metadata");
    const x = p.coordinates, y = p.values;
    if (!Array.isArray(x) || !Array.isArray(y) || !x.length || !y.length || x.length !== y.length || x.length > spec.limits.samples || y.length > spec.limits.samples) add("PRF-001", file, "coordinates,values", "Invalid array lengths");
    if (!Array.isArray(x) || x.some((v, i) => !numeric(v) || (i > 0 && (!numeric(x[i-1]) || v <= x[i-1])))) add("PRF-002", file, "coordinates", "Coordinates must be finite and strictly increasing");
    if (!Array.isArray(y) || y.some(v => !numeric(v))) add("PRF-003", file, "values", "Measurements must be finite numbers");
    if (typeof p.quantity !== "string" || !(p.quantity in spec.units) || spec.units[p.quantity as keyof typeof spec.units] !== p.unit || p.coordinate_unit !== "1") add("UNT-001", file, "quantity,unit,coordinate_unit", "Unsupported quantity or unit");
  }
  return findings;
}
export function parseFiles(bytes: Bytes): Archive {
  const entries = Object.entries(bytes);
  if (!entries.length || entries.length > spec.limits.files || entries.reduce((s, [, b]) => s + b.length, 0) > spec.limits.totalBytes) throw Error("Archive count or total byte limit exceeded");
  const a: Archive = {};
  for (const [path, b] of entries) {
    if (!safePath(path) || b.length > spec.limits.fileBytes) throw Error(`Rejected path or file size: ${path}`);
    const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);
    if (raw.charCodeAt(0) === 0xfeff) throw Error("UTF-8 BOM is not supported");
    const value = JSON.parse(raw);
    boundValue(value);
    if (!value || Array.isArray(value) || typeof value !== "object") throw Error(`Expected JSON object: ${path}`);
    a[path] = value;
  }
  return a;
}
export const encode = (a: Archive): Bytes => Object.fromEntries(Object.entries(a).map(([p, v]) => [p, new TextEncoder().encode(JSON.stringify(v))]));
async function digest(b: Uint8Array) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(b).buffer))).map(n => n.toString(16).padStart(2, "0")).join("");
}
export async function manifest(bytes: Bytes): Promise<Manifest> {
  const files: Record<string, string> = {};
  for (const p of Object.keys(bytes).sort()) files[p] = await digest(bytes[p]);
  return { version: spec.version, algorithm: "SHA-256", files };
}
export async function fingerprint(m: Manifest) {
  return digest(new TextEncoder().encode(Object.keys(m.files).sort().map(p => `${p}\t${m.files[p]}\n`).join("")));
}
export function checkManifest(value: unknown): asserts value is Manifest {
  const m = value as Manifest;
  if (!m || m.version !== spec.version || m.algorithm !== "SHA-256" || !m.files || Array.isArray(m.files) || typeof m.files !== "object" || Object.keys(m.files).length > spec.limits.files || Object.entries(m.files).some(([p, h]) => !safePath(p) || typeof h !== "string" || h.length !== 64 || !/^[a-f0-9]{64}$/.test(h))) throw Error("Invalid manifest contract");
}
export function verify(current: Manifest, baseline: Manifest): Finding[] {
  checkManifest(baseline);
  return [...new Set([...Object.keys(current.files), ...Object.keys(baseline.files)])].sort().flatMap(file => {
    const status = !current.files[file] ? "missing" : !baseline.files[file] ? "new" : current.files[file] !== baseline.files[file] ? "mismatch" : "";
    const r = spec.rules.find(r => r.id === "INT-001")!;
    return status ? [{ rule: r.id, severity: r.severity, file, field: "sha256", message: status, remediation: r.remediation }] : [];
  });
}
export function compare(before: Archive, after: Archive) {
  const changes: {file: string; field: string; before: unknown; after: unknown}[] = [];
  function walk(file: string, field: string, a: unknown, b: unknown) {
    if (JSON.stringify(a) === JSON.stringify(b)) return;
    if (a !== null && b !== null && typeof a === "object" && typeof b === "object" && a && b) {
      for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) walk(file, `${field}/${k.replace(/~/g,"~0").replace(/\//g,"~1")}`, (a as RecordData)[k], (b as RecordData)[k]);
    } else changes.push({file, field, before: a ?? null, after: b ?? null});
  }
  for (const f of [...new Set([...Object.keys(before), ...Object.keys(after)])].sort()) walk(f, "$", before[f], after[f]);
  return changes;
}
export function report(archive: Archive, current: Manifest, inputFingerprint: string, findings: Finding[]) {
  return { archive_id: archive["metadata.json"]?.run_id ?? "unknown", validator_version: spec.validator, rule_version: spec.version, input_fingerprint: inputFingerprint, integrity: "Content comparison only; not authenticity", manifest: current, findings };
}
export function csv(rows: Record<string, unknown>[]) {
  if (!rows.length) return "rule,severity,file,field,message,remediation\r\n";
  const keys = Object.keys(rows[0]);
  const cell = (v: unknown) => {
    let s = typeof v === "object" && v !== null ? JSON.stringify(v) : String(v ?? "");
    if (/^[\s]*[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  };
  return [keys.map(cell).join(","), ...rows.map(r => keys.map(k => cell(r[k])).join(","))].join("\r\n");
}
