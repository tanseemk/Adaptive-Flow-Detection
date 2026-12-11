import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import conformance from "../contracts/conformance.json";
import { sample } from "./sample";
import { Archive, Bytes, boundValue, checkManifest, compare, csv, encode, fingerprint, manifest, parseFiles, safePath, timestamp, validate, verify } from "./engine";
const root=resolve(process.cwd(),"fixtures","RUN-SYN-204");
describe("shared conformance",()=>{
  for(const c of conformance.cases)it(c.name,()=>{
    const a=structuredClone(sample) as Archive;
    for(const [p,changes] of Object.entries(c.changes))Object.assign(a[p],changes);
    for(const p of "remove" in c?c.remove as string[]:[])delete a[p];
    expect([...new Set(validate(a).map(f=>f.rule))].sort()).toEqual(c.expected.toSorted());
  });
  it("fingerprints exact fixture bytes identically to Python",async()=>{
    const b:Bytes={};
    for(const p of Object.keys(sample))b[p]=readFileSync(resolve(root,...p.split("/")));
    const m=await manifest(b);
    const shared=JSON.parse(readFileSync(resolve(process.cwd(),"src","contracts","hash-fixture.json"),"utf8"));
    expect(m).toEqual(shared.manifest);
    expect(await fingerprint(m)).toBe(shared.fingerprint);
  });
});
describe("boundaries and evidence",()=>{
  it("flags missing, new and mismatched hashes without hashing nonexistent files",async()=>{
    const baseline=await manifest(encode(sample));
    const b=encode(sample);delete b["profiles/ion-temperature.json"];b["new.json"]=new TextEncoder().encode("{}");b["metadata.json"]=new TextEncoder().encode("{}");
    const results=verify(await manifest(b),baseline);
    expect(results.map(f=>f.message).sort()).toEqual(["mismatch","missing","new"]);
  });
  it("rejects unsafe paths, encoding, depth, oversized arrays and invalid manifest",()=>{
    for(const p of ["../evil.json","/root.json","C:/file.json","a\\b.json","a/../b.json","x.json\n"])expect(safePath(p)).toBe(false);
    expect(()=>parseFiles({"metadata.json":new Uint8Array([0xff])})).toThrow();
    expect(()=>parseFiles({"metadata.json":new Uint8Array([239,187,191,123,125])})).toThrow();
    expect(()=>parseFiles({"metadata.json":new TextEncoder().encode("[]")})).toThrow();
    let v:unknown={};for(let i=0;i<34;i++)v={v};expect(()=>boundValue(v)).toThrow();
    expect(()=>checkManifest({version:"1.0.0",algorithm:"SHA-256",files:{"../x.json":"a".repeat(64)}})).toThrow();
    const a=structuredClone(sample);a["profiles/electron-temperature.json"].values=Array(10001).fill(1);
    expect(validate(a).some(f=>f.rule==="PRF-001")).toBe(true);
  });
  it("rejects calendar rollover and booleans as numerical samples",()=>{
    expect(timestamp("2026-02-30T00:00:00Z")).toBe(false);
    expect(timestamp("0000-01-01T00:00:00Z")).toBe(false);
    expect(timestamp("2026-10-12T09:30:00Z")).toBe(true);
    const a=structuredClone(sample);a["profiles/electron-temperature.json"].values=[true,1,2,3,4,5];
    expect(validate(a).map(f=>f.rule)).toContain("PRF-003");
  });
  it("reports numerical field changes and neutralizes CSV formulas",()=>{
    const a=structuredClone(sample);a["profiles/electron-temperature.json"].values=[1,2,3,4,5,6];
    expect(compare(sample,a)[0].field).toBe("$/values/0");
    expect(csv([{value:'  =HYPERLINK("bad")'}])).toContain(`"'  =HYPERLINK(""bad"")"`);
  });
});
