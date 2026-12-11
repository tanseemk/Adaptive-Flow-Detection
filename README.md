# Profile Archive / Integrity Explorer

A local-first scientific investigation workbench and Python CLI. **All included data is synthetic** (`RUN-SYN-204`); this is not an official IMAS implementation, an ITER-certified tool, or a scientific inference system.

## Run

Requirements: Node 24, npm, Python 3.12. Commands run **inside this package**; on Windows use `npm.cmd`.

```powershell
npm.cmd ci
npm.cmd run dev
# http://localhost:3000/archive/

python -m pip install -r requirements.lock
python -m pip install --no-deps -e .
python -m profile_archive.cli validate fixtures\RUN-SYN-204
python -m profile_archive.cli manifest fixtures\RUN-SYN-204 --output baseline.json
python -m profile_archive.cli verify fixtures\RUN-SYN-204 baseline.json
python -m profile_archive.cli compare fixtures\RUN-SYN-204 fixtures\RUN-SYN-204
python -m profile_archive.cli validate fixtures\RUN-SYN-204 --format csv --output findings.csv
```

`--output` creates a **new** file, never overwrites, and rejects destinations inside the input archive. Keep manifests/reports outside archive folders. Without `--output`, results go to stdout. Exit status: `0` no blocking errors (warnings allowed), `1` validation/integrity errors, `2` rejected input or invocation. `manifest` records current bytes even when structural findings exist; it is not a validation approval. `compare` returns an evidence report, not a blocking validation gate.

```powershell
npm.cmd test
python -m compileall -q profile_archive tests
python -m pytest -q
npm.cmd run build
npm.cmd audit --omit=dev
```

Production is a **static export** in `out`, configured with `basePath: "/archive"` and `trailingSlash: true`. The parent portfolio launcher serves this directory at **http://localhost:8765/archive/**; its landing page remains `/`. A plain server mapping `out` to `/` will not resolve base-path assets. For standalone local use, `npm.cmd run dev` understands the base path. No Next server, API routes, external fonts, remote scripts, analytics or data services are needed in production. Fonts use local Georgia/Arial/Consolas fallbacks.

## Workbench

* **Overview:** live record/profile counts, deterministic findings, preview and explicit unassessed baseline state.
* **Archive Explorer:** file tree, raw text inspector, connected references, reference-folder comparison with byte-level added/removed/changed files and JSON-pointer-like field/value differences.
* **Profile Inspector:** custom accessible SVG plot, compatible-unit comparison, radius-window zoom, finite statistics and a quality table. Invalid numeric pairs are omitted from the plot, never silently repaired; all findings remain. The table shows the first 200 samples, while validation processes all bounded samples.
* **Validation Lab:** searchable/severity-filtered findings, rule registry and field/remediation inspector.
* **Integrity Studio:** Web Crypto SHA-256, session/load/export baselines, missing/new/mismatch detection and input fingerprint.
* **Provenance / Reports:** recorded-event timeline, versioned JSON reports, formula-neutralized CSV.

Use **Open archive** to select a directory of individual JSON files. Folder structure is retained after removing the selected top-level directory name. **Open files** supports a flat archive whose metadata references match those filenames; duplicate basenames are rejected. There is deliberately **no ZIP/tar upload or extraction**. Browser file APIs do not expose symlink identity; the CLI performs filesystem link checks.

**Try corruption** loads three controlled faults (invalid calendar timestamp, null measurement, unsupported unit); **Reset sample** restores clean data. Record a clean baseline before corruption to demonstrate hash mismatches. Built-in sample records are imported JSON and serialized in memory; their whitespace/byte hashes differ from the on-disk fixture. Upload the fixture directory when comparing browser and CLI exact-byte manifests.

The browser never edits recorded provenance. Archive data remains in memory and is lost on reload. JSON/CSV downloads are user-initiated. Record export intentionally exports that selected raw record; review before sharing.

## Contracts and rule semantics

`src/contracts/rules.json` is the authoritative rule registry, severities, units, limits and versions. `archive.schema.json` describes the metadata/profile record structures (Draft 2020-12); focused deterministic checks implement structural and cross-record constraints and preserve distinct rule findings rather than stopping at the first schema error. Python uses jsonschema to enforce object records at ingestion; tests validate the full clean fixture schema. `conformance.json` supplies shared clean/corrupt mutations and expected rule IDs to Vitest and Pytest. `hash-fixture.json` pins exact source-byte digests and fingerprint for both engines. Rules/version changes require updating both engines and the shared tests.

| ID | Check |
|---|---|
| ARC-001 | Nonempty metadata run ID/title/profile list and valid calendar timestamp |
| ARC-002 | Every profile run ID matches metadata |
| PRF-001 | Nonempty, equal coordinate/value lengths; maximum 10,000 |
| PRF-002 | Finite numeric, strictly increasing coordinates |
| PRF-003 | Finite numeric measurements; booleans/null/strings fail |
| UNT-001 | Temperature in `keV`, density in `m^-3`, normalized coordinate unit `1` |
| REF-001 | Unique contained existing references; orphan records |
| PRV-001 | At least one actor/action/valid timestamp event (warning) |
| INT-001 | Missing, new or mismatched files relative to supplied baseline |

Timestamps use exactly `YYYY-MM-DDTHH:mm:ssZ` (years 0001–9999), rejecting offsets, fractional seconds, leap seconds and invalid dates. JSON numeric interpretation is IEEE-754 binary64 in both engines; do not encode precision-critical large integer identifiers as numbers. Arrays over ingestion limits are rejected before validation. Nonfinite numeric values that can arise from JSON exponents produce numeric findings; nonstandard `NaN`/`Infinity` tokens are rejected. Duplicate object keys follow JSON's common last-value-wins parser behavior; producers should emit unique keys. Unknown additional metadata is retained as untrusted text, not executed.

Archive paths use portable ASCII segments `[A-Za-z0-9_.-]`, `/` separators, `.json` suffix, at most 240 characters, with no absolute path, backslash, colon, `.` or `..` segment. This intentionally rejects some otherwise valid filesystem names. `metadata.json` is reserved for metadata; all other records are treated as profiles. Missing metadata still permits profile numerical inspection but fails ARC-001. Orphan detection needs metadata. Reference errors do not prevent numerical checks on present files.

Manifest contract:

```json
{"version":"1.0.0","algorithm":"SHA-256","files":{"metadata.json":"<64 lowercase hex characters>"}}
```

Hashes cover **original uploaded/read bytes**, not parsed/canonical JSON. The input fingerprint is SHA-256 of UTF-8 lines `path<TAB>lowercase-digest<LF>` sorted lexically by archive path. Reports contain archive ID, validator/rule versions, fingerprint, manifest, and findings with stable rule/severity/file/field/remediation. Comparison reports include before/after evidence and file differences in CLI; browser comparisons include both fingerprints and the same categories. Object order does not create field differences, but source whitespace/order changes do create byte differences. CSV carries report identity on every row (including a clean-summary row) and quotes fields, escaping quotes and prefixing formula-like text (`=`, `+`, `-`, `@`, tab, carriage return after whitespace) with `'`.

## Architecture

`src/app`: client-side React workbench, CSS/Tailwind 4, local font stacks; `src/lib`: pure browser engine and SVG UI integration; `profile_archive`: Python parser, deterministic engine and argparse CLI; `fixtures`: individual synthetic records; `tests`/`src/lib/*.test.ts`: ingestion, cross-language fixtures, integrity, CLI and export regressions.

Next generates TypeScript files outside `src`; therefore `tsconfig.rootDir` is `.` (the Next-specific override), `outDir` is `dist`, bundler resolution is enabled, and actual production artifacts are `out`. No runtime Python subprocesses or Python backend are used by the browser. The CLI's editable install expects this repository layout because its shared contracts live in `src/contracts`; a standalone wheel distribution is not provided.

## Threat model and boundaries

* Inputs are untrusted: max 128 files, 1 MiB/file, 8 MiB/archive; JSON depth 32, 100,000 nodes/record, 10,000 entries/array; strict UTF-8 without BOM. Python additionally bounds directory entries to 256 and rejects symlinks/junctions under the root. All files must be ordinary JSON files. Binary/compressed inputs are rejected.
* Directory reads are bounded, but not a filesystem sandbox or race-resistant snapshot. Do not validate a directory concurrently writable by an adversary; link/stat/open races and special-filesystem behavior require OS isolation. CLI roots should reside in a trusted parent directory. There is no automatic file watching.
* React renders text, never unsafe HTML; no eval, shell execution, uploads to servers or archive extraction. A static host should set `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a CSP such as `default-src 'self'; connect-src 'none'; img-src 'self' blob: data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`. Next bootstrapping requires an audited script hash/nonce policy or narrowly permitted inline bootstrap scripts; do not copy this partial policy as a tested deployment header. GitHub Pages cannot configure arbitrary HTTP headers. Development HMR needs looser `connect-src`.
* SHA-256 verifies consistency against a baseline, **not authenticity**. A maliciously replaced baseline can bless malicious data. Strong authenticity needs protected signatures or a trusted external record. Recorded provenance is mutable input, not verified evidence of identity.
* Reports omit entire source records by default, but identifiers, paths, findings and explicit comparison values may contain sensitive input. There is no reliable automatic secret discovery/redaction. Do not feed real secrets or executable content; review exports before disclosure. CSV neutralization mitigates common spreadsheet formula injection, not every spreadsheet import behavior.
* Byte/depth bounds mitigate accidental resource exhaustion, not every hostile workload. Validation is synchronous in the browser; very large allowed inputs may briefly block the UI. No task timeout/process sandbox is implemented.
* Unknown scientific quantities/units are rejected; there is no physical plausibility, equilibrium, uncertainty, SI conversion or experiment-validity certification. Plot windowing is not analytical resampling.

## Verification and supply chain

Final verification: Vitest **15 passed**; isolated-environment Pytest **20 passed, 1 skipped** (Windows symlink-creation privilege unavailable); Python compile, `pip check`, a clean `npm ci` and static build passed. Shared tests cover all nine rules including missing/new/mismatched hashes. The actual Playwright smoke runner passed against `http://127.0.0.1:8765/archive/`, including desktop/mobile navigation, fixture ingestion, rejection, baseline/corruption, report download, keyboard skip navigation, and **zero page errors** in default and German browser locales. Integration screenshots are captured by the parent portfolio workflow, not claimed here.

The integrated browser initially exposed React hydration error #418: multiple JSX text children in SVG point `<title>` elements generated server text-boundary comments that did not match browser parsing. Each title now has one deterministic text child; no hydration-warning suppression is used. Byte counts additionally specify `en-US` rather than inheriting the browser locale. The smoke runner guards both regressions on real Chromium.

`requirements.lock` is a real `pip freeze --exclude-editable` from a newly created package-local Python 3.12 virtual environment containing only this editable package and pytest plus their dependencies. The environment passed compile/tests/`pip check` and was removed afterward. The lock contains exact versions, no absolute editable/file/wheel paths, and no global-environment packages; install this package separately with `python -m pip install --no-deps -e .`. It is a Windows-generated **version freeze, not a hash-verified or universally cross-platform lock**; Chromium/Playwright are optional external test prerequisites and are not included.

Production audit initially found **3 vulnerabilities (2 high, 1 critical)** at Next 15.5.9. Next was patched to **15.5.29**. An intermediate `npm.cmd audit --omit=dev` exited **1**, reporting **3 vulnerabilities (1 moderate, 2 high)**: Next's transitive PostCSS (`<=8.5.22`, XSS/source-map reads) and Sharp (`<=0.35.5-rc.1`, bundled image-library advisories). Follow-up remediation pins a stable compatible PostCSS **8.5.34** override (same major) and updates Sharp to **0.35.6**, explicitly allowed by Next's `^0.34.3 || ^0.35.5` range. A clean `npm ci` and `npm ls postcss sharp` verified these exact versions throughout the graph without invalid dependencies. No canary/forced framework upgrade was used. Tests, build and real browser checks passed after these updates.

The **final production audit could not complete**: the configured registry returned HTTP **429 Too Many Requests** at its advisory bulk endpoint, and npm exited **1**. Therefore the older three-finding result is historical, not a claim that those installed versions remain vulnerable, and the final graph is **not claimed audit-clean**. Re-run `npm.cmd audit --omit=dev` when the endpoint permits requests. Historical advisory identifiers: PostCSS `GHSA-qx2v-qp2m-jg93`, `GHSA-6g55-p6wh-862q`, `GHSA-fxqj-rqcc-2cmp`, `GHSA-r28c-9q8g-f849`; Sharp `GHSA-f88m-g3jw-g9cj`, `GHSA-rgj7-g3m4-5g8c`, `GHSA-wq5f-xc86-pv6w`. Dev dependency audit, Bandit and pip-audit were not executed.

The deployed artifact is static HTML/CSS/JS with no image optimizer/server, and uploaded data never reaches PostCSS/Sharp. This reduces exposure, not a security guarantee. `ci/package.yml` is a CI template scoped to this package, intentionally **not installed at the shared repository root**. The parent repository can incorporate it into its own workflow. Audits are visible and nonblocking; tests/build are blocking.

Optional browser smoke against the already-running parent launcher (requires installed Python Playwright/Chromium):

```powershell
python tests\browser_smoke.py http://localhost:8765/archive/
```

It does not start a server or download a browser. It exercises six screens, keyboard skip navigation, local fixture ingestion, safe rejection, a baseline/corruption roundtrip, report download, and mobile overflow. It does not replace a full WCAG/manual accessibility assessment.
