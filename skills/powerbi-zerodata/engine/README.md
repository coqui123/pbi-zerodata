# pbz-engine

C# (.NET 10) declassification broker for the `powerbi-zerodata` toolkit. It is the only component
that talks to a live Analysis Services model (the local instance Power BI Desktop starts). It may
read real data internally; its stdout is a closed vocabulary (enums, booleans, buckets, object names,
caller ids, HMACs, log ids, scrubbed messages). Binding contract: `CONTRACT.md` (v1 plus v1.1-v1.5
additions). Response schema: `contract.schema.json` (JSON Schema 2020-12, one `oneOf` branch per verb
plus the error envelope, `additionalProperties: false` everywhere).

## Build

Prerequisites: .NET SDK 10 (10.0.300 used), network access to nuget.org for the first restore.
Packages: `Microsoft.AnalysisServices` 19.118.3 and `Microsoft.AnalysisServices.AdomdClient`
19.118.3 (their transitive Microsoft.Identity.* dependencies come with them). DPAPI is P/Invoke to
`crypt32.dll`; no other packages.

```
cd <skill>\engine
dotnet publish -c Release -r win-x64 --self-contained false -o bin
```

Result: `engine\bin\pbz-engine.exe` (framework-dependent; needs the .NET 10 runtime). Intermediate
output goes to `engine\build\` and `engine\obj\` (safe to delete). `pbz\engine.py` finds the exe at
`engine\bin\pbz-engine.exe`.

## Invocation

```
pbz-engine.exe <verb>      one JSON request on stdin, one JSON response on stdout; exit 0 when that response is written, 1 when the write fails
```

stderr is never written (it is redirected to null inside the process). Raw diagnostics go only to
`private_dir\logs\engine.log` as `log_id TAB base64(DPAPI(utf8 text))`; responses carry the `log_id`.

Source map: `Program.cs` (dispatch, envelope, watchdog), `Json.cs` (request accessors), `Errors.cs`
(classes, DPAPI log), `Scrub.cs` (message scrubber + word allowlist), `Vault.cs` (DPAPI, key, HMAC,
normalization, buckets), `Dax.cs` (quoting, column refs, query guards), `Connect.cs` (ADOMD connection,
TMSCHEMA metadata, `connect`), `Health.cs`, `TmdlValidate.cs`, `Refresh.cs`, `Compiles.cs`,
`ValueIndex.cs` (`index`, shared column stats), `Probe.cs`, `Checks.cs`, `Snapshots.cs`, `Smoke.cs`, `Deps.cs`,
`SynthQuery.cs`, `Memory.cs` (`memory`: storage bands from the two storage DMVs `Conn.StorageDmv` allows, see
CONTRACT.md v1.4).

## Spike results (Desktop Store build 2.159.1231.0, Windows 11)

1. **ADOMD on .NET 10 against the Store Desktop engine: works.** NuGet AdomdClient 19.118.3 opens
   `Data Source=localhost:<port>` (server 17.0.93.x). `DBSCHEMA_CATALOGS` returns exactly one catalog
   (a GUID name); Desktop upgrades compatibility level 1600 to 1606 on load. TOM `Server.Connect`
   works on the same port.
2. **`TmdlSerializer.DeserializeDatabaseFromFolder` on the fixture: works**, including a nameless
   `database` block, `ref role`, and a role `member` (deserializes as ExternalModelRoleMember; Desktop
   opens it). Findings: files not listed by `ref` are still loaded (refs only order objects) and a
   `ref` to a missing file is silently ignored, so the ref/file inventory is the only way to catch
   them. `TmdlFormatException` exposes `Document` ("./tables/X"), `Line` and `LineText`, and its
   message embeds the line text, so the engine rebuilds the message without the Document/Line parts.
   Reference errors (`TmdlDeserializationWithReferenceErrorsException`) carry `SourceObject` strings
   such as `{ Relationship: '...' }` and no line. File names percent-encode characters that are
   invalid in file names (`/` -> `%2F`, `:` -> `%3A`, ...).
3. **Cheapest bind-only `compiles` form:**
   `DEFINE MEASURE 'T'[__pbz_c] = <expr>` + newline + `EVALUATE ROW("x", IF(FALSE(), [__pbz_c]))`.
   It surfaces syntax errors and bind errors (unknown column, measure, table or function; naked
   column reference) and never evaluates the expression (ERROR() and text-to-number conversions stay
   silent); the only cell returned is BLANK and is not read. `FILTER(ROW(...), FALSE())` also binds
   without evaluating but relies on the optimizer; `TOPN(0, ...)` does evaluate (ERROR() fires), so
   it is not used. Syntax errors echo the whole query text; the engine strips it before scrubbing.
4. **Refresh from outside Desktop:** a TOM/TMSL full refresh of M partitions succeeded once in the
   spike but is not reliable: on a later run Desktop showed a modal "Something went wrong" (its Power
   Query session is not available to external clients) and the refresh hung. Contract v1.1 therefore
   forbids engine refreshes of M partitions (see CONTRACT.md). A PBIP whose tables are all calculated
   (DATATABLE / SELECTCOLUMNS / CALENDAR) opens with data and needs no cache.abf, so the fixture is
   built that way; DAX-only recalculation (`calculate`, or `full` on calculated partitions) works.
5. **Port discovery (what `pbz` must do):** the Store `PBIDesktop.exe` command line contains the
   opened `.pbip` path; its child `msmdsrv.exe` has `-s "<...>\AnalysisServicesWorkspaces\AnalysisServicesWorkspace_<guid>\Data"`;
   `<that Data dir>\msmdsrv.port.txt` holds the port as UTF-16LE text without BOM.
   `Get-NetTCPConnection -OwningProcess <msmdsrv pid> -State Listen` agrees. `powerbi-desktop status`
   lists `pid`, `currentFilePath` and `hasUnsavedChanges` per instance (the flag turned true after an
   external refresh). `powerbi-desktop open` cannot find the Store executable
   (`DESKTOP_EXE_NOT_FOUND`, also with `PBI_DESKTOP_PATH` pointing at the WindowsApps alias): open the
   `.pbip` through its file association (`Start-Process` / `os.startfile`) instead.
6. **Closing:** `Process.CloseMainWindow()` on the fixture instance. If Desktop then shows its save
   prompt, the person at the machine answers it; nothing automates the UI.

## Python side: what to call and know

- `pbz/engine.py`: `call(verb, request, timeout=120) -> dict`. Pass `private_dir` (absolute) in every non-ping
  request and `port` for live verbs. Wrapper envelopes: missing exe or unparseable stdout ->
  `ENGINE_UNAVAILABLE`; wall-clock timeout -> `TIMEOUT`; request not JSON-serializable -> `BAD_REQUEST`.
  `perf` returns duration and plan bands only. `check` kind `rls` compares counts inside the process.
  `memory` may add `encoding`, `segment_band`, `ri`, and `ri_count` as closed strings. `refresh` may
  add `objects[].duration_band` when a trace is captured.
- Before any data verb: find the port as in spike 5 for the instance whose file is the workspace's
  `.pbip`, cross-check with bridge status, then call `connect` and compare `tables` with the expected
  model before sending data queries. Never pass a port that belongs to another instance.
- Key: `private_dir\key.bin` = DPAPI(CurrentUser, `CRYPTPROTECT_UI_FORBIDDEN` = 0x1, no entropy,
  no description) of 32 random bytes; the engine creates it when missing (atomic create, first writer
  wins). Read it with `CryptUnprotectData` through ctypes (see `dpapi_unprotect` in
  `tests/test_engine.py`).
- `hmac(value)` = lowercase hex HMAC-SHA256(key, utf8(normalize(value))):
  - text: `s.Normalize(FormC).Trim().ToLowerInvariant()`. Python: `unicodedata.normalize("NFC", s)`,
    strip the .NET whitespace set (Python's `str.strip()` also strips U+001C..U+001F, .NET does not),
    lowercase with 1:1 (simple) mapping (`str.lower()` maps U+0130 to two code points; .NET gives `i`).
  - numbers (int64, double, decimal): round to 12 significant digits (`G12`), fold -0 to 0, then
    .NET `"R"`: shortest round-trip digits, plain notation unless the value is >= 1e17 or < 1e-4
    (then `1E+17`, `1.5E-05`; checked against the .NET 10 runtime), integers without `.0`. Reference: `dotnet_r` / `norm_number` in
    `tests/test_engine.py` (verified against engine output for integers, decimals and dates).
    Int64 values with more than 12 significant digits collapse to the same text (contract rule).
  - dates: `yyyy-MM-ddTHH:mm:ss`; booleans: `true` / `false`; BLANK: the literal string `∅blank`.
  - tuples (snapshot keys and rows): v1 joins the normalized values with U+001F, then one HMAC;
    the v2 framing (`pbz-tuple-v2`, length-prefixed typed frames; see CONTRACT.md "Secrets and
    HMAC") is injective within v2, and digests are only compared within the same encoding and
    the same use.
- v1.1 `word_hmacs` words: split on whitespace, strip non-letters at both ends, keep words with at
  least 3 letters, then `hmac(word)` (reference: `words` in `tests/test_engine.py`).
- `categories.bin` = DPAPI(UTF-8 JSON `{"T[C]": [values sorted ordinally]}`); `index.json` is the version 2 document described in CONTRACT.md Implementation
  clarifications item 13.

## Contract clarifications

The binding Implementation clarifications are in `CONTRACT.md` under "Implementation
clarifications"; that section, not this README, states the corrected implemented behavior for
response containers, group keys, check outcomes, scrubbing, guards, private tables, index
fields, tmdl-validate, snapshots, and refresh.

## Tests

`python tests\test_engine.py` (stdlib + jsonschema). Offline part: envelope errors, `tmdl-validate`
on the fixture and on broken copies, `pbz/engine.py` wrapper. Live part (opens
`tests\fixture\Canary.pbip` through its file association when no instance has it open, and queries
only the instance whose process or bridge status shows that file and whose TMSCHEMA tables equal the
fixture's): every verb, both tiers, Python HMAC/DPAPI reproduction, forced errors, and a canary scan
over all engine stdout/stderr, every file under the skill folder except the fixture sources, and the
private store outside DPAPI blobs. Flags: `--offline`, `--close` (CloseMainWindow at the end),
`--keep` (keep the temporary private_dir).

`python tests\test_memory.py` covers `memory` and `pbz\memory.py` offline (envelopes, closed bands, save / load / stale,
budget); `--live --ws <folder>` adds the live verb on a copy of the fixture already open in Desktop (run it with the same
`PBZ_PRIVATE_ROOT` as the pbz session there): closed bands only, no numbers, no stray strings, no canaries.
