# pbz-engine contract (v1 plus v1.1-v1.5 additions)

`pbz-engine.exe` is the only component that talks to a live Analysis Services model (the local
instance Power BI Desktop starts). It is a **declassification broker**: it may read real data
internally, but everything it writes to stdout is built from a closed vocabulary. Python (`pbz`)
is its only caller.

## Invocation

```
pbz-engine.exe <verb>        request JSON on stdin, one response JSON object on stdout
```

- Exit code 0 whenever a JSON response was written (including `ok:false`). Non-zero only if the
  process could not write JSON at all.
- stderr: never used. All diagnostics go to the private raw log.
- No durations, timings, row counts or values in stdout unless a field below explicitly allows a
  bucket.
- `private_dir` is required, absolute, and created with its subfolders for every verb except ping.
  It is optional or null for ping; when present on ping it is validated and created the same way.
  The path is absolute, for example under `%USERPROFILE%\.pbz-private\<ws-id>`, kept out of
  AppData because packaged hosts virtualize it.
- Ping `version` remains the fixed protocol string `"1"`; additions do not change it. Capability
  discovery remains out of scope.
- Request `timeout_s` is optional on any verb, integer 1-3600, default 60. It is primarily a
  per-ADOMD-command engine budget, not a whole-verb deadline, so multi-command verbs can run
  longer. Guarded operations use `(operation_seconds ?? timeout_s) + 10` seconds, where an
  operation-specific budget may override the request value; connect and change-database
  operations that pass `min(timeout_s, 60)` therefore guard at that capped value plus 10;
  refresh server connect and metadata revalidation use the same capped override, but refresh
  execution itself uses the uncapped request budget plus 10. Verb-specific budgets remain
  explicit, including memory optional-section caps and tmdl-validate using `timeout_s` as a
  whole-run budget. The Python wrapper `timeout` is a separate whole-subprocess wall-clock
  limit, default 120 seconds; neither limit implies or raises the other. A caller that raises
  `timeout_s` must also give the wrapper enough whole-process time for the verb's total runtime.

## Common response envelope

```json
{"ok": true, "verb": "health", "...": "verb fields"}
{"ok": false, "verb": "check", "class": "ENGINE_UNAVAILABLE", "log_id": "e-20261104-0007"}
```

Error classes (closed set): `SYNTAX`, `UNKNOWN_OBJECT`, `TYPE_MISMATCH`, `CONVERSION`, `CIRCULAR`,
`DUPLICATE_KEY`, `TIMEOUT`, `ENGINE_UNAVAILABLE`, `BAD_REQUEST`, `OTHER`.

Mapping is by exception type first, then English message patterns (syntax -> SYNTAX; "cannot be
found", "doesn't exist", "not found", "failed to resolve" -> UNKNOWN_OBJECT; "cannot convert",
"type mismatch", "of type" -> TYPE_MISMATCH or CONVERSION; "circular dependency" -> CIRCULAR;
"duplicate value" -> DUPLICATE_KEY; timeout -> TIMEOUT; socket/connection -> ENGINE_UNAVAILABLE).
Anything unrecognized -> OTHER.
Among ENGINE_UNAVAILABLE (transport/socket), UNKNOWN_OBJECT, and TYPE_MISMATCH/CONVERSION, precedence is ENGINE_UNAVAILABLE first, then UNKNOWN_OBJECT, then TYPE_MISMATCH/CONVERSION; the order patterns are listed above is not precedence.

The raw exception text is appended to `private_dir\logs\engine.log` as
`<log_id>\t<base64(DPAPI(utf8 text))>` and only the `log_id` is returned.

### `message` fields (only where listed)

Some verbs may return a `message` for metadata-level errors (DAX bind errors, measure state
errors, TMDL parse errors). Before output it is scrubbed as follows:

1. Echo removal only for supplied echoes, currently compiles query or expression exact
   substrings of length at least 4 replaced by `«q»`.
2. The allowlist is fixed engine, DAX, and TMDL prose plus words from known object names.
   Terminated single-quoted or bracket spans survive only for known names; double-quoted
   spans always become `«q»`.
3. A kept token (a known object name or an allowlisted word) is kept whole, digit runs
   inside it included; digit-only tokens become `«n»`, and other non-allowlisted tokens
   become `«w»`.
4. Whitespace runs normalize to one space. Collapse is asymmetric: a leading `«w»` followed
   by one or more `«w»` or `«n»` markers with optional single separators from `-_.@/:`
   collapses to `«w»`, and `«n»` markers joined by `[.,:]` collapse to `«n»`;
   space-separated runs do not collapse. Output truncates to 300 chars and drops a trailing
   incomplete marker.

Health measure errors always include message, possibly empty after scrubbing, and other health
kinds omit it. Compiles omits message for BadRequest, local EngineException, and timeout,
otherwise includes the scrubbed message. Class-only wording must not omit log id where present.

## Buckets (shape tier only; omitted when request has `"disclosure": "strict"`)

`count_bucket`: `"0"`, `"1-9"`, `"10-99"`, `"100-999"`, `"1k-9k"`, `"10k+"`
`share_bucket` (blank share): `"none"`, `"<1%"`, `"1-10%"`, `"10-50%"`, `">50%"`
`mismatch` (groups): `"NONE"` (0), `"ONE"` (1), `"FEW"` (2-5), `"MANY"` (>5) for shape-tier
grouped equal; strict-tier grouped equal does not carry `mismatch` (see Implementation
clarifications item 4). Snapshot-compare `mismatch` on `DIFF` is the exception and appears
in both disclosure tiers.

## Secrets and HMAC

- Key: `private_dir\key.bin` = DPAPI (CurrentUser, `CRYPTPROTECT_UI_FORBIDDEN`, no entropy)
  protected 32 random bytes. Create if missing. Use P/Invoke to `crypt32.dll`
  `CryptProtectData` / `CryptUnprotectData` (no extra NuGet). Python reads the same file with ctypes.
- `hmac(value)` = lowercase hex HMAC-SHA256(key, utf8(normalize(value)))
  where `normalize(s) = s.Normalize(FormC).Trim().ToLowerInvariant()` for text; for numbers use
  invariant `R` format of the double rounded to 12 significant digits; dates ISO `yyyy-MM-ddTHH:mm:ss`;
  BLANK -> the literal string `∅blank`.
- Tuple HMAC (snapshot keys and rows) has two encodings. In v1, a tuple is HMAC'd as its
  normalized values joined with U+001F, then one HMAC under the single-value rule above; v1
  remains the encoding of record for all persisted snapshot identities, and no v1 output
  changes. The v1 join is not injective: the tuples ("a" + U+001F + "b", "c") and
  ("a", "b" + U+001F + "c") serialize identically, and a blank is indistinguishable from the
  literal string `∅blank`.
- The v2 tuple encoding is a byte sequence: the ASCII bytes of `pbz-tuple-v2`, one 0x00 byte,
  then one frame per value. A frame is one ASCII tag byte, the normalized-text byte length as
  canonical ASCII decimal (base 10, no leading zeros except `0` itself, no sign), one ASCII
  `:` byte, then exactly that many bytes of the normalized text as UTF-8 without BOM.
  Normalization per value is exactly the single-value normalize above; the tag is chosen by
  the value's type before normalization, mirroring the engine's value switch: `z` blank (null,
  and DBNull on the engine side; frames as `z0:` with no bytes), `b` boolean (frames as
  `b4:true` or `b5:false`), `n` number (int64, double and decimal all pass the number
  normalization first, so 1, 1.0 and 1.00 frame identically), `d` date/time
  (`yyyy-MM-ddTHH:mm:ss`; DateTimeOffset frames through its DateTime), `s` text, which is also
  the fallback for every other type (the text normalization of its invariant string form). The
  literal text `∅blank` frames as `s8:` plus its 8 UTF-8 bytes, so blank and literal differ.
- Guarantee scope: the v2 framing is injective within v2 over distinct normalized typed
  sequences, and nothing more is claimed.
  A digest is only ever compared against digests of the same encoding and the same use;
  the encoding version is recorded with the snapshot and compared explicitly. The
  `pbz-tuple-v2` prefix does not make the encodings' byte ranges disjoint: the crafted
  scalar string `pbz-tuple-v2` + U+0000 + `s1:a` reproduces the v2 preimage of the 1-tuple
  ("a") byte for byte under the legacy single-value rule, so no cross-encoding or cross-use
  comparison is ever valid. Single-value `hmac(value)` is unchanged and keeps the
  blank/literal ambiguity for single values; a 1-element v2 tuple is nevertheless distinct
  in use from a single-value HMAC.
  Encodings are never mixed within one snapshot identity; the v1-to-v2 migration mechanism
  belongs to the tuple-HMAC implementation change (PKG-T4-12 / E15-5), not to this
  specification.
- v2 test vectors (test key = the 32 bytes with hex
  `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`):

  | typed values | framed preimage (hex) | HMAC-SHA256 (hex) |
  | --- | --- | --- |
  | ("a") | 70627a2d7475706c652d76320073313a61 | 667864dbd4fb3b4125fe0a0b348224135338b142c9206382bbc50c064162d16c |
  | ("a\u001fb", "c") | 70627a2d7475706c652d76320073333a611f6273313a63 | 05c754fd8b842195a4fa701c08e5303a1f7a3a874232dc26f3650398769c3f42 |
  | ("a", "b\u001fc") | 70627a2d7475706c652d76320073313a6173333a621f63 | 37938a40345f5cf64dbf254b4178de4897029f63f79e5212aae10e33eb4ac30e |
  | (blank) | 70627a2d7475706c652d7632007a303a | 87f069f1f5a6afc320492c2d07fce813adada3998c0932638728160698d52fdb |
  | ("∅blank") | 70627a2d7475706c652d76320073383ae28885626c616e6b | 8a58d292fee1a86dd8eaef5040bdab69838e559011927f966143e0aa9e781929 |
  | ("sales", 1, 2026-01-02T03:04:05, true, blank) | 70627a2d7475706c652d76320073353a73616c65736e313a316431393a323032362d30312d30325430333a30343a303562343a747275657a303a | 3878565cd47873f9fc0238d2680d1bf6e858ed4910eb5bb55dad659251da25e2 |
  | ("café ☕") | 70627a2d7475706c652d76320073393a636166c3a920e29895 | bbddd09b2d87f2f39d65cb22a214aa314e698dac3605cbaae1663516aa02f811 |
  | () | 70627a2d7475706c652d763200 | ae32cb6d2858bc5d1addcf91f39acedb4199b193dbaedbbd4b95f3227a7fcbb7 |

## Verbs

### `ping`
Request `{}` or `{"private_dir": "..."}` -> `{"ok": true, "verb": "ping", "version": "1", "snapshot_layout": "project-v1"}`. No connection. `private_dir` is optional for `ping` only; every other verb requires it.

### `connect`
Request `{"private_dir": "...", "port": 52341}`
Response `{"ok": true, "verb": "connect", "database_id": "<guid>", "compat_level": 1600,
"tables": ["DimDate", "..."]}`. Metadata only (TMSCHEMA_TABLES / DBSCHEMA_CATALOGS).

### `health`
Request `{"private_dir": "...", "port": 52341}` may include `"state_summary": true`.
Default response:
```json
{"ok": true, "verb": "health",
 "objects": {"tables": 12, "columns": 403, "measures": 155, "relationships": 10},
 "errors": [{"kind": "measure", "table": "T", "name": "M", "class": "UNKNOWN_OBJECT", "message": "..."}],
 "unprocessed_tables": ["T2"]}
```
`unprocessed_tables` includes tables with calculation-pending columns or partitions.
With `"state_summary": true`, the response adds counts by kind and state, for example
`"state_summary": {"measure": {"READY": 154, "DEPENDENCY_ERROR": 1}}`.
Kinds are `measure`, `column`, `partition`, `hierarchy`, and `relationship`.
Only kinds with objects appear. An empty model returns `"state_summary": {}`.
States are `READY`, `NO_DATA`, `CALCULATION_NEEDED`, `SEMANTIC_ERROR`,
`EVALUATION_ERROR`, `DEPENDENCY_ERROR`, `INCOMPLETE`, `SYNTAX_ERROR`,
`FORCE_CALCULATION_NEEDED`, and `STATE_UNKNOWN` for unrecognized states.
Source: `$SYSTEM.TMSCHEMA_TABLES`, `TMSCHEMA_COLUMNS`, `TMSCHEMA_MEASURES`,
`TMSCHEMA_RELATIONSHIPS`, `TMSCHEMA_PARTITIONS` (`State`, `ErrorMessage`). Only `TMSCHEMA_*` and
`DBSCHEMA_CATALOGS` DMVs may ever be queried by any verb, except the fixed-column reads of `deps` (v1.2) and
`memory` (v1.4).

### `provenance`
Request `{"private_dir", "port", "max_age_hours": 24}`. `max_age_hours` is 1 to 8760.
Response `{"ok": true, "verb": "provenance", "refresh": "FRESH|STALE|UNKNOWN",
"source_publication": "UNKNOWN", "coverage": "PARTIAL|COMPLETE",
"note": "Refresh does not certify source publication. Raw timestamps remain in protected storage."}`.
The private version 2 document in `private_dir\refresh-provenance.bin` records the applied
`max_age_hours`, model name (null when unavailable), and per-partition refresh time, status,
unknown reason, and normalized UTC refresh time. These details are never printed.

### `tmdl-validate`
Request `{"private_dir", "folder": "<...>\\X.SemanticModel\\definition"}` (no port).
Uses `TmdlSerializer.DeserializeDatabaseFromFolder`. Also inventory: every `ref` in
`model.tmdl` / `database.tmdl` resolves to a file; every `tables\*.tmdl` (and roles, cultures,
perspectives) is referenced.
Response `{"ok": true, "verb": "tmdl-validate", "valid": false,
"errors": [{"file": "tables/X.tmdl", "line": 34, "class": "SYNTAX", "message": "..."}],
"missing_refs": ["tables/Y.tmdl"], "orphan_files": ["tables/Z.tmdl"]}`. Never echo line text.

### `refresh`
Request `{"private_dir", "port", "tables": ["T"]?}` (all tables when omitted). TMSL/TOM refresh
as in v1.1 (calculate, or full on calculated partitions only). Response
`{"ok": true, "verb": "refresh", "status": "PASS"}` or `UNSUPPORTED`. When a ProgressReportEnd
trace is actually captured, PASS may also include
`objects`: `[{"name": "Sales", "duration_band": "LT_100MS"}]`. `duration_band` is
`LT_100MS`, `100_500MS`, `500MS_2S`, `2_10S` or `GT_10S`. Names are known table, partition or
database names. Raw durations stay in the process. If the trace cannot start, `objects` is
omitted and the response stays the old shape. A trace failure does not fail the refresh.
If a hit is clipped or the capture exceeds its retention budget, refresh discards the capture
and reports `"trace": "INCOMPLETE"` alongside `"status": "PASS"`, with no `objects` field.

### `compiles`
Request `{"private_dir", "port", "items": [{"id": "m1", "table": "T", "expression": "<DAX scalar>"}]}`
Bind-check without returning values, e.g.
`DEFINE MEASURE 'T'[__pbz_c] = <expr> EVALUATE ROW("x", IF(FALSE(), [__pbz_c]))`
(spike the cheapest form that still surfaces bind errors). Response
`{"items": [{"id": "m1", "status": "PASS"}, {"id": "m2", "status": "ERROR", "class": "UNKNOWN_OBJECT", "message": "..."}]}`.

### `index`
Request `{"private_dir", "port", "category_max": 50, "value_cap": 50000, "disclosure": "shape"}`
For every column: type; for text columns distinct count (internal) -> `category` when
`<= category_max`, else `high`; `empty` when no non-blank rows. Writes:
- `private_dir\index.json`: `{"version": 2, "database_id": "...", "port": 52341,
  "model_stamp": "...", "columns": {"T[C]": {"type": "string", "class": "high", "hmacs": ["..."]}}}`
  (HMACs for every distinct non-blank value of `high` text columns, capped at `value_cap`; numeric
  and date columns: no hmacs). Persisted entries and response fields are distinguished in
  Implementation clarifications item 13; persisted-only fields are not exposed in the response.
- `private_dir\categories.bin`: DPAPI-protected UTF-8 JSON `{"T[C]": ["Active", "Closed"]}` for
  `category` columns.
Response (no values):
```json
{"ok": true, "verb": "index", "tables": [{"table": "T", "rows_bucket": "100-999",
  "columns": [{"column": "C", "type": "string", "class": "category", "card_bucket": "1-9", "blank_bucket": "none"},
              {"column": "D", "type": "dateTime", "blank_bucket": "<1%"}]}]}
```
Buckets only in the shape tier. Text columns may include `card_bucket`. The response has no
calendar year endpoints.

### `check`
Request:
```json
{"private_dir", "port", "disclosure": "shape",
 "reveal": ["DimDate[Year]", "Project Info[Status]"],
 "checks": [
   {"id": "c1", "kind": "nonblank", "expr": "[Total Hours]", "where": ["'Project Info'[Status] = \"Active\""]},
   {"id": "c2", "kind": "equal", "left": "[A]", "right": "[B] + [C]", "by": ["DimDate[Year]"], "tol": 1e-9},
   {"id": "c3", "kind": "unique", "column": "'Projects'[ProjectID]"},
   {"id": "c4", "kind": "no_orphans", "from": "'Timesheet'[Project ID]", "to": "'Projects'[ProjectID]"}
 ]}
```
Kinds the engine implements: `executes`, `nonblank`, `nonempty` (table expr), `equal`
(`left`, `right`, optional `by`, `where`, `tol` relative, BLANK equals BLANK only; at `tol: 0`, comparison is exact when both operands are integers or decimals, including mixed integer/decimal pairs; integer/floating-point pairs compare equal only when the floating-point value exactly represents the integer; decimal/floating-point pairs compare in double precision), `additive`
(`expr`, `by`: total equals sum over `by` groups), `unique` (`column`), `no_orphans` (`from`, `to`),
`no_blank_keys` (`column`), `sign` (`expr`, optional `expect` of `NEG`, `ZERO`, `POS`, or `BLANK`), `subset` (`column`, `of`), `rls`.
Python rewrites `differs`, `filter_independent` and `compiles` into these before calling.
`where` items are boolean single-column filter predicates applied with CALCULATE/CALCULATETABLE.
Response per check:
```json
{"id": "c2", "status": "FAIL", "mismatch": "FEW",
 "groups": [{"DimDate[Year]": {"reveal": "2026"}}, {"Resource[Name]": {"hmac": "9f2c..."}}]}
```
- `status`: `PASS`, `FAIL`, `EMPTY` (no rows/groups to compare), `UNSUPPORTED`, `ERROR` (+ `class`, `log_id`).
- `groups`: at most 10 failing groups. A key is revealed only if its column is in `reveal`;
  otherwise `hmac` (Python turns it into a token). Strict tier: no `groups` and no `mismatch`
  for grouped equal (see Implementation clarifications items 2 and 4).
- `sign` adds `"sign": "NEG|ZERO|POS|BLANK"`. Status is `PASS` when `expect` is omitted or contains that sign, and `FAIL` otherwise. `unique`/`no_orphans`/`no_blank_keys` add
  `"offenders_bucket"` in shape tier.
- `rls` request fields: `expect` (`EMPTY`, `NON_EMPTY`, `LESS`, `EQUAL` or `OLS_INACCESSIBLE`),
  at least one of `role` and `user` (neither may contain `;`, `'` or `"`), and one of `query`
  (a DAX query, or a table expression), `column` or `table`. The engine compares row counts
  internally. `EMPTY` / `NON_EMPTY` look at the role-scoped count; `LESS` / `EQUAL` compare it
  with the unrestricted count. `OLS_INACCESSIBLE`: unrestricted query succeeds and the role
  query fails as an unknown object → `PASS`; the role query succeeds → `FAIL`; a connection
  failure, timeout, bad request, or any other role-side error → `ERROR`. Status stays `PASS`,
  `FAIL`, `EMPTY`, `UNSUPPORTED` or `ERROR`. The response does not add `role`, `query`, `user`,
  the count or the error text.

### `probe`
Request `{"private_dir", "port", "table": "T", "columns": ["C"]?, "disclosure": "shape"}`
Response `{"table": "T", "rows_bucket": "...", "columns": [{"column": "C", "type": "...",
"has_blanks": true, "blank_bucket": "1-10%", "card_bucket": "10-99", "has_negatives": false,
"has_future_dates": false}]}` (booleans in both tiers, buckets only in the shape tier).
There is no calendar year field.

### `snapshot-save` / `snapshot-compare`
Request `{"private_dir", "port", "name": "before-refactor", "project_id": "<uuid>", "queries": [{"id": "q1",
"dax": "EVALUATE SUMMARIZECOLUMNS(DimDate[Year], \"m\", [Total Hours])", "keys": ["DimDate[Year]"]}]}`
`snapshot-save` rejects an empty `queries` array; `snapshot-compare` accepts an empty array
and can return only `MISSING` entries for saved queries (see Implementation clarifications
item 15).
`project_id` is required on both verbs and must be a canonical lowercase UUID; a missing or malformed `project_id` produces `BAD_REQUEST`.
Save stores in `private_dir\snapshots\projects\<project_id>\results\<name>.json` and stamps the stored document with `project_id`.
Compare reads exactly that path (there is no legacy fallback inside a project namespace) and refuses with `BAD_REQUEST` when the stored document's `project_id` is missing or differs from the request's.
Both responses echo `project_id` and carry `"snapshot_layout": "project-v1"`.
- Save: run each query, store in `private_dir\snapshots\projects\<project_id>\results\<name>.json` per query: map
  `hmac(key tuple)` -> list of per-column `hmac(cell)`; no keys -> multiset of row hmacs. Also
  store `refreshed`: max `RefreshedTime` over TMSCHEMA_PARTITIONS (stored only, never printed).
- Compare: rerun, read from `private_dir\snapshots\projects\<project_id>\results\<name>.json`, respond per query `{"id": "q1", "result": "SAME"}` or
  `{"id": "q1", "result": "DIFF", "columns": ["m"], "mismatch": "ONE"}`; `NEW` (no saved query),
  `MISSING` (saved query not in request), `STALE_DATA` (stale-stamp and refresh-movement rules in Implementation clarifications
  item 15); compare items carry
  `class` and `log_id` only on `ERROR`, and `columns`/`mismatch` only on `DIFF`, in both
  disclosure tiers.

### `smoke`
Request `{"private_dir", "port", "visuals": [{"id": "page/visual", "dax": "EVALUATE TOPN(1, ...)"}]}`
Response `{"visuals": [{"id": "page/visual", "status": "OK|EMPTY|UNSUPPORTED|ERROR"}]}`.
`class` is present only when `status` is `ERROR`. A visual with missing, null, empty, or
whitespace `dax` is `UNSUPPORTED`; non-string `dax` fails the whole verb `BAD_REQUEST`
(see Implementation clarifications item 11).

## Safety rules for the implementation

- Never print engine strings except scrubbed `message` fields above.
- Never run DMVs other than `TMSCHEMA_*` / `DBSCHEMA_CATALOGS` (storage DMVs leak counts). The only exceptions are
  the fixed-column reads of `deps` (v1.2) and `memory` (v1.4). `memory` may also try one separate
  `COLUMN_ENCODING` read of `DISCOVER_STORAGE_TABLE_COLUMNS` that is not on the `StorageDmv` allowlist;
  if that query fails, `encoding` is omitted. `memory` keeps every size and count inside the process
  and prints fixed bands only.
- Timeout behavior is the canonical Invocation timeout rule above; a command that exceeds
  its budget returns `TIMEOUT`.
- Before any data query on `port`, `connect` logic must succeed; callers pass the same port.
- Tests use only the synthetic fixture model. Canary strings/numbers planted there must never
  appear in stdout, stderr, or any file outside `private_dir` (where they may appear only inside
  DPAPI blobs).

## v1.1 additions

Agreed after v1 (coordinator addendum and the Desktop refresh finding). Implemented by the engine.

1. **`index` word HMACs.** For text columns whose *column name* matches
   `(?i)(name|owner|manager|\bpm\b|leader|lead|supervisor|resource|person|employee|staff|member|assignee|requester|approver|sponsor|contact|user)`,
   index.json also stores, under that column, `"word_hmacs": [...]`: `hmac()` of every
   whitespace-separated word of every distinct value (the same distinct values the column class
   uses: up to `category_max` for category columns, up to `value_cap` for high columns), after
   stripping non-letters at both ends, keeping only words with at least 3 letters. Same key and
   normalization as `hmac()`. Purpose: detect partial names (a lone last name) in free text.
2. **`check` group keys.** `by` and `reveal` entries are DAX column references exactly as the caller
   wrote them (`"'Project Info'[Status]"` or `"DimDate[Year]"`). Each failing group's dict is keyed by
   the exact `by` string, and a key is revealed only when that exact string appears in `reveal`.
3. **`pbz/engine.py`** keeps the signature `call(verb, request, timeout=120) -> dict`; the Python side
   passes `private_dir` (and `port` for live verbs) itself in every non-ping request.
4. **`refresh` never refreshes data.** Power BI Desktop refuses external TOM/TMSL refreshes of M
   partitions (its Power Query session is not available to external clients and it shows a modal
   error). Data refresh is the user's job via Desktop's Refresh button.
   - No `tables`: TMSL `refresh` type `calculate` on the database (recalculation of calculated
     tables/columns where needed; no data source is touched).
   - With `tables`: every listed table must consist only of calculated (DAX) or calculation-group
     partitions; those get a forced DAX recalculation. If any listed table has an M (or other
     data-source) partition the response is `{"ok": true, "verb": "refresh", "status": "UNSUPPORTED"}`
     and nothing is attempted.
   - Response `status` is `PASS` or `UNSUPPORTED`; engine failures use the error envelope.
   - On `PASS` only, and only when a ProgressReportEnd trace was captured, optional `objects`:
     `[{"name", "duration_band"}]` for known tables, partitions and the database. Trace setup
     failure omits `objects` and does not fail the refresh. M partitions stay `UNSUPPORTED`.

## v1.2 addition: `deps`

### `deps`

Request `{"private_dir", "port"}`. Response `{"ok": true, "verb": "deps", "edges": [[type, table, object,
ref_type, ref_table, ref_object], ...]}` from `$SYSTEM.DISCOVER_CALC_DEPENDENCY`, the one DMV besides
`TMSCHEMA_*` / `DBSCHEMA_CATALOGS` the engine may read, and only with the fixed column list
`OBJECT_TYPE, TABLE, OBJECT, REFERENCED_OBJECT_TYPE, REFERENCED_TABLE, REFERENCED_OBJECT`. The
`EXPRESSION`, `REFERENCED_EXPRESSION` and `QUERY` columns (formula text) are never selected. Each name
must equal a TMSCHEMA object name (table, column, measure, hierarchy, partition, relationship) or it
becomes `"?"`; each type must match `^[A-Z_]{1,40}$` or it becomes `"?"`. Duplicate rows are dropped.
The raw row stream is capped at 200000 rows before deduplication, with a one-row lookahead: the response also carries `truncated`, which is true exactly when the raw stream was not exhausted within the cap. The edge list is a complete inventory only when `truncated` is `false`; a consumer must not treat a truncated inventory, or one whose producer did not report `truncated` at all, as complete.
Used by `pbz unused --verify-engine` to cross-check the metadata parser; never the primary source.

## v1.3 addition: `synth-query`

### `synth-query`

Request `{"private_dir", "port", "dax": "EVALUATE ...", "max_rows": 500}`. Response `{"ok": true,
"verb": "synth-query", "verified": true, "columns": ["..."], "rows": [[...]], "truncated": false}`: the only verb that
returns values, and only for a model built by `pbz synth build` (fake data from the sanitized mirror).
Build validation with `synthetic_marker` stores a DPAPI-protected, HMAC-signed definition manifest
in `private_dir`, indexed by the model's ownership marker. It covers every table, including private
and untagged tables, and full TOM object definitions (columns, measures, partitions, calculated
expressions, calculation items and format strings), relationships, roles and named expressions.
Only calculated and calculation-group partition sources are accepted, across all tables.
`synth-bind` (`private_dir`, `port`, `marker`) pins the verified build to the Desktop catalog selected
by `pbz synth open` (engine port and catalog ID). A copied marker on another catalog does not authorize queries.
`synth-query` checks the live definition and catalog against the signed manifest immediately before
execution, buffers rows, then reads and verifies the live definition and model timestamps again.
Each definition capture also checks model timestamps on both sides of the metadata read; missing
timestamps disable verification.
Any mismatch or unavailable verification refuses with no rows. Successful responses include
`verified: true`; Python requires this field and a complete row envelope. Refusals can include a
closed `SYNTH_*` reason (data partition, missing marker, invalid signature, unavailable verification,
changed definition, wrong catalog, wrong build, or change during execution). Existing builds need
rebuilding to create their trusted manifest. The query must pass
the same guard as snapshot / smoke (DEFINE or EVALUATE first, no INFO.* or EVALUATEANDLOG). Rows are capped at
500; DateTime values are `yyyy-MM-ddTHH:mm:ss` strings.

### `synth-bind`

Request `{"private_dir", "port", "marker"}`. Response `{"ok": true, "verb": "synth-bind",
"verified": true}`. Verifies the live model against the trusted signed build manifest and pins its
catalog identity. Called by `pbz synth open` after locating the Desktop instance holding the owned PBIP.
No rows are evaluated or returned. Missing manifests, changed definitions or a wrong marker refuse.

## v1.4 addition: `memory`

### `memory`

Request `{"private_dir", "port", "disclosure"?, "predicates"?: true}` (`predicates` must be a boolean). VertiPaq
storage attributed to model objects the way VertiPaq Analyzer does. Sizes and counts leave only as fixed bands. Names, `dictionary_heavy`, `encoding`, `ri`, predicate booleans, `coverage`, and `predicates` are the other closed fields.

**Sources.** The second exception to the DMV rule and the only read of storage DMVs: `Conn.StorageDmv` accepts exactly
`$SYSTEM.DISCOVER_STORAGE_TABLE_COLUMNS` (columns `DIMENSION_NAME, TABLE_ID, COLUMN_ID, COLUMN_TYPE, DICTIONARY_SIZE`)
and `$SYSTEM.DISCOVER_STORAGE_TABLE_COLUMN_SEGMENTS` (`DIMENSION_NAME, TABLE_ID, COLUMN_ID, USED_SIZE`). Callers cannot
choose DMVs or columns, and `Conn.Dmv` still refuses both. Sizes, row counts and segment counts never leave the process.
Object ids, names, hierarchies, relationships and partition modes come from `TMSCHEMA_*`.

**Attribution.** Storage ids embed TMSCHEMA ids: table data `T (tid)` with column `C (cid)`, attribute hierarchies
`H$T (tid)$C (cid)`, user hierarchies `U$T (tid)$H (hid)`, relationships `R$T (tid)$R (rid)` (stored with the from
table). Names inside storage ids are sanitized by the engine (hyphens become spaces), so objects are matched by id first,
then by exact name, then by a letters-and-digits comparison. Per column: dictionary (`COLUMN_TYPE` `BASIC_DATA` rows
only) + its data segments in its table's own storage + its attribute hierarchy. Per user hierarchy: its `U$` segments.
Per relationship: its `R$` segments. Per table: its columns, its RowNumber column, its user hierarchies and the
relationships whose from column it holds. Model: all storage. Auto date/time and other private tables (and relationships
touching them) are not listed; together they are `auto_datetime`. Storage that cannot be attributed to a listed object
is `other` and makes `coverage` `PARTIAL`; its storage ids (never sizes) go to the DPAPI log only. Storage ids are never
printed: every printed name is a TMSCHEMA object name.

**Bands** (fixed, lower bounds inclusive): `size_band` `"<1 MiB"`, `"1-10 MiB"`, `"10-100 MiB"`, `"100-1000 MiB"`,
`">=1000 MiB"`; `share_band` (share of the whole model's storage) `"<1%"`, `"1-5%"`, `"5-20%"`, `">=20%"`.
`dictionary_heavy`: the dictionary is at least half of the column's size. Everything is sorted by name (no ranking).
VertiPaq reserves about 1 MiB of dictionary per text column, so even tiny text columns show `"1-10 MiB"`.

**Predicates** (booleans; constant-free DAX written by the engine, no caller input), only on columns of imported tables
(every partition in Import mode, directly or through the model default; never DirectQuery, Dual or DirectLake):
`time_part` (dateTime: some non-blank value `<> TRUNC(value)`), `fractional` (double / decimal: the same test),
`long_text` (string: some value with `LEN(value) > 100`). Every eligible column when the model is under 100 MiB, else only
columns of at least 1 MiB; at most 500 columns (largest first). One `ROW`
query per table; after an error, one query per column. A predicate that errors or times out is omitted (the error goes
to the DPAPI log, never to stdout). Response `predicates`: `OFF` (request `"predicates": false`), `DONE`, or `PARTIAL`
(some eligible column has no answer).

Optional-section budgets: predicates `clamp(5 * timeout_s, 30, 900)` seconds and integrity
`clamp(2 * timeout_s, 15, 300)` seconds; the total is their sum, and each query is also capped by
remaining budget and `timeout_s`.

Optional column fields, all closed strings, omitted when unknown. Existing responses without them stay valid.
`encoding` is `Hash` or `Value` from a separate `COLUMN_ENCODING` query (not added to `StorageColumns`); the field is
omitted when that query fails or the value is neither. `segment_band` counts segment rows already read for that column
(`dictionary: false`, default storage kind) and is only `Buckets.Count`: `"0"`, `"1-9"`, `"10-99"`, `"100-999"`,
`"1k-9k"`, `"10k+"`. Referential integrity runs `COUNTROWS` / `FILTER` / `RELATED` on active imported relationship ends
that can be tested without printing keys. `ri` is `RI_OK` or `RI_VIOLATION` and `ri_count` is `Buckets.Count` of the
mismatch count. The same pair may appear on the relationship. A failing test omits that end. No min/max, no raw counts,
no key samples.

```json
{"ok": true, "verb": "memory", "model": {"size_band": "10-100 MiB"},
 "tables": [{"name": "Sales", "size_band": "10-100 MiB", "share_band": ">=20%",
   "columns": [{"name": "OrderDate", "size_band": "1-10 MiB", "share_band": "1-5%", "dictionary_heavy": false,
     "encoding": "Value", "segment_band": "1-9", "ri": "RI_OK", "ri_count": "0", "time_part": true}],
   "hierarchies": [{"name": "Calendar", "size_band": "<1 MiB"}]}],
 "relationships": [{"name": "SalesDate", "from": "Sales[DateKey]", "to": "Date[DateKey]", "size_band": "<1 MiB",
   "ri": "RI_OK", "ri_count": "0"}],
 "other": {"size_band": "<1 MiB", "share_band": "<1%"},
 "auto_datetime": {"size_band": "1-10 MiB", "share_band": "5-20%"},
 "coverage": "FULL", "predicates": "DONE"}
```

`other` appears only when something was not attributed; `auto_datetime` only when the model has private tables.
Strict tier: not refused; every band (`model`, `size_band`, `share_band`, `segment_band`, `ri_count`, `other`,
`auto_datetime`) is omitted, while names, `dictionary_heavy`, `encoding`, `ri`, the predicate booleans, `coverage`
and `predicates` stay (booleans appear in both tiers, as in `probe`). Engine failures use the error envelope.

## v1.5 addition: `perf`

### `perf`

Request `{"private_dir", "port", "dax", "runs", "baseline"?, "action"?, "project_identity"?}`. `dax` must pass the snapshot/smoke
guard (`DEFINE` or `EVALUATE` first; no `INFO.*`, no `EVALUATEANDLOG`). `runs` is 1 to 20. `action` is `save`,
`compare`, or absent. `baseline` is a file name (`^[A-Za-z0-9._-]{1,64}$`) required when `action` is set.
`project_identity` is required for save/compare and is a hash of the workspace root and project file path,
supplied by `pbz/perf.py`.
Each run is a cold XMLA `ClearCache` (`DatabaseID` is the catalog name) followed by the query. Result rows are
discarded. The median and the run-to-run spread stay in the process. The baseline file is DPAPI in
`private_dir\perf\<name>.bin` and holds only those two numbers.

Trace events, subscribed only when `Enum.TryParse` finds the name: `QueryEnd`, `VertiPaqSEQueryEnd`,
`VertiPaqSEQueryCacheMatch`, `DirectQueryEnd`, `AggregateTableRewriteQuery`, `DAXQueryPlan`. Unknown names are
skipped. `ExecutionMetrics` is not required. If trace setup throws, the verb still returns
`trace: UNAVAILABLE`. A guard refusal is still an error. If no `QueryEnd` is captured, `timing` is `UNAVAILABLE`.

`fe_share` is `LOW` when formula-engine time is under 25% of `QueryEnd`, `HIGH` when over 75%, otherwise `MID`.
Formula-engine time is `QueryEnd` duration minus the sum of storage-engine durations, computed in-process and
clamped at zero. `se_queries` and `dq_events` are `0`, `1_5`, `6_20`, `21_100`, `GT_100`. `cache_hit` is `NONE`
when there is no cache-match event, `MOST` when cache matches outnumber storage-engine queries, otherwise `SOME`.
`callback` is true when private storage-engine text contains `CallbackDataID` or `EncodeCallback`; that text is
never emitted. `agg_rewrite` is read from a parsed outcome field in the rewrite event text, never from a
substring: the text is scanned with double-quoted spans respected (JSON-style backslash escapes; an
unterminated quote swallows the rest of the text), and an assignment counts only in field position (a bare
field name outside any quoted string, or a quoted string whose entire content is the name, followed after
optional whitespace by `:` or `=`). Field names and recognized values match case-insensitively. A bare
field name must not be flanked by identifier characters (letters, digits, underscore) on either side, and
after a bare boolean literal the next character must not be an identifier character (so `trueish` never
matches). `matchFound` takes a boolean literal value (`true` or `false`, bare or quoted); `matchingResult`
is a hit only when its whole value is `matchFound`, and any other parsed value is a miss. Conflicting
assignments within one event fail closed to `MISS`. `agg_rewrite` is `HIT` when a rewrite event's parsed
outcome is a hit, `MISS` when a rewrite event fired without one, and `NONE` when the event did not fire;
a HIT from any one event remains HIT despite MISS outcomes in other events. This is a
conservative recognition rule for the outcome field, not a verified Desktop payload grammar; the
`matchingResult` form in particular is unverified against any captured payload. `duration_band` is `LT_100MS`, `100_500MS`, `500MS_2S`,
`2_10S`, `GT_10S`.

`plan`, when a plan event was captured, counts operator classes as `0`, `1`, `2_5`, `6_20`, `GT_20` only:
`CallbackDataID`, `Spool_Iterator`, `CrossApply`, and `LargeMaterialization` (a spool whose record count bands
through `Buckets.Count` to `1k-9k` or `10k+`). Spool record counts are not emitted. No plan text.

Compare uses the same rule as `pbz/perf.py` (`RATIO = 1.25`): if `old <= 0`, `NOISY`. Otherwise if
`new/old > 1.25` or `new/old < 1/1.25`, then `NOISY` when `abs(new-old) <= spread`, else `SLOWER` when the ratio
is over 1.25 and `FASTER` when it is under `1/1.25`. Otherwise `SAME`.
`spread` is intentionally the saved baseline run-to-run range (`oldSpread`) rather than the wider of the saved
and new ranges, anchoring noise tolerance to the established baseline. Compare also intentionally emits `ratio_verdict`
(`OVER_LIMIT` when `new > old * 1.25`, otherwise `WITHIN_LIMIT`), reporting raw threshold exceedance
independently of spread noise filtering. For the timing comparison, stdout reports `verdict` and `ratio_verdict`,
not the raw medians or spread.

```json
{"ok": true, "verb": "perf", "timing": "BANDED", "duration_band": "100_500MS",
 "fe_share": "LOW", "se_queries": "1_5", "dq_events": "0", "cache_hit": "NONE",
 "callback": false, "agg_rewrite": "NONE", "trace": "CAPTURED", "verdict": "SAME",
 "ratio_verdict": "WITHIN_LIMIT",
 "plan": {"CallbackDataID": "0", "Spool_Iterator": "1", "CrossApply": "0", "LargeMaterialization": "0"}}
```

Compare emits both `verdict` and `ratio_verdict` only after it reads the saved baseline successfully and the new
run is complete and banded. `baseline` is present only as `SAVED`
after `action: save`, or `MISSING` when a compare has no saved baseline. A trace that did not start is
`{"ok": true, "verb": "perf", "timing": "UNAVAILABLE", "trace": "UNAVAILABLE"}`.

Private index readers use the `index-current.json` manifest to select one completed,
hash-checked `index-<uuid>` generation. Python publishes hardened artifacts and prunes
older generations after the manifest write. New engine indexes record a SHA256 model
stamp over sorted table names, column names and data types, partition source kinds,
and the latest refresh time. The reader compares it with the live connection before
allowing category reveals. Older indexes without a stamp retain identity-only checks.

## Implementation clarifications

This section is binding. It preserves the former sixteen-item numbering for traceability, with
each item rewritten to verified implemented behavior. Where an earlier section states a rule
more generally, this section and the canonical Invocation and message sections govern the
specific cases below.

1. Envelope and containers: every response has `ok` and `verb`. Containers are
   `compiles.items`, `check.checks`, snapshot `name`, `project_id`, `snapshot_layout`, and
   `queries`, `smoke.visuals`, and probe `table`/`columns` plus shape-only `rows_bucket`.
   Snapshot-save results are `SAVED` or `ERROR`, with error class and usually log id.
2. Group keys and reveal: blank values participate in comparisons in either tier, but a
   serialized blank group key (`{"blank": true}`) occurs only in shape tier where group keys
   are emitted; strict tier emits no group keys. Shape-tier grouped equal returns at most ten
   failing groups, smallest by ordinal JSON text. Revealed keys are strings with control
   characters removed and text or fallback values capped at 256 chars; numbers pass through
   double, integral below `1e15` without decimals and otherwise `R`; dates and booleans are
   `yyyy-MM-dd` (with `THH:mm:ss` when there is a time) and `true`/`false`. Reveal permission
   requires an exact reveal entry plus a date column, policy-allowed column, or indexed
   category value.
3. Sign and expect: `sign` is returned in both tiers. `expect` may be one value or a list;
   an empty expect list fails, and invalid expect is per-check `ERROR/BAD_REQUEST`. `sign` is
   absent after an error.
4. Tolerance and mismatch: `tol` default `1e-9` relative and `abs_tol` default `0`; blank
   equality is blank equals only blank. Additive ignores blank group values and treats a
   blank total as zero only when a non-blank group value exists. Shape-tier grouped equal
   carries `mismatch`, including PASS and EMPTY, groups only on FAIL; strict-tier grouped
   equal does not carry `mismatch`.
5. EMPTY cases: grouped equal with zero consumed groups is EMPTY in both tiers, shape tier
   additionally carrying `mismatch:"NONE"` and strict tier carrying neither `mismatch` nor
   `groups`; additive blank total with no non-blank group values; `unique` or
   `no_blank_keys` with zero counted rows after `where`; `no_orphans` or `subset` with zero
   distinct non-blank, non-empty from-values after `where`. `offenders_bucket` omitted on
   EMPTY.
6. Offenders: `subset` is a check kind and its offender meaning is enumerated here. `unique`
   counts distinct duplicated values including BLANK; `no_orphans` and `subset` count
   distinct offending from-values ignoring BLANK and empty text; `no_blank_keys` counts
   offending rows, including empty text. `offenders_bucket` is shape-tier only and omitted on
   EMPTY.
7. Check kind and error classes: missing or unknown string kind, including unrewritten
   `differs`, `filter_independent`, `compiles`, or `between`, is per-check `UNSUPPORTED`.
   Request-shape errors inside a check, unparsable column references, missing required
   fields, and guard hits are per-check `ERROR/BAD_REQUEST`; a well-formed absent column is
   `ERROR/UNKNOWN_OBJECT`. Malformed envelope or check-id shape fails the whole verb. Server
   syntax, type, and unknown-object errors classify normally.
8. Timeout and private_dir: cross-reference the canonical Invocation timeout and
   `private_dir` rules; no second statement is made here.
9. Message scrubbing: the canonical statement is in the `message` fields section above and
   is not repeated here.
10. Guarded fields: expression guards cover check `expr`, `left`, `right`, and `where`,
    compiles `expression`, and rls table-expression `query`; in those fields `EVALUATE` and
    `DEFINE` outside strings, quoted names, and comments are refused. Full-query guards cover
    snapshot, smoke, synth-query, perf, and full-query rls. The full-query guard means the
    first bare word is `DEFINE` or `EVALUATE`, where the bare-word scan skips strings, quoted
    names, bracketed names, and comments; separately, after skipping only leading whitespace
    and a byte-order mark, a leading `{`, `<`, or `$` is refused. `INFO.*` is a bare word
    beginning `INFO.`; `EVALUATEANDLOG` is an exact bare word; both are refused everywhere
    they are recognized, with `BAD_REQUEST`. Unclosed strings, quoted
    names, brackets, or block comments are `BAD_REQUEST`. This is presented as the guard
    enforcing the caller-DAX DMV restriction, not as an independently proven guarantee.
11. Smoke: a smoke visual with missing, null, empty, or whitespace `dax` is `UNSUPPORTED`;
    non-string `dax` fails the whole verb `BAD_REQUEST`.
12. Private tables and catalog: private tables are defined once as tables with ordinal
    case-sensitive `LocalDateTable_` and `DateTableTemplate_` prefixes, `IsPrivate`, or
    `ShowAsVariationsOnly`. Connect, health, and index omit them. Health relationships are
    included only when both endpoints are user tables or an endpoint is unresolved. Every
    live verb requires exactly one non-empty catalog, else `ENGINE_UNAVAILABLE`.
13. Index fields: `index` `class` is text-only and appears in both the persisted column
    entry and the response. `card_bucket` and `blank_bucket` are shape-tier response fields
    only. `"capped":true`, `"word_capped":true`, `hmacs`, and `word_hmacs` belong to
    persisted entries only and are not exposed in the response, with capped flags present
    only when their cap is exceeded and otherwise absent. The implemented index document is
    the version 2 document, which always assigns `database_id`, `port`, and `model_stamp`.
14. tmdl-validate: `tmdl-validate` `file` may be empty when no document is known; non-empty
    paths are relative with forward slashes. `valid` is exactly no errors and no missing
    refs; orphans do not affect validity. `line` is omitted when unknown.
15. Snapshots: `snapshot-save` rejects an empty `queries` array, while `snapshot-compare`
    accepts an empty array and can return only `MISSING` entries for saved queries. Initial
    stale stamp turns DIFF into `STALE_DATA` and leaves SAME as SAME; refresh movement during
    compare turns SAME or DIFF into `STALE_DATA`. `MISSING` entries follow requested entries,
    ordinal-sorted by saved id and only for safe ids. Save publishes a whole replacement
    document only when at least one query succeeds and refresh stamp is stable. All-fail save
    leaves any existing baseline untouched and creates no new file. Refresh movement during
    save publishes nothing and would-be `SAVED` entries become `ERROR/OTHER`.
16. Refresh: `refresh` `PASS` and M-partition `UNSUPPORTED` are `ok:true`; other failures
    use the error envelope, including unknown table and empty `tables`. Optional `objects`
    appears only on PASS with captured trace.
