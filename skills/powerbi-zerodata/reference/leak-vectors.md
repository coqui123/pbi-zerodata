# Leak vectors and controls

The guarantee: company rows, totals, exact counts, real-model query grids, and cached data read from a source do not
reach the agent. Authored literals reach it only when classified non-sensitive. Low-cardinality
category labels from the private index are the readable exception. `pbz synth query` returns rows from the fake copy only. Other real-data feedback is
verdicts, error classes, and fixed coarse buckets under a budget. This is accident prevention on
native Windows (hooks, deny rules, a broker CLI), not an OS security boundary.

| Vector | Control |
|---|---|
| `.pbi\cache.abf`, `cache.abf.stale`, `unappliedChanges.json`, `localSettings.json` | Read deny rules (Claude) + guard everywhere |
| `DAXQueries\*.dax`, `TMDLScripts\` | not mirrored; guard denies in workspaces |
| `cultures\*.tmdl` | mirrored: the Q&A linguistic schema is one opaque payload token; translated captions, descriptions and folders are screened as free text |
| Literals in general | `"literals": "strict"` in `.pbz/policy.json` tokenizes every literal except known category labels, model / source-column names and format codes; only the user can remove it |
| External consumer files (`pbz consumers`: xlsx, pbix, rdl, query exports, scanner JSON) | read inside pbz only; only identifiers that name this model's objects are cached or printed; pivot caches, cell values, member keys, parameters, literals, connection strings, scanner users and expressions are never kept; the registry is guard-protected (agents add, only the user removes) |
| Custom visual packages (.pbiviz) | untrusted zip checks (traversal, links, duplicates, size); code never run, shown or mirrored (`CustomVisuals/` is skipped); only identity, data roles, kinds, conditions and object names are kept |
| Synthetic test model (`pbz synth`) | built from the mirror only, fake rows, outside the workspace; `synth-query` returns rows only for a model carrying the HMAC marker of its own lineage tags, and push refuses that marker in a real model |
| Desktop app data: TempSaves, Backups, AutoRecovery, AnalysisServicesWorkspaces, Traces | guard denies `~\Microsoft\Power BI Desktop Store App\` and `%LOCALAPPDATA%\Microsoft\Power BI Desktop\` |
| Measure Killer: `*.measurekiller` analysis files (user emails, column sizes), `%APPDATA%\Measure Killer\` (activity logs, save files, exports, deletion backups) | guard everywhere; Read deny rules after the next `install.py` run |
| Source files, dumps, exports, images, PDFs, Office docs in the workspace | guard default denies + `pbz scan` policy entries |
| Report images (`StaticResources/RegisteredResources/*.png` ...) and images embedded in JSON or DAX (`data:` URIs in themes, image URLs, text boxes, SVG measures) | image files are never mirrored and the guard denies reading or copying them; embedded images become `«payload:image#n»` tokens; `pbz image add` reads a file inside pbz, checks its header and prints only item name, kind, size and pixel size; push installs the bytes |
| Filter / slicer / bookmark / selector literals in PBIR | tokenized in the mirror (column-bound) |
| DATATABLE, `#table`, Enter Data blobs, RLS members, M literals | tokenized or payload markers |
| Figures and names in descriptions, comments, titles, text boxes | free-text scan (`«num»`, `«lit»`, `«pii»`) |
| DAX query results, counts, distinct values | only via pbz-engine verdicts |
| Engine / DMV statistics (`DISCOVER_STORAGE_*`, sessions, traces) | engine allows `TMSCHEMA_*` and `DBSCHEMA_CATALOGS`; the one exception, `memory` (`pbz audit memory`), reads two storage DMVs with fixed columns inside the broker and releases size and share bands, `dictionary_heavy`, `encoding` (`Hash` or `Value`), `segment_band`, `ri_count`, `ri`, and three yes/no predicates, sorted by name (reference/audit.md). Strict disclosure withholds the size, share, segment, and referential-integrity count bands |
| Error text echoing values ("duplicate value 'X'", `Details:`) | check and query errors are classes. `pbz health` may include a scrubbed measure message; other health kinds are the class alone. Raw text stays in the DPAPI log, which is human-only |
| Boolean oracle / bisection | no `between`; a ledger keeps distinct constants per target for 30 days, including literals the agent pushed into measures the target reaches; daily budgets for checks, probes, snapshot queries and smoke runs; opaque group keys |
| Timing side channel | no durations printed |
| ADOMD / XMLA / executeQueries / OData / clipboard from shells or scripts | guard command and script scanning |
| Power BI MCP servers, bridge `screenshot`, report-author `preview` | guard denies |
| Screenshots, UI automation, browser page reads | guard denies in workspaces; no twin |
| Memory / notes / transcripts | memory-write guard + `pbz memscrub`; SKILL.md rule 4 |
| Agent rewriting the guard or policy | self-protection: skill, hooks, settings and rule files read-only from workspace sessions; policy edits may only tighten |
| Unsafe mode (`--unsafe` / `PBZ_UNSAFE=1`) | human interactive terminal only (`UNSAFE_REQUIRES_HUMAN_TERMINAL` otherwise, `UNSAFE_MCP_REFUSED` on `mcp`, blocked by `pbz guard`, `PBZ_UNSAFE` stripped by `child_env()`); never persisted in `.pbz/policy.json` |

Residual risks: a novel indirect script can dodge pattern checks; hooks have had firing bugs;
Desktop auto-updates may move folders or bump schemas (rerun the canary tests); table and column
names derived from pivoted data stay visible as metadata; heuristic classification can miss a
lone first name until `pbz index` runs; answers to many allowed checks can still narrow facts
about the data over time (the ledger slows this, it cannot make it impossible).

## Unsafe mode boundary (human terminal only)

`pbz` supports an opt-in, single-invocation unsafe mode (`--unsafe` before the verb or
`PBZ_UNSAFE=1`) for the human owner working directly in a local terminal. It does not widen agent
or MCP access and leaves persisted workspace files redacted.

- **Agent and MCP isolation**: `pbz mcp` unconditionally refuses (`UNSAFE_MCP_REFUSED`) and exposes
  no unsafe parameter; agent and non-TTY sessions refuse (`UNSAFE_REQUIRES_HUMAN_TERMINAL`);
  non-exact spellings before the verb refuse (`UNSAFE_REQUEST_INVALID`); `pbz guard` denies agent
  commands passing `--unsafe` (or prefix spellings) or setting `PBZ_UNSAFE=1`;
  `pbz.common.child_env()` strips `PBZ_UNSAFE` from every spawned child process (`mcp`, `validate`,
  `engine`, `desktop`, `doctor`). Every active or refused unsafe call emits a loud banner on
  stderr (`WARNING: UNSAFE mode active/requested (source=...): redaction and safety gates are
  disabled for this run.`).
- **No policy persistence**: `.pbz/policy.json` rejects any top-level `unsafe` key (`REFUSED`),
  `guard.py` treats adding `"unsafe"` to policy as loosening, and human-only
  `pbz admin policy-repair-unsafe` removes a stranded `unsafe` key.
- **Detokenizing vs. unchanged surfaces**: only `diff --patch`, `describe`, `values`, `changes`,
  and `consent read` detokenize returned text (escaping control characters, leaving opaque/HMAC and
  missing tokens tokenized, and exposing no file-output options). Unchanged verbs (`validate`,
  `bpa`, `health`, `check`, `probe`, `smoke`, `audit`, `audit memory` storage bands, `layout`,
  `review`, `handoff`, `docs`) and all persisted artifacts (`.pbz/evidence.jsonl`,
  `.pbz/push-log.jsonl`, `.pbz/handoff.json`, `pbz-workspace/REVIEW.md`,
  `pbz-workspace/HANDOFF.md`, mirror files) stay redacted with identical exit codes.
- **Approvals, preview PNGs, review, push waivers, and recipes**: `consent approve` auto-grants
  `utf8-text` and `worksheet-cell-text` without `--attested` using `approved_by: "UNSAFE_MODE"`
  and `attested_no_sensitive_data: false` (`consent read` surfaces `privacy_basis:
  "UNSAFE_MODE_NO_ATTESTATION"`), while `metadata-only` (`UNSUPPORTED`) and
  `synthetic-brand-asset` PNG (`ATTESTATION_REQUIRED`) refuse auto-approval and `pbz preview`
  brand PNG embedding refuses `UNSAFE_MODE` receipts (`CONSENT_REQUIRED`). `review --accept`
  records `UNSAFE_ACCEPTED` (never counted as human review, never displaces `HUMAN_ACCEPTED`, does
  not advance `.pbz/handoff.json`). `push` and `preflight` waive only `DESKTOP_OPEN` and
  `scoped_extra_paths`, while `DESKTOP_DIRTY`, `PENDING_PQ_CHANGES`, `CONFLICT`, `UNKNOWN_TOKEN`,
  `RECOVERY_REQUIRED`, `REFUSED`, and `UNSAFE_PATH` still refuse. `recipe run` forwards a
  process-internal capability to steps (marking step records `"unsafe": true`) while forbidding
  `--unsafe` in recipe step args (`BAD_REQUEST`).
- **Provenance markers**: CLI envelopes (`unsafe`, `unsafe_source`, `unsafe_requested`), consent
  receipts (`approved_by: "UNSAFE_MODE"`, `privacy_basis: "UNSAFE_MODE_NO_ATTESTATION"`), evidence
  (`UNSAFE_ACCEPTED`, `BOUND` `unsafe_waivers`), `REVIEW.md` (`(unsafe, not human review)`,
  `(waived: ...)`, `Push waivers (not clean proof)`), `.pbz/push-log.jsonl`, `HANDOFF.md`
  (`Waived push`), and `pbz docs` (`[waived: ...]`) label every unsafe action and waiver.

## Hardening tier: OS-level isolation (for the user to set up)

The hook and pbz are defence in depth inside one Windows account. To make "the agent cannot read a
protected byte" hold even against a program the agent writes, put an OS boundary around the agent.
pbz never changes these settings itself; they are security settings for the machine owner.

1. **Separate account.** Create a standard (non-admin) local account for agent sessions and run the
   agent CLI only there (`runas /user:<agent-account>` or a separate Windows login).
2. **NTFS deny ACLs** for that account on the real data: the workspace's real `*.SemanticModel` and
   `*.Report` folders, every data file location, `%USERPROFILE%\.pbz-private`, the Power BI Desktop
   app data folders and Measure Killer's `%APPDATA%\Measure Killer`. Grant it read / write on
   `pbz-workspace\` only.
3. **Broker.** pbz itself must keep its access: run `pbz` as the data owner (for example a small
   scheduled-task or service wrapper the agent account can invoke, or a named pipe), so the agent
   account only ever sees pbz's closed-vocabulary output.
4. **Network.** Block the agent account from Power BI and Fabric endpoints (`*.powerbi.com`,
   `*.analysis.windows.net`, `*.fabric.microsoft.com`) and from your OData hosts with Windows
   Defender Firewall rules scoped to the account or the agent's executable.
5. **Disposable alternative.** Run the agent inside Windows Sandbox or a VM that holds only the
   mirror folder and reaches pbz through a shared broker endpoint.

Check it: from the agent account, try to read a real TMDL file, `cache.abf`, the private store and a
data file. Every attempt must fail at the OS level, independent of the hook.
