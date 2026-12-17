# Disclosure contract

What an agent may see from pbz. This is the closed contract for Release 1. It does not add new
derived outputs. The full slot allowlist tokenizer remains an R2 follow-up; Release 1 stays fail-closed without it. The memory fields listed below are grandfathered as they
already ship; this note cites them and does not reopen that policy.

Heuristic classification is **not** an OS boundary. Closed verdicts do **not** prove that a fact
cannot be inferred from many allowed answers. See [leak-vectors.md](leak-vectors.md) (residual
risks and the Hardening tier) and `pbz doctor`.

## Permitted metadata

Names, ids and structure only:

- table, column, measure, hierarchy, relationship, role, perspective and culture names
- report, page, visual, bookmark and filter ids; visual types; data-role and queryRef names
- DAX and M as authored in the mirror, with sensitive literals already replaced by tokens
- types, format strings, folders, flags, lineage tags, relationships and PBIR layout geometry
- file paths inside the mirror, rule ids, object counts of the model (not row counts of data)

Category labels that policy or the engine index classified as non-sensitive stay readable.
Pivoted names that became table or column names stay visible as metadata. That is a residual risk,
not a license to treat them as data values.

## Closed verdicts and errors

Engine and CLI results use a fixed vocabulary. Raw error text, cell values and durations are not
in it.

| Family | Values |
|---|---|
| Smoke status | `OK`, `EMPTY`, `ERROR`, `UNSUPPORTED`, `N/A`, `PROTOCOL_ERROR`, `BUDGET` |
| Smoke coverage | `FULL`, `PARTIAL`, `NONE` |
| Checks | `PASS`, `FAIL`, `EMPTY`, `UNSUPPORTED`, `BUDGET`, `ERROR` |
| Snapshots | `SAME`, `DIFF`, `NEW`, `MISSING`, `STALE_DATA` |
| Availability | `ENGINE_UNAVAILABLE`, `NOT_AVAILABLE`, `UNSUPPORTED`, `TIMEOUT`, `NOT_READY` |
| Blocks | `DESKTOP_OPEN`, `DESKTOP_DIRTY`, `DESKTOP_STATE_UNKNOWN`, `CONFLICT`, `BUDGET`, `INCOMPLETE` |
| Requests | `BAD_REQUEST`, `INVALID`, `UNKNOWN_TOKEN` |
| Outcome envelope | `SUCCEEDED`, `FAILED`, `BLOCKED`, `UNAVAILABLE`, `INVALID`, `PARTIAL` |

`ERROR` on a check is a class (`SYNTAX`, `UNKNOWN_OBJECT`, …), not the engine's raw message.
`pbz health` may include a scrubbed message for a measure. Column, partition, hierarchy, and
relationship errors are the class alone. An unknown class from health, probe, index, or snapshot
is `ENGINE_UNAVAILABLE`. Anything outside these sets is not a successful disclosure; treat it as
a bug.

## Approved derived outputs (grandfathered)

Already released by `pbz audit memory`. Cited from [leak-vectors.md](leak-vectors.md) (storage
DMV exception) and [audit.md](audit.md) (Storage bands). Not expanded here.

- Size bands: `<1 MiB`, `1-10 MiB`, `10-100 MiB`, `100-1000 MiB`, `>=1000 MiB`
- Share bands: `<1%`, `1-5%`, `5-20%`, `>=20%`
- `dictionary_heavy`
- `encoding`: `Hash` or `Value`
- `segment_band` and `ri_count`: `0`, `1-9`, `10-99`, `100-999`, `1k-9k`, `10k+`
- `ri`: `RI_OK` or `RI_VIOLATION`
- Three yes/no predicates on Import columns only: `time_part`, `fractional`, `long_text`

Sorted by name, never by size. Strict disclosure withholds size, share, segment, and
referential-integrity count bands. Names, `dictionary_heavy`, `encoding`, `ri`, and the predicates
stay. Other coarse buckets already documented for checks and probes stay as
specified in [checks.md](checks.md): row buckets, `NONE`/`ONE`/`FEW`/`MANY`, and blank-share
buckets. Duplicate keys and orphans are `unique` and `no_orphans` checks, not probe fields.
No new band, predicate or statistic is in scope.

## Private-only artifacts

These never enter chat, the mirror, memory notes or commit messages:

- token map and category-index files (`tokens.bin`, `categories.bin`, `index.json` value HMACs). Category labels permitted above are what `describe` and `values` return; the files stay private
- DPAPI engine log, diagnostic tracebacks, push journals and file backups
- `.pbi` caches, `cache.abf`, images, custom-visual packages, consumer cell/pivot caches
- consent file bytes (the receipt exposes digest, purpose and status only)
- unbanded storage DMV rows

## Excluded operations

pbz does not offer, and agents must not reconstruct:

- native interaction execution (static contracts only; native stays `UNSUPPORTED`)
- screenshots, UI automation or browser reads of Desktop or the service
- real DAX dumps, `executeQueries`, ADOMD, XMLA, OData or DMV browsing beyond the memory exception
- `between` checks, printed durations, or error text that echoes a value
- copying data files, report images or the private store into the workspace

Synthetic models (`pbz synth`) may show fake rows. They are not this contract's real-data output.

## What a verdict is not

A run of `OK` / `PASS` / `SAME` means the asked question was answered inside the budget. It does
not mean the underlying values are hidden from inference, and it does not mean the OS isolation
checklist in [leak-vectors.md](leak-vectors.md) is in place. Heuristic mode (no `pbz index`) misses
literals the index would catch. `pbz doctor` reports that checklist and does not change it.
Round 15 does not add agent-visible validation statistics. A rejected synthetic build names only
`SYNTH_VALIDATE_REJECTED`. `memscrub --show` is human-only and does not return scrubbed text to
an agent. CJK names that are not separated by spaces may stay unmatched in free text even when
an exact index entry exists.

## Unsafe mode (human-only, out of agent contract)

Unsafe mode (`--unsafe` before the verb or `PBZ_UNSAFE=1`) is outside the agent disclosure
contract and is never available to agents or MCP clients.

- **Terminal gate and containment**: runs only in a human interactive terminal (agents and non-TTY
  callers receive `UNSAFE_REQUIRES_HUMAN_TERMINAL`; `pbz mcp` refuses with `UNSAFE_MCP_REFUSED`;
  non-exact `--unsafe` spellings refuse with `UNSAFE_REQUEST_INVALID`; `pbz guard` blocks agent
  invocations passing `--unsafe` or `PBZ_UNSAFE=1`; `pbz.common.child_env()` strips `PBZ_UNSAFE`
  from all spawned subprocesses). Every active or refused unsafe request prints a loud `WARNING:
  UNSAFE mode active/requested` banner to stderr.
- **No config persistence**: `.pbz/policy.json` refuses any top-level `unsafe` key (`REFUSED` /
  malformed), and `pbz admin policy-repair-unsafe` removes it in a human terminal.
- **Detokenizing surfaces vs. redacted surfaces**: only `diff --patch`, `describe`, `values`,
  `changes`, and `consent read` detokenize output for the human terminal (leaving missing and
  opaque/HMAC tokens tokenized, escaping control characters, and exposing no file-output flags).
  The unchanged diagnostic verbs (`validate`, `bpa`, `health`, `check`, `probe`, `smoke`, `audit`,
  `audit memory` buckets and predicates, `layout`, `handoff`, `docs`) stay redacted with identical
  exit codes, and all persisted workspace files (`.pbz/evidence.jsonl`, `.pbz/push-log.jsonl`,
  `.pbz/handoff.json`, `pbz-workspace/REVIEW.md`, `pbz-workspace/HANDOFF.md`, mirror files) stay
  redacted. Approval and waiver surfaces (`consent approve`, `review --accept`, `push`,
  `preflight`) intentionally change outcomes under unsafe mode, as enumerated below.
- **Approvals, preview PNGs, review, push waivers, recipes, and provenance**:
  - `consent approve` auto-grants `utf8-text` and `worksheet-cell-text` without `--attested` using
    `approved_by: "UNSAFE_MODE"` and `attested_no_sensitive_data: false` (`consent read` reports
    `privacy_basis: "UNSAFE_MODE_NO_ATTESTATION"`); `metadata-only` (`UNSUPPORTED`) and
    `synthetic-brand-asset` PNG (`ATTESTATION_REQUIRED`) are excluded, and `pbz preview` brand PNG
    embedding refuses `UNSAFE_MODE` receipts (`CONSENT_REQUIRED`).
  - `review --accept` records `UNSAFE_ACCEPTED` (never counted as `human_visual_review`, never
    displaces `HUMAN_ACCEPTED`, excluded from static proof, and does not advance the handoff cursor).
  - `push` and `preflight` waive only `DESKTOP_OPEN` and `scoped_extra_paths`; `DESKTOP_DIRTY`,
    `PENDING_PQ_CHANGES`, `CONFLICT`, `UNKNOWN_TOKEN`, `RECOVERY_REQUIRED`, `REFUSED`, and
    `UNSAFE_PATH` still refuse.
  - `recipe run` forwards a process-internal capability so nested steps detokenize and carry
    `"unsafe": true`, while recipe step definitions still forbid `--unsafe` flags (`BAD_REQUEST`).
  - Provenance markers (`unsafe`, `unsafe_source`, `approved_by: "UNSAFE_MODE"`,
    `privacy_basis: "UNSAFE_MODE_NO_ATTESTATION"`, `UNSAFE_ACCEPTED`, `unsafe_waivers`) stay
    explicit across envelopes, receipts, evidence, `REVIEW.md`, `HANDOFF.md`, and `pbz docs`.
