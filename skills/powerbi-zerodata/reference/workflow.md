# Review, evidence and recipes

## Review packet: `pbz review`

`pbz review` answers what a reviewer needs before accepting a change: what changed, what it touches,
how it ships, which checks ran on which revision, and what is still unverified. It writes
`pbz-workspace/REVIEW.md` and prints the same as JSON.

- **Changes by release class** (pending mirror edits since the last pull or push, from the semantic
  diff):

  | Class | Means | Next |
  |---|---|---|
  | `SECURITY_REVIEW` | roles, RLS filters, OLS, members | a human reviews; test with View as role |
  | `REFRESH_REQUIRED` | partitions, M, parameters, sources, refresh policy, new or removed tables, and new or removed columns that carry no expression | the user refreshes in Desktop, then `pbz health` |
  | `RECALC_REQUIRED` | calculated columns and tables, relationships, calculation groups | `pbz desktop open`, `pbz refresh`, `pbz health` |
  | `LOGIC` | measure and function DAX | `pbz check`, `pbz snapshot compare`, `pbz synth test run` |
  | `METADATA_ONLY` | descriptions, folders, formats, visibility, renames | validate and push |
  | `REPORT_ONLY` | PBIR pages, visuals, filters, bookmarks | `pbz push --reload`, `pbz smoke`, the user's visual review |
  | `UNKNOWN` | a change that did not match a class above | inspect it by hand |

- **Impact**: dependents and visuals of each changed model object.
- **Suggested verification**: compiles checks for changed measures, saved snapshots, synthetic
  tests that mention the changed measures.
- **Evidence**: every verb that proves something appends a line to `.pbz/evidence.jsonl` with its
  stage, verdict counts and ids (never values) and the revision it ran on (a fingerprint of the
  mirror and of the real files as pbz last wrote them):

  | Stage | Recorded by |
  |---|---|
  | `PARSED` | `pbz validate` |
  | `BOUND` | `pbz push`, or `pbz review --refresh-bound` revalidating the saved files (TOM, Microsoft's PBIR validator, built-in checks) |
  | `LOADED` | `pbz desktop open` / `reload` |
  | `EXECUTED` | `pbz health`, `check`, `snapshot compare`, `smoke` |
  | `STATIC_CONTRACT` | `pbz interactions check` in static mode. It cannot satisfy a runtime requirement or `HUMAN_ACCEPTED` |
  | `SYNTHETIC` | `pbz synth test run` |
  | `HANDOFF` | `pbz handoff` |
  | `HUMAN_ACCEPTED` | `pbz review --accept`, typed by the reviewer in a terminal (agents get `HUMAN_ONLY`) |
  | `UNSAFE_ACCEPTED` | `pbz --unsafe review --accept`, typed by the human reviewer in a terminal; never counts as `HUMAN_ACCEPTED` and does not advance handoff |

  A record is `CURRENT` when its mirror revision matches and, except for `PARSED`, its real-file
  revision matches too. `LOADED`, `EXECUTED`, `HANDOFF`, `HUMAN_ACCEPTED`, and `UNSAFE_ACCEPTED` are
  `STALE (pending edits not pushed)` while mirror edits are still unpushed (item-level status carries
  that string; the stage-level status rolls up to `STALE`). They are `STALE` when the revision differs
  or the pending-edit check cannot be read. A missing record is `NOT_RUN`.
  The stage is `CURRENT` only when every record on it is current, `PARTIAL` when at least one is
  current and another is not, and `STALE` when none are current. Stale evidence is not a pass.
  `pbz review --interactions-spec <file>` binds a static interaction proof to that spec's digest.
  A later mirror revision or a different digest invalidates it.
- **Coverage**: whether external consumers are registered and whether the human accepted the
  revision. Changed pages are drawn as layout maps (boxes and labels, no data).
- `pbz handoff` skips a page id that is not one path segment and does not read that page.

### Refresh BOUND after a Desktop rewrite: `pbz review --refresh-bound`

When Desktop rewrites the project and you `pbz pull`, BOUND evidence from the last push is
STALE at the new revision and push returns `NOTHING_TO_PUSH`, so nothing revalidates.
`pbz review --refresh-bound` revalidates the saved files in the private staged copy and
appends one chained BOUND entry at the current revision, then renders the review packet.
Agents may run it; it records validator verdicts, not acceptance. It never appends,
modifies, or carries `HUMAN_ACCEPTED`: acceptance stays bound to the revision the human
accepted and remains STALE until a new `pbz review --accept`. With `--accept` or
`--migrate-legacy-evidence` it is `BAD_REQUEST`; refresh, read the packet, then accept.

The output carries `bound_refresh` with `result` (`REFRESHED`, `UNCHANGED`, or
`INVALID`), the previous and current revisions, error count, per-validator results, and
outcome. A current PASS or FAIL entry reports `UNCHANGED` and appends nothing; a current
INCOMPLETE entry revalidates and appends only when the summary changes. A completed
validation with errors records `INVALID` with outcome FAIL. Freshness CURRENT means
revision-current only, never a pass; with migrated BOUND history the aggregate stage
stays PARTIAL.

Refresh refuses with `REFUSED` and appends nothing, writing no packet, when the mirror
has unpushed edits, the real files differ from the pulled manifest (run `pbz pull`
first), recovery is pending, excluded mirror additions exist, or custom visuals or
registered images are staged for push. It binds saved files only, not unsaved Desktop
state: save in Desktop and pull first. The staged mirrored inventory is verified
byte-exact against the pulled manifest before and after validation, and live state is
rechecked on both sides; files outside the mirrored inventory (the .pbip copy,
non-JSON static resources, CustomVisuals already in the report) are not fingerprinted
by the revision and are not bound by the verdict, exactly as in push. The inventory
checks establish equality at validation entry and exit; they do not detect a staged
mirrored file changed and restored entirely during validator execution. Validators are
trusted non-mutating readers of the private stage.

### Legacy evidence migration: `pbz review --migrate-legacy-evidence`

Evidence lines written before the HMAC chain have no `chain_prev` / `chain_mac`. Without a
migration they make the chain `BROKEN` (`UNCHAINED`) and review `INCOMPLETE`. The migration binds
them as they are; it never rewrites, reorders, or deletes a ledger byte.

Procedure (the human, in their own terminal):

1. Back up first: copy `.pbz/evidence.jsonl`, `.pbz/evidence.d/`, `.pbz/evidence.chain.json` (if
   present), `.pbz/evidence.legacy-migration.json` (if present), and the private store key out of
   the workspace.
2. Run `pbz review --migrate-legacy-evidence`. Agents get `HUMAN_ONLY`. With `--accept` it is
   `BAD_REQUEST` before anything changes; migrate, read the packet, then accept in a separate run.
   `--interactions-spec` is read and checked before the migration.
3. The output carries `legacy_migration` with `result` (`MIGRATED`, `ALREADY_MIGRATED`, or
   `NOTHING_TO_MIGRATE`), `legacy_records`, `files`, and `scope: workspace`: one run covers the whole
   workspace ledger, every project, not only the selected one. Then the review runs as usual.

What it writes: `.pbz/evidence.legacy-migration.json` (version 1): per ledger file, in ledger order,
the legacy prefix length, its SHA-256 and its record count; the total legacy count; the chained
record count and tip at migration time; and an HMAC-SHA256 over all of it with the evidence chain
key. When no key exists yet and the ledger is legacy only, the key is created first. It writes
nothing at all when there is nothing legacy, even beside a pending prune, an unreadable index, or a
broken MAC.

Limits (each refuses with `REFUSED`, writing nothing):

- a legacy line that is not JSON, not in the closed record shape (the same shape chained records
  are read with, plus the older acceptance verb `review` and a free-text suffix after a closed scope
  prefix), or not encodable as strict UTF-8;
- a legacy or malformed line after the first chained line (legacy must be a prefix of the ledger);
- an index with a non-GENESIS anchor or a pending prune;
- a chained line after the legacy prefix that does not authenticate from GENESIS;
- a manifest over 256 KiB;
- an existing manifest that does not match the ledger (it is never overwritten).

After migration: the chain check is `OK` and reports `legacy_records` and `legacy_migrated`. Review
lists each legacy record for the project as `LEGACY_MIGRATED`: a stage with only legacy records is
`LEGACY_MIGRATED`, legacy beside current is `PARTIAL`, legacy beside stale is `STALE`. Display is
redacted: the scope shows its closed prefix only, and summary strings are kept only in closed
vocabulary fields (`outcome`, `result`, `status`, `action`, `coverage`, `file`, validation values,
count keys); every other string is `[redacted]`. Legacy records never count as proof, static
proof, or human acceptance. New evidence appends after the bound prefix as normal chained records;
when the last legacy line has no final LF, the first append adds one separator LF.

Retention consequence: prune deletes only leading segments that authenticate, so a segment that
holds legacy lines, and every segment after it, is never pruned. The active log still rotates at
1 MiB; archiving old segments by hand breaks the migration (see Integrity).

Integrity: any change to a bound prefix (one byte, whitespace, a deleted file), a blank-only
remainder appended to a fully bound segment, a change to the authenticated manifest content or its
MAC, to the index anchor, or any change that invalidates authentication of a chained record
currently present (before or after the migration checkpoint), including a torn or malformed
appended line, is `LEGACY_MIGRATION_MISMATCH`. Legacy prefixes are byte-bound; chained records
are authenticated by content, not byte-for-byte. The binding is content-addressed: moving a
chained record across a file boundary without changing the authenticated record sequence is
indistinguishable from rotation and is not detected. A chained sequence shorter than the
migration-time checkpoint, or whose MAC at that checkpoint differs from the authenticated
migration-time tip, is also `LEGACY_MIGRATION_MISMATCH`; only removal of a post-migration tail
that preserves the checkpoint and leaves a valid chain can go undetected. On
`LEGACY_MIGRATION_MISMATCH` the chain is
`BROKEN`, review is
`INCOMPLETE` with a fixed integrity note, no record counts (including earlier acceptances), every
evidence append refuses before a key is created, and a new migration refuses.

Manual recovery: stop and preserve the whole `.pbz` evidence state (segments, active log, chain
index, manifest) byte-for-byte for inspection. Byte preservation alone is not authenticated
restoration: verifying a manifest or chained suffix also requires the original usable
DPAPI-protected key and its protection context, and copying the protected key file is not a
guarantee of recovery under a different user or machine context; key material itself is never
printed or committed. Deleting the manifest is not a repair when legacy records remain; it only
restores the pre-migration broken behavior, and a human re-running migration afterwards is making
a fresh attestation of whatever bytes are then present. The one exception is a manifest planted
beside a ledger that never had legacy records, which blocks appends and review: after backing up
the evidence state and confirming no legacy records exist, the human removing that manifest in
their own terminal is the documented repair. Recovery is restoring preserved bytes together with
the original key context, or archiving the entire evidence state aside in the user's own terminal
and starting a fresh ledger, accepting that archived history no longer counts.

Rollback of this package: revert the merge commit; a written manifest becomes inert, review
reports the legacy ledger broken again, and chained evidence appended after migration, including
recognized accepts, becomes unreadable again until the package is restored or the manual path is
taken; preserved original bytes remain reviewable through that manual path.

Guarantee limits: integrity begins at migration; the manifest proves the legacy bytes are the ones
a human bound at migration time, not that legacy lines were honest when first written, which is why
they never count as proof. Completeness of chained records appended after migration is not
guaranteed: deleting a post-migration tail is the underlying ledger's inherited limitation.
Deleting both the manifest and the legacy history beside a chained suffix that verifies from the
anchor is indistinguishable from a ledger that never had legacy records. Atomic manifest
publication does not establish power-loss durability. If publication fails after key creation, the
retryable state is key present and manifest absent; re-running migration reuses that key. Starting
fresh after archiving the evidence state aside reuses the existing private-store key when one is
present, so new chained evidence stays verifiable under it; a new key is created only when no key
file exists, and a present but unusable key is never replaced, it blocks until the original key
context is restored.

Threat model: the manifest proves the legacy bytes are the ones a human bound at migration time
with this workspace's chain key. Anyone who holds the chain key can forge a manifest, as they can
forge chained records.

## Recipes: `pbz recipe run <file.json> [--param name=value]`

A recipe is a reviewable batch of mirror edits applied as one transaction: data, not code.

```json
{"recipe": "kpi-conventions", "version": 1,
 "params": {"table": "Sales"},
 "steps": [
   {"verb": "set", "args": ["--table", "{table}", "--kind", "measure", "--match", "%$", "formatString=0.0%"],
    "expect": {"result": "CHANGED"}},
   {"verb": "hierarchy", "args": ["add", "Date", "Calendar", "--level", "Year", "--level", "Month"],
    "on_error": {"NAME_TAKEN": "skip"}},
   {"verb": "style", "args": ["--type", "card", "--set", "labels.fontSize=20"]}
 ],
 "limits": {"max_files": 40}}
```

- Steps call pbz verbs that edit only the mirror (set, rename, move, new, relationship, add, style,
  filter, interaction, link, bookmark, copy, hierarchy, format-expr, function, culture, translate,
  perspective, role, refresh-policy, format, repair, bpa, a11y, mobile, image) plus read-only ones (validate,
  diff, layout, get, unused, lineage, describe). Push, pull, Desktop, engine checks, consumers, admin
  and arbitrary code are not available, and steps cannot point at another workspace.
- `{name}` placeholders take `params` from the recipe or `--param name=value`.
- A failed step (unless its error code is listed under `on_error` as `skip`), an unmet `expect`, more
  touched files than `limits.max_files`, or a validation error after the last step restores every
  mirror file to its state before the recipe (`ROLLED_BACK`). Otherwise `APPLIED`; then `pbz review`
  and `pbz push` as usual.
- `pbz recipe check <file>` validates a recipe without running it.

## Guards

- `pbz push` refuses model changes while Desktop holds Power Query edits that were never applied
  (`PENDING_PQ_CHANGES`: applying them later would overwrite the pushed expressions). The user applies
  or discards them in Desktop, saves, then `pbz pull --rebase`.
- Features that need a newer compatibility level refuse with `COMPAT_LEVEL` and name the level:
  dynamic format strings 1601, DAX user-defined functions 1702, object-level security 1400.
  `--upgrade-compat` raises the level for a dynamic format string or a new function. Object-level
  security does not take that flag. Raising the level is one way: older Desktop builds cannot open the model.

## Unsafe mode: `pbz --unsafe` / `PBZ_UNSAFE=1`

Unsafe mode lets the workspace owner inspect detokenized literals and bypass selected local friction
gates for a single CLI invocation in their own interactive terminal.

- **Activation and terminal gate**: enabled only per invocation by passing exact `--unsafe` before
  the verb (`pbz --unsafe <verb> ...`) or setting `PBZ_UNSAFE=1` in the environment (other values
  such as `0` or `true` are inert). Any non-exact spelling before the verb (such as `--unsaf` or
  `--unsafe=1`) refuses with `UNSAFE_REQUEST_INVALID`. Active and refused requests emit a loud
  banner on stderr (`WARNING: UNSAFE mode active/requested (source=<flag|env|flag+env>): redaction
  and safety gates are disabled for this run.`).
- **Human terminal only; agents and MCP refused**: requires an interactive human terminal
  (`UNSAFE_REQUIRES_HUMAN_TERMINAL` otherwise). `pbz mcp` unconditionally refuses with
  `UNSAFE_MCP_REFUSED` and exposes no unsafe option, `pbz guard` denies agent shell calls passing
  `--unsafe` or assigning `PBZ_UNSAFE=1`, and `pbz.common.child_env()` strips `PBZ_UNSAFE` from all
  spawned child processes (`mcp`, `validate`, `engine`, `desktop`, `doctor`).
- **Never persisted in config**: `.pbz/policy.json` refuses any top-level `unsafe` key as malformed
  (`REFUSED`), and `pbz guard` blocks agent policy edits adding it. If a top-level `unsafe` key is
  present on disk, the human owner removes it in a terminal with `pbz admin policy-repair-unsafe`
  (preserving other valid settings and refusing malformed or aliased files).
- **Detokenizing reading surfaces**: only `diff --patch`, `describe`, `values`, `changes` (including
  `--against`), and `consent read` detokenize output (with line breaks and control characters
  escaped in substituted values, missing or opaque/HMAC tokens kept tokenized, and coarse buckets
  such as `rows_bucket`, `card_bucket`, `blank_bucket`, and `distinct_bucket` preserved). None of
  these five verbs accept file-output flags.
- **Unchanged redacted surfaces**: the diagnostic verbs `validate`, `bpa`, `health`, `check`,
  `probe`, `smoke`, `audit`, `audit memory` (coarse bands and predicates only), `layout`,
  `handoff`, and `docs` stay redacted with identical exit codes (`pbz health` still retokenizes
  error messages). Approval and waiver surfaces (`consent approve`, `review --accept`, `push`,
  `preflight`) intentionally change outcomes under unsafe mode, as enumerated below. All persisted workspace artifacts (`.pbz/evidence.jsonl`,
  `.pbz/push-log.jsonl`, `.pbz/handoff.json`, `pbz-workspace/REVIEW.md`,
  `pbz-workspace/HANDOFF.md`, mirror files) stay redacted.
- **Consent approvals and preview PNG exclusion**: `pbz --unsafe consent approve <id>` (still
  human-terminal only) auto-grants `utf8-text` and `worksheet-cell-text` requests without
  `--attested`, recording `approved_by: "UNSAFE_MODE"` and `attested_no_sensitive_data: false`
  (`consent read` reports `privacy_basis: "UNSAFE_MODE_NO_ATTESTATION"`). Passing `--attested`
  still records `LOCAL_HUMAN` and `attested_no_sensitive_data: true`. `metadata-only` refuses
  (`UNSUPPORTED`), `synthetic-brand-asset` PNG requests refuse auto-approval (`ATTESTATION_REQUIRED`),
  and `pbz preview` brand-asset PNG embedding refuses any `UNSAFE_MODE` or unattested receipt
  (`CONSENT_REQUIRED`).
- **Review acceptance and handoff**: `pbz --unsafe review --accept` appends `UNSAFE_ACCEPTED` instead
  of `HUMAN_ACCEPTED`. `UNSAFE_ACCEPTED` never counts toward `coverage.human_visual_review`, never
  displaces an existing `HUMAN_ACCEPTED` record, does not satisfy `static_proof_ok` or
  `consume_static`, and does not call `handoff.accept_generated()` (so `.pbz/handoff.json` is not
  created or advanced). `REVIEW.md` marks it `(unsafe, not human review)`.
- **Push and preflight waivers**: `pbz push` and `pbz preflight` waive only `DESKTOP_OPEN` and
  `scoped_extra_paths` (bundled edits alongside a 2.13.0 `tableEx` width or `growToFit` edit).
  Hard safety refusals remain enforced: `DESKTOP_DIRTY`, `PENDING_PQ_CHANGES`, `CONFLICT`,
  `UNKNOWN_TOKEN`, `RECOVERY_REQUIRED`, `REFUSED`, `UNSAFE_PATH`, and malformed header or `$schema`
  refusals on 2.13.0 `tableEx`. Unlike safe preflight, unsafe preflight checks `DESKTOP_DIRTY` and
  `PENDING_PQ_CHANGES` as well as `DESKTOP_OPEN`.
- **Recipes**: `pbz --unsafe recipe run` forwards an internal capability to nested step calls, so
  step outputs detokenize and each step record carries `"unsafe": true`, while keeping evidence
  suppression, `max_files`, validation, and `ROLLED_BACK` guarantees unchanged. Recipe step `args`
  still reject `--unsafe` flags before `--` (`BAD_REQUEST`).
- **Provenance markers**: CLI JSON envelopes carry `"unsafe": true` and `"unsafe_source":
  "flag"|"env"|"flag+env"` (or `"unsafe_requested": true`, `"unsafe": false` on refused requests);
  consent receipts and reads carry `"approved_by": "UNSAFE_MODE"` and `"privacy_basis":
  "UNSAFE_MODE_NO_ATTESTATION"`; `BOUND` evidence, `.pbz/push-log.jsonl`, `REVIEW.md`
  (`(waived: ...)`, `Push waivers (not clean proof)`), `HANDOFF.md` (`Waived push`), and `pbz docs`
  (`[waived: ...]`) preserve `unsafe_waivers` verbatim as closed provenance markers.
