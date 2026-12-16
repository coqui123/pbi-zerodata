# PBIR schema compatibility

PBIR definition files declare the schema they were written against in a
`$schema` URL of the form
`https://developer.microsoft.com/json-schemas/fabric/item/report/definition/<kind>/<version>/schema.json`.
pbz's tokenizer handles three kinds this way: `report` (definition/report.json),
`page` (definition/pages/<page>/page.json), and `visualContainer`
(definition/pages/<page>/visuals/<visual>/visual.json). This document is the
standing compatibility story for those kinds: which published versions exist,
how this build treats each one, and what to do when a new version appears.
The machine-readable form of the matrix is `pbz/schemaversions.py`; the two
are kept equal by tests (SchemaVersionInventoryTests in
tests/test_disclosure_gate.py), which also probe every listed version through
the real tokenizer.

## The two status axes

Each version carries two independent statuses.

- **Review**: whether the published schema has been reviewed.
  `reviewed` under exactly two bases: DOCUMENTED REVIEW (a project record
  documents the review) or IMPLIED BY MODELING (a legacy inference:
  per-version support was implemented against the schema without a
  standalone review document; this basis is closed to new rows). Anything
  else is `unreviewed`, meaning neither basis exists.
- **Support**: a tokenizer-behavior class, defined only by what
  `tokens.visual_schema_state` and `tokens.tokenize_pbir` observably do:
  - `modeled`: the version is in `tokens.KNOWN_PBIR_SCHEMA` for its kind.
    For visualContainer the walk itself is the standard walk shared by
    every recognized version; what modeled adds is the "known"
    classification and the screening decisions that consult it.
  - `generic` (visualContainer only): a recognized version outside the
    known set. It takes the same standard walk, so its structure stays
    readable, and it classifies as not modeled.
  - `opaque` (report and page only): a recognized version outside the
    known set. Every member except a recognized `$schema` (kept intact,
    key and URL) is withheld as payload tokens; detokenization restores
    the original document.

## Consequences (policy, not probe results)

The classes above describe tokenizer behavior only. What follows from them
is the compatibility policy settled by the owner on 2026-12-02 and shipped
as PKG-N-16 (PR #61) and PKG-N-17 (PR #62); it is recorded here, not
established by the inventory's probes.

- Reads are permissive: any recognized visualContainer version opens,
  inspects, and lists best-effort, modeled or not. The generic stance
  covers visualContainer only; report and page opacity above is current
  behavior, recorded as such.
- An unmodeled visual that is readable in the mirror draws an
  UNSUPPORTED_SCHEMA note at info severity from `pbz check` (pbircheck):
  it was checked best-effort and is editable with `pbz edit`. The same
  note is a warning when the visual's properties are masked in the
  mirror. Masked visuals are refused by `pbz style` with the same code.
- Editing a readable visual is path-based, with a same-type guard on the
  edited value and byte preservation outside the edited path, for every
  recognized version.
- Where a visual remains unsupported for pbz editing, an agent may edit
  its files directly on the mirror or clone only, never on main.

## Support matrix

<!-- schema-matrix:start -->
| kind | version | published | review | support |
| --- | --- | --- | --- | --- |
| report | 1.0.0 | yes | unreviewed | opaque |
| report | 1.1.0 | yes | unreviewed | opaque |
| report | 1.2.0 | yes | unreviewed | opaque |
| report | 1.3.0 | yes | unreviewed | opaque |
| report | 2.0.0 | yes | unreviewed | opaque |
| report | 2.1.0 | yes | unreviewed | opaque |
| report | 3.0.0 | yes | unreviewed | opaque |
| report | 3.1.0 | yes | unreviewed | opaque |
| report | 3.2.0 | yes | unreviewed | opaque |
| report | 3.3.0 | yes | reviewed | modeled |
| report | 3.4.0 | no | unreviewed | opaque |
| page | 1.0.0 | yes | unreviewed | opaque |
| page | 1.1.0 | yes | unreviewed | opaque |
| page | 1.2.0 | yes | unreviewed | opaque |
| page | 1.3.0 | yes | unreviewed | opaque |
| page | 1.4.0 | yes | unreviewed | opaque |
| page | 2.0.0 | yes | unreviewed | opaque |
| page | 2.1.0 | yes | reviewed | modeled |
| visualContainer | 1.0.0 | yes | unreviewed | generic |
| visualContainer | 1.1.0 | yes | unreviewed | generic |
| visualContainer | 1.2.0 | yes | unreviewed | generic |
| visualContainer | 1.3.0 | yes | unreviewed | generic |
| visualContainer | 1.4.0 | yes | unreviewed | generic |
| visualContainer | 1.5.0 | yes | unreviewed | generic |
| visualContainer | 1.6.0 | yes | unreviewed | generic |
| visualContainer | 1.7.0 | yes | unreviewed | generic |
| visualContainer | 1.8.0 | yes | unreviewed | generic |
| visualContainer | 2.0.0 | yes | unreviewed | generic |
| visualContainer | 2.1.0 | yes | unreviewed | generic |
| visualContainer | 2.2.0 | yes | unreviewed | generic |
| visualContainer | 2.3.0 | yes | unreviewed | generic |
| visualContainer | 2.4.0 | yes | reviewed | modeled |
| visualContainer | 2.5.0 | yes | unreviewed | generic |
| visualContainer | 2.6.0 | yes | unreviewed | generic |
| visualContainer | 2.7.0 | yes | unreviewed | generic |
| visualContainer | 2.8.0 | yes | unreviewed | generic |
| visualContainer | 2.9.0 | yes | unreviewed | generic |
| visualContainer | 2.10.0 | yes | reviewed | modeled |
| visualContainer | 2.11.0 | yes | unreviewed | generic |
| visualContainer | 2.12.0 | yes | unreviewed | generic |
| visualContainer | 2.13.0 | yes | reviewed | generic |
<!-- schema-matrix:end -->

Review basis for the reviewed rows:

- report 3.3.0, page 2.1.0, visualContainer 2.4.0, visualContainer 2.10.0:
  IMPLIED BY MODELING. Per-version support was implemented against these
  schemas (they are the KNOWN_PBIR_SCHEMA sets); no standalone review
  record exists.
- visualContainer 2.13.0: DOCUMENTED REVIEW under PKG-N-01 (PR #53,
  merge 3f6b4a18), which reviewed the published schema from the owner's
  visual-schema handoff. PKG-N-01's outcome was the generic stance,
  later settled as policy by PKG-N-16, and modeling 2.13.0 was never
  implemented, so the row is reviewed but generic.

## Adding a version

When Microsoft publishes a new schema version (or a candidate version is
reported), record it as follows. Do not change tokenizer behavior in an
inventory update; behavior changes are their own gated packages.

1. Confirm publication. A version counts as published when it appears in
   the kind's CHANGELOG.md or listing in microsoft/json-schemas under
   fabric/item/report/definition, or its canonical schema URL serves the
   schema. Record a `published = false` row only under one of two
   triggers: (a) the version is listed but its canonical URL returns
   HTTP 404 (listing membership is itself the declaration evidence), or
   (b) the version is unlisted but positive declaration evidence exists
   (product material, Desktop behavior, or a project record) and its
   canonical URL returns HTTP 404. Absence from the listing alone never
   creates a row. If the canonical host serves a version the listing
   does not have, record it as published and note the listing lag in the
   evidence note. If the lookup itself is inconclusive (source
   unreachable, probe failed), add no row; record the candidate as
   UNVERIFIED in the evidence note and retry at the next update.
2. Record the row as unreviewed, with the support class OBSERVED from
   the current build by probing the version through the tokenizer (the
   SchemaVersionInventoryTests method), never assigned from kind or
   publication status alone. Extend the probe tests' sourced expected
   sets in the same change.
3. A version earns `reviewed` only by an actual documented review of
   its published schema, recorded with its basis, in a gated package
   whose record documents the review: the review half of the PKG-N-01
   pattern.
4. A version earns `modeled` only when support is implemented in its
   own gated package in the PKG-N-01 style (gated design, documented
   review of the published schema, implementation adding the version to
   KNOWN_PBIR_SCHEMA, extended probes) and the probes pass.
5. Report-kind reviews follow the PKG-N-04 pattern, which tracks schema
   availability separately from content violations. Engine and Desktop
   version compatibility is the companion story owned by PKG-N-09.

## Evidence note (2026-12-05)

The published sets above come from the per-kind CHANGELOG.md files in
microsoft/json-schemas at commit be65eaa, read on 2026-12-05:
visualContainer 23 versions (1.0.0 to 2.13.0), page 7 (1.0.0 to 2.1.0),
report 10 (1.0.0 to 3.3.0). Every release in all three changelogs is
x.y.0; no patch releases exist. On the same date, the canonical schema
URLs for the next minor and next major of each kind returned HTTP 404
(visualContainer 2.14.0 and 3.0.0; page 2.2.0 and 3.0.0; report 3.4.0
and 4.0.0), so the sets are confirmed current as of that date. The 40
listed canonical URLs were not individually probed; if a future check
finds a listed version returning 404, trigger (a) applies at that
update.

Report 3.4.0 is the one unpublished row. It is recorded under trigger
(b): Power BI Desktop report files declare it (owner session record,
2026-11-27), it is absent from the report changelog, and its canonical
URL returned HTTP 404 on 2026-11-27, 2026-12-05, and 2026-12-16 (3.3.0
control HTTP 200 on 2026-12-16). PKG-N-04 availability recheck outcome:
still unavailable, so no schema review was possible and the row remains
unreviewed and opaque. When a report declaring this version fails its
schema validation attempt with a structured error, validation records
REPORT_SCHEMA_UNAVAILABLE. Future review follow-up:
N-schema-report-recheck in the execution ledger, reopened when the
canonical URL first returns HTTP 200; support still requires a spawned
gated package per PKG-N-03.
