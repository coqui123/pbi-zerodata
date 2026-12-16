"""PBIR schema-version inventory: which published definition schema versions
exist, and how this build treats each one.

Two independent axes are recorded per version:

- review: "reviewed" when a project record documents a review of the
  published schema (basis DOCUMENTED REVIEW), or when per-version support
  was implemented against it without a standalone review document (basis
  IMPLIED BY MODELING, a legacy inference closed to new rows); otherwise
  "unreviewed", meaning neither basis exists.
- support: a tokenizer-behavior class, defined only by what
  tokens.visual_schema_state and tokens.tokenize_pbir observably do.
  "modeled" means the version is in tokens.KNOWN_PBIR_SCHEMA for its kind.
  "generic" (visualContainer only) means a recognized version outside the
  known set: it takes the same standard walk, so its structure stays
  readable, and it classifies as not modeled. "opaque" (report and page
  only) means a recognized version outside the known set: every
  non-$schema member is withheld as payload tokens.

This module is the inventory data; validate.py reads it for
schema-availability classification, and tests check the recorded
statuses against the tokenizer (tests/test_disclosure_gate.py,
SchemaVersionInventoryTests). The human-readable support matrix, the
consequences of each class, and the add-a-version procedure live in
reference/pbir-compatibility.md.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SchemaVersion:
    kind: str        # "report" | "page" | "visualContainer"
    version: str     # "x.y.z"
    published: bool  # the schema is published at its canonical URL
    review: str      # "reviewed" | "unreviewed"
    support: str     # "modeled" | "generic" | "opaque"
    note: str        # the basis for the row


_MODELED_NOTE = (
    "In tokens.KNOWN_PBIR_SCHEMA. Review basis: IMPLIED BY MODELING "
    "(per-version support implemented against the published schema; "
    "no standalone review record)."
)
_GENERIC_NOTE = (
    "Recognized visualContainer version outside the known set; the "
    "standard walk applies, so the visual reads generically. Not reviewed."
)
_OPAQUE_NOTE = (
    "Recognized version outside the known set; the tokenizer withholds "
    "it as opaque payload. Not reviewed."
)

SCHEMA_VERSIONS: tuple[SchemaVersion, ...] = (
    # report (changelog order, semver ascending)
    SchemaVersion("report", "1.0.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "1.1.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "1.2.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "1.3.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "2.0.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "2.1.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "3.0.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "3.1.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "3.2.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("report", "3.3.0", True, "reviewed", "modeled", _MODELED_NOTE),
    SchemaVersion(
        "report", "3.4.0", False, "unreviewed", "opaque",
        "Declared by Power BI Desktop report files but not published: "
        "absent from the report changelog and the canonical schema URL "
        "returned HTTP 404 on 2026-11-27, 2026-12-05, and 2026-12-16 "
        "(3.3.0 control HTTP 200 on 2026-12-16). Recorded under trigger "
        "(b): Desktop's declaration is the declaration evidence. PKG-N-04 "
        "availability recheck outcome: still unavailable, so no schema "
        "review was possible and the row remains unreviewed and opaque. "
        "When a report declaring this version fails its schema validation "
        "attempt with a structured error, validation records "
        "REPORT_SCHEMA_UNAVAILABLE. Future review follow-up: "
        "N-schema-report-recheck in the execution ledger, reopened when "
        "the canonical URL first returns HTTP 200.",
    ),
    # page
    SchemaVersion("page", "1.0.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("page", "1.1.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("page", "1.2.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("page", "1.3.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("page", "1.4.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("page", "2.0.0", True, "unreviewed", "opaque", _OPAQUE_NOTE),
    SchemaVersion("page", "2.1.0", True, "reviewed", "modeled", _MODELED_NOTE),
    # visualContainer
    SchemaVersion("visualContainer", "1.0.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "1.1.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "1.2.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "1.3.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "1.4.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "1.5.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "1.6.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "1.7.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "1.8.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.0.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.1.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.2.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.3.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.4.0", True, "reviewed", "modeled", _MODELED_NOTE),
    SchemaVersion("visualContainer", "2.5.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.6.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.7.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.8.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.9.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.10.0", True, "reviewed", "modeled", _MODELED_NOTE),
    SchemaVersion("visualContainer", "2.11.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion("visualContainer", "2.12.0", True, "unreviewed", "generic", _GENERIC_NOTE),
    SchemaVersion(
        "visualContainer", "2.13.0", True, "reviewed", "generic",
        "Reviewed under PKG-N-01 (PR #53, merge 3f6b4a18), which reviewed "
        "the published schema from the owner's visual-schema handoff. "
        "PKG-N-01's outcome was the generic stance, later settled as "
        "policy by PKG-N-16, so this version is reviewed but not modeled.",
    ),
)


def for_kind(kind: str) -> tuple[SchemaVersion, ...]:
    """All rows for one kind, in canonical (registry) order."""
    return tuple(r for r in SCHEMA_VERSIONS if r.kind == kind)


def row(kind: str, version: str) -> SchemaVersion | None:
    """The row for an exact (kind, version) pair, or None if unlisted."""
    for r in SCHEMA_VERSIONS:
        if r.kind == kind and r.version == version:
            return r
    return None


def modeled_versions(kind: str) -> frozenset[str]:
    """Versions of one kind whose support class is "modeled"."""
    return frozenset(r.version for r in SCHEMA_VERSIONS
                     if r.kind == kind and r.support == "modeled")


def published_versions(kind: str) -> frozenset[str]:
    """Versions of one kind that are published at their canonical URL."""
    return frozenset(r.version for r in SCHEMA_VERSIONS
                     if r.kind == kind and r.published)


def matrix_rows() -> tuple[tuple[str, str, bool, str, str], ...]:
    """The canonical support-matrix rows: the ordered five-field projection
    of SCHEMA_VERSIONS as (kind, version, published, review, support).
    reference/pbir-compatibility.md must match this exactly."""
    return tuple((r.kind, r.version, r.published, r.review, r.support)
                 for r in SCHEMA_VERSIONS)
