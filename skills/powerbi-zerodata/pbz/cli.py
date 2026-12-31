"""pbz: data-blind Power BI PBIP toolkit. Every command prints metadata or closed-vocabulary verdicts only."""
from __future__ import annotations

import argparse
import inspect
import json
import math
import os
import re
import sys

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    __package__ = "pbz"

from pbz import checks, describe, desktop, dpapi, handoff, memscrub, mirror, policy, rename, scan, smoke, tokens, validate  # noqa: E402
from pbz.common import (  # noqa: E402
    PbzError, _contained, _reparse_link, emit, engine_call, file_sha, find_workspace, pbz_state_path)


def _preview_spec(ws, arg: str | None):
    """Inline JSON object, or a path that stays inside the mirror. Never an arbitrary file read."""
    if not arg:
        return None
    text = arg.strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except ValueError:
            raise PbzError("REFUSED", "preview spec is malformed")
        if not isinstance(obj, dict):
            raise PbzError("REFUSED", "preview spec is not an object")
        return obj
    from pathlib import Path
    path = Path(arg)
    mirror = Path(ws.mirror).resolve()
    resolved = path.resolve() if path.is_absolute() else (mirror / path).resolve()
    if not resolved.is_relative_to(mirror):
        raise PbzError("REFUSED", "preview spec must stay inside the mirror")
    return str(resolved)


def _spec(arg: str | None, ws=None) -> dict | None:
    if not arg:
        return None
    from pbz import control
    return control.load_spec(arg, root=ws.root if ws is not None else None)


def _is_human() -> bool:
    from pbz import consent
    return consent._human_terminal()


_QUIESCENCE = ("Precondition: no other pbz process of any version is using this workspace "
               "concurrently, under any PBZ_PRIVATE_ROOT.")


def _require_human() -> None:
    if not _is_human():
        raise PbzError("HUMAN_ONLY", "run this snapshot command yourself in a terminal")


def _typed_confirmation(lines) -> bool:
    for line in lines:
        print(line)
    print(_QUIESCENCE)
    try:
        answer = input("Type confirm to proceed: ")
    except EOFError:
        return False
    return answer.strip() == "confirm"


def _snapshot_confirm(title):
    def confirm(plan):
        lines = [title]
        for key, value in plan.items():
            lines.append(f"  {key}: {value}")
        return _typed_confirmation(lines)
    return confirm


def _dispatch_snapshot_command(ws, a):
    """The S1 snapshot subcommands other than save and compare. These are
    dispatched through this explicit bypass, before the caller's project
    resolution runs: each carries its own --project (or none), and every
    identity-mutating or state-settling command is human-only."""
    from pbz import identity

    command = a.snapshot_cmd
    if command == "rollback-check":
        return checks.rollback_check(ws)
    _require_human()
    if command == "rebind-registry":
        return identity.rebind_registry(ws, confirm_fn=_snapshot_confirm("Rebind the project identity registry:"))
    if command == "quarantine-namespace":
        return identity.quarantine_namespace(ws, a.identity, confirm_fn=_snapshot_confirm("Quarantine one snapshot namespace:"))
    if command == "recover-legacy":
        if not _typed_confirmation([f"Settle the flat snapshot pair journal for {a.name} (compare-mode recovery, no engine contact)."]):
            return {"ok": False, "confirmed": False, "command": "recover-legacy"}
        return checks.recover_legacy(ws, a.name)
    if command == "adopt-legacy" and a.cancel_claim:
        # Cancellation is workspace-wide: it resolves no project, so it
        # stays reachable even when the claimed target no longer exists
        # in the workspace configuration.
        if not _typed_confirmation(["Release the adoption claim (the target project stays bound)."]):
            return {"ok": False, "confirmed": False, "command": "adopt-legacy --cancel-claim"}
        return checks.cancel_adoption_claim(ws)
    if command == "adopt-legacy" and a.snapshot_project is None:
        raise PbzError("BAD_REQUEST", "adopt-legacy requires --project (only --cancel-claim is workspace-wide)")
    project = ws.project(a.snapshot_project)
    if command == "bind":
        return identity.bind_project(ws, project, a.identity, confirm_fn=_snapshot_confirm("Bind a project identity:"))
    if command == "mint-fresh":
        return identity.mint_fresh(ws, project, confirm_fn=_snapshot_confirm("Mint a fresh project identity:"))
    if command == "reidentify":
        return identity.reidentify(ws, project, a.keeper, confirm_fn=_snapshot_confirm("Reidentify a duplicated project:"))
    if command == "resolve-identity":
        return identity.resolve_identity(ws, project, confirm_fn=_snapshot_confirm("Resolve a project identity disagreement:"))
    if command == "adopt-legacy":
        return checks.adopt_legacy(ws, project, exclude=frozenset(a.exclude), confirm_fn=_snapshot_confirm("Adopt the flat legacy snapshots into the target project:"))
    if command == "recover-pair":
        if not _typed_confirmation([f"Recover the snapshot pair {a.name} in project {project.name} (no engine contact)."]):
            return {"ok": False, "confirmed": False, "command": "recover-pair"}
        return checks.recover_pair(ws, project, a.name)
    raise PbzError("BAD_REQUEST", f"unknown snapshot command {command}")


def _workspace_path(ws, path: str) -> str:
    """Resolve a filesystem path under the workspace. Relative paths start at the workspace root."""
    if not isinstance(path, str) or not path.strip():
        raise PbzError("BAD_REQUEST", "path required")
    root = os.path.abspath(ws.root)
    raw = path.strip()
    candidate = raw if os.path.isabs(raw) else os.path.join(root, raw)
    resolved = os.path.abspath(os.path.normpath(candidate))
    try:
        inside = os.path.commonpath([os.path.normcase(resolved), os.path.normcase(root)]) == os.path.normcase(root)
    except ValueError:
        inside = False
    if not inside:
        raise PbzError("UNSAFE_PATH", "path must stay inside the workspace")
    if os.path.normcase(resolved) != os.path.normcase(root) and _reparse_link(resolved):
        raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    _contained(resolved, root)
    return resolved


_URL_PATH = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://")


def _local_workspace_file(ws, path: str, what: str = "path") -> str:
    """A local file inside the workspace. A URL is refused before any read or write."""
    if not isinstance(path, str) or not path.strip():
        raise PbzError("BAD_REQUEST", f"{what} required")
    if _URL_PATH.match(path.strip()):
        raise PbzError("REFUSED", f"{what} is a local file")
    return _workspace_path(ws, path)


def _ci_arguments(p):
    """Gate and report flags for validate and bpa. ciout writes workflow commands to stderr."""
    p.add_argument("--fail-on", choices=["new", "any", "high"], help="gate: exit 1 when findings match")
    p.add_argument("--since", help="baseline name; required with --fail-on new")
    p.add_argument("--ci", choices=["github", "azdo"], help="workflow commands on stderr")
    p.add_argument("--format", choices=["sarif", "trx", "junit"], help="report file; requires --out")
    p.add_argument("--out", help="report file inside the workspace")
    p.add_argument("--save-baseline", help="save finding fingerprints under this name")


def _attach_ci(ws, out: dict, findings, a) -> dict:
    from pbz import ciout
    report = _local_workspace_file(ws, a.out, "report") if a.out else None
    return ciout.attach(ws, out, findings, fail_on=a.fail_on, since=a.since,
                         save=a.save_baseline, ci=a.ci, fmt=a.format, report=report)


def _write_lineage_json(ws, out: dict, path: str) -> dict:
    """Write the lineage result. The file is the result itself; nothing is detokenized."""
    from pbz.common import _workspace_root, write_text
    dest = _local_workspace_file(ws, path, "lineage output")
    write_text(dest, json.dumps(out) + "\n", root=_workspace_root(ws))
    return {**out, "format": "json", "file": os.path.basename(dest)}


# The five steps in reference/leak-vectors.md (Hardening tier). Read-only; never applied here.
ISOLATION = (
    ("account", "Separate standard account for agent sessions"),
    ("ntfs", "NTFS deny ACLs on real model, report, data and private folders"),
    ("broker", "pbz runs as the data owner; the agent sees only closed output"),
    ("network", "Firewall blocks the agent account from Power BI, Fabric and OData"),
    ("disposable", "Windows Sandbox or a VM that holds only the mirror"),
)
DOCTOR_NOTE = ("heuristic mode is not OS-isolated; closed verdicts do not prove non-inference. "
               "doctor does not change ACLs, accounts, firewall rules or brokers.")


def cmd_doctor() -> dict:
    """OS-isolation checklist. Defaults to unverified; no ACL, account, firewall or broker changes."""
    items = []
    for item_id, title in ISOLATION:
        status = "unverified"
        items.append({"id": item_id, "title": title, "status": status})
    return {"verb": "doctor", "isolation": items, "note": DOCTOR_NOTE}


def cmd_status(ws, project, a):
    from . import index_store
    man = mirror.load_manifest(ws, project)
    try:
        indexed = index_store.load(ws.private, project.name) is not None
        index_error = None
    except PbzError as err:
        indexed = False
        index_error = err.code
    out = {"verb": "status", "workspace": ws.root, "project": project.name,
           "mirror": "present" if man else "missing (run pbz pull)",
           "classification": man.get("classification") if man else None,
           "index": indexed,
           "policy": os.path.exists(ws.policy_path),
           "engine": "available" if engine_call("ping", {"private_dir": ws.private}).get("ok") else "unavailable"}
    if index_error:
        out["index_error"] = index_error
    if man:
        out["pending"] = mirror.mirror_changes(ws, project, man)
        # real files saved behind the mirror's back (Desktop save, another tool): pull --rebase before pushing
        behind = sorted(rel for rel, info in man.get("files", {}).items()
                        if file_sha(os.path.join(ws.root, *rel.split("/"))) != info.get("real"))
        out["real_changed_since_pull"] = behind[:50]
        out["sync"] = ("CONFLICT_RISK" if behind and any(out["pending"].values()) else
                       "BEHIND" if behind else "PENDING_PUSH" if any(out["pending"].values()) else "IN_SYNC")
    out["desktop"] = desktop.status(project)
    if out["desktop"].get("open") and out["desktop"].get("engine") == "READY":
        res = engine_call("health", {"private_dir": ws.private, "port": desktop.require_port(project)}, timeout=300)
        if res.get("ok"):
            real = mirror.real_model(project)
            files = {"tables": len([t for t in real.tables.values() if not t.private]),
                     "measures": len(real.all_measures())}
            loaded = {k: (res.get("objects") or {}).get(k) for k in files}
            # Object counts are diagnostics, never proof of expression/report identity.
            out["desktop"]["loaded_matches_files"] = None
            out["desktop"]["loaded_identity"] = "UNKNOWN"
            out["desktop"]["object_counts_match"] = loaded == files
    settings = os.path.join(os.path.expanduser("~"), ".claude", "settings.json")
    try:
        with open(settings, encoding="utf-8") as f:
            out["guard_claude"] = "powerbi-zerodata" in f.read()
    except OSError:
        out["guard_claude"] = False
    return out


def _vendor_host(host: str) -> bool:
    """True for microsoft.com, w3.org, schema.org, and their subdomains. Not a suffix of another name."""
    name = host.lower().rstrip(".")
    return any(name == suffix or name.endswith("." + suffix)
               for suffix in ("microsoft.com", "w3.org", "schema.org"))


def cmd_init(ws, project, a):
    pbz_state_path(ws)
    os.makedirs(ws.pbz_dir, exist_ok=True)
    with tokens.WorkspaceLock(ws.private):
        if not os.path.exists(ws.policy_path):
            policy.save(ws, policy.load(ws))
    dpapi.load_key(ws.private)
    sc = scan.scan(ws, apply=True)
    hosts = set()
    model = mirror.real_model(project)
    for t in model.tables.values():
        for _n, _k, expr in t.partitions:
            hosts |= set(re.findall(r"(?i)https?://([a-z0-9.-]+)", expr))
    for doc in model.docs.values():
        hosts |= set(re.findall(r"(?i)https?://([a-z0-9.-]+)", doc.text))
    hosts = sorted(h.lower() for h in hosts if not _vendor_host(h))
    added = policy.tighten(ws, sensitive_hosts=hosts)
    res = {"verb": "init", "policy": os.path.relpath(ws.policy_path, ws.root), "scan": sc["added"],
           "sensitive_hosts": added["sensitive_hosts"]}
    if not mirror.load_manifest(ws, project):
        res["pull"] = mirror.pull(ws, project)
    return res


def _bounded_int(val: str, min_val: int = 1, max_val: int = 3600) -> int:
    try:
        n = int(val)
    except ValueError:
        raise argparse.ArgumentTypeError("expected an integer") from None
    if n < min_val or n > max_val:
        raise argparse.ArgumentTypeError(f"value must be between {min_val} and {max_val}") from None
    return n


def _bounded_float(val: str, min_val: float = 0.0, max_val: float | None = None) -> float:
    try:
        n = float(val)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a number") from None
    if not math.isfinite(n) or n < min_val or (max_val is not None and n > max_val):
        limit = f" and at most {max_val}" if max_val is not None else ""
        raise argparse.ArgumentTypeError(f"value must be at least {min_val}{limit}") from None
    return n


def argument_parser():
    """Argparse tree only. Contract tests use this; it does not run a command."""
    return main(parser_only=True)


suppress_evidence = False

_UNSAFE_CAP_TOKEN = object()


class _UnsafeCapability:
    __slots__ = ("_token", "source")

    def __init__(self, source: str):
        self._token = _UNSAFE_CAP_TOKEN
        self.source = source


def _valid_unsafe_cap(cap) -> bool:
    return (
        type(cap) is _UnsafeCapability
        and getattr(cap, "_token", None) is _UNSAFE_CAP_TOKEN
        and getattr(cap, "source", None) in ("flag", "env", "flag+env")
    )


def _scan_unsafe_request(argv: list[str]) -> tuple[bool, bool, bool, str | None]:
    """Pre-scan effective argv before parse_args for global --unsafe spellings and PBZ_UNSAFE=1."""
    invalid_flag = False
    exact_flag = False
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok.startswith("--"):
            opt, has_eq, _val = tok.partition("=")
            name = opt[2:]
            if name and "unsafe".startswith(name):
                if opt == "--unsafe" and not has_eq:
                    exact_flag = True
                else:
                    invalid_flag = True
                i += 1
                continue
            if name and ("project".startswith(name) or "workspace".startswith(name)):
                if has_eq:
                    i += 1
                elif i + 1 < len(argv):
                    i += 2
                else:
                    i += 1
                continue
            i += 1
            continue
        if tok.startswith("-") and tok != "-":
            i += 1
            continue
        break
    env_unsafe = os.environ.get("PBZ_UNSAFE") == "1"
    flag_requested = exact_flag or invalid_flag
    if flag_requested and env_unsafe:
        source = "flag+env"
    elif flag_requested:
        source = "flag"
    elif env_unsafe:
        source = "env"
    else:
        source = None
    return invalid_flag, exact_flag, env_unsafe, source


def _emit_unsafe_banner(source: str) -> None:
    sys.stderr.write(
        f"WARNING: UNSAFE mode active/requested (source={source}): "
        "redaction and safety gates are disabled for this run.\n"
    )
    sys.stderr.flush()


def _accepts_unsafe(fn) -> bool:
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        p.name == "unsafe" or p.kind is inspect.Parameter.VAR_KEYWORD
        for p in params
    )


def _call_with_unsafe(fn, *args, unsafe: bool = False, **kwargs):
    if unsafe and _accepts_unsafe(fn):
        kwargs["unsafe"] = True
    return fn(*args, **kwargs)


def main(argv=None, *, parser_only: bool = False, _unsafe_cap=None) -> int:
    if not parser_only:
        for stream in (sys.stdout, sys.stderr):  # tokens and arrows must survive cp1252 consoles
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError):
                pass
        argv = list(sys.argv[1:] if argv is None else argv)
        # Rewrite `synth test` only at the subcommand position after global options.
        i = 0
        while i < len(argv):
            if argv[i] in ("--project", "--workspace"):
                i += 2
            elif argv[i] == "--unsafe" or argv[i].startswith(("--project=", "--workspace=")):
                i += 1
            else:
                break
        if argv[i:i + 2] == ["synth", "test"]:
            argv[i:i + 2] = ["synth-test"]
    ap = argparse.ArgumentParser(prog="pbz", description=__doc__)
    ap.add_argument("--project", help="project name when the workspace holds several .pbip files")
    ap.add_argument("--workspace", help="workspace root (default: discover from the current folder)")
    ap.add_argument("--unsafe", action="store_true",
                    help="owner terminal only: disable redaction and auto-approve local consent/checks for non-sensitive reports")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("capabilities", help="closed capability matrix: what pbz can and cannot certify")
    sub.add_parser("status", help="workspace, mirror, sync, Desktop and engine")
    p = sub.add_parser("doctor", help="read-only OS-isolation checklist or CI diagnostics; changes nothing")
    p.add_argument("target", nargs="?", choices=["ci"], default=None, help="optional target: 'ci' for CI/CD diagnostics")
    p.add_argument("--offline", action="store_true", help="skip hosted checks and network requests")
    p.add_argument("--branch", default=None, help="target branch for CI diagnostics (defaults to current branch)")
    sub.add_parser("init", help="create the policy, scan data-bearing files, and pull the first mirror")
    p = sub.add_parser("scan")
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("pull", help="refresh the sanitized mirror from the real files")
    p.add_argument("--force", action="store_true", help="discard unpushed mirror edits")
    p.add_argument("--rebase", action="store_true", help="merge unpushed mirror edits onto the new real files")
    p = sub.add_parser("diff")
    p.add_argument("--patch", action="store_true")
    p = sub.add_parser("push", help="validate mirror edits, back up, then write the real files")
    p.add_argument("--reload", action="store_true", help="report-only change: reload the open Desktop")
    p.add_argument("--dry-run", action="store_true", help="validate only")
    p.add_argument("--only", nargs="+", metavar="PATH", help="push only these mirror files (globs or folder prefixes)")
    p = sub.add_parser("revert", help="discard mirror edits: files back to the last pull / push, or one object")
    p.add_argument("paths", nargs="*", help="mirror files (globs, folder prefixes); default all")
    p.add_argument("--object", help="one TMDL object: measure 'Table'[Name] (also column, hierarchy, partition, calculationItem)")
    p = sub.add_parser("rename", help="rename a measure, column or table and fix references")
    p.add_argument("kind", nargs="?", choices=["measure", "column", "table", "any"])
    p.add_argument("old", nargs="?")
    p.add_argument("new", nargs="?")
    p.add_argument("--table")
    p.add_argument("--match", help="with --to: rename every object name the pattern matches")
    p.add_argument("--to", help="with --match: replacement")
    p.add_argument("--dry-run", action="store_true", help="with --match: list renames and write nothing")
    p = sub.add_parser("describe", help="data dictionary: the model, a table, a measure or a column")
    p.add_argument("target", nargs="?", help="table name, [Measure] or 'Table'[Column]; omit for a model overview")
    p = sub.add_parser("values")
    p.add_argument("column", help="'Table'[Column]")
    p = sub.add_parser("validate", help="metadata checks on the mirror: lint, references, PBIR")
    _ci_arguments(p)
    p = sub.add_parser("preflight", help="full private staged validation without applying edits")
    p.add_argument("--only", nargs="+")
    p = sub.add_parser("recover", help="recover an interrupted push without overwriting later edits")
    p.add_argument("--transaction")
    sub.add_parser("check-schema", help="JSON schema for assertion specifications")
    p = sub.add_parser("preview", help="watermarked synthetic layout preview; never a real report screenshot")
    p.add_argument("--page")
    p.add_argument("--spec", help="layout region contract JSON")
    p = sub.add_parser("interactions", help="interaction contracts with explicit native capability reporting")
    p.add_argument("action", choices=["capabilities", "check"])
    p.add_argument("spec", nargs="?")
    p.add_argument("--mode", choices=["static", "native"], default="static")
    p = sub.add_parser("freshness", help="private refresh provenance and matched counting/cutoff contracts")
    p.add_argument("action", choices=["capture", "compare"])
    p.add_argument("spec", nargs="?")
    p.add_argument("--max-age-hours", type=int, default=24)
    p = sub.add_parser("requirements", help="revision-bound requirement checks and human acceptance")
    p.add_argument("action", choices=["import", "status", "verify", "accept"])
    p.add_argument("target", nargs="?")
    p = sub.add_parser("consent", help="per-file human verification and approval receipts")
    p.add_argument("action", choices=["request", "status", "approve", "read"])
    p.add_argument("target")
    p.add_argument("--purpose", choices=["requirements", "reference", "brand-asset", "other-source"], default="reference")
    p.add_argument("--attested", action="store_true", help="human confirms the entire file contains no sensitive data")
    p = sub.add_parser("desktop", help="Power BI Desktop without screenshots: status, open, close, reload")
    p.add_argument("action", choices=["status", "open", "close", "reload"])
    p.add_argument("--wait", type=int, default=240)
    sub.add_parser("index", help="build the column classification index in the open Desktop")
    p = sub.add_parser("refresh", help="recalculate calculated tables and columns; not a source-data refresh")
    p.add_argument("--tables", nargs="*")
    sub.add_parser("health", help="objects in error; a measure message is scrubbed, other kinds are the class only")
    p = sub.add_parser("check", help="data-blind assertions against the open Desktop model")
    p.add_argument("spec", nargs="?", help="path to a checks JSON file, or inline JSON")
    p.add_argument("--spec", dest="spec_opt", help="path to a checks JSON file, or inline JSON")
    p.add_argument("--validate-only", action="store_true", help="validate specification before spending disclosure budget")
    p.add_argument("--diagnostic", action="store_true", help="expected hypothesis differences are findings, not a failed gate")
    p = sub.add_parser("probe", help="shape facts of a table: booleans and coarse buckets")
    p.add_argument("table")
    p.add_argument("--columns", nargs="*")
    p = sub.add_parser("snapshot")
    snap_sub = p.add_subparsers(dest="snapshot_cmd", required=True)
    # --spec also lives on the parent parser: the pre-S1 spelling
    # `pbz snapshot --spec f compare name` must keep parsing. The verb
    # subparsers register it with a SUPPRESS default so the post-verb
    # spelling wins when given and never overwrites the parent's value.
    p.add_argument("--spec", default=None, help="queries JSON file (compare reuses the saved spec when omitted)")
    for verb in ("save", "compare"):
        sp = snap_sub.add_parser(verb)
        sp.add_argument("name")
        sp.add_argument("--spec", default=argparse.SUPPRESS, help="queries JSON file (compare reuses the saved spec when omitted)")
    sp = snap_sub.add_parser("bind")
    sp.add_argument("--project", dest="snapshot_project", required=True)
    sp.add_argument("--identity", help="project identity UUID to bind (required for an unaccounted namespace)")
    sp = snap_sub.add_parser("mint-fresh")
    sp.add_argument("--project", dest="snapshot_project", required=True)
    sp = snap_sub.add_parser("reidentify")
    sp.add_argument("--project", dest="snapshot_project", required=True)
    sp.add_argument("--keeper", help="project that keeps the duplicated identity when the target is the recorded holder")
    sp = snap_sub.add_parser("resolve-identity")
    sp.add_argument("--project", dest="snapshot_project", required=True)
    snap_sub.add_parser("rebind-registry")
    sp = snap_sub.add_parser("adopt-legacy")
    sp.add_argument("--project", dest="snapshot_project", required=False,
                    help="project to adopt into (not needed for --cancel-claim, which is workspace-wide)")
    sp.add_argument("--exclude", action="append", default=[], help="snapshot name to leave unadopted (repeatable)")
    sp.add_argument("--cancel-claim", action="store_true", help="release the adoption claim when no adoption journal is unresolved")
    sp = snap_sub.add_parser("recover-legacy")
    sp.add_argument("--name", required=True)
    sp = snap_sub.add_parser("recover-pair")
    sp.add_argument("--project", dest="snapshot_project", required=True)
    sp.add_argument("name")
    sp = snap_sub.add_parser("quarantine-namespace")
    sp.add_argument("--identity", required=True, help="project identity UUID whose namespace to quarantine")
    snap_sub.add_parser("rollback-check")
    p = sub.add_parser("smoke", help="approximate per-visual query: OK, EMPTY, ERROR, UNSUPPORTED, N/A, BUDGET, or PROTOCOL_ERROR")
    p.add_argument("--page")
    p = sub.add_parser("review", help="review packet: pending changes by release class, impact, revision-bound evidence, "
                                      "coverage (writes pbz-workspace/REVIEW.md)")
    p.add_argument("--accept", action="store_true", help="the reviewer accepts the current revision (terminal only)")
    p.add_argument("--interactions-spec", help="bind a static interaction contract to this spec's digest")
    p.add_argument("--refresh-bound", action="store_true",
                   help="revalidate the saved files and record BOUND at the current revision "
                        "(after a Desktop rewrite and pull; never carries acceptance; "
                        "see reference/workflow.md)")
    p.add_argument("--migrate-legacy-evidence", action="store_true",
                   help="bind legacy unchained evidence in this workspace with a migration manifest, then review "
                        "(terminal only; back up .pbz first; see reference/workflow.md)")
    p = sub.add_parser("handoff")
    p.add_argument("--all", action="store_true")
    p = sub.add_parser("zip", help="write a zip archive of the mirror clone (a faithful copy of the current mirror tree), or of the real dashboard, or both; main and both contain real dashboard data")
    p.add_argument("target", nargs="?", default="mirror", choices=["main", "mirror", "both"],
                   help="what to archive: mirror (default; a faithful copy of the current mirror tree), main (the real dashboard project, including .pbi; contains real dashboard data), or both (also contains real dashboard data)")
    p.add_argument("--out", help="destination directory for the archive file(s); required for main and both")
    p.add_argument("--force", action="store_true", help="replace an existing archive")
    p = sub.add_parser("memscrub")
    p.add_argument("--dir", required=True, help="memory folder to scrub")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--show", help="print the scrubbed text of one file")
    p = sub.add_parser("unused", help="usage state of every object (used / used_external / locked / used_by_unused / unused / unknown)")
    p.add_argument("--report", action="append", default=[], help="extra *.Report folder (thin report) to scan")
    p.add_argument("--all", action="store_true", help="also list used objects and auto date/time tables")
    p.add_argument("--kinds", nargs="*", help="limit to object kinds (measure column table ...)")
    p.add_argument("--impact", action="store_true", help="add cardinality / row buckets from `pbz index`")
    p.add_argument("--remove", action="store_true", help="delete unused objects from the mirror")
    p.add_argument("--cascade", action="store_true", help="with --remove: repeat until nothing new is unused")
    p.add_argument("--only", nargs="*", help="with --remove: only these kinds (bookmark must be named here)")
    p.add_argument("--m-step", default="remove", choices=["remove", "keep", "none"],
                   help="with --remove: how removed import columns leave the Power Query query")
    p.add_argument("--dry-run", action="store_true", help="with --remove: list what would go, change nothing")
    p.add_argument("--restore", metavar="STAMP", help="undo a removal (restore point printed by --remove)")
    p.add_argument("--verify-engine", action="store_true", help="cross-check dependencies with the open Desktop engine")
    p.add_argument("--what-if", action="store_true", help="share bands of unused columns; does not also print the usage report")
    p = sub.add_parser("lineage", help="dependency tree of one object, or source-column and native-SQL lineage")
    p.add_argument("target", nargs="?", help="'Table'[Column], [Measure], Table or a bare name")
    p.add_argument("--up", action="store_true", help="what it depends on (default: what depends on it)")
    p.add_argument("--depth", type=int, default=6)
    p.add_argument("--report", action="append", default=[])
    p.add_argument("--from-source", nargs=2, metavar=("TABLE", "COLUMN"),
                   help="model columns and dependents of a source column")
    p.add_argument("--native-sql", action="store_true", help="native SQL in partitions; tokenized text stays opaque")
    p.add_argument("--format", choices=["json", "openlineage"], help="write the lineage result; requires --out")
    p.add_argument("--out", help="local output file inside the workspace; a URL is refused")
    p = sub.add_parser("impact", help="what a source-column drop or rename reaches in the model")
    p.add_argument("--drop-source-column", help="source column that would be dropped")
    p.add_argument("--rename-source-column", help="source column that would be renamed")
    p.add_argument("--to", help="new source column name, with --rename-source-column")
    p = sub.add_parser("suggest", help="cleanup and optimisation suggestions")
    p.add_argument("--report", action="append", default=[])
    p = sub.add_parser("bpa", help="best practice analysis with scores and grades")
    p.add_argument("scope", nargs="?", default="all", choices=["model", "report", "all"])
    p.add_argument("--rules", help="JSON overlay: rule ids to disable / severities / extra settings")
    p.add_argument("--opinion", action="store_true", help="include opinion rules (naming and format conventions)")
    p.add_argument("--labels", default="letters", choices=["letters", "measure-killer"])
    p.add_argument("--report", action="append", default=[])
    p.add_argument("--fix", action="append", default=[], metavar="RULE",
                   help="apply a rule's property-only fix to the mirror (repeatable)")
    p.add_argument("--dry-run", action="store_true", help="with --fix: list what would change")
    p.add_argument("--import-rules", help="custom rules file; separate from the --rules overlay")
    _ci_arguments(p)
    p = sub.add_parser("similar", help="duplicate and near-duplicate measures, or structural overlap of projects")
    p.add_argument("--threshold", type=lambda v: _bounded_float(v, 0.0, 1.0), default=0.80)
    p.add_argument("--max", type=int, default=100)
    p.add_argument("--models", action="append", default=[], metavar="PROJECT",
                   help="compare these projects in the workspace (repeatable)")
    p.add_argument("--against", help="with --models: compare each project with this one")
    p = sub.add_parser("audit", help="efficiency and consolidation audit (static + bucketed evidence), baselines, waivers")
    p.add_argument("action", nargs="?", choices=["run", "waive", "memory"], default="run")
    p.add_argument("id", nargs="?", help="waive: finding id")
    p.add_argument("--category", choices=["efficiency", "consolidation", "design"])
    p.add_argument("--rule", action="append", help="only these rule ids (repeatable)")
    p.add_argument("--min-severity", choices=["high", "medium", "low", "info"])
    p.add_argument("--since", help="compare with a saved baseline (new / persistent / resolved)")
    p.add_argument("--save-baseline", help="save the current fingerprints under this name")
    p.add_argument("--fail-on", choices=["new", "any", "high"], help="gate: exit 1 when findings match")
    p.add_argument("--coverage", action="store_true", help="list every rule with its source, evidence and status")
    p.add_argument("--max", type=int, default=400)
    p.add_argument("--reason", help="waive: why this finding is accepted")
    p.add_argument("--expires", help="waive: YYYY-MM-DD")
    p.add_argument("--remove", action="store_true", help="waive: drop the waiver")
    p.add_argument("--no-predicates", action="store_true", help="memory: skip the time-part / fraction / long-text checks")
    p = sub.add_parser("consolidate", help="merge duplicate measures; turn measure families into a calculation group")
    p.add_argument("action", choices=["merge", "families", "calc-group"])
    p.add_argument("target", nargs="?", help="merge: the duplicate [Measure]")
    p.add_argument("--into", help="merge: the measure to keep")
    p.add_argument("--keep-alias", action="store_true", help="merge: keep the duplicate as a hidden alias")
    p.add_argument("--force", action="store_true", help="merge: even when DAX or formats differ")
    p.add_argument("--family", help="calc-group: family id from `pbz consolidate families`")
    p.add_argument("--measure", action="append", help="calc-group: member measures instead of --family")
    p.add_argument("--name", default="Calculation", help="calc-group: table name")
    p.add_argument("--column", default="Name", help="calc-group: item column name")
    p.add_argument("--precedence", type=int)
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("changes", help="semantic diff of mirror snapshots (what changed, by object)")
    p.add_argument("--from", dest="from_", default="last", help="last (latest snapshot), previous, or a stamp")
    p.add_argument("--to", default="mirror", help="mirror (current files), last, or a stamp")
    p.add_argument("--list", action="store_true", help="list snapshots")
    p.add_argument("--against", help="compare this project's mirror with another workspace; a raw semantic model is refused")
    p = sub.add_parser("docs", help="documentation of the model and reports from the mirror")
    p.add_argument("--format", default="md", choices=["md", "html", "json"])
    p.add_argument("--dax", action="store_true", help="include DAX and M expressions")
    p = sub.add_parser("m-lineage", help="Power Query step and column lineage")
    p.add_argument("table", nargs="?")
    p = sub.add_parser("new", help="scaffold a measure table, date table, calculation group or field parameter")
    p.add_argument("kind", choices=["measure-table", "date-table", "calc-group", "field-parameter"])
    p.add_argument("name", help="new table name")
    p.add_argument("--start", type=int, help="date-table: first year")
    p.add_argument("--end", type=int, help="date-table: last year")
    p.add_argument("--relate", action="append", help="date-table: fact date column to relate, 'T'[C] (repeatable)")
    p.add_argument("--date", help="calc-group: the date column, 'Date'[Date]")
    p.add_argument("--items", nargs="*", help="calc-group items: Current MTD QTD YTD PY \"PY YTD\" YoY \"YoY %%\"")
    p.add_argument("--precedence", type=int)
    p.add_argument("--fields", nargs="*", help="field-parameter: [Measure] or 'Table'[Column] list")
    p.add_argument("--labels", nargs="*", help="field-parameter: display labels, one per field")
    p = sub.add_parser("add", help="create a report page or a visual from a built-in template")
    p.add_argument("kind", choices=["page", "visual"])
    p.add_argument("name", help="page: display name; visual: visual type (card, tableEx, pivotTable, slicer, "
                                "clusteredColumnChart, lineChart, textbox, ...)")
    p.add_argument("--page", help="visual: target page (display name or id)")
    p.add_argument("--field", action="append", default=[], help="visual: [Measure], 'T'[Column] or ROLE='T'[Column]")
    p.add_argument("--pos", help="visual: x,y,width,height")
    p.add_argument("--title", help="visual: title text")
    p.add_argument("--text", help="textbox: text")
    p.add_argument("--image", help="image visual: a registered image item (pbz image add <file> first)")
    p.add_argument("--fit", help="image visual: fit (default), fill or normal")
    p.add_argument("--alt", help="visual: alt text for screen readers")
    p.add_argument("--width", type=int, help="page: width (default 1280, tooltip pages 320)")
    p.add_argument("--height", type=int, help="page: height (default 720, tooltip pages 240)")
    p.add_argument("--hidden", action="store_true", help="page: hidden in view mode")
    p.add_argument("--after", help="page: insert after this page")
    p.add_argument("--tooltip", action="store_true", help="page: a report-page tooltip (hidden, 320x240)")
    p.add_argument("--drillthrough", action="append", default=[],
                   help="page: a drillthrough target on this column, 'T'[C] (repeatable); adds a Back button")
    p = sub.add_parser("link", help="button actions (page, back, bookmark, drillthrough, web link) and report-page tooltips")
    p.add_argument("page", help="page holding the visual")
    p.add_argument("visual", help="visual id or `pbz layout` label")
    p.add_argument("--to-page", help="navigate to this page")
    p.add_argument("--back", action="store_true", help="back button (drillthrough pages)")
    p.add_argument("--bookmark", help="apply this bookmark (name or id)")
    p.add_argument("--drillthrough", help="drill through to this drillthrough page")
    p.add_argument("--url", help="open this http(s) link")
    p.add_argument("--tooltip", help="show this tooltip page when hovering the visual")
    p.add_argument("--clear", action="store_true", help="remove the button action")
    p = sub.add_parser("filter", help="report, page and visual filters: add, remove, list")
    p.add_argument("action", choices=["add", "remove", "list"])
    p.add_argument("target", nargs="?", help="add: 'T'[Column] or [Measure]; remove: filter name or field")
    p.add_argument("--report", action="store_true", help="report-level filter")
    p.add_argument("--page", help="page-level filter (with --visual: visual-level)")
    p.add_argument("--visual", help="visual id or `pbz layout` label")
    p.add_argument("--in", dest="values_in", nargs="+", help="keep these values (labels, typed values or mirror tokens)")
    p.add_argument("--not-in", dest="values_out", nargs="+", help="drop these values")
    p.add_argument("--where", action="append", default=[], help="\">= 100\" (repeat once for AND)")
    p.add_argument("--top", type=int, help="Top N: keep the N best items of the column")
    p.add_argument("--by", help="Top N: the measure that ranks them")
    p.add_argument("--bottom", action="store_true", help="Top N: the lowest instead")
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("copy", help="duplicate a report page or a visual (or group) with new ids")
    p.add_argument("kind", choices=["page", "visual"])
    p.add_argument("page", help="source page (display name or id)")
    p.add_argument("visual", nargs="?", help="visual: id or layout label (a group copies its children)")
    p.add_argument("--as", dest="as_", help="page: display name of the copy (required)")
    p.add_argument("--after", help="page: insert after this page (default: after the source)")
    p.add_argument("--independent-slicers", action="store_true", help="page: new sync group names for copied slicers")
    p.add_argument("--to-page", help="visual: target page (default: same page)")
    p.add_argument("--pos", help="visual: x,y or x,y,width,height (default: first free spot)")
    p = sub.add_parser("a11y", help="accessibility audit: alt text, titles, tab order, font sizes, contrast, phone layout")
    p.add_argument("--page")
    p.add_argument("--fix-tab-order", action="store_true", help="with --page: rewrite tab order in reading order")
    p.add_argument("--min-font", type=float, default=9.0)
    p = sub.add_parser("mobile", help="phone layout per visual (mobile.json)")
    p.add_argument("page")
    p.add_argument("visual", help="visual id, layout label, or all")
    p.add_argument("--pos", help="x,y,width,height")
    p.add_argument("--remove", action="store_true")
    p = sub.add_parser("hierarchy", help="add, re-level or remove a user hierarchy")
    p.add_argument("action", choices=["add", "levels", "remove"])
    p.add_argument("table")
    p.add_argument("name")
    p.add_argument("--level", action="append", default=[], help="add / levels: a column per level, top first (repeatable)")
    p.add_argument("--names", nargs="+", help="level names, one per --level (default: column names)")
    p.add_argument("--force", action="store_true", help="remove: even while visuals use it")
    p = sub.add_parser("format-expr", help="dynamic format string of a measure (formatStringDefinition)")
    p.add_argument("measure", help="[Measure]")
    p.add_argument("dax", nargs="?", help="DAX returning a format string")
    p.add_argument("--remove", action="store_true")
    p.add_argument("--upgrade-compat", action="store_true", help="raise the compatibility level if needed (one way)")
    p = sub.add_parser("function", help="DAX user-defined functions: add, update, rename, remove, list, import")
    p.add_argument("action", choices=["add", "update", "rename", "remove", "list", "import"])
    p.add_argument("name", nargs="?", help="add/update/rename/remove: function name; import: a file inside the workspace")
    p.add_argument("--params", help="add / update: (name : TYPE, ...)")
    p.add_argument("--body", help="add / update: the DAX body")
    p.add_argument("--to", help="rename: new name")
    p.add_argument("--force", action="store_true", help="remove: even while called")
    p.add_argument("--upgrade-compat", action="store_true", help="add: raise the compatibility level to 1702 if needed")
    p = sub.add_parser("recipe", help="run a recipe: a JSON batch of mirror edits applied as one transaction")
    p.add_argument("action", choices=["run", "check"])
    p.add_argument("spec", help="recipe file or JSON")
    p.add_argument("--param", action="append", default=[], help="name=value (repeatable)")
    p.add_argument("--dry-run", action="store_true", help="apply then restore; write nothing")
    for verb in ("set", "get"):
        p = sub.add_parser(verb, help="typed model properties (description, displayFolder, formatString, isHidden, isKey, "
                                      "dataCategory, summarizeBy, sortByColumn, isAvailableInMdx, encodingHint, "
                                      "isNullable, lineageTag, detailRowsExpression, alternateOf)"
                                      + (": prop=value ..." if verb == "set" else ": show them"))
        p.add_argument("items", nargs="*", help="an object ('T'[C], [M], Table, Table.Hierarchy)"
                                                + (" and prop=value pairs" if verb == "set" else ""))
        p.add_argument("--kind", choices=["table", "column", "measure", "hierarchy"], help="select by kind")
        p.add_argument("--table", help="select objects of this table")
        p.add_argument("--match", help="select names matching this regular expression")
        p.add_argument("--folder", help="select objects in this display folder")
        if verb == "set":
            p.add_argument("--unset", action="append", default=[], help="remove a property (repeatable)")
            p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("bookmark", help="bookmarks of a page's shown and hidden visuals (no data state): add, remove, list")
    p.add_argument("action", choices=["add", "remove", "list"])
    p.add_argument("name", nargs="?", help="add: display name; remove: name or display name")
    p.add_argument("--page", help="add: the page it opens")
    p.add_argument("--hide", nargs="+", default=[], help="add: visuals to hide (ids or layout labels)")
    p.add_argument("--show", nargs="+", default=[], help="add: hidden visuals to show")
    p.add_argument("--only", nargs="+", default=None, help="add: apply to these visuals only")
    p = sub.add_parser("interaction", help="how one visual filters or highlights others on its page")
    p.add_argument("page")
    p.add_argument("source", nargs="?", help="visual id or layout label")
    p.add_argument("target", nargs="?", help="visual id, layout label, or all")
    p.add_argument("mode", nargs="?", choices=["filter", "highlight", "none", "default"])
    p.add_argument("--show", action="store_true", help="list stored modes; default means Desktop's choice")
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("style", help="visual formatting (titles, labels, colors, fonts, axes, legends, ...) checked "
                                     "against Microsoft's formatting catalog")
    p.add_argument("page", nargs="?", help="page display name or id")
    p.add_argument("visual", nargs="?", help="visual id or its `pbz layout` label")
    p.add_argument("--set", dest="sets", action="append", default=[],
                   help="[container.]object.property=value (repeatable); colors #RRGGBB, theme:<n>[:<shade %%>], "
                        "measure:[Measure]; fontColor match:backColor:#RRGGBB:#RRGGBB (first candidate, second candidate; --series required; fixture-defined linearGradient2/3 with explicit min/(mid)/max stops and unrounded linear sRGB), or rules:[Measure]<0:#RRGGBB,default:#RRGGBB")
    p.add_argument("--unset", dest="unsets", action="append", default=[], help="[container.]object.property (repeatable)")
    p.add_argument("--type", dest="vtype", help="every visual of this type (on the page, or in the whole report)")
    p.add_argument("--all", action="store_true", help="every visual on the page")
    p.add_argument("--series", help="format one series of the visual: [Measure] or 'T'[Column] it shows")
    p.add_argument("--state", help="instance state of the object (hover, selected, press, ...)")
    p.add_argument("--show", action="store_true", help="print the current formatting")
    p.add_argument("--list", action="store_true", help="formatting objects of --type (with --object: its properties)")
    p.add_argument("--object", help="with --list: one formatting object")
    p.add_argument("--canvas", action="store_true",
                   help="format the page itself: background.<p> and wallpaper.<p>, p = color, transparency (0-100), "
                        "image (a registered image), scaling (fit, fill, normal); a page, or --all for every page")
    p = sub.add_parser("edit", help="replace one value in a mirror visual by path (same JSON type and shape; "
                                    "every byte outside the edited value is preserved)")
    p.add_argument("page", nargs="?", help="page display name or id")
    p.add_argument("visual", nargs="?", help="visual id or its `pbz layout` label")
    p.add_argument("--path", help="dot-separated path: object members and array indexes, e.g. position.width")
    p.add_argument("--value", help="the replacement as one JSON value, e.g. 880.25 or \"'#00FF00'\"")
    p.add_argument("--show", action="store_true", help="print the current value and its JSON type at --path")
    p = sub.add_parser("image", help="report images: add a file (checked, staged, installed by push), list, remove")
    p.add_argument("action", choices=["add", "list", "remove"])
    p.add_argument("target", nargs="?", help="add: image file (.png .jpg .jpeg .gif .bmp .svg); remove: item name")
    p.add_argument("--name", help="add: name for the item (default: the file name)")
    p = sub.add_parser("visual", help="visual catalog: built-in types and custom visuals (list, roles, import, register)")
    p.add_argument("action", choices=["list", "roles", "import", "register"])
    p.add_argument("target", nargs="?", help="roles: visual type; import: a .pbiviz file; register: the visual's guid")
    p.add_argument("--as", dest="as_", help="import: contract (roles only, default), public or private; "
                                            "register: public or organizational")
    p.add_argument("--role", action="append", default=[], help="register: NAME:grouping|measure|either (repeatable)")
    p.add_argument("--replace", action="store_true", help="import --as private: replace an existing package")
    p = sub.add_parser("consumers", help="external consumers that keep objects used: thin reports, Excel, "
                                         "paginated reports, composite models, query exports")
    p.add_argument("action", choices=["list", "add", "scan", "show", "discover"])
    p.add_argument("target", nargs="?", help="add: file or folder; show: consumer id; discover: folder to search")
    p.add_argument("--register", action="store_true", help="discover: register every file bound to this model by name")
    p.add_argument("--depth", type=int, default=6, help="discover: folder depth")
    p.add_argument("--kind", default="auto", help="add: auto | pbir | pbix | xlsx | rdl | model | queries | scan")
    p.add_argument("--label", help="add: display label (required with --object)")
    p.add_argument("--object", action="append", default=[], help="add: declare a used object by hand (repeatable)")
    p.add_argument("--model-name", action="append", default=[],
                   help="add: the model's name in the service, if it differs from the project name")
    p = sub.add_parser("relationship", help="add, remove or change a relationship, or list active filter paths")
    p.add_argument("action", choices=["add", "remove", "set", "paths"],
                   help="For paths, active relationships traverse from the toColumn table to the fromColumn table, "
                        "with the reverse edge added when bothDirections is represented. "
                        "In this traversal, cardinality-specific semantics are not modeled. "
                        "'from' is the filter source table or column reference. "
                        "'to' is the filtered table or column reference.")
    p.add_argument("from_col", nargs="?",
                   help="add: many side in the default many-one case, 'Table'[Column]; "
                        "remove/set: endpoint column; paths: from is the filter source table or column reference")
    p.add_argument("to_col", nargs="?",
                   help="add: one side in the default many-one case, 'Table'[Column]; "
                        "remove/set: endpoint column; paths: to is the filtered table or column reference")
    active = p.add_mutually_exclusive_group()
    active.add_argument("--inactive", action="store_true")
    active.add_argument("--active", action="store_true", help="set: make it active")
    direction = p.add_mutually_exclusive_group()
    direction.add_argument("--both", action="store_true", help="filter in both directions")
    direction.add_argument("--single", action="store_true", help="set: filter in one direction")
    p.add_argument("--many-to-many", action="store_true")
    p.add_argument("--force", action="store_true", help="add: allow mismatched data types")
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("move", help="move a measure to another table, fixing references")
    p.add_argument("kind", choices=["measure"])
    p.add_argument("name")
    p.add_argument("--to", required=True, help="target table")
    p = sub.add_parser("culture", help="add, remove, list cultures; list objects missing a caption")
    p.add_argument("action", choices=["add", "remove", "list", "missing"])
    p.add_argument("code", nargs="?", help="culture code, e.g. de-DE")
    p = sub.add_parser("translate", help="set a translated caption, or export or import culture captions")
    p.add_argument("code", nargs="?", help="culture code")
    p.add_argument("target", nargs="?", help="Table, 'Table'[Column], [Measure] or 'Table'[Hierarchy]")
    p.add_argument("--caption")
    p.add_argument("--description")
    p.add_argument("--folder")
    p.add_argument("--export", help="write culture captions to a JSON file inside the workspace")
    p.add_argument("--import", dest="import_path", help="read culture captions from a JSON file inside the workspace")
    p = sub.add_parser("perspective", help="add, remove, include or exclude objects in a perspective")
    p.add_argument("action", choices=["add", "remove", "include", "exclude"])
    p.add_argument("name")
    p.add_argument("targets", nargs="*", help="Table, 'T'[Column], [Measure] or T.Hierarchy")
    p = sub.add_parser("role", help="security roles: add, remove, filter, unfilter, member-add, member-remove")
    p.add_argument("action", choices=["add", "remove", "filter", "unfilter", "member-add", "member-remove", "ols"])
    p.add_argument("name", help="role name")
    p.add_argument("args", nargs="*", help="filter: <table> \"<DAX>\"; unfilter: <table>; member-*: <member or token>")
    p.add_argument("--permission", default="read")
    p = sub.add_parser("refresh-policy", help="incremental refresh: set, remove or show a table's policy")
    p.add_argument("action", choices=["set", "remove", "show"])
    p.add_argument("table", nargs="?")
    p.add_argument("--date", help="set: dateTime column to filter on")
    p.add_argument("--store", type=int, help="set: archive window length")
    p.add_argument("--store-unit", default="year", choices=["day", "month", "quarter", "year"])
    p.add_argument("--refresh", type=int, help="set: incremental window length")
    p.add_argument("--refresh-unit", default="day", choices=["day", "month", "quarter", "year"])
    p.add_argument("--detect", help="set: column whose maximum detects changed periods")
    p.add_argument("--complete", action="store_true", help="set: only refresh complete periods")
    p.add_argument("--hybrid", action="store_true", help="set: latest period in DirectQuery (Premium)")
    sub.add_parser("mcp", help="serve pbz verbs as MCP tools over stdio (for agent hosts)")
    p = sub.add_parser("synth", help="synthetic test copy of the model with fake data (query it freely)")
    p.add_argument("action", choices=["build", "status", "open", "close", "query", "remove", "check"])
    p.add_argument("dax", nargs="?", help="query: an EVALUATE statement (synthetic model only); check: the spec")
    p.add_argument("--edge", action="store_true",
                   help="build: edge-case profile (blanks, orphans, zero/negative values, boundary dates, a month with no rows)")
    p.add_argument("--spec", help='check: {"checks": [...]} or a .json file')
    p.add_argument("--rows", type=int, default=200, help="build: rows per fact table")
    p.add_argument("--seed", type=int, default=7, help="build: random seed")
    p.add_argument("--wait", type=int, default=480)
    p = sub.add_parser("synth-test", help="measure regression tests on the synthetic model (also: pbz synth test ...)")
    p.add_argument("action", choices=["save", "run", "list", "remove"])
    p.add_argument("name", nargs="?")
    p.add_argument("--spec", help='{"queries": [{"id", "dax", "keys"?}]} or a .json file')
    p.add_argument("--measure", action="append", default=[], help="[Measure] (repeatable)")
    p.add_argument("--by", action="append", default=[], help="'Table'[Column] grouping (repeatable)")
    p.add_argument("--replace", action="store_true")
    p.add_argument("--tol", type=lambda v: _bounded_float(v), default=1e-9, help="relative float tolerance")
    p = sub.add_parser("format", help="format DAX (measures, calculated columns, calculation items), token-safe")
    p.add_argument("target", nargs="?", help="one measure or column name (default: all)")
    p.add_argument("--apply", action="store_true", help="write the formatting (default: check only)")
    p = sub.add_parser("repair", help="fix structural PBIR breakage found by validate")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--fields", action="store_true", help="also drop projections on fields the model no longer has")
    p.add_argument("--lineage", action="store_true", help="also give objects with copied lineageTags fresh ones")
    p = sub.add_parser("layout", help="text canvas map of report pages plus layout lint")
    p.add_argument("--page", help="page display name or id (draws its map)")
    p.add_argument("--no-map", action="store_true")
    p = sub.add_parser("find", help="find object names and mirror lines matching a regular expression")
    p.add_argument("pattern")
    p.add_argument("--kind", choices=["any", "measure", "column", "table"], default="any")
    p = sub.add_parser("replace", help="rename matching objects, or replace text outside tokens (dry-run unless --apply)")
    p.add_argument("pattern")
    p.add_argument("repl")
    p.add_argument("--kind", choices=["any", "measure", "column", "table"], default="any")
    p.add_argument("--apply", action="store_true", help="write the replacement (default is a dry run)")
    p = sub.add_parser("rewrite", help="checked rewrite of one measure")
    p.add_argument("action", choices=["unused-var", "qualify", "divide", "format", "description"])
    p.add_argument("target", help="[Measure]")
    p.add_argument("--accept-semantic", action="store_true",
                   help="required for divide, which changes blank-divide semantics")
    p.add_argument("--strict", action="store_true",
                   help="expression rewrites: require a PASS compile verdict before writing")
    p.add_argument("--format", help="format: a format string")
    p.add_argument("--description", help="description: text; {name} and {table} are filled in")
    p = sub.add_parser("expand", help="DEFINE block for a measure, its dependencies and the functions it calls")
    p.add_argument("target", help="[Measure]")
    p = sub.add_parser("calendar", help="add a calendar column group")
    p.add_argument("action", choices=["add"])
    p.add_argument("table")
    p.add_argument("name")
    p.add_argument("--column", required=True, help="date column")
    p.add_argument("--unit", choices=["Day", "Month", "Quarter", "Year", "Week"], default="Day")
    p = sub.add_parser("kpi", help="set a measure KPI target, status or trend expression")
    p.add_argument("action", choices=["set"])
    p.add_argument("measure", help="[Measure]")
    p.add_argument("--target")
    p.add_argument("--status")
    p.add_argument("--trend")
    p = sub.add_parser("script", help="export or apply a measure script JSON file under the workspace")
    p.add_argument("action", choices=["export", "apply"])
    p.add_argument("path")
    p = sub.add_parser("watch", help="validation and best-practice passes; polls unless --once")
    p.add_argument("--once", action="store_true", help="a single pass")
    p.add_argument("--rescan", action="store_true", help="force re-running validation even if files have not changed")
    p.add_argument("--history", type=lambda v: _bounded_int(v, 1, 1000), default=50, help="max recent passes to retain in history (1 to 1000, default: 50)")
    p.add_argument("--seconds", type=lambda v: _bounded_int(v, 1, 3600), default=5, help="polling interval in seconds (1 to 3600, default: 5)")
    p = sub.add_parser("perf", help="performance bands for a DAX query (no durations)")
    p.add_argument("--dax", required=True, help="DAX query")
    p.add_argument("--runs", type=lambda v: _bounded_int(v, 1, 20), default=1, help="1 to 20")
    p.add_argument("--baseline")
    p.add_argument("--action", choices=["save", "compare"])
    p = sub.add_parser("perf-import", help="Performance Analyzer file as duration bands")
    p.add_argument("file")
    p.add_argument("--replay", action="store_true", help="replay the first query (human terminal only)")
    p = sub.add_parser("admin", help="human-only: reset the budget, allow a path, set a category, read the log")
    p.add_argument("action", choices=["budget-reset", "allow", "category", "synthetic", "log",
                                      "consumer-remove", "policy-repair-unsafe"])
    p.add_argument("value", nargs="?")
    if parser_only:
        return ap

    def _emit_envelope(payload: dict, *, diagnostic: bool = False, mark_unsafe: bool = False,
                       source: str | None = None) -> int:
        from pbz.outcomes import envelope
        env_out, rc = envelope(payload, diagnostic=diagnostic)
        if mark_unsafe:
            env_out["unsafe"] = True
            env_out["unsafe_source"] = source
        emit(env_out)
        return rc

    def _emit_envelope_stderr(payload: dict) -> int:
        from pbz.outcomes import envelope
        env_out, rc = envelope(payload)
        sys.stderr.write(json.dumps(env_out, indent=1, ensure_ascii=False) + "\n")
        return rc

    if _unsafe_cap is not None:
        if not _valid_unsafe_cap(_unsafe_cap):
            return _emit_envelope({"ok": False, "error": "BAD_REQUEST", "detail": "invalid unsafe capability"})
        unsafe = True
        unsafe_source = _unsafe_cap.source
        a = ap.parse_args(argv)
        if a.cmd == "mcp":
            return _emit_envelope({
                "ok": False,
                "error": "UNSAFE_MCP_REFUSED",
                "detail": "unsafe mode cannot be used with mcp",
                "unsafe_requested": True,
                "unsafe": False,
                "unsafe_source": unsafe_source,
            })
    else:
        invalid_flag, exact_flag, env_unsafe, source = _scan_unsafe_request(argv)
        if invalid_flag:
            _emit_unsafe_banner(source)
            return _emit_envelope({
                "ok": False,
                "error": "UNSAFE_REQUEST_INVALID",
                "detail": "invalid --unsafe spelling; pass exact --unsafe before the verb",
                "unsafe_requested": True,
                "unsafe": False,
                "unsafe_source": source,
            })
        unsafe_requested = exact_flag or env_unsafe
        if unsafe_requested:
            _emit_unsafe_banner(source)
        a = ap.parse_args(argv)
        if a.cmd == "mcp":
            if unsafe_requested:
                return _emit_envelope({
                    "ok": False,
                    "error": "UNSAFE_MCP_REFUSED",
                    "detail": "unsafe mode cannot be used with mcp",
                    "unsafe_requested": True,
                    "unsafe": False,
                    "unsafe_source": source,
                })
            try:
                from pbz import mcp
                return mcp.serve(a.workspace, a.project)
            except PbzError as e:
                return _emit_envelope_stderr({"ok": False, "error": e.code, "detail": e.detail})
            except (OSError, ValueError, UnicodeError):
                return _emit_envelope_stderr({"ok": False, "error": "LOCAL_STATE_UNAVAILABLE"})
            except Exception:
                return _emit_envelope_stderr({"ok": False, "error": "INTERNAL_ERROR"})
        if unsafe_requested:
            if not _is_human():
                return _emit_envelope({
                    "ok": False,
                    "error": "UNSAFE_REQUIRES_HUMAN_TERMINAL",
                    "detail": "unsafe mode requires the user's local interactive terminal",
                    "unsafe_requested": True,
                    "unsafe": False,
                    "unsafe_source": source,
                })
            unsafe = True
            unsafe_source = source
        else:
            unsafe = False
            unsafe_source = None

    try:
        if a.cmd in ("check-schema", "doctor", "capabilities") or (a.cmd == "interactions" and a.action == "capabilities"):
            from pbz import interactiontest
            if a.cmd == "doctor":
                if getattr(a, "offline", False) and getattr(a, "target", None) != "ci":
                    raise PbzError("BAD_ARGUMENTS", "--offline requires 'pbz doctor ci'")
                branch_arg = getattr(a, "branch", None)
                if branch_arg is not None:
                    if not isinstance(branch_arg, str) or not branch_arg.strip():
                        raise PbzError("BAD_ARGUMENTS", "--branch cannot be empty")
                    if (
                        branch_arg != branch_arg.strip()
                        or branch_arg.startswith("-")
                        or not re.fullmatch(r"[A-Za-z0-9_./@+-]+", branch_arg)
                    ):
                        raise PbzError("BAD_ARGUMENTS", f"invalid --branch argument: {branch_arg}")
                    if getattr(a, "target", None) != "ci":
                        raise PbzError("BAD_ARGUMENTS", "--branch requires 'pbz doctor ci'")
                if getattr(a, "target", None) == "ci":
                    from pbz import doctor
                    out = doctor.cmd_doctor_ci(ws_path=getattr(a, "workspace", None), offline=getattr(a, "offline", False), branch_override=branch_arg)
                else:
                    out = cmd_doctor()
            elif a.cmd == "capabilities":
                from pbz.capabilities import matrix
                out = matrix()
            elif a.cmd == "check-schema":
                out = {"verb": "check-schema", "schema": checks.check_schema()}
            else:
                out = interactiontest.capabilities()
            return _emit_envelope(out, mark_unsafe=unsafe, source=unsafe_source)
        ws = find_workspace(a.workspace)
        if a.cmd == "snapshot" and a.snapshot_cmd not in ("save", "compare"):
            out = _dispatch_snapshot_command(ws, a)
            return _emit_envelope(out, mark_unsafe=unsafe, source=unsafe_source)
        project = ws.project(a.project) if a.cmd not in ("scan", "admin", "memscrub") or ws.projects else None
        if a.cmd == "status":
            out = cmd_status(ws, project, a)
        elif a.cmd == "init":
            out = cmd_init(ws, project, a)
        elif a.cmd == "scan":
            out = scan.scan(ws, apply=not a.dry_run)
        elif a.cmd == "pull":
            out = mirror.pull(ws, project, force=a.force, rebase=a.rebase)
        elif a.cmd == "diff":
            out = _call_with_unsafe(mirror.diff, ws, project, patch=a.patch, unsafe=unsafe)
        elif a.cmd == "push":
            out = _call_with_unsafe(mirror.push, ws, project, reload=a.reload, dry_run=a.dry_run, only=a.only, unsafe=unsafe)
        elif a.cmd == "revert":
            out = mirror.revert(ws, project, a.paths or None, a.object)
        elif a.cmd == "rename":
            if a.match is not None or a.to is not None:
                if a.match is None or a.to is None:
                    raise PbzError("BAD_REQUEST", "rename --match and --to are used together")
                from pbz import findreplace
                out = findreplace.rename_match(ws, project, a.kind or "any", a.match, a.to, dry_run=a.dry_run)
            elif a.dry_run:
                raise PbzError("BAD_REQUEST", "--dry-run needs --match and --to")
            elif not a.kind or a.old is None or a.new is None:
                raise PbzError("BAD_REQUEST", "rename <kind> <old> <new>")
            elif a.kind == "any":
                raise PbzError("BAD_REQUEST", "kind any needs --match and --to")
            else:
                out = rename.rename(ws, project, a.kind, a.old, a.new, a.table)
        elif a.cmd == "describe":
            out = _call_with_unsafe(describe.describe, ws, project, a.target, unsafe=unsafe)
        elif a.cmd == "values":
            out = _call_with_unsafe(describe.values, ws, project, a.column, unsafe=unsafe)
        elif a.cmd == "validate":
            findings = validate.run_mirror(ws, project)
            out = {"verb": "validate", "mode": "mirror (metadata only; push runs the full staged validation)",
                   "findings": findings}
            out = _attach_ci(ws, out, findings, a)
        elif a.cmd == "preflight":
            out = _call_with_unsafe(mirror.preflight, ws, project, only=a.only, unsafe=unsafe)
        elif a.cmd == "recover":
            out = mirror.recover(ws, project, transaction_id=a.transaction)
        elif a.cmd == "check-schema":
            out = {"verb": "check-schema", "schema": checks.check_schema()}
        elif a.cmd == "preview":
            from pbz import preview
            out = preview.run(ws, project, a.page, _preview_spec(ws, a.spec))
        elif a.cmd == "interactions":
            from pbz import interactiontest
            out = interactiontest.capabilities() if a.action == "capabilities" else interactiontest.run(ws, project, a.spec, a.mode)
        elif a.cmd == "freshness":
            from pbz import freshness
            out = freshness.capture(ws, project, a.max_age_hours) if a.action == "capture" else freshness.compare(a.spec, ws.root)
        elif a.cmd == "requirements":
            from pbz import requirements
            if a.action == "import":
                out = requirements.import_spec(ws, project, a.target)
            elif a.action == "status":
                out = requirements.status(ws, project)
            elif a.action == "verify":
                out = requirements.verify(ws, project, a.target)
            else:
                out = requirements.accept(ws, project, a.target, human=_is_human())
        elif a.cmd == "consent":
            from pbz import consent
            if a.action == "request":
                out = consent.request(ws, a.target, a.purpose)
            elif a.action == "status":
                out = consent.status(ws, a.target, unsafe=unsafe)
            elif a.action == "approve":
                out = consent.approve(ws, a.target, human=_is_human(), attested=a.attested, unsafe=unsafe)
            else:
                out = consent.read(ws, a.target, unsafe=unsafe)
        elif a.cmd == "desktop":
            fn = {"status": desktop.status, "open": lambda p: desktop.open_(p, a.wait), "close": desktop.close,
                  "reload": lambda p: {"verb": "desktop", "reload": desktop.reload(p)}}[a.action]
            out = fn(project)
        elif a.cmd == "index":
            out = checks.index(ws, project)
        elif a.cmd == "refresh":
            out = checks.refresh(ws, project, a.tables)
        elif a.cmd == "health":
            out = checks.health(ws, project)
        elif a.cmd == "check":
            if a.spec is not None and a.spec_opt is not None:
                raise PbzError("BAD_REQUEST", "spec given twice: pass it once, as the positional argument or with --spec")
            spec_arg = a.spec or a.spec_opt
            if not spec_arg:
                raise PbzError("BAD_REQUEST", "spec required")
            spec = _spec(spec_arg, ws) or {}
            if a.validate_only:
                validation = checks.validate_spec(spec)
                out = {"verb": "check validate", **validation, "spec_valid": validation["valid"]}
            else:
                out = checks.run_checks(ws, project, spec)
        elif a.cmd == "probe":
            out = checks.probe(ws, project, a.table, a.columns)
        elif a.cmd == "snapshot":
            # Omitted compare spec may reuse the saved spec. An explicit empty
            # object is invalid and must not fall through to that saved spec.
            if a.spec is None:
                spec = None
            else:
                spec = _spec(a.spec, ws)
            if not spec and (a.spec is not None or a.snapshot_cmd == "save"):
                raise PbzError("BAD_REQUEST", "--spec required")
            out = checks.snapshot(ws, project, a.snapshot_cmd, a.name, spec)
        elif a.cmd == "smoke":
            out = smoke.run(ws, project, a.page)
        elif a.cmd == "handoff":
            out = handoff.build(ws, project, a.all)
        elif a.cmd == "zip":
            from pbz import zipdash
            out = zipdash.run(ws, project, a.target, a.out, a.force)
        elif a.cmd == "review":
            from pbz import evidence
            if a.migrate_legacy_evidence and a.accept:
                raise PbzError("BAD_REQUEST", "--migrate-legacy-evidence and --accept are separate steps: "
                               "migrate, read the packet, then accept")
            if a.refresh_bound and (a.accept or a.migrate_legacy_evidence):
                raise PbzError("BAD_REQUEST", "--refresh-bound is a separate step from --accept and "
                               "--migrate-legacy-evidence: refresh, read the packet, then accept")
            if a.migrate_legacy_evidence and not _is_human():
                raise PbzError("HUMAN_ONLY", "legacy evidence migration is the human's: run "
                               "`pbz review --migrate-legacy-evidence` yourself in a terminal")
            digest = None
            if a.interactions_spec:
                from pbz import interactiontest
                loaded = _spec(a.interactions_spec, ws)
                digest = interactiontest._spec_digest(loaded)
            migration = evidence.migrate_legacy(ws) if a.migrate_legacy_evidence else None
            # The migration covers the whole workspace ledger, not only the
            # selected project; metadata reaches JSON and packet alike.
            mig = {**migration, "scope": "workspace"} if migration else None
            review_kwargs = {"legacy_migration": mig}
            if digest is not None:
                review_kwargs["current_spec_digest"] = digest
            if a.refresh_bound:
                review_kwargs["bound_refresh"] = evidence.refresh_bound(ws, project)
            out = _call_with_unsafe(evidence.review, ws, project, a.accept, unsafe=unsafe, **review_kwargs)
        elif a.cmd == "memscrub":
            out = memscrub.run(ws, project, a.dir, apply=a.apply, show=a.show, human=_is_human())
        elif a.cmd == "unused":
            from pbz import unused
            if a.what_if:
                if a.remove or a.restore or a.verify_engine:
                    raise PbzError("BAD_REQUEST", "--what-if does not run with remove, restore or verify-engine")
                out = unused.what_if(ws, project)
            elif sum((bool(a.remove), a.restore is not None, bool(a.verify_engine))) > 1:
                raise PbzError("BAD_REQUEST", "use only one of --remove, --restore, --verify-engine")
            elif a.restore:
                out = unused.restore(ws, project, a.restore)
            elif a.remove:
                out = unused.remove(ws, project, a.report, m_step=a.m_step, cascade=a.cascade, only=a.only,
                                    dry_run=a.dry_run)
            elif a.verify_engine:
                from pbz import engdeps
                out = engdeps.verify(ws, project, a.report)
            else:
                out = unused.report(ws, project, a.report, include_all=a.all, impact=a.impact, kinds=a.kinds)
        elif a.cmd == "lineage":
            from pbz import sourceline, unused
            selected = [name for name, on in (
                ("--from-source", bool(a.from_source)),
                ("--native-sql", bool(a.native_sql)),
                ("--format openlineage", a.format == "openlineage"),
            ) if on]
            if len(selected) > 1:
                raise PbzError("BAD_REQUEST", "use only one of --from-source, --native-sql, --format openlineage")
            if a.format == "openlineage":
                if not a.out:
                    raise PbzError("BAD_REQUEST", "--format requires --out")
                out = sourceline.openlineage(ws, project, _local_workspace_file(ws, a.out, "lineage output"))
            elif a.from_source:
                if a.target:
                    raise PbzError("BAD_REQUEST", "--from-source does not take a target")
                table, column = a.from_source
                out = sourceline.from_source(ws, project, table, column)
            elif a.native_sql:
                if a.target:
                    raise PbzError("BAD_REQUEST", "--native-sql does not take a target")
                out = sourceline.native_sql(ws, project)
            else:
                if not a.target:
                    raise PbzError("BAD_REQUEST", "lineage needs a target, --from-source, or --native-sql")
                out = unused.lineage(ws, project, a.target, "up" if a.up else "down", a.depth, a.report)
            if a.format == "json":
                if not a.out:
                    raise PbzError("BAD_REQUEST", "--format requires --out")
                out = _write_lineage_json(ws, out, a.out)
        elif a.cmd == "impact":
            from pbz import sourceline
            if bool(a.drop_source_column) == bool(a.rename_source_column):
                raise PbzError("BAD_REQUEST", "pass --drop-source-column or --rename-source-column")
            if a.drop_source_column:
                if a.to:
                    raise PbzError("BAD_REQUEST", "--to is for --rename-source-column")
                out = sourceline.impact(ws, project, a.drop_source_column, "drop")
            else:
                if not a.to:
                    raise PbzError("BAD_REQUEST", "--rename-source-column needs --to")
                out = sourceline.impact(ws, project, a.rename_source_column, "rename", a.to)
        elif a.cmd == "suggest":
            from pbz import suggest
            out = suggest.run(ws, project, a.report)
        elif a.cmd == "bpa" and a.fix:
            if a.import_rules or a.fail_on or a.since or a.ci or a.format or a.out or a.save_baseline:
                raise PbzError("BAD_REQUEST", "--fix does not take report gates or --import-rules")
            from pbz import fix
            out = fix.run(ws, project, a.fix, dry_run=a.dry_run)
        elif a.cmd == "bpa":
            from pbz import bpa
            out = bpa.run(ws, project, a.scope, rules_path=a.rules, opinion=a.opinion, labels=a.labels,
                          extra_reports=a.report, import_rules=a.import_rules)
            out = _attach_ci(ws, out, out.get("findings") or [], a)
        elif a.cmd == "similar":
            from pbz import similar
            if a.models:
                out = similar.models(ws, a.models, against=a.against or None)
            elif a.against:
                raise PbzError("BAD_REQUEST", "--against is used with --models")
            else:
                out = similar.run(ws, project, a.threshold, a.max)
        elif a.cmd == "audit":
            from pbz import audit
            if a.action == "waive":
                if not a.id:
                    raise PbzError("BAD_REQUEST", "pbz audit waive <id> --reason ...")
                out = audit.waive(ws, project, a.id, a.reason, a.expires, remove=a.remove,
                                  by="human" if _is_human() else "agent")
            elif a.action == "memory":
                try:
                    from pbz import memory
                except ImportError:
                    raise PbzError("UNSUPPORTED", "memory attribution is not installed") from None
                out = memory.run(ws, project, predicates=not a.no_predicates)
            else:
                out = audit.run(ws, project, rules=a.rule, category=a.category, min_severity=a.min_severity,
                                since=a.since, save_baseline=a.save_baseline, fail_on=a.fail_on,
                                coverage=a.coverage, max_findings=a.max)
        elif a.cmd == "consolidate":
            from pbz import consolidate
            if a.action == "merge":
                if not a.target or not a.into:
                    raise PbzError("BAD_REQUEST", "pbz consolidate merge \"[Duplicate]\" --into \"[Keep]\"")
                out = consolidate.merge(ws, project, a.target, a.into, keep_alias=True if a.keep_alias else None,
                                        force=a.force, dry_run=a.dry_run)
            elif a.action == "families":
                out = consolidate.families_report(ws, project)
            else:
                out = consolidate.calc_group(ws, project, family=a.family or a.target, measures=a.measure, name=a.name,
                                             column=a.column, precedence=a.precedence, dry_run=a.dry_run)
        elif a.cmd == "changes":
            from pbz import changes
            if a.against:
                if a.list or a.from_ != "last" or a.to != "mirror":
                    raise PbzError("BAD_REQUEST", "--against is not combined with --from, --to or --list")
                out = _call_with_unsafe(changes.compare_against, ws, project, a.against, unsafe=unsafe)
            else:
                out = changes.list_snapshots(ws, project) if a.list else _call_with_unsafe(
                    changes.run, ws, project, a.from_, a.to, unsafe=unsafe,
                )
        elif a.cmd == "docs":
            from pbz import docs
            out = docs.run(ws, project, a.format, a.dax)
        elif a.cmd == "m-lineage":
            from pbz import mlineage
            out = mlineage.run(ws, project, a.table)
        elif a.cmd == "new":
            from pbz import scaffold
            out = scaffold.run(ws, project, a)
        elif a.cmd == "add":
            from pbz import author
            if a.kind == "page":
                out = author.add_page(ws, project, a.name, a.width, a.height, a.hidden, a.after, a.tooltip,
                                      a.drillthrough or None)
            else:
                if not a.page:
                    raise PbzError("BAD_REQUEST", "--page is required for a visual")
                out = author.add_visual(ws, project, a.name, a.page, a.field, a.pos, a.title, a.text, a.image, a.fit,
                                        a.alt)
        elif a.cmd == "link":
            from pbz import author
            out = author.link(ws, project, a.page, a.visual, a.to_page, a.back, a.bookmark, a.drillthrough, a.url,
                              a.tooltip, a.clear)
        elif a.cmd == "filter":
            from pbz import filters
            if a.action == "list":
                out = filters.list_(ws, project, a.page, a.visual, a.report)
            elif not a.target:
                raise PbzError("BAD_REQUEST", f"filter {a.action} needs a field or filter name")
            elif a.action == "remove":
                out = filters.remove(ws, project, a.target, a.page, a.visual, a.report, dry_run=a.dry_run)
            else:
                out = filters.add(ws, project, a.target, a.page, a.visual, a.report, a.values_in, a.values_out,
                                  a.where or None, a.top, a.by, a.bottom, dry_run=a.dry_run)
        elif a.cmd == "interaction":
            from pbz import filters
            if a.show:
                out = filters.interaction_show(ws, project, a.page, a.source)
            elif not (a.source and a.target and a.mode):
                raise PbzError("BAD_REQUEST", "give source, target, and mode, or pass --show")
            else:
                out = filters.interaction(ws, project, a.page, a.source, a.target, a.mode, dry_run=a.dry_run)
        elif a.cmd == "copy":
            from pbz import components
            if a.kind == "page":
                if not a.as_:
                    raise PbzError("BAD_REQUEST", "copy page needs --as <name>")
                out = components.copy_page(ws, project, a.page, a.as_, a.after, a.independent_slicers)
            else:
                if not a.visual:
                    raise PbzError("BAD_REQUEST", "copy visual <page> <visual>")
                out = components.copy_visual(ws, project, a.page, a.visual, a.to_page, a.pos)
        elif a.cmd == "a11y":
            from pbz import a11y
            if a.fix_tab_order:
                if not a.page:
                    raise PbzError("BAD_REQUEST", "--fix-tab-order needs --page")
                out = a11y.fix_tab_order(ws, project, a.page)
            else:
                out = a11y.audit(ws, project, a.page, a.min_font)
        elif a.cmd == "mobile":
            from pbz import a11y
            out = a11y.mobile(ws, project, a.page, a.visual, a.pos, a.remove)
        elif a.cmd == "hierarchy":
            from pbz import modeling
            if a.action == "add":
                out = modeling.hierarchy_add(ws, project, a.table, a.name, a.level, a.names)
            elif a.action == "levels":
                out = modeling.hierarchy_levels(ws, project, a.table, a.name, a.level, a.names)
            else:
                out = modeling.hierarchy_remove(ws, project, a.table, a.name, a.force)
        elif a.cmd == "format-expr":
            from pbz import modeling
            if not a.remove and not a.dax:
                raise PbzError("BAD_REQUEST", "format-expr <[Measure]> \"<DAX>\" or --remove")
            out = modeling.format_expression(ws, project, a.measure, None if a.remove else a.dax, a.upgrade_compat)
        elif a.cmd == "function":
            from pbz import modeling
            if a.action == "list":
                out = modeling.function_list(ws, project)
            elif a.action == "import":
                if not a.name:
                    raise PbzError("BAD_REQUEST", "function import <path>")
                out = modeling.function_import(ws, project, _local_workspace_file(ws, a.name, "function file"))
            elif not a.name:
                raise PbzError("BAD_REQUEST", f"function {a.action} needs a name")
            elif a.action == "add":
                if not (a.params is not None and a.body):
                    raise PbzError("BAD_REQUEST", "function add <name> --params \"(x : NUMERIC)\" --body \"x * 2\"")
                out = modeling.function_add(ws, project, a.name, a.params, a.body, a.upgrade_compat)
            elif a.action == "update":
                out = modeling.function_update(ws, project, a.name, a.params, a.body)
            elif a.action == "rename":
                if not a.to:
                    raise PbzError("BAD_REQUEST", "function rename <name> --to <new>")
                out = modeling.function_rename(ws, project, a.name, a.to)
            else:
                out = modeling.function_remove(ws, project, a.name, a.force)
        elif a.cmd == "recipe":
            from pbz import recipes
            params = {}
            for i, param in enumerate(a.param, 1):
                name, separator, value = param.partition("=")
                if not separator:
                    raise PbzError("BAD_REQUEST", f"recipe --param #{i} must be name=value")
                if not name.strip():
                    raise PbzError("BAD_REQUEST", f"recipe --param #{i} has an empty name")
                if name in params:
                    raise PbzError("BAD_REQUEST", f"recipe --param #{i} duplicates parameter {name!r}")
                params[name] = value
            if a.action == "check":
                r = recipes.load(a.spec, root=ws.root)
                out = {"verb": "recipe", "action": "check", "recipe": r.get("recipe", "unnamed"),
                       "steps": [s["verb"] for s in r["steps"]], "result": "VALID"}
            else:
                child_cap = _UnsafeCapability(unsafe_source) if unsafe else None
                out = (
                    recipes.run(ws, project, a.spec, params, dry_run=a.dry_run)
                    if child_cap is None
                    else recipes.run(ws, project, a.spec, params, dry_run=a.dry_run, unsafe_cap=child_cap)
                )
        elif a.cmd in ("set", "get"):
            from pbz import props
            assigns = [x for x in a.items if "=" in x and x.split("=", 1)[0].strip() in props.PROPS]
            rest = [x for x in a.items if x not in assigns]
            if len(rest) > 1:
                raise PbzError("BAD_REQUEST", "one object at a time (or select with --kind / --table / --match / --folder)")
            target = rest[0] if rest else None
            if a.cmd == "get":
                out = props.get(ws, project, target, a.kind, a.table, a.match, a.folder)
            else:
                out = props.run(ws, project, target, assigns, a.unset, a.kind, a.table, a.match, a.folder, a.dry_run)
        elif a.cmd == "bookmark":
            from pbz import bookmarks
            if a.action == "list":
                out = bookmarks.list_(ws, project)
            elif not a.name:
                raise PbzError("BAD_REQUEST", f"bookmark {a.action} needs a name")
            elif a.action == "remove":
                out = bookmarks.remove(ws, project, a.name)
            else:
                if not a.page:
                    raise PbzError("BAD_REQUEST", "bookmark add needs --page")
                out = bookmarks.add(ws, project, a.name, a.page, a.hide, a.show, a.only)
        elif a.cmd == "style" and a.canvas:
            from pbz import style
            if a.visual or a.vtype or a.series or a.state or a.list:
                raise PbzError("BAD_REQUEST", "--canvas formats pages: give a page (or --all), no visual or --type")
            out = style.run_canvas(ws, project, a.page, a.sets, a.unsets, a.all, a.show)
        elif a.cmd == "image":
            from pbz import images
            if a.action != "list" and not a.target:
                raise PbzError("BAD_REQUEST", f"image {a.action} needs a target")
            if a.action == "add":
                out = images.add(ws, project, a.target, a.name)
            elif a.action == "list":
                out = images.list_(ws, project)
            else:
                out = images.remove(ws, project, a.target)
        elif a.cmd == "edit":
            from pbz import pathedit
            out = pathedit.run(ws, project, a.page, a.visual, path=a.path, value=a.value, show=a.show)
        elif a.cmd == "style":
            from pbz import style
            if a.list:
                if not a.vtype:
                    raise PbzError("BAD_REQUEST", "--list needs --type <visual type>")
                out = style.list_(ws, project, a.vtype, a.object)
            else:
                out = style.run(ws, project, a.page, a.visual, a.sets, a.unsets, a.vtype, a.all, a.state, a.series,
                                a.show)
        elif a.cmd == "visual":
            from pbz import visuals
            if a.action != "list" and not a.target:
                raise PbzError("BAD_REQUEST", f"visual {a.action} needs a target")
            if a.action == "list":
                out = visuals.list_visuals(ws, project)
            elif a.action == "roles":
                out = visuals.roles(ws, project, a.target)
            elif a.action == "import":
                out = visuals.import_pbiviz(ws, project, a.target, a.as_ or "contract", a.replace)
            else:
                out = visuals.register(ws, project, a.target, a.as_ or "public", a.role)
        elif a.cmd == "consumers":
            from pbz import consumers
            if a.action == "list":
                out = consumers.list_(ws, project)
            elif a.action == "scan":
                out = consumers.scan(ws, project)
            elif a.action == "show":
                if not a.target:
                    raise PbzError("BAD_REQUEST", "consumers show <id>")
                out = consumers.show(ws, project, a.target)
            elif a.action == "discover":
                if not a.target:
                    raise PbzError("BAD_REQUEST", "consumers discover <folder>")
                out = consumers.discover(ws, project, a.target, a.register, a.model_name or None, a.depth)
            else:
                out = consumers.add(ws, project, a.target, a.kind, a.label, a.object, a.model_name)
        elif a.cmd == "relationship":
            from pbz import relate
            if a.action == "paths":
                if not a.from_col or not a.to_col:
                    raise PbzError("BAD_REQUEST", "relationship paths <left> <right>")
                out = relate.paths(ws, project, a.from_col, a.to_col)
            elif not a.from_col or not a.to_col:
                raise PbzError("BAD_REQUEST", "relationship add, remove and set need both columns")
            elif a.action == "add":
                out = relate.add(ws, project, a.from_col, a.to_col, inactive=a.inactive, both=a.both,
                                 many_to_many=a.many_to_many, force=a.force, dry_run=a.dry_run)
            elif a.action == "remove":
                out = relate.remove(ws, project, a.from_col, a.to_col, dry_run=a.dry_run)
            else:
                out = relate.set_(ws, project, a.from_col, a.to_col,
                                  active=True if a.active else (False if a.inactive else None),
                                  both=True if a.both else (False if a.single else None), dry_run=a.dry_run)
        elif a.cmd == "move":
            from pbz import move
            out = move.move_measure(ws, project, a.name, a.to)
        elif a.cmd in ("culture", "translate", "perspective", "role"):
            from pbz import governance as gv
            if a.cmd == "culture":
                if a.action != "list" and not a.code:
                    raise PbzError("BAD_REQUEST", "culture code required")
                out = {"add": gv.culture_add, "remove": gv.culture_remove, "missing": gv.culture_missing}[a.action](
                    ws, project, a.code) if a.action != "list" else gv.culture_list(ws, project, a.code)
            elif a.cmd == "translate":
                if a.export or a.import_path:
                    if a.export and a.import_path:
                        raise PbzError("BAD_REQUEST", "use --export or --import")
                    if a.code or a.target or a.caption or a.description or a.folder:
                        raise PbzError("BAD_REQUEST", "--export and --import take only a file")
                    path = _local_workspace_file(ws, a.export or a.import_path, "translations file")
                    out = gv.translation_export(ws, project, path) if a.export else gv.translation_import(
                        ws, project, path)
                else:
                    if not a.code or not a.target:
                        raise PbzError("BAD_REQUEST", "translate <culture> <target>")
                    out = gv.translate(ws, project, a.code, a.target, a.caption, a.description, a.folder)
            elif a.cmd == "perspective":
                if a.action == "add":
                    out = gv.perspective_add(ws, project, a.name)
                elif a.action == "remove":
                    out = gv.perspective_remove(ws, project, a.name)
                else:
                    out = gv.perspective_edit(ws, project, a.name, a.targets, a.action == "include")
            else:
                if a.action == "add":
                    out = gv.role_add(ws, project, a.name, a.permission)
                elif a.action == "remove":
                    out = gv.role_remove(ws, project, a.name)
                elif a.action == "filter":
                    if len(a.args) != 2:
                        raise PbzError("BAD_REQUEST", "role filter <name> <table> \"<DAX>\"")
                    out = gv.role_filter(ws, project, a.name, a.args[0], a.args[1])
                elif a.action == "unfilter":
                    if len(a.args) != 1:
                        raise PbzError("BAD_REQUEST", "role unfilter <name> <table>")
                    out = gv.role_filter(ws, project, a.name, a.args[0], None)
                elif a.action == "ols":
                    if len(a.args) != 2:
                        raise PbzError("BAD_REQUEST", "role ols <name> <Table or 'T'[C]> none|read|default")
                    from pbz import modeling
                    out = modeling.role_ols(ws, project, a.name, a.args[0], a.args[1])
                else:
                    if len(a.args) != 1:
                        raise PbzError("BAD_REQUEST", "role member-add|member-remove <name> <member>")
                    out = gv.role_member(ws, project, a.name, "add" if a.action == "member-add" else "remove", a.args[0])
        elif a.cmd == "refresh-policy":
            from pbz import refreshpolicy as rp
            if a.action == "show":
                out = rp.show(ws, project, a.table)
            elif not a.table:
                raise PbzError("BAD_REQUEST", "table required")
            elif a.action == "remove":
                out = rp.remove_policy(ws, project, a.table)
            else:
                if not (a.date and a.store and a.refresh):
                    raise PbzError("BAD_REQUEST", "set needs --date, --store and --refresh")
                out = rp.set_policy(ws, project, a.table, a.date, a.store, a.store_unit, a.refresh, a.refresh_unit,
                                    a.detect, a.complete, a.hybrid)
        elif a.cmd == "synth":
            from pbz import synth
            out = synth.run(ws, project, a)
        elif a.cmd == "synth-test":
            from pbz import synthtest
            if a.action != "list" and not a.name:
                raise PbzError("BAD_REQUEST", f"synth test {a.action} needs a name")
            if a.action == "save":
                out = synthtest.save(ws, project, a.name, a.spec, a.measure or None, a.by or None, a.replace)
            elif a.action == "run":
                out = synthtest.run(ws, project, a.name, a.tol)
            elif a.action == "list":
                out = synthtest.list_(ws)
            else:
                out = synthtest.remove(ws, a.name)
        elif a.cmd == "format":
            from pbz import daxfmt
            out = daxfmt.run(ws, project, apply=a.apply, target=a.target)
        elif a.cmd == "repair":
            from pbz import repair
            out = repair.run(ws, project, dry_run=a.dry_run, fields=a.fields, lineage=a.lineage)
        elif a.cmd == "layout":
            from pbz import layout
            out = layout.run(ws, project, a.page, show_map=not a.no_map)
        elif a.cmd == "find":
            from pbz import findreplace
            out = findreplace.find(ws, project, a.pattern, a.kind)
        elif a.cmd == "replace":
            from pbz import findreplace
            out = findreplace.replace(ws, project, a.pattern, a.repl, a.kind, apply=a.apply)
        elif a.cmd == "rewrite":
            from pbz import rewrite
            out = rewrite.run(ws, project, a.action, a.target, accept_semantic=a.accept_semantic,
                              strict=a.strict, format_string=a.format, description=a.description)
        elif a.cmd == "expand":
            from pbz import expand
            out = expand.run(ws, project, a.target)
        elif a.cmd == "calendar":
            from pbz import calendars
            out = calendars.add_calendar(ws, project, a.table, a.name, a.column, a.unit)
        elif a.cmd == "kpi":
            from pbz import calendars
            out = calendars.set_kpi(ws, project, a.measure, a.target, a.status, a.trend)
        elif a.cmd == "script":
            from pbz import scripts
            path = _workspace_path(ws, a.path)
            out = scripts.export(ws, project, path) if a.action == "export" else scripts.apply(ws, project, path)
        elif a.cmd == "watch":
            from pbz import watch
            out = watch.run(ws, project, once=a.once, seconds=getattr(a, "seconds", 5),
                            rescan=getattr(a, "rescan", False), max_passes=getattr(a, "history", 50))
        elif a.cmd == "perf":
            from pbz import perf
            out = perf.run(ws, project, a.dax, runs=a.runs, baseline=a.baseline, action=a.action)
        elif a.cmd == "perf-import":
            from pbz import pa
            out = pa.load(ws, project, a.file, replay=a.replay, human=_is_human())
        elif a.cmd == "admin":
            out = admin(ws, a)
        else:
            raise PbzError("BAD_REQUEST", a.cmd)
    except PbzError as e:
        return _emit_envelope({"ok": False, "error": e.code, "detail": e.detail},
                              mark_unsafe=unsafe, source=unsafe_source)
    except (OSError, ValueError, UnicodeError):
        # Paths, values and DPAPI internals must never leak through a Python traceback.
        return _emit_envelope({"ok": False, "error": "LOCAL_STATE_UNAVAILABLE"},
                              mark_unsafe=unsafe, source=unsafe_source)
    except Exception:
        # Unexpected failures can quote document values. Keep diagnostics private.
        import traceback
        import uuid
        log_id = uuid.uuid4().hex
        try:
            dpapi.write_protected(os.path.join(ws.private, "diagnostics", log_id + ".bin"),
                                 traceback.format_exc().encode("utf-8"))
        except Exception:
            log_id = None
        error = {"ok": False, "error": "INTERNAL_ERROR"}
        if log_id:
            error["log_id"] = log_id
        return _emit_envelope(error, mark_unsafe=unsafe, source=unsafe_source)
    if project is not None and not suppress_evidence:  # revision-bound evidence for `pbz review`
        from pbz import evidence
        try:
            evidence.record(ws, project, a.cmd, getattr(a, "action", None), out)
        except (OSError, ValueError, TypeError, AttributeError, PbzError):
            if isinstance(out, dict):
                out["evidence_status"] = "NOT_RECORDED"
    return _emit_envelope(out, diagnostic=getattr(a, "diagnostic", False),
                          mark_unsafe=unsafe, source=unsafe_source)


def _admin_log_lines(path, value) -> list[str]:
    import base64
    from collections import deque

    try:
        if value is not None and type(value) not in (str, int):
            raise ValueError()
        n = 20 if value in (None, "") else int(value)
        if n <= 0:
            raise ValueError()
    except ValueError:
        raise PbzError("BAD_REQUEST", "log line count must be a positive integer") from None
    lines = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in deque(f, maxlen=min(n, sys.maxsize)):
                lid, _, blob = line.rstrip("\n").partition("\t")
                lines.append(f"{lid}\t{dpapi.unprotect(base64.b64decode(blob)).decode('utf-8', 'replace')}")
    except OSError:
        pass
    return lines


def admin(ws, a) -> dict:
    if not _is_human():
        raise PbzError("HUMAN_ONLY", "run `pbz admin` yourself in a terminal")
    if a.action == "policy-repair-unsafe":
        if getattr(a, "value", None) is not None:
            raise PbzError("BAD_REQUEST", "policy-repair-unsafe takes no value")
        return policy.repair_unsafe(ws)
    pol = policy.load(ws)
    if a.action == "budget-reset":
        p = os.path.join(ws.private, "state.json")
        if os.path.exists(p):
            os.remove(p)
        return {"verb": "admin", "budget": "reset"}
    if a.action == "consumer-remove":
        if not a.value:
            raise PbzError("BAD_REQUEST", "consumer id required")
        from pbz import consumers
        return consumers.remove(ws, a.value)
    if a.action == "allow" and a.value:
        pol["allow"] = sorted(set(pol.get("allow", [])) | {a.value})
    elif a.action == "category" and a.value:
        pol["category_columns"] = sorted(set(pol.get("category_columns", [])) | {a.value})
    elif a.action == "synthetic" and a.value in ("on", "off"):
        pol["synthetic"] = a.value == "on"
    elif a.action == "log":
        path = os.path.join(ws.private, "logs", "engine.log")
        from .common import _reparse_link
        if _reparse_link(os.path.dirname(path)) or _reparse_link(path):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
        lines = _admin_log_lines(path, a.value)
        print("\n".join(lines) or "(empty)")
        return {"verb": "admin", "log": len(lines)}
    else:
        raise PbzError("BAD_REQUEST", "missing value")
    policy.save(ws, pol)
    return {"verb": "admin", "policy": "updated", "action": a.action}


if __name__ == "__main__":
    sys.exit(main())
