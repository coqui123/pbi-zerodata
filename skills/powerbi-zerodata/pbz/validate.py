"""Validation of a staged (real, detokenized) project. Output is retokenized before it is shown."""
from __future__ import annotations

import json
import os
import re
import subprocess
from collections import Counter

from . import daxcatalog, deps, lint, pbir, pbircheck, schemaversions, tmdl, tokens
from .classify import PII_IN_TEXT
from .common import PbzError, TOOLS_BIN, child_env, definition_root, engine_call, open_mirror_file_readonly, read_definition_text, walk_tree
from .tokens import ESC_TOKEN_RE, TOKEN_RE

REPORT_AUTHOR = os.path.join(TOOLS_BIN, "powerbi-report-author.cmd")

# Tuple, not a set: membership must stay safe for unhashable JSON result values.
_RECOGNIZED_SUCCESS = ("succeeded", "succeededWithWarnings")


def retokenizer(tm, extra_prefixes=()):
    pairs = []
    for tok, rec in tm.data.get("tokens", {}).items():
        for v in [rec.get("value")] + list((rec.get("raws") or {}).values()):
            if isinstance(v, (str, int, float)) and str(v).strip():
                pairs.append((str(v), tok))
    pairs.sort(key=lambda p: -len(p[0]))

    def scrub(msg: str) -> str:
        if not isinstance(msg, str):
            return ""
        for pre in extra_prefixes:
            msg = msg.replace(pre, "").replace(pre.replace("\\", "/"), "")
        for v, tok in pairs:
            def replace(part):
                if len(v.strip()) < 3:
                    return re.sub(r"(?<!\w)" + re.escape(v) + r"(?!\w)", lambda _m: tok, part)
                return part.replace(v, tok)
            # Never rewrite digits or labels inside tokens produced by an earlier replacement.
            parts, end = [], 0
            for match in TOKEN_RE.finditer(msg):
                parts.extend((replace(msg[end:match.start()]), match.group(0)))
                end = match.end()
            msg = "".join(parts) + replace(msg[end:])
        msg = PII_IN_TEXT.sub("«pii»", msg)
        return msg[:400]

    return scrub


def _diagnostics(data, inherit=False) -> list[dict]:
    out = []

    def visit(node, inherited=None):
        if isinstance(node, dict):
            if "message" in node and isinstance(node["message"], str):
                if not inherit:
                    out.append(node)
                    return
                item = dict(node)
                if inherited and not item.get("severity") and not item.get("level"):
                    item["severity"] = inherited
                out.append(item)
                return
            sev = node.get("severity")
            sev = sev if isinstance(sev, str) and sev else inherited
            for value in node.values():
                visit(value, sev)
        elif isinstance(node, list):
            for value in node:
                visit(value, inherited)

    visit(data)
    return out


def diagnostic_counts(findings):
    """Full diagnostic identity, including object location, with multiplicities."""
    return Counter(json.dumps(f, sort_keys=True, ensure_ascii=False) for f in findings)


def validator_ran(findings):
    unavailable = {"REPORT_VALIDATOR_MISSING", "REPORT_VALIDATOR_FAILED", "REPORT_VALIDATOR_RESPONSE"}
    return (any(f.get("code") == "REPORT_SCHEMA_PASSED" for f in findings)
            and not any(f.get("code") in unavailable for f in findings))


def validator_attempted(findings):
    unavailable = {"REPORT_VALIDATOR_MISSING", "REPORT_VALIDATOR_FAILED", "REPORT_VALIDATOR_RESPONSE"}
    return bool(findings) and not any(f.get("code") in unavailable for f in findings)


def invalid_control_rejected(findings, page_id):
    # The control removes page.displayName. Require that exact schema failure,
    # rather than treating an unavailable validator or unrelated error as rejection.
    if any(f.get("code") in {"REPORT_VALIDATOR_MISSING", "REPORT_VALIDATOR_FAILED", "REPORT_VALIDATOR_RESPONSE"}
           for f in findings):
        return False
    return any(
        f.get("severity") == "error" and "displayName" in f.get("message", "")
        and f.get("where", "").replace("\\", "/").split("/")[-3:] == ["pages", page_id, "page.json"] for f in findings
    ) and any(
        f.get("severity") == "error" and "required property" in f.get("message", "")
        and "displayName" in f.get("message", "") for f in findings)


def _declared_unpublished_report_schema(rdir: str) -> str | None:
    """Declared report schema version whose inventory row is unpublished.

    Reads definition/report.json with pbir.parse_json, the same parser
    field_refs uses for BAD_JSON, so a malformed document cannot qualify.
    Returns None on any read, decode, parse, shape, or lookup failure.
    """
    try:
        root = pbir.parse_json(read_definition_text(
            os.path.join(rdir, "definition", "report.json"))[0])
    except (OSError, UnicodeError, ValueError, RecursionError, PbzError):
        return None
    if not isinstance(root, pbir.JObj):
        return None
    declared = root.get("$schema")
    if not isinstance(declared, pbir.JStr):
        return None
    match = tokens.PBIR_SCHEMA_RE.fullmatch(declared.value)
    if match is None or match.group(1) != "report":
        return None
    row = schemaversions.row("report", match.group(2))
    if row is None or row.published:
        return None
    return match.group(2)


def _schema_unavailable_finding(rdir: str, error, scrub) -> dict | None:
    """Availability warning for a failed schema attempt, or None.

    Emitted only when the schema attempt reported a structured top-level
    error and the declared report schema version is recorded unpublished
    in the compatibility inventory. This records those two facts; it does
    not diagnose why the attempt failed.
    """
    version = _declared_unpublished_report_schema(rdir)
    if version is None:
        return None
    detail = error if isinstance(error, str) else json.dumps(
        error, sort_keys=True, default=str)
    detail = scrub(detail)
    if len(detail) > 200:
        detail = detail[:200] + "..."
    return {"severity": "warning", "code": "REPORT_SCHEMA_UNAVAILABLE",
            "where": "report",
            "message": f"report schema {version} is recorded as unpublished "
                       f"in the compatibility inventory; the schema validation "
                       f"attempt reported an error and did not establish a "
                       f"schema pass (validator error: {detail})"}


def report_author(stage: str, project, scrub, *, schema_only=False) -> list[dict]:
    rdir = os.path.join(stage, project.name + ".Report")
    if not os.path.isdir(rdir):
        return []
    if not os.path.exists(REPORT_AUTHOR) and not schema_only:
        return [{"severity": "info", "code": "REPORT_VALIDATOR_MISSING", "where": "report", "message": "skipped"}]
    schema_error = None
    attempts = [[REPORT_AUTHOR, "validate", rdir, "--format", "json"]]
    if not schema_only:
        attempts.append([REPORT_AUTHOR, "validate", rdir, "--no-schema", "--format", "json"])
    for args in attempts:
        try:
            p = subprocess.run(args, capture_output=True, timeout=600, env=child_env())
        except (subprocess.SubprocessError, OSError):
            continue
        try:
            data = json.loads(p.stdout.decode("utf-8", errors="replace") or "{}")
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("error") and "--no-schema" not in args:
            schema_error = data["error"]
            continue  # e.g. schema download failed: retry offline
        res = []
        summary = data.get("data", {}) if isinstance(data, dict) else {}
        if not isinstance(summary, dict):
            summary = {}
        raw_diagnostics = _diagnostics(data)
        # Inherit nested severity only on a recognized-success summary with no
        # explicit error diagnostic: an unlabeled child of a warning parent can
        # be a genuine error (hosted vendor control), and the fail-closed error
        # default must be preserved whenever the response is not a clean
        # success. Explicit means severity, then level, truthy and
        # error-prefixed; the unlabeled default never counts.
        explicit_error = any(
            (value := d.get("severity") or d.get("level"))
            and str(value).lower().startswith("err")
            for d in raw_diagnostics)
        inherit = summary.get("result") in _RECOGNIZED_SUCCESS and not explicit_error
        for d in (_diagnostics(data, inherit=True) if inherit else raw_diagnostics):
            sev = str(d.get("severity") or d.get("level") or "error").lower()
            sev = "error" if sev.startswith("err") else ("warning" if sev.startswith("warn") else "info")
            where = d.get("path") or d.get("file") or d.get("location") or "report"
            res.append({"severity": sev, "code": scrub(str(d.get("code") or d.get("rule") or "PBIR")),
                        "where": scrub(str(where)), "message": scrub(d["message"])})
        if summary.get("result") and summary.get("result") not in _RECOGNIZED_SUCCESS and not res:
            res.append({"severity": "error", "code": "PBIR_INVALID", "where": "report",
                        "message": f"{summary.get('errorCount', '?')} error(s)"})
        if p.returncode != 0 and not any(f["severity"] == "error" for f in res):
            res.append({"severity": "error", "code": "REPORT_VALIDATOR_FAILED", "where": "report",
                        "message": "validator returned an unsuccessful exit status"})
        if not any(f["severity"] == "error" for f in res) and summary.get("result") not in _RECOGNIZED_SUCCESS:
            res.append({"severity": "error", "code": "REPORT_VALIDATOR_RESPONSE", "where": "report",
                        "message": "validator did not provide a recognized successful response"})
        if not any(f["severity"] == "error" for f in res):
            res.append({"severity": "info", "code": "REPORT_SCHEMA_NOT_RUN" if "--no-schema" in args else "REPORT_SCHEMA_PASSED",
                        "where": "report", "message": "offline validation only" if "--no-schema" in args else "schema checked"})
        if schema_error is not None:
            warning = _schema_unavailable_finding(rdir, schema_error, scrub)
            if warning is not None:
                return [warning] + res
        return res
    terminal = [{"severity": "error", "code": "REPORT_VALIDATOR_FAILED",
                 "where": "report", "message": "could not run"}]
    if schema_error is not None:
        warning = _schema_unavailable_finding(rdir, schema_error, scrub)
        if warning is not None:
            return [warning] + terminal
    return terminal


def field_refs(stage: str, project, model, scrub) -> list[dict]:
    from .common import open_mirror_file_readonly, PbzError as _Pbz
    out = []
    rdir = os.path.join(stage, project.name + ".Report")
    trust = os.path.abspath(stage)
    ext_measures = set()
    ext = os.path.join(rdir, "definition", "reportExtensions.json")
    if os.path.exists(ext):
        try:
            raw = open_mirror_file_readonly(ext, mirror_root=trust)
            if raw.startswith(b"\xef\xbb\xbf"):
                raw = raw[3:]
            for e in json.loads(raw.decode("utf-8")).get("entities", []):
                for m in e.get("measures", []):
                    ext_measures.add(m.get("name", "").lower())
        except _Pbz:
            raise
        except (OSError, ValueError, UnicodeError):
            pass
    for path in pbir.report_files(rdir):
        rel = os.path.relpath(path, rdir).replace("\\", "/")
        try:
            raw = open_mirror_file_readonly(path, mirror_root=trust)
            if raw.startswith(b"\xef\xbb\xbf"):
                raw = raw[3:]
            root = pbir.parse_json(raw.decode("utf-8"))
        except _Pbz:
            raise
        except (OSError, pbir.JsonError, UnicodeDecodeError):
            out.append({"severity": "error", "code": "BAD_JSON", "where": rel, "message": "not valid JSON"})
            continue
        for ref in pbir.walk_fields(root, model):
            if not ref.table or not ref.name:
                continue
            if ref.kind == "measure":
                if not model.measure(ref.name) and ref.name.lower() not in ext_measures:
                    out.append({"severity": "error", "code": "UNKNOWN_FIELD", "where": rel,
                                "message": scrub(f"measure {ref.table}[{ref.name}] not in model")})
            elif ref.kind == "hierarchy":
                t = model.tables.get(ref.table)
                if not t:
                    out.append({"severity": "error", "code": "UNKNOWN_FIELD", "where": rel,
                                "message": scrub(f"table {ref.table} not in model")})
            elif not model.column(ref.table, ref.name) and not model.measure(ref.name):
                out.append({"severity": "error", "code": "UNKNOWN_FIELD", "where": rel,
                            "message": scrub(f"column {ref.table}[{ref.name}] not in model")})
    return out


def run_stage(ws, project, stage: str, tm) -> list[dict]:
    scrub = retokenizer(tm, extra_prefixes=(stage + os.sep, stage))
    findings: list[dict] = []
    mdef = os.path.join(stage, project.name + ".SemanticModel", "definition")
    if os.path.isdir(mdef):
        res = engine_call("tmdl-validate", {"private_dir": ws.private, "folder": mdef}, timeout=300)
        if res.get("ok"):
            if not res.get("errors") and not res.get("missing_refs"):
                findings.append({"severity": "info", "code": "TOM_PASSED", "where": "model", "message": "TOM validation ran"})
            for e in res.get("errors", []):
                findings.append({"severity": "error", "code": "TMDL_" + str(e.get("class", "OTHER")),
                                 "where": f"{e.get('file', '?')}:{e.get('line', '?')}", "message": scrub(e.get("message", ""))})
            for f in res.get("missing_refs", []):
                findings.append({"severity": "error", "code": "TMDL_MISSING_FILE", "where": f, "message": "ref has no file"})
            for f in res.get("orphan_files", []):
                findings.append({"severity": "warning", "code": "TMDL_ORPHAN_FILE", "where": f, "message": "file not referenced"})
        else:
            findings.append({"severity": "error", "code": "TOM_" + str(res.get("class", "UNAVAILABLE")),
                             "where": "model", "message": "TMDL not checked by TOM"})
        model = tmdl.load_model(mdef, root=stage)
        for f in lint.run(model):
            f["message"] = scrub(f["message"])
            findings.append(f)
        findings += synthetic_marker(model)
    else:
        model = tmdl.Model()
    findings += report_author(stage, project, scrub)
    rdir = os.path.join(stage, project.name + ".Report")
    if os.path.isdir(rdir):
        staged_pkg = lambda n: os.path.isfile(os.path.join(rdir, "CustomVisuals", n, "package.json"))  # noqa: E731
        staged_img = lambda n: os.path.isfile(os.path.join(rdir, "StaticResources", "RegisteredResources", n))  # noqa: E731
        findings += [dict(f, message=scrub(f["message"]))
                     for f in pbircheck.run(rdir, has_package=staged_pkg, has_image=staged_img)]
    findings += field_refs(stage, project, model, scrub)
    for cur, _dirs, files in walk_tree(stage):
        for name in files:
            if name.lower().endswith((".tmdl", ".json", ".pbir", ".pbism")):
                p = os.path.join(cur, name)
                body = open_mirror_file_readonly(p, mirror_root=definition_root(p)).decode("utf-8", "replace")
                if TOKEN_RE.search(body) or ESC_TOKEN_RE.search(body):
                    findings.append({"severity": "error", "code": "UNRESOLVED_TOKEN",
                                     "where": os.path.relpath(p, stage).replace("\\", "/"), "message": "token left"})
    for finding in findings:
        if isinstance(finding.get("code"), str):
            finding["code"] = scrub(finding["code"])
        if isinstance(finding.get("where"), str):
            finding["where"] = scrub(finding["where"])
        if isinstance(finding.get("message"), str):
            finding["message"] = scrub(finding["message"])
    return findings


def synthetic_marker(model) -> list[dict]:
    """The PBZ_SYNTHETIC marker unlocks `pbz synth query`; it must never reach a real model."""
    return [{"severity": "error", "code": "SYNTHETIC_MARKER_IN_REAL_MODEL", "where": doc.path,
             "message": "the PBZ_SYNTHETIC annotation belongs to pbz synth copies only; remove it"}
            for doc in model.docs.values() for node in doc.nodes
            if node.kind == "annotation" and node.name.strip("'").upper() == "PBZ_SYNTHETIC"]


def circular_dependencies(model) -> list[dict]:
    """Measures whose DAX references form a cycle, including a measure that references itself.

    Expressions that fail to parse are skipped. The finding names the measure and does not quote DAX.
    """
    res = deps.Resolver(model)
    graph: dict[str, set[str]] = {}
    labels: dict[str, tuple[str, str]] = {}
    for table in model.tables.values():
        for measure in table.measures.values():
            key = measure.name.lower()
            labels[key] = (measure.table, measure.name)
            try:
                parsed = deps.dax(measure.expression or "", measure.table, res)
            except Exception:
                continue
            graph[key] = {ref.name.lower() for ref in parsed.refs if ref.kind == "measure"}
    cycled: set[str] = set()

    def on_cycle(start: str) -> bool:
        """True when a nonempty path from start reaches start. Self-references count."""
        seen: set[str] = set()
        pending = list(graph.get(start, ()))
        while pending:
            node = pending.pop()
            if node == start:
                return True
            if node in seen or node not in graph:
                continue
            seen.add(node)
            pending.extend(graph[node])
        return False

    for key in graph:
        if on_cycle(key):
            cycled.add(key)
    out = []
    for key in sorted(cycled, key=lambda item: (labels[item][0].lower(), labels[item][1].lower())):
        table, name = labels[key]
        out.append({"severity": "error", "code": "CIRCULAR_DEPENDENCY", "where": f"{table}[{name}]",
                    "message": f"[{name}] is in a circular measure dependency"})
    return out


def run_mirror(ws, project) -> list[dict]:
    """Metadata-only checks on the mirror itself (no engine): lint + field references."""
    mdef = os.path.join(project.mirror_model, "definition")
    model = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model)) if os.path.isdir(mdef) else tmdl.Model()
    ident = lambda s: s  # mirror text is already sanitized
    out = lint.run(model) + synthetic_marker(model)
    out += circular_dependencies(model)
    out += daxcatalog.findings(model)
    out += field_refs(ws.mirror, project, model, ident)
    if os.path.isdir(project.mirror_report):
        from . import images, visuals
        out += pbircheck.run(project.mirror_report, has_package=lambda n: visuals.package_present(ws, project, n),
                             has_image=lambda n: images.present(ws, project, n), masked_input=True)
    return out
