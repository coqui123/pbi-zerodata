"""Author a calendar or a KPI in the mirror, then read the block back with the TMDL parser.

Offline tests stop at the parser. `tmdl-validate` remains available when Desktop is open;
this module does not require it.
"""
from __future__ import annotations

import os

from . import lexers, tmdl
from .common import PbzError, commit_bytes, read_definition_text


def _model(project):
    mdef = os.path.join(project.mirror_model, "definition")
    if not os.path.isdir(mdef):
        raise PbzError("NO_MIRROR", "run `pbz pull` first")
    return mdef, tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))


def _insert(path: str, doc, node, block: str, root: str, bom: bytes, expected: bytes) -> bytes:
    _s, end = tmdl.block_span(doc, node)
    eol = "\r\n" if "\r\n" in doc.text else "\n"
    # The generated block adopts the document line endings. Safe because
    # _one_line forbids CR/LF in every interpolated name and expression.
    block = block.replace("\r\n", "\n").replace("\n", eol)
    if end > 0 and doc.text[end - 1] != "\n":
        block = eol + block
    text = doc.text[:end] + block + ("" if block.endswith(eol) else eol) + doc.text[end:]
    commit_bytes([("write", path, text, bom)], root=root, expected={path: expected})
    return bom + text.encode("utf-8")


def _named_calendar(table_node, name: str):
    want = name.lower()
    return next((node for node in table_node.children
                 if node.kind == "calendar" and node.name.lower() == want), None)


def _definition_path(mdef: str, doc) -> str:
    return os.path.join(mdef, *doc.path.split("/"))


def _one_line(*values: str) -> None:
    if any("\n" in value or "\r" in value for value in values):
        raise PbzError("BAD_REQUEST", "names and expressions are a single line")


def add_calendar(ws, project, table: str, name: str, column: str, unit: str = "Day") -> dict:
    units = {"Day", "Month", "Quarter", "Year", "Week"}
    if unit not in units:
        raise PbzError("BAD_REQUEST", "unit must be Day, Month, Quarter, Year or Week")
    _one_line(name, column)
    mdef, model = _model(project)
    found = next((t for t in model.tables.values() if t.name.lower() == table.lower()), None)
    if found is None or found.node is None:
        raise PbzError("NOT_FOUND", "table not found")
    if _named_calendar(found.node, name) is not None:
        raise PbzError("BAD_REQUEST", "calendar already exists")
    col = model.column(found.name, column)
    if col is None:
        raise PbzError("NOT_FOUND", "column not found")
    ind = "\t" * (found.node.indent + 1)
    block = (f"{ind}calendar {lexers.tmdl_name(name)}\n"
             f"{ind}\tcalendarColumnGroup\n"
             f"{ind}\t\tcolumn: {lexers.tmdl_name(col.name)}\n"
             f"{ind}\t\tunit: {unit}\n")
    doc = model.docs[found.node.file]
    path = _definition_path(mdef, doc)
    text, bom = read_definition_text(path)
    previous = bom + text.encode("utf-8")
    if text != doc.text:
        raise PbzError("RECOVERY_REQUIRED", "file changed since it was read")
    written = _insert(path, doc, found.node, block, ws.root, bom, previous)
    node = None
    try:
        again = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
        found_again = next((t for t in again.tables.values() if t.name.lower() == found.name.lower()), None)
        if found_again is not None and found_again.node is not None:
            node = _named_calendar(found_again.node, name)
            if node is not None and not any(
                group.kind == "calendarColumnGroup"
                and group.prop("column") == col.name
                and group.prop("unit") == unit
                for group in node.children
            ):
                node = None
    except Exception:
        node = None
    if node is None:
        try:
            commit_bytes([("write_bytes", path, previous)], root=ws.root, expected={path: written})
        except PbzError as exc:
            raise PbzError("RECOVERY_REQUIRED", "file changed before restore") from exc
        raise PbzError("BAD_REQUEST", "calendar block did not parse")
    return {"verb": "calendar", "action": "add", "table": found.name, "name": node.name, "unit": unit}


def set_kpi(ws, project, measure: str, target: str | None, status: str | None, trend: str | None) -> dict:
    if not any((target, status, trend)):
        raise PbzError("BAD_REQUEST", "pass --target, --status or --trend")
    _one_line(*(value for value in (target, status, trend) if value is not None))
    mdef, model = _model(project)
    name = measure.strip()
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    found = model.measure(name)
    if found is None or found.node is None:
        raise PbzError("NOT_FOUND", "measure not found")
    if any(c.kind == "kpi" for c in (found.node.children or [])):
        raise PbzError("BAD_REQUEST", "kpi already exists")
    ind = "\t" * (found.node.indent + 1)
    lines = [f"{ind}kpi"]
    if target:
        lines.append(f"{ind}\ttargetExpression = {target}")
    if status:
        lines.append(f"{ind}\tstatusExpression = {status}")
    if trend:
        lines.append(f"{ind}\ttrendExpression = {trend}")
    doc = model.docs[found.node.file]
    path = _definition_path(mdef, doc)
    text, bom = read_definition_text(path)
    previous = bom + text.encode("utf-8")
    if text != doc.text:
        raise PbzError("RECOVERY_REQUIRED", "file changed since it was read")
    written = _insert(path, doc, found.node, "\n".join(lines) + "\n", ws.root, bom, previous)
    node = None
    try:
        again = tmdl.load_model(mdef, root=os.path.dirname(project.mirror_model))
        found_again = again.measure(found.name)
        if found_again is not None and found_again.node is not None:
            node = next((child for child in found_again.node.children if child.kind == "kpi"), None)
        if node is not None:
            doc = again.docs[found_again.node.file]
            regions = doc.regions_for(node)
            for prop, value in (("targetExpression", target), ("statusExpression", status),
                                ("trendExpression", trend)):
                if value and not any(
                    region.kind == "dax" and region.prop == prop
                    and doc.text[region.start:region.end].strip() == value.strip()
                    for region in regions
                ):
                    node = None
                    break
    except Exception:
        node = None
    if node is None:
        try:
            commit_bytes([("write_bytes", path, previous)], root=ws.root, expected={path: written})
        except PbzError as exc:
            raise PbzError("RECOVERY_REQUIRED", "file changed before restore") from exc
        raise PbzError("BAD_REQUEST", "kpi block did not parse")
    return {"verb": "kpi", "action": "set", "measure": found.name,
            "set": [p for p, v in (("target", target), ("status", status), ("trend", trend)) if v]}
