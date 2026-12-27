"""Shared synthetic fixtures for offline suites (not a registered suite).

Imported by suites that need the same Mini project fixture; keeping it here
avoids one suite borrowing another suite's private TestCase helpers.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SKILL not in sys.path:
    sys.path.insert(0, SKILL)

from pbz import common  # noqa: E402

MINI_SALES = "table Sales\n\n\tmeasure Keep = 1\n\n\tmeasure Mid = [Leaf]\n\n\tmeasure Leaf = 1\n\n"
MINI_ORPHAN = "table Orphan\n\n\tmeasure Gone = 1\n\n"
MINI_MODEL = "model Model\n\tculture: en-US\n\nref table Sales\nref table Orphan\n"
MINI_DATABASE = "database\n\tcompatibilityLevel: 1400\n"
MINI_VISUAL = {"visual": {"visualType": "card", "query": {"queryState": {"Values": {"projections": [
    {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "Sales"}}, "Property": "Keep"}}}
]}}}}}


def write_fixture_file(path: str, data: str | bytes, *, bom: bool = False, newline: str = "\n") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(data, bytes):
        with open(path, "wb") as f:
            f.write(data)
        return
    raw = data.encode("utf-8")
    if bom:
        raw = b"\xef\xbb\xbf" + raw
    if newline != "\n":
        raw = raw.replace(b"\n", newline.encode("ascii"))
    with open(path, "wb") as f:
        f.write(raw)


def mini_project(testcase, *, broken=False, bom=False):
    """Build the synthetic Mini project in a testcase-owned temp directory."""
    tmp = tempfile.TemporaryDirectory()
    testcase.addCleanup(tmp.cleanup)
    root = tmp.name
    ws = common.Workspace(root)
    ws.private = os.path.join(root, "private")
    os.makedirs(ws.private)
    write_fixture_file(os.path.join(root, "Mini.pbip"), "{}")
    project = common.Project(ws, "Mini")
    mdef = os.path.join(project.mirror_model, "definition")
    sales = MINI_SALES.replace("\n", "\r\n") if bom else MINI_SALES
    write_fixture_file(os.path.join(mdef, "tables", "Sales.tmdl"), sales, bom=bom)
    write_fixture_file(os.path.join(mdef, "tables", "Orphan.tmdl"), MINI_ORPHAN)
    write_fixture_file(os.path.join(mdef, "model.tmdl"), MINI_MODEL)
    write_fixture_file(os.path.join(mdef, "database.tmdl"), MINI_DATABASE)
    report = project.mirror_report
    write_fixture_file(os.path.join(report, "definition.pbir"),
                       json.dumps({"datasetReference": {"byPath": {"path": "../Mini.SemanticModel"}}}))
    page = os.path.join(report, "definition", "pages", "p1")
    write_fixture_file(os.path.join(page, "page.json"), json.dumps({"name": "p1", "displayName": "Synthetic"}))
    write_fixture_file(os.path.join(page, "visuals", "v1", "visual.json"),
                       "{" if broken else json.dumps(MINI_VISUAL))
    return ws, project


def mini_sales_path(ws, project) -> str:
    return os.path.join(project.mirror_model, "definition", "tables", "Sales.tmdl")


def file_map(root: str) -> dict[str, bytes]:
    """Relative path to bytes for every file under root."""
    out = {}
    for cur, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as handle:
                out[os.path.relpath(path, root)] = handle.read()
    return out
