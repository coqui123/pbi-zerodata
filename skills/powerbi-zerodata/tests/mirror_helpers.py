"""Small isolated workspaces for mirror regression tests."""
import os
from pathlib import Path

from pbz.common import Workspace


def _tiny(root: str) -> None:
    model = os.path.join(root, "Canary.SemanticModel", "definition")
    os.makedirs(os.path.join(model, "tables"))
    open(os.path.join(root, "Canary.pbip"), "w", encoding="utf-8").close()
    with open(os.path.join(root, "Canary.SemanticModel", "definition.pbism"), "w", encoding="utf-8") as handle:
        handle.write("{}\n")
    with open(os.path.join(model, "database.tmdl"), "w", encoding="utf-8") as handle:
        handle.write("database\n\tcompatibilityLevel: 1600\n")
    with open(os.path.join(model, "model.tmdl"), "w", encoding="utf-8") as handle:
        handle.write("model Model\n\tculture: en-US\n\nref table T\n")
    with open(os.path.join(model, "tables", "T.tmdl"), "w", encoding="utf-8") as handle:
        handle.write("table T\n\tmeasure M = 1\n")
    report = os.path.join(root, "Canary.Report", "definition")
    os.makedirs(report)
    with open(os.path.join(root, "Canary.Report", "definition.pbir"), "w", encoding="utf-8") as handle:
        handle.write("{}\n")
    with open(os.path.join(report, "report.json"), "w", encoding="utf-8") as handle:
        handle.write("{}\n")


def make_workspace(directory):
    root = Path(directory, "ws")
    root.mkdir()
    ws = Workspace(str(root))
    ws.private = str(Path(directory, "private"))
    Path(ws.private).mkdir()
    return ws


def make_project(ws):
    _tiny(ws.root)
    return ws.project()
