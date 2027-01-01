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


class ParityTemplate:
    """T47-14: build the parity workspace once per class, copy it per test.

    The template tree (workspace root plus private root, after build and pull)
    is never mutated by consuming tests: a baseline tree hash is verified after
    copying, after each consuming test (via cleanup), and before deletion.
    """

    _tmp = None
    _hash = None

    @classmethod
    def _tree_hash(cls, root):
        import hashlib
        digest = hashlib.sha256()
        for dirpath, dirnames, names in os.walk(root):
            dirnames.sort()
            for name in sorted(names):
                path = os.path.join(dirpath, name)
                digest.update(os.path.relpath(path, root).encode("utf-8"))
                with open(path, "rb") as handle:
                    digest.update(handle.read())
        return digest.hexdigest()

    @classmethod
    def ensure(cls):
        if cls._tmp is not None:
            return cls._tmp.name
        import tempfile
        from unittest.mock import patch
        import test_parity
        from pbz import mirror
        tmp = tempfile.TemporaryDirectory(prefix="pbz-parity-template-")
        root = os.path.join(tmp.name, "ws")
        private = os.path.join(tmp.name, "private")
        with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private}):
            test_parity.build(root)
            ws = Workspace(root)
            ws.private = private
            project = ws.project()
            mirror.pull(ws, project)
        cls._tmp = tmp
        cls._hash = cls._tree_hash(tmp.name)
        return tmp.name

    @classmethod
    def verify(cls):
        if cls._tmp is None:
            return
        current = cls._tree_hash(cls._tmp.name)
        if current != cls._hash:
            raise AssertionError("parity template tree was mutated by a consuming test")

    @classmethod
    def reset(cls):
        # Verify integrity at the deletion boundary itself, so every cleanup
        # path checks the template; deletion still happens on failure.
        try:
            cls.verify()
        finally:
            if cls._tmp is not None:
                cls._tmp.cleanup()
            cls._tmp = None
            cls._hash = None

    @classmethod
    def set_up_class(cls, owner):
        cls.ensure()
        owner.addClassCleanup(cls.reset)

    @classmethod
    def instantiate(cls, testcase, prefix="pbz-parity-copy-"):
        import shutil
        import tempfile
        from unittest.mock import patch
        template = cls.ensure()
        tmp = tempfile.TemporaryDirectory(prefix=prefix)
        shutil.copytree(template, tmp.name, dirs_exist_ok=True)
        cls.verify()
        testcase.addCleanup(cls.verify)
        testcase.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "ws")
        private = os.path.join(tmp.name, "private")
        env_patch = patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": private})
        env_patch.start()
        testcase.addCleanup(env_patch.stop)
        ws = Workspace(root)
        ws.private = private
        project = ws.project()
        copied = os.path.abspath(tmp.name)
        for bound in (ws.root, ws.private, project.mirror_model,
                      project.mirror_report, os.environ["PBZ_PRIVATE_ROOT"]):
            if os.path.commonpath([copied, os.path.abspath(bound)]) != copied:
                raise AssertionError(f"fixture path escapes copied tree: {bound}")
        return ws, project, tmp
