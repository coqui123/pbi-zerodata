"""Checklist for the user's real-data visual review. Names only."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat

from . import tmdl, tokens
from .common import (PbzError, _workspace_root, anchor_mirror, commit_bytes, pbz_state_path,
                     preflight_regular, read_checked)
from .describe import field_usage


START = "<!-- pbz:generated:start -->"
END = "<!-- pbz:generated:end -->"


def _page_json_present(path: str, root: str) -> bool:
    """True if present; False only for FileNotFoundError absence after preflight."""
    preflight_regular(path, root=root)
    rel = os.path.relpath(path, root)
    parts = rel.split(os.sep)
    current = root
    for part in parts[:-1]:
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return False
        except OSError:
            raise PbzError("UNSAFE_PATH", "refusing to write through a link") from None
        if not stat.S_ISDIR(info.st_mode):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        raise PbzError("UNSAFE_PATH", "refusing to write through a link") from None
    return True


def _checked_text(path: str, root: str, *, sig: bool) -> str | None:
    """Missing is None. A link or hard link is refused before any content read."""
    preflight_regular(path, root=root)
    if not os.path.lexists(path):
        return None
    try:
        raw = read_checked(path, root=root)
        return raw.decode("utf-8-sig" if sig else "utf-8")
    except PbzError:
        raise
    except (OSError, UnicodeError):
        raise PbzError("REFUSED", "handoff text is unreadable") from None


def _packet_plan(ws, alias: str, text: str, folder: str) -> tuple[str, list]:
    """Plan the immutable packet, a legacy archive and the alias. Nothing is written."""
    anchor_mirror(ws)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:20]
    rel = f"{folder}/{digest}.md"
    packet = os.path.join(ws.mirror, folder, digest + ".md")
    target = os.path.join(ws.mirror, alias)
    current = _checked_text(packet, ws.mirror, sig=False)
    old = _checked_text(target, ws.mirror, sig=True) or ""
    starts, ends = old.count(START), old.count(END)
    if (START in text or END in text
            or ((starts or ends) and not (starts == 1 and ends == 1
                                          and old.index(START) < old.index(END)))):
        # Fail closed before any operation is returned, so nothing is
        # written. Marker text in the generated content would manufacture
        # duplicates inside the managed block; a stray marker in a legacy
        # file no longer migrates under a fresh managed block.
        raise PbzError("REFUSED", "generated-block markers are duplicated or misplaced; "
                                  "remove the duplicate markers and retry")
    ops: list[tuple] = []
    if current is not None and current != text:
        raise PbzError("PACKET_CONFLICT", "immutable packet contents differ")
    if current is None:
        ops.append(("write", packet, text, b""))
    managed = START + "\n" + text.rstrip() + "\n" + END
    if START in old and END in old and old.index(START) < old.index(END):
        prefix, rest = old.split(START, 1)
        _body, suffix = rest.split(END, 1)
        new = prefix + managed + suffix
    elif old:
        # First migration cannot reliably separate handwritten notes from generated text.
        legacy = hashlib.sha256(old.encode("utf-8")).hexdigest()[:20]
        archive = os.path.join(ws.mirror, folder, "legacy-" + legacy + ".md")
        archived = _checked_text(archive, ws.mirror, sig=False)
        if archived is not None and archived != old:
            raise PbzError("PACKET_CONFLICT", "legacy archive contents differ")
        if archived is None:
            ops.append(("write", archive, old, b""))
        new = managed + "\n\n## Preserved previous checklist and notes\n\n" + old
    else:
        new = managed + "\n\n## Reviewer notes\n\n"
    if new != old:
        ops.append(("write", target, new, b""))
    return "pbz-workspace/" + rel, ops


def _commit(ws, ops: list) -> None:
    """State lands under the workspace root; packets and the alias land under the mirror."""
    if not ops:
        return
    anchor_mirror(ws)
    state = pbz_state_path(ws, "handoff.json")
    roots = {}
    state_key = os.path.normcase(os.path.abspath(state))
    for op in ops:
        path = op[1]
        roots[path] = _workspace_root(ws) if os.path.normcase(os.path.abspath(path)) == state_key else ws.mirror
    commit_bytes(ops, roots=roots)


def write_packet(ws, alias: str, text: str, folder: str) -> str:
    """Immutable generated packet plus an alias preserving all text outside its managed block."""
    rel, ops = _packet_plan(ws, alias, text, folder)
    _commit(ws, ops)
    return rel


def _load_state(ws) -> dict:
    """Missing state is empty. A present file that cannot be read or parsed is refused."""
    path = pbz_state_path(ws, "handoff.json")
    if not os.path.lexists(path):
        return {"version": 2, "projects": {}}
    try:
        raw = read_checked(path, root=_workspace_root(ws)).decode("utf-8")
    except PbzError:
        raise
    except (OSError, UnicodeError):
        raise PbzError("REFUSED", "handoff state is unreadable") from None
    try:
        state = json.loads(raw)
    except ValueError:
        raise PbzError("REFUSED", "handoff state is malformed") from None
    projects = state.get("projects", {}) if isinstance(state, dict) else None
    if not isinstance(state, dict) or not isinstance(projects, dict):
        raise PbzError("REFUSED", "handoff state is malformed")
    return {"version": 2, "projects": projects}


def accept_generated(ws, project, mirror_revision: str, real_revision: str) -> bool:
    """Called only after the review command's human-only acceptance check."""
    anchor_mirror(ws)
    path = pbz_state_path(ws, "handoff.json")
    state = _load_state(ws)
    current = state["projects"].get(project.name, {})
    if not isinstance(current, dict):
        return False
    packet = current.get("packet", "")
    match = re.fullmatch(r"pbz-workspace/handoffs/([a-f0-9]{20})\.md", packet) if isinstance(packet, str) else None
    if not match:
        return False
    target = os.path.join(ws.mirror, "handoffs", match.group(1) + ".md")
    try:
        body = _checked_text(target, ws.mirror, sig=False)
    except PbzError:
        raise
    if body is None:
        return False
    real = os.path.realpath(target)
    base = os.path.realpath(os.path.join(ws.mirror, "handoffs")) + os.sep
    if not os.path.normcase(real).startswith(os.path.normcase(base)):
        return False
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:20]
    if digest != match.group(1):
        return False
    if not isinstance(current.get("generated"), str) or not current["generated"]:
        return False
    if current.get("revision") != {"mirror": mirror_revision, "real": real_revision}:
        return False
    current["accepted"] = current["generated"]
    commit_bytes([("write", path, json.dumps(state), b"")], roots={path: _workspace_root(ws)})
    return True


def _page_segment(name: str) -> bool:
    """True when a page id is one path segment. Traversal and drive ids are ignored."""
    if not isinstance(name, str) or not name or name in (".", ".."):
        return False
    if any(c in name for c in "/\\\x00"):
        return False
    return os.path.basename(name) == name


def build(ws, project, include_all: bool = False) -> dict:
    anchor_mirror(ws)
    log = pbz_state_path(ws, "push-log.jsonl")
    state = pbz_state_path(ws, "handoff.json")
    cursor = _load_state(ws)
    current = cursor["projects"].get(project.name, {})
    if not isinstance(current, dict):
        current = {}
    since = current.get("accepted", "")
    if not isinstance(since, str):
        raise PbzError("REFUSED", "handoff state is malformed")
    if include_all:
        since = ""
    entries = []
    if os.path.lexists(log):
        try:
            lines = read_checked(log, root=_workspace_root(ws)).decode("utf-8").splitlines(keepends=True)
        except PbzError:
            raise
        except (OSError, UnicodeError):
            raise PbzError("REFUSED", "push log is unreadable") from None
        from .mirror import valid_unsafe_waivers
        for line in lines:
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except ValueError:
                raise PbzError("REFUSED", "push log is malformed")
            if not isinstance(e, dict):
                raise PbzError("REFUSED", "push log is malformed")
            if "unsafe_waivers" in e and valid_unsafe_waivers(e["unsafe_waivers"]) is None:
                raise PbzError("REFUSED", "push log is malformed")
            if e.get("project") != project.name:
                continue
            objects = e.get("objects", [])
            if (not isinstance(e.get("stamp", ""), str) or not isinstance(objects, list)
                    or not all(isinstance(obj, str) for obj in objects)):
                raise PbzError("REFUSED", "push log is malformed")
            if e.get("stamp", "") > since:
                entries.append(e)
    if not entries:
        out = {"verb": "handoff", "project": project.name, "result": "NOTHING_NEW"}
        packet_path = os.path.join(ws.mirror, "HANDOFF.md")
        preflight_regular(packet_path, root=ws.mirror)
        if os.path.isfile(packet_path):
            out["file"] = "pbz-workspace/HANDOFF.md"
            if isinstance(current.get("packet"), str) and current["packet"]:
                out["packet"] = current["packet"]
        return out
    model = tmdl.load_model(os.path.join(project.mirror_model, "definition"), root=os.path.dirname(project.mirror_model))
    usage = field_usage(project, model)
    by_field = None
    pages: dict[str, set] = {}
    model_items = []
    for e in entries:
        for obj in e.get("objects", []):
            m = re.match(r"^[+~-] (measure|column) (.+)$", obj)
            if m:
                kind, name = m.groups()
                model_items.append(obj)
                if by_field is None:
                    by_field = {}
                    for (k, _table, n), where in usage.items():
                        by_field.setdefault((k, n), []).append(where)
                for where in by_field.get((kind, name), ()):
                    for w in where:
                        page, _, rest = w.partition(" | ")
                        pages.setdefault(page, set()).add(f"{rest or 'page'}: uses {kind} {name}")
                continue
            m = re.search(r"/pages/([^/]+)/(?:visuals/([^/]+)/)?", obj)
            if m:
                pid, vid = m.groups()
                if not _page_segment(pid):
                    continue
                pjson = os.path.join(project.mirror_report, "definition", "pages", pid, "page.json")
                pname = pid
                if _page_json_present(pjson, ws.mirror):
                    try:
                        raw = read_checked(pjson, root=ws.mirror)
                    except PbzError:
                        raise
                    except OSError:
                        raise PbzError("UNSAFE_PATH", "refusing to write through a link") from None
                    try:
                        page_doc = json.loads(raw.decode("utf-8-sig"))
                        if isinstance(page_doc, dict) and isinstance(page_doc.get("displayName"), str):
                            pname = page_doc["displayName"]
                    except (ValueError, UnicodeError):
                        pass
                if vid:
                    item = f"{vid}: layout/format/binding changed"
                    if _page_segment(vid):
                        vpath = os.path.join(project.mirror_report, "definition", "pages", pid,
                                             "visuals", vid, "visual.json")
                        vdoc = None
                        try:
                            if os.path.lexists(vpath):
                                vdoc = json.loads(read_checked(vpath, root=ws.mirror).decode("utf-8-sig"))
                        except PbzError:
                            raise
                        except (OSError, ValueError, UnicodeError):
                            vdoc = None
                        if isinstance(vdoc, dict):
                            vstate, vversion = tokens.visual_schema_state(vdoc.get("$schema"))
                            if tokens.visual_masked(vstate, vdoc.keys()):
                                if vstate == "unsupported":
                                    item = (f"{vid}: layout/format/binding changed (visualContainer schema "
                                            f"{vversion} is not supported by this build, so the mirror cannot "
                                            "show this visual: check it in Desktop)")
                                else:
                                    item = (f"{vid}: layout/format/binding changed (its $schema declaration "
                                            "is missing or unusable, so the mirror cannot show this visual: "
                                            "check it in Desktop)")
                    pages.setdefault(pname, set()).add(item)
                else:
                    pages.setdefault(pname, set()).add("page settings changed")
            elif obj.strip():
                model_items.append(obj)
    lines = [f"# Visual review checklist: {project.name}", "",
             f"Push range: `{min(e['stamp'] for e in entries)}` to `{max(e['stamp'] for e in entries)}`.", ""]
    waived_entries = [e for e in entries if e.get("unsafe_waivers")]
    if waived_entries:
        for we in waived_entries:
            lines.append(f"- Waived push `{we.get('stamp', '')}`: {', '.join(we['unsafe_waivers'])}")
        lines.append("")
    lines += ["Open the real report in Power BI Desktop (refresh if needed) and tick each item.", ""]
    for page in sorted(pages):
        lines.append(f"## {page}")
        for item in sorted(pages[page]):
            lines.append(f"- [ ] {item}: renders, no error icon, values look plausible, filters and slicers respond")
        lines.append("")
    if model_items:
        lines += ["## Model changes (no direct visual)", *[f"- [ ] {x}" for x in sorted(set(model_items))], ""]
    lines += ["Tell the agent what looks wrong in words (blank, doubled, too high, wrong period).",
              "Do not paste numbers or names from the report."]
    text = "\n".join(lines) + "\n"
    packet, ops = _packet_plan(ws, "HANDOFF.md", text, "handoffs")
    from . import evidence
    revision = {"mirror": evidence.mirror_rev(ws, project), "real": evidence.real_rev(ws, project)}
    current.update(generated=max(e["stamp"] for e in entries), packet=packet, revision=revision)
    cursor["projects"][project.name] = current
    ops.append(("write", state, json.dumps(cursor), b""))
    _commit(ws, ops)

    return {"verb": "handoff", "project": project.name, "file": "pbz-workspace/HANDOFF.md",
            "packet": packet, "review_required": True, "checklist": text}
