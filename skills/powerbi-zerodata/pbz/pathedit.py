"""Generic path-based editing of mirror visual.json files (PKG-N-16).

`pbz edit PAGE VISUAL --path a.b.0.c --value JSON` replaces exactly one value in a
mirror visual: the document is parsed with pbz.pbir so the target node carries its
source span, the replacement is spliced into that span, and every byte outside the
span is preserved. The replacement must have the same JSON type as the existing
value (for objects and arrays, the same shape recursively), every number on both
sides must be an ASCII spelling with a finite float value, and a target whose raw
slice contains a tokenizer placeholder is refused: tokenized content is edited
through the verbs that own it, never by path. Any visualContainer version is
editable this way; a visual still in whole-object masked form is refused (re-pull
first). Commits go through common.commit_bytes, so the mirror journal and
`pbz revert` cover path edits like every other mirror edit.
"""
from __future__ import annotations

import math
import os

from . import pbir, tokens
from .common import PbzError, commit_bytes, read_definition_text
from .layout import LABELS, _visuals
from .style import _pages


def _type_of(node) -> str:
    if isinstance(node, pbir.JStr):
        return "string"
    if isinstance(node, pbir.JObj):
        return "object"
    if isinstance(node, pbir.JArr):
        return "array"
    if node.raw == "true" or node.raw == "false":
        return "bool"
    if node.raw == "null":
        return "null"
    return "number"


def _numbers_finite(node) -> bool:
    """Every literal in the subtree that is not true/false/null is an ASCII number
    spelling whose float value is finite."""
    if isinstance(node, pbir.JLit):
        return node.raw in ("true", "false", "null") or (
            tokens.ASCII_NUMBER_RE.fullmatch(node.raw) is not None
            and math.isfinite(float(node.raw)))
    if isinstance(node, pbir.JObj):
        return all(_numbers_finite(value) for _, value in node.pairs)
    if isinstance(node, pbir.JArr):
        return all(_numbers_finite(value) for value in node.items)
    return True


def _same_shape(old, new) -> bool:
    """Same JSON type at every corresponding position: identical key set for
    objects, same length for arrays, recursively."""
    if _type_of(old) != _type_of(new):
        return False
    if isinstance(old, pbir.JObj):
        theirs = {k.value: v for k, v in new.pairs}
        if {k.value for k, _ in old.pairs} != set(theirs):
            return False
        return all(_same_shape(value, theirs[key.value]) for key, value in old.pairs)
    if isinstance(old, pbir.JArr):
        return len(old.items) == len(new.items) and all(
            _same_shape(a, b) for a, b in zip(old.items, new.items))
    return True


def _parse_path(path: str) -> list[str]:
    if not isinstance(path, str) or not path.strip():
        raise PbzError("BAD_REQUEST", "give a --path such as position.width or visual.objects.values.0")
    segments = path.split(".")
    if any(segment == "" for segment in segments):
        raise PbzError("BAD_REQUEST", f"{path}: empty path segment")
    if segments[0] == "$schema":
        raise PbzError("REFUSED", "the $schema declaration is not editable; it is part of the file's identity")
    return segments


def _resolve(root, segments: list[str], path: str):
    node = root
    walked: list = []
    for segment in segments:
        if isinstance(node, pbir.JObj):
            hit = None
            for key, value in node.pairs:
                if key.value == segment:
                    hit = value
                    break
            if hit is None:
                raise PbzError("NOT_FOUND", f"{path}: no member {segment!r}")
            node = hit
            walked.append(segment)
        elif isinstance(node, pbir.JArr):
            if not (segment.isascii() and segment.isdigit()):
                raise PbzError("BAD_REQUEST", f"{path}: {segment!r} is not an array index")
            digits = segment.lstrip("0") or "0"
            if len(digits) > 18:  # longer than any real index; also past the int conversion limit
                raise PbzError("NOT_FOUND", f"{path}: no element {segment!r}")
            index = int(digits)
            if index >= len(node.items):
                raise PbzError("NOT_FOUND", f"{path}: no element {segment!r}")
            node = node.items[index]
            walked.append(index)
        else:
            raise PbzError("NOT_FOUND", f"{path}: {'.'.join(str(w) for w in walked)} is not a container")
    return node, tuple(walked)


def run(ws, project, page: str | None = None, visual: str | None = None,
        path: str | None = None, value: str | None = None, show: bool = False) -> dict:
    if not page or not visual:
        raise PbzError("BAD_REQUEST", "give a page and a visual id or layout label")
    if path is None:
        raise PbzError("BAD_REQUEST", "give a --path")
    segments = _parse_path(path)
    if not show and value is None:
        raise PbzError("BAD_REQUEST", "give a --value (one JSON value), or --show to read the current value")
    pdir, pages = _pages(project)
    by_id = [p for p in pages if p[0].lower() == page.lower()]
    if by_id:
        pid, pname = by_id[0]
    else:
        by_name = [p for p in pages if str(p[1]).lower() == page.lower()]
        if len(by_name) > 1:
            raise PbzError("BAD_REQUEST", f"page {page}: the display name is ambiguous; use the page id")
        if not by_name:
            raise PbzError("NOT_FOUND", f"page {page}")
        pid, pname = by_name[0]
    vis = _visuals(os.path.join(pdir, pid))
    target = None
    for v in vis:
        if v["id"] == visual:
            target = v
            break
    if target is None:
        labelled = [v for i, v in enumerate(vis)
                    if (LABELS[i] if i < len(LABELS) else "#") == visual]
        if len(labelled) > 1:
            raise PbzError("BAD_REQUEST", f"visual {visual} on page {pid}: the layout label is ambiguous; "
                                          "use the visual id")
        if not labelled:
            raise PbzError("NOT_FOUND", f"visual {visual} on page {page} (ids and labels: `pbz layout --page`)")
        target = labelled[0]
    if target.get("opaque"):
        raise PbzError("REFUSED", f"visual {target['id']} on page {pid} is in whole-object masked form; "
                                  "run `pbz pull` to refresh the mirror before editing it")
    fpath = os.path.join(pdir, pid, "visuals", target["id"], "visual.json")
    rel = os.path.relpath(fpath, ws.mirror).replace("\\", "/")
    try:
        text, bom = read_definition_text(fpath)
        root = pbir.parse_json(text)
    except (OSError, UnicodeDecodeError, pbir.JsonError):
        raise PbzError("REFUSED", rel) from None
    if not isinstance(root, pbir.JObj):
        raise PbzError("REFUSED", rel)
    node, walked = _resolve(root, segments, path)
    base = {"verb": "edit", "project": project.name, "page": pid, "visual": target["id"], "path": path}
    if show:
        return {**base, "value": pbir.to_py(node), "type": _type_of(node)}
    if tokens.TOKEN_RE.search(text[node.start:node.end]):
        raise PbzError("REFUSED", f"{path}: the value holds tokenizer placeholders; edit it through the "
                                  "verb that owns it, or in Desktop")
    raw_value = value.strip(" \t\r\n")  # JSON whitespace only; anything else is content
    try:
        replacement = pbir.parse_json(raw_value)
    except pbir.JsonError:
        raise PbzError("BAD_REQUEST", f"{value!r}: not exactly one JSON value") from None
    if not _same_shape(node, replacement):
        raise PbzError("BAD_REQUEST", f"{path}: a {_type_of(node)} cannot be replaced by "
                                      f"{raw_value!r} (same JSON type and shape required)")
    if not _numbers_finite(node) or not _numbers_finite(replacement):
        raise PbzError("BAD_REQUEST", f"{path}: numbers must be ASCII spellings with a finite value")
    new_text = text[:node.start] + raw_value + text[node.end:]
    try:
        new_root = pbir.parse_json(new_text)
    except pbir.JsonError:
        raise PbzError("REFUSED", f"{path}: the edited document would not parse") from None
    for changed in pbir.changed_paths(root, text, new_root, new_text):
        if changed[:len(walked)] != walked:
            raise PbzError("REFUSED", f"{path}: the edit would also change {'.'.join(map(str, changed))}")
    if new_text[:node.start] != text[:node.start] or \
            new_text[node.start + len(raw_value):] != text[node.end:]:
        raise PbzError("REFUSED", f"{path}: byte preservation outside the edited span failed")
    out = {**base, "old": pbir.to_py(node), "new": pbir.to_py(replacement), "file": rel}
    if new_text == text:
        out["changed"] = False
        return out
    commit_bytes([("write", fpath, new_text, bom)])
    out["changed"] = True
    out["next"] = "pbz validate, then pbz push --reload (report-only change)"
    return out
