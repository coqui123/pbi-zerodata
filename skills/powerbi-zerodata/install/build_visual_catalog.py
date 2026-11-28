"""Dev tool: compact Power BI's core visual catalog into pbz/rules/visuals.json (data roles, kinds,
mapping conditions) and pbz/rules/visual-objects.json (formatting objects and properties with value
types, container objects, instance states).

Source: Microsoft's @microsoft/powerbi-core-visual-schema (MIT): data/capabilities.json,
data/vco-capabilities.json and data/instance-selectors.json, installed in tools/node_modules by
`npm install`. pbz reads only the compact files at runtime, so it stays self-contained. Rerun after
the package updates:

    python install/build_visual_catalog.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.dirname(HERE)
PKG = os.path.join(SKILL, "tools", "node_modules", "@microsoft", "powerbi-core-visual-schema")
OUT = os.path.join(SKILL, "pbz", "rules", "visuals.json")
OUT_OBJECTS = os.path.join(SKILL, "pbz", "rules", "visual-objects.json")
sys.path.insert(0, SKILL)

from pbz.style import compact_objects  # noqa: E402
from pbz.visuals import compact_capabilities  # noqa: E402  (same compaction as custom visuals)


def _load(name: str):
    path = os.path.join(PKG, name)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"Cannot load {path}: {error}") from error
    if not isinstance(data, dict):
        raise ValueError(f"Invalid {path}: expected a JSON object")
    return data


def _lines(d: dict) -> str:
    """One entry per line: small diffs when Microsoft's catalog changes."""
    return "{\n" + ",\n".join(f"  {json.dumps(k)}: {json.dumps(v, separators=(',', ':'), ensure_ascii=False)}"
                              for k, v in d.items()) + "\n}"


def _json_depth(text: str) -> int:
    depth = maximum = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            maximum = max(maximum, depth)
        elif char in "]}":
            depth -= 1
    return maximum


def _render():
    def compact(compactor, data, source):
        try:
            return compactor(data)
        except (AttributeError, TypeError, RecursionError) as error:
            raise ValueError(f"Invalid {source}: {error}") from error

    def render_lines(data, source):
        try:
            text = _lines(data)
            text.encode("utf-8")
        except (RecursionError, UnicodeEncodeError) as error:
            raise ValueError(f"Invalid {source}: {error}") from error
        return text

    package = _load("package.json")
    caps = _load("data/capabilities.json")
    container_properties = _load("data/vco-capabilities.json")
    instance_selectors = _load("data/instance-selectors.json")
    if "version" not in package:
        raise ValueError(f"Invalid {os.path.join(PKG, 'package.json')}: missing version")
    version = package["version"]
    if not isinstance(version, str):
        raise ValueError(f"Invalid {os.path.join(PKG, 'package.json')}: version must be a string")
    names = [n for n in sorted(caps) if not n.startswith("_") and n != "debugVisual"]
    capabilities_path = os.path.join(PKG, "data/capabilities.json")
    for name in names:
        entry = caps[name]
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid {capabilities_path}: entry {name!r} must be a JSON object")
        entry_objects = entry.get("objects")
        if entry_objects is not None and not isinstance(entry_objects, dict):
            raise ValueError(f"Invalid {capabilities_path}: entry {name!r} objects must be null or a JSON object")
    visuals = {name: compact(compact_capabilities, caps[name], f"{capabilities_path}: entry {name!r}")
               for name in names}
    out = {"_source": f"@microsoft/powerbi-core-visual-schema {version} (MIT), data/capabilities.json",
           "visuals": visuals}
    try:
        visuals_json = json.dumps(out, indent=1, sort_keys=False) + "\n"
    except RecursionError as error:
        raise ValueError(f"Invalid {capabilities_path}: {error}") from error
    container_path = os.path.join(PKG, "data/vco-capabilities.json")
    selectors_path = os.path.join(PKG, "data/instance-selectors.json")
    container = compact(compact_objects, container_properties, container_path)
    objects = {name: compact(compact_objects, caps[name].get("objects") or {}, f"{capabilities_path}: entry {name!r}")
               for name in names}
    states = {k: v for k, v in sorted(instance_selectors.items()) if not k.startswith("_")}
    src = (f"@microsoft/powerbi-core-visual-schema {version} (MIT): capabilities.json objects, "
           "vco-capabilities.json, instance-selectors.json")
    container_json = render_lines(container, container_path)
    states_json = render_lines(states, selectors_path)
    visual_objects_json = render_lines(objects, capabilities_path)
    objects_json = ("{\n" + f' "_source": {json.dumps(src)},\n "container": {container_json},\n'
                    f' "states": {states_json},\n "visuals": {visual_objects_json}\n}}\n')
    outputs = []
    for path, rendered in ((OUT, visuals_json), (OUT_OBJECTS, objects_json)):
        try:
            json.loads(rendered)
        except RecursionError as error:
            source = capabilities_path
            if path == OUT_OBJECTS:
                source, _ = max(
                    ((container_path, container_json), (selectors_path, states_json),
                     (capabilities_path, visual_objects_json)),
                    key=lambda component: _json_depth(component[1]),
                )
            raise ValueError(f"Invalid {source}: {error}") from error
        outputs.append((path, rendered.encode("utf-8")))
    summary = {"visuals": len(visuals), "container_objects": len(container), "source_version": version}
    return outputs, summary


def _matches(path: str, rendered: bytes) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read() == rendered
    except FileNotFoundError:
        return False


def _publish(path: str, rendered: bytes) -> None:
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path)), delete=False) as f:
            temporary_path = f.name
            f.write(rendered)
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            os.unlink(temporary_path)


def _display_name(path: str) -> str:
    try:
        return os.path.relpath(path, SKILL).replace("\\", "/")
    except ValueError:
        return os.path.abspath(path).replace("\\", "/")


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    check = args == ["--check"]
    if args and not check:
        print(json.dumps({"error": f"Unexpected arguments: {args!r}"}))
        return 1

    try:
        outputs, summary = _render()
    except ValueError as error:
        print(json.dumps({"error": str(error)}))
        return 1

    report = {"checked": [], "stale": []} if check else {"written": [], "unchanged": [], **summary}
    for path, rendered in outputs:
        name = _display_name(path)
        try:
            matches = _matches(path, rendered)
            if check:
                report["checked"].append(name)
                if not matches:
                    report["stale"].append(name)
            elif matches:
                report["unchanged"].append(name)
            else:
                _publish(path, rendered)
                report["written"].append(name)
        except OSError as error:
            action = "check" if check else "publish"
            print(json.dumps({"error": f"Cannot {action} output: {error}", "output": name}))
            return 1

    print(json.dumps(report))
    return int(check and bool(report["stale"]))


if __name__ == "__main__":
    raise SystemExit(main())
