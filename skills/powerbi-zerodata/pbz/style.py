"""`pbz style`: visual formatting in the mirror, checked against Microsoft's formatting catalog.

The catalog (rules/visual-objects.json, compacted from @microsoft/powerbi-core-visual-schema by
install/build_visual_catalog.py) lists every formatting object and property of the built-in visuals
(`visual.objects`) and of the visual container (`visual.visualContainerObjects`: title, subTitle,
background, border, dropShadow, padding, visualHeader, ...), with value types, enumeration members
and the instance states some objects support (button hover, slicer pressed, ...).

Values are authored formatting only: flags, numbers, colors (hex, theme colors), enumeration members,
text you type, and field values from a measure. Selectors are limited to a series of the visual
(`--series`, metadata selector) and an instance state (`--state`); data-point selectors carry data
values and are never written. Edits are mirror edits: `pbz validate`, then `pbz push --reload`.
Conditional font colors (`match:` derived from the saved background, `rules:` authored) are spliced
into the one stored value, byte for byte everywhere else.
"""
from __future__ import annotations

import copy
import decimal
import difflib
import json
import math
import os
import re
from decimal import Decimal, InvalidOperation

from . import pbir, tmdl
from .common import PbzError, commit_bytes, read_definition_text, write_text, list_names
from .tokens import TOKEN_RE

_CAT: dict | None = None
UNITS = {"auto": 0, "none": 1, "thousands": 1000, "millions": 1000000, "billions": 1000000000,
         "trillions": 1000000000000}
BOOL = {"true": True, "on": True, "yes": True, "false": False, "off": False, "no": False}
SUPPORTED = ("bool", "numeric", "integer", "text", "color", "fontSize", "fontFamily", "alignment",
             "displayUnits", "formatString", "dateTime", "variant")


# ---------------------------------------------------------------- catalog

def prop_code(t):
    """Compact value type of a capabilities property type descriptor."""
    if not isinstance(t, dict):
        return "other"
    for k in ("bool", "numeric", "integer", "text", "dateTime", "variant"):
        if t.get(k):
            return k
    if isinstance(t.get("image"), dict):  # {"image": {"subProperties": {name, url, scaling}}}
        return "image"
    if isinstance(t.get("misc"), dict) and t["misc"].get("imageUrl"):
        return "imageUrl"
    if isinstance(t.get("fill"), dict) and "solid" in t["fill"]:
        return "color"
    e = t.get("enumeration")
    if isinstance(e, dict):
        return [m.get("value") for m in e.get("allMembers") or [] if isinstance(m, dict)]
    f = t.get("formatting")
    if isinstance(f, dict):
        for k, c in (("fontSize", "fontSize"), ("fontFamily", "fontFamily"), ("alignment", "alignment"),
                     ("labelDisplayUnits", "displayUnits"), ("displayUnitsWithoutAuto", "displayUnits"),
                     ("formatString", "formatString"), ("altText", "text")):
            if f.get(k):
                return c
    return "other"


def compact_objects(objects: dict) -> dict:
    out = {}
    for on, ob in sorted((objects or {}).items()):
        if on.startswith("_") or not isinstance(ob, dict):
            continue
        out[on] = {pn: prop_code(p.get("type") if isinstance(p, dict) else None)
                   for pn, p in sorted((ob.get("properties") or {}).items())}
    return out


def catalog() -> dict:
    global _CAT
    if _CAT is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules", "visual-objects.json")
        with open(path, encoding="utf-8") as f:  # pbz-allow-open: packaged rules file
            _CAT = json.load(f)
    return _CAT


def _states(vt: str) -> dict:
    st = catalog().get("states", {})
    return st.get(vt) or st.get(vt[:-6] if vt.endswith("Visual") else vt + "Visual") or {}


def _objects_for(ws, project, vt: str) -> tuple[dict | None, str]:
    """(visual objects {obj: {prop: code}}, source) for a type: the built-in catalog, or the object
    names of a custom visual's contract (types unknown there)."""
    cat = catalog()["visuals"]
    if vt in cat:
        return cat[vt], "catalog"
    from . import visuals
    c, source = visuals.load_contract(ws, project, vt)
    objs = (c or {}).get("objects")
    if objs:
        return {o: {p: "auto" for p in props} for o, props in objs.items()}, "contract"
    return None, "none"


# ---------------------------------------------------------------- values

def _lit(value: str) -> dict:
    return {"expr": {"Literal": {"Value": value}}}


def _num(raw: str) -> str:
    try:
        v = float(raw)
    except ValueError:
        raise PbzError("BAD_REQUEST", f"{raw} is not a number")
    if not math.isfinite(v):
        raise PbzError("BAD_REQUEST", f"{raw} is not a finite number")
    return (str(int(v)) if v.is_integer() and abs(v) < 1e15 else repr(v)) + "D"


def _text(raw: str) -> str:
    if TOKEN_RE.search(raw):
        raise PbzError("BAD_REQUEST", "mirror tokens cannot be used in formatting values")
    return "'" + raw.replace("'", "''") + "'"


def _measure_expr(model, ref: str) -> dict:
    m = re.match(r"^\s*(?:'((?:[^']|'')+)'|([^\[\]']*?))?\s*\[(.+)\]\s*$", ref)
    meas = model.measure(m.group(3)) if m else None
    qualifier = ""
    if m:
        qualifier = (m.group(1).replace("''", "'") if m.group(1) is not None
                     else (m.group(2) or "").strip())
    if meas is None or (qualifier and meas.table.lower() != qualifier.lower()):
        raise PbzError("NOT_FOUND", f"measure {ref} (field values come from a measure)")
    return {"expr": {"Measure": {"Expression": {"SourceRef": {"Entity": meas.table}}, "Property": meas.name}}}


def _color(raw: str, model) -> dict:
    low = raw.strip().lower()
    if low.startswith("measure:"):
        return {"solid": {"color": _measure_expr(model, raw.strip()[8:])}}
    m = re.match(r"^theme:(\d+)(?::(-?\d+(?:\.\d+)?))?$", low)
    if m:  # Percent is a shade fraction: -0.25 is 25% darker, 0.4 is 40% lighter
        pct = float(m.group(2) or 0)
        pct = pct / 100 if abs(pct) > 1 else pct
        if abs(pct) > 1:
            raise PbzError("BAD_REQUEST", "theme color shade is -100..100 percent")
        return {"solid": {"color": {"expr": {"ThemeDataColor": {"ColorId": int(m.group(1)),
                                                                 "Percent": int(pct) if pct.is_integer() else round(pct, 4)}}}}}
    m = re.match(r"^#?([0-9a-f]{3}|[0-9a-f]{6})$", low)
    if not m:
        raise PbzError("BAD_REQUEST", f"{raw}: a color is #RRGGBB, theme:<n>[:<percent>] or measure:[Measure]")
    h = m.group(1)
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return {"solid": {"color": _lit("'#" + h.upper() + "'")}}


def encode(code, raw: str, model, image_ref=None) -> dict:
    """Formatting property value for one catalog type. `image_ref(raw)` resolves a registered image item."""
    raw = raw.strip()
    if code in ("image", "imageUrl"):
        from . import images
        if code == "imageUrl" and re.match(r"(?i)^https?://", raw):
            return _lit(_text(raw))  # a public web image (it must load without sign-in)
        if image_ref is None:
            raise PbzError("UNSUPPORTED", "image properties need the image registry (pbz style)")
        item = image_ref(raw)
        return images.composite(item) if code == "image" else images.ref_expr(item)
    if code == "auto":  # custom visual object: no type information, infer from the value
        code = ("bool" if raw.lower() in BOOL else "color" if re.match(r"^#[0-9a-fA-F]{3,6}$|^theme:", raw)
                else "numeric" if re.match(r"^-?\d+(\.\d+)?$", raw) else "text")
    if isinstance(code, list):
        want = str(UNITS[raw.lower()]) if raw.lower() in UNITS and any(isinstance(v, int) for v in code) else raw
        hit = next((v for v in code if str(v).lower() == want.lower()), None)
        if hit is None:
            raise PbzError("BAD_REQUEST", f"{raw}: allowed values {', '.join(str(v) for v in code)}")
        return _lit(_text(hit) if isinstance(hit, str) else _num(str(hit)))
    if code == "bool":
        if raw.lower() not in BOOL:
            raise PbzError("BAD_REQUEST", f"{raw}: use true or false")
        return _lit("true" if BOOL[raw.lower()] else "false")
    if code in ("numeric", "fontSize", "variant"):
        return _lit(_num(raw))
    if code == "displayUnits":
        return _lit(_num(str(UNITS.get(raw.lower(), raw))))
    if code == "integer":
        try:
            float(raw)
        except ValueError:
            raise PbzError("BAD_REQUEST", f"{raw} is not a whole number")
        try:
            with decimal.localcontext() as _ctx:
                _ctx.traps[decimal.InvalidOperation] = True
                d = Decimal(raw)
        except InvalidOperation:
            if Decimal(raw.lower().split("e", 1)[0]) == 0:
                d = Decimal(0)
            else:
                raise PbzError("BAD_REQUEST", f"{raw} is out of range for a whole number")
        if not d.is_finite():
            raise PbzError("BAD_REQUEST", f"{raw} is not a whole number")
        if d > Decimal("9223372036854775807") or d < Decimal("-9223372036854775808"):
            raise PbzError("BAD_REQUEST", f"{raw} is out of range for a whole number")
        if d != d.to_integral_value():
            raise PbzError("BAD_REQUEST", f"{raw} is not a whole number")
        return _lit(f"{int(d)}L")
    if code == "color":
        return _color(raw, model)
    if code in ("text", "fontFamily", "formatString"):
        if raw.lower().startswith("measure:") and code == "text":
            return _measure_expr(model, raw[8:])
        return _lit(_text(raw))
    if code == "alignment":
        return _lit(_text(raw.lower()))
    if code == "dateTime":
        if not re.match(r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?)?$", raw):
            raise PbzError("BAD_REQUEST", f"{raw}: use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS")
        return _lit(f"datetime'{raw}'")
    raise PbzError("UNSUPPORTED", "this property holds an image, rule, filter or other complex value: set it in Desktop")


def decode(node, code=None) -> str:
    """Readable form of a stored property value (mirror text: tokens stay tokens)."""
    if code == "color":
        return _decode_color(node)
    from . import images
    item = images.item_of(node)
    if item is not None:
        scal = ((node.get("image") or {}).get("scaling") if isinstance(node, dict) and isinstance(node.get("image"), dict)
                else None)
        return f"image:{item}" + (f" ({decode(scal).lower()})" if scal else "")
    if isinstance(node, dict):
        sol = node.get("solid")
        if isinstance(sol, dict):
            return decode(sol.get("color"))
        e = node.get("expr")
        if isinstance(e, dict):
            if "Literal" in e:
                v = (e["Literal"] or {}).get("Value")
                if not isinstance(v, str):
                    return str(v)
                val, kind = pbir.decode_literal(v)
                if kind in ("int", "double"):
                    return str(int(val)) if float(val).is_integer() else str(val)
                return str(val).lower() if kind == "bool" else str(val)
            if "ThemeDataColor" in e:
                t = e["ThemeDataColor"] or {}
                return f"theme:{t.get('ColorId')}:{t.get('Percent', 0)}"
            if "Measure" in e:
                return f"measure:[{(e['Measure'] or {}).get('Property', '')}]"
    return "(complex)"


# ---------------------------------------------------------------- saved color expressions

_COLOR_FORMS = ("Literal", "ThemeDataColor", "Measure", "Conditional", "FillRule")
_BINDING_FORMS = ("Column", "Aggregation")
_COMPARISONS = ("=", ">", ">=", "<", "<=")
_NUMBER = r"-?[0-9]+(?:\.[0-9]+)?"
_HEX = r"#[0-9a-fA-F]{6}"
_FONT_ONLY = "match: and rules: are restricted to catalog color fontColor properties"


def _member(node, key):
    """A value under the sole member of an object."""
    return node[key] if isinstance(node, dict) and node.keys() == {key} else None


def _color_expr(node):
    if not isinstance(node, dict):
        return {}
    solid = node.get("solid")
    color = solid.get("color") if isinstance(solid, dict) else node
    expr = color.get("expr") if isinstance(color, dict) else None
    return expr if isinstance(expr, dict) else {}


def _exact_color_expr(node, wrapped=False):
    color = _member(_member(node, "solid"), "color")
    return _member(color, "expr") if wrapped or isinstance(node, dict) and "solid" in node else _member(node, "expr")


def _color_form(expr):
    for name in _COLOR_FORMS:
        if name in expr:
            return name
    if len(expr) == 1:
        name = next(iter(expr))
        return name if name in _BINDING_FORMS else "binding"
    return None


def _literal(expr):
    value = _member(_member(expr, "Literal"), "Value")
    return value if isinstance(value, str) else ""


def _literal_color(expr):
    raw = _literal(expr)
    return raw[1:-1] if re.fullmatch(f"'{_HEX}'", raw) else None


def _stored_number(expr):
    raw = _literal(expr)
    if re.fullmatch(_NUMBER + "D", raw) and math.isfinite(float(raw[:-1])):
        return raw[:-1]
    return None


def _field_name(expr):
    for kind in ("Measure", "Column"):
        ref = _member(expr, kind)
        if isinstance(ref, dict) and ref.keys() == {"Expression", "Property"}:
            source = _member(ref["Expression"], "SourceRef")
            entity = _member(source, "Entity")
            name = ref["Property"]
            if all(isinstance(v, str) and v.strip() and not TOKEN_RE.search(v) for v in (entity, name)):
                return name
    return None


def _simple_color(expr):
    """Render a structurally recognized literal, theme color, or measure binding."""
    if not isinstance(expr, dict) or len(expr) != 1:
        return None
    literal = _literal(expr)
    if re.fullmatch(r"'#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})'", literal):
        return literal[1:-1]
    theme = _member(expr, "ThemeDataColor")
    if isinstance(theme, dict) and theme.keys() in ({"ColorId"}, {"ColorId", "Percent"}):
        color_id, percent = theme["ColorId"], theme.get("Percent", 0)
        if type(color_id) is int and (type(percent) is int or type(percent) is float and math.isfinite(percent)):
            return f"theme:{color_id}:{percent}"
    if "Measure" in expr:
        name = _field_name(expr)
        if name is not None:
            return f"measure:[{name}]"
    return None


def _conditional_cases(body):
    if not isinstance(body, dict):
        raise PbzError("UNSUPPORTED", "expected a Conditional object")
    if body.keys() - {"Cases", "DefaultValue"}:
        raise PbzError("UNSUPPORTED", "extra members")
    cases = body.get("Cases")
    if not isinstance(cases, list) or not cases:
        raise PbzError("UNSUPPORTED", "expected non-empty Cases")
    return cases


def _case_reason(case):
    if not isinstance(case, dict) or "Condition" not in case:
        return "missing condition"
    condition = case["Condition"]
    if case.keys() - {"Condition", "Value"} or isinstance(condition, dict) and condition.keys() - {"Comparison"}:
        return "extra members"
    comparison = _member(condition, "Comparison")
    if not isinstance(comparison, dict):
        return "unsupported operand"
    if comparison.keys() - {"ComparisonKind", "Left", "Right"}:
        return "extra members"
    kind = comparison.get("ComparisonKind")
    if type(kind) is not int or not 0 <= kind < len(_COMPARISONS):
        return "unknown comparison kind"
    if _field_name(comparison.get("Left")) is None or _stored_number(comparison.get("Right")) is None:
        return "unsupported operand"
    if _literal_color(case.get("Value")) is None:
        return "nonliteral case color"
    return None


def _nonliteral_form(value):
    expr = _color_expr(value)
    form = _color_form(expr or (value if isinstance(value, dict) else {}))
    if re.fullmatch(r"'#[0-9a-fA-F]{3}'", _literal(value)):
        return " (short hex)"
    if form in ("ThemeDataColor", "Measure", "Conditional", "FillRule", *_BINDING_FORMS):
        return f" ({form})"
    return ""


def _default_reason(value):
    if _literal_color(value) is not None:
        return None
    if isinstance(value, dict) and "Literal" in value:
        literal = value["Literal"]
        if value.keys() != {"Literal"} or isinstance(literal, dict) and literal.keys() - {"Value"}:
            return "extra members"
    return "nonliteral default color" + _nonliteral_form(value)


def _gradient_parts(body):
    """Validate the fixture-defined FillRule and return its field and ordered stops."""
    if not isinstance(body, dict):
        raise PbzError("UNSUPPORTED", "expected a FillRule object")
    if "nullColoringStrategy" in body:
        raise PbzError("UNSUPPORTED", "nullColoringStrategy is unsupported")
    if body.keys() - {"Input", "FillRule"}:
        raise PbzError("UNSUPPORTED", "extra members")
    field = body.get("Input")
    if _field_name(field) is None:
        raise PbzError("UNSUPPORTED", "unsupported operand")
    rule = body.get("FillRule")
    stops = []
    if isinstance(rule, dict) and "nullColoringStrategy" in rule:
        raise PbzError("UNSUPPORTED", "nullColoringStrategy is unsupported")
    for form, names in (("linearGradient2", ("min", "max")), ("linearGradient3", ("min", "mid", "max"))):
        if not isinstance(rule, dict) or form not in rule:
            continue
        values = rule[form]
        if isinstance(values, dict) and "nullColoringStrategy" in values:
            raise PbzError("UNSUPPORTED", "nullColoringStrategy is unsupported")
        if rule.keys() != {form} or isinstance(values, dict) and values.keys() - set(names):
            raise PbzError("UNSUPPORTED", "extra members")
        if not isinstance(values, dict) or values.keys() != set(names):
            raise PbzError("UNSUPPORTED", "scale requires explicit numeric min and max stop literals (and mid for three stops)")
        for name in names:
            stop = values[name]
            if isinstance(stop, dict) and "nullColoringStrategy" in stop:
                raise PbzError("UNSUPPORTED", "nullColoringStrategy is unsupported")
            if isinstance(stop, dict) and stop.keys() - {"color", "value"}:
                raise PbzError("UNSUPPORTED", f"extra members at {name} stop")
            numeric = _stored_number(stop.get("value")) if isinstance(stop, dict) else None
            if numeric is None:
                raise PbzError("UNSUPPORTED", f"scale requires an explicit numeric literal at the {name} stop")
            color = _literal_color(stop.get("color"))
            if color is None:
                raise PbzError("UNSUPPORTED", f"{name} stop requires a literal #RRGGBB color")
            stops.append((numeric, color))
        if any(Decimal(left[0]) >= Decimal(right[0]) for left, right in zip(stops, stops[1:])):
            order = "min < mid < max" if len(stops) == 3 else "min < max"
            raise PbzError("UNSUPPORTED", f"scale requires {order}")
        return field, stops
    raise PbzError("UNSUPPORTED", "expected linearGradient2 or linearGradient3")


def _decode_color(node):
    expr = _color_expr(node)
    form = _color_form(expr)
    exact = _exact_color_expr(node, wrapped=True)
    if form == "Conditional":
        if not isinstance(exact, dict) or exact.keys() != {form}:
            return "(complex)"
        try:
            cases = _conditional_cases(exact[form])
        except PbzError as err:
            return f"(unsupported conditional: {err.detail})"
        parts = []
        for index, case in enumerate(cases, 1):
            reason = _case_reason(case)
            if reason:
                parts.append(f"(unsupported case {index}: {reason})")
                continue
            comparison = case["Condition"]["Comparison"]
            field = _field_name(comparison["Left"])
            op = _COMPARISONS[comparison["ComparisonKind"]]
            value = _stored_number(comparison["Right"])
            parts.append(f"[{field}] {op} {value} -> {_literal_color(case['Value'])}")
        if "DefaultValue" in exact[form]:
            default = exact[form]["DefaultValue"]
            reason = _default_reason(default)
            parts.append(f"(unsupported default: {reason})" if reason else f"default {_literal_color(default)}")
        else:
            parts.append("default (blank)")
        return "conditional: " + "; ".join(parts)
    if form == "FillRule":
        if not isinstance(exact, dict) or exact.keys() != {form}:
            return "(complex)"
        try:
            field, stops = _gradient_parts(exact[form])
        except PbzError as err:
            return f"(unsupported gradient: {err.detail})"
        return f"gradient: [{_field_name(field)}] " + " .. ".join(f"{value} {color}" for value, color in stops)
    if form in _BINDING_FORMS or form == "binding":
        # Binding classification requires the exact {expr: {<one key>}} form, direct or
        # under solid.color; any extra wrapper member keeps the legacy (complex).
        direct = _member(node, "expr")
        wrapped = _member(_member(_member(node, "solid"), "color"), "expr")
        if not any(isinstance(e, dict) and len(e) == 1 for e in (direct, wrapped)):
            return "(complex)"
        return f"(unsupported binding: {form})" if form in _BINDING_FORMS else "(unsupported binding)"
    simple = _simple_color(_exact_color_expr(node))
    if simple is not None:
        return simple
    # Legacy precedence for values the exact forms reject: under an exact
    # wrapper, a stored image reference wins, then a literal color, even
    # beside a malformed competing member. Malformed wrappers, theme, and
    # measure forms stay (complex).
    direct = _member(node, "expr")
    legacy_expr = direct if isinstance(direct, dict) else exact
    if not isinstance(legacy_expr, dict):
        return "(complex)"
    from . import images
    item = images.item_of(node)
    if item is not None:
        scal = ((node.get("image") or {}).get("scaling") if isinstance(node, dict) and isinstance(node.get("image"), dict)
                else None)
        return f"image:{item}" + (f" ({decode(scal).lower()})" if scal else "")
    literal = legacy_expr.get("Literal")
    value = literal.get("Value") if isinstance(literal, dict) else None
    if isinstance(value, str) and re.fullmatch(r"'#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})'", value):
        return value[1:-1]
    return "(complex)"


# ---------------------------------------------------------------- conditional font colors

_SRGB_BREAK = Decimal("0.04045")
_LUMINANCE_WEIGHTS = tuple(map(Decimal, ("0.2126", "0.7152", "0.0722")))
_CONTRAST_OFFSET = Decimal("0.05")
_LUMINANCE_TIE = Decimal("1e-12")
_NEAR_TANGENT = Decimal("1e-9")
_CUTOFF_UNIT = Decimal("0.000000000001")


def _rgb(color):
    return tuple(int(color[i:i + 2], 16) for i in (1, 3, 5))


def _luminance(channels, nonlinear=None):
    if nonlinear is None:
        channels = tuple(channels)
        nonlinear = tuple(c > _SRGB_BREAK for c in channels)
    return sum(weight * (((channel + Decimal("0.055")) / Decimal("1.055")) ** Decimal("2.4")
                         if power else channel / Decimal("12.92"))
               for channel, weight, power in zip(channels, _LUMINANCE_WEIGHTS, nonlinear))


def _color_luminance(color):
    return _luminance(Decimal(c) / 255 for c in _rgb(color))


def _contrast(a, b):
    low, high = sorted((a, b))
    return (high + _CONTRAST_OFFSET) / (low + _CONTRAST_OFFSET)


def _comparison(kind, field, raw_number):
    return {"Comparison": {"ComparisonKind": kind, "Left": field, "Right": {"Literal": {"Value": raw_number}}}}


def _color_literal(color):
    return {"Literal": {"Value": f"'{color}'"}}


def _conditional(cases, default=None):
    body = {"Cases": cases}
    if default is not None:
        body["DefaultValue"] = default
    return {"solid": {"color": {"expr": {"Conditional": body}}}}


def _case(condition, color):
    return {"Condition": condition, "Value": _color_literal(color)}


def _read_cases(body):
    cases = _conditional_cases(body)
    for index, case in enumerate(cases, 1):
        reason = _case_reason(case)
        if reason == "nonliteral case color":
            reason += _nonliteral_form(case["Value"] if "Value" in case else None)
        if reason:
            raise PbzError("UNSUPPORTED", f"case {index}: {reason}")
    if "DefaultValue" in body:
        reason = _default_reason(body["DefaultValue"])
        if reason:
            raise PbzError("UNSUPPORTED", f"default: {reason}")
    return cases


def _match_cases(body, colors):
    cases = _read_cases(body)
    a, b = map(_color_luminance, colors)
    tied = abs(a - b) <= _LUMINANCE_TIE

    def pick(value):
        if tied:
            return colors[0]
        bg = _color_luminance(_literal_color(value))
        return colors[0] if _contrast(a, bg) >= _contrast(b, bg) else colors[1]

    matched = [_case(copy.deepcopy(case["Condition"]), pick(case["Value"])) for case in cases]
    default = _color_literal(pick(body["DefaultValue"])) if "DefaultValue" in body else None
    return _conditional(matched, default)


def _channels(start, end, fraction):
    return tuple((left + fraction * (right - left)) / 255 for left, right in zip(start, end))


def _minimum(fn, left, right):
    """Golden-section minimum of one convex interval, including its endpoints."""
    ratio = (Decimal(5).sqrt() - 1) / 2
    lo, hi = left, right
    a, b = hi - ratio * (hi - lo), lo + ratio * (hi - lo)
    fa, fb = fn(a), fn(b)
    for _ in range(160):
        if fa <= fb:
            hi, b, fb = b, a, fa
            a = hi - ratio * (hi - lo)
            fa = fn(a)
        else:
            lo, a, fa = a, b, fb
            b = lo + ratio * (hi - lo)
            fb = fn(b)
    return min((left, (lo + hi) / 2, right), key=fn)


def _bisect_crossing(fn, left, right, left_value):
    """Keep a bracket so directed rounding can reject ambiguous last digits."""
    for _ in range(160):
        mid = (left + right) / 2
        value = fn(mid)
        if value == 0:
            return mid, mid
        if (value < 0) == (left_value < 0):
            left = mid
        else:
            right = mid
    return left, right


def _segment_flips(start, end, threshold):
    breaks = {}
    for i, (left, right) in enumerate(zip(start, end)):
        if left != right:
            t = (_SRGB_BREAK * 255 - left) / (right - left)
            if 0 < t < 1:
                breaks.setdefault(t, set()).add(i)

    def channels(t):
        values = _channels(start, end, t)
        if t in breaks:
            return tuple(_SRGB_BREAK if i in breaks[t] else c for i, c in enumerate(values))
        return values

    bounds = [Decimal(0), *sorted(breaks), Decimal(1)]
    flips, probes = [], set(bounds)
    previous = None
    for lo, hi in zip(bounds, bounds[1:]):
        # Keep the interior branches at both endpoints to evaluate their one-sided limits.
        nonlinear = tuple(c > _SRGB_BREAK for c in channels((lo + hi) / 2))

        def delta(t):
            return _luminance(channels(t), nonlinear) - threshold

        at_lo, at_hi = delta(lo), delta(hi)
        if previous is not None:
            if min(abs(previous), abs(at_lo)) <= _NEAR_TANGENT:
                raise PbzError("UNSUPPORTED", "gradient is near-tangent at an sRGB breakpoint")
            if (previous < 0) != (at_lo < 0):
                flips.append((lo, lo))
            else:
                # Mixed channel directions can make equality use neither one-sided value.
                at_break = _luminance(channels(lo)) - threshold
                if at_break and (at_break < 0) != (at_lo < 0):
                    raise PbzError("UNSUPPORTED", "gradient has multiple preference transitions at an sRGB breakpoint")
        bottom = _minimum(delta, lo, hi)
        at_bottom = delta(bottom)
        if abs(at_bottom) <= _NEAR_TANGENT:
            raise PbzError("UNSUPPORTED", "gradient is near-tangent at a luminance minimum")
        probes.add(bottom)
        for first, last, a, b in ((lo, bottom, at_lo, at_bottom), (bottom, hi, at_bottom, at_hi)):
            if a * b < 0:
                flips.append(_bisect_crossing(delta, first, last, a))
        previous = at_hi
    return flips, [(t, _luminance(channels(t))) for t in sorted(probes)]


def _gradient_luminance(stops, value):
    for (lo, left), (hi, right) in zip(stops, stops[1:]):
        if value <= hi:
            return _luminance(_channels(left, right, (value - lo) / (hi - lo)))
    raise PbzError("UNSUPPORTED", "gradient cutoff probe is outside the scale")


def _gradient_cutoff(stops, a, b):
    threshold = ((a + _CONTRAST_OFFSET) * (b + _CONTRAST_OFFSET)).sqrt() - _CONTRAST_OFFSET
    low, high = stops[0][0], stops[-1][0]

    def preference(bg):
        return _contrast(a, bg).compare(_contrast(b, bg))

    for _, rgb in (stops[0], stops[-1]):
        if preference(_luminance(Decimal(c) / 255 for c in rgb)) == 0:
            raise PbzError("UNSUPPORTED", "gradient cutoff is at min or max")
    flips, probes = [], []
    for (lo, left), (hi, right) in zip(stops, stops[1:]):
        segment_flips, segment_probes = _segment_flips(left, right, threshold)
        width = hi - lo
        flips.extend((lo + width * x, lo + width * y) for x, y in segment_flips)
        # The shared stop belongs to both segments but is the same exact probe.
        if probes:
            segment_probes = segment_probes[1:]
        probes.extend((hi if t == 1 else lo + width * t, luminance) for t, luminance in segment_probes)
    if not flips:
        raise PbzError("UNSUPPORTED", "gradient has no preference transition; use a solid font color")
    if len(flips) > 1:
        raise PbzError("UNSUPPORTED", "gradient has multiple preference transitions")

    first_below = preference(probes[0][1]) > 0
    rounding = decimal.ROUND_FLOOR if first_below else decimal.ROUND_CEILING
    earlier, later = flips[0]
    cutoff = earlier.quantize(_CUTOFF_UNIT, rounding=rounding)
    other = cutoff + _CUTOFF_UNIT if first_below else cutoff - _CUTOFF_UNIT
    raw = format(cutoff, "f") + "D"
    # The literal is a PBIR double. The cutoff must be strictly interior and distinct from
    # its adjacent probe on that scale; the probe itself may sit on a scale endpoint.
    if (cutoff != later.quantize(_CUTOFF_UNIT, rounding=rounding)
            or _stored_number({"Literal": {"Value": raw}}) is None
            or not (low < cutoff < high and low <= other <= high)
            or not (float(low) < float(cutoff) < float(high)
                    and float(low) <= float(other) <= float(high)
                    and float(cutoff) != float(other))
            or any(cutoff == value for value, _ in stops)
            or preference(_gradient_luminance(stops, cutoff)) < 0
            or preference(_gradient_luminance(stops, other)) >= 0):
        raise PbzError("UNSUPPORTED", "gradient cutoff cannot be represented and validated at 12 decimal places")
    for value, luminance in probes:
        first = value <= cutoff if first_below else value >= cutoff
        if (preference(luminance) >= 0) != first:
            raise PbzError("UNSUPPORTED", "gradient cutoff does not match preference at a stop, breakpoint or minimum")
    return raw, first_below


def _match_gradient(body, colors):
    field, stops = _gradient_parts(body)
    try:
        with decimal.localcontext() as context:
            # Keep the crossing bracket much narrower than the serialized step on ordinary scales.
            context.prec = 64
            a, b = map(_color_luminance, colors)
            if abs(a - b) <= _LUMINANCE_TIE:
                raise PbzError("UNSUPPORTED", "gradient has no preference transition for equal-luminance candidates")
            cutoff, first_below = _gradient_cutoff([(Decimal(value), _rgb(color)) for value, color in stops], a, b)
    except decimal.DecimalException:
        raise PbzError("UNSUPPORTED", "gradient cutoff cannot be represented at 12 decimal places") from None
    kinds, ordered_colors = ((4, 1), colors) if first_below else ((3, 2), colors[::-1])
    return _conditional([_case(_comparison(kind, copy.deepcopy(field), cutoff), color)
                         for kind, color in zip(kinds, ordered_colors)])


def _conditional_mode(raw):
    prefix, sep, _ = raw.strip().partition(":")
    mode = prefix.lower()
    return mode if sep and mode in ("match", "rules") else None



def _literal_argument(raw):
    color = raw.strip()
    if not re.fullmatch(_HEX, color):
        raise PbzError("UNSUPPORTED", "match: and rules: require literal #RRGGBB colors")
    return color.upper()


def _author_rules(raw, model):
    if any(re.search(r"[:,<>=\]]", name) for name in re.findall(r"(?:^|,)[^,\[]*\[(.*?)\]\s*(?=[<>=])", raw)):
        raise PbzError("UNSUPPORTED", "rules: use pbz edit for field names containing :, ,, <, >, = or ]")
    parts = [part.strip() for part in raw.split(",")]
    if len(parts) < 2 or not parts[-1].startswith("default:") or any(
            part.startswith("default:") for part in parts[:-1]):
        raise PbzError("UNSUPPORTED", "rules: needs at least one case and exactly one final default: color")
    cases = []
    for part in parts[:-1]:
        match = re.fullmatch(r"([^,:<>=\[\]]*\[[^,:<>=\]]+\])\s*(<>|>=|<=|=|>|<)\s*([^:]*):(.*)", part)
        if not match:
            raise PbzError("UNSUPPORTED", "rules: use [Measure] operator number:#RRGGBB; use pbz edit for "
                                          "field names containing :, ,, <, >, = or ]")
        ref, op, number, color = match.groups()
        if op == "<>":
            raise PbzError("UNSUPPORTED", "rules: operator <> has no verified encoding")
        number = number.strip() + "D"
        if _stored_number({"Literal": {"Value": number}}) is None:
            raise PbzError("UNSUPPORTED", "rules: comparison requires a decimal number without a suffix or exponent")
        try:
            field = _measure_expr(model, ref)["expr"]
        except PbzError:
            raise PbzError("UNSUPPORTED", "rules: field must resolve to a measure") from None
        if _field_name(field) is None:
            raise PbzError("UNSUPPORTED", "rules: field must be a supported measure reference; use pbz edit")
        cases.append(_case(_comparison(_COMPARISONS.index(op), field, number), _literal_argument(color)))
    return _conditional(cases, _color_literal(_literal_argument(parts[-1][8:])))


def _match_background(props, raw):
    pieces = raw.split(":")
    if pieces[0].strip() != "backColor":
        raise PbzError("UNSUPPORTED", "use match:backColor:#RRGGBB:#RRGGBB in candidate order")
    if len(pieces) != 3:
        raise PbzError("UNSUPPORTED", "match: requires two literal #RRGGBB candidates after backColor")
    colors = tuple(_literal_argument(piece) for piece in pieces[1:])
    if colors[0] == colors[1]:
        raise PbzError("BAD_REQUEST", "match: candidate colors must be distinct")
    if "backColor" not in props:
        raise PbzError("UNSUPPORTED", "backColor is absent in the selected entry")
    background = props["backColor"]
    expr = _color_expr(background)
    form = _color_form(expr)
    if form in ("Conditional", "FillRule"):
        exact = _exact_color_expr(background, wrapped=True)
        if not isinstance(exact, dict) or exact.keys() != {form}:
            raise PbzError("UNSUPPORTED", f"backColor {form} has extra members or an unsupported wrapper")
        try:
            return _match_cases(exact[form], colors) if form == "Conditional" else _match_gradient(exact[form], colors)
        except PbzError as err:
            raise PbzError(err.code, f"backColor {form}: {err.detail}") from None
    if form in ("Measure", *_BINDING_FORMS, "binding"):
        label = f" {form}" if form != "binding" else ""
        raise PbzError("UNSUPPORTED", f"backColor has a field-value binding{label}; use pbz edit on the mirror")
    if form in ("Literal", "ThemeDataColor") and _simple_color(_exact_color_expr(background)) is not None:
        raise PbzError("UNSUPPORTED", "backColor is a solid color; set a solid fontColor")
    raise PbzError("UNSUPPORTED", "backColor has an unsupported saved color form")


def _validate_font_target(node):
    expr = _exact_color_expr(node)
    if _simple_color(expr) is not None:
        return
    exact = _exact_color_expr(node, wrapped=True)
    try:
        if isinstance(exact, dict) and exact.keys() == {"Conditional"}:
            _read_cases(exact["Conditional"])
        elif isinstance(exact, dict) and exact.keys() == {"FillRule"}:
            _gradient_parts(exact["FillRule"])
        else:
            form = _color_form(_color_expr(node))
            if form in _BINDING_FORMS:
                raise PbzError("UNSUPPORTED", f"unsupported binding: {form}")
            if form == "binding":
                raise PbzError("UNSUPPORTED", "unsupported binding")
            if form:
                raise PbzError("UNSUPPORTED", f"malformed {form} or unsupported wrapper")
            raise PbzError("UNSUPPORTED", "unsupported saved color form")
    except PbzError as err:
        raise PbzError("UNSUPPORTED", f"fontColor: {err.detail}") from None


def _conditional_splice(text, section, obj, index, props, mode, raw, model):
    from .pathedit import _resolve as resolve_span

    try:
        root = pbir.parse_json(text)
    except pbir.JsonError:
        raise PbzError("REFUSED", "visual cannot be parsed for a byte-preserving fontColor edit") from None
    node, _ = resolve_span(root, ["visual", section, obj, str(index), "properties", "fontColor"], "fontColor")
    selected = text[node.start:node.end]
    if TOKEN_RE.search(selected):
        raise PbzError("UNSUPPORTED", "fontColor: the value holds tokenizer placeholders; edit it through the "
                                      "verb that owns it, or in Desktop")
    if not isinstance(node, pbir.JObj):
        raise PbzError("UNSUPPORTED", "fontColor must be an existing JSON object")
    _validate_font_target(props["fontColor"])
    raw = raw.strip().partition(":")[2]
    value = _match_background(props, raw) if mode == "match" else _author_rules(raw, model)
    if value == props["fontColor"]:
        return text
    return text[:node.start] + json.dumps(value, ensure_ascii=True, separators=(",", ":")) + text[node.end:]


# ---------------------------------------------------------------- targets

def _pages(project) -> tuple[str, list[tuple[str, str]]]:
    pdir = os.path.join(project.mirror_report, "definition", "pages")
    if not os.path.isdir(pdir):
        raise PbzError("NO_MIRROR", "run `pbz pull` first (no report pages in the mirror)")
    out = []
    for pid in sorted(list_names(pdir)):
        pj = os.path.join(pdir, pid, "page.json")
        if os.path.isfile(pj):
            try:
                name = json.loads(read_definition_text(pj)[0]).get("displayName") or pid
            except ValueError:
                name = pid
            out.append((pid, name))
    return pdir, out


def _mirror_rel(project, path: str) -> str:
    return os.path.relpath(path, project.ws.mirror).replace("\\", "/")


def _strict_documents(project, page: str | None, vtype: str | None, all_: bool, include_visuals: bool = True) -> None:
    """Parse candidate page and visual documents before a helper can skip or rename a bad one.

    Opt-in: bookmarks, filters and button links keep the lenient discovery in `targets`.
    """
    pdir = os.path.join(project.mirror_report, "definition", "pages")
    if not os.path.isdir(pdir):
        return
    whole = page is None and bool(vtype or all_)
    chosen = []
    for pid in sorted(list_names(pdir)):
        pj = os.path.join(pdir, pid, "page.json")
        if not os.path.isfile(pj):
            continue
        rel = _mirror_rel(project, pj)
        try:
            doc = json.loads(read_definition_text(pj)[0])
            if not isinstance(doc, dict):
                raise ValueError
            name = doc.get("displayName") or pid
        except (OSError, ValueError, UnicodeDecodeError):
            if whole or (page and page.lower() == pid.lower()):
                raise PbzError("REFUSED", rel)
            continue
        if page and page.lower() not in (pid.lower(), str(name).lower()):
            continue
        chosen.append(pid)
    if not include_visuals:
        return
    for pid in chosen:
        vdir = os.path.join(pdir, pid, "visuals")
        if not os.path.isdir(vdir):
            continue
        for vid in sorted(list_names(vdir)):
            path = os.path.join(vdir, vid, "visual.json")
            if not os.path.isfile(path):
                continue
            rel = _mirror_rel(project, path)
            try:
                doc = json.loads(read_definition_text(path)[0])
                if not isinstance(doc, dict):
                    raise ValueError
            except (OSError, ValueError, UnicodeDecodeError):
                raise PbzError("REFUSED", rel)


def targets(project, page: str | None, visual: str | None, vtype: str | None, all_: bool,
            strict: bool = False) -> list[dict]:
    from .layout import LABELS, _visuals
    if strict:
        _strict_documents(project, page, vtype, all_)
    pdir, pages = _pages(project)
    if page:
        pages = [p for p in pages if page.lower() in (p[0].lower(), str(p[1]).lower())]
        if not pages:
            raise PbzError("NOT_FOUND", f"page {page}")
    elif visual or not vtype:
        raise PbzError("BAD_REQUEST", "give a page (and a visual id or layout label), or --type for every visual of a type")
    out = []
    for pid, pname in pages:
        vis = _visuals(os.path.join(pdir, pid))
        for i, v in enumerate(vis):
            label = LABELS[i] if i < len(LABELS) else "#"
            if visual and visual not in (v["id"], label):
                continue
            if visual and v.get("opaque"):
                if v.get("schema"):
                    raise PbzError("UNSUPPORTED_SCHEMA", f"visual {v['id']} on page {pid} declares visualContainer schema {v['schema']}, which this build does not support")
                raise PbzError("UNSUPPORTED_SCHEMA", f"visual {v['id']} on page {pid} whose $schema declaration is missing or unusable")
            if vtype and v["type"].lower() != vtype.lower():
                continue
            if v["type"] in ("group", "?"):
                continue
            out.append({"page": pname, "id": v["id"], "label": label, "type": v["type"],
                        "path": os.path.join(pdir, pid, "visuals", v["id"], "visual.json")})
    if visual and not out:
        raise PbzError("NOT_FOUND", f"visual {visual} on page {page} (ids and labels: `pbz layout --page`)")
    if page and not visual and not vtype and not all_:
        raise PbzError("BAD_REQUEST", "name a visual, or pass --type <type> or --all for every visual on the page")
    return out


def _parse_key(key: str) -> tuple[str, str, str]:
    """[container.|visual.]object.property"""
    parts = key.strip().split(".")
    where = ""
    if parts and parts[0] in ("container", "visual"):
        where = parts.pop(0)
    if len(parts) != 2 or not all(parts):
        raise PbzError("BAD_REQUEST", f"{key}: use object.property (optionally container. or visual. first)")
    return where, parts[0], parts[1]


def _resolve(ws, project, vt: str, where: str, obj: str, prop: str, conditional=False):
    """('objects' | 'visualContainerObjects', code) or a refusal with close matches."""
    vobjs, _src = _objects_for(ws, project, vt)
    cobjs = catalog()["container"]
    in_v = vobjs is not None and prop in vobjs.get(obj, {})
    in_c = prop in cobjs.get(obj, {})
    if where == "visual" and in_v or (not where and in_v and not in_c):
        return "objects", vobjs[obj][prop]
    if where == "container" and in_c or (not where and in_c):
        return "visualContainerObjects", cobjs[obj][prop]
    if conditional:
        raise PbzError("UNSUPPORTED", _FONT_ONLY)
    pool = [f"{o}.{p}" for o, ps in (vobjs or {}).items() for p in ps] + [f"container.{o}.{p}" for o, ps in cobjs.items() for p in ps]
    near = difflib.get_close_matches(f"{obj}.{prop}", pool, n=4, cutoff=0.6)
    hint = f"; did you mean {', '.join(near)}?" if near else ""
    if vobjs is None:
        hint += " (custom visual without object names: `pbz visual import <file.pbiviz>`)"
    raise PbzError("BAD_REQUEST", f"{vt} has no formatting property {obj}.{prop}{hint}")


# ---------------------------------------------------------------- edit

def _entry(entries: list, selector: dict | None, create: bool) -> dict | None:
    found = None
    for e in entries:
        if isinstance(e, dict) and (e.get("selector") or None) == selector:
            if found is not None:
                raise PbzError("REFUSED", "ambiguous: multiple entries match the requested selector; "
                                          "refusing to guess which one to edit")
            found = e
    if found is not None:
        return found
    if not create:
        return None
    e = {"properties": {}}
    if selector:
        e["selector"] = selector
    entries.append(e)
    return e


def _preserve_schema_spelling(source: str, serialized: str) -> str:
    """Keep the source document's raw $schema literal across a reserialization.

    json.dumps respells string escapes (an authored escaped-slash declaration
    comes back in plain spelling), and the mirror guard compares the
    declaration's raw bytes, so a style rewrite would be refused for a
    spelling change that is not a value change. When both texts parse with
    pbz.pbir and their root $schema values are strings that decode equally,
    splice the source literal into the serialized text; every other input
    (no declaration, a non-string declaration, a text the span parser
    rejects) is returned unchanged.
    """
    try:
        src_root = pbir.parse_json(source)
        out_root = pbir.parse_json(serialized)
    except ValueError:
        return serialized
    if not isinstance(src_root, pbir.JObj) or not isinstance(out_root, pbir.JObj):
        return serialized
    src = src_root.get("$schema")
    out = out_root.get("$schema")
    if not isinstance(src, pbir.JStr) or not isinstance(out, pbir.JStr) or src.value != out.value:
        return serialized
    return serialized[:out.start] + source[src.start:src.end] + serialized[out.end:]


def _series_selector(visual: dict, model, ref: str) -> dict:
    qs = ((visual.get("query") or {}).get("queryState") or {}) if isinstance(visual.get("query"), dict) else {}
    want = ref.strip()
    m = re.match(r"^\s*(?:'((?:[^']|'')+)'|([^\[\]']*?))?\s*\[(.+)\]\s*$", want)
    name = m.group(3).lower() if m else want.lower()
    table = (m.group(1) or m.group(2) or "").replace("''", "'").lower() if m else ""
    for bucket in qs.values() if isinstance(qs, dict) else []:
        for p in (bucket or {}).get("projections") or [] if isinstance(bucket, dict) else []:
            f = p.get("field") or {}
            inner = f.get("Measure") or f.get("Column") or (f.get("Aggregation") or {}).get("Expression", {}).get("Column")
            if not isinstance(inner, dict):
                continue
            ent = ((inner.get("Expression") or {}).get("SourceRef") or {}).get("Entity", "")
            if str(inner.get("Property", "")).lower() == name and (not table or str(ent).lower() == table):
                if p.get("queryRef"):
                    return {"metadata": p["queryRef"]}
    raise PbzError("NOT_FOUND", f"{ref} is not a field of this visual (series formatting needs a projected field)")


class _LazyModel:
    def __init__(self, mirror_model):
        self._mirror_model = mirror_model
        self._model = None

    def __getattr__(self, name):
        if self._model is None:
            self._model = tmdl.load_model(os.path.join(self._mirror_model, "definition"),
                                          root=os.path.dirname(self._mirror_model))
        return getattr(self._model, name)


def run(ws, project, page: str | None = None, visual: str | None = None, sets: list[str] | None = None,
        unsets: list[str] | None = None, vtype: str | None = None, all_: bool = False, state: str | None = None,
        series: str | None = None, show: bool = False) -> dict:
    sets, unsets = list(sets or []), list(unsets or [])
    if not (sets or unsets or show):
        raise PbzError("BAD_REQUEST", "pass --set object.property=value, --unset object.property or --show")
    mutating = bool(sets or unsets)
    tg = targets(project, page, visual, vtype, all_, strict=mutating)
    if series and len(tg) != 1:
        raise PbzError("BAD_REQUEST", "--series formats one visual: name it")
    model = _LazyModel(project.mirror_model)
    parsed = []
    for s in sets:
        key, eq, raw = s.partition("=")
        if not eq:
            raise PbzError("BAD_REQUEST", f"{s}: use object.property=value")
        parsed.append(("set", *_parse_key(key), raw))
    parsed += [("unset", *_parse_key(k), None) for k in unsets]
    from . import images
    img = lambda raw: images.resolve(ws, project, raw)  # noqa: E731
    changed, skipped, files, shown = [], [], [], []
    loaded = []
    for t in tg:
        rel = os.path.relpath(t["path"], ws.mirror).replace("\\", "/")
        try:
            text, bom = read_definition_text(t["path"])
            doc = json.loads(text)
        except (OSError, ValueError, UnicodeDecodeError):
            if mutating:
                raise PbzError("REFUSED", rel)
            raise
        if not isinstance(doc, dict):
            if mutating:
                raise PbzError("REFUSED", rel)
            continue
        loaded.append((t, text, bom, doc, rel))
    pending = []
    for t, text, bom, doc, rel in loaded:
        body = doc.get("visual") if isinstance(doc.get("visual"), dict) else None
        if body is None:
            skipped.append({"visual": t["id"], "reason": "not a visual"})
            continue
        if show:
            shown.append(_show(t, body))
        done, problems = [], []
        spliced = None
        for op, where, obj, prop, raw in parsed:
            conditional = None
            try:
                section, code = _resolve(ws, project, t["type"], where, obj, prop)
                mode = _conditional_mode(raw) if op == "set" else None
                if mode and code == "color":
                    if prop != "fontColor":
                        raise PbzError("UNSUPPORTED", _FONT_ONLY)
                    conditional = mode
                    if len(parsed) != 1:
                        raise PbzError("BAD_REQUEST",
                                       "match: or rules: must be the only --set or --unset in the invocation")
                    if conditional == "match" and not series:
                        raise PbzError("UNSUPPORTED", "match:backColor requires --series")
                selector = _series_selector(body, model, series) if series else None
                if state:
                    allowed = _states(t["type"]).get(obj, [])
                    if state not in allowed:
                        raise PbzError("BAD_REQUEST", f"{t['type']}.{obj} has states {', '.join(allowed) or 'none'}")
                    selector = dict(selector or {}, id=state)
                if op == "set":
                    # Non-creating lookup first: the ambiguity refusal keeps its original precedence
                    # over the clash check and encode(), and nothing is created yet.
                    entries = (body.get(section) or {}).get(obj) or []
                    e = _entry(entries, selector, False)
                    if conditional == "rules" and e is None and selector is None and len(entries) == 1:
                        # Rules can replace the sole series entry when there is no unscoped entry.
                        only = entries[0]
                        tagged = only.get("selector") if isinstance(only, dict) else None
                        if isinstance(tagged, dict) and tagged.keys() == {"metadata"}:
                            e = only
                    props = (e or {}).get("properties") or {}
                    if conditional:
                        if not isinstance(props, dict) or prop not in props:
                            raise PbzError("UNSUPPORTED", "fontColor is absent; set a solid fontColor first "
                                                          "(that set re-serializes the visual)")
                        index = next(i for i, entry in enumerate(entries) if entry is e)
                        spliced = _conditional_splice(text, section, obj, index, props, conditional, raw, model)
                        if spliced != text:
                            done.append(f"{'container.' if section == 'visualContainerObjects' else ''}{obj}.{prop}")
                        continue
                    if code == "color" and prop in props and _simple_color(_exact_color_expr(props[prop])) is None:
                        hint = "match:, rules:, --unset or pbz edit" if prop == "fontColor" else "--unset or pbz edit"
                        raise PbzError("UNSUPPORTED", f"{obj}.{prop}: refusing to overwrite the saved color; use {hint}")
                if op == "set" and code == "image":
                    # {"image": {name, url, scaling}}: Microsoft's validator reads a nested key that is also a
                    # property of the same object (plotArea.url, fillCustom.url) as misplaced and rejects it
                    pool = (catalog()["container"] if section == "visualContainerObjects"
                            else _objects_for(ws, project, t["type"])[0] or {}).get(obj, {})
                    clash = sorted(set(pool) & {"image", "name", "url", "scaling"} - {prop})
                    if clash:
                        raise PbzError("UNSUPPORTED", f"{obj}.{prop}: Microsoft's report validator rejects an image "
                                                      f"here ({obj} also has a {', '.join(clash)} property); set this "
                                                      "image in Desktop")
                if op == "set":
                    # Every fallible step (the clash check above and encode here) completes before any
                    # structure is created, so a refused op leaves no empty section, bucket, or entry.
                    value = encode(code, raw, model, image_ref=img)
                    bucket = body.setdefault(section, {})
                    entries = bucket.setdefault(obj, [])
                    if e is None:
                        e = _entry(entries, selector, True)
                    e.setdefault("properties", {})[prop] = value
                    done.append(f"{'container.' if section == 'visualContainerObjects' else ''}{obj}.{prop}")
                elif op != "set":
                    bucket = body.get(section) or {}
                    entries = bucket.get(obj) or []
                    e = _entry(entries, selector, False)
                    if e is not None and prop in (e.get("properties") or {}):
                        del e["properties"][prop]
                        if not e["properties"] and set(e) <= {"properties", "selector"}:
                            entries.remove(e)
                        if not entries:
                            bucket.pop(obj, None)
                        if not bucket:
                            body.pop(section, None)
                        done.append(f"-{'container.' if section == 'visualContainerObjects' else ''}{obj}.{prop}")
            except PbzError as err:
                if conditional or len(tg) == 1:
                    raise
                problems.append(err.detail or err.code)
        if done:
            rewritten = spliced if spliced is not None else _preserve_schema_spelling(
                text, json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
            pending.append((t["path"], rewritten, bom))
            files.append(rel)
            changed.append({"page": t["page"], "visual": t["id"], "label": t["label"], "type": t["type"], "changes": done})
        if problems:
            skipped.append({"page": t["page"], "visual": t["id"], "type": t["type"], "reasons": sorted(set(problems))[:3]})
    if pending:
        commit_bytes([("write", path, new, bom) for path, new, bom in pending])
    out = {"verb": "style", "project": project.name, "changed": changed, "files": files}
    if skipped:
        out["skipped"] = skipped
    if show:
        out["formatting"] = shown
    if changed:
        out["next"] = "pbz validate, then pbz push --reload (report-only change)"
    return out


# ---------------------------------------------------------------- page canvas

CANVAS_OBJECTS = {"background": "background", "canvas": "background", "wallpaper": "outspace", "outspace": "outspace"}
CANVAS_LABEL = {"background": "background", "outspace": "wallpaper"}
CANVAS_PROPS = ("color", "transparency", "image", "scaling")


def _canvas_key(key: str) -> tuple[str, str]:
    parts = key.strip().split(".")
    if len(parts) != 2 or parts[0].lower() not in CANVAS_OBJECTS or parts[1] not in CANVAS_PROPS:
        raise PbzError("BAD_REQUEST", f"{key}: page formatting is background.<p> or wallpaper.<p>, "
                                      f"p = {', '.join(CANVAS_PROPS)}")
    return CANVAS_OBJECTS[parts[0].lower()], parts[1]


def _canvas_rows(doc: dict) -> list[str]:
    rows = []
    for obj in ("background", "outspace"):
        for e in (doc.get("objects") or {}).get(obj) or []:
            for prop, val in sorted(((e or {}).get("properties") or {}).items()):
                rows.append(f"{CANVAS_LABEL[obj]}.{prop} = {decode(val)}")
    return rows


def run_canvas(ws, project, page: str | None = None, sets: list[str] | None = None, unsets: list[str] | None = None,
               all_: bool = False, show: bool = False) -> dict:
    """Page canvas formatting (page.json objects): background (canvas) and wallpaper (outspace) color,
    transparency (0-100) and image (a registered image, with scaling fit, fill or normal)."""
    from . import images
    sets, unsets = list(sets or []), list(unsets or [])
    if not (sets or unsets or show):
        raise PbzError("BAD_REQUEST", "pass --set background.color=#RRGGBB (wallpaper.image=<item>, ...), --unset or --show")
    pdir, pages = _pages(project)
    if page:
        pages = [p for p in pages if page.lower() in (p[0].lower(), str(p[1]).lower())]
        if not pages:
            raise PbzError("NOT_FOUND", f"page {page}")
    elif not all_:
        raise PbzError("BAD_REQUEST", "--canvas formats one page (name it) or every page (--all)")
    mutating = bool(sets or unsets)
    if mutating:
        _strict_documents(project, page, None, bool(all_), include_visuals=False)
    parsed = []
    for s in sets:
        key, eq, raw = s.partition("=")
        if not eq:
            raise PbzError("BAD_REQUEST", f"{s}: use object.property=value")
        parsed.append(("set", *_canvas_key(key), raw.strip()))
    parsed += [("unset", *_canvas_key(k), None) for k in unsets]
    if any(op == "set" and prop == "color" and _conditional_mode(raw)
           for op, _obj, prop, raw in parsed):
        raise PbzError("UNSUPPORTED", _FONT_ONLY)
    parsed.sort(key=lambda p: p[2] == "scaling")  # an image set in the same call comes first
    model = _LazyModel(project.mirror_model)
    changed, files, shown, notes = [], [], [], []
    loaded = []
    for pid, pname in pages:
        path = os.path.join(pdir, pid, "page.json")
        rel = os.path.relpath(path, ws.mirror).replace("\\", "/")
        try:
            text, bom = read_definition_text(path)
            doc = json.loads(text)
        except (OSError, ValueError, UnicodeDecodeError):
            if mutating:
                raise PbzError("REFUSED", rel)
            raise
        if not isinstance(doc, dict):
            if mutating:
                raise PbzError("REFUSED", rel)
            continue
        loaded.append((path, pname, text, bom, doc, rel))
    pending = []
    for path, pname, text, bom, doc, rel in loaded:
        if show:
            shown.append({"page": pname, "properties": _canvas_rows(doc)})
        done = []
        for op, obj, prop, raw in parsed:
            label = f"{CANVAS_LABEL[obj]}.{prop}"
            objects = doc.setdefault("objects", {}) if op == "set" else doc.get("objects") or {}
            entries = objects.setdefault(obj, []) if op == "set" else objects.get(obj) or []
            e = _entry(entries, None, op == "set")
            if op == "set":
                props = e.setdefault("properties", {})
                if prop == "color":
                    if "color" in props and _simple_color(_exact_color_expr(props["color"])) is None:
                        raise PbzError("UNSUPPORTED", f"{label}: refusing to overwrite the saved color; "
                                                      "use --unset or pbz edit")
                    if raw.lower().startswith("measure:"):
                        raise PbzError("UNSUPPORTED", "Desktop does not evaluate field values for canvas or wallpaper "
                                                      "colors: use #RRGGBB or theme:<n>")
                    props["color"] = _color(raw, model)
                elif prop == "transparency":
                    try:
                        ok = 0 <= float(raw) <= 100
                    except ValueError:
                        ok = False
                    if not ok:
                        raise PbzError("BAD_REQUEST", "transparency is 0 (opaque) to 100 (invisible)")
                    props["transparency"] = _lit(_num(raw))
                elif prop == "image":
                    item = images.resolve(ws, project, raw)
                    old = ((props.get("image") or {}).get("image") or {}).get("scaling")
                    val = images.composite(item, None if old else "Fit")
                    if old:
                        val["image"]["scaling"] = old  # keep the fit the page had
                    props["image"] = val
                    if "transparency" not in props and not any(p[2] == "transparency" and p[0] == "set" and p[1] == obj
                                                               for p in parsed):
                        props["transparency"] = _lit("0D")
                        notes.append(f"{CANVAS_LABEL[obj]}.transparency set to 0 so the image shows")
                else:  # scaling of the image
                    img = (props.get("image") or {}).get("image")
                    if not isinstance(img, dict):
                        raise PbzError("BAD_REQUEST", f"{CANVAS_LABEL[obj]} has no image: set {CANVAS_LABEL[obj]}.image first")
                    mode = images.SCALING.get(raw.lower())
                    if mode is None:
                        raise PbzError("BAD_REQUEST", f"{raw}: scaling is fit, fill or normal")
                    img["scaling"] = _lit(f"'{mode}'")
                done.append(label)
            elif e is not None:
                props = e.get("properties") or {}
                if prop == "scaling":
                    img = (props.get("image") or {}).get("image")
                    if isinstance(img, dict) and img.pop("scaling", None) is not None:
                        done.append("-" + label)
                elif prop in props:
                    del props[prop]
                    done.append("-" + label)
                if not props and set(e) <= {"properties"}:
                    entries.remove(e)
                if not entries:
                    objects.pop(obj, None)
                if not objects:
                    doc.pop("objects", None)
        if done:
            pending.append((path, json.dumps(doc, indent=2, ensure_ascii=False) + ("\n" if text.endswith("\n") else ""), bom))
            files.append(rel)
            changed.append({"page": pname, "changes": done})
    if pending:
        commit_bytes([("write", path, new, bom) for path, new, bom in pending])
    out = {"verb": "style", "target": "canvas", "project": project.name, "changed": changed, "files": files}
    if notes:
        out["notes"] = sorted(set(notes))
    if show:
        out["formatting"] = shown
    if changed:
        out["next"] = "pbz validate, then pbz push --reload (report-only change)"
    return out


def _show(t: dict, body: dict) -> dict:
    rows = []
    visual_objects = catalog()["visuals"].get(t["type"], {})
    for section, prefix in (("objects", ""), ("visualContainerObjects", "container.")):
        catalog_objects = catalog()["container"] if prefix else visual_objects
        objects = body.get(section)  # an opaque mirror token instead of an object reads as empty
        for obj, entries in sorted((objects if isinstance(objects, dict) else {}).items()):
            for e in entries if isinstance(entries, list) else []:
                if not isinstance(e, dict):
                    continue
                sel = e.get("selector")
                tag = ""
                if isinstance(sel, dict):
                    tag = " [" + ", ".join(f"{k}={v}" for k, v in sel.items() if k in ("metadata", "id")) + \
                          (" data" if "data" in sel else "") + "]"
                props = e.get("properties")
                for prop, val in sorted((props if isinstance(props, dict) else {}).items()):
                    try:
                        shown = decode(val, catalog_objects.get(obj, {}).get(prop))
                    except (AttributeError, OverflowError):  # a malformed expr member, or a float overflow
                        shown = "(complex)"
                    rows.append(f"{prefix}{obj}.{prop}{tag} = {shown}")
    return {"page": t["page"], "visual": t["id"], "label": t["label"], "type": t["type"], "properties": rows[:200]}


def list_(ws, project, vtype: str, obj: str | None = None) -> dict:
    from . import visuals
    vt = visuals.core_name(vtype) or vtype
    vobjs, source = _objects_for(ws, project, vt)
    cobjs = catalog()["container"]

    def fmt(props):
        return {p: (c if isinstance(c, str) else "one of: " + ", ".join(str(v) for v in c)) for p, c in props.items()}

    if obj:
        hit_v = (vobjs or {}).get(obj)
        hit_c = cobjs.get(obj)
        if hit_v is None and hit_c is None:
            raise PbzError("NOT_FOUND", f"{vt} has no formatting object {obj}")
        out = {"verb": "style", "action": "list", "type": vt, "object": obj}
        if hit_v is not None:
            out["visual"] = fmt(hit_v)
        if hit_c is not None:
            out["container"] = fmt(hit_c)
        states = _states(vt).get(obj)
        if states:
            out["states"] = states
        return out
    return {"verb": "style", "action": "list", "type": vt, "source": source,
            "visual_objects": sorted(vobjs or {}), "container_objects": sorted(cobjs),
            "states": _states(vt) or {}, "next": f"pbz style --list --type {vt} --object <name> for its properties"}
