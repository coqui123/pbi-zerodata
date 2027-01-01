"""Report images and embedded image payloads, on a copy of the Desktop-made fixture:

- pull hides embedded images: a base64 image in a custom theme, an SVG image URL in a theme, a base64
  image inside a text box and a base64 logo inside a DAX SVG measure become «payload:image#n» tokens; the
  readable parts stay; pushes restore every byte;
- `pbz image add` checks the file type from its header (PNG, JPEG, GIF, BMP, SVG; SVG without scripts or
  DTDs), refuses other files, reuses identical bytes, stages the file and registers it in report.json;
- `pbz style --canvas` (background / wallpaper color, transparency, image, scaling), image properties of
  visuals (plotArea.image, button fill.image, a web image URL), `pbz add visual image`;
- the integrity checks (flat image property, unregistered reference, missing file, bad item name,
  package type), push installing staged files and Microsoft's validator, `pbz image remove` (in use,
  then removed by push with a backup), and a deleted visual's folder leaving no empty directory.

Run: python tests/test_images.py
"""
from __future__ import annotations

import builtins
import hashlib
import inspect
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import zlib
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

from pbz import author, common, images, mirror, pbircheck, repair, style, tokens, validate  # noqa: E402
from pbz.common import PbzError  # noqa: E402

B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
MARKS = {"theme": "CANARYIMGTHEME", "svg": "CANARYSVGTHEME", "text": "CANARYIMGTEXT", "dax": "CANARYIMGDAX"}


def validate_problems(findings):
    return ["validate"] if findings is None or any(f.get("severity") == "error" for f in findings) else []


def final_push_problems(result):
    return ["nothing left to push"] if result != "NOTHING_TO_PUSH" else []


def marks_problems(texts, outputs):
    serialized = json.dumps(outputs, ensure_ascii=False, default=str)
    missing = {key for key, mark in MARKS.items() if mark not in serialized}
    if missing:
        for text in texts:
            missing = {key for key in missing if MARKS[key] not in text}
            if not missing:
                break
            del text  # Release this file before reading the next one.
    return [key for key in MARKS if key not in missing]


def png(w: int, h: int, rgb=(30, 80, 160)) -> bytes:
    raw = b"".join(b"\x00" + bytes(rgb) * w for _ in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def jpeg(w: int, h: int) -> bytes:
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof0 = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, h, w, 1) + b"\x01\x11\x00"
    return b"\xff\xd8" + app0 + sof0 + b"\xff\xd9"


def gif(w: int, h: int) -> bytes:
    return b"GIF89a" + struct.pack("<HH", w, h) + b"\x00\x00\x00;"


def bmp(w: int, h: int) -> bytes:
    return b"BM" + struct.pack("<IHHI", 0, 0, 0, 54) + struct.pack("<Iii", 40, w, -h) + b"\x00" * 28


def load(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def save(path, doc):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")


def text_of(path) -> str:
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def sha(path) -> str | None:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except FileNotFoundError:
        return None


THEME_PNG = f"data:image/png;base64,{MARKS['theme']}{B64}"
THEME_SVG = ("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'><text>"
             f"{MARKS['svg']}</text></svg>")


def plant(root: str) -> None:
    """Embedded images in the real fixture copy: custom theme, text box, DAX SVG measure."""
    rep = os.path.join(root, "Canary.Report")
    rj_path = os.path.join(rep, "definition", "report.json")
    rj = load(rj_path)
    rj["themeCollection"]["customTheme"] = {"name": "Corp.json", "type": "RegisteredResources",
                                            "reportVersionAtImport": rj["themeCollection"]["baseTheme"].get("reportVersionAtImport")}
    rj["resourcePackages"].append({"name": "RegisteredResources", "type": "RegisteredResources",
                                   "items": [{"name": "Corp.json", "path": "Corp.json", "type": "CustomTheme"}]})
    save(rj_path, rj)
    theme = {"name": "Corp.json", "dataColors": ["#1F4E79", "#2E75B6"],
             "visualStyles": {
                 "page": {"*": {"background": [{"image": {"name": "bg", "scaling": "Fit",
                                                          "url": f"data:image/png;base64,{MARKS['theme']}{B64}"}}]}},
                 "actionButton": {"*": {"icon": [{"image": {"name": "icon", "url":
                                         "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'><text>"
                                         f"{MARKS['svg']}</text></svg>"}}]}}}}
    os.makedirs(os.path.join(rep, "StaticResources", "RegisteredResources"))
    save(os.path.join(rep, "StaticResources", "RegisteredResources", "Corp.json"), theme)
    tb = os.path.join(rep, "definition", "pages", "530d248092b44ccf9450", "visuals", "e9a4b1c7d3f8260e1b7a", "visual.json")
    doc = load(tb)
    runs = doc["visual"]["objects"]["general"][0]["properties"]["paragraphs"][0]["textRuns"]
    runs.append({"value": f"Logo data:image/png;base64,{MARKS['text']}{B64} end"})
    runs.append({"value": "Data: quarterly view"})  # plain words, not a data: URI
    save(tb, doc)
    hours = os.path.join(root, "Canary.SemanticModel", "definition", "tables", "Hours.tmdl")
    with open(hours, encoding="utf-8") as f:
        t = f.read()
    svg = ("\tmeasure 'Logo SVG' = \"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'>"
           f"<image href='data:image/png;base64,{MARKS['dax']}{B64}'/></svg>\"\n"
           "\t\tlineageTag: 5d1c2a77-0b8e-4c7e-9a3f-2f6f1c0e9b11\n\n")
    t = t.replace("\tmeasure 'Active Hours'", svg + "\tmeasure 'Active Hours'", 1)
    with open(hours, "w", encoding="utf-8", newline="\n") as f:
        f.write(t)


class ImageTests(unittest.TestCase):
    """Each section uses a fresh fixture and stages the preceding lifecycle sections."""
    def check(self, cond, msg):
        self.assertTrue(cond, msg)

    def refused(self, fn, *args, code, **kw):
        with self.assertRaises(PbzError) as caught:
            fn(*args, **kw)
        self.check(caught.exception.code == code, f"{fn.__name__}: wrong refusal code")

    def parse_json(self, text):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            self.fail("expected valid JSON")

    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="pbzimages-"))
        root = os.path.join(tmp, "ws")
        shutil.copytree(os.path.join(SKILL, "tests", "fixture"), root)
        plant(root)
        ws = common.Workspace(root)
        ws.private = os.path.join(tmp, "private")
        project = ws.project()

        self.tmp, self.ws, self.project = tmp, ws, project
        self.root = root
        self.outputs = []

    def collect(self, result):
        self.outputs.append(result)
        texts = (text_of(os.path.join(cur, name))
                 for cur, _dirs, files in os.walk(self.ws.mirror) for name in files)
        return marks_problems(texts, self.outputs)

    def test_t51_14_marks_scan_single_pass_and_stops_after_all_marks(self):
        texts = [f"prefix {mark} suffix" for mark in MARKS.values()]
        with self.subTest(mechanism="iterator"):
            self.assertEqual(marks_problems(iter(texts), []), list(MARKS))
        seen = []

        def unreadable_tail():
            seen.append("read")
            yield " ".join(texts)
            raise OSError("synthetic unreadable tail")

        with self.subTest(mechanism="unreadable tail"):
            try:
                problems = marks_problems(unreadable_tail(), [])
            except OSError as exc:
                self.fail(str(exc))
            self.assertEqual(seen, ["read"])
            self.assertEqual(problems, list(MARKS))
        with self.subTest(mechanism="output serialization"):
            self.assertEqual(marks_problems(iter(()), [{"value": texts[-1]}]), ["dax"])

    def test_t51_14_collect_bounds_peak_file_text(self):
        import gc
        import tracemalloc

        root = Path(self.ws.mirror)
        root.mkdir()
        for number in range(20):
            (root / f"fixture{number}.txt").write_bytes(b"x" * (200 * 1024))
        gc.collect()
        tracemalloc.start()
        try:
            problems = self.collect(None)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(problems, [])
        self.assertLessEqual(peak, 600 * 1024)

    def test_t51_14_collect_checks_complete_marks_per_file(self):
        root = Path(self.ws.mirror)
        root.mkdir()
        a, b = root / "a.txt", root / "b.txt"
        mark = MARKS["theme"]
        a.write_text(mark[:5], encoding="utf-8")
        b.write_text(mark[5:], encoding="utf-8")
        with self.subTest(case="split canary"):
            with patch.object(os, "walk", return_value=[(str(root), [], [a.name, b.name])]):
                self.assertEqual(self.collect(None), [])
        b.write_text(mark, encoding="utf-8")
        self.assertEqual(self.collect({"value": MARKS["dax"]}), ["theme", "dax"])

    def test_t51_14_clean_integrity_calls_pbircheck_once(self):
        class EndOfCleanCheck(Exception):
            pass

        with patch.object(self, "_visuals", return_value=(None,) * 8), \
                patch.object(pbircheck, "run", return_value=[]) as run, \
                patch(__name__ + ".text_of", side_effect=EndOfCleanCheck), \
                self.assertRaises(EndOfCleanCheck):
            self._integrity()
        self.assertEqual(run.call_count, 1)

    def _scan_live_pull(self):
        result = mirror.pull(self.ws, self.project)
        return result, self.collect(result)

    def _embedded_pull(self):
        check = self.check
        root, project = self.root, self.project
        pull, pull_problems = self._scan_live_pull()
        check(os.path.isdir(project.mirror_report), "pull did not create the report mirror")
        check(not pull.get("lossy_files"), f"lossy files after pull: {pull.get('lossy_files')}")
        rep = os.path.join(root, "Canary.Report")
        mrep = project.mirror_report
        for k in pull_problems:
            check(False, f"embedded image ({k}) visible in the mirror")
        mtheme = text_of(os.path.join(mrep, "StaticResources", "RegisteredResources", "Corp.json"))
        check(mtheme.count("«payload:image#") == 2, f"theme images not tokenized: {mtheme[:300]}")
        check('"#1F4E79"' in mtheme and '"scaling": "Fit"' in mtheme, "theme colors / scaling should stay readable")
        self.parse_json(mtheme)
        mtb = text_of(os.path.join(mrep, "definition", "pages", "530d248092b44ccf9450", "visuals", "e9a4b1c7d3f8260e1b7a", "visual.json"))
        check("Logo «payload:image#" in mtb and "» end" in mtb, "text box: the image should be cut out, the words kept")
        check('"Data: quarterly view"' in mtb, "plain text starting with 'Data:' must stay readable")
        mhours = text_of(os.path.join(project.mirror_model, "definition", "tables", "Hours.tmdl"))
        check("<image href='«payload:image#" in mhours and "data:image/svg+xml;utf8,<svg" in mhours,
              "DAX SVG measure: the template should stay readable, the logo hidden")
        return rep, mrep, mtheme, mtb, mhours

    def _theme_edit(self, edit):
        rep, mrep, text, _, _ = self._embedded_pull()
        rel = os.path.join("StaticResources", "RegisteredResources", "Corp.json")
        real, mirror_path = os.path.join(rep, rel), os.path.join(mrep, rel)
        styles = self.parse_json(text)["visualStyles"]
        png = styles["page"]["*"]["background"][0]["image"]["url"]
        svg = styles["actionButton"]["*"]["icon"][0]["image"]["url"]
        tokens = re.findall(r"«payload:image#\d+»", text)
        self.check(len(set(tokens)) == 2 and set(tokens) == {png, svg}, "expected distinct theme tokens")
        edited = edit(text, png, svg)
        with open(mirror_path, "w", encoding="utf-8") as handle:
            handle.write(edited)
        return real, mirror_path

    def test_renumbered_theme_token(self):
        # Regression lock: unknown tokens already refuse before validation.
        unknown = "«payload:image#999»"

        def renumber(text, png, svg):
            self.check(unknown not in text, "replacement token already present")
            return text.replace(svg, unknown)

        real, mirror_path = self._theme_edit(renumber)
        before = sha(real)
        self.assertIsNotNone(before)
        result = mirror.push(self.ws, self.project)
        self.assertEqual(result["result"], "UNKNOWN_TOKEN")
        self.assertEqual(result["tokens"], [unknown])
        self.assertEqual(sha(real), before)
        self.check(unknown in text_of(mirror_path), "refusal repaired the mirror edit")

    def _assert_theme_edit(self, edit, expected_png, expected_svg):
        real, _ = self._theme_edit(edit)
        result = mirror.push(self.ws, self.project)
        self.assertEqual(result["result"], "PUSHED")
        styles = load(real)["visualStyles"]
        self.check(styles["page"]["*"]["background"][0]["image"]["url"] == expected_png,
                   "unexpected background URL after token edit")
        self.check(styles["actionButton"]["*"]["icon"][0]["image"]["url"] == expected_svg,
                   "unexpected icon URL after token edit")

    def test_deleted_theme_token(self):
        self._assert_theme_edit(lambda text, png, svg: text.replace(svg, ""), THEME_PNG, "")

    def test_duplicated_theme_token(self):
        self._assert_theme_edit(lambda text, png, svg: text.replace(svg, svg + svg), THEME_PNG, THEME_SVG * 2)

    def test_duplicated_inner_literal_restores_value_and_raw_payload_exact(self):
        tm = tokens.TokenMap(self.enterContext(tempfile.TemporaryDirectory(prefix="pbz-inner-")))
        # a duplicated lit token restores the escaped value, never the stored literal spelling
        records = [
            ("Label", "it's \"q\"", "string", "'it''s \"q\"'", 'it\'s \\"q\\"'),
            ("Count", 12, "int", "12L", "12"),
            ("Ratio", 3.5, "double", "3.5D", "3.5"),
            ("When", "2024-01-02T03:04:05Z", "datetimeoffset", "datetimeoffset'2024-01-02T03:04:05Z'",
             "2024-01-02T03:04:05Z"),
        ]
        for label, value, vtype, raw, shown in records:
            with self.subTest(vtype=vtype):
                tok = tm.lit(label, value, vtype, "pbir_full", json.dumps(raw))
                self.assertEqual(tokens.detokenize_pbir(f"x {tok} y {tok}", tm), (f"x {shown} y {shown}", []))
        # a duplicated raw payload restores its noncanonical escapes verbatim, not re-encoded
        for label, raw in [
            ("Url", '"\\u0027https:\\/\\/x\\/a\\u0027"'),
            ("Uni", '"\\u0027\\u0041\\u00e9\\u0027"'),
            ("Mixed", '"' + "'" + r'A\/\"' + "'" + '"'),
        ]:
            with self.subTest(label=label):
                tok = tm.raw("payload:" + label, raw, "pbir_full")
                self.assertEqual(tokens.detokenize_pbir(f"x {tok} y {tok}", tm),
                                 (f"x {raw[1:-1]} y {raw[1:-1]}", []))
        # free-text interpolation: lit tokens inside title text restore the value
        # (North unquoted, 12, 3.5), once or repeated
        tok = tm.lit("Region", "North", "string", "pbir_full", json.dumps("'North'"))
        self.assertEqual(tokens.detokenize_pbir(f"Sales in {tok} region", tm),
                         ("Sales in North region", []))
        self.assertEqual(tokens.detokenize_pbir(f"{tok} beats {tok}", tm), ("North beats North", []))
        for label, value, vtype, raw, shown in [("Qty", 12, "int", "12L", "12"),
                                                ("Rate", 3.5, "double", "3.5D", "3.5")]:
            with self.subTest(single=vtype):
                tok = tm.lit(label, value, vtype, "pbir_full", json.dumps(raw))
                self.assertEqual(tokens.detokenize_pbir(f"x {tok} y", tm), (f"x {shown} y", []))
        # a duplicated raw payload whose stored full raw is not a valid JSON string literal
        # falls back to the escaped value instead of raising: valid JSON but not a string,
        # malformed, and a non-string stored raw (corrupted map)
        not_str = tm.raw("payload:NotStr", "12", "pbir_full", 'n"3')
        broken = tm.raw("payload:Broken", '"bad"tail"', "pbir_full", 'v"1')
        corrupt = tm.raw("payload:Corrupt", '"w"', "pbir_full", 'w"2')
        tm.data["tokens"][corrupt]["raws"]["pbir_full"] = 12
        for tok, shown in [(not_str, 'n\\"3'), (broken, 'v\\"1'), (corrupt, 'w\\"2')]:
            with self.subTest(fallback=tok):
                self.assertEqual(tokens.detokenize_pbir(f"x {tok} y {tok}", tm), (f"x {shown} y {shown}", []))

    def test_filter_literal_and_title_text_round_trip_byte_identical(self):
        # End to end: North as a filter literal beside a title that is exactly 'North' or
        # embeds it ('Sales in North region') tokenizes, hides every North and detokenizes
        # back to the exact original bytes, with the token sharing stated explicitly.
        class RegionClassifier:
            mode = "heuristic"

            def literal(self, value, vtype, column):
                return "Region" if value == "North" else None

            def free_text(self, text, numbers=False):
                return [(m.start(), m.end(), "Region") for m in re.finditer("North", text)]

            def label(self, table, column):
                return "Region"

            def column_class(self, table, column):
                return "unknown"

            def _specific(self, value):
                return False

        def field(alias):
            return {"Column": {"Expression": {"SourceRef": {"Source": alias} if alias else {"Entity": "Sales"}},
                               "Property": "Region"}}

        def literal(value):
            return {"expr": {"Literal": {"Value": value}}}

        relpath = "definition/pages/p/visuals/v1/visual.json"
        for title, shared in (("'North'", True), ("'Sales in North region'", False)):
            with self.subTest(title=title):
                body = {
                    "$schema": tokens.PBIR_SCHEMA_PREFIX + "visualContainer/2.4.0/schema.json",
                    "name": "v1",
                    "visual": {
                        "visualType": "card",
                        "visualContainerObjects": {"title": [{"properties": {"text": literal(title)}}]},
                    },
                    "filterConfig": {"filters": [{
                        "name": "regionFilter", "type": "Categorical", "field": field(None),
                        "filter": {"Version": 2, "From": [{"Name": "s", "Entity": "Sales", "Type": 0}],
                                   "Where": [{"Condition": {"In": {
                                       "Expressions": [field("s")],
                                       "Values": [[{"Literal": {"Value": "'North'"}}]],
                                   }}}]},
                    }]},
                }
                text = json.dumps(body, indent=2, ensure_ascii=False)
                tm = tokens.TokenMap(self.enterContext(tempfile.TemporaryDirectory(prefix="pbz-north-")))
                out = tokens.tokenize_pbir(text, relpath, None, RegionClassifier(), tm)
                self.assertNotIn("North", out)
                self.assertEqual(len(re.findall(r"«Region#\d+»", out)), 2)
                tokenized = json.loads(out)
                filter_tok = (tokenized["filterConfig"]["filters"][0]["filter"]["Where"][0]
                              ["Condition"]["In"]["Values"][0][0]["Literal"]["Value"])
                title_raw = (tokenized["visual"]["visualContainerObjects"]["title"][0]
                             ["properties"]["text"]["expr"]["Literal"]["Value"])
                self.assertRegex(filter_tok, r"\A«Region#\d+»\Z")
                filter_rec = tm.get(filter_tok)
                self.assertEqual((filter_rec["kind"], filter_rec["value"], filter_rec["raws"]),
                                 ("lit", "North", {"pbir_full": json.dumps("'North'")}))
                if shared:
                    # The whole title literal is the same value: one shared literal token.
                    self.assertEqual(title_raw, filter_tok)
                else:
                    # Embedded North gets its own inner token. Sharing the filter's literal
                    # token would restore the quoted 'North' inside the title text.
                    match = re.fullmatch(r"'Sales in («Region#\d+») region'", title_raw)
                    self.assertIsNotNone(match, title_raw)
                    title_tok = match.group(1)
                    self.assertNotEqual(title_tok, filter_tok)
                    title_rec = tm.get(title_tok)
                    self.assertEqual((title_rec["kind"], title_rec["value"], title_rec["raws"]),
                                     ("raw", "North", {"pbir_inner": "North"}))
                restored, unknown = tokens.detokenize_pbir(out, tm)
                self.assertEqual(unknown, [])
                self.assertEqual(restored.encode("utf-8"), text.encode("utf-8"))
                # Tokenizing the same bytes again reuses the same tokens.
                self.assertEqual(tokens.tokenize_pbir(text, relpath, None, RegionClassifier(), tm), out)

    def test_swapped_theme_tokens(self):
        def swap(text, png, svg):
            return re.sub(r"«payload:image#\d+»", lambda match: svg if match.group() == png else png, text)

        self._assert_theme_edit(swap, THEME_SVG, THEME_PNG)

    def test_embedded_hidden_round_trip(self):
        check, collect = self.check, self.collect
        root, ws, project = self.root, self.ws, self.project
        rep, mrep, mtheme, mtb, mhours = self._embedded_pull()

        # round trip: edits next to the tokens restore every byte of the payloads
        t = self.parse_json(mtheme)
        t["dataColors"][1] = "#C55A11"
        save(os.path.join(mrep, "StaticResources", "RegisteredResources", "Corp.json"), t)
        doc = self.parse_json(mtb)
        doc["position"]["x"] = doc["position"]["x"] + 10
        save(os.path.join(mrep, "definition", "pages", "530d248092b44ccf9450", "visuals", "e9a4b1c7d3f8260e1b7a", "visual.json"), doc)
        with open(os.path.join(project.mirror_model, "definition", "tables", "Hours.tmdl"), "w", encoding="utf-8", newline="\n") as f:
            f.write(mhours.replace("\t\tlineageTag: 5d1c2a77-0b8e-4c7e-9a3f-2f6f1c0e9b11",
                                   "\t\tdisplayFolder: Images\n\t\tlineageTag: 5d1c2a77-0b8e-4c7e-9a3f-2f6f1c0e9b11"))
        r = mirror.push(ws, project)
        check(r.get("result") == "PUSHED", f"push of edits next to payload tokens: {r.get('result')} {r.get('findings')}")
        for k in collect(r):
            check(False, f"embedded image ({k}) visible after push")
        rt = load(os.path.join(rep, "StaticResources", "RegisteredResources", "Corp.json"))
        check(rt["visualStyles"]["page"]["*"]["background"][0]["image"]["url"] == THEME_PNG
              and rt["visualStyles"]["actionButton"]["*"]["icon"][0]["image"]["url"] == THEME_SVG
              and rt["dataColors"][1] == "#C55A11", "theme payloads not restored exactly")
        check(f"Logo data:image/png;base64,{MARKS['text']}{B64} end" in text_of(
            os.path.join(rep, "definition", "pages", "530d248092b44ccf9450", "visuals", "e9a4b1c7d3f8260e1b7a", "visual.json")),
            "text box payload not restored")
        real_hours = text_of(os.path.join(root, "Canary.SemanticModel", "definition", "tables", "Hours.tmdl"))
        check(f"base64,{MARKS['dax']}{B64}'/></svg>\"" in real_hours and "displayFolder: Images" in real_hours,
              "DAX payload not restored")

    def test_t51_4_pull_probe(self):
        check = self.check
        outputs = self.outputs
        with patch.object(mirror, "pull", return_value={"value": MARKS["dax"]}):
            _, probe = self._scan_live_pull()
        outputs.pop()
        check(probe == ["dax"], "T51-4 witness: MARKS in a command result must be flagged")

    def _assets(self):
        tmp = self.tmp
        assets = os.path.join(tmp, "assets")
        os.makedirs(assets)

        def asset(name, data):
            p = os.path.join(assets, name)
            with open(p, "wb") as f:
                f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
            return p

        logo = asset("Company Logo.png", png(400, 100))
        bgp = asset("bg.png", png(64, 36, (240, 240, 240)))
        return assets, asset, logo, bgp

    def test_file_checks(self):
        check, refused = self.check, self.refused
        ws, project = self.ws, self.project
        self._embedded_pull()
        assets, asset, logo, bgp = self._assets()
        for name, kind, data, w, h in (("photo.jpg", "jpeg", jpeg(800, 600), 800, 600),
                                       ("anim.gif", "gif", gif(48, 24), 48, 24),
                                       ("old.bmp", "bmp", bmp(30, 20), 30, 20),
                                       ("logo.png", "png", png(400, 100), 400, 100)):
            k, iw, ih = images.sniff(data)
            check(k == kind, f"{name}: kind {k} (want {kind})")
            check((iw, ih) == (w, h), f"{name}: pixels {(iw, ih)} (want {(w, h)})")
        check(images.sniff(b'<svg xmlns="http://www.w3.org/2000/svg" width="120px" height="40"/>'.replace(b"/>", b"></svg>")) == ("svg", 120, 40),
              "svg width/height")
        check(images.sniff(b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 150"></svg>') == ("svg", 300, 150),
              "svg viewBox")
        refused(images.add, ws, project, asset("data.png", "Name,Amount\nx,1\n"), code="BAD_IMAGE")
        refused(images.add, ws, project, asset("wrong.jpg", png(4, 4)), code="BAD_IMAGE")
        refused(images.add, ws, project, asset("notes.txt", png(4, 4)), code="BAD_IMAGE")
        refused(images.add, ws, project, asset("evil.svg", '<svg xmlns="http://www.w3.org/2000/svg"><script>x()</script></svg>'),
                code="BAD_IMAGE")
        refused(images.add, ws, project, asset("onload.svg", '<svg xmlns="http://www.w3.org/2000/svg" onload="x()"></svg>'),
                code="BAD_IMAGE")
        refused(images.add, ws, project, asset("dtd.svg", '<!DOCTYPE svg [<!ENTITY a "b">]><svg xmlns="http://www.w3.org/2000/svg"></svg>'),
                code="BAD_IMAGE")
        refused(images.add, ws, project, os.path.join(assets, "missing.png"), code="NOT_FOUND")
        with patch.object(images, "MAX_BYTES", 100):
            refused(images.add, ws, project, logo, code="TOO_LARGE")

    def _add_list(self):
        check, collect = self.check, self.collect
        ws, project = self.ws, self.project
        self._embedded_pull()
        assets, asset, logo, bgp = self._assets()
        mrep = project.mirror_report
        a = images.add(ws, project, logo)
        b = images.add(ws, project, bgp, name="Canvas Background")
        again = images.add(ws, project, bgp)
        for added in (a, b, again):
            for k in collect(added):
                check(False, f"embedded image ({k}) visible in an add result")
        li, bi = a["item"], b["item"]
        check(a["result"] == "STAGED" and a["pixels"] == [400, 100] and a["kind"] == "png", f"add: {a}")
        check(li.startswith("Company_Logo") and li.endswith(".png") and images.display_name(li) == "Company_Logo.png", li)
        check(bi.startswith("Canvas_Background"), bi)
        check(again["result"] == "PRESENT" and again["item"] == bi, f"same bytes should reuse the item: {again}")
        reg = images.registered(text_of(os.path.join(mrep, "definition", "report.json")))
        check(set(reg) == {li, bi} and all(reg[i] == {"name": i, "path": i, "type": "Image"} for i in reg), f"registry: {reg}")
        check(load(os.path.join(mrep, "definition", "report.json"))["themeCollection"]["customTheme"]["name"] == "Corp.json",
              "custom theme registration must stay")
        lst = images.list_(ws, project)
        check([r["status"] for r in lst["images"]] == ["staged", "staged"], f"list: {lst}")
        for k in collect(lst):
            check(False, f"embedded image ({k}) visible in a list result")
        return li, bi, asset, logo, bgp

    def test_add_hashes_only_same_length_candidates(self):
        _, _, asset, logo, bgp = self._add_list()
        logo_bytes, bgp_bytes = Path(logo).read_bytes(), Path(bgp).read_bytes()
        same = png(64, 36, (241, 241, 241))
        different = png(7, 5)
        self.assertEqual(len(same), len(bgp_bytes))
        self.assertNotEqual(same, bgp_bytes)
        self.assertNotIn(len(different), {len(logo_bytes), len(bgp_bytes)})

        with patch.object(images, "_sha", wraps=images._sha) as sha:
            result = images.add(self.ws, self.project, asset("different.png", different))
            different_calls = sha.call_count
            sha.reset_mock()
            images.add(self.ws, self.project, asset("same.png", same))
        self.assertEqual(result["result"], "STAGED")
        self.assertGreaterEqual(sha.call_count, 1)
        self.assertEqual(different_calls, 0)

    def test_sha_reads_in_bounded_chunks(self):
        limit = 1048576
        data = b"abc" * (limit // 3 + 1)
        path = Path(self.tmp) / "large.bin"
        path.write_bytes(data)
        read_sizes = []
        original_open = builtins.open

        def recording_open(*args, **kwargs):
            handle = original_open(*args, **kwargs)
            original_read = handle.read

            def read(size=-1):
                read_sizes.append(size)
                return original_read(size)

            handle.read = read
            return handle

        with patch("builtins.open", recording_open):
            digest = images._sha(str(path))
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        self.assertTrue(read_sizes)
        self.assertGreaterEqual(min(read_sizes), 0, f"read sizes: {read_sizes}")
        self.assertLessEqual(max(read_sizes), limit)

    def _canvas(self):
        check, refused, collect = self.check, self.refused, self.collect
        ws, project = self.ws, self.project
        li, bi, asset, logo, bgp = self._add_list()
        mrep = project.mirror_report
        pg = "Canary Page"
        c = style.run_canvas(ws, project, pg, sets=[f"background.image={bi}", "background.scaling=fill",
                                                    "wallpaper.color=#1F2A44", f"wallpaper.image={images.display_name(bi)}"])
        pj = os.path.join(mrep, "definition", "pages", "530d248092b44ccf9450", "page.json")
        objs = load(pj)["objects"]
        bimg = objs["background"][0]["properties"]["image"]["image"]
        check(bimg["url"] == images.ref_expr(bi) and bimg["scaling"]["expr"]["Literal"]["Value"] == "'Fill'"
              and bimg["name"]["expr"]["Literal"]["Value"] == "'Canvas_Background.png'", f"background image: {bimg}")
        check(objs["background"][0]["properties"]["transparency"]["expr"]["Literal"]["Value"] == "0D", "transparency 0 with an image")
        check(objs["outspace"][0]["properties"]["color"]["solid"]["color"]["expr"]["Literal"]["Value"] == "'#1F2A44'", "wallpaper color")
        check(objs["outspace"][0]["properties"]["image"]["image"]["scaling"]["expr"]["Literal"]["Value"] == "'Fit'", "default fit")
        check(c.get("notes"), "transparency note")
        for k in collect(c):
            check(False, f"embedded image ({k}) visible in a canvas result")
        canvas_shown = style.run_canvas(ws, project, pg, show=True)
        for k in collect(canvas_shown):
            check(False, f"embedded image ({k}) visible in a canvas show result")
        shown = canvas_shown["formatting"][0]["properties"]
        check(f"background.image = image:{bi} (fill)" in shown and "wallpaper.color = #1F2A44" in shown, f"show: {shown}")
        canvas_unset = style.run_canvas(ws, project, pg, unsets=["wallpaper.image", "background.scaling"])
        for k in collect(canvas_unset):
            check(False, f"embedded image ({k}) visible in a canvas unset result")
        objs = load(pj)["objects"]
        check("image" not in objs["outspace"][0]["properties"] and "scaling" not in objs["background"][0]["properties"]["image"]["image"],
              "unset image / scaling")
        refused(style.run_canvas, ws, project, pg, sets=["background.color=measure:[Total Hours]"], code="UNSUPPORTED")
        refused(style.run_canvas, ws, project, pg, sets=["background.transparency=140"], code="BAD_REQUEST")
        refused(style.run_canvas, ws, project, pg, sets=["wallpaper.scaling=fit"], code="BAD_REQUEST")
        refused(style.run_canvas, ws, project, pg, sets=["background.scaling=tile"], code="BAD_REQUEST")
        refused(style.run_canvas, ws, project, pg, sets=["background.show=true"], code="BAD_REQUEST")
        refused(style.run_canvas, ws, project, pg, sets=["background.image=nope.png"], code="NOT_FOUND")
        refused(style.run_canvas, ws, project, None, sets=["background.color=#fff"], code="BAD_REQUEST")
        allp = style.run_canvas(ws, project, None, sets=["background.color=theme:0"], all_=True)
        check(len(allp["changed"]) >= 1, "canvas --all")
        for k in collect(allp):
            check(False, f"embedded image ({k}) visible in a canvas all result")
        return li, bi, asset, logo, bgp, pg, pj

    def _visuals(self):
        check, refused, collect = self.check, self.refused, self.collect
        ws, project = self.ws, self.project
        li, bi, asset, logo, bgp, pg, pj = self._canvas()
        mrep = project.mirror_report
        refused(author.add_visual, ws, project, "image", pg, [], code="BAD_REQUEST")
        refused(author.add_visual, ws, project, "card", pg, ["[Total Hours]"], image=li, code="BAD_REQUEST")
        refused(author.add_visual, ws, project, "image", pg, [], image="nope.png", code="NOT_FOUND")
        refused(author.add_visual, ws, project, "image", pg, [], image=li, fit="tile", code="BAD_REQUEST")
        v = author.add_visual(ws, project, "image", pg, [], image=li, fit="fill", alt="Company logo")
        for k in collect(v):
            check(False, f"embedded image ({k}) visible in an add_visual result")
        vdoc = load(os.path.join(ws.mirror, v["files"][0]))
        vo = vdoc["visual"]
        check(vo["objects"]["general"][0]["properties"]["imageUrl"] == images.ref_expr(li)
              and vo["objects"]["imageScaling"][0]["properties"]["imageScalingType"]["expr"]["Literal"]["Value"] == "'Fill'",
              f"image visual objects: {vo.get('objects')}")
        check(vo["visualContainerObjects"]["general"][0]["properties"]["altText"]["expr"]["Literal"]["Value"] == "'Company logo'",
              "alt text")
        check(v["box"][2:] == [320, 80], f"image visual keeps the image's proportions: {v['box']}")
        bar = "8b3e2c7f1a9d4e6b0c52"
        refused(style.run, ws, project, pg, bar, sets=[f"plotArea.image={bi}"], code="UNSUPPORTED")  # plotArea.url clashes
        styled = style.run(ws, project, pg, v["id"], sets=["image.sourceUrl=https://example.com/logo.png"])
        for k in collect(styled):
            check(False, f"embedded image ({k}) visible in a style result")
        vdoc = load(os.path.join(ws.mirror, v["files"][0]))
        check(vdoc["visual"]["objects"]["image"][0]["properties"]["sourceUrl"]["expr"]["Literal"]["Value"]
              == "'https://example.com/logo.png'", "web image URL")
        styled = style.run(ws, project, pg, v["id"], unsets=["image.sourceUrl"])
        for k in collect(styled):
            check(False, f"embedded image ({k}) visible in a style unset result")
        btn = author.add_visual(ws, project, "actionButton", pg, [])
        for k in collect(btn):
            check(False, f"embedded image ({k}) visible in an add_visual result")
        styled = style.run(ws, project, pg, btn["id"], sets=[f"fill.image={li}"], state="default")
        for k in collect(styled):
            check(False, f"embedded image ({k}) visible in a style result")
        button_shown = style.run(ws, project, pg, btn["id"], show=True)
        for k in collect(button_shown):
            check(False, f"embedded image ({k}) visible in a style show result")
        shown = button_shown["formatting"][0]["properties"]
        check(any(r.startswith("fill.image [id=default] = image:" + li) for r in shown), f"button fill image: {shown}")
        used = images.uses(mrep)
        check(len(used.get(li, [])) == 2 and len(used.get(bi, [])) == 1, f"uses: {used}")
        return li, bi, asset, logo, bgp, pj, v, btn

    def _integrity(self):
        check, collect = self.check, self.collect
        ws, project = self.ws, self.project
        li, bi, asset, logo, bgp, pj, v, btn = self._visuals()
        mrep = project.mirror_report
        def errors(**kw):
            return {f["code"] for f in pbircheck.run(mrep, has_image=lambda n: images.present(ws, project, n), **kw)
                    if f["severity"] == "error"}

        ec = errors()
        check(not {c for c in ec if c.startswith("PBIR_IMAGE")}, f"clean mirror: {ec}")
        good_pj = text_of(pj)
        pd = load(pj)
        pd["objects"]["background"][0]["properties"]["image"] = pd["objects"]["background"][0]["properties"]["image"]["image"]
        save(pj, pd)
        check("PBIR_IMAGE_FLAT" in errors(), "flat image property")
        pd = self.parse_json(good_pj)
        pd["objects"]["background"][0]["properties"]["image"]["image"]["url"] = images.ref_expr("ghost123456789.png")
        pd["objects"]["background"][0]["properties"]["image"]["image"]["url"]["expr"]["ResourcePackageItem"]["PackageType"] = 0
        save(pj, pd)
        ec = errors()
        check({"PBIR_IMAGE_NOT_REGISTERED", "PBIR_IMAGE_PACKAGE_TYPE"} <= ec, f"unregistered / package type: {ec}")
        with open(pj, "w", encoding="utf-8") as f:
            f.write(good_pj)
        rjp = os.path.join(mrep, "definition", "report.json")
        good_rj = text_of(rjp)
        rd = self.parse_json(good_rj)
        rr = next(p for p in rd["resourcePackages"] if p["name"] == "RegisteredResources")
        rr["items"] += [{"name": "..\\..\\evil.png", "path": "..\\..\\evil.png", "type": "Image"},
                        {"name": "lost123456789.png", "path": "lost123456789.png", "type": "Image"}]
        save(rjp, rd)
        ec = errors()
        check({"PBIR_IMAGE_NAME", "PBIR_IMAGE_MISSING"} <= ec, f"bad name / missing file: {ec}")
        check(set(images.staged(ws, project, text_of(rjp))) == {li, bi}, "staged() must ignore unsafe names")
        r = mirror.push(ws, project)
        check(r.get("result") == "INVALID", f"push with a bad image registration: {r.get('result')}")
        for k in collect(r):
            check(False, f"embedded image ({k}) visible after bad-registration push")
        with open(rjp, "w", encoding="utf-8") as f:
            f.write(good_rj)
        return li, bi, asset, logo, bgp, v, btn, rjp

    def _push_install(self):
        check, collect = self.check, self.collect
        root, ws, project = self.root, self.ws, self.project
        li, bi, asset, logo, bgp, v, btn, rjp = self._integrity()
        rep = os.path.join(root, "Canary.Report")
        r = mirror.push(ws, project)
        check(r.get("result") == "PUSHED", f"push: {r.get('result')} {[f for f in r.get('findings', []) if f['severity'] == 'error']}")
        for k in collect(r):
            check(False, f"embedded image ({k}) visible after install push")
        check(sorted(r.get("images_installed") or []) == sorted([li, bi]), f"installed: {r.get('images_installed')}")
        rrd = os.path.join(rep, "StaticResources", "RegisteredResources")
        check(sha(os.path.join(rrd, li)) == sha(logo) and sha(os.path.join(rrd, bi)) == sha(bgp), "installed bytes differ")
        check(not os.listdir(os.path.join(ws.private, images.PENDING, project.name)), "pending files should be cleared")
        listed_after_push = images.list_(ws, project)
        for k in collect(listed_after_push):
            check(False, f"embedded image ({k}) visible in a list result")
        check([x["status"] for x in listed_after_push["images"]] == ["present", "present"], "list after push")
        return li, bi, asset, logo, bgp, v, btn, rjp, rrd

    def test_dropped_refuses_malformed_new_report(self):
        item = "logo123456.png"
        old = json.dumps({"resourcePackages": [{"name": "RegisteredResources",
                                                "items": [{"type": "Image", "name": item}]}]})
        self.assertEqual(images.dropped(old, "{}"), [item])
        with self.assertRaises(PbzError) as caught:
            images.dropped(old, "{broken")
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("definition/report.json", caught.exception.detail)

    def test_push_unreadable_registration_never_deletes_images(self):
        self.enterContext(patch.object(mirror.desktop, "find_instance", return_value=None))
        item = "logo123456.png"
        report = os.path.join(self.project.report_dir, "definition", "report.json")
        doc = load(report)
        package = next(pkg for pkg in doc["resourcePackages"] if pkg["name"] == "RegisteredResources")
        package["items"].append({"name": item, "path": item, "type": "Image"})
        save(report, doc)
        path = os.path.join(self.project.report_dir, "StaticResources", "RegisteredResources", item)
        with open(path, "wb") as f:
            f.write(png(2, 2))
        before = sha(path)
        mirror.pull(self.ws, self.project)
        staged = os.path.join(self.project.mirror_report, "definition", "report.json")
        doc = load(staged)
        doc["resourcePackages"] = None
        save(staged, doc)
        with patch.object(images, "delete", wraps=images.delete) as delete:
            self.refused(mirror.push, self.ws, self.project, code="REFUSED")
            delete.assert_not_called()
        self.assertEqual(sha(path), before)

    def test_registered_refuses_decoder_depth(self):
        depth = 20000
        raw = '{"resourcePackages":' + "[" * depth + "]" * depth + "}"
        with self.assertRaises(PbzError) as caught:
            images.registered(raw)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("definition/report.json", caught.exception.detail)

    def test_registered_refuses_unreadable_items(self):
        raw = '{"resourcePackages":[{"name":"RegisteredResources","items":null}]}'
        with self.assertRaises(PbzError) as caught:
            images.registered(raw)
        self.assertEqual(caught.exception.code, "REFUSED")
        self.assertIn("definition/report.json", caught.exception.detail)

    def test_resolve_missing_report_is_not_found(self):
        self.assertFalse(os.path.exists(os.path.join(self.project.mirror_report, "definition", "report.json")))
        self.refused(images.resolve, self.ws, self.project, "image:logo123456.png", code="NOT_FOUND")

    def test_remove_chain(self):
        check, refused, collect = self.check, self.refused, self.collect
        root, ws, project = self.root, self.ws, self.project
        li, bi, asset, logo, bgp, v, btn, rjp, rrd = self._push_install()
        rep = os.path.join(root, "Canary.Report")
        mrep = project.mirror_report
        refused(images.remove, ws, project, li, code="IN_USE")
        shutil.rmtree(os.path.join(mrep, "definition", "pages", "530d248092b44ccf9450", "visuals", v["id"]))
        shutil.rmtree(os.path.join(mrep, "definition", "pages", "530d248092b44ccf9450", "visuals", btn["id"]))
        out = images.remove(ws, project, images.display_name(li))
        check(out["item"] == li and li not in images.registered(text_of(rjp)), f"remove: {out}")
        for k in collect(out):
            check(False, f"embedded image ({k}) visible in a remove result")
        listed = images.list_(ws, project)
        for k in collect(listed):
            check(False, f"embedded image ({k}) visible in a list result")
        check(all(row.get("item") != li for row in listed.get("images", [])), "removed image is not on the mirror list")
        check("removed_on_push" not in listed and "unregistered_files" not in listed, "list stays on the mirror")
        r = mirror.push(ws, project)
        check(r.get("result") == "PUSHED" and r.get("images_removed") == [li], f"push remove: {r.get('result')} {r.get('images_removed')}")
        for k in collect(r):
            check(False, f"embedded image ({k}) visible after remove push")
        check(not os.path.exists(os.path.join(rrd, li)) and os.path.exists(os.path.join(rrd, bi)), "real image files after remove")
        check(not os.path.exists(os.path.join(rep, "definition", "pages", "530d248092b44ccf9450", "visuals", v["id"])),
              "a deleted visual leaves no empty folder")
        backup = os.path.join(ws.private, "backups", r["backup"], "Canary.Report", "StaticResources", "RegisteredResources", li)
        check(os.path.isfile(backup) and sha(backup) == sha(logo), "removed image backed up")
        def scan_live_staged_add(name, data):
            result = images.add(ws, project, asset(name, data))
            return result, collect(result)

        staged_only, staged_scan = scan_live_staged_add("temp.gif", gif(10, 10))
        for k in staged_scan:
            check(False, f"embedded image ({k}) visible in a staged add result")
        doubled_add = self._t51_4_add_probe(scan_live_staged_add)
        removed = images.remove(ws, project, doubled_add["item"])
        for k in collect(removed):
            check(False, f"embedded image ({k}) visible in a remove result")
        removed = images.remove(ws, project, staged_only["item"])
        for k in collect(removed):
            check(False, f"embedded image ({k}) visible in a remove result")
        check(not os.listdir(os.path.join(ws.private, images.PENDING, project.name)), "removing a staged image drops the file")
        def scan_live_final_push():
            result = mirror.push(ws, project)
            return result, collect(result)

        final, final_scan = scan_live_final_push()
        for k in final_scan:
            check(False, f"embedded image ({k}) visible after final push")
        check(not final_push_problems(final.get("result")), "nothing left to push")
        self._t51_4_push_probe(scan_live_final_push)
        validation = validate.run_mirror(ws, project)
        check(not validate_problems(validation), "validate")
        for k in collect(validation):
            check(False, f"embedded image ({k}) visible in the validate result")
        check(validate_problems([{"severity": "error", "code": "X"}]),
              "T51-2 witness: validation errors must be flagged")
        check(final_push_problems("PUSHED"), "T51-2 witness: a final PUSHED result must be flagged")

    def _t51_4_add_probe(self, scan_live_staged_add):
        check, outputs = self.check, self.outputs
        real_add = images.add

        def add_double(ws_, project_, *args, **kwargs):
            return {**real_add(ws_, project_, *args, **kwargs), "detail": MARKS["dax"]}

        with patch.object(images, "add", side_effect=add_double):
            doubled_add, add_probe = scan_live_staged_add("temp2.gif", gif(12, 12))
        outputs.pop()
        check(add_probe == ["dax"], "T51-4 witness: MARKS in an add result must be flagged")
        return doubled_add

    def _t51_4_push_probe(self, scan_live_final_push):
        check, outputs = self.check, self.outputs
        with patch.object(mirror, "push", return_value={"result": "NOTHING_TO_PUSH", "detail": MARKS["dax"]}):
            _, push_probe = scan_live_final_push()
        outputs.pop()
        check(push_probe == ["dax"], "T51-4 witness: MARKS in the final push result must be flagged")

    def test_t51_4_add_result_probe(self):
        self._embedded_pull()
        _, asset, _, _ = self._assets()

        def scan_live_staged_add(name, data):
            result = images.add(self.ws, self.project, asset(name, data))
            return result, self.collect(result)

        self._t51_4_add_probe(scan_live_staged_add)

    def test_t51_4_final_push_probe(self):
        def scan_live_final_push():
            result = mirror.push(self.ws, self.project)
            return result, self.collect(result)

        self._t51_4_push_probe(scan_live_final_push)

    def test_add_list(self):
        self._add_list()

    def test_canvas(self):
        self._canvas()

    def test_visuals(self):
        self._visuals()

    def test_integrity(self):
        self._integrity()

    def test_push_install(self):
        self._push_install()

class N08Tests(unittest.TestCase):
    check = ImageTests.check
    refused = ImageTests.refused
    parse_json = ImageTests.parse_json

    def setUp(self):
        check = self.check
        import types as _types

        def n08_report(root, report, page_objects=None, rr_files=(), raw_report=None):
            rep = os.path.join(root, "R.Report")
            os.makedirs(os.path.join(rep, "definition", "pages", "p1", "visuals", "v1"), exist_ok=True)
            if raw_report is not None:
                with open(os.path.join(rep, "definition", "report.json"), "w", encoding="utf-8") as f:
                    f.write(raw_report)
            elif report is not None:
                save(os.path.join(rep, "definition", "report.json"), report)
            save(os.path.join(rep, "definition", "pages", "p1", "page.json"),
                 {"name": "p1", "displayName": "Page 1", "objects": page_objects or {}})
            save(os.path.join(rep, "definition", "pages", "p1", "visuals", "v1", "visual.json"),
                 {"name": "v1", "visual": {"visualType": "image", "objects": {}}})
            for name in rr_files:
                p = os.path.join(rep, "StaticResources", "RegisteredResources", name)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(png(2, 2))
            return rep

        def n08_codes(rep):
            out = []
            try:
                images.check(lambda sev, code, where, msg: out.append((sev, code)), rep,
                             lambda n: os.path.isfile(os.path.join(rep, "StaticResources", "RegisteredResources", n)))
            except Exception as e:  # a crash is a named failure, not a suite abort
                return {f"RAISED:{type(e).__name__}"}
            return {c for sev, c in out if sev == "error"}

        def n08_bg(rpi, flat=False):
            url = {"expr": {"ResourcePackageItem": rpi}}
            inner = {"url": url} if flat else {"image": {"name": {"expr": {"Literal": {"Value": "'x'"}}}, "url": url}}
            return {"background": [{"properties": {"image": inner}}]}

        def n08_rpi(item="logo123456.png", pkg="RegisteredResources", ptype=1):
            return {"PackageName": pkg, "PackageType": ptype, "ItemName": item}

        def n08_reg(items, name="RegisteredResources", ptype="RegisteredResources"):
            return {"resourcePackages": [{"name": name, "type": ptype, "items": items}]}

        n08_item = {"name": "logo123456.png", "path": "logo123456.png", "type": "Image"}
        n08_tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="pbz-n08-"))
        n08_n = [0]

        def n08_case(label, report, objs=None, rr=(), raw=None, expect=frozenset()):
            n08_n[0] += 1
            rep = n08_report(os.path.join(n08_tmp, f"c{n08_n[0]}"), report, objs, rr, raw_report=raw)
            got = n08_codes(rep)
            check(got == set(expect), f"N08 {label}: expected {sorted(expect)}, got {sorted(got)}")

        # repair: span preservation, idempotence, refusal atomicity
        def n08_tree(root):
            out = {}
            for cur, _dirs, files in os.walk(root):
                for fn in files:
                    p = os.path.join(cur, fn)
                    out[os.path.relpath(p, root)] = sha(p)
            return out

        def n08_mirror(label):
            root = os.path.join(n08_tmp, label)
            mirror = os.path.join(root, "mirror")
            rep = os.path.join(mirror, "Canary.Report")
            model = os.path.join(mirror, "Canary.SemanticModel")
            os.makedirs(os.path.join(model, "definition", "tables"))
            with open(os.path.join(model, "definition", "database.tmdl"), "w", encoding="utf-8") as f:
                f.write("database\n\tcompatibilityLevel: 1600\n")
            with open(os.path.join(model, "definition", "model.tmdl"), "w", encoding="utf-8") as f:
                f.write("model Model\n\tculture: en-US\n\nref table T\n")
            with open(os.path.join(model, "definition", "tables", "T.tmdl"), "w", encoding="utf-8") as f:
                f.write("table T\n\tmeasure M = 1\n")
            ws_ = _types.SimpleNamespace(mirror=mirror, private=os.path.join(root, "private"))
            project_ = _types.SimpleNamespace(name="Canary", mirror_report=rep, mirror_model=model,
                                              report_dir=os.path.join(root, "real", "Canary.Report"))
            return root, mirror, rep, ws_, project_

        def n08_write(path, text):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(text)

        def n08_splice(doc, spans):
            text = json.dumps(doc, indent=4)
            for token, span in spans:
                text = text.replace(json.dumps(token), span)
            self.parse_json(text)  # fixture must be valid JSON
            return text + "\n"

        self.n08_case = n08_case
        self.n08_reg = n08_reg
        self.n08_item = n08_item
        self.n08_bg = n08_bg
        self.n08_rpi = n08_rpi
        self.n08_mirror = n08_mirror
        self.n08_write = n08_write
        self.n08_tree = n08_tree
        self.n08_splice = n08_splice

    def test_n08_registered_file_ref(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("registered+file+ref", n08_reg([n08_item]), n08_bg(n08_rpi()), rr=["logo123456.png"])

    def test_n08_registered_unused(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_case("registered unused", n08_reg([n08_item]), None, rr=["logo123456.png"])

    def test_n08_package_matched_by_type(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("package matched by type", n08_reg([n08_item], name="SomethingElse"),
                 n08_bg(n08_rpi()), rr=["logo123456.png"])

    def test_n08_duplicate_identical(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("duplicate identical", n08_reg([n08_item, dict(n08_item)]),
                 n08_bg(n08_rpi()), rr=["logo123456.png"])

    def test_n08_duplicate_conflicting_last_wins_ok(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("duplicate conflicting last wins ok",
                 n08_reg([{"name": "logo123456.png", "path": "other.png", "type": "Image"}, n08_item]),
                 n08_bg(n08_rpi()), rr=["logo123456.png"])

    def test_n08_duplicate_conflicting_last_wins_path(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("duplicate conflicting last wins path",
                 n08_reg([n08_item, {"name": "logo123456.png", "path": "other.png", "type": "Image"}]),
                 n08_bg(n08_rpi()), rr=["logo123456.png"], expect={"PBIR_IMAGE_PATH"})

    def test_n08_cross_package_duplicate_last_wins_ok(self):
        n08_case = self.n08_case
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("cross-package duplicate last wins ok",
                 {"resourcePackages": [
                     {"name": "RegisteredResources", "type": "RegisteredResources",
                      "items": [{"name": "logo123456.png", "path": "other.png", "type": "Image"}]},
                     {"name": "RegisteredResources", "type": "RegisteredResources", "items": [n08_item]}]},
                 n08_bg(n08_rpi()), rr=["logo123456.png"])

    def test_n08_non_object_sibling_package_entry(self):
        n08_case = self.n08_case
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("non-object sibling package entry",
                 {"resourcePackages": ["junk", {"name": "RegisteredResources", "type": "RegisteredResources",
                                                "items": [n08_item]}]},
                 n08_bg(n08_rpi()), rr=["logo123456.png"])

    def test_n08_other_package_type_not_1_ignored(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("other package type not 1 ignored", n08_reg([n08_item]),
                 n08_bg(n08_rpi(pkg="CustomVisualPkg", ptype=0)), rr=["logo123456.png"])

    def test_n08_second_package_registration(self):
        n08_case = self.n08_case
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("second package registration", {"resourcePackages": [
                     {"name": "RegisteredResources", "type": "RegisteredResources", "items": []},
                     {"name": "RegisteredResources", "type": "RegisteredResources", "items": [n08_item]}]},
                 n08_bg(n08_rpi()), rr=["logo123456.png"])

    def test_n08_registered_file_missing(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("registered file missing", n08_reg([n08_item]), n08_bg(n08_rpi()),
                 expect={"PBIR_IMAGE_MISSING"})

    def test_n08_ref_unregistered_absent_packages(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("ref unregistered absent packages", {}, n08_bg(n08_rpi()), rr=["logo123456.png"],
                 expect={"PBIR_IMAGE_NOT_REGISTERED"})

    def test_n08_path_differs(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("path differs", n08_reg([{"name": "logo123456.png", "path": "other.png", "type": "Image"}]),
                 n08_bg(n08_rpi()), rr=["logo123456.png"], expect={"PBIR_IMAGE_PATH"})

    def test_n08_bad_item_name(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_case("bad item name", n08_reg([{"name": "..\\..\\evil.png", "path": "..\\..\\evil.png", "type": "Image"}]),
                 None, expect={"PBIR_IMAGE_NAME"})

    def test_n08_flat_property(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("flat property", n08_reg([n08_item]), n08_bg(n08_rpi(), flat=True),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_FLAT"})

    def test_n08_package_type_0(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("package type 0", n08_reg([n08_item]), n08_bg(n08_rpi(ptype=0)),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_PACKAGE_TYPE"})

    def test_n08_package_type_missing(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_case("package type missing", n08_reg([n08_item]),
                 n08_bg({"PackageName": "RegisteredResources", "ItemName": "logo123456.png"}),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_PACKAGE_TYPE"})

    def test_n08_opaque_itemname_missing(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_case("opaque ItemName missing", n08_reg([n08_item]),
                 n08_bg({"PackageName": "RegisteredResources", "PackageType": 1}),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_itemname_int(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque ItemName int", n08_reg([n08_item]), n08_bg(n08_rpi(item=42)),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_itemname_object(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque ItemName object", n08_reg([n08_item]), n08_bg(n08_rpi(item={"x": 1})),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_itemname_empty(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque ItemName empty", n08_reg([n08_item]), n08_bg(n08_rpi(item="")),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_itemname_whitespace(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque ItemName whitespace", n08_reg([n08_item]), n08_bg(n08_rpi(item="   ")),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_packagename_missing_type_1(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_case("opaque PackageName missing type 1", n08_reg([n08_item]),
                 n08_bg({"PackageType": 1, "ItemName": "logo123456.png"}),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_packagename_int_type_1(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque PackageName int type 1", n08_reg([n08_item]), n08_bg(n08_rpi(pkg=7)),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_packagename_other_type_1(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque PackageName other type 1", n08_reg([n08_item]), n08_bg(n08_rpi(pkg="OtherPkg")),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_plus_bad_type(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque plus bad type", n08_reg([n08_item]), n08_bg(n08_rpi(item=42, ptype=0)),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE", "PBIR_IMAGE_PACKAGE_TYPE"})

    def test_n08_opaque_plus_flat(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque plus flat", n08_reg([n08_item]), n08_bg(n08_rpi(item=42), flat=True),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_OPAQUE", "PBIR_IMAGE_FLAT"})

    def test_n08_unreadable_report_missing(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable report missing", None, n08_bg(n08_rpi()), rr=["logo123456.png"],
                 expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_report_malformed(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable report malformed", None, n08_bg(n08_rpi()), rr=["logo123456.png"],
                 raw="{not json", expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_root_not_object(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable root not object", None, n08_bg(n08_rpi()), rr=["logo123456.png"],
                 raw="[]", expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_resourcepackages_null(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable resourcePackages null", {"resourcePackages": None}, n08_bg(n08_rpi()),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_resourcepackages_object(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable resourcePackages object", {"resourcePackages": {"name": "RegisteredResources"}},
                 n08_bg(n08_rpi()), rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_items_null(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable items null",
                 {"resourcePackages": [{"name": "RegisteredResources", "type": "RegisteredResources", "items": None}]},
                 n08_bg(n08_rpi()), rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_items_non_iterable(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable items non-iterable",
                 {"resourcePackages": [{"name": "RegisteredResources", "type": "RegisteredResources", "items": 42}]},
                 n08_bg(n08_rpi()), rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_items_object(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable items object",
                 {"resourcePackages": [{"name": "RegisteredResources", "type": "RegisteredResources",
                                        "items": {"name": "logo123456.png"}}]},
                 n08_bg(n08_rpi()), rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_item_entry_non_object(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable item entry non-object",
                 {"resourcePackages": [{"name": "RegisteredResources", "type": "RegisteredResources",
                                        "items": ["logo123456.png"]}]},
                 n08_bg(n08_rpi()), rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_image_entry_name_missing(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable Image entry name missing",
                 n08_reg([{"path": "logo123456.png", "type": "Image"}]), n08_bg(n08_rpi()),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_image_entry_name_int(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable Image entry name int",
                 n08_reg([{"name": 42, "path": "logo123456.png", "type": "Image"}]), n08_bg(n08_rpi()),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_beside_readable_package(self):
        n08_case = self.n08_case
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable beside readable package",
                 {"resourcePackages": [
                     {"name": "RegisteredResources", "type": "RegisteredResources", "items": [n08_item]},
                     {"name": "RegisteredResources", "type": "RegisteredResources", "items": 42}]},
                 n08_bg(n08_rpi()), rr=["logo123456.png"], expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE"})

    def test_n08_unreadable_plus_opaque_ref(self):
        n08_case = self.n08_case
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("unreadable plus opaque ref", {"resourcePackages": None}, n08_bg(n08_rpi(item=42)),
                 rr=["logo123456.png"],
                 expect={"PBIR_IMAGE_REGISTRATION_UNREADABLE", "PBIR_IMAGE_OPAQUE"})

    def test_n08_opaque_plus_flat_other_package(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("opaque plus flat other package", n08_reg([n08_item]),
                 n08_bg(n08_rpi(pkg="OtherPkg"), flat=True), rr=["logo123456.png"],
                 expect={"PBIR_IMAGE_OPAQUE", "PBIR_IMAGE_FLAT"})

    def test_n08_package_type_true_is_not_1(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("package type true is not 1", n08_reg([n08_item]), n08_bg(n08_rpi(ptype=True)),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_PACKAGE_TYPE"})

    def test_n08_package_type_1_0_is_not_1(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("package type 1.0 is not 1", n08_reg([n08_item]), n08_bg(n08_rpi(ptype=1.0)),
                 rr=["logo123456.png"], expect={"PBIR_IMAGE_PACKAGE_TYPE"})

    def test_n08_package_type_true_other_package_ignored(self):
        n08_case = self.n08_case
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_bg = self.n08_bg
        n08_rpi = self.n08_rpi
        n08_case("package type true other package ignored", n08_reg([n08_item]),
                 n08_bg(n08_rpi(pkg="OtherPkg", ptype=True)), rr=["logo123456.png"])

    def test_n08_preserve_reference_spans(self):
        check = self.check
        # helper-level preservation contract
        preserve = getattr(images, "preserve_reference_spans", None)
        check(preserve is not None, "N08 preserve_reference_spans exists")
        if preserve is not None:
            old = ('{"a": {"ResourcePackageItem": { "PackageType":1, "ItemName":42 }},'
                   ' "b": {"ResourcePackageItem": {"ItemName": 42,"PackageType": 1}}}')
            rendered = ('{\n  "b": {\n    "ResourcePackageItem": {\n      "ItemName": 42,\n'
                        '      "PackageType": 1\n    }\n  },\n  "a": {\n    "ResourcePackageItem": {\n'
                        '      "ItemName": 42,\n      "PackageType": 1\n    }\n  }\n}')
            try:
                spliced = preserve(old, rendered)
                seg_b = spliced[spliced.index('"b"'):spliced.index('"a"')]
                seg_a = spliced[spliced.index('"a"'):]
                check('{"ItemName": 42,"PackageType": 1}' in seg_b
                      and '{ "PackageType":1, "ItemName":42 }' in seg_a,
                      f"N08 reordered properties keep own bytes: {spliced}")
            except Exception as e:
                check(False, f"N08 reordered properties raised {type(e).__name__}: {e}")
            for label, o, n in (
                    ("count mismatch", old, '{"a": {"ResourcePackageItem": {"ItemName": 42}}}'),
                    ("semantic mismatch", old, old.replace('"ItemName":42', '"ItemName":43')),
                    ("unscannable original", "{not json", rendered),
                    ("unscannable rendered", old, "{not json"),
                    ("sibling ambiguity",
                     '{"x": [{"ResourcePackageItem": { "ItemName":42 }}, {"ResourcePackageItem": {"ItemName": 42}}]}',
                     '{"x": [{"ResourcePackageItem": {"ItemName": 42}}, {"ResourcePackageItem": {"ItemName": 42}}]}')):
                try:
                    preserve(o, n)
                    check(False, f"N08 helper {label} must refuse")
                except PbzError as e:
                    check(e.code == "REFUSED", f"N08 helper {label} refusal code: {e.code}")
                except Exception as e:
                    check(False, f"N08 helper {label} raised {type(e).__name__}: {e}")

    def test_n08_repair_chain(self):
        check = self.check
        n08_reg = self.n08_reg
        n08_item = self.n08_item
        n08_mirror = self.n08_mirror
        n08_write = self.n08_write
        n08_tree = self.n08_tree
        n08_splice = self.n08_splice
        # repair sequence: dry run on fresh broken mirror, real repair, second run
        _root, n08_mirror_dir, n08_rep, n08_ws, n08_project = n08_mirror("repair-seq")
        n08_write(os.path.join(n08_rep, "definition", "report.json"),
                  json.dumps(n08_reg([n08_item]), indent=2) + "\n")
        n08_write(os.path.join(n08_rep, "definition", "pages", "pages.json"),
                  json.dumps({"pageOrder": ["p1", "p2"], "activePageName": "p1"}, indent=2) + "\n")
        span_opaque = '{ "PackageType":1,   "ItemName":42,"PackageName":"RegisteredResources" }'
        span_nested = ('{"PackageName":"RegisteredResources","PackageType":1,"ItemName":'
                       '{"ResourcePackageItem":  { "ItemName" : "inner999.png" }}}')
        span_reg = '{"ItemName":"logo123456.png", "PackageType" : 1,"PackageName" :"RegisteredResources"}'
        span_missing = '{ "ItemName" :"ghost123456.png","PackageName":"RegisteredResources","PackageType":1 }'
        rr_path = os.path.join(n08_rep, "StaticResources", "RegisteredResources", "logo123456.png")
        os.makedirs(os.path.dirname(rr_path), exist_ok=True)
        with open(rr_path, "wb") as f:
            f.write(png(2, 2))

        def n08_img_obj(token):
            return [{"properties": {"image": {"image": {"url": {"expr": {"ResourcePackageItem": token}}}}}}]

        p1_text = n08_splice({"name": "WRONGNAME", "displayName": "Page 1",
                              "objects": {"background": n08_img_obj("@@OPAQUE@@"),
                                          "outspace": n08_img_obj("@@REG@@"),
                                          "general": [{"properties": {"imageUrl": {"expr": {
                                              "ResourcePackageItem": "@@NESTED@@"}}}}],
                                          "header": n08_img_obj("@@MISSING@@")}},
                             [("@@OPAQUE@@", span_opaque), ("@@REG@@", span_reg),
                              ("@@NESTED@@", span_nested), ("@@MISSING@@", span_missing)])
        p1_path = os.path.join(n08_rep, "definition", "pages", "p1", "page.json")
        n08_write(p1_path, p1_text)
        v1_text = n08_splice({"name": "v1", "visual": {"visualType": "image", "objects": {"general": [
            {"properties": {"imageUrl": {"expr": {"ResourcePackageItem": "@@NESTED@@"}}}}]}}},
            [("@@NESTED@@", span_nested)])
        v1_path = os.path.join(n08_rep, "definition", "pages", "p1", "visuals", "v1", "visual.json")
        n08_write(v1_path, v1_text)
        p2_text = n08_splice({"name": "p2", "displayName": "Page 2",
                              "objects": {"background": n08_img_obj("@@OPAQUE@@")}},
                             [("@@OPAQUE@@", span_opaque)])
        p2_path = os.path.join(n08_rep, "definition", "pages", "p2", "page.json")
        n08_write(p2_path, p2_text)
        h0 = n08_tree(n08_mirror_dir)
        dry = repair.run(n08_ws, n08_project, dry_run=True)
        check(dry["result"] == "DRY_RUN" and "PAGE_NAME_MISMATCH" in {f["code"] for f in dry["fixes"]},
              f"N08 dry run reports pending fix: {dry}")
        check(n08_tree(n08_mirror_dir) == h0, "N08 dry run changed bytes")
        r1 = repair.run(n08_ws, n08_project)
        check(r1["result"] == "REPAIRED" and load(p1_path)["name"] == "p1", f"N08 repair1: {r1}")
        p1_after = text_of(p1_path)
        seg = {}
        keys = ['"background"', '"outspace"', '"general"', '"header"']
        for i, k in enumerate(keys):
            seg[k] = p1_after[p1_after.index(k):p1_after.index(keys[i + 1]) if i + 1 < len(keys) else len(p1_after)]
        check(span_opaque in seg['"background"'] and span_reg in seg['"outspace"']
              and span_nested in seg['"general"'] and span_missing in seg['"header"'],
              "N08 staged page reference spans byte-identical at original properties")
        check(load(p1_path)["objects"] == self.parse_json(p1_text)["objects"],
              "N08 staged page references semantically unchanged, none added or dropped")
        check(text_of(os.path.join(n08_rep, "definition", "report.json"))
              == json.dumps(n08_reg([n08_item]), indent=2) + "\n",
              "N08 registration byte-identical after repair")
        check(span_nested in text_of(v1_path), "N08 nested reference span byte-identical")
        check(text_of(p2_path) == p2_text, "N08 unstaged page wholly byte-identical")
        h1 = n08_tree(n08_mirror_dir)
        r2 = repair.run(n08_ws, n08_project)
        check(r2["result"] == "NOTHING_TO_REPAIR" and n08_tree(n08_mirror_dir) == h1,
              f"N08 repair2 idempotent: {r2}")

    def test_n08_repair_refusal_atomicity(self):
        check, refused = self.check, self.refused
        n08_mirror = self.n08_mirror
        n08_write = self.n08_write
        n08_tree = self.n08_tree
        n08_splice = self.n08_splice
        # repair refusal atomicity: earlier file stages, later file refuses
        for label, fields in (("count mismatch", True), ("sibling ambiguity", False)):
            _root, mdir, rep, ws_, project_ = n08_mirror("refuse-" + label.replace(" ", "-"))
            n08_write(os.path.join(rep, "definition", "report.json"), "{}\n")
            n08_write(os.path.join(rep, "definition", "pages", "pages.json"),
                      json.dumps({"pageOrder": ["p1", "p2"], "activePageName": "p1"}, indent=2) + "\n")
            n08_write(os.path.join(rep, "definition", "pages", "p1", "page.json"),
                      json.dumps({"name": "WRONGNAME", "displayName": "Page 1", "objects": {}}, indent=2) + "\n")
            n08_write(os.path.join(rep, "definition", "pages", "p2", "page.json"),
                      json.dumps({"name": "p2", "displayName": "Page 2", "objects": {}}, indent=2) + "\n")
            if fields:
                proj = {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "T"}},
                                              "Property": "Missing"}},
                        "queryRef": "T.Missing",
                        "ResourcePackageItem": {"PackageName": "RegisteredResources",
                                                "PackageType": 1, "ItemName": 42}}
                visual = {"name": "v1", "visual": {"visualType": "card",
                          "query": {"queryState": {"Values": {"projections": [proj]}}}, "objects": {}}}
                n08_write(os.path.join(rep, "definition", "pages", "p2", "visuals", "v1", "visual.json"),
                          json.dumps(visual, indent=2) + "\n")
            else:
                v_text = n08_splice({"name": "WRONGNAME", "visual": {"visualType": "image", "objects": {"general": [
                    {"properties": {"imageUrl": {"expr": {"ResourcePackageItem": "@@A@@"}}}},
                    {"properties": {"imageUrl": {"expr": {"ResourcePackageItem": "@@B@@"}}}}]}}},
                    [("@@A@@", '{ "ItemName":42 }'), ("@@B@@", '{"ItemName": 42}')])
                n08_write(os.path.join(rep, "definition", "pages", "p2", "visuals", "v1", "visual.json"), v_text)
            before = n08_tree(mdir)
            refused(repair.run, ws_, project_, code="REFUSED", fields=fields)
            check(n08_tree(mdir) == before, f"N08 repair refusal atomicity ({label})")

    def test_n08_preserve_regressions(self):
        check = self.check
        preserve = getattr(images, "preserve_reference_spans", None)
        check(preserve is not None, "N08 preserve helper prerequisite")
        if preserve is not None:
            for label, o, n in (
                    ("bool number mismatch", '{"a": {"ResourcePackageItem": {"ItemName": true}}}',
                     '{"a": {"ResourcePackageItem": {"ItemName": 1}}}'),
                    ("double reorder ambiguity",
                     '{"L": [{"M": [{"ResourcePackageItem": {"ItemName": "s"}}]},'
                     ' {"M": [{"ResourcePackageItem": {"ItemName": "x"}},'
                     ' {"ResourcePackageItem": { "ItemName": "s" }}]}]}',
                     '{"L": [{"M": [{"ResourcePackageItem": {"ItemName": "s"}},'
                     ' {"ResourcePackageItem": {"ItemName": "x"}}]},'
                     ' {"M": [{"ResourcePackageItem": {"ItemName": "s"}}]}]}'),
                    ("deep nesting",
                     '{"a": {"ResourcePackageItem": ' + '{"x": ' * 2000 + "1" + "}" * 2000 + "}}",
                     '{"a": {"ResourcePackageItem": ' + '{"x": ' * 2000 + "1" + "}" * 2000 + "}}")):
                try:
                    preserve(o, n)
                    check(False, f"N08 helper {label} must refuse")
                except PbzError as e:
                    check(e.code == "REFUSED", f"N08 helper {label} refusal code: {e.code}")
                except Exception as e:
                    check(False, f"N08 helper {label} raised {type(e).__name__}: {e}")
            try:
                kept = preserve(
                    '{"rows": [{"ResourcePackageItem": {"ItemName": "s"}},'
                    ' {"ResourcePackageItem": {"ItemName": "s"}}],'
                    ' "other": {"ResourcePackageItem": { "ItemName": "s" }}}',
                    '{"rows": [{"ResourcePackageItem": {"ItemName": "s"}},'
                    ' {"ResourcePackageItem": {"ItemName": "s"}}],'
                    ' "other": {"ResourcePackageItem": {"ItemName": "s"}}}')
                check(kept == '{"rows": [{"ResourcePackageItem": {"ItemName": "s"}},'
                              ' {"ResourcePackageItem": {"ItemName": "s"}}],'
                              ' "other": {"ResourcePackageItem": { "ItemName": "s" }}}',
                      f"N08 identical siblings plus distinct elsewhere preserve exactly: {kept}")
            except Exception as e:
                check(False, f"N08 identical siblings raised {type(e).__name__}: {e}")

    def test_n08_escaped_key_refusal(self):
        check, refused = self.check, self.refused
        n08_mirror = self.n08_mirror
        n08_write = self.n08_write
        n08_tree = self.n08_tree
        # escaped ResourcePackageItem key dropped by --fields: refuse, write nothing
        _root, mdir, rep, ws_, project_ = n08_mirror("refuse-escaped-key")
        n08_write(os.path.join(rep, "definition", "report.json"), "{}\n")
        n08_write(os.path.join(rep, "definition", "pages", "pages.json"),
                  json.dumps({"pageOrder": ["p1", "p2"], "activePageName": "p1"}, indent=2) + "\n")
        n08_write(os.path.join(rep, "definition", "pages", "p1", "page.json"),
                  json.dumps({"name": "WRONGNAME", "displayName": "Page 1", "objects": {}}, indent=2) + "\n")
        n08_write(os.path.join(rep, "definition", "pages", "p2", "page.json"),
                  json.dumps({"name": "p2", "displayName": "Page 2", "objects": {}}, indent=2) + "\n")
        n08_write(os.path.join(rep, "definition", "pages", "p2", "visuals", "v1", "visual.json"),
                  '{"name": "v1", "visual": {"visualType": "card", "query": {"queryState": {"Values": '
                  '{"projections": [{"field": {"Measure": {"Expression": {"SourceRef": {"Entity": "T"}}, '
                  '"Property": "Missing"}}, "queryRef": "T.Missing", '
                  '"Resource\\u0050ackageItem": {"PackageName": "RegisteredResources", '
                  '"PackageType": 1, "ItemName": 42}}]}}}, "objects": {}}}\n')
        before = n08_tree(mdir)
        refused(repair.run, ws_, project_, code="REFUSED", fields=True)
        check(n08_tree(mdir) == before, "N08 repair refusal atomicity (escaped key)")


class SvgDimensionTests(unittest.TestCase):
    def test_sub_half_dimensions(self):
        self.assertEqual(images.sniff(b'<svg width="0.4" height="0.5"/>'),
                         ("svg", None, None))

    def test_sub_half_width_falls_back_to_viewbox(self):
        self.assertEqual(images.sniff(b'<svg width="0.4" viewBox="0 0 300 150"/>'),
                         ("svg", 300, 150))

    def test_nonpositive_viewbox_dimensions(self):
        for viewbox, expected in (
            (b"0 0 -300 150", ("svg", None, 150)),
            (b"0 0 300 -150", ("svg", 300, None)),
            (b"0 0 0 0", ("svg", None, None)),
        ):
            with self.subTest(viewbox=viewbox):
                self.assertEqual(images.sniff(b'<svg viewBox="' + viewbox + b'"/>'),
                                 expected)

    def test_nonfinite_viewbox_dimensions(self):
        for viewbox, expected in (
            (b"0 0 nan inf", ("svg", None, None)),
            (b"0 0 nan 150", ("svg", None, 150)),
            (b"0 0 inf 150", ("svg", None, 150)),
            (b"0 0 1e999 150", ("svg", None, 150)),
        ):
            with self.subTest(viewbox=viewbox):
                self.assertEqual(images.sniff(b'<svg viewBox="' + viewbox + b'"/>'),
                                 expected)

    def test_overflowing_width(self):
        data = b'<svg width="' + b"9" * 400 + b'" height="40"/>'
        self.assertEqual(images.sniff(data), ("svg", None, 40))

    def test_negative_viewbox_origin(self):
        self.assertEqual(images.sniff(b'<svg viewBox="-10 -20 300 150"/>'),
                         ("svg", 300, 150))

    def test_pixel_dimensions(self):
        self.assertEqual(images.sniff(b'<svg width="120px" height="40"/>'),
                         ("svg", 120, 40))

    def test_round_half_even_dimensions(self):
        self.assertEqual(images.sniff(b'<svg width="1.5" height="2.5"/>'),
                         ("svg", 2, 2))


class T235ImagesTests(unittest.TestCase):
    """PKG-T2-35: A-images-1 complete reference discovery, A-images-3 bounded upload read."""

    check = ImageTests.check
    refused = ImageTests.refused

    def _mirror(self, label, page_doc=None, visual_doc=None, raw_page=None):
        import types as _types
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="pbz-t235-"))
        root = os.path.join(tmp, label)
        mirror = os.path.join(root, "mirror")
        rep = os.path.join(mirror, "Canary.Report")
        item = "logo123456.png"
        docs = {
            os.path.join(rep, "definition", "report.json"): {
                "resourcePackages": [{"name": "RegisteredResources", "type": "RegisteredResources",
                                      "items": [{"name": item, "path": item, "type": "Image"}]}]},
            os.path.join(rep, "definition", "pages", "p1", "page.json"):
                page_doc if page_doc is not None else {"name": "p1", "displayName": "Page 1", "objects": {}},
            os.path.join(rep, "definition", "pages", "p1", "visuals", "v1", "visual.json"):
                visual_doc if visual_doc is not None else {"name": "v1", "visual": {"visualType": "image", "objects": {}}},
        }
        for path, doc in docs.items():
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(doc) + "\n")
        if raw_page is not None:
            with open(os.path.join(rep, "definition", "pages", "p1", "page.json"),
                      "w", encoding="utf-8", newline="\n") as handle:
                handle.write(raw_page)
        ws = _types.SimpleNamespace(mirror=mirror, private=os.path.join(root, "private"))
        project = _types.SimpleNamespace(name="Canary", mirror_report=rep, ws=ws,
                                         report_dir=os.path.join(root, "real", "Canary.Report"))
        return ws, project, rep, item

    @staticmethod
    def _rpi(item):
        return {"expr": {"ResourcePackageItem": {"PackageName": "RegisteredResources",
                                                 "PackageType": 1, "ItemName": item}}}

    def test_t235_page_reference_outside_objects_blocks_remove(self):
        item = "logo123456.png"
        page = {"name": "p1", "displayName": "Page 1", "objects": {},
                "extra": {"nested": [self._rpi(item)]}}
        ws, project, rep, _ = self._mirror("page-outside", page_doc=page)
        refs = [r for r in images.scan(rep) if r["item"] == item]
        self.assertEqual(len(refs), 1, f"page outside-objects reference missed: {refs}")
        self.assertEqual(refs[0]["file"], "definition/pages/p1/page.json")
        self.assertFalse(refs[0]["flat"])
        self.refused(images.remove, ws, project, item, code="IN_USE")

    def test_t235_visual_reference_outside_object_maps_blocks_remove(self):
        item = "logo123456.png"
        visual = {"name": "v1", "visual": {"visualType": "image", "objects": {}},
                  "extra": self._rpi(item)}
        ws, project, rep, _ = self._mirror("visual-outside", visual_doc=visual)
        refs = [r for r in images.scan(rep) if r["item"] == item]
        self.assertEqual(len(refs), 1, f"visual outside-maps reference missed: {refs}")
        self.assertEqual(refs[0]["file"], "definition/pages/p1/visuals/v1/visual.json")
        self.refused(images.remove, ws, project, item, code="IN_USE")

    def test_t235_labeled_and_outside_references_not_duplicated(self):
        item = "logo123456.png"
        labeled = {"background": [{"properties": {"image": {"image": {
            "name": {"expr": {"Literal": {"Value": "'logo'"}}}, "url": self._rpi(item)}}}}]}
        page = {"name": "p1", "displayName": "Page 1", "objects": labeled,
                "extra": [self._rpi(item), {"deep": self._rpi(item)}]}
        ws, project, rep, _ = self._mirror("multiplicity", page_doc=page)
        refs = [r for r in images.scan(rep) if r["item"] == item]
        self.assertEqual(len(refs), 3, f"expected labeled + two outside references: {refs}")
        self.assertEqual(sum(1 for r in refs if "canvas background" in r["where"]), 1,
                         f"labeled reference duplicated or lost: {refs}")
        self.assertEqual(sum(1 for r in refs if r["where"] == "definition/pages/p1/page.json"), 2,
                         f"outside references not generic-labeled: {refs}")

    def test_t235_non_dict_page_reference_blocks_remove(self):
        item = "logo123456.png"
        ws, project, rep, _ = self._mirror("non-dict", page_doc=[{"extra": self._rpi(item)}])
        refs = [r for r in images.scan(rep) if r["item"] == item]
        self.assertEqual(len(refs), 1, f"non-dict page reference missed: {refs}")
        self.refused(images.remove, ws, project, item, code="IN_USE")

    def test_t235_non_dict_visual_reference_blocks_remove(self):
        item = "logo123456.png"
        ws, project, rep, _ = self._mirror("non-dict-visual", visual_doc=[{"extra": self._rpi(item)}])
        refs = [r for r in images.scan(rep) if r["item"] == item]
        self.assertEqual(len(refs), 1, f"non-dict visual reference missed: {refs}")
        self.refused(images.remove, ws, project, item, code="IN_USE")

    def test_t235_check_flags_outside_map_unregistered_reference(self):
        page = {"name": "p1", "displayName": "Page 1", "objects": {},
                "extra": self._rpi("ghost123456.png")}
        ws, project, rep, _ = self._mirror("check-outside", page_doc=page)
        codes = []
        images.check(lambda sev, code, where, msg: codes.append(code), rep, lambda n: True)
        self.assertIn("PBIR_IMAGE_NOT_REGISTERED", codes,
                      f"outside-map unregistered reference not flagged: {codes}")
        self.assertNotIn("PBIR_IMAGE_FLAT", codes)

    def test_t235_check_flags_visual_outside_map_unregistered_reference(self):
        visual = {"name": "v1", "visual": {"visualType": "image", "objects": {}},
                  "extra": self._rpi("ghost123456.png")}
        ws, project, rep, _ = self._mirror("check-visual-outside", visual_doc=visual)
        codes = []
        images.check(lambda sev, code, where, msg: codes.append(code), rep, lambda n: True)
        self.assertIn("PBIR_IMAGE_NOT_REGISTERED", codes,
                      f"visual outside-map unregistered reference not flagged: {codes}")
        self.assertNotIn("PBIR_IMAGE_FLAT", codes)

    def test_t235_unparseable_page_remove_refused(self):
        ws, project, rep, item = self._mirror("unparseable", raw_page="{not json")
        self.refused(images.remove, ws, project, item, code="REFUSED")

    def _asset(self, label, data):
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="pbz-t235-asset-"))
        path = os.path.join(tmp, label)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_t235_add_bounded_read_refuses_grown_file(self):
        ws, project, rep, _ = self._mirror("grown")
        data = png(8, 8) + b"\x00" * 4096
        src = self._asset("grown.png", data)
        reads = []
        real_open = open

        class Spy:
            def __init__(self, handle):
                self._handle = handle

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return self._handle.__exit__(*exc)

            def read(self, size=-1):
                reads.append(size)
                return self._handle.read(size)

        def spy_open(path, mode="r", *args, **kw):
            handle = real_open(path, mode, *args, **kw)
            return Spy(handle) if os.path.abspath(path) == os.path.abspath(src) else handle

        with patch.object(images, "MAX_BYTES", 1024), \
                patch.object(images.os.path, "getsize",
                             side_effect=lambda p, _r=os.path.getsize:
                             100 if os.path.abspath(p) == os.path.abspath(src) else _r(p)), \
                patch("builtins.open", spy_open):
            with self.assertRaises(PbzError) as caught:
                images.add(ws, project, src)
        self.assertEqual(caught.exception.code, "TOO_LARGE")
        self.assertIn("more than", str(caught.exception))
        self.assertTrue(reads and all(0 < size <= 1025 for size in reads),
                        f"upload read not bounded to MAX_BYTES + 1: {reads}")

    def test_t235_add_exact_limit_and_one_over(self):
        ws, project, rep, _ = self._mirror("boundary")
        base = png(4, 4)
        exact = self._asset("exact.png", base + b"\x00" * (2048 - len(base)))
        over = self._asset("over.png", base + b"\x00" * (2049 - len(base)))
        with patch.object(images, "MAX_BYTES", 2048):
            out = images.add(ws, project, exact)
            self.assertEqual(out["result"], "STAGED")
            self.refused(images.add, ws, project, over, code="TOO_LARGE")

    def test_t235_add_size_metadata_from_actual_bytes(self):
        ws, project, rep, _ = self._mirror("shrink")
        src = self._asset("small.png", png(4, 4))
        with patch.object(images, "LARGE_BYTES", 1024), \
                patch.object(images.os.path, "getsize",
                             side_effect=lambda p, _r=os.path.getsize:
                             4096 if os.path.abspath(p) == os.path.abspath(src) else _r(p)):
            out = images.add(ws, project, src)
        self.assertEqual(out["size_kib"], max(1, round(len(png(4, 4)) / 1024)))
        self.assertNotIn("warning", out)

    def test_t235_add_warning_from_actual_bytes(self):
        ws, project, rep, _ = self._mirror("warn")
        data = png(8, 8) + b"\x00" * 4096
        src = self._asset("big.png", data)
        with patch.object(images, "LARGE_BYTES", 1024), \
                patch.object(images.os.path, "getsize",
                             side_effect=lambda p, _r=os.path.getsize:
                             100 if os.path.abspath(p) == os.path.abspath(src) else _r(p)):
            out = images.add(ws, project, src)
        self.assertIn("warning", out)
        self.assertEqual(out["size_kib"], round(len(data) / 1024))


    def test_t235_add_present_size_metadata_from_actual_bytes(self):
        ws, project, rep, item = self._mirror("present")
        data = png(8, 8) + b"\x00" * 4096
        rr = os.path.join(project.report_dir, "StaticResources", "RegisteredResources")
        os.makedirs(rr, exist_ok=True)
        with open(os.path.join(rr, item), "wb") as handle:
            handle.write(data)
        src = self._asset("same.png", data)
        with patch.object(images, "LARGE_BYTES", 1024), \
                patch.object(images.os.path, "getsize",
                          side_effect=lambda p, _r=os.path.getsize:
                          100 if os.path.abspath(p) == os.path.abspath(src) else _r(p)):
            out = images.add(ws, project, src)
        self.assertEqual(out["result"], "PRESENT")
        self.assertEqual(out["size_kib"], round(len(data) / 1024))
        self.assertNotIn("warning", out)


class ImageCleanupProbeTests(unittest.TestCase):
    def test_source_cleanup(self):
        source = Path(__file__).read_text(encoding="utf-8")
        with self.subTest(clause="no mk" "dtemp"):
            self.assertFalse("mk" "dtemp" in source, "Use TemporaryDirectory for image fixtures")
        with self.subTest(clause="image fixtures use TemporaryDirectory"):
            self.assertIn("TemporaryDirectory(", inspect.getsource(ImageTests.setUp))
            self.assertIn("TemporaryDirectory(", inspect.getsource(N08Tests.setUp))
        with self.subTest(clause="MAX_BYTES patch is scoped"):
            self.assertRegex(source, r"""patch\.object\(\s*images,\s*['"]MAX_BYTES['"],\s*100\s*\)""")
            self.assertNotRegex(source, r"(?m)^\s*images\.MAX_BYTES\s*=(?!=)")
        with self.subTest(clause="no direct report_author assignment"):
            self.assertNotRegex(source, r"(?m)^\s*validate\.report_author\s*=(?!=)")
        with self.subTest(clause="no bare open read or write"):
            self.assertNotRegex(source, r"\bopen\s*\([^\n]*\)\s*\.\s*(?:read|write)\s*\(")

    def test_max_bytes_restored_after_exception(self):
        original = images.MAX_BYTES
        with self.assertRaisesRegex(RuntimeError, "^synthetic probe$"):
            with patch.object(images, "MAX_BYTES", 100):
                self.assertEqual(images.MAX_BYTES, 100)
                raise RuntimeError("synthetic probe")
        self.assertEqual(images.MAX_BYTES, original)


if __name__ == "__main__":
    unittest.main()
