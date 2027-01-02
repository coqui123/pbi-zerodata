"""Offline synthetic preview privacy, layout-contract and path-safety regression tests."""
from __future__ import annotations

import hashlib
import base64
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))
from pbz import preview  # noqa: E402
from pbz import changes  # noqa: E402
from pbz import deps  # noqa: E402
from pbz import evidence  # noqa: E402
from pbz import consent  # noqa: E402
from pbz.common import PbzError  # noqa: E402


def _svg_privacy_problems(svg, metadata, result):
    texts = [svg]
    if metadata is not None:
        texts.append(metadata)
    if result is not None:
        texts.append(json.dumps(result, ensure_ascii=False))
    return [mark for mark in ('CANARY PRIVATE BUSINESS TITLE', '987654', 'CANARYPAYLOAD', 'data:image')
            if any(mark in text for text in texts)]


def literal(value):
    return {'expr': {'Literal': {'Value': value}}}


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding='utf-8')


class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='pbz-preview-fake-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'workspace'
        self.mirror = self.root / 'pbz-workspace'
        self.report = self.mirror / 'Synthetic.Report'
        self.page = self.report / 'definition/pages/p1'
        save(self.page / 'page.json', {'name': 'p1', 'displayName': 'Synthetic page', 'width': 400, 'height': 240})
        self.ws = SimpleNamespace(root=str(self.root), mirror=str(self.mirror))
        self.project = SimpleNamespace(name='Synthetic', mirror_report=str(self.report))

    def visual(self, name, kind, box, title=None, font=10, **extra):
        obj = {'name': name, 'position': dict(zip(['x','y','width','height'], box)),
               'visual': {'visualType': kind, 'objects': {}, 'visualContainerObjects': {}}}
        if title:
            obj['visual']['visualContainerObjects']['title'] = [{'properties': {
                'text': literal("'" + title + "'"), 'fontSize': literal(str(font) + 'D')}}]
        obj.update(extra)
        save(self.page / 'visuals' / name / 'visual.json', obj)
        return obj

    def codes(self, result):
        return {f['code'] for f in result['findings']}

    def assert_layout(self, result, gate, findings):
        expected = [{'page': 'p1', **finding} for finding in findings]
        self.assertEqual(self.codes(result), {finding['code'] for finding in expected})
        self.assertEqual(result['findings'], expected)
        self.assertEqual(result['gate'], gate)

    # PKG-T4-04 T51-11
    def test_clean_and_warning_only_layouts_pass(self):
        box = [100, 20, 200, 100]
        self.visual('v', 'card', box)
        self.assert_layout(preview.run(self.ws, self.project), 'PASS', [])
        self.visual('v', 'denebFAKE', box)
        self.assert_layout(preview.run(self.ws, self.project), 'PASS', [
            {'code': 'CUSTOM_VISUAL_RENDER_UNSUPPORTED', 'severity': 'warning', 'visual': 'v'},
        ])

    # PKG-T4-04 T51-11
    def test_canvas_and_zero_size_boundaries(self):
        for box, gate, code in (
            ([0, 0, 400, 240], 'PASS', None),
            ([0, 0, 400.01, 240], 'FAIL', 'OFF_CANVAS'),
            ([10, 10, 0, 10], 'FAIL', 'ZERO_SIZE'),
            ([10, 10, 0.01, 10], 'PASS', None),
        ):
            with self.subTest(box=box):
                self.visual('v', 'card', box)
                findings = [{'code': code, 'severity': 'error', 'visual': 'v'}] if code else []
                self.assert_layout(preview.run(self.ws, self.project), gate, findings)

    # PKG-T4-04 T51-11
    def test_assigned_region_boundaries(self):
        spec = {'regions': {'body': [50, 0, 300, 240]}, 'assignments': {'v': 'body'}}
        outline = {'code': 'OUTLINE_NEAR_REGION_EDGE', 'severity': 'warning',
                   'visual': 'v', 'region': 'body'}
        outside = {'code': 'OUTSIDE_REGION', 'severity': 'error', 'visual': 'v', 'region': 'body'}
        for box, gate, findings in (
            ([50.5, 0.5, 299, 239], 'PASS', []),
            ([50, 0, 300, 240], 'PASS', [outline]),
            ([50, 0, 300.01, 240], 'FAIL', [outside, outline]),
        ):
            with self.subTest(box=box):
                self.visual('v', 'card', box)
                self.assert_layout(preview.run(self.ws, self.project, spec=spec), gate, findings)

    # PKG-T4-04 T51-11
    def test_overlap_area_boundary(self):
        self.visual('a', 'card', [0, 0, 10, 2])
        self.visual('b', 'card', [8, 0, 10, 2])
        self.assert_layout(preview.run(self.ws, self.project), 'PASS', [])
        self.visual('b', 'card', [7.5, 0, 10, 2])
        self.assert_layout(preview.run(self.ws, self.project), 'FAIL', [
            {'code': 'UNDECLARED_OVERLAP', 'severity': 'error', 'visuals': ['a', 'b']},
        ])

    # PKG-T4-04 T51-11
    def test_overlap_exemption_applies_only_to_declared_pair(self):
        box = [10, 10, 100, 100]
        spec = {'allow_overlaps': [['a', 'b']]}
        self.visual('a', 'card', box)
        self.visual('b', 'card', box)
        self.assert_layout(preview.run(self.ws, self.project, spec=spec), 'PASS', [])
        self.visual('c', 'card', box)
        self.assert_layout(preview.run(self.ws, self.project, spec=spec), 'FAIL', [
            {'code': 'UNDECLARED_OVERLAP', 'severity': 'error', 'visuals': ['a', 'c']},
            {'code': 'UNDECLARED_OVERLAP', 'severity': 'error', 'visuals': ['b', 'c']},
        ])

    def test_malformed_nested_containers_raise_bad_json(self):
        for key, value in (
            ('position', []), ('visual', None), ('visualType', []),
            ('objects', []), ('title', {}), ('title', [None]),
            ('title', [{'selector': [1]}]), ('title', [{'properties': None}]),
            ('title', [{'properties': {'text': {'expr': []}}}]),
            ('title', [{'properties': {'text': {'expr': {'Literal': None}}}}]),
            ('general', [{'properties': {'paragraphs': [None]}}]),
            ('general', [{'properties': {'paragraphs': [{'textRuns': [{'textStyle': []}]}]}}]),
            ('fill', [{'properties': {'fillColor': {'solid': []}}}]),
        ):
            with self.subTest(key=key, value=value):
                obj = self.visual('v', 'textbox', [0, 0, 100, 100])
                if key in ('position', 'visual'):
                    obj[key] = value
                elif key in ('visualType', 'objects'):
                    obj['visual'][key] = value
                else:
                    obj['visual']['objects'][key] = value
                save(self.page / 'visuals/v/visual.json', obj)
                with self.assertRaises(PbzError) as caught:
                    preview.run(self.ws, self.project)
                self.assertEqual(caught.exception.code, 'BAD_JSON')

    def test_malformed_page_objects_raise_bad_json(self):
        for objects in ([], {'background': [None]}, {'outspace': [{'properties': None}]}):
            with self.subTest(objects=objects):
                save(self.page / 'page.json', {'name': 'p1', 'objects': objects})
                with self.assertRaises(PbzError) as caught:
                    preview.run(self.ws, self.project)
                self.assertEqual(caught.exception.code, 'BAD_JSON')

    def test_synthetic_svg_never_copies_labels_values_or_images(self):
        secret = 'CANARY PRIVATE BUSINESS TITLE'
        obj = self.visual('card1', 'card', [110,20,120,80], secret)
        obj['visual']['objects']['unsafe'] = [{'properties': {
            'payload': literal("'data:image/png;base64,CANARYPAYLOAD'"),
            'amount': literal('987654D')}}]
        save(self.page / 'visuals/card1/visual.json', obj)
        self.visual('image1', 'image', [250,20,80,80])
        with patch('pbz.common.engine_call', side_effect=AssertionError('Engine forbidden')):
            result = preview.run(self.ws, self.project)
        record = result['pages'][0]
        svg = Path(record['svg']).read_text(encoding='utf-8')
        metadata = Path(record['metadata']).read_text(encoding='utf-8')
        self.assertIn('SYNTHETIC PREVIEW', svg)
        self.assertIn('>123</text>', svg)
        self.assertFalse(_svg_privacy_problems(svg, metadata, result))
        ET.fromstring(svg)
        self.assertIn('ASSET_PREVIEW_UNSUPPORTED', self.codes(result))
        self.assertEqual(record['native_visual_acceptance'], 'NOT_RUN')
        self.assertEqual(record['images'], 'WITHHELD')

    def test_svg_privacy_flags_metadata_canary(self):
        svg = '<svg xmlns="http://www.w3.org/2000/svg"></svg>'
        self.assertTrue(_svg_privacy_problems(svg, '{"title": "CANARY PRIVATE BUSINESS TITLE"}', ''),
                        'T51-4 witness: metadata canary went undetected')

    def test_sidebar_containment_checks_buttons_and_slicers(self):
        self.visual('button', 'actionButton', [4,10,115,30])
        self.visual('filter', 'slicer', [4,50,115,50])
        result = preview.run(self.ws, self.project, spec={'regions': {'sidebar': [0,0,100,240]}})
        spill = [f['visual'] for f in result['findings'] if f['code'] == 'OUTSIDE_REGION']
        self.assertEqual(set(spill), {'button','filter'})
        self.assertEqual(result['gate'], 'FAIL')

    def test_shapes_overlays_require_explicit_exemption(self):
        self.visual('under', 'card', [100,20,140,80])
        self.visual('over', 'actionButton', [100,20,140,80])
        self.assertIn('UNDECLARED_OVERLAP', self.codes(preview.run(self.ws, self.project)))
        result = preview.run(self.ws, self.project, spec={'allow_overlaps': [['under','over']]})
        self.assertNotIn('UNDECLARED_OVERLAP', self.codes(result))

    def test_overlap_pruning_and_original_pair_order(self):
        with self.subTest("original pair order and allowed overlap"):
            for name, x in (("a", 20), ("b", 0), ("c", 10), ("d", 5)):
                self.visual(name, "card", [x, 0, 40, 20])
            result = preview.run(self.ws, self.project, spec={"allow_overlaps": [["a", "c"]]})
            self.assertEqual([f["visuals"] for f in result["findings"] if f["code"] == "UNDECLARED_OVERLAP"],
                             [["a", "b"], ["a", "d"], ["b", "c"], ["b", "d"], ["c", "d"]])
        with self.subTest("separated visuals"):
            for index in range(200):
                name = "abcd"[index] if index < 4 else f"v{index:03}"
                self.visual(name, "card", [index * 2, 0, 1, 20])
            with patch.object(preview, "_overlap", wraps=preview._overlap) as overlap:
                result = preview.run(self.ws, self.project)
            self.assertNotIn("UNDECLARED_OVERLAP", self.codes(result))
            self.assertEqual(overlap.call_count, 0, "A-preview-4")

    def test_font_fit_and_regions_use_numeric_geometry_only(self):
        self.visual('long', 'textbox', [100,10,80,22], 'CANARY' * 40, font=22)
        self.visual('sparse', 'card', [110,80,20,30], 'Metric', font=7)
        spec = {'regions': {'body': [100,0,300,240]}, 'min_region_fill': {'body': .8}, 'min_font_pt': 9}
        result = preview.run(self.ws, self.project, spec=spec)
        self.assertIn('TEXT_CLIPPING_RISK', self.codes(result))
        self.assertIn('FONT_BELOW_MINIMUM', self.codes(result))
        self.assertIn('REGION_UNDERUSED', self.codes(result))
        # Font-free source text is never returned by lint either.
        self.assertNotIn('CANARY', json.dumps(result))
        self.assertLess(result['pages'][0]['region_fill']['body'], .8)

    def test_custom_visual_and_background_are_explicitly_unsupported(self):
        self.visual('custom', 'denebFAKE', [100,20,200,100])
        page = {'name':'p1','displayName':'Synthetic page','width':400,'height':240,
                'objects':{'background':[{'properties':{'image':{'image':{'url':literal("'CANARY'\n")}}}}]}}
        save(self.page/'page.json', page)
        result = preview.run(self.ws, self.project)
        self.assertIn('CUSTOM_VISUAL_RENDER_UNSUPPORTED', self.codes(result))
        self.assertIn('BACKGROUND_ASSET_WITHHELD', self.codes(result))
        self.assertEqual(result['pages'][0]['custom_visual_rendering'], 'UNSUPPORTED')
        svg = Path(result['pages'][0]['svg']).read_text(encoding='utf-8')
        self.assertNotIn('CANARY', svg)
        self.assertNotIn('CANARY', json.dumps(result))

    def test_page_selection_and_deterministic_output(self):
        self.visual('card', 'card', [100,20,200,100])
        result = preview.run(self.ws, self.project, page='Synthetic page')
        first = Path(result['pages'][0]['svg']).read_bytes()
        second = preview.run(self.ws, self.project, page='p1')
        self.assertEqual(first, Path(second['pages'][0]['svg']).read_bytes())
        # A traversal page name matches no page: pinned as NOT_FOUND (the
        # current contract), not merely any PbzError.
        with self.assertRaises(PbzError) as raised:
            preview.run(self.ws, self.project, page='../outside')
        self.assertEqual(raised.exception.code, 'NOT_FOUND')

    def test_contract_rejects_data_assets_unknown_keys_and_bad_types(self):
        self.visual('card', 'card', [100,20,200,100])
        bad = [{'data':[]}, {'asset':'anything.png'}, {'regions':{'x':[0,0,0,2]}},
               {'regions':{'x':[0,0,float('nan'),2]}}, {'assignments':{'card':'missing'}},
               {'allow_overlaps':[['one']]}, {'min_font_pt':True}, {'version':2}, {'version':True}]
        for spec in bad:
            with self.subTest(spec=spec), self.assertRaises(PbzError) as raised:
                preview.run(self.ws, self.project, spec=spec)
            self.assertEqual(raised.exception.code, 'BAD_REQUEST')

    def test_contract_path_must_be_inside_mirror(self):
        outside = Path(self.tmp.name)/'contract.json'
        save(outside,{})
        with self.assertRaises(PbzError) as raised:
            preview.run(self.ws,self.project,spec=str(outside))
        self.assertEqual(raised.exception.code,'UNSAFE_PATH')

    def test_malformed_json_never_echoes_content(self):
        p=self.page/'visuals/broken/visual.json';p.parent.mkdir(parents=True)
        p.write_text('{CANARY SECRET}',encoding='utf-8')
        with self.assertRaises(PbzError) as raised:
            preview.run(self.ws,self.project)
        self.assertNotIn('CANARY',str(raised.exception))
        self.assertNotIn('{CANARY SECRET}', str(raised.exception))
        self.assertNotIn('{CANARY SECRET}', raised.exception.detail)

    def test_malformed_json_detail_leak_fails_privacy_check(self):
        error = PbzError('BAD_JSON')
        error.detail = '{CANARY SECRET}'
        read = preview._read

        def read_with_leak(path, mirror):
            if path.parent.name == 'broken' and path.name == 'visual.json':
                raise error
            return read(path, mirror)

        witness = PreviewTests('test_malformed_json_never_echoes_content')
        self.addCleanup(witness.doCleanups)
        witness.setUp()
        with patch.object(preview, '_read', side_effect=read_with_leak):
            with self.assertRaises(AssertionError):
                witness.test_malformed_json_never_echoes_content()

    def test_output_symlinks_are_rejected(self):
        self.visual('card','card',[100,20,200,100])
        outside=Path(self.tmp.name)/'outside';outside.mkdir()
        try:
            (self.mirror/'previews').symlink_to(outside,target_is_directory=True)
        except (OSError,NotImplementedError):
            import subprocess
            made = subprocess.run(["cmd", "/c", "mklink", "/J", str(self.mirror/'previews'), str(outside)], capture_output=True)
            if made.returncode != 0:
                self.skipTest('Creating symlinks is unavailable')
        with self.assertRaises(PbzError) as raised:
            preview.run(self.ws,self.project)
        self.assertEqual(raised.exception.code,'UNSAFE_PATH')
        self.assertEqual(list(outside.iterdir()),[])

    def test_temporary_output_symlink_cannot_truncate_external_file(self):
        self.visual('card','card',[100,20,200,100])
        out=self.mirror/'previews';out.mkdir()
        outside=Path(self.tmp.name)/'important.txt';outside.write_text('KEEP',encoding='utf-8')
        name=hashlib.sha256(b'p1').hexdigest()[:20]+'.svg.pbz-tmp'
        link=out/name
        try:
            link.symlink_to(outside)
        except (OSError,NotImplementedError):
            import subprocess
            holder=Path(self.tmp.name)/'hold';holder.mkdir()
            (holder/'kept.txt').write_text('KEEP',encoding='utf-8')
            made=subprocess.run(["cmd","/c","mklink","/J",str(link),str(holder)],capture_output=True)
            if made.returncode!=0:
                self.skipTest('Creating symlinks is unavailable')
            outside=holder/'kept.txt'
        result=preview.run(self.ws,self.project)
        self.assertEqual(Path(result['pages'][0]['svg']).name,
                         hashlib.sha256(b'p1').hexdigest()[:20]+'.svg')
        self.assertEqual(outside.read_text(encoding='utf-8'),'KEEP')
        self.assertTrue(link.exists())

    def test_outline_extents_checked_without_exempting_control(self):
        obj=self.visual('button','actionButton',[2,5,96,30])
        obj['visual']['objects']['outline']=[{'properties':{'show':literal('true'),'weight':literal('8D')}}]
        save(self.page/'visuals/button/visual.json',obj)
        result=preview.run(self.ws,self.project,spec={'regions':{'sidebar':[0,0,100,240]}})
        self.assertIn('OUTLINE_NEAR_REGION_EDGE',self.codes(result))

    def test_missing_assignment_and_outside_region_are_not_silent(self):
        self.visual('card','card',[100,20,200,100])
        result=preview.run(self.ws,self.project,spec={'regions':{'body':[0,0,500,240]},'assignments':{'missing':'body'}})
        self.assertIn('ASSIGNED_VISUAL_NOT_FOUND',self.codes(result))
        self.assertIn('CONTRACT_REGION_OFF_CANVAS',self.codes(result))

    def test_only_unchanged_human_approved_png_can_be_preview_background(self):
        sys.path.insert(0,str(Path(__file__).resolve().parent))
        from test_consent import png
        self.visual('card','card',[100,20,200,100])
        self.ws.private=str(Path(self.tmp.name)/'private')
        asset=self.root/'brand.png';asset.write_bytes(png())
        # Canary precondition: the source asset really carries the marker, so
        # its absence from the embedded copy below is not vacuous.
        self.assertIn(b'CANARY_PNG_METADATA', asset.read_bytes())
        with patch('pbz.consent.dpapi.load_key',return_value=b'fake-preview-key'), \
                patch('pbz.consent.dpapi.protect',side_effect=lambda b:b), \
                patch('pbz.consent.dpapi.unprotect',side_effect=lambda b:b):
            receipt=consent.request(self.ws,str(asset),'brand-asset')
            spec={'asset_receipt':receipt['id'],'regions':{'sidebar':[0,0,100,240]}}
            with self.assertRaises(PbzError) as unapproved:preview.run(self.ws,self.project,spec=spec)
            self.assertEqual(unapproved.exception.code,'CONSENT_REQUIRED')
            with patch('pbz.consent._human_terminal',return_value=True):
                approved=consent.approve(self.ws,receipt['id'],human=True,attested=True)
            result=preview.run(self.ws,self.project,spec=spec)
            self.assertEqual(result['pages'][0]['images'],'APPROVED_BACKGROUND_ONLY')
            self.assertEqual(result['pages'][0]['background_sha256'],approved['sha256'])
            svg=ET.fromstring(Path(result['pages'][0]['svg']).read_text(encoding='utf-8'))
            image=svg.find('{http://www.w3.org/2000/svg}image')
            embedded=base64.b64decode(image.attrib['href'].split(',',1)[1])
            self.assertNotIn(b'CANARY_PNG_METADATA',embedded)
            asset.write_bytes(png(False))
            with self.assertRaises(PbzError) as tampered:preview.run(self.ws,self.project,spec=spec)
            self.assertEqual(tampered.exception.code,'CONSENT_REQUIRED')
            # Unapproved and tampered are indistinguishable by design: same
            # code and same detail, so neither leaks which check refused.
            self.assertEqual(tampered.exception.detail,unapproved.exception.detail)

    def test_capability_labels_do_not_claim_native_fit_or_interaction(self):
        self.visual('card', 'card', [20, 20, 100, 80])
        self.visual('custom', 'CustomViz', [140, 20, 100, 80])
        result = preview.run(self.ws, self.project)
        page = result['pages'][0]
        caps = page['capabilities']
        self.assertEqual(caps['layout'], 'geometry_only')
        self.assertEqual(caps['text_fit'], 'unsupported')
        self.assertEqual(caps['interaction'], 'unsupported')
        self.assertEqual(caps['custom_visuals'], 'unsupported')
        by_id = {item['id']: item['rendering'] for item in page['visual_capabilities']}
        self.assertEqual(by_id['card'], 'geometry_only')
        self.assertEqual(by_id['custom'], 'unsupported')
        stored = json.loads(Path(page['metadata']).read_text(encoding='utf-8'))
        self.assertEqual(stored['capabilities'], caps)
        blob = json.dumps(page)
        self.assertNotIn('native_text_fit', blob)
        self.assertNotIn('interaction_certified', blob)


class PreviewMinFontTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='pbz-preview-fake-')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / 'workspace'
        mirror = root / 'pbz-workspace'
        report = mirror / 'Synthetic.Report'
        self.page = report / 'definition/pages/p1'
        save(self.page / 'page.json', {'name': 'p1', 'displayName': 'Synthetic page', 'width': 400, 'height': 240})
        self.ws = SimpleNamespace(root=str(root), mirror=str(mirror))
        self.project = SimpleNamespace(name='Synthetic', mirror_report=str(report))

    @staticmethod
    def codes_for(result, vid):
        return {f['code'] for f in result['findings'] if f.get('visual') == vid}

    @staticmethod
    def run_text(text, font=None):
        run = {'value': text}
        if font is not None:
            run['textStyle'] = {'fontSize': literal(font)}
        return run

    @staticmethod
    def text_properties(text, font=None):
        properties = {'text': literal("'" + text + "'")}
        if font is not None:
            properties['fontSize'] = literal(font)
        return properties

    def visual_codes(self, vid, kind, objects, containers, box, min_font_pt):
        save(self.page / 'visuals' / vid / 'visual.json', {
            'name': vid,
            'position': dict(zip(('x', 'y', 'width', 'height'), box)),
            'visual': {'visualType': kind, 'objects': objects, 'visualContainerObjects': containers},
        })
        spec = {'regions': {'body': [0, 0, 400, 240]}, 'min_font_pt': min_font_pt}
        return self.codes_for(preview.run(self.ws, self.project, spec=spec), vid)

    def textbox(self, *runs, title=None, min_font_pt=9, box=(10, 10, 200, 60)):
        objects = {'general': [{'properties': {'paragraphs': [{'textRuns': list(runs)}]}}]} if runs else {}
        containers = {'title': [{'properties': title}]} if title is not None else {}
        return self.visual_codes(self._testMethodName, 'textbox', objects, containers, box, min_font_pt)

    def control(self, font=None, text='Go', min_font_pt=9):
        containers = {'text': [{'properties': self.text_properties(text, font)}]}
        return self.visual_codes(self._testMethodName, 'actionButton', {}, containers, (10, 10, 200, 60), min_font_pt)

    def test_small_last_run(self):
        codes = self.textbox(self.run_text('First', '14D'), self.run_text('Last', '8D'))
        self.assertIn('FONT_BELOW_MINIMUM', codes)

    def test_small_first_run(self):
        codes = self.textbox(self.run_text('First', '8D'), self.run_text('Last', '14D'))
        self.assertIn('FONT_BELOW_MINIMUM', codes)

    def test_runs_above_minimum(self):
        codes = self.textbox(self.run_text('First', '14D'), self.run_text('Last', '12D'))
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_small_shown_title_with_sized_runs(self):
        codes = self.textbox(self.run_text('First', '14D'), self.run_text('Last', '14D'),
                             title=self.text_properties('Title', '8D'))
        self.assertIn('FONT_BELOW_MINIMUM', codes)

    def test_hidden_title(self):
        title = self.text_properties('Title', '6D')
        title['show'] = literal('false')
        codes = self.textbox(self.run_text('Body', '14D'), title=title)
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_empty_run_does_not_update_inheritance(self):
        codes = self.textbox(self.run_text('', '6D'), self.run_text('Body'))
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_empty_title_does_not_update_inheritance(self):
        codes = self.textbox(self.run_text('Body'), title=self.text_properties('', '6D'))
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_unsized_run_after_small_run(self):
        codes = self.textbox(self.run_text('First', '8D'), self.run_text('Body'), self.run_text('Last', '14D'))
        self.assertIn('FONT_BELOW_MINIMUM', codes)

    def test_unsized_runs_after_small_title(self):
        codes = self.textbox(self.run_text('First'), self.run_text('Last'),
                             title=self.text_properties('Title', '8D'))
        self.assertIn('FONT_BELOW_MINIMUM', codes)

    def test_unsized_first_run_uses_textbox_default(self):
        codes = self.textbox(self.run_text('First'), self.run_text('Last', '14D'), min_font_pt=12)
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_unsized_first_run_default_is_18(self):
        codes = self.textbox(self.run_text('First'), self.run_text('Last', '22D'), min_font_pt=20)
        self.assertIn('FONT_BELOW_MINIMUM', codes)

    def test_invalid_first_run_default_is_18(self):
        codes = self.textbox(self.run_text('First', "'abc'"), self.run_text('Last', '22D'), min_font_pt=20)
        self.assertIn('FONT_BELOW_MINIMUM', codes)

    def test_unsized_run_inherits_explicit_size(self):
        codes = self.textbox(self.run_text('First', '24D'), self.run_text('Last'), min_font_pt=20)
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_unsized_runs_inherit_title_size(self):
        codes = self.textbox(self.run_text('First'), self.run_text('Last'),
                             title=self.text_properties('Title', '24D'), min_font_pt=20)
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_invalid_run_inherits_explicit_size(self):
        codes = self.textbox(self.run_text('First', '24D'), self.run_text('Last', "'abc'"), min_font_pt=20)
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_small_control_label(self):
        self.assertIn('FONT_BELOW_MINIMUM', self.control('8D'))

    def test_control_label_above_minimum(self):
        self.assertNotIn('FONT_BELOW_MINIMUM', self.control('14D'))

    def test_unsized_control_label(self):
        self.assertNotIn('FONT_BELOW_MINIMUM', self.control())

    def test_empty_control_label(self):
        self.assertNotIn('FONT_BELOW_MINIMUM', self.control('6D', text=''))

    def test_unsized_control_label_default_boundary(self):
        self.assertIn('FONT_BELOW_MINIMUM', self.control(min_font_pt=11))
        self.assertNotIn('FONT_BELOW_MINIMUM', self.control(min_font_pt=10))

    def test_textbox_without_text(self):
        self.assertNotIn('FONT_BELOW_MINIMUM', self.textbox(min_font_pt=20))

    def test_invalid_run_font_uses_inherited_size(self):
        codes = self.textbox(self.run_text('First', "'abc'"), self.run_text('Last', '14D'), min_font_pt=12)
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)

    def test_clipping_uses_last_run_font(self):
        codes = self.textbox(self.run_text('x' * 30, '8D'), self.run_text('y', '22D'),
                             box=(10, 10, 200, 40))
        self.assertIn('TEXT_CLIPPING_RISK', codes)
        self.assertIn('FONT_BELOW_MINIMUM', codes)

    def test_empty_run_updates_legacy_clipping_only(self):
        codes = self.textbox(self.run_text('x' * 30), self.run_text('', '22D'),
                             box=(10, 10, 200, 110))
        self.assertIn('TEXT_CLIPPING_RISK', codes)
        self.assertNotIn('FONT_BELOW_MINIMUM', codes)


class ChangesPreviewTests(unittest.TestCase):
    def test_calculation_item_diff_reports_measure_before_home_column(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from test_modeling_atomic import ModelingAtomicTests
        from pbz import changes, deps, mirror, rename, tmdl, usage

        ws, project, mdef = ModelingAtomicTests._project(self)
        ws.private = str(Path(ws.root, 'private'))
        path = Path(mdef, 'tables', 'Sales.tmdl')
        path.write_text('table Sales\n\tcolumn x\n\tmeasure x = 1\n'
                        '\tcalculationGroup\n\t\tcalculationItem Item = 1\n')
        mirror.snapshot(ws, project, 'test')
        path.write_text(path.read_text().replace('calculationItem Item = 1',
                                                'calculationItem Item = [x]'))
        result = changes.run(ws, project)
        self.assertEqual(result['result'], 'CHANGED')
        item = next(r for r in result['model'] if r['kind'] == 'calculationItem')
        self.assertEqual(item['expressions'][0]['refs_added'], ['[x]'])
        model = tmdl.load_model(mdef)
        doc = model.docs['tables/Sales.tmdl']
        reg = next(r for r in doc.regions if r.node.kind == 'calculationItem')
        bindings = deps.dax_region(doc.text, reg, deps.Resolver(model)).bindings
        self.assertEqual([b.ref for b in bindings], [deps.Ref('measure', 'Sales', 'x')])
        graph = usage.build(ws, project)
        self.assertIn(usage.key('measure', 'Sales', 'x'),
                      [e.dst for e in graph.out[usage.key('calc_item', 'Sales', 'Item')]])
        self.assertNotIn(usage.key('column', 'Sales', 'x'),
                         [e.dst for e in graph.out[usage.key('calc_item', 'Sales', 'Item')]])
        edits = rename.dax_ref_edits(doc.text, reg.start, reg.end, 'measure',
                                     'Sales', 'x', 'Renamed', 'Sales', res=deps.Resolver(model))
        self.assertEqual(edits, [(bindings[0].start, bindings[0].end, '[Renamed]')])


class ChangesCollisionTests(unittest.TestCase):
    """A-changes-1: owned-child expression regions of the same kind and property
    must not overwrite each other in a Rec's exprs; later occurrences are stored
    under #N-suffixed part labels (kind-segment suffix for source-ending parts),
    so every child expression survives into the diff. evidence.classify is not
    modified; its outcomes are pinned for the records this unit makes visible."""

    PRE = 'Synthetic.SemanticModel/definition/'

    def side(self, text, fname='tables/Sales.tmdl'):
        project = SimpleNamespace(name='Synthetic')
        return changes._model_side({self.PRE + fname: text}, project)

    def diff(self, ta, tb, fname='tables/Sales.tmdl'):
        ra, ma = self.side(ta, fname)
        rb, mb = self.side(tb, fname)
        return changes._compare_model(ra, rb, deps.Resolver(ma), deps.Resolver(mb))

    def rec(self, recs, kind, name):
        found = [r for r in recs if r.kind == kind and r.name == name]
        self.assertEqual(len(found), 1, f'{kind} {name}: {recs}')
        return found[0]

    def records(self, recs, kind, name):
        return [r for r in recs if r.get('kind') == kind and r.get('name') == name]

    @staticmethod
    def fsd(txt):
        return f'\t\tformatStringDefinition = "{txt}"\n'

    @staticmethod
    def src(txt):
        return f'\t\tformatStringDefinition =\n\t\t\tsource = "{txt}"\n'

    @staticmethod
    def kpi(val):
        return f'\t\tkpi =\n\t\t\tpartitionHint = {val}\n'

    @staticmethod
    def meas(children='', expr='1', name='M', desc=None):
        d = f'\t/// {desc}\n' if desc else ''
        return f"table Sales\n{d}\tmeasure {name} = {expr}\n{children}"

    @staticmethod
    def col(children, name='C'):
        return f'\tcolumn {name}\n\t\tdataType: int64\n{children}'

    def test_01_side_holds_both_children(self):
        recs, _ = self.side(self.meas(self.fsd('0.0') + self.fsd('0.00')))
        r = self.rec(recs, 'measure', 'M')
        self.assertEqual(r.exprs['formatStringDefinition.expression'], ('dax', '"0.0"'))
        self.assertEqual(r.exprs['formatStringDefinition.expression#2'], ('dax', '"0.00"'))

    def test_02_body_differs_when_first_child_changes(self):
        ra, _ = self.side(self.meas(self.fsd('0.0') + self.fsd('0.00')))
        rb, _ = self.side(self.meas(self.fsd('0.5') + self.fsd('0.00')))
        self.assertNotEqual(self.rec(ra, 'measure', 'M').body(),
                            self.rec(rb, 'measure', 'M').body())

    def test_03_diff_first_child_changed(self):
        out = self.diff(self.meas(self.fsd('0.0') + self.fsd('0.00')),
                        self.meas(self.fsd('0.5') + self.fsd('0.00')))
        found = self.records(out, 'measure', 'M')
        self.assertEqual(len(found), 1, out)
        self.assertEqual(found[0]['status'], 'modified')
        self.assertEqual(found[0]['expressions'],
                         [{'part': 'formatStringDefinition.expression',
                           'class': 'literal_only', 'literals_changed': 1}])
        self.assertEqual(evidence.classify(found[0], 'model'), 'LOGIC')

    def test_04_diff_second_child_changed_uses_suffixed_label(self):
        out = self.diff(self.meas(self.fsd('0.0') + self.fsd('0.00')),
                        self.meas(self.fsd('0.0') + self.fsd('0.5')))
        found = self.records(out, 'measure', 'M')
        self.assertEqual(len(found), 1, out)
        self.assertEqual(found[0]['status'], 'modified')
        self.assertEqual(found[0]['expressions'],
                         [{'part': 'formatStringDefinition.expression#2',
                           'class': 'literal_only', 'literals_changed': 1}])
        self.assertEqual(evidence.classify(found[0], 'model'), 'LOGIC')

    def test_05_source_collision_uses_kind_segment_suffix(self):
        recs, _ = self.side(self.meas(self.src('a') + self.src('b')))
        r = self.rec(recs, 'measure', 'M')
        self.assertEqual(r.exprs['formatStringDefinition.source'], ('dax', '"a"'))
        self.assertEqual(r.exprs['formatStringDefinition#2.source'], ('dax', '"b"'))

    def test_06_source_classify_pin(self):
        out = self.diff(self.meas(self.src('a') + self.src('b')),
                        self.meas(self.src('a') + self.src('c')))
        found = self.records(out, 'measure', 'M')
        self.assertEqual(len(found), 1, out)
        self.assertEqual(found[0]['expressions'],
                         [{'part': 'formatStringDefinition#2.source',
                           'class': 'literal_only', 'literals_changed': 1}])
        self.assertEqual(evidence.classify(found[0], 'model'), 'REFRESH_REQUIRED')

    def test_07_partition_hint_newly_visible(self):
        out = self.diff(self.meas(self.kpi(1) + self.kpi(2)),
                        self.meas(self.kpi(9) + self.kpi(2)))
        found = self.records(out, 'measure', 'M')
        self.assertEqual(len(found), 1, out)
        self.assertEqual(found[0]['expressions'],
                         [{'part': 'kpi.partitionHint',
                           'class': 'literal_only', 'literals_changed': 1}])
        self.assertEqual(evidence.classify(found[0], 'model'), 'REFRESH_REQUIRED')

    def test_08_rename_consequence_measure(self):
        out = self.diff(self.meas(self.fsd('0.0') + self.fsd('0.00')),
                        self.meas(self.fsd('0.5') + self.fsd('0.00'), name='M2'))
        statuses = {(r['name'], r['status']) for r in out if r['kind'] == 'measure'}
        self.assertEqual(statuses, {('M', 'removed'), ('M2', 'added')}, out)
        for r in out:
            if r['kind'] == 'measure':
                self.assertEqual(evidence.classify(r, 'model'), 'LOGIC')
        # Control: a rename with no child edit still reports renamed.
        out = self.diff(self.meas(self.fsd('0.0') + self.fsd('0.00')),
                        self.meas(self.fsd('0.0') + self.fsd('0.00'), name='M2'))
        found = self.records(out, 'measure', 'M2')
        self.assertEqual(len(found), 1, out)
        self.assertEqual(found[0]['status'], 'renamed')
        self.assertEqual(evidence.classify(found[0], 'model'), 'LOGIC')

    def test_08b_rename_consequence_column(self):
        ta = 'table T\n' + self.col(self.fsd('0.0') + self.fsd('0.00'))
        tb = 'table T\n' + self.col(self.fsd('0.5') + self.fsd('0.00'), name='C2')
        out = self.diff(ta, tb, 'tables/T.tmdl')
        statuses = {(r['name'], r['status']) for r in out if r['kind'] == 'column'}
        self.assertEqual(statuses, {('C', 'removed'), ('C2', 'added')}, out)
        for r in out:
            if r['kind'] == 'column':
                self.assertEqual(evidence.classify(r, 'model'), 'REFRESH_REQUIRED')

    def test_08c_match_reassignment(self):
        ta = 'table T\n' + self.col(self.fsd('0.0') + self.fsd('9.9'), name='A')
        tb = ('table T\n' + self.col(self.fsd('0.5') + self.fsd('9.9'), name='B')
              + self.col(self.fsd('0.0') + self.fsd('9.9'), name='C'))
        out = self.diff(ta, tb, 'tables/T.tmdl')
        by_name = {r['name']: r for r in out if r['kind'] == 'column'}
        self.assertEqual(by_name['C']['status'], 'renamed')
        self.assertEqual(by_name['C']['renamed_from'], 'A')
        self.assertEqual(evidence.classify(by_name['C'], 'model'), 'METADATA_ONLY')
        self.assertEqual(by_name['B']['status'], 'added')
        self.assertEqual(evidence.classify(by_name['B'], 'model'), 'REFRESH_REQUIRED')

    @staticmethod
    def collapsed(recs):
        """Emulate base _model_side exprs: later occurrences overwrite under the
        bare key, so each suffixed group collapses to its last child's value."""
        out = []
        for r in recs:
            exprs = {}
            for part, val in r.exprs.items():
                exprs[re.sub(r'#\d+(?=\.|$)', '', part)] = val
            out.append(changes.Rec(r.kind, r.table, r.name, r.file, r.lt, r.pkey,
                                   dict(r.props), exprs, r.desc, dict(r.ann), r.members))
        return out

    def base_diff(self, ta, tb, fname='tables/Sales.tmdl'):
        ra, ma = self.side(ta, fname)
        rb, mb = self.side(tb, fname)
        return changes._compare_model(self.collapsed(ra), self.collapsed(rb),
                                      deps.Resolver(ma), deps.Resolver(mb))

    def test_08c_base_pairing_control(self):
        # A-changes-2: collapsed B and C share one body key, so the match is
        # ambiguous and A pairs with neither (both stay added).
        ta = 'table T\n' + self.col(self.fsd('0.0') + self.fsd('9.9'), name='A')
        tb = ('table T\n' + self.col(self.fsd('0.5') + self.fsd('9.9'), name='B')
              + self.col(self.fsd('0.0') + self.fsd('9.9'), name='C'))
        out = self.base_diff(ta, tb, 'tables/T.tmdl')
        by_name = {r['name']: r for r in out if r['kind'] == 'column'}
        self.assertEqual(by_name['B']['status'], 'added')
        self.assertEqual(evidence.classify(by_name['B'], 'model'), 'REFRESH_REQUIRED')
        self.assertEqual(by_name['C']['status'], 'added')
        self.assertEqual(evidence.classify(by_name['C'], 'model'), 'REFRESH_REQUIRED')
        self.assertEqual(by_name['A']['status'], 'removed')
        self.assertEqual(evidence.classify(by_name['A'], 'model'), 'REFRESH_REQUIRED')

    def test_09_mixed_edit_class_change(self):
        out = self.diff(self.meas(self.src('a') + self.src('b'), expr='1'),
                        self.meas(self.src('a2') + self.src('b'), expr='2'))
        found = self.records(out, 'measure', 'M')
        self.assertEqual(len(found), 1, out)
        parts = {p['part'] for p in found[0]['expressions']}
        self.assertEqual(parts, {'expression', 'formatStringDefinition.source'})
        self.assertEqual(evidence.classify(found[0], 'model'), 'REFRESH_REQUIRED')

    def test_10_metadata_to_logic_class_change(self):
        out = self.diff(self.meas(self.fsd('0.0') + self.fsd('0.00'), desc='hello'),
                        self.meas(self.fsd('0.5') + self.fsd('0.00'), desc='world'))
        found = self.records(out, 'measure', 'M')
        self.assertEqual(len(found), 1, out)
        self.assertEqual(found[0]['description'], 'changed')
        self.assertIn('expressions', found[0])
        self.assertEqual(found[0]['expressions'],
                         [{'part': 'formatStringDefinition.expression',
                           'class': 'literal_only', 'literals_changed': 1}])
        self.assertEqual(evidence.classify(found[0], 'model'), 'LOGIC')

    def test_11_column_modified_pin(self):
        ta = 'table T\n' + self.col(self.fsd('0.0') + self.fsd('0.00'))
        tb = 'table T\n' + self.col(self.fsd('0.5') + self.fsd('0.00'))
        out = self.diff(ta, tb, 'tables/T.tmdl')
        found = self.records(out, 'column', 'C')
        self.assertEqual(len(found), 1, out)
        self.assertEqual(found[0]['status'], 'modified')
        self.assertEqual(found[0]['expressions'],
                         [{'part': 'formatStringDefinition.expression',
                           'class': 'literal_only', 'literals_changed': 1}])
        self.assertEqual(evidence.classify(found[0], 'model'), 'RECALC_REQUIRED')

    def test_controls_non_colliding_unchanged(self):
        recs, _ = self.side(self.meas(self.fsd('0.0')))
        r = self.rec(recs, 'measure', 'M')
        self.assertEqual(r.exprs, {'expression': ('dax', '1'),
                                   'formatStringDefinition.expression': ('dax', '"0.0"')})
        children = (self.fsd('0.0')
                    + '\t\tkpi =\n\t\t\ttargetExpression = 5\n\t\t\tstatusExpression = 6\n')
        recs, _ = self.side(self.meas(children))
        r = self.rec(recs, 'measure', 'M')
        self.assertEqual(set(r.exprs), {'expression', 'formatStringDefinition.expression',
                                        'kpi.targetExpression', 'kpi.statusExpression'})
        out = self.diff(self.meas(self.fsd('0.0')), self.meas(self.fsd('0.0')))
        self.assertEqual(self.records(out, 'measure', 'M'), [])


class UnsafePreviewTests(unittest.TestCase):
    """PKG-N-18 chunk 2: preview PNG is never auto-granted under unsafe mode."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='pbz-preview-unsafe-')
        self.addCleanup(self.tmp.cleanup)
        env_updates = {'PBZ_PRIVATE_ROOT': os.path.join(self.tmp.name, 'private')}
        if os.name != 'nt':
            env_updates['PBZ_FAKE_DPAPI'] = '1'
            env_updates['PBZ_TEST_HARNESS'] = '1'
        env_patch = patch.dict(os.environ, env_updates)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        had_unsafe = 'PBZ_UNSAFE' in os.environ
        prev_unsafe = os.environ.pop('PBZ_UNSAFE', None)

        def _restore_unsafe():
            if had_unsafe:
                os.environ['PBZ_UNSAFE'] = prev_unsafe
            else:
                os.environ.pop('PBZ_UNSAFE', None)

        self.addCleanup(_restore_unsafe)
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from pbz import common
        from test_consent import png

        self.root = Path(self.tmp.name) / 'workspace'
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / 'Synthetic.pbip').write_text(
            json.dumps({'version': '1.0', 'artifacts': [{'report': {'path': 'Synthetic.Report'}}]}),
            encoding='utf-8',
        )
        self.mirror = self.root / 'pbz-workspace'
        self.report = self.mirror / 'Synthetic.Report'
        self.page = self.report / 'definition/pages/p1'
        save(self.page / 'page.json', {'name': 'p1', 'displayName': 'Synthetic page', 'width': 400, 'height': 240})
        save(self.page / 'visuals/card1/visual.json', {
            'name': 'card1',
            'position': {'x': 110, 'y': 20, 'width': 120, 'height': 80},
            'visual': {'visualType': 'card', 'objects': {}, 'visualContainerObjects': {}},
        })
        self.asset = self.root / 'brand.png'
        self.asset.write_bytes(png())
        self.ws = common.Workspace(str(self.root))
        self.project = self.ws.project('Synthetic')

    def _run_cli(self, argv):
        import contextlib
        import io
        from pbz import cli
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with patch('pbz.consent._human_terminal', return_value=True), \
             contextlib.redirect_stdout(out_buf), \
             contextlib.redirect_stderr(err_buf):
            try:
                rc = cli.main(list(argv))
            except SystemExit as exc:
                self.fail(f'cli.main({argv!r}) exited via SystemExit({exc.code}): stderr={err_buf.getvalue()!r}')
        return rc, json.loads(out_buf.getvalue()), err_buf.getvalue()

    def test_cli_preview_under_unsafe_does_not_auto_grant_brand_asset(self):
        pending = consent.request(self.ws, str(self.asset), 'brand-asset')
        spec_json = json.dumps({'asset_receipt': pending['id'], 'regions': {'sidebar': [0, 0, 100, 240]}})

        with self.subTest(case='pending-brand-asset-refuses-under-cli-unsafe'):
            rc, data, err = self._run_cli([
                '--unsafe', '--workspace', str(self.root), '--project', 'Synthetic',
                'preview', '--spec', spec_json,
            ])
            self.assertNotEqual(rc, 0)
            self.assertIn('UNSAFE', err)
            self.assertIs(data.get('unsafe'), True)
            self.assertIs(data.get('ok'), False)
            self.assertNotEqual(data.get('error'), 'INTERNAL_ERROR')
            previews_dir = self.mirror / 'previews'
            if previews_dir.is_dir():
                for svg_file in previews_dir.glob('*.svg'):
                    self.assertNotIn('data:image/png', svg_file.read_text(encoding='utf-8'))
            st = consent.status(self.ws, pending['id'])
            self.assertEqual(st['status'], 'PENDING')
            self.assertIs(st['attested_no_sensitive_data'], False)
            self.assertNotIn('approved_by', st)
            stored = consent._load(self.ws, pending['id'])
            self.assertEqual(stored['status'], 'PENDING')
            self.assertIs(stored['attested_no_sensitive_data'], False)
            self.assertNotIn('approved_by', stored)

        with self.subTest(case='signed-unsafe-mode-brand-asset-receipt-refused-by-preview'):
            r_unsafe = consent.request(self.ws, str(self.asset), 'brand-asset')
            stored = consent._load(self.ws, r_unsafe['id'])
            stored['status'] = 'APPROVED'
            stored['approved_by'] = 'UNSAFE_MODE'
            stored['attested_no_sensitive_data'] = False
            stored['signature'] = consent._signature(self.ws, stored)
            consent._save(self.ws, stored)
            spec_u = {'asset_receipt': r_unsafe['id'], 'regions': {'sidebar': [0, 0, 100, 240]}}
            with self.assertRaises(PbzError):
                preview.run(self.ws, self.project, spec=spec_u)
            rc, data, err = self._run_cli([
                '--unsafe', '--workspace', str(self.root), '--project', 'Synthetic',
                'preview', '--spec', json.dumps(spec_u),
            ])
            self.assertNotEqual(rc, 0)
            self.assertIn('UNSAFE', err)
            self.assertIs(data.get('unsafe'), True)
            self.assertIs(data.get('ok'), False)

        with self.subTest(case='human-attested-brand-asset-still-works-under-cli-unsafe'):
            r_human = consent.request(self.ws, str(self.asset), 'brand-asset')
            with patch('pbz.consent._human_terminal', return_value=True):
                approved = consent.approve(self.ws, r_human['id'], human=True, attested=True)
            spec_h = json.dumps({'asset_receipt': r_human['id'], 'regions': {'sidebar': [0, 0, 100, 240]}})
            rc, data, err = self._run_cli([
                '--unsafe', '--workspace', str(self.root), '--project', 'Synthetic',
                'preview', '--spec', spec_h,
            ])
            self.assertEqual(rc, 0, data)
            self.assertIn('UNSAFE', err)
            self.assertIs(data.get('unsafe'), True)
            self.assertEqual(data['pages'][0]['images'], 'APPROVED_BACKGROUND_ONLY')
            self.assertEqual(data['pages'][0]['background_sha256'], approved['sha256'])


class PreviewRegionFillTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='pbz-preview-fake-')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / 'workspace'
        mirror = root / 'pbz-workspace'
        report = mirror / 'Synthetic.Report'
        self.page = report / 'definition/pages/p1'
        save(self.page / 'page.json', {'name': 'p1', 'displayName': 'Synthetic page', 'width': 400, 'height': 240})
        self.ws = SimpleNamespace(root=str(root), mirror=str(mirror))
        self.project = SimpleNamespace(name='Synthetic', mirror_report=str(report))

    def run_preview(self, width):
        save(self.page / 'visuals/card1/visual.json', {
            'name': 'card1',
            'position': {'x': 0, 'y': 0, 'width': width, 'height': 100},
            'visual': {'visualType': 'card'},
        })
        spec = {'regions': {'body': [0, 0, 250, 100]}, 'min_region_fill': {'body': 0.5}}
        result = preview.run(self.ws, self.project, spec=spec)
        return {finding['code'] for finding in result['findings']}, result['pages'][0]['region_fill']['body']

    def test_fill_just_below_minimum(self):
        codes, fill = self.run_preview(124.99)
        self.assertEqual(fill, 0.5)
        self.assertIn('REGION_UNDERUSED', codes)

    def test_fill_at_minimum(self):
        codes, fill = self.run_preview(125)
        self.assertEqual(fill, 0.5)
        self.assertNotIn('REGION_UNDERUSED', codes)

    def test_fill_above_minimum(self):
        codes, fill = self.run_preview(126)
        self.assertEqual(fill, 0.504)
        self.assertNotIn('REGION_UNDERUSED', codes)


class TemporaryOutputNameProbeTests(unittest.TestCase):
    """T51-1 probe: symlink test ties temp name to the real svg name."""

    def test_symlink_test_asserts_svg_name(self):
        src = Path(__file__).resolve().read_text(encoding='utf-8')
        body = src.split('def test_temporary_output_symlink_cannot_truncate_external_file')[1]
        body = body.split('\n    def test_')[0]
        self.assertIn("result=preview.run", body.replace(' ', ''),
                      'symlink test discards the preview result')
        self.assertIn("['svg']", body, 'symlink test never reads the svg record')
        self.assertIn(".name", body, 'symlink test never compares the svg file name')


if __name__ == '__main__':
    unittest.main()
