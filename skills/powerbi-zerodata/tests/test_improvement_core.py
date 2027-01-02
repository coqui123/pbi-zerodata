"""Synthetic canary, preflight, check-schema and transaction fault regressions.

No Desktop, real model, private user store or company data is accessed.
Run: python tests/test_improvement_core.py
"""
from __future__ import annotations

from contextlib import ExitStack
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))
from pbz import checks, classify, common, dpapi, images, interactiontest, mirror, modeling, pbir, tmdl, tokens, validate  # noqa: E402


def memory_tokens():
    result = object.__new__(tokens.TokenMap)
    result.data = {"version": 1, "next": {}, "tokens": {}, "keys": {}}
    result.dirty = False
    return result


class ParseFormatExactnessTests(unittest.TestCase):
    """Accepted syntax decodes exactly; emitted text matches its own grammar;
    round trips are identity. One assertion per surface, fresh values."""

    def test_parse_format_exactness_across_surfaces(self):
        with self.subTest(surface="literal"):
            def props(value):
                return {"navigationSection": {"expr": {"Literal": {"Value": value}}}}
            self.assertEqual(
                interactiontest._literal(props("'p7'"), "navigationSection"), "p7")
            with self.assertRaises(TypeError):
                interactiontest._literal(props("'p7x"), "navigationSection")
        with self.subTest(surface="blank_params"):
            body = ('threshold + "threshold" + [threshold] + \'threshold\'[Cap] '
                    '+ THRESHOLD /* threshold */')
            self.assertEqual(
                modeling._blank_params("(threshold : numeric)", body),
                'BLANK() + "threshold" + [threshold] + \'threshold\'[Cap] '
                '+ BLANK() /* threshold */')
        with self.subTest(surface="token"):
            tm = memory_tokens()
            label = "Q" * 320 + '»"\n[Cap]'
            tok = tm.lit(label, "v", "string", "pbir_full", '"raw"')
            self.assertIsNotNone(tokens.TOKEN_RE.fullmatch(tok))
            self.assertIsNotNone(
                tokens.FULL_JSON_TOKEN_RE.fullmatch(json.dumps(tok, ensure_ascii=False)))
            self.assertIsNotNone(tokens.ESC_TOKEN_RE.fullmatch(json.dumps(tok)[1:-1]))
            self.assertEqual(
                tokens.detokenize_pbir(json.dumps(tok, ensure_ascii=False), tm),
                ('"raw"', []))
            tm._validate()
        with self.subTest(surface="literal_round_trip"):
            for raw in ("datetimeoffset'2026-01-02T03:04:05.25+05:30'",
                        "datetime'2026-01-02T03:04:05'", "'it''s'", "42L",
                        "2.5D", "false", "null"):
                with self.subTest(raw=raw):
                    value, vtype = pbir.decode_literal(raw)
                    self.assertEqual(pbir.encode_literal(value, vtype), raw)

class PrivacyTests(unittest.TestCase):
    def test_embedded_small_numbers_are_data_and_roundtrip(self):
        source = ('table Metrics\n\tcolumn Hours\n\t\tdataType: double\n'
                  '\tpartition Metrics = calculated\n\t\tmode: import\n'
                  '\t\tsource = DATATABLE("Hours", DOUBLE, {{0}, {7}, {42}, {314}, {1200}, {-9}, {3.5}})\n')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'tables').mkdir()
            (root / 'tables/Metrics.tmdl').write_text(source, encoding='utf-8')
            model = tmdl.load_model(temp)
            for policy in ({}, {"literals": "strict"}):
                tm = memory_tokens()
                result = tokens.tokenize_tmdl(source, 'tables/Metrics.tmdl', model,
                                              classify.Classifier(model, None, policy), tm)
                for cell in ('{0}', '{7}', '{42}', '{314}', '{1200}', '{-9}', '{3.5}'):
                    self.assertNotIn(cell, result)
                restored, unknown = tokens.detokenize_tmdl(result, tm)
                self.assertEqual((restored, unknown), (source, []))

    def test_long_indexed_title_and_small_comment_counts(self):
        name = 'synthetic zephyr atlas migration rollout alpha'
        clf = classify.Classifier(tmdl.Model(), None, {'literals': 'strict'})
        clf.mode, clf.key = 'index', b'synthetic-test-key'
        clf.hmac_to_col[dpapi.hmac_hex(clf.key, name)] = 'Project[Title]'
        clf.col_kind['Project[Title]'] = 'title'
        source = '/// Snapshot has 7 projects and 42 rows: ' + name + '\ntable Project\n'
        tm = memory_tokens()
        result = tokens.tokenize_tmdl(source, 'tables/Project.tmdl', tmdl.Model(), clf, tm)
        self.assertNotIn(name, result)
        self.assertNotIn('7 projects', result)
        self.assertNotIn('42 rows', result)
        self.assertEqual(tokens.detokenize_tmdl(result, tm), (source, []))
        self.assertEqual(clf.free_text('unmatched ' * 300), [(0, len('unmatched ' * 300), 'lit')])

    def test_authored_dax_constants_are_not_embedded_data(self):
        source = 'table Metrics\n\tmeasure Threshold = IF(1 < 2, 7, 42)\n'
        model = tmdl.Model()
        result = tokens.tokenize_tmdl(source, 'tables/Metrics.tmdl', model,
                                      classify.Classifier(model, None, {}), memory_tokens())
        self.assertEqual(source, result)


VALID_SPEC = {'checks': [
    {'kind': 'subset', 'column': "'T'[Key]", 'of': "'U'[Key]"},
    {'kind': 'equal', 'left': '[A]', 'right': '[B]', 'by': ['Date[Month]'], 'tol': 1e-9},
    {'kind': 'sign', 'expr': '[A]', 'expect': ['ZERO', 'BLANK']},
]}


def spec_problems(result, spec):
    problems = []
    if result['spec_valid']:
        problems.append('spec_valid is not False')
    if not all(r['class'] == 'BAD_REQUEST' for r in result['results']):
        problems.append('result class is not BAD_REQUEST')
    if not result['results']:
        problems.append('results are empty')
    if len(result['results']) != len(checks.validate_spec(spec)['findings']):
        problems.append('result count differs from validation finding count')
    serialized = json.dumps(result)
    if 'private-value' in serialized:
        problems.append('result contains private-value')
    if 'secret-invalid' in serialized:
        problems.append('result contains secret-invalid')
    return problems


class SpecTests(unittest.TestCase):
    def test_malformed_specs_reject_before_private_access(self):
        subset, equal, sign = VALID_SPEC['checks']
        equal_without_right = {k: v for k, v in equal.items() if k != 'right'}
        invalid = [
            ('null', None),
            ('empty', {}),
            ('checks type', {**VALID_SPEC, 'checks': 'secret-invalid'}),
            ('null check', {**VALID_SPEC, 'checks': [None, equal, sign]}),
            ('subset target', {**VALID_SPEC, 'checks': [{**subset, 'of': ['private-value']}, equal, sign]}),
            ('missing right', {**VALID_SPEC, 'checks': [subset, equal_without_right, sign]}),
            ('empty grouping', {**VALID_SPEC, 'checks': [
                subset, {'kind': 'additive', 'expr': equal['left'], 'by': []}, sign]}),
            ('duplicate id', {**VALID_SPEC, 'checks': [
                {**subset, 'id': 'same'}, {**equal, 'id': 'same'}, sign]}),
            ('nan tolerance', {**VALID_SPEC, 'checks': [subset, {**equal, 'tol': float('nan')}, sign]}),
            ('grouping type', {**VALID_SPEC, 'checks': [subset, {**equal, 'by': [7]}, sign]}),
        ]
        with patch.object(checks.policy_mod, 'load', side_effect=AssertionError('private access')):
            for label, spec in invalid:
                with self.subTest(label=label):
                    result = checks.run_checks(None, SimpleNamespace(name='Synthetic'), spec)
                    self.assertEqual(spec_problems(result, spec), [])
                    if label == 'duplicate id':
                        self.assertEqual(len(result['results']), 1)
                        self.assertEqual(result['results'][0]['field'], 'checks[1].id')
                        self.assertEqual(result['results'][0]['note'], 'check ids must be unique')

    def test_spec_problems_flags_empty_results(self):
        self.assertTrue(spec_problems({'spec_valid': False, 'results': []}, {}),
                        'T52-3 witness: invalid spec with empty results went undetected')

    def test_valid_shapes_and_schema(self):
        self.assertTrue(checks.validate_spec(VALID_SPEC)['valid'])
        self.assertEqual(checks.check_schema()['properties']['checks']['type'], 'array')


class ValidatorTests(unittest.TestCase):
    def test_short_private_values_are_scrubbed_from_diagnostics(self):
        tm = memory_tokens()
        tm.data['tokens'] = {'«num#1»': {'value': 7}, '«lit#1»': {'value': 'ZX'}, '«num#2»': {'value': 1}}
        scrub = validate.retokenizer(tm)
        self.assertEqual(scrub('cell 7 title ZX; field A7'), 'cell «num#1» title «lit#1»; field A7')

    def run_validator(self, process=None, error=None):
        with patch.object(validate.os.path, 'isdir', return_value=True), \
             patch.object(validate.os.path, 'exists', return_value=True), \
             patch.object(validate.subprocess, 'run', return_value=process, side_effect=error):
            return validate.report_author('synthetic-stage', SimpleNamespace(name='Synthetic'), lambda s: s)

    def test_nonzero_empty_response_is_error(self):
        findings = self.run_validator(SimpleNamespace(returncode=1, stdout=b'{}'))
        self.assertTrue(any(f['severity'] == 'error' for f in findings))

    def test_zero_empty_response_is_not_a_validation_pass(self):
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=b'{}'))
        self.assertTrue(any(f['code'] == 'REPORT_VALIDATOR_RESPONSE' for f in findings))

    def test_warning_without_success_envelope_is_not_a_pass(self):
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=b'{"diagnostics":[{"severity":"warning","message":"synthetic"}]}'))
        self.assertTrue(any(f['code'] == 'REPORT_VALIDATOR_RESPONSE' for f in findings))
        self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_timeout_is_error(self):
        findings = self.run_validator(error=subprocess.TimeoutExpired('synthetic', 1))
        self.assertTrue(any(f['severity'] == 'error' for f in findings))

    def test_success_records_schema_coverage(self):
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=b'{"data":{"result":"succeeded"}}'))
        self.assertTrue(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_nested_warnings_inherit_parent_severity(self):
        payload = {'data': {'result': 'succeededWithWarnings', 'diagnostics': [
            {'severity': 'warning', 'items': [{'message': 'nested one'}, {'message': 'nested two'}]}]}}
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode()))
        by_message = {f['message']: f for f in findings}
        self.assertEqual(by_message['nested one']['severity'], 'warning')
        self.assertEqual(by_message['nested two']['severity'], 'warning')
        self.assertFalse(any(f['severity'] == 'error' for f in findings))
        self.assertTrue(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_explicit_child_severity_and_level_are_preserved(self):
        payload = {'data': {'result': 'succeededWithWarnings', 'diagnostics': [
            {'severity': 'warning', 'items': [
                {'message': 'explicit error', 'severity': 'error'},
                {'message': 'explicit level', 'level': 'warning'}]}]}}
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode()))
        by_message = {f['message']: f for f in findings}
        self.assertEqual(by_message['explicit error']['severity'], 'error')
        self.assertEqual(by_message['explicit level']['severity'], 'warning')
        self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))
        payload = {'data': {'result': 'succeeded', 'diagnostics': [
            {'severity': 'error', 'items': [{'message': 'level wins', 'level': 'warning'}]}]}}
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode()))
        by_message = {f['message']: f for f in findings}
        self.assertEqual(by_message['level wins']['severity'], 'warning')

    def test_warning_success_without_items_is_recognized(self):
        findings = self.run_validator(SimpleNamespace(
            returncode=0, stdout=b'{"data":{"result":"succeededWithWarnings"}}'))
        self.assertFalse(any(f['code'] == 'PBIR_INVALID' for f in findings))
        self.assertFalse(any(f['code'] == 'REPORT_VALIDATOR_RESPONSE' for f in findings))
        self.assertFalse(any(f['severity'] == 'error' for f in findings))
        self.assertTrue(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_failed_and_unrecognized_results_still_error(self):
        for result in ('failed', 'unrecognizedExample'):
            with self.subTest(result=result):
                payload = {'data': {'result': result}}
                findings = self.run_validator(SimpleNamespace(
                    returncode=0, stdout=json.dumps(payload).encode()))
                self.assertTrue(any(f['code'] == 'PBIR_INVALID' and f['severity'] == 'error'
                                    for f in findings))
                self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_nonzero_exit_warning_success_still_fails(self):
        findings = self.run_validator(SimpleNamespace(
            returncode=1, stdout=b'{"data":{"result":"succeededWithWarnings"}}'))
        self.assertTrue(any(f['code'] == 'REPORT_VALIDATOR_FAILED' for f in findings))
        self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_non_string_results_still_error_without_raising(self):
        for result, code in ((['unexpected'], 'PBIR_INVALID'),
                             ({'unexpected': True}, 'PBIR_INVALID'),
                             ([], 'REPORT_VALIDATOR_RESPONSE'),
                             ({}, 'REPORT_VALIDATOR_RESPONSE')):
            with self.subTest(result=result):
                payload = {'data': {'result': result}}
                findings = self.run_validator(SimpleNamespace(
                    returncode=0, stdout=json.dumps(payload).encode()))
                self.assertTrue(any(f['code'] == code and f['severity'] == 'error'
                                    for f in findings))
                self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_empty_string_ancestor_does_not_erase_inheritance(self):
        payload = {'data': {'result': 'succeededWithWarnings', 'diagnostics': [
            {'severity': 'warning', 'items': [
                {'severity': '', 'items': [
                    {'message': 'plain child'},
                    {'message': 'falsy child', 'severity': ''}]}]}]}}
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode()))
        by_message = {f['message']: f for f in findings}
        self.assertEqual(by_message['plain child']['severity'], 'warning')
        self.assertEqual(by_message['falsy child']['severity'], 'warning')
        self.assertFalse(any(f['severity'] == 'error' for f in findings))
        self.assertTrue(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_nonzero_exit_success_still_fails(self):
        findings = self.run_validator(SimpleNamespace(
            returncode=1, stdout=b'{"data":{"result":"succeeded"}}'))
        self.assertTrue(any(f['code'] == 'REPORT_VALIDATOR_FAILED' for f in findings))
        self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_warning_parent_child_stays_error_on_failed_summary(self):
        payload = {'data': {'result': 'failed', 'diagnostics': [
            {'severity': 'warning', 'items': [
                {'message': 'page.json missing displayName',
                 'path': 'definition/pages/control/page.json'}]},
            {'severity': 'error',
             'message': "Schema validation: / must have required property 'displayName'"}]}}
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode()))
        by_message = {f['message']: f for f in findings}
        self.assertEqual(by_message['page.json missing displayName']['severity'], 'error')
        self.assertEqual(
            by_message["Schema validation: / must have required property 'displayName'"]['severity'],
            'error')
        self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_nested_warnings_inherit_on_plain_success(self):
        payload = {'data': {'result': 'succeeded', 'diagnostics': [
            {'severity': 'warning', 'items': [{'message': 'plain success child'}]}]}}
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode()))
        by_message = {f['message']: f for f in findings}
        self.assertEqual(by_message['plain success child']['severity'], 'warning')
        self.assertTrue(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_explicit_error_blocks_inheritance_on_warning_success(self):
        payload = {'data': {'result': 'succeededWithWarnings', 'diagnostics': [
            {'severity': 'warning', 'items': [{'message': 'unlabeled child A'}]},
            {'severity': 'error', 'message': 'explicit error B'}]}}
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode()))
        by_message = {f['message']: f for f in findings}
        self.assertEqual(by_message['unlabeled child A']['severity'], 'error')
        self.assertEqual(by_message['explicit error B']['severity'], 'error')
        self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))

    def test_level_error_blocks_inheritance_regardless_of_order(self):
        payload = {'data': {'result': 'succeeded', 'diagnostics': [
            {'level': 'error', 'message': 'level error B'},
            {'severity': 'warning', 'items': [{'message': 'unlabeled child A'}]}]}}
        findings = self.run_validator(SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode()))
        by_message = {f['message']: f for f in findings}
        self.assertEqual(by_message['unlabeled child A']['severity'], 'error')
        self.assertEqual(by_message['level error B']['severity'], 'error')
        self.assertFalse(any(f['code'] == 'REPORT_SCHEMA_PASSED' for f in findings))


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.ws = SimpleNamespace(root=str(self.root), mirror=str(self.root / 'pbz-workspace'),
                                  private=str(self.root / 'private'), pbz_dir=str(self.root / '.pbz'))
        self.project = SimpleNamespace(name='Synthetic', model_dir=str(self.root / 'Synthetic.SemanticModel'),
            report_dir=str(self.root / 'Synthetic.Report'), pbip=str(self.root / 'Synthetic.pbip'),
            mirror_model=str(Path(self.ws.mirror) / 'Synthetic.SemanticModel'),
            mirror_report=str(Path(self.ws.mirror) / 'Synthetic.Report'))
        self.paths = ['Synthetic.Report/definition/a.json', 'Synthetic.Report/definition/b.json']
        manifest = {'files': {}}
        for rel in self.paths:
            for p, text in ((self.root / rel, '{"old":true}'),
                            (Path(self.ws.mirror) / rel, '{"new":true}'),
                            (Path(mirror.base_dir(self.ws, self.project)) / rel, '{"old":true}')):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding='utf-8')
            digest = common.file_sha(str(self.root / rel))
            manifest['files'][rel] = {'real': digest, 'mirror': digest}
        mirror.save_manifest(self.ws, self.project, manifest)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(mirror.desktop, 'find_instance', return_value=None))
        self.stage_validation = self.stack.enter_context(patch.object(mirror.validate, 'run_stage', return_value=[]))
        self.stack.enter_context(patch.object(checks, 'record_authored', return_value=0))
        self.stack.enter_context(patch.object(mirror, '_object_summary', return_value=['synthetic object']))

    def state_snapshot(self, extra=()):
        targets = {}
        for rel in self.paths:
            targets['project:' + rel] = self.root / rel
            targets['mirror:' + rel] = Path(self.ws.mirror) / rel
            targets['base:' + rel] = Path(mirror.base_dir(self.ws, self.project)) / rel
        targets['manifest'] = Path(mirror.manifest_path(self.ws, self.project))
        for label, path in extra:
            targets[label] = Path(path)
        snap = {label: (path.read_bytes() if path.exists() else None) for label, path in targets.items()}
        snap['pending_recovery'] = bool(mirror.pending_recovery(self.ws, self.project))
        return snap

    def assert_state_equal(self, before, after):
        self.assertEqual(before, after)

    def _apply_recovery_targets(self, stamp='synthetic-recovery'):
        rel = self.paths[0]
        project_file = self.root / rel
        base_file = Path(mirror.base_dir(self.ws, self.project)) / rel
        private_rel = os.path.relpath(base_file, self.ws.private).replace('\\', '/')
        new = b'{"new":true}'
        after = common.sha(new)
        directory, _ = mirror._begin_transaction(
            self.ws, self.project, stamp,
            [('workspace', rel, after), ('private', private_rel, after)])
        project_file.write_bytes(new)
        base_file.write_bytes(new)
        return Path(directory), project_file, base_file, new

    def test_recovery_interrupted_by_install_failure_retries(self):
        before = self.state_snapshot()
        directory, project_file, base_file, new = self._apply_recovery_targets()
        real_install = mirror._install_before_image
        injected = False

        def fail_once(target, content, *journal_args):
            nonlocal injected
            if not injected:
                injected = True
                raise OSError('synthetic install fault')
            return real_install(target, content, *journal_args)

        with patch.object(mirror, '_install_before_image', side_effect=fail_once):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertTrue(injected)
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))
        self.assertTrue((directory / 'journal.json').is_file())
        self.assertEqual(project_file.read_bytes(), new)
        self.assertEqual(base_file.read_bytes(), new)
        self.assertEqual(list(self.root.rglob('*.pbz-restore-*')), [])

        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))
        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'NOTHING_TO_RECOVER')

    def _assert_install_conflict(self, result, directory):
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_CONFLICT')
        journal = json.loads((directory / 'journal.json').read_text(encoding='utf-8'))
        self.assertEqual(journal['state'], 'RECOVERY_REQUIRED')
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))
        return journal['entries'][-1]['install_temps']

    def test_recovery_partial_install_write_retries(self):
        before = self.state_snapshot()
        directory, project_file, base_file, new = self._apply_recovery_targets()
        real_fsync = os.fsync

        def fail_after_partial_write(fd):
            if os.fstat(fd).st_size == len(b'{"old":true}'):
                os.ftruncate(fd, 3)
                raise OSError('synthetic partial install')
            return real_fsync(fd)

        with patch.object(mirror.os, 'fsync', side_effect=fail_after_partial_write):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        journal = json.loads((directory / 'journal.json').read_text(encoding='utf-8'))
        self.assertEqual(len(journal['entries'][-1]['install_temps']), 1)
        self.assertEqual(project_file.read_bytes(), new)
        self.assertEqual(base_file.read_bytes(), new)
        self.assertEqual(list(self.root.rglob('*.pbz-restore-*')), [])
        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertEqual(self.state_snapshot(), before)
        self.assertEqual(list(self.root.rglob('*.pbz-restore-*')), [])

    def test_recovery_install_candidate_collision_preserves_external_file(self):
        directory, _, target, _ = self._apply_recovery_targets()
        external = target.with_name(target.name + '.pbz-restore-' + 'a' * 32)
        before = b'{"old":true}'
        external.write_bytes(before)
        original = external.stat()
        choices = [SimpleNamespace(hex=char * 32) for char in 'bac']
        real_uuid4 = mirror.uuid.uuid4

        def next_uuid():
            # Journal saves may generate their own temporary names.
            return choices.pop(0) if choices else real_uuid4()

        with patch.object(mirror.uuid, 'uuid4', side_effect=next_uuid):
            result = mirror.recover(self.ws, self.project)
        records = self._assert_install_conflict(result, directory)
        self.assertEqual([item['name'] for item in records],
                         [target.name + '.pbz-restore-' + 'c' * 32])
        self.assertTrue(os.path.samestat(external.stat(), original))
        self.assertEqual(external.read_bytes(), before)
        self.assertEqual(target.read_bytes(), before)

    @unittest.skipIf(os.name == 'nt', 'Windows exclusive descriptors prevent pathname replacement')
    def test_recovery_install_replacement_before_fstat_is_unowned(self):
        directory, _, target, new = self._apply_recovery_targets()
        real_fstat = os.fstat
        external = b'{"old":true}'
        replacements = []

        def replace_before_fstat(fd):
            if not replacements:
                for temp in target.parent.glob(target.name + '.pbz-restore-*'):
                    if temp.stat().st_size == 0:
                        temp.unlink()
                        temp.write_bytes(external)
                        replacements.append(temp)
                        break
            return real_fstat(fd)

        with patch.object(mirror.os, 'fstat', side_effect=replace_before_fstat):
            result = mirror.recover(self.ws, self.project)
        records = self._assert_install_conflict(result, directory)
        temp, = replacements
        record, = records
        self.assertEqual(record['name'], temp.name)
        self.assertNotEqual((record['dev'], record['ino']), (temp.stat().st_dev, temp.stat().st_ino))
        self.assertEqual(temp.read_bytes(), external)
        self.assertFalse(target.exists())
        target.write_bytes(new)
        self._assert_install_conflict(mirror.recover(self.ws, self.project), directory)
        self.assertEqual(temp.read_bytes(), external)

    def test_recovery_install_link_race_preserves_both_names(self):
        for replace_target_again in (False, True):
            with self.subTest(replace_target_again=replace_target_again):
                directory, _, target, new = self._apply_recovery_targets(
                    stamp=f'synthetic-link-race-{replace_target_again}')
                external = b'{"old":true}'
                second_external = b'{"second":true}'
                real_link, real_lstat = os.link, os.lstat
                replacements = []
                replaced_target = False

                def link_replacement(source, destination):
                    temp = Path(source)
                    replacement = temp.with_name('external-replacement.json')
                    replacement.write_bytes(external)
                    replacement.replace(temp)
                    real_link(source, destination)
                    replacements.append(temp)

                def replace_after_mismatch(path, *args, **kwargs):
                    nonlocal replaced_target
                    info = real_lstat(path, *args, **kwargs)
                    if replace_target_again and not replaced_target and replacements and path == str(target):
                        target.unlink()
                        target.write_bytes(second_external)
                        replaced_target = True
                    return info

                with patch.object(mirror.os, 'link', side_effect=link_replacement), \
                        patch.object(mirror.os, 'lstat', side_effect=replace_after_mismatch):
                    result = mirror.recover(self.ws, self.project)
                self._assert_install_conflict(result, directory)
                temp, = replacements
                self.assertEqual(temp.read_bytes(), external)
                self.assertEqual(target.read_bytes(), second_external if replace_target_again else external)
                if not replace_target_again:
                    self.assertTrue(os.path.samefile(temp, target))
                temp.unlink()
                target.write_bytes(new)
                self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')

    def test_recovery_install_failure_cleanup_preserves_replacement(self):
        directory, _, target, new = self._apply_recovery_targets()
        external = b'{"external":true}'
        replacements = []
        real_link = os.link

        def fail_link(source, destination):
            if destination == str(target) and not replacements:
                temp = Path(source)
                replacement = temp.with_name('external-replacement.json')
                replacement.write_bytes(external)
                replacement.replace(temp)
                replacements.append(temp)
                raise OSError('synthetic link failure')
            return real_link(source, destination)

        with patch.object(mirror.os, 'link', side_effect=fail_link):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertTrue((directory / 'journal.json').is_file())
        temp, = replacements
        self.assertEqual(temp.read_bytes(), external)
        self.assertEqual(target.read_bytes(), new)
        self._assert_install_conflict(mirror.recover(self.ws, self.project), directory)
        self.assertEqual(temp.read_bytes(), external)

    def test_recovery_install_preserves_external_target_before_link(self):
        directory, _, target, _ = self._apply_recovery_targets()
        external = b'{"external":true}'
        real_link = os.link

        def create_target(source, destination):
            self.assertEqual(destination, str(target))
            target.write_bytes(external)
            return real_link(source, destination)

        with patch.object(mirror.os, 'link', side_effect=create_target):
            result = mirror.recover(self.ws, self.project)
        record, = self._assert_install_conflict(result, directory)
        self.assertEqual(target.read_bytes(), external)
        self.assertFalse(target.with_name(record['name']).exists())

    def test_recovery_removes_recorded_install_temp_with_partial_bytes(self):
        before = self.state_snapshot()
        directory, _, target, _ = self._apply_recovery_targets()
        temp = target.with_name(target.name + '.pbz-restore-' + 'a' * 32)
        temp.write_bytes(b'partial')
        info = temp.stat()
        journal = json.loads((directory / 'journal.json').read_text(encoding='utf-8'))
        journal['entries'][-1]['install_temps'] = [
            {'name': temp.name, 'dev': info.st_dev, 'ino': info.st_ino}]
        mirror._journal_save(str(directory), journal)

        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertEqual(self.state_snapshot(), before)
        self.assertEqual(list(self.root.rglob('*.pbz-restore-*')), [])

    def test_recovery_rejects_malformed_install_temp_metadata(self):
        directory, _, target, new = self._apply_recovery_targets()
        journal_path = directory / 'journal.json'
        journal = json.loads(journal_path.read_text(encoding='utf-8'))
        name = target.name + '.pbz-restore-' + 'a' * 32
        valid = {'name': name, 'dev': 1, 'ino': 2}
        for malformed in ({}, [None], [{**valid, 'name': '../' + name}],
                          [{**valid, 'dev': True}], [{**valid, 'ino': '2'}]):
            with self.subTest(malformed=malformed):
                journal['entries'][-1]['install_temps'] = malformed
                mirror._journal_save(str(directory), journal)
                result = mirror.recover(self.ws, self.project)
                self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
                self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_REQUIRED')
                self.assertEqual(target.read_bytes(), new)

    def test_recovery_external_conflict_preserved_then_resolved(self):
        before = self.state_snapshot()
        _, project_file, base_file, new = self._apply_recovery_targets()
        external = b'{"external":true}'
        project_file.write_bytes(external)

        result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_CONFLICT')
        self.assertEqual(project_file.read_bytes(), external)
        self.assertEqual(base_file.read_bytes(), new)
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

        project_file.write_bytes(new)
        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertEqual(self.state_snapshot(), before)
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))

    def test_recovery_install_race_preserves_external_and_quarantine(self):
        before = self.state_snapshot()
        _, _, _, new = self._apply_recovery_targets()
        external = b'{"external":true}'
        raced_targets = []

        def race(target, content, *journal_args):
            path = Path(target)
            raced_targets.append(path)
            path.write_bytes(external)
            raise OSError('synthetic install race')

        with patch.object(mirror, '_install_before_image', side_effect=race):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(len(raced_targets), 1)
        target = raced_targets[0]
        self.assertEqual(target.read_bytes(), external)
        self.assertTrue(list(target.parent.glob(target.name + '.pbz-restore-*')))
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

        target.write_bytes(new)
        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertEqual(list(self.root.rglob('*.pbz-restore-*')), [])
        self.assertEqual(self.state_snapshot(), before)

    def test_recovery_install_preserves_quarantine_modified_during_install(self):
        directory, _, _, _ = self._apply_recovery_targets()
        real_install = mirror._install_before_image
        external = b'{"external":true}'
        quarantines = []

        def race(target, content, *journal_args):
            path = Path(target)
            quarantine, = path.parent.glob(path.name + '.pbz-restore-*')
            quarantine.write_bytes(external)
            quarantines.append(quarantine)
            return real_install(target, content, *journal_args)

        with patch.object(mirror, '_install_before_image', side_effect=race):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_CONFLICT')
        self.assertEqual(len(quarantines), 1)
        self.assertEqual(quarantines[0].read_bytes(), external)
        self.assertTrue((directory / 'journal.json').is_file())
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

    def test_recovery_install_target_modified_after_link_retains_quarantine(self):
        directory, _, _, new = self._apply_recovery_targets()
        real_install = mirror._install_before_image
        external = b'{"external":true}'
        raced = []

        def race(target, content, *journal_args):
            installed = real_install(target, content, *journal_args)
            path = Path(target)
            quarantine, = path.parent.glob(path.name + '.pbz-restore-*')
            path.write_bytes(external)
            raced.append((path, quarantine))
            return installed

        with patch.object(mirror, '_install_before_image', side_effect=race):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_CONFLICT')
        self.assertEqual(len(raced), 1)
        target, quarantine = raced[0]
        self.assertEqual(target.read_bytes(), external)
        self.assertEqual(quarantine.read_bytes(), new)
        self.assertTrue((directory / 'journal.json').is_file())
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

    def _stage_restored_with_quarantine(self):
        directory, project_file, _, new = self._apply_recovery_targets()
        real_remove = os.remove
        blocked = []

        def block_quarantine_remove(path, *args, **kwargs):
            if '.pbz-restore-' in str(path) and not blocked:
                blocked.append(Path(path))
                raise OSError('synthetic quarantine removal fault')
            return real_remove(path, *args, **kwargs)

        with patch.object(mirror.os, 'remove', side_effect=block_quarantine_remove):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(len(blocked), 1)
        quarantine = blocked[0]
        target = quarantine.with_name(quarantine.name.split('.pbz-restore-')[0])
        return directory, target, quarantine, new

    def test_recovery_cleanup_target_modified_before_quarantine_removal(self):
        directory, target, quarantine, new = self._stage_restored_with_quarantine()
        external = b'{"external":true}'
        real_scandir = os.scandir

        def modify_during_scan(path):
            if os.path.normpath(str(path)) == os.path.normpath(str(target.parent)):
                target.write_bytes(external)
            return real_scandir(path)

        with patch.object(mirror.os, 'scandir', side_effect=modify_during_scan):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_CONFLICT')
        self.assertEqual(target.read_bytes(), external)
        self.assertEqual(quarantine.read_bytes(), new)
        self.assertTrue((directory / 'journal.json').is_file())
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

    def test_recovery_cleanup_target_modified_after_quarantine_removal(self):
        directory, target, quarantine, new = self._stage_restored_with_quarantine()
        external = b'{"external":true}'
        real_unlink = os.unlink

        def modify_after_unlink(path, *args, **kwargs):
            result = real_unlink(path, *args, **kwargs)
            if Path(path) == quarantine:
                target.write_bytes(external)
            return result

        with patch.object(mirror.os, 'unlink', side_effect=modify_after_unlink):
            result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_CONFLICT')
        self.assertEqual(target.read_bytes(), external)
        self.assertFalse(quarantine.exists())
        self.assertTrue((directory / 'journal.json').is_file())
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

    def test_recovery_preserves_unrecorded_matching_artifact(self):
        before = self.state_snapshot()
        _, project_file, _, _ = self._apply_recovery_targets()
        artifact = project_file.with_name(
            project_file.name + '.pbz-restore-' + 'a' * 32)
        artifact.write_bytes(b'{"old":true}')

        result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(artifact.read_bytes(), b'{"old":true}')
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

        artifact.unlink()
        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertEqual(self.state_snapshot(), before)

    def _assert_recovery_preserves_artifact_on_scan_error(self, error, *, during_open=False):
        before = self.state_snapshot()
        directory, target, _, _ = self._apply_recovery_targets()
        artifact = target.with_name(target.name + '.pbz-restore-' + 'a' * 32)
        artifact.write_bytes(b'{"old":true}')
        journal = directory / 'journal.json'
        real_scandir = os.scandir

        @contextlib.contextmanager
        def failing_scan():
            def entries():
                if isinstance(error, PermissionError):
                    yield SimpleNamespace(name=artifact.name)
                raise error

            yield entries()

        def scandir(path):
            if path != str(target.parent):
                return real_scandir(path)
            if during_open:
                raise error
            return failing_scan()

        with patch.object(mirror.os, 'scandir', side_effect=scandir):
            result = mirror.recover(self.ws, self.project)

        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_CONFLICT')
        self.assertEqual(json.loads(journal.read_text(encoding='utf-8'))['state'], 'RECOVERY_REQUIRED')
        self.assertEqual(artifact.read_bytes(), b'{"old":true}')
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

        artifact.unlink()
        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertEqual(self.state_snapshot(), before)

    def test_recovery_fails_closed_when_scandir_open_is_denied(self):
        self._assert_recovery_preserves_artifact_on_scan_error(PermissionError(), during_open=True)

    def test_recovery_fails_closed_when_scandir_open_loses_parent(self):
        self._assert_recovery_preserves_artifact_on_scan_error(FileNotFoundError(), during_open=True)

    def test_recovery_fails_closed_when_scandir_iteration_is_denied(self):
        self._assert_recovery_preserves_artifact_on_scan_error(PermissionError())

    def test_recovery_fails_closed_when_scandir_iteration_loses_parent(self):
        self._assert_recovery_preserves_artifact_on_scan_error(FileNotFoundError())

    def test_recovery_preserves_case_differing_artifact(self):
        _, target, _, _ = self._apply_recovery_targets()
        artifact = target.with_name(target.name.upper() + '.pbz-restore-' + 'a' * 32)
        artifact.write_bytes(b'{"old":true}')

        # Exercise case-insensitive normcase matching on POSIX too.
        normcase = contextlib.nullcontext() if os.name == 'nt' else patch.object(
            mirror.os.path, 'normcase', side_effect=str.casefold)
        with normcase:
            result = mirror.recover(self.ws, self.project)

        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(result['transactions'][0]['result'], 'RECOVERY_CONFLICT')
        self.assertEqual(artifact.read_bytes(), b'{"old":true}')
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))

    def test_restore_quarantine_preserves_replacement_after_link(self):
        quarantine = self.root / 'quarantine'
        target = self.root / 'target'
        quarantine.write_bytes(b'quarantined')
        real_link = os.link

        def link_then_replace(source, destination):
            real_link(source, destination)
            destination.unlink()
            destination.write_bytes(b'external')

        with patch.object(mirror.os, 'link', side_effect=link_then_replace):
            self.assertIs(mirror._restore_quarantine(quarantine, target), False)

        self.assertEqual(quarantine.read_bytes(), b'quarantined')
        self.assertEqual(target.read_bytes(), b'external')

    def test_restore_quarantine_preserves_link_when_lstat_fails(self):
        quarantine = self.root / 'quarantine'
        target = self.root / 'target'
        quarantine.write_bytes(b'quarantined')
        real_lstat = os.lstat

        def lstat(path, *args, **kwargs):
            if path in (target, quarantine):
                raise OSError('synthetic verification fault')
            return real_lstat(path, *args, **kwargs)

        with patch.object(mirror.os, 'lstat', side_effect=lstat):
            self.assertIs(mirror._restore_quarantine(quarantine, target), False)

        self.assertEqual(quarantine.read_bytes(), b'quarantined')
        self.assertEqual(target.read_bytes(), b'quarantined')
        self.assertTrue(target.samefile(quarantine))

    def test_restore_quarantine_never_overwrites(self):
        quarantine = self.root / 'quarantine'
        target = self.root / 'target'
        quarantine.write_bytes(b'quarantined')
        target.write_bytes(b'external')

        self.assertIs(mirror._restore_quarantine(quarantine, target), False)
        self.assertEqual(quarantine.read_bytes(), b'quarantined')
        self.assertEqual(target.read_bytes(), b'external')

        target.unlink()
        self.assertIs(mirror._restore_quarantine(quarantine, target), True)
        self.assertEqual(target.read_bytes(), b'quarantined')
        self.assertFalse(quarantine.exists())

    def test_partial_commit_rolls_back_without_losing_mirror_edits(self):
        before = self.state_snapshot()
        original = mirror.write_text
        def fail(path, text, bom=b''):
            if Path(path) == self.root / self.paths[1]:
                raise OSError('synthetic write fault')
            return original(path, text, bom)
        with patch.object(mirror, 'write_text', side_effect=fail):
            out = mirror.push(self.ws, self.project)
        self.assertEqual(out['result'], 'ROLLED_BACK')
        for rel in self.paths:
            self.assertEqual((self.root / rel).read_text(), '{"old":true}')
            self.assertEqual((Path(self.ws.mirror) / rel).read_text(), '{"new":true}')
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))
        self.assert_state_equal(before, self.state_snapshot())

    def test_manifest_failure_restores_project_and_sync_base(self):
        before = self.state_snapshot()
        with patch.object(mirror, 'save_manifest', side_effect=OSError('synthetic manifest fault')):
            out = mirror.push(self.ws, self.project)
        self.assertEqual(out['result'], 'ROLLED_BACK')
        for rel in self.paths:
            self.assertEqual((self.root / rel).read_text(), '{"old":true}')
            self.assertEqual((Path(mirror.base_dir(self.ws, self.project)) / rel).read_text(), '{"old":true}')
        self.assert_state_equal(before, self.state_snapshot())

    def test_preflight_while_desktop_dirty_never_mutates_project(self):
        before = self.state_snapshot()
        with patch.object(mirror.desktop, 'find_instance', return_value={'unsaved': True}):
            out = mirror.preflight(self.ws, self.project)
        self.assertEqual(out['result'], 'PREFLIGHT_OK')
        self.stage_validation.assert_called_once()
        self.assertEqual((self.root / self.paths[0]).read_text(), '{"old":true}')
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))
        self.assert_state_equal(before, self.state_snapshot())

    def test_interrupted_commit_recovery_and_external_conflict(self):
        rel = self.paths[0]
        after = common.sha('{"new":true}')
        base_file = Path(mirror.base_dir(self.ws, self.project)) / rel
        private_rel = os.path.relpath(base_file, self.ws.private).replace('\\', '/')
        before = self.state_snapshot()
        directory, journal = mirror._begin_transaction(self.ws, self.project, 'synthetic-recovery',
                                                       [('workspace', rel, after), ('private', private_rel, after)])
        (self.root / rel).write_text('{"new":true}', encoding='utf-8')
        base_file.write_text('{"new":true}', encoding='utf-8')
        self.assertEqual(mirror.push(self.ws, self.project)['result'], 'RECOVERY_REQUIRED')
        self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertEqual((self.root / rel).read_text(), '{"old":true}')
        self.assert_state_equal(before, self.state_snapshot())
        directory, journal = mirror._begin_transaction(self.ws, self.project, 'synthetic-conflict', [('workspace', rel, after)])
        (self.root / rel).write_text('{"external":true}', encoding='utf-8')
        conflicted = self.state_snapshot()
        result = mirror.recover(self.ws, self.project)
        self.assertEqual(result['result'], 'RECOVERY_REQUIRED')
        self.assertEqual((self.root / rel).read_text(), '{"external":true}')
        self.assertTrue(mirror.pending_recovery(self.ws, self.project))
        self.assert_state_equal(conflicted, self.state_snapshot())

    def test_backup_capture_refuses_bytes_that_differ_from_baseline(self):
        # A-mirror-7: captured backup bytes must hash to the authorized
        # baseline; a target changed after authorization is not registered.
        rel = self.paths[0]
        authorized = common.sha('{"old":true}')
        (self.root / rel).write_text('{"external":true}', encoding='utf-8')
        with self.assertRaises(common.PbzError) as caught:
            mirror._begin_transaction(
                self.ws, self.project, 'synthetic-backup-mismatch',
                [('workspace', rel, common.sha('{"new":true}'))],
                authorized_before={rel: authorized})
        self.assertEqual(caught.exception.code, 'RECOVERY_REQUIRED')
        stamp_dir = Path(mirror._transaction_dir(self.ws, self.project)) / \
            'synthetic-backup-mismatch'
        journal_path = stamp_dir / 'journal.json'
        self.assertTrue(journal_path.exists())
        journal = json.loads(journal_path.read_text(encoding='utf-8'))
        self.assertEqual(journal.get('state'), 'PREPARING')
        self.assertFalse((stamp_dir / 'before').exists())
        # A target that vanished after authorization is refused the same way.
        (self.root / rel).unlink()
        with self.assertRaises(common.PbzError) as caught:
            mirror._begin_transaction(
                self.ws, self.project, 'synthetic-backup-vanished',
                [('workspace', rel, common.sha('{"new":true}'))],
                authorized_before={rel: authorized})
        self.assertEqual(caught.exception.code, 'RECOVERY_REQUIRED')
        stamp_dir = Path(mirror._transaction_dir(self.ws, self.project)) / \
            'synthetic-backup-vanished'
        journal_path = stamp_dir / 'journal.json'
        self.assertTrue(journal_path.exists())
        journal = json.loads(journal_path.read_text(encoding='utf-8'))
        self.assertEqual(journal.get('state'), 'PREPARING')
        self.assertFalse((stamp_dir / 'before').exists())
        # On success the persisted backup is exactly the verified bytes.
        (self.root / rel).write_text('{"old":true}', encoding='utf-8')
        directory, journal = mirror._begin_transaction(
            self.ws, self.project, 'synthetic-backup-exact',
            [('workspace', rel, common.sha('{"new":true}'))],
            authorized_before={rel: authorized})
        backup = Path(directory) / 'before' / journal['entries'][0]['backup']
        self.assertEqual(backup.read_bytes(), b'{"old":true}')
        self.assertEqual(
            Path(directory),
            Path(mirror._transaction_dir(self.ws, self.project)) /
            'synthetic-backup-exact')
        saved = json.loads((Path(directory) / 'journal.json').read_text(
            encoding='utf-8'))
        self.assertEqual(saved.get('state'), 'PREPARED')
        # Capture reads the target exactly once: a second read would see
        # different bytes, and the backup must hold the verified bytes.
        import builtins
        import io
        real_open = builtins.open
        target_path = str(self.root / rel)
        reads = []

        def counting_open(file, mode='r', *args, **kwargs):
            if str(file) == target_path and 'b' in mode:
                reads.append(1)
                data = b'{"old":true}' if len(reads) == 1 else b'{"raced":true}'
                return io.BytesIO(data)
            return real_open(file, mode, *args, **kwargs)

        with patch('builtins.open', side_effect=counting_open):
            directory, journal = mirror._begin_transaction(
                self.ws, self.project, 'synthetic-backup-single-read',
                [('workspace', rel, common.sha('{"new":true}'))],
                authorized_before={rel: authorized})
        self.assertEqual(len(reads), 1)
        backup = Path(directory) / 'before' / journal['entries'][0]['backup']
        self.assertEqual(backup.read_bytes(), b'{"old":true}')
        # Fallback branch: with no authorized baseline, the recorded before
        # digest is file_sha at entry; a change before capture is refused.
        real_file_sha = mirror.file_sha

        def racing_file_sha(path):
            digest = real_file_sha(path)
            if str(path) == target_path:
                (self.root / rel).write_text('{"raced":true}', encoding='utf-8')
            return digest

        with patch.object(mirror, 'file_sha', side_effect=racing_file_sha):
            with self.assertRaises(common.PbzError) as caught:
                mirror._begin_transaction(
                    self.ws, self.project, 'synthetic-backup-fallback-race',
                    [('workspace', rel, common.sha('{"new":true}'))])
        self.assertEqual(caught.exception.code, 'RECOVERY_REQUIRED')
        stamp_dir = Path(mirror._transaction_dir(self.ws, self.project)) / \
            'synthetic-backup-fallback-race'
        journal = json.loads((stamp_dir / 'journal.json').read_text(
            encoding='utf-8'))
        self.assertEqual(journal.get('state'), 'PREPARING')
        self.assertFalse((stamp_dir / 'before').exists())

    def test_success_and_repeated_push_noop(self):
        intended = {rel: (Path(self.ws.mirror) / rel).read_bytes() for rel in self.paths}
        self.assertEqual(mirror.push(self.ws, self.project)['result'], 'PUSHED')
        for rel in self.paths:
            self.assertEqual((self.root / rel).read_bytes(), intended[rel])
            self.assertEqual((Path(self.ws.mirror) / rel).read_bytes(), intended[rel])
            self.assertEqual((Path(mirror.base_dir(self.ws, self.project)) / rel).read_bytes(), intended[rel])
        committed = mirror.load_manifest(self.ws, self.project)
        for rel in self.paths:
            self.assertEqual(committed['files'][rel]['real'], common.file_sha(str(self.root / rel)))
            self.assertEqual(committed['files'][rel]['mirror'], common.file_sha(str(Path(self.ws.mirror) / rel)))
        settled = self.state_snapshot()
        self.assertEqual(mirror.push(self.ws, self.project)['result'], 'NOTHING_TO_PUSH')
        self.assertFalse(mirror.pending_recovery(self.ws, self.project))
        self.assert_state_equal(settled, self.state_snapshot())

    def test_added_deleted_files_restore_together(self):
        extra = Path(self.ws.mirror) / 'Synthetic.Report/definition/c.json'
        extra.write_text('{"added":true}', encoding='utf-8')
        (Path(self.ws.mirror) / self.paths[1]).unlink()
        tracked = (('project:Synthetic.Report/definition/c.json', self.root / 'Synthetic.Report/definition/c.json'),
                   ('mirror:Synthetic.Report/definition/c.json', extra),
                   ('base:Synthetic.Report/definition/c.json',
                    Path(mirror.base_dir(self.ws, self.project)) / 'Synthetic.Report/definition/c.json'))
        before = self.state_snapshot(tracked)
        with patch.object(mirror, 'save_manifest', side_effect=OSError('synthetic manifest fault')):
            result = mirror.push(self.ws, self.project)
        self.assertEqual(result['result'], 'ROLLED_BACK')
        self.assertFalse((self.root / 'Synthetic.Report/definition/c.json').exists())
        self.assertEqual((self.root / self.paths[1]).read_text(), '{"old":true}')
        self.assertTrue(extra.exists())
        self.assert_state_equal(before, self.state_snapshot(tracked))

    def test_resource_and_registration_roll_back_pending_asset_survives(self):
        item = 'Synthetic000000000000001.png'
        rel = 'Synthetic.Report/definition/report.json'
        real, proposed = self.root / rel, Path(self.ws.mirror) / rel
        real.write_text('{}', encoding='utf-8')
        proposed.write_text(json.dumps({'resourcePackages': [{'name': 'RegisteredResources', 'type': 'RegisteredResources',
            'items': [{'name': item, 'path': item, 'type': 'Image'}]}]}), encoding='utf-8')
        baseline = Path(mirror.base_dir(self.ws, self.project)) / rel
        baseline.write_text('{}', encoding='utf-8')
        manifest = mirror.load_manifest(self.ws, self.project)
        manifest['files'][rel] = {'real': common.file_sha(str(real)), 'mirror': common.file_sha(str(real))}
        mirror.save_manifest(self.ws, self.project, manifest)
        pending = Path(images._pending_dir(self.ws, self.project)) / item
        pending.parent.mkdir(parents=True)
        pending.write_bytes(b'synthetic-image-fixture')
        destination = self.root / 'Synthetic.Report/StaticResources/RegisteredResources' / item
        tracked = (('resource-destination', destination), ('pending-asset', pending),
                   ('report-project', real), ('report-mirror', proposed), ('report-base', baseline))
        before = self.state_snapshot(tracked)
        with patch.object(mirror, 'save_manifest', side_effect=OSError('synthetic manifest fault')):
            result = mirror.push(self.ws, self.project)
        self.assertEqual(result['result'], 'ROLLED_BACK')
        self.assertEqual(real.read_text(), '{}')
        self.assertFalse(destination.exists())
        self.assertTrue(pending.exists(), 'Staged image was destroyed before a successful commit')
        self.assertEqual(pending.read_bytes(), b'synthetic-image-fixture')
        self.assert_state_equal(before, self.state_snapshot(tracked))

    def test_stale_commit_lock_requires_explicit_recovery(self):
        before = self.state_snapshot()
        directory = Path(mirror._transaction_dir(self.ws, self.project))
        directory.mkdir(parents=True)
        lock = directory / '.commit-lock'
        lock.write_text('123456789', encoding='utf-8')
        self.assertEqual(mirror.push(self.ws, self.project)['result'], 'COMMIT_BUSY')
        with patch.object(mirror, '_process_alive', return_value=False):
            self.assertEqual(mirror.recover(self.ws, self.project)['result'], 'RECOVERED')
        self.assertFalse(lock.exists())
        self.assert_state_equal(before, self.state_snapshot())

    def test_path_escape_rejected(self):
        with self.assertRaises(common.PbzError):
            mirror._transaction_path(self.ws, self.project, {'scope': 'workspace', 'path': '../outside'})


class InstallerRollbackTests(unittest.TestCase):
    """R08-2: installer rollback is best-effort across every applied change."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.hooks = self.root / 'hooks'
        self.hooks.mkdir()
        self.source = self.root / 'git-hooks'
        self.source.mkdir()
        (self.source / 'pre-commit').write_bytes(b'#!/bin/sh\n# pbz pre-commit\n')
        (self.source / 'pre-push').write_bytes(b'#!/bin/sh\n# pbz pre-push\n')
        import importlib.util
        repo_root = SKILL.parents[1]
        spec = importlib.util.spec_from_file_location(
            'install_git_hooks', repo_root / 'scripts' / 'install_git_hooks.py')
        self.installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.installer)
        hooks = self.hooks

        def run(cmd, **kwargs):
            if list(cmd[:4]) == ['git', 'config', '--get', 'core.hooksPath']:
                return SimpleNamespace(returncode=1, stdout='', stderr='')
            return subprocess.run(cmd, **kwargs)

        def check_output(cmd, **kwargs):
            if list(cmd[:3]) == ['git', 'rev-parse', '--git-path']:
                return str(hooks) + '\n'
            return subprocess.check_output(cmd, **kwargs)

        self._real_subprocess = self.installer.subprocess
        self.installer.subprocess = SimpleNamespace(run=run, check_output=check_output)
        self.addCleanup(self._restore_subprocess)

    def _restore_subprocess(self):
        self.installer.subprocess = self._real_subprocess

    def _fail_replace_on(self, target_name, sabotage=None):
        real_replace = os.replace
        state = {'fired': False}

        def fake_replace(src_path, dst_path):
            if Path(dst_path).name == target_name and not state['fired']:
                state['fired'] = True
                if sabotage is not None:
                    sabotage()
                raise OSError('synthetic apply fault')
            return real_replace(src_path, dst_path)

        return patch.object(os, 'replace', fake_replace)

    def _swap_for_directory(self, path):
        def sabotage():
            path.unlink()
            path.mkdir()
        return sabotage

    def test_rollback_failure_retains_original_error_and_reports_unrestored(self):
        with self._fail_replace_on('pre-push', self._swap_for_directory(self.hooks / 'pre-commit')):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                with self.assertRaises(OSError) as caught:
                    self.installer.install(str(self.root), str(self.source), False)
        self.assertEqual(str(caught.exception), 'synthetic apply fault')
        self.assertEqual(caught.exception.unrestored, [str(self.hooks / 'pre-commit')])
        self.assertIn(str(self.hooks / 'pre-commit'), stderr.getvalue())
        self.assertIn('partially applied', stderr.getvalue())

    def test_rollback_continues_after_a_failed_restoration(self):
        foreign = {}
        modes = {}
        for name in ('pre-commit', 'pre-push'):
            body = ('#!/bin/sh\n# foreign ' + name + '\n').encode('utf-8')
            dest = self.hooks / name
            dest.write_bytes(body)
            dest.chmod(0o755)
            foreign[name] = body
            modes[name] = stat.S_IMODE(dest.stat().st_mode)
        with self._fail_replace_on('pre-push', self._swap_for_directory(self.hooks / 'pre-push.pbz')):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                with self.assertRaises(OSError) as caught:
                    self.installer.install(str(self.root), str(self.source), True)
        self.assertEqual(str(caught.exception), 'synthetic apply fault')
        self.assertEqual(caught.exception.unrestored, [str(self.hooks / 'pre-push.pbz')])
        self.assertIn(str(self.hooks / 'pre-push.pbz'), stderr.getvalue())
        self.assertIn('partially applied', stderr.getvalue())
        self.assertEqual((self.hooks / 'pre-commit').read_bytes(), foreign['pre-commit'])
        self.assertEqual(stat.S_IMODE((self.hooks / 'pre-commit').stat().st_mode), modes['pre-commit'])
        self.assertFalse((self.hooks / 'pre-commit.pbz-host').exists())
        self.assertFalse((self.hooks / 'pre-commit.pbz').exists())
        self.assertFalse((self.hooks / 'pre-push.pbz-host').exists())
        self.assertEqual((self.hooks / 'pre-push').read_bytes(), foreign['pre-push'])
        self.assertEqual(stat.S_IMODE((self.hooks / 'pre-push').stat().st_mode), modes['pre-push'])

    def test_successful_rollback_is_the_original_behavior(self):
        with self._fail_replace_on('pre-push'):
            with self.assertRaises(OSError) as caught:
                self.installer.install(str(self.root), str(self.source), False)
        self.assertEqual(str(caught.exception), 'synthetic apply fault')
        self.assertFalse((self.hooks / 'pre-commit').exists())
        self.assertFalse((self.hooks / 'pre-push').exists())

    def test_successful_rollback_contract_empty_unrestored_and_no_warning(self):
        with self._fail_replace_on('pre-push'):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                with self.assertRaises(OSError) as caught:
                    self.installer.install(str(self.root), str(self.source), False)
        self.assertEqual(str(caught.exception), 'synthetic apply fault')
        self.assertEqual(caught.exception.unrestored, [])
        self.assertNotIn('partially applied', stderr.getvalue())


class InstallerConfigLookupTests(unittest.TestCase):
    """R08-6: config lookup failure vs absence; installation vs attestation."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.hooks = self.root / 'hooks'
        self.hooks.mkdir()
        self.source = self.root / 'git-hooks'
        self.source.mkdir()
        (self.source / 'pre-commit').write_bytes(b'#!/bin/sh\n# pbz pre-commit\n')
        (self.source / 'pre-push').write_bytes(b'#!/bin/sh\n# pbz pre-push\n')
        import importlib.util
        repo_root = SKILL.parents[1]
        spec = importlib.util.spec_from_file_location(
            'install_git_hooks', repo_root / 'scripts' / 'install_git_hooks.py')
        self.installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.installer)
        self.config_get_rc = 1
        self.config_get_stderr = ''
        self.config_get_oserror = False
        self.rev_parse_fails = False
        self.attestation_fails = False
        self.attestation_argv = []
        self.attestation_kwargs = {}

        def run(cmd, **kwargs):
            if list(cmd[:4]) == ['git', 'config', '--get', 'core.hooksPath']:
                if self.config_get_oserror:
                    raise OSError('synthetic launch failure')
                return SimpleNamespace(returncode=self.config_get_rc, stdout='', stderr=self.config_get_stderr)
            if 'pbz.requiredCI' in cmd:
                self.attestation_argv = list(cmd)
                self.attestation_kwargs = dict(kwargs)
                if not self.attestation_fails:
                    return SimpleNamespace(returncode=0, stdout='', stderr='')
                if kwargs.get('check'):
                    raise subprocess.CalledProcessError(1, cmd, stderr='synthetic attestation failure')
                return SimpleNamespace(returncode=1, stdout='', stderr='synthetic attestation failure')
            return subprocess.run(cmd, **kwargs)

        def check_output(cmd, **kwargs):
            if list(cmd[:3]) == ['git', 'rev-parse', '--git-path']:
                if self.rev_parse_fails:
                    raise subprocess.CalledProcessError(128, cmd, stderr='synthetic rev-parse failure')
                return str(self.hooks) + '\n'
            return subprocess.check_output(cmd, **kwargs)

        real_subprocess = self.installer.subprocess
        self.installer.subprocess = SimpleNamespace(
            run=run, check_output=check_output, CalledProcessError=subprocess.CalledProcessError,
            PIPE=subprocess.PIPE)
        self.addCleanup(setattr, self.installer, 'subprocess', real_subprocess)

    def _run_main(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(patch.object(self.installer, 'ROOT', str(self.root)))
            stack.enter_context(patch.object(self.installer, 'SOURCE', str(self.source)))
            stack.enter_context(patch.object(sys, 'argv', ['install_git_hooks.py', '--required-ci-verified']))
            stack.enter_context(contextlib.redirect_stdout(stdout))
            stack.enter_context(contextlib.redirect_stderr(stderr))
            code = self.installer.main()
        return code, stdout.getvalue(), stderr.getvalue()

    def _assert_attestation_captured(self):
        kwargs = self.attestation_kwargs
        piped = kwargs.get('stdout') == subprocess.PIPE and kwargs.get('stderr') == subprocess.PIPE
        self.assertTrue(kwargs.get('capture_output') is True or piped,
                        f'attestation output is not captured: {kwargs!r}')

    def test_lookup_failure_is_not_absence(self):
        self.config_get_rc = 128
        self.config_get_stderr = 'fatal: bad config'
        with self.assertRaises(ValueError) as caught:
            self.installer.install(str(self.root), str(self.source), False)
        self.assertIn('core.hooksPath', str(caught.exception))
        self.assertEqual(os.listdir(self.hooks), [])

    def test_lookup_launch_failure_is_concise(self):
        self.config_get_oserror = True
        with self.assertRaises(ValueError):
            self.installer.install(str(self.root), str(self.source), False)

    def test_unset_hooks_path_installs(self):
        self.config_get_rc = 1
        self.installer.install(str(self.root), str(self.source), False)
        self.assertTrue((self.hooks / 'pre-commit').is_file())
        self.assertTrue((self.hooks / 'pre-push').is_file())

    def test_set_hooks_path_without_chain_refused(self):
        self.config_get_rc = 0
        with self.assertRaises(ValueError) as caught:
            self.installer.install(str(self.root), str(self.source), chain=False)
        self.assertIn('core.hooksPath', str(caught.exception))

    def test_rev_parse_failure_is_concise(self):
        self.rev_parse_fails = True
        with self.assertRaises(ValueError):
            self.installer.install(str(self.root), str(self.source), False)

    def test_attestation_failure_reported_separately(self):
        self.attestation_fails = True
        code, stdout, stderr = self._run_main()
        self.assertEqual(code, 1)
        self.assertIn('installed', stdout)
        self.assertIn('attestation', stderr.lower())
        self.assertIn('installed', stderr.lower())
        self.assertNotIn('Traceback', stderr)
        self.assertEqual((self.hooks / 'pre-commit').read_bytes(), b'#!/bin/sh\n# pbz pre-commit\n')
        self.assertEqual((self.hooks / 'pre-push').read_bytes(), b'#!/bin/sh\n# pbz pre-push\n')
        self._assert_attestation_captured()

    def test_attestation_success_is_its_own_outcome(self):
        code, stdout, _stderr = self._run_main()
        self.assertEqual(code, 0)
        self.assertIn('installed', stdout)
        self.assertIn('attestation', stdout.lower())
        lines = stdout.splitlines()
        self.assertTrue(any('installed' in line for line in lines))
        self.assertTrue(any('attestation' in line.lower() and 'installed' not in line for line in lines))
        self.assertIn('--local', self.attestation_argv)
        self.assertIn('pbz.requiredCI', self.attestation_argv)
        self.assertIn('main-offline-required', self.attestation_argv)
        self._assert_attestation_captured()


# R08-1: scripts/git-hooks/pre-commit exactly as shipped before R08-1.
PREVIOUS_PRE_COMMIT_SHA256 = '260c6477be7f69e2ec8ef7ef641ac2166758193569e064fabd44bf5cf4891ae4'
PREVIOUS_PRE_COMMIT = rb'''#!/bin/sh
# PBZ owned offline checks v1
# Refuse the git command unless the offline suites in .github/workflows/tests.yml pass.
set -e
root=$(git rev-parse --show-toplevel) || exit 1
# Always inspect staged content; a passing working tree is not evidence for the index.
export PYTHONDONTWRITEBYTECODE=1
checker=$(mktemp "${TMPDIR:-/tmp}/pbz-check-staged.XXXXXX")
trap 'rm -f "$checker"' EXIT HUP INT TERM
git show :scripts/check_staged.py > "$checker"
if command -v python >/dev/null 2>&1; then
  python "$checker"
else
  py -3 "$checker"
fi
rm -f "$checker"
trap - EXIT HUP INT TERM
# Retain the full gate until hosted offline is verified required on main.
if [ "$(git config --local --get pbz.requiredCI || true)" = "main-offline-required" ]; then
  exit 0
fi
# Drop hook git variables so suite fixtures cannot commit into this repository.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_COMMON_DIR
unset GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_QUARANTINE_PATH
cd "$root/skills/powerbi-zerodata" || exit 1
export PYTHONIOENCODING=utf-8
echo "pbz: building the engine, then running the offline CI suites"
dotnet publish engine/PbzEngine.csproj -c Release -r win-x64 --self-contained false -o engine/bin
if command -v python >/dev/null 2>&1; then
  exec python tests/run_offline.py
fi
if command -v py >/dev/null 2>&1; then
  exec py -3 tests/run_offline.py
fi
echo "python is required to run the offline CI suites" >&2
exit 1
'''


class InstallerKnownDigestTests(unittest.TestCase):
    """R08-1: the pre-R08-1 shipped pre-commit stays known, so installed copies upgrade."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.hooks = self.root / 'hooks'
        self.hooks.mkdir()
        import importlib.util
        repo_root = SKILL.parents[1]
        self.source = repo_root / 'scripts' / 'git-hooks'
        spec = importlib.util.spec_from_file_location(
            'install_git_hooks', repo_root / 'scripts' / 'install_git_hooks.py')
        self.installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.installer)
        hooks = self.hooks

        def run(cmd, **kwargs):
            if list(cmd[:4]) == ['git', 'config', '--get', 'core.hooksPath']:
                return SimpleNamespace(returncode=1, stdout='', stderr='')
            return subprocess.run(cmd, **kwargs)

        def check_output(cmd, **kwargs):
            if list(cmd[:3]) == ['git', 'rev-parse', '--git-path']:
                return str(hooks) + '\n'
            return subprocess.check_output(cmd, **kwargs)

        real_subprocess = self.installer.subprocess
        self.installer.subprocess = SimpleNamespace(run=run, check_output=check_output)
        self.addCleanup(setattr, self.installer, 'subprocess', real_subprocess)

    def test_previous_pre_commit_digest_known(self):
        self.assertEqual(hashlib.sha256(PREVIOUS_PRE_COMMIT).hexdigest(), PREVIOUS_PRE_COMMIT_SHA256)
        self.assertIn(PREVIOUS_PRE_COMMIT_SHA256, self.installer.KNOWN)

    def test_previous_pre_commit_upgrades_direct(self):
        (self.hooks / 'pre-commit').write_bytes(PREVIOUS_PRE_COMMIT)
        self.installer.install(str(self.root), str(self.source), False)
        self.assertEqual((self.hooks / 'pre-commit').read_bytes(), (self.source / 'pre-commit').read_bytes())

    def test_previous_pre_commit_upgrades_chain(self):
        wrapper = self.installer.wrapper('pre-commit')
        host = b'#!/bin/sh\n# host pre-commit\n'
        (self.hooks / 'pre-commit').write_bytes(wrapper)
        (self.hooks / 'pre-commit.pbz').write_bytes(PREVIOUS_PRE_COMMIT)
        (self.hooks / 'pre-commit.pbz-host').write_bytes(host)
        self.installer.install(str(self.root), str(self.source), True)
        self.assertEqual((self.hooks / 'pre-commit').read_bytes(), wrapper)
        self.assertEqual((self.hooks / 'pre-commit.pbz').read_bytes(), (self.source / 'pre-commit').read_bytes())
        self.assertEqual((self.hooks / 'pre-commit.pbz-host').read_bytes(), host)


# PKG-T1-11: assembly note: the committed file also adds `import shutil` and
# `import xml.etree.ElementTree as ET` to the header imports.
PROGRAM_CS = r'''using PbzEngine;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;

// PKG-T1-11: executable cases for E06-1 (session attribution), E06-7 (one completion rule),
// E11-1 (capture-window admission), plus the class-level sweep. Seams are resolved by exact
// reflection signature, as in the PKG-T1-13 numeric-boundaries harness: a missing seam resolves
// to null and its checks fail as collected labels instead of crashing, so this harness compiles
// and runs on the base, where SameSession/Interpret behavior fails on its observable results
// and the post-fix seams are absent.
var failures = new List<string>();
void T(bool ok, string label) { if (!ok) failures.Add(label); }
const BindingFlags SF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;
const BindingFlags IF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance;
static MethodInfo? Resolve(Type type, string name, BindingFlags flags, Type ret, params Type[] ps) =>
    type.GetMethods(flags).FirstOrDefault(m => m.Name == name && !m.IsGenericMethodDefinition
        && m.ReturnType == ret && m.GetParameters().Select(p => p.ParameterType).SequenceEqual(ps));

const string DAX = "EVALUATE ROW(\"x\", 1)";
const string OTHER = "EVALUATE ROW(\"y\", 2)";

static EngineTrace.Hit Hit(string cls, long duration, string session, string text) => new()
{
    Class = cls,
    Subclass = "",
    Duration = duration,
    ObjectName = "",
    Session = session,
    Text = text,
};

// ---- E06-1: SameSession behavior (exists on base) ----
var sameSession = Resolve(typeof(Perf), "SameSession", SF, typeof(bool), typeof(string), typeof(string));
T(sameSession != null, "E06-1: SameSession seam present");
bool? SS(string a, string b)
{
    if (sameSession is null) return null;
    try { return (bool)sameSession.Invoke(null, new object?[] { a, b })!; }
    catch (TargetInvocationException) { return null; }
}
T(SS("", "") == false, "E06-1: empty/empty is not a match");
T(SS("", "S") == false, "E06-1: empty event session is not a match");
T(SS("S", "") == false, "E06-1: empty query session is not a match");
T(SS("  ", "{}") == false, "E06-1: whitespace-only against empty braces is not a match");
T(SS("{ }", "{ }") == false, "E06-1: brace-contained whitespace is not a session identifier");
T(SS("  ", "{ }") == false, "E06-1 control: whitespace against brace-contained whitespace is not a match");
T(SS("{ abc }", "abc") == true, "E06-1: brace-and-space wrapped equality matches");
T(SS("{abc}", "abc") == true, "E06-1 control: brace-wrapped equality matches");
T(SS("ABC", "abc") == true, "E06-1 control: case-insensitive equality matches");
T(SS("abc", "abd") == false, "E06-1 control: distinct sessions do not match");
T(SS("abc", "abc") == true, "E06-1 control: identical sessions match");

// ---- E06-1 / E06-7: Interpret behavior (exists on base) ----
var sampleType = typeof(Perf).GetNestedType("Sample", BindingFlags.NonPublic);
var interpret = sampleType is null ? null
    : Resolve(typeof(Perf), "Interpret", SF, sampleType, typeof(List<EngineTrace.Hit>), typeof(string));
T(interpret != null, "Interpret seam present");
object? Interp(params EngineTrace.Hit[] hits)
{
    if (interpret is null) return null;
    var normalizeDax = Resolve(typeof(Perf), "NormalizeQuery", SF, typeof(string), typeof(string));
    T(normalizeDax != null, "E06-9: NormalizeQuery seam present for Interpret needle");
    if (normalizeDax is null) return null;
    try
    {
        string needle = (string)normalizeDax.Invoke(null, new object?[] { DAX })!;
        return interpret.Invoke(null, new object?[] { new List<EngineTrace.Hit>(hits), needle });
    }
    catch (TargetInvocationException) { return null; }
}
static object? Field(object? sample, string name) =>
    sample?.GetType().GetField(name, BindingFlags.Public | BindingFlags.Instance)?.GetValue(sample);
static bool SeIs(object? sample, int expected) => Field(sample, "Se") is int se && se == expected;
static bool MsIs(object? sample, double expected) => Field(sample, "Ms") is double ms && ms == expected;
static bool HasEndIs(object? sample, bool expected) => Field(sample, "HasEnd") is bool he && he == expected;

var endS = Hit("QueryEnd", 100, "S", DAX);
var seSessionless = Hit("VertiPaqSEQueryEnd", 10, "", "");
var seS = Hit("VertiPaqSEQueryEnd", 20, "S", "");
var a = Interp(endS, seSessionless, seS);
T(a != null && SeIs(a, 1), "E06-1: sessionless storage-engine event is not attributed");
var endNone = Hit("QueryEnd", 100, "", DAX);
var b = Interp(endNone, Hit("VertiPaqSEQueryEnd", 20, "S", ""));
T(b != null && HasEndIs(b, true) && MsIs(b, 100.0) && SeIs(b, 0),
    "E06-1: sessionless end keeps its duration and attributes nothing");
var c = Interp(Hit("QueryEnd", 100, "S", DAX), Hit("VertiPaqSEQueryEnd", 20, "T", ""));
T(c != null && SeIs(c, 0), "E06-1 control: foreign-session event is not attributed");
var d = Interp(Hit("QueryEnd", 500, "S", OTHER), Hit("QueryEnd", 100, "S", DAX));
T(d != null && MsIs(d, 100.0), "E06-7 control: Interpret selects the text-matching end");
// Divergence witness: base Run's sawEnd rule accepts any QueryEnd with Duration >= 0; Interpret,
// the interpretation side of the same verb, rejects an unrelated-only hit list.
var w = Interp(Hit("QueryEnd", 500, "S", OTHER));
T(w != null && HasEndIs(w, false), "E06-7 witness: unrelated-only hit list has no interpretive end");

// ---- E06-7: the shared completion predicate (absent on base) ----
var normalize = Resolve(typeof(Perf), "NormalizeQuery", SF, typeof(string), typeof(string));
var isCompletion = Resolve(typeof(Perf), "IsCompletion", SF, typeof(bool), typeof(EngineTrace.Hit), typeof(string));
T(isCompletion != null, "E06-7: IsCompletion seam present");
string needle = DAX;
if (normalize != null)
{
    try { needle = (string)normalize.Invoke(null, new object?[] { DAX })!; }
    catch (TargetInvocationException) { }
}
bool? IC(EngineTrace.Hit h)
{
    if (isCompletion is null) return null;
    try { return (bool)isCompletion.Invoke(null, new object?[] { h, needle })!; }
    catch (TargetInvocationException) { return null; }
}
T(IC(Hit("QueryEnd", 5, "S", DAX)) == true, "E06-7: matching text with a read duration completes");
T(IC(Hit("QueryEnd", 5, "S", OTHER)) == false, "E06-7: unrelated text does not complete");
T(IC(Hit("QueryEnd", EngineTrace.Hit.MissingDuration, "S", DAX)) == false, "E06-7: missing duration does not complete");
T(IC(Hit("VertiPaqSEQueryEnd", 5, "S", DAX)) == false, "E06-7: a non QueryEnd class does not complete");

// ---- E11-1: capture-window admission (seams absent on base) ----
var captureToken = Resolve(typeof(EngineTrace), "CaptureToken", IF, typeof(int));
var admit = Resolve(typeof(EngineTrace), "Admit", IF, typeof(bool), typeof(EngineTrace.Hit), typeof(int));
T(captureToken != null, "E11-1: CaptureToken seam present");
T(admit != null, "E11-1: Admit seam present");
int? Token(EngineTrace t)
{
    if (captureToken is null) return null;
    try { return (int)captureToken.Invoke(t, null)!; }
    catch (TargetInvocationException) { return null; }
}
bool? Adm(EngineTrace t, EngineTrace.Hit h, int token)
{
    if (admit is null) return null;
    try { return (bool)admit.Invoke(t, new object?[] { h, token })!; }
    catch (TargetInvocationException) { return null; }
}
var trace = new EngineTrace();
T(Token(trace) == -1, "E11-1: no token before the first Arm");
T(Adm(trace, Hit("QueryEnd", 1, "S", DAX), -1) == false, "E11-1: admission refused before the first Arm");
trace.Arm();
int t1 = Token(trace) ?? -999;
var h1 = Hit("VertiPaqSEQueryEnd", 10, "S", "");
trace.Collect(0, null);
T(Adm(trace, h1, t1) == false, "E11-1: a token from a closed window is refused");
trace.Arm();
T(Adm(trace, h1, t1) == false, "E11-1: a stale token is refused in the next window");
int t2 = Token(trace) ?? -999;
var h2 = Hit("VertiPaqSEQueryEnd", 10, "S", "");
T(Adm(trace, h2, t2) == true, "E11-1: a current-window token is admitted");
var got = trace.Collect(0, null);
T(got.Count == 1 && ReferenceEquals(got[0], h2), "E11-1: Collect returns exactly the admitted hit");
var trace2 = new EngineTrace();
trace2.Arm();
int t3 = Token(trace2) ?? -999;
trace2.Dispose();
T(Adm(trace2, Hit("QueryEnd", 1, "S", DAX), t3) == false, "E11-1: admission is refused after Dispose");

// ---- Class-level sweep: window isolation, admission, completion over a snapshot, attribution ----
var sweep = new EngineTrace();
sweep.Arm();
int w1 = Token(sweep) ?? -999;
var staleHit = Hit("VertiPaqSEQueryEnd", 10, "S", "");
T(Adm(sweep, staleHit, w1) == true, "class: window 1 admits its own hit");
var first = sweep.Collect(0, null);
T(first.Count == 1 && ReferenceEquals(first[0], staleHit), "class: window 1 snapshot holds exactly its hit");
sweep.Arm();
T(Adm(sweep, Hit("VertiPaqSEQueryEnd", 10, "S", ""), w1) == false, "class: a window 1 token cannot enter window 2");
int w2 = Token(sweep) ?? -999;
var seInSession = Hit("VertiPaqSEQueryEnd", 10, "S", "");
var seNoSession = Hit("VertiPaqSEQueryEnd", 10, "", "");
T(Adm(sweep, seInSession, w2) == true, "class: window 2 admits the in-session hit");
T(Adm(sweep, seNoSession, w2) == true, "class: window 2 admits the sessionless hit (attribution is separate)");
var snapshot = sweep.Collect(0, null);
T(snapshot.Count == 2 && snapshot.Contains(seInSession) && snapshot.Contains(seNoSession),
    "class: window 2 snapshot holds exactly its two admitted hits");
T(snapshot.All(h => IC(h) == false) && IC(Hit("QueryEnd", 100, "S", DAX)) == true,
    "class: the completion rule rejects every snapshot member and accepts exactly the appended matching QueryEnd");
var combined = new List<EngineTrace.Hit>(snapshot) { Hit("QueryEnd", 100, "S", DAX) };
object? sweepSample = null;
if (interpret != null)
{
    try { sweepSample = interpret.Invoke(null, new object?[] { combined, needle }); }
    catch (TargetInvocationException) { }
}
T(sweepSample != null && SeIs(sweepSample, 1),
    "class: interpretation of the isolated snapshot attributes exactly the session-matching event");

if (failures.Count > 0)
{
    foreach (var f in failures) Console.WriteLine("concurrency failure: " + f);
    Console.WriteLine("concurrency failures: " + failures.Count);
    return 1;
}
Console.WriteLine("concurrency acceptance passed");
return 0;
'''


def _method_body(source, marker):
    """The named method's text, by the codebase's Allman layout: a member's body ends at
    the first following line that is exactly four spaces and a closing brace. Returns
    None when the marker is absent."""
    start = source.find(marker)
    if start < 0:
        return None
    lines = source[start:].splitlines(keepends=True)
    body = [lines[0]]
    for line in lines[1:]:
        body.append(line)
        if line.rstrip('\r\n') == '    }':
            return ''.join(body)
    return None


class EngineWiringSourceTests(unittest.TestCase):
    """Structural wiring checks (disclosed): reflection cannot see method bodies, so the
    completion-predicate wiring and the admission call order are checked in source, the
    same rationale as the PKG-T1-13 S3-S9 checks."""

    @classmethod
    def setUpClass(cls):
        cls.perf = (SKILL / 'engine' / 'Perf.cs').read_text(encoding='utf-8')
        cls.trace = (SKILL / 'engine' / 'Trace.cs').read_text(encoding='utf-8')

    def test_run_and_interpret_use_the_shared_completion_predicate(self):
        run = _method_body(self.perf, 'public static JsonObject Run(')
        interpret = _method_body(self.perf, 'static Sample Interpret(')
        self.assertIsNotNone(run)
        self.assertIsNotNone(interpret)
        self.assertGreaterEqual(run.count('IsCompletion'), 2,
                                'Run must use IsCompletion for the Collect ready predicate and for sawEnd')
        self.assertIn('IsCompletion', interpret,
                      'Interpret must select its end event through IsCompletion')

    def test_handle_admission_order_and_single_append(self):
        handle = _method_body(self.trace, 'void Handle(')
        self.assertIsNotNone(handle)
        self.assertIn('CaptureToken', handle, 'Handle must capture a token (absent on base)')
        self.assertIn('Admit', handle, 'Handle must admit through the seam (absent on base)')
        self.assertLess(handle.index('CaptureToken'), handle.index('ReadHit'),
                        'Handle must capture its token before reading the hit')
        self.assertLess(handle.index('ReadHit'), handle.index('Admit'),
                        'Handle must admit only after reading the hit')
        self.assertEqual(self.trace.count('_hits.Add'), 1,
                         'the capture buffer may be appended only inside Admit')
        admit = _method_body(self.trace, 'bool Admit(')
        self.assertIsNotNone(admit)
        self.assertIn('_hits.Add', admit)


@unittest.skipUnless(shutil.which('dotnet'), 'dotnet SDK not on PATH')
class EngineConcurrencyHarnessTests(unittest.TestCase):
    """Executable engine cases for E06-1, E06-7, E11-1 and the class-level sweep.

    A temporary .NET project references engine/PbzEngine.csproj and runs Program.cs,
    following the test_engine.py numeric-boundaries harness shape (PKG-T1-13): seams are
    resolved by reflection with exact signatures, a missing seam resolves to null and its
    checks fail as collected labels rather than crashing, so the harness compiles and
    runs on the base. Hosted CI provides the SDK; without one this test skips.
    """

    def test_concurrency_acceptance(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            helper = tmp / 'concurrency'
            helper.mkdir()
            artifacts = tmp / 'concurrency-artifacts'
            project = ET.Element('Project', Sdk='Microsoft.NET.Sdk')
            properties = ET.SubElement(project, 'PropertyGroup')
            for key, value in {'OutputType': 'Exe', 'TargetFramework': 'net10.0',
                               'RuntimeIdentifier': 'win-x64', 'ImplicitUsings': 'enable',
                               'Nullable': 'enable'}.items():
                ET.SubElement(properties, key).text = value
            refs = ET.SubElement(project, 'ItemGroup')
            ET.SubElement(refs, 'ProjectReference', Include=str(SKILL / 'engine' / 'PbzEngine.csproj'))
            ET.ElementTree(project).write(helper / 'Concurrency.csproj', encoding='unicode')
            (helper / 'Program.cs').write_text(PROGRAM_CS, encoding='utf-8')
            labels = []
            output_tail = ''
            for _attempt in range(2):
                proc = subprocess.run(
                    ['dotnet', 'run', '--project', str(helper / 'Concurrency.csproj'),
                     '--artifacts-path', str(artifacts),
                     f'-p:BaseOutputPath={artifacts / "bin"}/'],
                    capture_output=True, timeout=300)
                out = proc.stdout.decode('utf-8', 'replace')
                labels = [line[len('concurrency failure: '):] for line in out.splitlines()
                          if line.startswith('concurrency failure: ')]
                if proc.returncode == 0:
                    self.assertIn('concurrency acceptance passed', out)
                    return
                output_tail = (out + proc.stderr.decode('utf-8', 'replace'))[-2000:]
                if labels:
                    break
            if labels:
                self.fail('concurrency harness failures:\n' + '\n'.join(labels))
            self.fail('concurrency harness produced no verdict; output tail:\n' + output_tail)


class StatePathContainmentTests(unittest.TestCase):
    """A-core-10: pbz_state_path containment applies before .pbz exists."""

    def test_escape_parts_refused_on_fresh_workspace(self):
        with tempfile.TemporaryDirectory() as td:
            root = os.path.join(td, "ws")
            os.makedirs(root)
            with patch.dict(os.environ, {"PBZ_PRIVATE_ROOT": os.path.join(td, "private")}):
                ws = common.Workspace(root)
            self.assertFalse(os.path.lexists(os.path.join(root, ".pbz")))
            outside = os.path.join(td, "outside.json")
            for parts in (("..", "x"), ("..", "..", "x"), (outside,)):
                with self.subTest(parts=parts):
                    with self.assertRaises(common.PbzError) as caught:
                        common.pbz_state_path(ws, *parts)
                    self.assertEqual(caught.exception.code, "UNSAFE_PATH")
            self.assertEqual(common.pbz_state_path(ws), os.path.join(root, ".pbz"))
            self.assertEqual(
                common.pbz_state_path(ws, "evidence.d", "seg.jsonl"),
                os.path.join(root, ".pbz", "evidence.d", "seg.jsonl"))

    def test_private_root_tilde_expanded_for_storage(self):
        # A-core-11: PBZ_PRIVATE_ROOT is validated expanded but stored raw.
        with tempfile.TemporaryDirectory() as td:
            root = os.path.join(td, "ws")
            os.makedirs(root)
            env = {"PBZ_PRIVATE_ROOT": "~/pbz-private-test", "HOME": td,
                   "USERPROFILE": td}
            with patch.dict(os.environ, env):
                ws = common.Workspace(root)
            self.assertNotIn("~", os.path.normpath(ws.private).split(os.sep))
            self.assertTrue(
                os.path.normpath(ws.private).startswith(
                    os.path.join(td, "pbz-private-test") + os.sep),
                ws.private)


if __name__ == '__main__':
    unittest.main()
