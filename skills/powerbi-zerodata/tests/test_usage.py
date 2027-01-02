"""Offline usage graph regression tests for DAX and M bindings."""
from __future__ import annotations

import json
import ntpath
import os
import socket
import subprocess
import urllib.request
import shutil
import sys
import tempfile
import unittest
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)
sys.path.insert(0, os.path.dirname(__file__))

from pbz import deps, desktop, engine, tmdl, usage
from _harness_support import mini_project, mini_sales_path  # noqa: E402


@contextmanager
def _offline_guard(case, *, expected_blocked=(), expected_allowed=()):
    blocked, allowed = [], []
    real_popen, real_run = subprocess.Popen, subprocess.run
    inside_run = False
    # Pin both launch paths to existing fixture files so existence checks
    # cannot bypass the launch boundary.
    fixture = Path(__file__).resolve().parent / "fixture" / "Canary.SemanticModel" / "definition"
    engine_exe, bridge = fixture / "model.tmdl", fixture / "database.tmdl"
    case.assertTrue(engine_exe.is_file())
    case.assertTrue(bridge.is_file())

    def deny(symbol):
        def blocked_call(*args, **kwargs):
            blocked.append(symbol)
            raise AssertionError(f"offline scenario called {symbol}")
        return blocked_call

    def guard_process(symbol, real):
        def invoke(*args, **kwargs):
            nonlocal inside_run
            command = args[0] if args else kwargs["args"]
            argv = (command,) if isinstance(command, (str, bytes, os.PathLike)) else tuple(command)
            executable = kwargs.get("executable") or argv[0]
            exe = os.path.normcase(os.path.abspath(os.fsdecode(executable)))
            shell = ntpath.basename(os.fsdecode(executable)).lower()
            is_probe = (shell in {"pwsh", "pwsh.exe", "powershell", "powershell.exe"}
                        and any(os.fsdecode(arg).lower() == "-noprofile" for arg in argv[1:]))
            if exe in {os.path.normcase(str(engine_exe)), os.path.normcase(str(bridge))} or is_probe:
                deny(symbol)()
            nested = inside_run
            if not nested:
                allowed.append((symbol, argv))
            inside_run = nested or symbol == "subprocess.run"
            try:
                return real(*args, **kwargs)
            finally:
                inside_run = nested
        return invoke

    try:
        with patch.object(engine, "ENGINE_EXE", engine_exe), patch.object(desktop, "BRIDGE", str(bridge)), \
                patch.object(subprocess, "Popen", guard_process("subprocess.Popen", real_popen)), \
                patch.object(subprocess, "run", guard_process("subprocess.run", real_run)), \
                patch.object(urllib.request, "urlopen", deny("urllib.request.urlopen")), \
                patch.object(urllib.request, "build_opener", deny("urllib.request.build_opener")), \
                patch.object(socket, "create_connection", deny("socket.create_connection")):
            yield
    finally:
        case.assertEqual(blocked, list(expected_blocked))
        case.assertEqual(allowed, list(expected_allowed))


class OfflineGuardTests(unittest.TestCase):
    def test_guard_blocks_all_five_boundaries(self):
        controls = {
            "subprocess.Popen": lambda: subprocess.Popen([engine.ENGINE_EXE]),
            "subprocess.run": lambda: subprocess.run([desktop.BRIDGE]),
            "urllib.request.urlopen": lambda: urllib.request.urlopen("https://example.invalid"),
            "urllib.request.build_opener": lambda: urllib.request.build_opener(),
            "socket.create_connection": lambda: socket.create_connection(("example.invalid", 443)),
        }
        for symbol, invoke in controls.items():
            with self.subTest(symbol=symbol), _offline_guard(self, expected_blocked=(symbol,)):
                with self.assertRaisesRegex(AssertionError, "offline scenario called"):
                    invoke()

    def test_guard_blocks_powershell_probe(self):
        for symbol, launch in (("subprocess.Popen", "Popen"), ("subprocess.run", "run")):
            with self.subTest(symbol=symbol), _offline_guard(self, expected_blocked=(symbol,)):
                with self.assertRaisesRegex(AssertionError, "offline scenario called"):
                    getattr(subprocess, launch)(["powershell.exe", "-NoProfile", "-Command", "exit"])

    def test_guard_allows_unrelated_subprocess_once(self):
        argv = (sys.executable, "-c", "print('synthetic control')")
        with _offline_guard(self, expected_allowed=(("subprocess.run", argv),)):
            result = subprocess.run(argv, capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout, "synthetic control\n")


class UsageBindingsTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(_offline_guard(self))

    def _project(self, **kwargs):
        return mini_project(self, **kwargs)

    def _sales(self, ws, project):
        return mini_sales_path(ws, project)

    def graph(self, texts):
        model = tmdl.load_model('', texts=texts)
        graph = usage.Graph()
        usage._model_objects(graph, model)
        usage._model_edges(graph, model, deps.Resolver(model))
        return graph, model

    def test_return_adjacent_measure_edge(self):
        ws, project = self._project()
        path = Path(self._sales(ws, project))
        path.write_text(path.read_text(encoding='utf-8') + '\tmeasure Total = 1\n\tmeasure Use = VAR x = 1 RETURN[Total]\n', encoding='utf-8')
        graph = usage.build(ws, project)
        src = usage.key('measure', 'Sales', 'Use')
        self.assertIn(usage.key('measure', 'Sales', 'Total'), [e.dst for e in graph.out[src]])
        self.assertFalse(graph.objects[src].issues)

    def test_calculation_item_binds_measure_before_home_column(self):
        graph, model = self.graph({
            'tables/Home.tmdl': 'table Home\n\tcolumn Qty\n\tcalculationGroup\n\t\tcalculationItem Item = [Qty]\n',
            'tables/Measures.tmdl': 'table Measures\n\tmeasure Qty = 1\n',
        })
        src = usage.key('calc_item', 'Home', 'Item')
        self.assertIn(usage.key('measure', 'Measures', 'Qty'), [e.dst for e in graph.out[src]])
        self.assertNotIn(usage.key('column', 'Home', 'Qty'), [e.dst for e in graph.out[src]])
        doc = model.docs['tables/Home.tmdl']
        reg = next(r for r in doc.regions if r.kind == 'dax')
        self.assertEqual(deps.dax_region(doc.text, reg, deps.Resolver(model)).refs,
                         [deps.Ref('measure', 'Measures', 'Qty')])

    def test_dax_edges_honors_explicit_context(self):
        graph, model = self.graph({
            'tables/Home.tmdl': 'table Home\n\tcolumn Qty\n\tmeasure Use = [Qty]\n',
            'tables/Other.tmdl': 'table Other\n\tcolumn Qty\n\tmeasure Qty = 1\n',
        })
        refs = usage._dax_edges(graph, usage.key('measure', 'Home', 'Use'), model, deps.Resolver(model),
                                model.measure('Use').node, 'Other', 'test', row_home=True)
        self.assertEqual(refs, [deps.Ref('column', 'Other', 'Qty')])

    def test_case_sensitive_query_objects_and_deduped_edges(self):
        graph, _ = self.graph({
            'expressions.tmdl': 'expression Source = 1\n\nexpression source = 2\n\n'
                                'expression Use = let a = Source, b = Source, c = source in {a,b,c}\n',
        })
        upper, lower, use = (usage.key('m_query', '', n) for n in ('Source', 'source', 'Use'))
        self.assertNotEqual(upper, lower)
        self.assertIn(upper, graph.objects)
        self.assertIn(lower, graph.objects)
        self.assertEqual([e.dst for e in graph.out[use]], [upper, lower])
        self.assertEqual(len(graph.edges), 2)

    def test_m_edges_dedupe_across_partitions_and_keep_locks(self):
        graph, _ = self.graph({
            'expressions.tmdl': 'expression Source = 1\n',
            'tables/Home.tmdl': 'table Home\n\tpartition One = m\n\t\tsource = Source\n'
                                '\tpartition Two = m\n\t\tsource = try Source otherwise Source\n',
        })
        src, dst = usage.key('table', '', 'Home'), usage.key('m_query', '', 'Source')
        self.assertEqual([e.dst for e in graph.out[src] if e.via == 'm'], [dst])
        self.assertIn('uncertain M binding', ' '.join(graph.locks[dst]))

    def test_m_literals_have_certain_graph_edges(self):
        for expr in ('Table.TransformColumnTypes(Source, {{"A", type text}})', '#date(2026,1,1) & Source'):
            with self.subTest(expr=expr):
                graph, model = self.graph({'expressions.tmdl': f'expression Source = 1\n\nexpression Use = {expr}\n'})
                src, dst = (usage.key('m_query', '', n) for n in ('Use', 'Source'))
                self.assertEqual([e.dst for e in graph.out[src]], [dst])
                self.assertNotIn(dst, graph.locks)
                self.assertFalse(any(b.uncertain for b in deps.m_bindings(expr, deps.Resolver(model))))

    def test_uncertainty_does_not_self_lock(self):
        graph, _ = self.graph({'expressions.tmdl': 'expression Self = try Self otherwise 1\n'})
        self.assertNotIn(usage.key('m_query', '', 'Self'), graph.locks)


PROBE_MODEL = {
    'tables/Sales.tmdl': 'table Sales\n\tcolumn Amount\n\tmeasure Total = SUM(Sales[Amount])\n',
    'tables/Cust.tmdl': 'table Cust\n\tcolumn Name\n',
}
# Entity order matters on base: name-only keying lets the last entity (Sales) win.
PROBE_EXTENSIONS = {'name': 'extension', 'entities': [
    {'name': 'Cust', 'measures': [
        {'name': 'Shared', 'dataType': 'Double', 'expression': '1'},
        {'name': 'Dup', 'dataType': 'Double', 'expression': '1'},
        {'name': 'Total', 'dataType': 'Double', 'expression': '3'},
        {'name': 'CustRef', 'dataType': 'Double', 'expression': '[Shared] * 2'},
    ]},
    {'name': 'Sales', 'measures': [
        {'name': 'Shared', 'dataType': 'Double', 'expression': '1'},
        {'name': 'Dup', 'dataType': 'Double', 'expression': '1'},
        {'name': 'SalesOnly', 'dataType': 'Double', 'expression': '2'},
        {'name': 'Lonely', 'dataType': 'Double', 'expression': '2'},
        {'name': 'Solo', 'dataType': 'Double', 'expression': '2'},
        {'name': 'RealRef', 'dataType': 'Double', 'expression': '[Shared] + 1'},
        {'name': 'StrRef', 'dataType': 'Text', 'expression': '"[Shared]"'},
        {'name': 'CommentRef', 'dataType': 'Double', 'expression': '1 // [Shared]'},
        {'name': 'QualRef', 'dataType': 'Double', 'expression': 'Cust[Shared] + 1'},
    ]},
    {'name': 'Other', 'measures': [
        {'name': 'Amb', 'dataType': 'Double', 'expression': '[Dup] + 1'},
        {'name': 'ModelRef', 'dataType': 'Double', 'expression': '[Total] + 0'},
    ]},
]}


def _probe_field(prop, entity=None):
    expr = {} if entity is None else {'SourceRef': {'Entity': entity}}
    return {'field': {'Measure': {'Expression': expr, 'Property': prop}}}


PROBE_VISUAL = {'name': 'v1', 'visual': {'visualType': 'tableEx', 'query': {'queryState': {'Values': {'projections': [
    _probe_field('Shared', 'Cust'),      # explicit entity: Cust's Shared, never Sales'
    _probe_field('SalesOnly', 'Cust'),   # explicit nonmatching entity: no fallback to Sales
    _probe_field('Lonely', ''),          # blank entity, unique name: falls back
    _probe_field('Solo'),                # absent entity, unique name: falls back
]}}}}}


class ReportMeasureLinkTests(unittest.TestCase):
    """A-usage-2: report-measure links come from resolved DAX references keyed by (entity, name), not
    from '[name]' substrings or last-entity-wins name lookups."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp(prefix='pbzusage-')
        cls.addClassCleanup(shutil.rmtree, tmp, ignore_errors=True)
        rdir = os.path.join(tmp, 'R.Report')
        ddir = os.path.join(rdir, 'definition')
        os.makedirs(os.path.join(ddir, 'pages', 'p1', 'visuals', 'v1'))
        Path(ddir, 'reportExtensions.json').write_text(json.dumps(PROBE_EXTENSIONS), encoding='utf-8')
        Path(ddir, 'pages', 'p1', 'visuals', 'v1', 'visual.json').write_text(json.dumps(PROBE_VISUAL),
                                                                             encoding='utf-8')
        cls.g, model = UsageBindingsTests.graph(None, PROBE_MODEL)
        usage._report(cls.g, model, deps.Resolver(model), 'R', rdir)

    @staticmethod
    def rm(entity, name):
        return usage.key('report_measure', entity, name, 'R')

    def dsts(self, entity, name):
        src = self.rm(entity, name)
        self.assertIn(src, self.g.objects)
        return {e.dst for e in self.g.out.get(src, [])}

    def test_string_and_comment_mentions_are_not_links(self):
        shared = {self.rm('Sales', 'Shared'), self.rm('Cust', 'Shared')}
        self.assertFalse(self.dsts('Sales', 'StrRef') & shared)
        self.assertFalse(self.dsts('Sales', 'CommentRef') & shared)

    def test_bare_ref_binds_same_entity_first(self):
        self.assertEqual(self.dsts('Sales', 'RealRef'), {self.rm('Sales', 'Shared')})
        self.assertEqual(self.dsts('Cust', 'CustRef'), {self.rm('Cust', 'Shared')})

    def test_qualified_ref_links_only_its_entity(self):
        self.assertEqual(self.dsts('Sales', 'QualRef'), {self.rm('Cust', 'Shared')})

    def test_ambiguous_bare_ref_links_all_matches_without_issue(self):
        self.assertEqual(self.dsts('Other', 'Amb'), {self.rm('Cust', 'Dup'), self.rm('Sales', 'Dup')})
        self.assertEqual(self.g.objects[self.rm('Other', 'Amb')].issues, [])

    def test_model_resolved_ref_keeps_model_edge_only(self):
        self.assertEqual(self.dsts('Other', 'ModelRef'), {usage.key('measure', 'Sales', 'Total')})

    def test_visual_field_entity_selects_the_report_measure(self):
        self.assertIn(self.rm('Cust', 'Shared'), self.g.usages)
        self.assertNotIn(self.rm('Sales', 'Shared'), self.g.usages)

    def test_explicit_nonmatching_entity_marks_nothing(self):
        self.assertNotIn(self.rm('Sales', 'SalesOnly'), self.g.usages)

    def test_blank_or_absent_entity_falls_back_to_unique_name(self):
        self.assertIn(self.rm('Sales', 'Lonely'), self.g.usages)
        self.assertIn(self.rm('Sales', 'Solo'), self.g.usages)

    def test_parity_fixture_states_unchanged(self):
        with _offline_guard(self):
            import test_parity
            from pbz import common, mirror
            tmp = tempfile.mkdtemp(prefix='pbzusage-parity-')
            self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
            root = os.path.join(tmp, 'ws')
            test_parity.build(root)
            ws = common.Workspace(root)
            ws.private = os.path.join(tmp, 'private')
            project = ws.project()
            mirror.pull(ws, project)
            g = usage.build(ws, project)
            st = {g.label(k) + ('@' + o.table if o.kind == 'measure' else ''): g.state[k] for k, o in g.objects.items()}
            self.assertEqual({k: st.get(k) for k in ('[Report Margin]', '[Dead RM]', '[Total Sales]@Sales')},
                             {'[Report Margin]': 'used', '[Dead RM]': 'unused', '[Total Sales]@Sales': 'used'})


DEAD_CHAIN = {'tables/T.tmdl': 'table T\n\tmeasure M = 1\n\tmeasure D = [M]\n'}
RELATED = {
    'tables/A.tmdl': 'table A\n\tcolumn k\n',
    'tables/B.tmdl': 'table B\n\tcolumn k\n',
    'relationships.tmdl': 'relationship R\n\tfromColumn: A.k\n\ttoColumn: B.k\n',
}
DERIVED = 'relationship between used tables'
SEEN = usage.Usage('Report', 'Page', 'visual', 'field', 'visual.json')
M, D = usage.key('measure', 'T', 'M'), usage.key('measure', 'T', 'D')
A, B, R = usage.key('table', '', 'A'), usage.key('table', '', 'B'), usage.key('relationship', '', 'R')


class RecomputeStateTests(unittest.TestCase):
    """compute_states() output depends only on the inputs registered when it runs."""

    graph = UsageBindingsTests.graph

    def assertSameAsFresh(self, graph, fresh):
        self.assertEqual(graph.state, fresh.state)
        self.assertEqual(graph.blocked_by, fresh.blocked_by)
        self.assertEqual(graph.locks, fresh.locks)

    def test_compute_states_reuses_relationship_graph_and_components(self):
        dead, _ = self.graph(DEAD_CHAIN)
        with patch.object(usage, "_biconnected_blocks", wraps=usage._biconnected_blocks) as blocks:
            dead.compute_states()
        self.assertEqual(blocks.call_count, 0)

        graph, _ = self.graph(RELATED)
        graph.use(A, SEEN)
        graph.use(B, SEEN)
        with (patch.object(usage, "_active_relationship_graphs",
                           wraps=usage._active_relationship_graphs) as graphs,
              patch.object(usage, "_components", wraps=usage._components) as components):
            graph.compute_states()
        self.assertEqual(graph.state[R], "locked")
        self.assertEqual((graphs.call_count, components.call_count), (1, 1))

    def test_blocked_by_is_recomputed_when_the_blocker_is_used(self):
        graph, _ = self.graph(DEAD_CHAIN)
        graph.compute_states()
        self.assertEqual(graph.state[M], 'used_by_unused')
        self.assertEqual(graph.blocked_by[M], [D])
        graph.use(D, SEEN)
        graph.compute_states()
        self.assertEqual(graph.state[D], 'used')
        self.assertEqual(graph.state[M], 'used')
        self.assertNotIn(M, graph.blocked_by)

    def test_derived_lock_is_dropped_when_its_tables_are_no_longer_used(self):
        graph, _ = self.graph(RELATED)
        graph.use(A, SEEN)
        graph.use(B, SEEN)
        graph.compute_states()
        self.assertEqual(graph.state[R], 'locked')
        self.assertIn(DERIVED, graph.locks[R])
        graph.usages.clear()
        graph.compute_states()
        self.assertEqual(graph.state[R], 'unused')
        self.assertNotIn(DERIVED, graph.locks.get(R, []))

    def test_derived_then_registered_lock_is_kept_like_a_fresh_graph(self):
        graph, _ = self.graph(RELATED)
        graph.use(A, SEEN)
        graph.use(B, SEEN)
        graph.compute_states()
        self.assertIn(DERIVED, graph.locks[R])
        graph.lock(R, DERIVED)
        graph.usages.clear()
        graph.compute_states()
        self.assertEqual(graph.state[R], 'locked')
        self.assertIn(DERIVED, graph.locks[R])
        fresh, _ = self.graph(RELATED)
        fresh.lock(R, DERIVED)
        fresh.compute_states()
        self.assertSameAsFresh(graph, fresh)

    def test_recomputation_matches_a_fresh_graph_with_the_final_inputs(self):
        graph, _ = self.graph({**DEAD_CHAIN, **RELATED})
        self.assertLessEqual({A, B, R, M, D}, set(graph.objects))
        graph.use(A, SEEN)
        graph.use(B, SEEN)
        graph.compute_states()
        self.assertEqual(graph.locks[R], [DERIVED])
        self.assertEqual(graph.blocked_by[M], [D])
        graph.usages.clear()
        graph.compute_states()
        graph.lock(R, 'explicit test lock')
        graph.compute_states()
        graph.use(D, SEEN)
        graph.compute_states()
        fresh, _ = self.graph({**DEAD_CHAIN, **RELATED})
        fresh.lock(R, 'explicit test lock')
        fresh.use(D, SEEN)
        fresh.compute_states()
        self.assertSameAsFresh(graph, fresh)


class UsageFixtureDecouplingProbeTests(unittest.TestCase):
    """T44-5 red probe: no borrowed private helpers, explicit UTF-8."""

    def test_usage_fixture_is_decoupled(self):
        src = Path(__file__).read_text(encoding="utf-8")
        self.assertFalse("test_unused" + "_atomic" in src, "borrowed fixture module")
        self.assertFalse("UnusedAtomic" + "Tests" in src, "borrowed private helpers")
        self.assertTrue("read_text(encoding=" in src, "explicit read encoding")
        self.assertTrue("encoding=" in src.split("write_text", 1)[1][:160], "explicit write encoding")


class ConcurrencyAtomicityTests(unittest.TestCase):
    def test_alive_subtree_chain_hash_budget(self):
        class CountingVertex(str):
            hash_calls = 0

            def __hash__(self):
                CountingVertex.hash_calls += 1
                return super().__hash__()

        vertices = [CountingVertex(f"v{i}") for i in range(201)]
        blocks = [{left, right} for left, right in zip(vertices, vertices[1:])]
        alive = {vertices[0]}
        CountingVertex.hash_calls = 0

        result = usage._tables_on_alive_subtree(blocks, alive)

        self.assertEqual({str(vertex) for vertex in result}, {"v1"})
        self.assertLessEqual(CountingVertex.hash_calls, 6000)

    def test_alive_subtree_parity(self):
        cases = (
            ([], {"a"}, set()),
            ([{"a", "b"}], set(), set()),
            ([{"a", "b"}, {"b", "c"}], {"b"}, set()),
            ([{"a", "b"}, {"b", "c"}, {"c", "d"}], {"a", "d"}, {"b", "c"}),
            ([{"a", "b", "c"}, {"c", "d"}], {"a"}, {"b", "c"}),
            ([{"a", "b"}, {"x", "y"}], {"a"}, {"b"}),
        )
        for blocks, alive, expected in cases:
            with self.subTest(blocks=blocks, alive=alive):
                self.assertEqual(usage._tables_on_alive_subtree(blocks, alive), expected)

    def test_prop_edit_does_not_slice_table_lines(self):
        class CountingList(list):
            def __init__(self, lines):
                super().__init__(lines)
                self.slices = []

            def __getitem__(self, index):
                if isinstance(index, slice):
                    self.slices.append((index.start, index.stop))
                return super().__getitem__(index)

        doc = tmdl.parse("Sales.tmdl", "table Sales\n\tdisplayFolder: Old\n" + "\t// filler\n" * 5000)
        node = doc.nodes[0]
        doc.lines = CountingList(doc.lines)

        self.assertEqual(tmdl.prop_edit(doc, node, "displayFolder", "New"), [(28, 31, "New")])
        self.assertEqual(doc.lines.slices, [])

    def test_prop_edit_parity(self):
        cases = (
            ("table Sales\n", "displayFolder", "New", [(12, 12, "\tdisplayFolder: New\n")]),
            ("table Sales\n\tisHidden\n", "isHidden", None, []),
            ("table Sales\n\tdisplayFolder: Old\n", "displayFolder", "Old", []),
        )
        for text, prop, value, expected in cases:
            with self.subTest(text=text, prop=prop, value=value):
                doc = tmdl.parse("Sales.tmdl", text)
                self.assertEqual(tmdl.prop_edit(doc, doc.nodes[0], prop, value), expected)


if __name__ == '__main__':
    unittest.main()


