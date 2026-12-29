"""DPAPI lazy binding, test harness seam, and native interoperability regressions."""
import os
import sys

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SKILL)

import ast
import subprocess
import tempfile
import textwrap
import unittest

# Shared child-script snippets. Each is defined once here and prepended to the
# child bodies that need it, instead of being inlined per test.
_BOOM = textwrap.dedent("""\
    class _Boom:
        def __init__(self):
            self.accesses = []
        def __getattr__(self, name):
            self.accesses.append(name)
            raise AttributeError("windll sabotaged")
    """)

_WINDLL_GUARD = textwrap.dedent("""\
    import ctypes
    prohibited_reads = []
    for _prohibited in {"windll", "oledll", "pydll", "cdll"}:
        if _prohibited in vars(ctypes):
            delattr(ctypes, _prohibited)
    def _record_prohibited(name):
        if name in {"windll", "oledll", "pydll", "cdll"}:
            prohibited_reads.append(name)
        raise AttributeError(name)
    ctypes.__getattr__ = _record_prohibited
    """)

_WINDLL_DOUBLE = textwrap.dedent("""\
    import ctypes
    windll_calls = []
    def _windll_double(*args, **kwargs):
        windll_calls.append(args)
        raise RuntimeError("WinDLL sabotaged")
    ctypes.WinDLL = _windll_double
    """)

_WIN32_DPAPI = textwrap.dedent("""\
    import ctypes
    import ctypes.wintypes as wt
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char))]
    _crypt32 = ctypes.WinDLL("crypt32")
    _kernel32 = ctypes.WinDLL("kernel32")
    protect = _crypt32.CryptProtectData
    unprotect = _crypt32.CryptUnprotectData
    for _fn in (protect, unprotect):
        _fn.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p,
                        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                        wt.DWORD, ctypes.POINTER(DATA_BLOB)]
        _fn.restype = wt.BOOL
    _free = _kernel32.LocalFree
    _free.argtypes = [ctypes.c_void_p]
    _free.restype = ctypes.c_void_p
    def raw(fn, data):
        buf = ctypes.create_string_buffer(data, len(data))
        src = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        out = DATA_BLOB()
        if not fn(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(out)):
            return None
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _free(ctypes.cast(out.pbData, ctypes.c_void_p))
    """)


def _child_code_strings():
    """Every string constant in this module except those inside the count/detector
    cases themselves, so a case cannot match its own literals."""
    with open(os.path.abspath(__file__), encoding='utf-8') as handle:
        tree = ast.parse(handle.read())
    out = []

    def visit(node, excluded=False):
        if isinstance(node, ast.FunctionDef) and node.name.startswith(
                ('test_no_duplicated', 'test_duplicate_detector', 'test_native_snippet')):
            excluded = True
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and not excluded:
            out.append(node.value)
        for child in ast.iter_child_nodes(node):
            visit(child, excluded)

    visit(tree)
    return out


def _top_level_definitions(code):
    """Top-level definition names with multiplicity: a name defined twice in
    one string appears twice."""
    try:
        sub = ast.parse(textwrap.dedent(code))
    except SyntaxError:
        return []
    return [node.name for node in sub.body
            if isinstance(node, (ast.ClassDef, ast.FunctionDef))]


def _duplicate_definitions(code_strings):
    counts = {}
    for code in code_strings:
        for name in _top_level_definitions(code):
            counts[name] = counts.get(name, 0) + 1
    return {name: count for name, count in counts.items() if count > 1}


class DpapiSeamTests(unittest.TestCase):
    def _child(self, code, env_overlay, *args):
        env = os.environ.copy()
        env.pop('PBZ_FAKE_DPAPI', None)
        env.pop('PBZ_TEST_HARNESS', None)
        env.pop('PYTHONOPTIMIZE', None)
        env.update(env_overlay)
        env['PYTHONPATH'] = SKILL
        return subprocess.run(
            [sys.executable, '-c', textwrap.dedent(code), *args],
            cwd=SKILL, env=env, capture_output=True, text=True, timeout=120)

    def test_import_does_not_bind_windll(self):
        child = self._child(_BOOM + _WINDLL_DOUBLE + textwrap.dedent('''
            import ctypes
            boom = _Boom()
            ctypes.windll = boom
            import pbz.dpapi
            if boom.accesses or windll_calls:
                raise SystemExit("check failed: " + repr((boom.accesses, windll_calls)))
            print("import ok")
        '''), {})
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('import ok', child.stdout)
        child = self._child(_WINDLL_GUARD + _WINDLL_DOUBLE + textwrap.dedent('''
            import pbz.dpapi
            if prohibited_reads or windll_calls:
                raise SystemExit("check failed: " + repr((prohibited_reads, windll_calls)))
            print("import ok")
        '''), {})
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('import ok', child.stdout)


    def test_optimized_child_checks_survive(self):
        # T56-1: explicit checks must survive PYTHONOPTIMIZE=1; boom accesses
        # are nonempty here, so a surviving check exits nonzero.
        child = self._child(_BOOM + textwrap.dedent('''
            import ctypes, sys
            if sys.flags.optimize < 1:
                raise SystemExit("probe child is not optimized")
            boom = _Boom()
            ctypes.windll = boom
            try:
                boom.crypt32
            except AttributeError:
                pass
            if not (not boom.accesses):
                raise SystemExit("check failed: " + repr("boom accessed"))
            print("import ok")
        '''), {'PYTHONOPTIMIZE': '1'})
        self.assertNotEqual(child.returncode, 0, child.stdout + child.stderr)
        self.assertIn('boom accessed', child.stderr + child.stdout)

    def test_fake_var_without_harness_marker_is_refused(self):
        child = self._child('''
            from pbz import dpapi
            dpapi.protect(b"x")
            print("protected")
        ''', {'PBZ_FAKE_DPAPI': '1'})
        self.assertNotEqual(child.returncode, 0, child.stdout)
        self.assertIn('outside the test harness', child.stderr)
        child = self._child('''
            from pbz import dpapi
            dpapi.unprotect(b"PBZFAKE1\\x00x")
            print("unprotected")
        ''', {'PBZ_FAKE_DPAPI': '1'})
        self.assertNotEqual(child.returncode, 0, child.stdout)
        self.assertIn('outside the test harness', child.stderr)

    @unittest.skipUnless(os.name == 'nt', 'native DPAPI comparison requires Windows')
    def test_fake_output_is_not_native_dpapi(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'fake.bin')
            fake = self._child('''
                import sys
                from pbz import dpapi
                data = dpapi.protect(b"seam-probe")
                if not (dpapi.unprotect(data) == b"seam-probe"):
                    raise SystemExit("check failed")
                with open(sys.argv[1], "wb") as handle:
                    handle.write(data)
                print("fake ok")
            ''', {'PBZ_FAKE_DPAPI': '1', 'PBZ_TEST_HARNESS': '1'}, path)
            self.assertEqual(fake.returncode, 0, fake.stderr)
            self.assertIn('fake ok', fake.stdout)
            native = self._child(_WIN32_DPAPI + textwrap.dedent('''
                import sys
                with open(sys.argv[1], "rb") as handle:
                    data = handle.read()
                if raw(unprotect, data) is None:
                    sys.exit(3)
                print("native read")
            '''), {}, path)
            self.assertEqual(native.returncode, 3, native.stdout + native.stderr)

    @unittest.skipUnless(os.name == 'nt', 'real DPAPI requires Windows')
    def test_real_dpapi_interop_fresh_process(self):
        child = self._child(_WIN32_DPAPI + textwrap.dedent("""
            from pbz import dpapi
            _round1 = raw(unprotect, dpapi.protect(b"seam-probe"))
            if _round1 != b"seam-probe":
                raise SystemExit("check failed: " + repr(_round1))
            _round2 = dpapi.unprotect(raw(protect, b"seam-probe"))
            if _round2 != b"seam-probe":
                raise SystemExit("check failed: " + repr(_round2))
            print("interop ok")
        """), {})
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('interop ok', child.stdout)

    def test_invalid_decrypted_key_length_is_not_regenerated(self):
        for size in (5, 33):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as tmp:
                child = self._child('''
                    import sys
                    from pathlib import Path
                    from pbz import dpapi
                    path = Path(sys.argv[1], 'key.bin')
                    blob = dpapi.protect(b'x' * int(sys.argv[2]))
                    path.write_bytes(blob)
                    try:
                        dpapi.load_key(sys.argv[1])
                    except OSError as exc:
                        if not (str(exc) == 'workspace key is invalid'):
                            raise SystemExit("check failed: " + repr(exc))
                    else:
                        raise AssertionError('invalid key accepted')
                    if not (path.read_bytes() == blob):
                        raise SystemExit("check failed")
                ''', {'PBZ_FAKE_DPAPI': '1', 'PBZ_TEST_HARNESS': '1'}, tmp, str(size))
                self.assertEqual(child.returncode, 0, child.stderr)

    def test_fake_provider_covers_key_and_file_call_sites(self):
        with tempfile.TemporaryDirectory() as tmp:
            child = self._child(_BOOM + _WINDLL_DOUBLE + textwrap.dedent('''
                import ctypes
                boom = _Boom()
                ctypes.windll = boom
                import os, sys
                from pbz import dpapi
                private = os.path.join(sys.argv[1], "private")
                key1 = dpapi.load_key(private)
                key2 = dpapi.load_key(private)
                if not (key1 == key2 and len(key1) == 32):
                    raise SystemExit("check failed")
                path = os.path.join(sys.argv[1], "blob.bin")
                dpapi.write_protected(path, b"payload")
                if not (dpapi.read_protected(path) == b"payload"):
                    raise SystemExit("check failed")
                if boom.accesses or windll_calls:
                    raise SystemExit("check failed: " + repr((boom.accesses, windll_calls)))
                print("callsites ok")
            '''), {'PBZ_FAKE_DPAPI': '1', 'PBZ_TEST_HARNESS': '1'}, tmp)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('callsites ok', child.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            child = self._child(_WINDLL_GUARD + _WINDLL_DOUBLE + textwrap.dedent('''
                import os, sys
                from pbz import dpapi
                private = os.path.join(sys.argv[1], "private")
                key1 = dpapi.load_key(private)
                key2 = dpapi.load_key(private)
                if not (key1 == key2 and len(key1) == 32):
                    raise SystemExit("check failed")
                path = os.path.join(sys.argv[1], "blob.bin")
                dpapi.write_protected(path, b"payload")
                if not (dpapi.read_protected(path) == b"payload"):
                    raise SystemExit("check failed")
                if prohibited_reads or windll_calls:
                    raise SystemExit("check failed: " + repr((prohibited_reads, windll_calls)))
                print("callsites ok")
            '''), {'PBZ_FAKE_DPAPI': '1', 'PBZ_TEST_HARNESS': '1'}, tmp)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('callsites ok', child.stdout)

    # ---------------------------------------------------------------- T56-2: the fake's rejection branch

    _FAKE_LOADER = '''
        import importlib.util, os, sys
        path = os.path.join(os.getcwd(), "tests", "_fake_dpapi.py")
        spec = importlib.util.spec_from_file_location("_fake_dpapi_direct", path)
        fake = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fake)
    '''

    def test_fake_provider_rejects_malformed_envelopes(self):
        cases = {
            'arbitrary': 'b"arbitrary \\x00\\xff bytes"',
            'unrelated_prefix': 'b"OTHERPFX\\x00payload"',
            'truncated_magic': 'fake.MAGIC[:-1] + b"payload"',
            'truncated_magic_only': 'fake.MAGIC[:4]',
            'changed_prefix_byte': 'bytes([fake.MAGIC[0] ^ 1]) + fake.MAGIC[1:] + b"payload"',
        }
        for name, expr in cases.items():
            child = self._child(self._FAKE_LOADER + f'''
        try:
            fake.unprotect({expr})
        except ValueError as e:
            if not (str(e) == "data was not protected by the test fake DPAPI provider"):
                raise SystemExit("check failed: " + repr(str(e)))
            print("rejected")
        else:
            print("accepted")
            sys.exit(4)
    ''', {})
            self.assertEqual(child.returncode, 0, f'{name}: {child.stdout}{child.stderr}')
            self.assertIn('rejected', child.stdout, name)

    def test_fake_provider_bare_magic_is_empty_payload(self):
        child = self._child(self._FAKE_LOADER + '''
        if not (fake.MAGIC == b"PBZFAKE1\\x00"):
            raise SystemExit("check failed: " + repr(fake.MAGIC))
        if not (fake.unprotect(fake.MAGIC) == b""):
            raise SystemExit("check failed: " + repr(fake.unprotect(fake.MAGIC)))
        if not (fake.protect(b"") == fake.MAGIC):
            raise SystemExit("check failed")
        if not (fake.protect(b"payload") == fake.MAGIC + b"payload"):
            raise SystemExit("check failed")
        print("bare magic ok")
    ''', {})
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('bare magic ok', child.stdout)

    def test_enabled_seam_is_the_fake_prefix_transform(self):
        with tempfile.TemporaryDirectory() as tmp:
            child = self._child(_BOOM + textwrap.dedent('''
                import ctypes
                ctypes.windll = _Boom()
                import os, sys
                from pbz import dpapi
                MAGIC = b"PBZFAKE1\\x00"
                if not (dpapi.protect(b"payload") == MAGIC + b"payload"):
                    raise SystemExit("check failed")
                if not (dpapi.unprotect(MAGIC + b"payload") == b"payload"):
                    raise SystemExit("check failed")
                if not (dpapi.unprotect(MAGIC) == b""):
                    raise SystemExit("check failed")
                for bad in (b"payload", MAGIC[:-1] + b"payload", MAGIC[:-1]):
                    try:
                        dpapi.unprotect(bad)
                    except ValueError:
                        pass
                    else:
                        raise SystemExit(f"accepted {bad!r}")
                path = os.path.join(sys.argv[1], "blob.bin")
                returned = dpapi.write_protected(path, b"payload")
                with open(path, "rb") as handle:
                    stored = handle.read()
                if not (stored == MAGIC + b"payload"):
                    raise SystemExit("check failed: " + repr(stored))
                if not (returned == stored):
                    raise SystemExit("check failed: " + repr(returned))
                if not (dpapi.read_protected(path) == b"payload"):
                    raise SystemExit("check failed")
                with open(path, "wb") as handle:
                    handle.write(b"payload")
                try:
                    dpapi.read_protected(path)
                except ValueError:
                    pass
                else:
                    raise SystemExit("read_protected accepted an unprefixed file")
                print("seam ok")
            '''), {'PBZ_FAKE_DPAPI': '1', 'PBZ_TEST_HARNESS': '1'}, tmp)
        self.assertEqual(child.returncode, 0, child.stdout + child.stderr)
        self.assertIn('seam ok', child.stdout)

    def test_native_snippet_counts(self):
        # T56-8: one shared DATA_BLOB definition, no tests directory on sys.path,
        # and no ctypes.windll native binding in any child script. Ast counts, so
        # this case cannot match its own literals.
        strings = _child_code_strings()
        blob = sum(_top_level_definitions(code).count('DATA_BLOB') for code in strings)
        with self.subTest(check='one DATA_BLOB definition'):
            self.assertEqual(blob, 1, f'DATA_BLOB defined {blob} times across child scripts')
        with self.subTest(check='no unparsable code-like child string'):
            unparsable = []
            for code in strings:
                if 'class ' in code or 'def ' in code:
                    try:
                        ast.parse(textwrap.dedent(code))
                    except SyntaxError:
                        unparsable.append(code[:60])
            self.assertEqual(unparsable, [])
        with open(os.path.abspath(__file__), encoding='utf-8') as handle:
            tree = ast.parse(handle.read())
        tests_inserts = 0
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'insert'
                    and isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == 'path'):
                if any(isinstance(n, ast.Constant) and n.value == 'tests'
                       for n in ast.walk(node)):
                    tests_inserts += 1
        with self.subTest(check='no tests directory on sys.path'):
            self.assertEqual(tests_inserts, 0, 'tests directory inserted into sys.path')
        windll_bindings = 0
        for code in strings:
            try:
                sub = ast.parse(textwrap.dedent(code))
            except SyntaxError:
                continue
            for node in ast.walk(sub):
                if (isinstance(node, ast.Attribute)
                        and node.attr in ('crypt32', 'kernel32')
                        and isinstance(node.value, ast.Attribute)
                        and node.value.attr == 'windll'):
                    windll_bindings += 1
        with self.subTest(check='no ctypes.windll native binding'):
            self.assertEqual(windll_bindings, 0, 'ctypes.windll native binding in a child script')

    def test_duplicate_detector_synthetic_control(self):
        # Class-level control: the detector flags duplicated definitions other
        # than DATA_BLOB.
        dup = _duplicate_definitions([
            'class Foo:\n    pass\n\ndef bar():\n    pass\n',
            'class Foo:\n    pass\n\ndef bar():\n    pass\n',
            'class Only:\n    pass\n',
        ])
        self.assertEqual(dup, {'Foo': 2, 'bar': 2})
        # Multiplicity within one string is also duplication.
        self.assertEqual(
            _duplicate_definitions(['class Foo:\n    pass\n\nclass Foo:\n    pass\n']),
            {'Foo': 2})

    def test_no_duplicated_child_definitions(self):
        # Class-level assertion: no top-level definition is duplicated across this
        # module's child scripts and snippet constants.
        self.assertEqual(_duplicate_definitions(_child_code_strings()), {})

    def test_native_binding_tripwire_passes_present(self):
        # T56-3 probe: passes A-F with shared guard/double constants.
        with open(os.path.abspath(__file__), encoding='utf-8') as handle:
            source = handle.read()
        # Exclude this probe's own source so needles cannot self-match.
        start = source.index('de' + 'f test_native_binding_tripwire_passes_present')
        end = source.index('\n    de' + 'f test_import_pbz_cli_succeeds', start)
        source = source[:start] + source[end:]
        self.assertIn('_WINDLL_GUARD =', source)
        self.assertIn('_WINDLL_DOUBLE =', source)
        self.assertIn('{"windll", "oledll", "pydll", "cdll"}', source)
        # Exactly the three attribute-access and three bare-read passes.
        self.assertEqual(source.count('if boom.accesses or windll_calls'), 3)
        self.assertEqual(source.count('if prohibited_reads or windll_calls'), 3)

    def test_import_pbz_cli_succeeds(self):
        child = self._child(_BOOM + _WINDLL_DOUBLE + textwrap.dedent('''
            import ctypes
            boom = _Boom()
            ctypes.windll = boom
            import pbz.cli
            if boom.accesses or windll_calls:
                raise SystemExit("check failed: " + repr((boom.accesses, windll_calls)))
            print("cli ok")
        '''), {})
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('cli ok', child.stdout)
        child = self._child(_WINDLL_GUARD + _WINDLL_DOUBLE + textwrap.dedent('''
            import pbz.cli
            if prohibited_reads or windll_calls:
                raise SystemExit("check failed: " + repr((prohibited_reads, windll_calls)))
            print("cli ok")
        '''), {})
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn('cli ok', child.stdout)


if __name__ == '__main__':
    unittest.main()
