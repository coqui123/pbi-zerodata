"""Explicit registration and deterministic whole-script allocation."""
import hashlib
import collections
import json
import math
import os
import re
import subprocess
import tempfile
import atexit
from pathlib import Path

TESTS = Path(__file__).resolve().parent
MANIFEST = TESTS / 'offline_suites.json'
ROOT = TESTS.parents[2]
_CONTROL_DIRS = []


def _cleanup_controls():
    for directory in _CONTROL_DIRS:
        directory.cleanup()


atexit.register(_cleanup_controls)


def control_path(path):
    path = Path(path)
    return path if path.is_absolute() else ROOT / path


BASELINE = TESTS / 'offline_baseline.json'

def finite_number(value):
    """True for a non-bool int/float with a finite value (R04-1 shared check)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return isinstance(value, int) or math.isfinite(value)


def _weight(entry):
    """The suite's allocation weight, defaulting to 1 when absent (R03-1).

    A present weight must be a finite, non-bool number greater than zero;
    bool/NaN/inf/string/non-positive weights are refused naming the suite.
    """
    if 'weight' not in entry:
        return 1
    weight = entry['weight']
    if not finite_number(weight) or weight <= 0:
        raise ValueError(
            f"invalid weight for suite {entry.get('id')!r}: {weight!r} "
            '(weight must be a finite number greater than zero)')
    try:
        return float(weight)
    except OverflowError:
        raise ValueError(
            f"invalid weight for suite {entry.get('id')!r}: {weight!r} "
            '(weight must be a finite number greater than zero)') from None


def _argv_problem(argv):
    if not isinstance(argv, list) or not argv:
        return 'argv must be a non-empty list of non-empty strings'
    for index, item in enumerate(argv):
        if not isinstance(item, str) or not item:
            return f'argv[{index}] must be a non-empty string'
    return None


def _inventory_rows(rows, label):
    if not isinstance(rows, list):
        raise ValueError(f'{label}: suites must be a list of rows')
    seen = {}
    for index, row in enumerate(rows):
        where = f'{label}: suites[{index}]'
        if not isinstance(row, dict):
            raise ValueError(f'{where} must be an object with id and argv')
        if set(row) != {'id', 'argv'}:
            raise ValueError(
                f'{where} keys must be exactly id and argv, '
                f'got {sorted(row)}')
        if not isinstance(row['id'], str) or not row['id'].strip():
            raise ValueError(f'{where}.id must be a non-empty string')
        if row['id'] in seen:
            raise ValueError(
                f'{where}.id duplicates suite id {row["id"]!r}'
                f' first at suites[{seen[row["id"]]}]')
        seen[row['id']] = index
        problem = _argv_problem(row['argv'])
        if problem:
            raise ValueError(f'{where}.{problem}')
    return rows


def validate_inventory_doc(doc, label):
    """Frozen contract for offline_additions/offline_baseline docs (R07-5).

    Shape, exact keys and id uniqueness only; row counts are inventory
    evidence, never a validator constraint. Returns the document unchanged.
    """
    expected = ({'description', 'suites'} if 'baseline' in label
                else {'suites'})
    if not isinstance(doc, dict):
        raise ValueError(f'{label}: document must be an object')
    if set(doc) != expected:
        raise ValueError(
            f'{label}: keys must be exactly {sorted(expected)}, '
            f'got {sorted(doc)}')
    if 'description' in expected and not isinstance(doc['description'], str):
        raise ValueError(f'{label}: description must be a string')
    _inventory_rows(doc['suites'], label)
    return doc


def validate_suites_doc(rows):
    """Frozen contract for the offline_suites.json document (R07-5)."""
    label = 'offline_suites.json'
    if not isinstance(rows, list):
        raise ValueError(f'{label}: document must be a list of suite rows')
    seen = {}
    for index, row in enumerate(rows):
        where = f'{label}: row {index}'
        if not isinstance(row, dict):
            raise ValueError(f'{where} must be an object')
        keys = set(row)
        if keys not in ({'argv', 'engine', 'id', 'windows'},
                        {'argv', 'engine', 'id', 'windows', 'weight'}):
            raise ValueError(
                f'{where} keys must be exactly argv, engine, id, windows '
                f'plus optional weight, got {sorted(keys)}')
        if not isinstance(row['id'], str) or not row['id'].strip():
            raise ValueError(f'{where}.id must be a non-empty string')
        if row['id'] in seen:
            raise ValueError(
                f'{where}.id duplicates suite id {row["id"]!r}'
                f' first at row {seen[row["id"]]}')
        seen[row['id']] = index
        problem = _argv_problem(row['argv'])
        if problem:
            raise ValueError(f'{where}.{problem}')
        for field in ('windows', 'engine'):
            if not isinstance(row[field], bool):
                raise ValueError(f'{where}.{field} must be a boolean')
        if 'weight' in row:
            try:
                _weight(row)
            except ValueError as error:
                raise ValueError(f'{label}: row {index}: {error}') from error
    return rows


def validate_posix_doc(doc):
    """Frozen contract for the posix_tests.json document (R07-5)."""
    label = 'posix_tests.json'
    if not isinstance(doc, dict):
        raise ValueError(f'{label}: document must be an object')
    if set(doc) != {'tests', 'exceptions'}:
        raise ValueError(
            f'{label}: keys must be exactly exceptions and tests, '
            f'got {sorted(doc)}')
    tests = doc['tests']
    if not isinstance(tests, list):
        raise ValueError(f'{label}: tests must be a list of test IDs')
    seen = {}
    for index, test_id in enumerate(tests):
        if not isinstance(test_id, str) or not test_id.strip():
            raise ValueError(f'{label}: tests[{index}] must be a non-empty string')
        if test_id in seen:
            raise ValueError(
                f'{label}: tests[{index}] duplicates test id {test_id!r}'
                f' first at tests[{seen[test_id]}]')
        seen[test_id] = index
    exceptions = doc['exceptions']
    if not isinstance(exceptions, list):
        raise ValueError(f'{label}: exceptions must be a list of records')
    exception_ids = {}
    for index, record in enumerate(exceptions):
        where = f'{label}: exceptions[{index}]'
        if not isinstance(record, dict):
            raise ValueError(f'{where} must be an object')
        if set(record) != {'id', 'owner', 'rationale'}:
            raise ValueError(
                f'{where} keys must be exactly id, owner, rationale, '
                f'got {sorted(record)}')
        for field in ('id', 'owner', 'rationale'):
            if not isinstance(record[field], str) or not record[field].strip():
                raise ValueError(f'{where}.{field} must be a non-empty string')
        if record['id'] in exception_ids:
            raise ValueError(
                f'{where}.id duplicates exception id {record["id"]!r}'
                f' first at exceptions[{exception_ids[record["id"]]}]')
        exception_ids[record['id']] = index
        if record['id'] in seen:
            raise ValueError(
                f'{where}.id {record["id"]!r} must not also appear in tests'
                f'[{seen[record["id"]]}]')
    return doc



def validate(entries, tests=TESTS):
    required = {'id', 'argv', 'windows', 'engine'}
    if not isinstance(entries, list) or any(not isinstance(e, dict) or not required <= e.keys() for e in entries):
        raise ValueError('invalid suite entry: id, argv and requirements required')
    if any(not isinstance(e['id'], str) or not isinstance(e['argv'], list) or not e['argv'] or
           not all(isinstance(a, str) for a in e['argv']) for e in entries):
        raise ValueError('invalid suite ID/argv')
    seen = {}
    for index, entry in enumerate(entries):
        suite_id = entry['id']
        if suite_id in seen:
            raise ValueError(
                f'duplicate suite ID {suite_id!r} at entries[{index}]'
                f' first at entries[{seen[suite_id]}]')
        seen[suite_id] = index
    expected = {p.name for p in tests.glob('test_*.py')} - {'test_e2e.py'}
    scripts = []
    for e in entries:
        argv = e['argv']
        script = Path(argv[0])
        if script.parent != Path('tests') or not (tests / script.name).is_file():
            raise ValueError('nonexistent or extra script: ' + str(script))
        if not script.name.startswith('test_'):
            raise ValueError('non-test script: ' + str(script))
        if script.name == 'test_e2e.py':
            raise ValueError('e2e is live-only')
        if script.name == 'test_engine.py' and argv != ['tests/test_engine.py', '--offline']:
            raise ValueError('engine requires --offline')
        if not isinstance(e['windows'], bool) or not isinstance(e['engine'], bool):
            raise ValueError('requirements must be boolean')
        if e['id'] in ('ci_registration', 'plan_pure') and e['engine']:
            raise ValueError(e['id'] + ' must be engine-free')
        if script.name == 'test_engine.py' and not (e['engine'] and e['windows']):
            raise ValueError('engine-offline requires engine and windows')
        _weight(e)
        scripts.append(script.name)
    actual = set(scripts)
    if actual != expected:
        raise ValueError(f'omission/extra scripts: missing={sorted(expected-actual)} extra={sorted(actual-expected)}')
    # Only synth has two historical invocations, with distinct arguments.
    want = collections.Counter({s: 1 for s in expected})
    want['test_synth.py'] = 2
    if collections.Counter(scripts) != want:
        raise ValueError('script invocation multiplicity')
    if sorted(e['argv'] for e in entries if Path(e['argv'][0]).name == 'test_synth.py') != [
            ['tests/test_synth.py'], ['tests/test_synth.py', '--provenance']]:
        raise ValueError('wrong synth arguments')
    for e in entries:
        stem = Path(e['argv'][0]).stem.removeprefix('test_')
        permitted = {'engine': {'engine-offline'}, 'synth': {'synth', 'synth-provenance'}}.get(stem, {stem})
        if e['id'] not in permitted:
            raise ValueError('extra/omitted suite ID: ' + e['id'])
    return entries


def load(path=MANIFEST):
    # R07-5: the raw document is shape-validated before validate() adds its
    # registration checks (and before controls() can add source keys).
    return validate(validate_suites_doc(
        json.loads(Path(path).read_text(encoding='utf-8'))))


def allocate(entries, count):
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise ValueError(f'shard count must be a positive int, got {count!r}')
    groups, weights = [[] for _ in range(count)], [0.0] * count
    for entry in sorted(entries, key=lambda e: (-_weight(e), e['id'])):
        slot = min(range(count), key=lambda n: (weights[n], n))
        groups[slot].append(entry)
        weights[slot] += _weight(entry)
    return groups


def controls(entries, path=None, check_scripts=True):
    """Explicit expected-failure experiments; the normal manifest stays frozen."""
    # R07-5 path boundary: None or '' means no controls, a list is the
    # records themselves ([] is zero controls), a string/PathLike is loaded;
    # any other value (False, 0, ...) is refused instead of bypassing checks.
    if path is None or path == '':
        return entries, {}
    if isinstance(path, list):
        records = path
        if not records:
            return entries, {}
    elif isinstance(path, (str, os.PathLike)):
        records = json.loads(control_path(path).read_text(encoding='utf-8'))
    else:
        raise ValueError(
            f'failure controls path must be None, a list of records, or a '
            f'path, got {path!r}')
    result = {e['id']: dict(e) for e in entries}
    expected = {}

    def fail(index, record, detail):
        rid = record.get('id') if isinstance(record, dict) else None
        label = f'invalid failure control record {index}'
        if isinstance(rid, str) and rid:
            label += f' (id {rid!r})'
        raise ValueError(f'{label}: {detail}')

    # Pass 1 (R03-2): validate every record completely before anything runs a subprocess or
    # touches the filesystem, so a malformed later record cannot leave an earlier valid
    # record's git command or control directory half-applied. Every failure names the record.
    if not isinstance(records, list):
        raise ValueError('failure controls must be a list of records')
    seen = set()
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            fail(index, record, 'record is not an object')
        name = record.get('id')
        if not isinstance(name, str) or not name:
            fail(index, record, 'id must be a non-empty string')
        if name in seen:
            fail(index, record, 'duplicate control id')
        seen.add(name)
        unknown = sorted(set(record) - {'id', 'purpose', 'reason', 'exit_code',
                                        'argv', 'script', 'revision', 'sha256'})
        if unknown:
            fail(index, record, f'unknown keys {unknown}')
        if record.get('purpose') not in ('historical', 'injected'):
            fail(index, record, 'purpose must be historical or injected')
        if not isinstance(record.get('reason'), str) or not record['reason']:
            fail(index, record, 'reason must be a non-empty string')
        exit_code = record.get('exit_code')
        if not isinstance(exit_code, int) or isinstance(exit_code, bool) or exit_code <= 0:
            fail(index, record, 'exit_code must be a positive int')
        if record['purpose'] == 'historical' and name not in result:
            fail(index, record, 'historical control must replace a known suite')
        if record['purpose'] == 'injected' and name in result:
            fail(index, record, 'injected control must have a separate suite ID')
        if 'argv' not in record and 'script' not in record:
            fail(index, record, 'control needs an argv or a script')
        if 'argv' in record:
            argv = record['argv']
            if (not isinstance(argv, list) or not argv
                    or any(not isinstance(a, str) or not a for a in argv)):
                fail(index, record, 'argv must be a non-empty list of non-empty strings')
        if 'script' in record and (not isinstance(record['script'], str) or not record['script']):
            fail(index, record, 'script must be a non-empty string')
        if 'revision' in record or 'script' in record:
            revision = record.get('revision')
            if not isinstance(revision, str) or not re.fullmatch(r'[0-9a-fA-F]{40}', revision):
                fail(index, record, 'revision must be a 40-hex string')
            script = Path(record.get('script', ''))
            if script.is_absolute() or '..' in script.parts or not script.parts:
                fail(index, record, 'script must be a relative path inside the tree')
        if 'sha256' in record:
            sha = record['sha256']
            if not isinstance(sha, str) or not re.fullmatch(r'[0-9a-f]{64}', sha):
                fail(index, record, 'sha256 must be a lowercase 64-hex string')

    # Pass 2: the original processing, unchanged and in the original order.
    for record in records:
        name = record['id']
        argv = list(record.get('argv', [record.get('script', '')]))
        source, execution_argv = None, list(argv)
        if 'revision' in record or 'script' in record:
            revision, script = record.get('revision', ''), Path(record.get('script', ''))
            data = subprocess.check_output(['git', 'show', f'{revision}:{script.as_posix()}'], cwd=ROOT)
            digest = hashlib.sha256(data).hexdigest()
            if record.get('sha256', digest) != digest:
                raise ValueError('historical content identity mismatch')
            source = dict(revision=revision, path=script.as_posix(), sha256=digest)
            if check_scripts:
                directory = tempfile.TemporaryDirectory(prefix='pbz-controls-')
                _CONTROL_DIRS.append(directory)
                target = Path(directory.name) / script.name
                target.write_bytes(data)
                execution_argv[0] = str(target)
        elif check_scripts and not (TESTS.parent / argv[0]).is_file():
            raise ValueError('missing control script')
        result[name] = dict(id=name, argv=argv, windows=True, engine=True)
        if source is not None:
            result[name]['source'] = source
            result[name]['execution_argv'] = execution_argv
        expected[name] = (record['exit_code'], record['reason'])
    return list(result.values()), expected
