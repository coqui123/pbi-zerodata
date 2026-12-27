"""Measure existing discovery and TOM calls without changing fixture behavior."""
import atexit
import functools
import json
import time
from collections import namedtuple


_Installation = namedtuple(
    '_Installation', 'desktop validate totals processes engine_call discover call_engine callback'
)
_installations = {}
# Keep stale wrappers identifiable even after their installation is replaced.
_owned_wrappers = {}


def measured(fn, label, totals, accept=lambda args, kwargs: True):
    @functools.wraps(fn)
    def call(*args, **kwargs):
        if not accept(args, kwargs):
            return fn(*args, **kwargs)
        start = time.perf_counter()
        try:
            return fn(*args, **kwargs)
        finally:
            row = totals.setdefault(label, {'calls': 0, 'seconds': 0.0})
            row['calls'] += 1
            row['seconds'] += time.perf_counter() - start
    return call


def _unwrap(fn):
    owned = _owned_wrappers.get(id(fn))
    while owned is not None and owned[0] is fn:
        fn = owned[1]
        owned = _owned_wrappers.get(id(fn))
    return fn


def instrument():
    from pbz import desktop, validate

    pair = (id(desktop), id(validate))
    previous = _installations.get(pair)
    if previous is not None:
        if desktop.processes is previous.processes and validate.engine_call is previous.engine_call:
            return previous.totals
    else:
        for installed_pair in _installations:
            if pair[0] in installed_pair:
                raise RuntimeError('Timing installation overlaps an existing pair on desktop')
            if pair[1] in installed_pair:
                raise RuntimeError('Timing installation overlaps an existing pair on validate')

    discover = _unwrap(desktop.processes)
    call_engine = _unwrap(validate.engine_call)
    totals = {'discovery': {'calls': 0, 'seconds': 0.0}, 'tom': {'calls': 0, 'seconds': 0.0}}
    processes = measured(discover, 'discovery', totals)

    def is_tmdl_validate(args, kwargs):
        verb = args[0] if args else kwargs.get('verb')
        return verb == 'tmdl-validate'

    engine_call = measured(call_engine, 'tom', totals, is_tmdl_validate)

    def report():
        print('PBZ_TIMING ' + json.dumps(totals), flush=True)

    _owned_wrappers[id(processes)] = (processes, discover)
    _owned_wrappers[id(engine_call)] = (engine_call, call_engine)
    desktop.processes = processes
    validate.engine_call = engine_call
    if previous is not None:
        atexit.unregister(previous.callback)
    atexit.register(report)
    _installations[pair] = _Installation(
        desktop, validate, totals, processes, engine_call, discover, call_engine, report
    )
    return totals
