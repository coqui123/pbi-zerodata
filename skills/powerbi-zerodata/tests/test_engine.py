#!/usr/bin/env python3
"""End-to-end tests for pbz-engine against the synthetic Canary fixture (stdlib + jsonschema, no pytest).

Run from anywhere:
    python tests\\test_engine.py            # opens the fixture in Power BI Desktop if it is not open
    python tests\\test_engine.py --offline  # only the verbs that need no Desktop
    python tests\\test_engine.py --close    # close the fixture's Desktop window at the end
    python tests\\test_engine.py --keep     # keep the temporary private_dir for inspection

Safety: the only Desktop instance ever queried is the one whose command line or bridge status shows
tests\\fixture\\Canary.pbip AND whose TMSCHEMA table names equal the fixture's. Nothing here prints values:
failures print the check name and a canary-redacted response. All canary literals live in
tests\\fixture\\CANARIES.md; this file contains none.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac as hmac_mod
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest
import zlib
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import jsonschema

S = Path(__file__).resolve().parent.parent
FIXTURE = S / "tests" / "fixture"
PBIP = FIXTURE / "Canary.pbip"
MODEL_DEF = FIXTURE / "Canary.SemanticModel" / "definition"
EXE = S / "engine" / "bin" / "pbz-engine.exe"
BRIDGE = S / "tools" / "node_modules" / ".bin" / "powerbi-desktop.cmd"
SCHEMA = json.loads((S / "engine" / "contract.schema.json").read_text("utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
FIXTURE_TABLES = {"Person", "Project", "Hours", "DimDate", "ExceptionType", "Notes"}
BLANK = "∅blank"

# --------------------------------------------------------------------------- canaries


from canary_scan import CAN, scan, scan_patterns

def pick(block: str, pattern: str) -> list[str]:
    rx = re.compile(pattern)
    return sorted(s for s in CAN[block] if rx.search(s))


def req_canary(tag: str) -> str:
    found = pick("canary-request-strings", re.escape(tag))
    assert found, tag
    return found[0]


PERSONS = pick("canary-strings", r"^[A-Z]+-PERSON-\w+$")
INT_CANARIES = sorted(int(n) for n in CAN["canary-numbers"] if re.fullmatch(r"\d{6}", n))
DERIVED = CAN["canary-derived-numbers"]




OUT_PATTERNS = scan_patterns(for_files=False)
FILE_PATTERNS = scan_patterns(for_files=True)


def redact(text: str) -> str:
    for p in OUT_PATTERNS:
        text = p.sub("<<REDACTED>>", text)
    return text


def canary_hits(text: str, patterns: list[re.Pattern]) -> int:
    return sum(1 for p in patterns if p.search(text))


# --------------------------------------------------------------------------- results

RESULTS: list[tuple[str, bool]] = []


def expect(name: str, cond: bool, detail=None) -> bool:
    ok = bool(cond)
    RESULTS.append((name, ok))
    line = ("PASS " if ok else "FAIL ") + name
    if not ok and detail is not None:
        try:
            line += " :: " + redact(json.dumps(detail, ensure_ascii=False, default=str))[:700]
        except Exception:
            line += " :: (detail not printable)"
    print(line, flush=True)
    return ok


# --------------------------------------------------------------------------- engine calls

OUTPUTS: list[tuple[str, bytes, bytes]] = []


def engine(verb: str, req: dict | None, label: str, raw: bytes | None = None, timeout: int = 300) -> dict | None:
    payload = raw if raw is not None else json.dumps(req, ensure_ascii=False).encode("utf-8")
    try:
        p = subprocess.run([str(EXE), verb], input=payload, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        out, err = exc.stdout or b"", exc.stderr or b""
        OUTPUTS.append((label, out, err))
        expect(f"[{label}] envelope: exit 0, no stderr, schema-valid", False,
               {"transport": "timeout", "timeout_s": timeout,
                "stdout_bytes": len(out), "stderr_bytes": len(err)})
        return None
    except OSError as exc:
        OUTPUTS.append((label, b"", b""))
        expect(f"[{label}] envelope: exit 0, no stderr, schema-valid", False,
               {"transport": "launch", "error": type(exc).__name__})
        return None
    OUTPUTS.append((label, p.stdout, p.stderr))
    resp = None
    try:
        resp = json.loads(p.stdout.decode("utf-8"))
    except Exception:
        pass
    schema_errors = [] if resp is None else [e.message[:120] for e in VALIDATOR.iter_errors(resp)][:3]
    expect(f"[{label}] envelope: exit 0, no stderr, schema-valid",
           p.returncode == 0 and p.stderr == b"" and resp is not None and not schema_errors,
           {"exit": p.returncode, "stderr_bytes": len(p.stderr), "schema": schema_errors, "resp": resp})
    return resp


def by_id(items: list[dict] | None) -> dict[str, dict]:
    return {i.get("id"): i for i in (items or [])}


def check_lookup(items: list[dict] | None, submitted_ids: list[str]) -> tuple[dict[str, dict], list[str]]:
    return by_id(items), _id_problems(items, submitted_ids)


def _id_problems(items: list[dict] | None, submitted_ids: list[str]) -> list[str]:
    result_ids = [item.get("id") for item in (items or [])]
    counts = {}
    problems = []
    for check_id in result_ids:
        counts[check_id] = counts.get(check_id, 0) + 1
        if counts[check_id] == 2:
            problems.append(f"duplicate result: {check_id}")
    problems.extend(f"missing result: {check_id}" for check_id in submitted_ids if check_id not in counts)
    submitted = set(submitted_ids)
    problems.extend(f"unexpected result: {check_id}" for check_id in result_ids if check_id not in submitted)
    return problems


def _grouping_problems(gq: dict) -> list[str]:
    if (gq.get("mismatch") == "FEW" and gq.get("groups")
            and all(set(x) == {"'Project'[Status]"} for x in gq.get("groups", []))
            and not any("reveal" in v for x in gq.get("groups", []) for v in x.values())):
        return []
    return ["invalid quoted grouping"]


def _strict_problems(c: dict[str, dict]) -> list[str]:
    if ("eq-status" in c and c["eq-status"].get("status") == "FAIL"
            and "mismatch" not in c["eq-status"] and "groups" not in c["eq-status"]
            and c.get("uq-email", {}).get("status") == "FAIL" and "offenders_bucket" not in c.get("uq-email", {})):
        return []
    return ["invalid strict check results"]


# --------------------------------------------------------------------------- DPAPI + HMAC (Python side reference)


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_libraries():
    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(DATA_BLOB),
                                            ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(DATA_BLOB)]
    _crypt32.CryptUnprotectData.restype = wt.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    return _crypt32, _kernel32


CRYPTPROTECT_UI_FORBIDDEN = 0x1


def dpapi_unprotect(blob: bytes) -> bytes:
    _crypt32, _kernel32 = _dpapi_libraries()
    buf = ctypes.create_string_buffer(blob, len(blob))
    inp = DATA_BLOB(len(blob), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = DATA_BLOB()
    if not _crypt32.CryptUnprotectData(ctypes.byref(inp), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), "CryptUnprotectData failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


# .NET char.IsWhiteSpace set (String.Trim): Python's str.strip() also strips U+001C..U+001F, .NET does not.
DOTNET_WS = "\t\n\v\f\r \x85\xa0 " + "".join(chr(c) for c in range(0x2000, 0x200B)) + "    　"


def norm_text(s: str) -> str:
    s = unicodedata.normalize("NFC", s).strip(DOTNET_WS)
    # .NET ToLowerInvariant uses simple (1:1) case mapping
    return "".join("i" if ch == "İ" else (ch.lower() if len(ch.lower()) == 1 else ch) for ch in s)


def dotnet_r(x: float) -> str:
    """double.ToString("R", InvariantCulture) on .NET 10: shortest round-trip digits, 'G' layout with
    nMaxDigits 17, i.e. scientific only when the value is >= 1e17 or < 1e-4 (checked against the runtime)."""
    if x != x:
        return "NaN"
    if x in (float("inf"), float("-inf")):
        return "Infinity" if x > 0 else "-Infinity"
    if x == 0:
        return "-0" if str(x).startswith("-") else "0"
    sign, digits, exp = Decimal(repr(x)).as_tuple()
    ds = "".join(map(str, digits)).lstrip("0")
    e = int(exp)
    while len(ds) > 1 and ds.endswith("0"):
        ds = ds[:-1]
        e += 1
    scale = len(ds) + e  # decimal point position relative to the first significant digit
    neg = "-" if sign else ""
    if scale > 17 or scale < -3:
        mant = ds[0] + ("." + ds[1:] if len(ds) > 1 else "")
        k = scale - 1
        return f"{neg}{mant}E{'+' if k >= 0 else '-'}{abs(k):02d}"
    if scale <= 0:
        return f"{neg}0.{'0' * (-scale)}{ds}"
    if scale >= len(ds):
        return f"{neg}{ds}{'0' * (scale - len(ds))}"
    return f"{neg}{ds[:scale]}.{ds[scale:]}"


def norm_number(v: float) -> str:
    r = float(f"{v:.12g}")
    if r == 0:
        r = 0.0
    return dotnet_r(r)


def norm_value(v) -> str:
    if v is None:
        return BLANK
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return norm_number(float(v))
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%dT%H:%M:%S")
    return norm_text(str(v))


def hmac_hex(key: bytes, v) -> str:
    return hmac_mod.new(key, norm_value(v).encode("utf-8"), hashlib.sha256).hexdigest()


def _index_hmac_problems(cols: dict, key: bytes, known: dict) -> list:
    problems = []
    name_entry = cols.get("Person[Name]")
    if name_entry is None:
        problems.append("missing Person[Name] column")
    else:
        if name_entry.get("class") != "category":
            problems.append(
                f"pin: Person[Name] class is {name_entry.get('class')!r}, "
                "expected 'category'")
        elif "hmacs" in name_entry:
            problems.append("pin: category Person[Name] carries hmacs")
    for col, entry in cols.items():
        if entry.get("class") == "high" and not entry.get("hmacs"):
            problems.append(f"empty-hmacs: high column {col} has no hmacs")
    for col, values in known.items():
        entry = cols.get(col)
        if entry is None:
            if col != "Person[Name]":
                problems.append(f"missing mapped column {col}")
            continue
        if entry.get("class") != "high":
            continue
        expected = {hmac_hex(key, value) for value in values}
        actual = set(entry.get("hmacs", []))
        if len(actual) != len(expected):
            problems.append(
                f"cardinality: {col} holds {len(actual)} HMACs, "
                f"expected exactly {len(expected)}")
        if not expected.issubset(actual):
            problems.append(f"membership: {col} is missing known-value HMACs")
    return problems


class IndexHmacAssertionTests(unittest.TestCase):
    """T04-6: high-cardinality HMAC assertions must execute offline."""

    KEY = b"k" * 32
    EMAIL = "person@example.com"

    def _cols(self, email_hmacs):
        return {
            "Person[Name]": {"class": "category", "type": "string"},
            "Person[Email]": {"class": "high", "type": "string",
                              "hmacs": email_hmacs},
        }

    def test_high_email_missing_known_hmac_rejected(self):
        known = {"Person[Name]": PERSONS, "Person[Email]": [self.EMAIL]}
        valid = self._cols([hmac_hex(self.KEY, self.EMAIL)])
        self.assertEqual(_index_hmac_problems(valid, self.KEY, known), [])
        missing = self._cols([])
        problems = _index_hmac_problems(missing, self.KEY, known)
        self.assertTrue(problems,
                        "high Person[Email] without known HMAC was accepted")
        wrong = self._cols([hmac_hex(self.KEY, "other@example.com")])
        self.assertTrue(_index_hmac_problems(wrong, self.KEY, known))

    def test_person_name_pin_and_cardinality(self):
        known = {"Person[Name]": PERSONS}
        four = [hmac_hex(self.KEY, person) for person in PERSONS]
        cols = {"Person[Name]": {"class": "high", "type": "string", "hmacs": four}}
        problems = _index_hmac_problems(cols, self.KEY, known)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("pin", problems[0])
        five = {"Person[Name]": {"class": "high", "type": "string",
                                 "hmacs": four + [hmac_hex(self.KEY, "extra")]}}
        problems = _index_hmac_problems(five, self.KEY, known)
        self.assertTrue(any("cardinality" in p for p in problems), problems)
        three = {"Person[Name]": {"class": "high", "type": "string",
                                  "hmacs": four[:3]}}
        problems = _index_hmac_problems(three, self.KEY, known)
        self.assertTrue(any("membership" in p for p in problems), problems)

    def test_category_hmacs_and_missing_mapped_column(self):
        known = {"Person[Name]": PERSONS, "Person[Email]": [self.EMAIL]}
        cols = {"Person[Name]": {"class": "category", "type": "string",
                                 "hmacs": ["x"]}}
        problems = _index_hmac_problems(cols, self.KEY, known)
        self.assertTrue(any("pin" in p for p in problems), problems)
        self.assertTrue(any("missing" in p for p in problems), problems)


def words(value: str) -> list[str]:
    """v1.1 word_hmacs words: whitespace split, non-letters stripped at both ends, >= 3 letters."""
    out = []
    for raw in value.split():
        a, b = 0, len(raw) - 1
        while a <= b and not raw[a].isalpha():
            a += 1
        while b >= a and not raw[b].isalpha():
            b -= 1
        if a > b:
            continue
        w = raw[a:b + 1]
        if sum(ch.isalpha() for ch in w) >= 3:
            out.append(w)
    return out


# --------------------------------------------------------------------------- Desktop discovery (fixture only)


def powershell_json(command: str):
    cmd = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + command
    p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd],
                       capture_output=True, timeout=120)
    out = p.stdout.decode("utf-8", "replace").strip()
    if not out:
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]


def desktop_processes() -> list[dict]:
    return powershell_json(
        "Get-CimInstance Win32_Process -Filter \"Name='PBIDesktop.exe' OR Name='msmdsrv.exe'\" | "
        "Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress")


def bridge_fixture_pids() -> set[int]:
    try:
        p = subprocess.run([str(BRIDGE), "status"], capture_output=True, timeout=120)
        data = json.loads(p.stdout.decode("utf-8", "replace"))
    except Exception:
        return set()
    target = os.path.normcase(str(PBIP))
    return {int(i["pid"]) for i in data.get("instances", [])
            if i.get("currentFilePath") and os.path.normcase(i["currentFilePath"]) == target}


def find_fixture_instance() -> tuple[int, int] | None:
    """(PBIDesktop pid, msmdsrv port) for the Desktop that has the fixture open, else None."""
    procs = desktop_processes()
    target = os.path.normcase(str(PBIP))
    pids = {int(p["ProcessId"]) for p in procs
            if (p.get("Name") or "").lower() == "pbidesktop.exe" and target in os.path.normcase(p.get("CommandLine") or "")}
    pids |= bridge_fixture_pids()
    for pid in sorted(pids):
        for m in procs:
            if (m.get("Name") or "").lower() != "msmdsrv.exe" or int(m.get("ParentProcessId") or 0) != pid:
                continue
            mm = re.search(r'-s\s+"([^"]+)"', m.get("CommandLine") or "")
            if not mm:
                continue
            port_file = Path(mm.group(1)) / "msmdsrv.port.txt"
            if not port_file.is_file():
                continue
            raw = port_file.read_bytes()
            text = raw.decode("utf-16-le") if b"\x00" in raw else raw.decode("ascii", "replace")
            digits = re.sub(r"\D", "", text)
            if digits:
                return pid, int(digits)
    return None


def close_desktop(pid: int, wait_s: int = 90) -> str:
    """Graceful close of the fixture instance only: Process.CloseMainWindow, then wait. No UI automation:
    if Desktop shows a save prompt, the person at the machine answers it (the fixture is synthetic)."""
    script = ("$p = Get-Process -Id %d -ErrorAction SilentlyContinue; if (-not $p) { 'gone'; exit 0 }; "
              "[void]$p.CloseMainWindow(); if ($p.WaitForExit(%d)) { 'closed' } else { 'still open (prompt?)' }") % (int(pid), wait_s * 1000)
    p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, timeout=wait_s + 60)
    lines = p.stdout.decode("utf-8", "replace").strip().splitlines()
    return lines[-1] if lines else "unknown"

# --------------------------------------------------------------------------- tests


class Env:
    pd: Path
    port: int = 0
    pid: int = 0
    opened_here: bool = False
    log_ids: dict[str, str] = {}

    def req(self, **kw) -> dict:
        d = {"private_dir": str(self.pd)}
        if self.port:
            d["port"] = self.port
        d.update(kw)
        return d


def _tree_manifest(root: Path) -> dict[str, str]:
    """Fingerprint every file in a source tree, including existing build outputs."""
    manifest = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        digest = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
        manifest[path.relative_to(root).as_posix()] = digest.hexdigest()
    return manifest


def _manifest_changes(before: dict[str, str], after: dict[str, str]) -> list[str]:
    changes = []
    for path in sorted(before.keys() | after.keys()):
        if path not in before:
            changes.append(f"added: {path}")
        elif path not in after:
            changes.append(f"removed: {path}")
        elif before[path] != after[path]:
            changes.append(f"content-changed: {path}")
    return sorted(changes)


def _expect_sources_unchanged(label: str, source_manifests: dict,
                              after_failure: bool = False) -> bool:
    """Record one source-integrity result, checking every root even if one
    cannot be re-read. An after-failure record is a point-in-time snapshot:
    a timed-out build's descendants may still write after it is taken."""
    changes: dict[str, list[str]] = {}
    unreadable: dict[str, str] = {}
    for root, before in source_manifests.items():
        try:
            after = _tree_manifest(root)
        except OSError as exc:
            unreadable[str(root)] = f"{type(exc).__name__}: {exc}"
            continue
        root_changes = _manifest_changes(before, after)
        if root_changes:
            changes[str(root)] = root_changes
    return expect(label, not changes and not unreadable,
                  {"paths": changes, "unreadable": unreadable,
                   "after_failure": after_failure})


@contextlib.contextmanager
def _scan_before_cleanup(env: Env, cleanup):
    """Run the canary scan exactly once after the body, before cleanup, on
    success or failure. Exception precedence is body, then scan, then
    cleanup; secondary failures are recorded with expect (which prints
    immediately) and never replace the primary."""
    primary: BaseException | None = None
    try:
        yield
    except BaseException as exc:
        primary = exc
    try:
        scan_all(env)
    except BaseException as exc:
        if primary is None:
            primary = exc
        else:
            try:
                expect("canary scan: secondary failure", False,
                       {"reason": f"{type(exc).__name__}: {exc}"})
            except BaseException:
                pass  # reporting must not bypass cleanup or mask the primary
    try:
        cleanup()
    except BaseException as exc:
        if primary is None:
            primary = exc
        else:
            try:
                expect("cleanup: secondary failure", False,
                       {"reason": f"{type(exc).__name__}: {exc}"})
            except BaseException:
                pass  # reporting must not mask the primary
    if primary is not None:
        raise primary


def test_grouped_streaming(tmp: Path) -> None:
    """Offline .NET acceptance: execute the production aggregators with a lazy row source.

    Requires the Windows .NET SDK; no Desktop connection or pre-materialized fixture rows.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "grouped-streaming"
    helper.mkdir()
    artifacts = tmp / "grouped-streaming-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "Grouped.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using System.Text.Json.Nodes;
using PbzEngine;
using System.Reflection;
static string Normalize(string query) => (string)typeof(Perf).GetMethod("NormalizeQuery", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, new object[] { query })!;
static void Assert(bool ok, string label) { if (!ok) throw new Exception(label); }
static JsonObject Result(Checks.EqualAggregate a) { var r = new JsonObject(); a.Write(r); return r; }
static IEnumerable<object?[]> Rows(int count, int bad) {
    // All failures arrive after the passing prefix, smallest serialized keys last.
    for (int i = 0; i < count; i++)
        yield return new object?[] { "g" + (count - i - 1).ToString("D8"), 1, i >= count - bad ? 0 : 1 };
}
// Exercise the production normalizer, including literal and comment extents.
foreach (var pair in new[] {
    ("EVALUATE {1+2}", "EVALUATE {1 + 2}", true),
    ("EVALUATE {1=1||2=3}", "EVALUATE {1=1 || 2=3}", true),
    ("EVALUATE {1 -- note\n+2}", "EVALUATE {1 -- note +2}", false),
    ("EVALUATE {1 // note\n+2}", "EVALUATE {1 // note +2}", false),
    ("EVALUATE {1 /* note */+2}", "EVALUATE {1 /* note */ + 2}", true),
    ("EVALUATE {1 /* note +2 */}", "EVALUATE {1 /* note */+2}", false),
    ("EVALUATE {\"a b\"}", "EVALUATE {\"ab\"}", false),
    ("EVALUATE {'a b'[x]}", "EVALUATE {'ab'[x]}", false)
}) Assert((Normalize(pair.Item1) == Normalize(pair.Item2)) == pair.Item3, "query normalization: " + pair.Item1);
// PKG-T2-32 A-perf-2: exact NormalizeQuery outputs pinned against pbz/perf.py port.
foreach (var pair in new[] {
    ("EVALUATE {1+2}", "EVALUATE\u001f{\u001f1\u001f+\u001f2\u001f}"),
    ("-- note\rEVALUATE {1}", "-- note\u001fEVALUATE\u001f{\u001f1\u001f}"),
    ("a--b", "a\u001f--b"), ("a-b", "a\u001f-\u001fb"), ("a/b", "a\u001f/\u001fb"),
    ("a//b\nc", "a\u001f//b\u001fc"), ("a/*x*/b", "a\u001f/*x*/\u001fb"),
    ("a/*x", "a\u001f/*x"), ("EVALUATE \"a \"\"b\" c", "EVALUATE\u001f\"a \"\"b\"\u001fc"),
    ("'a''b'[x]]y", "'a''b'\u001f[x]]y"),
    ("-- note\r\nEVALUATE {1}", "-- note\u001fEVALUATE\u001f{\u001f1\u001f}"),
    ("/* a\u2028 b */x", "/* a b */\u001fx"), ("/* a\u00a0 b */x", "/* a b */\u001fx"),
    ("EVALUATE\u00a0{1}", "EVALUATE\u001f{\u001f1\u001f}"),
    ("EVALUATE\u2028{1}", "EVALUATE\u001f{\u001f1\u001f}"),
    ("a\u001fb", "a\u001fb"), ("\"//not comment\"", "\"//not comment\""),
    ("x--\u2029y\nz", "x\u001f-- y\u001fz")
}) Assert(Normalize(pair.Item1) == pair.Item2, "query normalization exact: " + pair.Item1);
// PKG-T1-03: numeric comparison semantics (E02-1, E02-4, E02-5). Collecting checks: one
// hosted run reports every failing label before the single Assert at the end of the block.
var t103Failures = new List<string>();
void T103(bool ok, string label) { if (!ok) t103Failures.Add(label); }
// E02-1: unequal infinities are rejected before relative-tolerance arithmetic.
T103(!Checks.ValuesEqual(1.0, double.PositiveInfinity, 0.5), "E02-1: finite vs +Infinity tol 0.5 inequality");
T103(!Checks.ValuesEqual(double.PositiveInfinity, 1.0, 0.5), "E02-1: +Infinity vs finite tol 0.5 inequality");
T103(!Checks.ValuesEqual(double.PositiveInfinity, double.NegativeInfinity, 0.5), "E02-1: +Infinity vs -Infinity tol 0.5 inequality");
T103(!Checks.ValuesEqual(double.NegativeInfinity, double.PositiveInfinity, 0.5), "E02-1: -Infinity vs +Infinity tol 0.5 inequality");
T103(Checks.ValuesEqual(double.PositiveInfinity, double.PositiveInfinity, 0.5), "E02-1: +Infinity identity tol 0.5");
T103(Checks.ValuesEqual(double.NegativeInfinity, double.NegativeInfinity, 0.5), "E02-1: -Infinity identity tol 0.5");
T103(Checks.ValuesEqual(double.PositiveInfinity, double.PositiveInfinity, 0.0), "E02-1: +Infinity identity tol 0");
T103(Checks.ValuesEqual(double.NegativeInfinity, double.NegativeInfinity, 0.0), "E02-1: -Infinity identity tol 0");
T103(!Checks.ValuesEqual(double.NaN, double.NaN, 0.5), "E02-1: NaN vs NaN tol 0.5 inequality");
T103(!Checks.ValuesEqual(double.NaN, 1.0, 0.5), "E02-1: NaN vs finite tol 0.5 inequality");
// E02-4: zero-tolerance decimal-versus-floating comparison is genuinely exact.
T103(!Checks.ValuesEqual(9007199254740993m, 9007199254740992.0, 0.0), "E02-4: decimal vs double 2^53 inequality");
T103(!Checks.ValuesEqual(9007199254740992.0, 9007199254740993m, 0.0), "E02-4: double vs decimal 2^53 inequality");
T103(Checks.ValuesEqual(9007199254740992m, 9007199254740992.0, 0.0), "E02-4: decimal vs double 2^53 exact identity");
T103(Checks.ValuesEqual(9007199254740992.0, 9007199254740992m, 0.0), "E02-4: double vs decimal 2^53 exact identity");
T103(Checks.ValuesEqual(1.5m, 1.5, 0.0), "E02-4: 1.5m vs 1.5 identity");
T103(Checks.ValuesEqual(0.5m, 0.5, 0.0), "E02-4: 0.5m vs 0.5 identity");
T103(!Checks.ValuesEqual(0.1m, 0.1, 0.0), "E02-4: 0.1m vs 0.1 double inequality");
T103(!Checks.ValuesEqual(0.10000000149011612m, 0.1f, 0.0), "E02-4: decimal vs float 0.1 inequality");
T103(!Checks.ValuesEqual(0.1f, 0.10000000149011612m, 0.0), "E02-4: float vs decimal 0.1 inequality");
T103(Checks.ValuesEqual(1.5m, 1.5f, 0.0), "E02-4: 1.5m vs 1.5f identity");
T103(Checks.ValuesEqual(0.5m, 0.5f, 0.0), "E02-4: 0.5m vs 0.5f identity");
// Exact-branch boundaries: subnormals and signed zero against decimal zero.
T103(!Checks.ValuesEqual(double.Epsilon, 0m, 0.0), "E02-4: subnormal vs decimal zero inequality");
T103(!Checks.ValuesEqual(0m, double.Epsilon, 0.0), "E02-4: decimal zero vs subnormal inequality");
T103(!Checks.ValuesEqual(-double.Epsilon, 0m, 0.0), "E02-4: negative subnormal vs decimal zero inequality");
T103(!Checks.ValuesEqual(0m, -double.Epsilon, 0.0), "E02-4: decimal zero vs negative subnormal inequality");
T103(Checks.ValuesEqual(0m, 0.0, 0.0), "E02-4: decimal zero vs +0.0 identity");
T103(Checks.ValuesEqual(0m, -0.0, 0.0), "E02-4: decimal zero vs -0.0 identity");
T103(Checks.ValuesEqual(0.0, 0m, 0.0), "E02-4: +0.0 vs decimal zero identity");
T103(Checks.ValuesEqual(-0.0, 0m, 0.0), "E02-4: -0.0 vs decimal zero identity");
// E02-5: optional abs_tol, probed by reflection so this commit compiles on the base and
// fails by assertion: the four-argument ValuesEqual overload, the AbsTol reader, the
// EqualAggregate four-argument constructor, the AdditiveAggregate.Write four-argument
// overload.
var ve4 = typeof(Checks).GetMethod("ValuesEqual", new[] { typeof(object), typeof(object), typeof(double), typeof(double) });
bool? VE4(object? a, object? b, double tol, double absTol) =>
    ve4 == null ? null : (bool)ve4.Invoke(null, new object?[] { a, b, tol, absTol })!;
T103(VE4(0.0, 1e-12, 0.0, 1e-9) == true, "E02-5: 0 vs 1e-12 at abs_tol 1e-9 equality");
T103(VE4(0.0, 1e-6, 0.0, 1e-9) == false, "E02-5: 0 vs 1e-6 at abs_tol 1e-9 inequality");
T103(VE4(9007199254740993m, 9007199254740992.0, 0.0, 0.5) == false, "E02-5: decimal vs double 2^53 at abs_tol 0.5 inequality");
T103(VE4(9007199254740992.0, 9007199254740993m, 0.0, 0.5) == false, "E02-5: double vs decimal 2^53 at abs_tol 0.5 inequality");
T103(VE4(9007199254740993m, 9007199254740992.0, 0.0, 1.0) == true, "E02-5: decimal vs double 2^53 at abs_tol 1.0 equality");
T103(VE4(9007199254740993L, 9007199254740992L, 0.0, 0.5) == false, "E02-5: int64 pair at abs_tol 0.5 inequality");
T103(VE4(double.PositiveInfinity, 1.0, 0.0, 1e308) == false, "E02-5: +Infinity vs finite at abs_tol 1e308 inequality");
T103(VE4(double.PositiveInfinity, double.PositiveInfinity, 0.0, 0.5) == true, "E02-5: +Infinity identity at abs_tol 0.5");
T103(Checks.ValuesEqual(9007199254740993m, 9007199254740992.0, 1e-18), "E02-5: 2^53 pair tol 1e-18 without abs_tol equality");
T103(VE4(9007199254740993m, 9007199254740992.0, 1e-18, 0.5) == false, "E02-5: 2^53 pair tol 1e-18 at abs_tol 0.5 inequality (exact path disclosure)");
// Absent-versus-zero equivalence: the three-argument outcome equals the absTol 0 outcome.
T103(Checks.ValuesEqual(1.0, double.PositiveInfinity, 0.5) == VE4(1.0, double.PositiveInfinity, 0.5, 0.0), "E02-5: absent vs zero equivalence, E02-1 pair");
T103(Checks.ValuesEqual(9007199254740993m, 9007199254740992.0, 0.0) == VE4(9007199254740993m, 9007199254740992.0, 0.0, 0.0), "E02-5: absent vs zero equivalence, E02-4 pair");
T103(Checks.ValuesEqual(100.0, 100.01, 0.01) == VE4(100.0, 100.01, 0.01, 0.0), "E02-5: absent vs zero equivalence, control pair");
var absTolReader = typeof(Checks).GetMethod("AbsTol", BindingFlags.NonPublic | BindingFlags.Static);
double? ReadAbsTol(JsonObject chk)
{
    if (absTolReader == null) return null;
    try { return (double)absTolReader.Invoke(null, new object?[] { chk })!; }
    catch (TargetInvocationException) { return null; }
}
bool AbsTolRejects(JsonObject chk)
{
    if (absTolReader == null) return false;
    try { absTolReader.Invoke(null, new object?[] { chk }); return false; }
    catch (TargetInvocationException ex) { return ex.InnerException is BadRequestException; }
}
T103(ReadAbsTol(new JsonObject()) == 0.0, "E02-5: AbsTol reader absent field returns 0");
T103(ReadAbsTol(new JsonObject { ["abs_tol"] = 0.25 }) == 0.25, "E02-5: AbsTol reader returns supplied value");
T103(AbsTolRejects(new JsonObject { ["abs_tol"] = -1.0 }), "E02-5: AbsTol reader rejects negative");
T103(AbsTolRejects(new JsonObject { ["abs_tol"] = double.NaN }), "E02-5: AbsTol reader rejects NaN");
T103(AbsTolRejects(new JsonObject { ["abs_tol"] = double.PositiveInfinity }), "E02-5: AbsTol reader rejects +Infinity");
var eqCtor = typeof(Checks.EqualAggregate).GetConstructor(new[] { typeof(int), typeof(double), typeof(Func<object?[], JsonObject>), typeof(double) });
T103(eqCtor != null, "E02-5: EqualAggregate four-argument constructor exists");
if (eqCtor != null)
{
    var grouped = (Checks.EqualAggregate)eqCtor.Invoke(new object?[] { 1, 0.0, null, 1e-9 });
    grouped.Accept(new object?[] { "g", 0.0, 1e-12 });
    T103((string?)Result(grouped)["status"] == "PASS", "E02-5: EqualAggregate grouped 0 vs 1e-12 at abs_tol 1e-9 PASS");
}
var write4 = typeof(Checks.AdditiveAggregate).GetMethod("Write", new[] { typeof(JsonObject), typeof(object), typeof(double), typeof(double) });
T103(write4 != null, "E02-5: AdditiveAggregate.Write four-argument overload exists");
if (write4 != null)
{
    var additive = new Checks.AdditiveAggregate(0);
    additive.Accept(new object?[] { 1e-12 });
    var nearResult = new JsonObject();
    write4.Invoke(additive, new object?[] { nearResult, (object?)0.0, 0.0, 1e-9 });
    T103((string?)nearResult["status"] == "PASS", "E02-5: AdditiveAggregate total 0 vs sum 1e-12 at abs_tol 1e-9 PASS");
    var big = new Checks.AdditiveAggregate(0);
    big.Accept(new object?[] { 9007199254740992.0 });
    var failResult = new JsonObject();
    write4.Invoke(big, new object?[] { failResult, (object?)9007199254740993m, 0.0, 0.5 });
    T103((string?)failResult["status"] == "FAIL", "E02-5: AdditiveAggregate total 2^53+1 vs sum 2^53 at abs_tol 0.5 FAIL");
    var passResult = new JsonObject();
    write4.Invoke(big, new object?[] { passResult, (object?)9007199254740993m, 0.0, 1.0 });
    T103((string?)passResult["status"] == "PASS", "E02-5: AdditiveAggregate total 2^53+1 vs sum 2^53 at abs_tol 1.0 PASS");
}
// Class level (outcome 4): the shared failure class in forms not identical to any single
// finding's reproduction.
T103(!Checks.ValuesEqual(2.5, double.NegativeInfinity, 0.75), "class: 2.5 vs -Infinity tol 0.75 inequality");
T103(!Checks.ValuesEqual(0.1m, 0.1, 0.0), "class: 0.1m vs 0.1 double inequality");
Assert(t103Failures.Count == 0, "PKG-T1-03 failures: " + string.Join("; ", t103Failures));
// PKG-T1-24: RLS filter handling (E02-2, E02-6). Collecting checks: one hosted run
// reports every failing label before the single Assert at the end of the block.
// Everything new is probed by reflection so this block compiles on the base and
// fails by assertion: the five-argument Checks.Rls overload and the
// Checks.RlsNeedsBaseline predicate do not exist on the base.
var t124Failures = new List<string>();
void T124(bool ok, string label) { if (!ok) t124Failures.Add(label); }
var rls5 = typeof(Checks).GetMethod("Rls", BindingFlags.NonPublic | BindingFlags.Static, null,
    new[] { typeof(JsonObject), typeof(List<string>), typeof(JsonObject), typeof(Conn), typeof(Ctx) }, null);
var rls4 = typeof(Checks).GetMethod("Rls", BindingFlags.NonPublic | BindingFlags.Static, null,
    new[] { typeof(JsonObject), typeof(JsonObject), typeof(Conn), typeof(Ctx) }, null);
T124(rls5 != null, "E02-2: five-argument Checks.Rls overload exists");
// Classifies one Rls invocation run with a null connection. Filtered
// invocations require the five-argument method; unfiltered invocations use it
// when present and otherwise fall back to the base four-argument method. A
// production run that passes validation and the where guard reaches the null
// connection and fails with NullReferenceException (NULL_CONNECTION); probe
// infrastructure failures are classified separately and never count as passes.
string RlsOutcome(JsonObject chk, List<string> where)
{
    MethodInfo? method;
    object?[] args;
    if (where.Count > 0 || rls5 != null)
    {
        method = rls5;
        args = new object?[] { chk, where, new JsonObject(), null, null };
    }
    else
    {
        method = rls4;
        args = new object?[] { chk, new JsonObject(), null, null };
    }
    if (method == null) return "NOT_RESOLVED";
    try { method.Invoke(null, args); return "RETURNED"; }
    catch (TargetInvocationException ex)
    {
        if (ex.InnerException is BadRequestException) return "BAD_REQUEST";
        if (ex.InnerException is NullReferenceException) return "NULL_CONNECTION";
        return "OTHER";
    }
    catch (Exception) { return "PROBE_ERROR"; }
}
var filtered = new List<string> { "'T'[C] = 1" };
var unfiltered = new List<string>();
JsonObject RlsChk(string expect, bool query) => query
    ? new JsonObject { ["expect"] = expect, ["role"] = "R", ["query"] = "VALUES('T'[C])" }
    : new JsonObject { ["expect"] = expect, ["role"] = "R", ["table"] = "T" };
// E02-2: a filtered rls request is rejected, never silently evaluated unfiltered.
T124(RlsOutcome(RlsChk("EMPTY", false), filtered) == "BAD_REQUEST", "E02-2: EMPTY table target with where is rejected");
T124(RlsOutcome(RlsChk("LESS", true), filtered) == "BAD_REQUEST", "E02-2: LESS query target with where is rejected");
// E02-2 controls: the same requests without a filter pass validation and the
// guard, proven by the invocation reaching the null connection.
T124(RlsOutcome(RlsChk("EMPTY", false), unfiltered) == "NULL_CONNECTION", "E02-2 control: EMPTY table target without where passes the guard");
T124(RlsOutcome(RlsChk("LESS", true), unfiltered) == "NULL_CONNECTION", "E02-2 control: LESS query target without where passes the guard");
// E02-6: the unrestricted baseline count is skipped for EMPTY and NON_EMPTY and
// kept for LESS and EQUAL.
var needsBaselineMethod = typeof(Checks).GetMethod("RlsNeedsBaseline", BindingFlags.NonPublic | BindingFlags.Static);
bool? NeedsBaseline(string expect) =>
    needsBaselineMethod == null ? null : (bool)needsBaselineMethod.Invoke(null, new object?[] { expect })!;
T124(NeedsBaseline("EMPTY") == false, "E02-6: baseline skipped for EMPTY");
T124(NeedsBaseline("NON_EMPTY") == false, "E02-6: baseline skipped for NON_EMPTY");
T124(NeedsBaseline("LESS") == true, "E02-6: baseline kept for LESS");
T124(NeedsBaseline("EQUAL") == true, "E02-6: baseline kept for EQUAL");
// Class level: every expectation in the closed rls vocabulary rejects a
// filtered request, including the OLS branch with its own control flow.
foreach (var expect in new[] { "EMPTY", "NON_EMPTY", "LESS", "EQUAL", "OLS_INACCESSIBLE" })
    T124(RlsOutcome(RlsChk(expect, false), filtered) == "BAD_REQUEST", "class: " + expect + " with where is rejected");
Assert(t124Failures.Count == 0, "PKG-T1-24 failures: " + string.Join("; ", t124Failures));
// PKG-T1-25: additive check precision (E02-3). Collecting checks: one hosted run
// reports every failing label before the single Assert at the end of the block.
// The block drives the production Checks.AdditiveAggregate through its existing
// public API, which exists unchanged on the base, so it compiles on the base
// and fails by assertion.
var t125Failures = new List<string>();
void T125(bool ok, string label) { if (!ok) t125Failures.Add(label); }
string AdditiveStatus(object? total, double tol, double absTol, params object?[] values)
{
    var agg = new Checks.AdditiveAggregate(0);
    foreach (var v in values) agg.Accept(new object?[] { v });
    var result = new JsonObject();
    agg.Write(result, total, tol, absTol);
    return (string?)result["status"] ?? "<none>";
}
// E02-3 reproductions: precision lost in accumulation or in the comparison.
T125(AdditiveStatus(9007199254740992L, 0.0, 0.0, 9007199254740992L, 1L) == "FAIL", "E02-3: total 2^53 vs values 2^53 and 1 at tol 0 FAIL");
T125(AdditiveStatus(1L, 0.0, 0.0, 9007199254740992L, 1L, -9007199254740992L) == "PASS", "E02-3: integral cancellation 2^53, 1, -2^53 vs total 1 at tol 0 PASS");
var tenths = new object?[10];
for (int i = 0; i < tenths.Length; i++) tenths[i] = 0.1m;
T125(AdditiveStatus(1m, 0.0, 0.0, tenths) == "PASS", "E02-3: ten 0.1m vs total 1m at tol 0 PASS");
T125(AdditiveStatus(9007199254740993m, 0.0, 0.5, 9007199254740992L, 1L) == "PASS", "E02-3: total 2^53+1 vs values 2^53 and 1 at abs_tol 0.5 PASS");
T125(AdditiveStatus(9007199254740992m, 0.0, 0.0, 9007199254740992L, 1m) == "FAIL", "E02-3: total 2^53 decimal vs values 2^53 long and 1 decimal at tol 0 FAIL");
T125(AdditiveStatus(9007199254740992L, 1e-18, 0.0, 9007199254740992L, 1L) == "FAIL", "E02-3: total 2^53 vs values 2^53 and 1 at tol 1e-18 FAIL");
T125(AdditiveStatus(9007199254740992.0, 0.0, 0.0, 9007199254740992L, 1L) == "FAIL", "E02-3: total 2^53 double vs values 2^53 and 1 at tol 0 FAIL");
// Preservation controls: pass on the base and after the change.
T125(AdditiveStatus(9007199254740993L, 0.0, 0.0, 9007199254740992L, 1L) == "PASS", "control: total 2^53+1 vs values 2^53 and 1 at tol 0 PASS");
T125(AdditiveStatus(5L, 0.0, 0.0, 2L, 3L) == "PASS", "control: 2 and 3 vs total 5 PASS");
T125(AdditiveStatus(6L, 0.0, 0.0, 2L, 3L) == "FAIL", "control: 2 and 3 vs total 6 FAIL");
T125(AdditiveStatus(0.0, 1e-9, 0.0, 1e16, 1.0, -1e16) == "PASS", "control: floating values keep legacy accumulation, 1e16 1 -1e16 vs total 0 at tol 1e-9 PASS");
T125(AdditiveStatus(1.0, 0.0, 0.0, double.NaN) == "FAIL", "control: NaN value vs total 1 FAIL");
T125(AdditiveStatus(double.PositiveInfinity, 0.0, 0.0, double.PositiveInfinity) == "PASS", "control: +Infinity value vs +Infinity total PASS");
T125(AdditiveStatus(1L, 0.0, 0.0, 1L, double.PositiveInfinity) == "FAIL", "control: 1 and +Infinity vs total 1 FAIL");
T125(AdditiveStatus(null, 0.0, 0.0) == "EMPTY", "control: no values and null total EMPTY");
T125(AdditiveStatus(null, 0.0, 0.0, new object?[] { null }) == "EMPTY", "control: null value and null total EMPTY");
T125(AdditiveStatus(9007199254740993m, 0.0, 0.5, 9007199254740992L) == "FAIL", "control: total 2^53+1 vs single value 2^53 at abs_tol 0.5 FAIL");
T125(AdditiveStatus(9007199254740993m, 0.0, 1.0, 9007199254740992L) == "PASS", "control: total 2^53+1 vs single value 2^53 at abs_tol 1.0 PASS");
T125(AdditiveStatus(0L, 0.0, 0.0, new object?[] { null, null }) == "PASS", "control: null values vs total 0 PASS");
T125(AdditiveStatus(1L, 0.0, 0.0, new object?[] { null, null }) == "FAIL", "control: null values vs total 1 FAIL");
Assert(t125Failures.Count == 0, "PKG-T1-25 failures: " + string.Join("; ", t125Failures));
// PR 4a: exact int64 and tol == 0 assertions on Checks.ValuesEqual
Assert(!Checks.ValuesEqual(9007199254740993L, 9007199254740992L, 0.0), "exact int64 tol=0 inequality");
Assert(Checks.ValuesEqual(9007199254740993L, 9007199254740993L, 0.0), "exact int64 tol=0 identity");
Assert(!Checks.ValuesEqual(long.MaxValue, long.MaxValue - 1, 0.0), "int64 max tol=0 inequality");
Assert(Checks.ValuesEqual(123, 123L, 0.0), "int vs long tol=0 identity");
Assert(!Checks.ValuesEqual(123, 124L, 0.0), "int vs long tol=0 inequality");
Assert(Checks.ValuesEqual(1L, 1.0, 0.0), "int vs float tol=0 identity");
Assert(!Checks.ValuesEqual(1L, 1.5, 0.0), "int vs float tol=0 fractional inequality");
Assert(!Checks.ValuesEqual(9007199254740993L, 9007199254740992.0, 0.0), "int vs float tol=0 precision inequality");
Assert(!Checks.ValuesEqual(9007199254740992.0, 9007199254740993L, 0.0), "float vs int tol=0 precision inequality");
Assert(Checks.ValuesEqual(9007199254740992L, 9007199254740992.0, 0.0), "int vs float tol=0 2^53 exact identity");
Assert(Checks.ValuesEqual(9007199254740992.0, 9007199254740992L, 0.0), "float vs int tol=0 2^53 exact identity");
Assert(!Checks.ValuesEqual(long.MaxValue, 9223372036854775808.0, 0.0), "long.MaxValue vs 2^63 double inequality");
Assert(!Checks.ValuesEqual(9223372036854775808.0, long.MaxValue, 0.0), "2^63 double vs long.MaxValue inequality");
Assert(Checks.ValuesEqual(long.MinValue, -9223372036854775808.0, 0.0), "long.MinValue vs -2^63 double identity");
Assert(Checks.ValuesEqual(-9223372036854775808.0, long.MinValue, 0.0), "-2^63 double vs long.MinValue identity");
Assert(Checks.ValuesEqual(9223372036854775808UL, 9223372036854775808.0, 0.0), "ulong 2^63 vs double identity");
Assert(Checks.ValuesEqual(9223372036854775808.0, 9223372036854775808UL, 0.0), "double vs ulong 2^63 identity");
Assert(!Checks.ValuesEqual(ulong.MaxValue, 18446744073709551616.0, 0.0), "ulong.MaxValue vs 2^64 double inequality");
Assert(!Checks.ValuesEqual(18446744073709551616.0, ulong.MaxValue, 0.0), "2^64 double vs ulong.MaxValue inequality");
Assert(Checks.ValuesEqual(ulong.MaxValue, ulong.MaxValue, 0.0), "ulong.MaxValue identity");
Assert(!Checks.ValuesEqual(ulong.MaxValue, ulong.MaxValue - 1, 0.0), "ulong.MaxValue inequality");
Assert(!Checks.ValuesEqual(double.PositiveInfinity, 1L, 0.0), "infinity vs long inequality");
Assert(!Checks.ValuesEqual(1L, double.PositiveInfinity, 0.0), "long vs infinity inequality");
Assert(!Checks.ValuesEqual(double.NaN, 1L, 0.0), "NaN vs long inequality");
Assert(!Checks.ValuesEqual(1L, double.NaN, 0.0), "long vs NaN inequality");
Assert(Checks.ValuesEqual(123.45m, 123.45m, 0.0), "decimal vs decimal identity");
Assert(!Checks.ValuesEqual(123.45m, 123.46m, 0.0), "decimal vs decimal inequality");
Assert(Checks.ValuesEqual(9007199254740993L, 9007199254740993m, 0.0), "long vs decimal 2^53 identity");
Assert(Checks.ValuesEqual(9007199254740993m, 9007199254740993L, 0.0), "decimal vs long 2^53 identity");
Assert(!Checks.ValuesEqual(9007199254740992L, 9007199254740993m, 0.0), "long vs decimal 2^53 inequality");
Assert(!Checks.ValuesEqual(9007199254740993m, 9007199254740992L, 0.0), "decimal vs long 2^53 inequality");
Assert(!Checks.ValuesEqual(9007199254740994L, 9007199254740993m, 0.0), "long vs decimal 2^53+1 inequality");
Assert(!Checks.ValuesEqual(9007199254740993m, 9007199254740994L, 0.0), "decimal vs long 2^53+1 inequality");
Assert(!Checks.ValuesEqual(9007199254740993m, 9007199254740992m, 0.0), "decimal vs decimal 2^53 inequality");
Assert(Checks.ValuesEqual(9007199254740993m, 9007199254740993m, 0.0), "decimal vs decimal 2^53 identity");
Assert(!Checks.ValuesEqual(9007199254740993m, 9007199254740992.0, 0.0), "decimal vs double exact inequality");
Assert(!Checks.ValuesEqual(9007199254740992.0, 9007199254740993m, 0.0), "double vs decimal exact inequality");
Assert(!Checks.ValuesEqual(1L, 1.000000000000000000001m, 0.0), "long vs decimal fractional inequality");
Assert(!Checks.ValuesEqual(1.000000000000000000001m, 1L, 0.0), "decimal vs long fractional inequality");
Assert(Checks.ValuesEqual(0.0, -0.0, 0.0), "signed zero float identity");
Assert(Checks.ValuesEqual(0L, -0.0, 0.0), "signed zero int vs float identity");
Assert(!Checks.ValuesEqual(double.NaN, double.NaN, 0.0), "NaN vs NaN inequality");
Assert(!Checks.ValuesEqual(double.NaN, 0.0, 0.0), "NaN vs zero inequality");
Assert(Checks.ValuesEqual(9007199254740993L, 9007199254740992L, 1e-9), "tol > 0 preserved for int64");
Assert(Checks.ValuesEqual(100.0, 100.01, 0.01), "tol > 0 preserved for float");
Assert(!Checks.ValuesEqual(100.0, 100.01, 0.00001), "tol > 0 tight tolerance");
// PR 4b: Checks.NoBlankKeysDax wraps blank predicate in KEEPFILTERS
string nbkDax = Checks.NoBlankKeysDax("'Hours'", "Hours[Person] = \"\"", new[] { "Hours[Hours] > 0" });
Assert(nbkDax.Contains("KEEPFILTERS(Hours[Person] = \"\")"), "no_blank_keys wraps blank predicate in KEEPFILTERS with where");
Assert(nbkDax == "EVALUATE ROW(\"n\", CALCULATE(COUNTROWS('Hours'), Hours[Hours] > 0), \"o\", CALCULATE(CALCULATE(COUNTROWS('Hours'), KEEPFILTERS(Hours[Person] = \"\")), Hours[Hours] > 0))", "no_blank_keys exact DAX with where");
string nbkDaxNoWhere = Checks.NoBlankKeysDax("'Hours'", "Hours[Person] = \"\"", Array.Empty<string>());
Assert(nbkDaxNoWhere == "EVALUATE ROW(\"n\", COUNTROWS('Hours'), \"o\", CALCULATE(COUNTROWS('Hours'), KEEPFILTERS(Hours[Person] = \"\")))", "no_blank_keys exact DAX without where");
string nbkIsBlank = Checks.NoBlankKeysDax("'Hours'", "ISBLANK(Hours[ProjectID])", new[] { "Hours[Hours] > 0" });
Assert(nbkIsBlank.Contains("KEEPFILTERS(ISBLANK(Hours[ProjectID]))"), "no_blank_keys wraps ISBLANK in KEEPFILTERS with where");
string nbkSameCol = Checks.NoBlankKeysDax("'Hours'", "Hours[Person] = \"\"", new[] { "Hours[Person] <> \"\"" });
Assert(nbkSameCol == "EVALUATE ROW(\"n\", CALCULATE(COUNTROWS('Hours'), Hours[Person] <> \"\"), \"o\", CALCULATE(CALCULATE(COUNTROWS('Hours'), KEEPFILTERS(Hours[Person] = \"\")), Hours[Person] <> \"\"))", "no_blank_keys exact DAX with same-column where");
Assert(Checks.SignStatus(null, "POS") == "PASS", "omitted sign expect passes");
Assert(Checks.SignStatus(new List<string>(), "POS") == "FAIL", "empty sign expect fails");
Assert(Checks.SignStatus(new List<string> { "NEG" }, "POS") == "FAIL", "unlisted sign expect fails");
Assert(Checks.SignStatus(new List<string> { "POS", "ZERO" }, "POS") == "PASS", "listed sign expect passes");
string directory = Path.Combine(Path.GetTempPath(), "pbz-grouped-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(directory);
try {
    var vault = Vault.Open(directory);
    var table = new TableMeta { Name = "T" };
    var columns = new List<ColumnMeta> { new() { Table = table, Name = "Key", DataType = 2 } };
    var by = new List<string> { "T[Key]" };
    var reveal = new HashSet<string> { "T[Key]" };
    var allow = new HashSet<string> { "T[Key]" };
    int loads = 0;
    var snapshot = new Checks.RequestSnapshot(() => { loads++; return null; });
    Func<object?[], JsonObject> Factory() => Checks.GroupFactory(snapshot, by, columns, reveal, allow, vault);
    Assert(loads == 0, "fresh holder has not loaded");
    var firstFactory = Factory();
    Assert(loads == 1, "first factory build loads snapshot");
    var secondFactory = Factory();
    Assert(loads == 1, "second factory build reuses snapshot");
    firstFactory(new object?[] { "first" });
    secondFactory(new object?[] { "second" });
    Assert(loads == 1, "one production holder load across two factories and group calls");
    snapshot.Invalidate();
    firstFactory(new object?[] { "after invalidation" });
    secondFactory(new object?[] { "after invalidation" });
    Assert(loads == 1, "pre-existing factories leave invalidated holder alone");
    var newFactory = Factory();
    Assert(loads == 2, "new factory build reloads invalidated snapshot");
    newFactory(new object?[] { "new snapshot" });
    Assert(loads == 2, "new factory group call does not reload");
    foreach (var test in new[] { (0, 0, "EMPTY", "NONE"), (23, 0, "PASS", "NONE"),
                                 (23, 1, "FAIL", "ONE"), (23, 4, "FAIL", "FEW"),
                                 (23, 20, "FAIL", "MANY"), (1000000, 20, "FAIL", "MANY") }) {
        var a = new Checks.EqualAggregate(1, 1e-9, Factory());
        foreach (var row in Rows(test.Item1, test.Item2)) a.Accept(row);
        var result = Result(a);
        Assert((string?)result["status"] == test.Item3 && (string?)result["mismatch"] == test.Item4, "expected verdict/bucket");
        Assert(a.RowsConsumed == test.Item1 && a.Failures == test.Item2, "actual consumed and failures");
        Assert(a.RetainedGroups == Math.Min(10, test.Item2) && a.PeakRetainedGroups <= 10, "bounded retained objects");
        if (test.Item2 == 0) Assert(result["groups"] == null, "no groups on pass/empty");
        else {
            var expected = new JsonArray();
            for (int i = 0; i < Math.Min(10, test.Item2); i++)
                expected.Add(new JsonObject { ["T[Key]"] = new JsonObject { ["reveal"] = "g" + i.ToString("D8") } });
            Assert(JsonNode.DeepEquals(result["groups"], expected), "independently expected exact sample");
        }
        Assert(loads == 2, "no further request snapshot loads across checks");
    }
    // Shuffling supplements independently expected results; duplicates must survive sampling.
    var input = Rows(23, 20).ToArray();
    var random = new Random(7);
    for (int iteration = 0; iteration < 4; iteration++) {
        random.Shuffle(input);
        var a = new Checks.EqualAggregate(1, 1e-9, Factory());
        foreach (var row in input) a.Accept(row);
        var expected = new JsonArray();
        for (int i = 0; i < 10; i++) expected.Add(new JsonObject { ["T[Key]"] = new JsonObject { ["reveal"] = "g" + i.ToString("D8") } });
        Assert((string?)Result(a)["status"] == "FAIL" && JsonNode.DeepEquals(Result(a)["groups"], expected), "shuffled exact sample");
    }
    var duplicate = new Checks.EqualAggregate(1, 1e-9, Factory());
    for (int i = 0; i < 15; i++) duplicate.Accept(new object?[] { "same", 1, 0 });
    Assert(((JsonArray)Result(duplicate)["groups"]!).Count == 10, "duplicate groups retained");
    var strict = new Checks.EqualAggregate(1, 1e-9, null);
    foreach (var row in Rows(1000000, 20)) strict.Accept(row);
    Assert(Result(strict).ToJsonString() == "{\"status\":\"FAIL\"}" && strict.RowsConsumed == 1000000 && strict.RetainedGroups == 0, "strict traverses without groups");
    // Permissions are snapshots per column, with exact category membership.
    var index = JsonNode.Parse("{\"columns\":{\"T[Key]\":{\"class\":\"category\"}},\"categories\":{\"T[Key]\":[\"known\"]}}")!.AsObject();
    int categoryLoads = 0;
    var categorySnapshot = new Checks.RequestSnapshot(() => { categoryLoads++; return index; });
    var category = Checks.GroupFactory(categorySnapshot, by, columns, reveal, new(), vault);
    Assert((string?)category(new object?[] { "known" })["T[Key]"]?["reveal"] == "known", "member reveals");
    index["categories"]!["T[Key]"] = new JsonArray("new");
    Assert(category(new object?[] { "new" })["T[Key]"]?["hmac"] != null, "new value hidden, cached permissions");
    var categorySecond = Checks.GroupFactory(categorySnapshot, by, columns, reveal, new(), vault);
    Assert(categorySecond(new object?[] { "new" })["T[Key]"]?["hmac"] != null, "permissions cached across factories");
    Assert(categoryLoads == 1, "one index load across category factories");
    var alias = Checks.GroupFactory(categorySnapshot, new() { "'T'[Key]" }, columns, reveal, new(), vault);
    Assert(alias(new object?[] { "known" })["'T'[Key]"]?["hmac"] != null, "cached column still requires exact reveal spelling");
    Assert(category(new object?[] { null })["T[Key]"]?["blank"]?.GetValue<bool>() == true, "blank group");
    categorySnapshot.Invalidate();
    var reloaded = Checks.GroupFactory(categorySnapshot, by, columns, reveal, new(), vault);
    Assert(categoryLoads == 2 && (string?)reloaded(new object?[] { "new" })["T[Key]"]?["reveal"] == "new",
        "invalidation reloads snapshot and permissions");
    var multiIndex = JsonNode.Parse("{\"columns\":{\"T[Key]\":{\"class\":\"category\"},\"T[Second]\":{\"class\":\"category\"}},\"categories\":{\"T[Key]\":[\"known\"],\"T[Second]\":[\"other\"]}}")!.AsObject();
    var multiSnapshot = new Checks.RequestSnapshot(() => multiIndex);
    var multiBy = new List<string> { "T[Key]", "T[Second]" };
    var multiColumns = new List<ColumnMeta> { columns[0], new() { Table = table, Name = "Second", DataType = 2 } };
    var multiFactory = Checks.GroupFactory(multiSnapshot, multiBy, multiColumns, new(multiBy), new(), vault);
    var multi = new Checks.EqualAggregate(2, 1e-9, multiFactory);
    multi.Accept(new object?[] { "known", "other", 1, 1 });
    multi.Accept(new object?[] { "known", "other", 1, 0 });
    multi.Accept(new object?[] { "known", null, 2, 0 });
    var multiExpected = new JsonArray(
        new JsonObject { ["T[Key]"] = new JsonObject { ["reveal"] = "known" }, ["T[Second]"] = new JsonObject { ["blank"] = true } },
        new JsonObject { ["T[Key]"] = new JsonObject { ["reveal"] = "known" }, ["T[Second]"] = new JsonObject { ["reveal"] = "other" } });
    Assert(multi.RowsConsumed == 3 && multi.Failures == 2 && JsonNode.DeepEquals(Result(multi)["groups"], multiExpected),
        "two grouping columns: exact permissions, offsets and groups");
    // Additive expectations use the actual input order (floating point is order sensitive).
    foreach (var test in new[] { (new double?[] {}, (object?)null, "EMPTY"),
                                 (new double?[] { null, null }, (object?)null, "EMPTY"),
                                 (new double?[] { 2, 3 }, (object?)5, "PASS"),
                                 (new double?[] { 2, 3 }, (object?)6, "FAIL"),
                                 (new double?[] { 1e16, 1, -1e16 }, (object?)0, "PASS"),
                                 (new double?[] { 1e16, -1e16, 1 }, (object?)1, "PASS") }) {
        var a = new Checks.AdditiveAggregate(0);
        foreach (var value in test.Item1) a.Accept(new object?[] { value });
        var result = new JsonObject(); a.Write(result, test.Item2, 1e-9);
        Assert((string?)result["status"] == test.Item3 && a.RowsConsumed == test.Item1.Length, "additive fixed-order expectation");
    }
    Console.WriteLine("grouped streaming acceptance passed");
} finally { Directory.Delete(directory, true); }
''', "utf-8")
    label = "offline grouped streaming: exact verdicts, samples, consumption, retention and index loads"
    # Global settings also apply to implicit restore and referenced projects. The engine
    # sets BaseOutputPath itself, so override it along with the SDK artifacts layout.
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "Grouped.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"grouped streaming build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"grouped streaming acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"grouped streaming build {attempt + 1}: source trees unchanged", source_manifests)


def test_perf_agg_recognition(tmp: Path) -> None:
    """Offline .NET acceptance: Perf.Interpret reads the aggregate-rewrite outcome
    from a parsed field assignment, never from a substring (E06-5).

    Requires the Windows .NET SDK; no Desktop connection. The C# program probes
    the private Interpret by reflection and collects every failing matrix row.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "agg-recognition"
    helper.mkdir()
    artifacts = tmp / "agg-recognition-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "Agg.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using System.Reflection;
using PbzEngine;
static EngineTrace.Hit Hit(string cls, string text) =>
    new EngineTrace.Hit { Class = cls, Subclass = "", Text = text, Session = "s1", Duration = 5, ObjectName = "" };
static string AggOf(params string[] payloads)
{
    var hits = new List<EngineTrace.Hit> { Hit("QueryEnd", "EVALUATE {1}") };
    foreach (var p in payloads) hits.Add(Hit("AggregateTableRewriteQuery", p));
    var m = typeof(Perf).GetMethod("Interpret", BindingFlags.NonPublic | BindingFlags.Static)!;
    var normalize = typeof(Perf).GetMethod("NormalizeQuery", BindingFlags.NonPublic | BindingFlags.Static)!;
    string needle = (string)normalize.Invoke(null, new object[] { "EVALUATE {1}" })!;
    var sample = m.Invoke(null, new object[] { hits, needle })!;
    return (string)sample.GetType().GetField("Agg")!.GetValue(sample)!;
}
var failures = new List<string>();
void Row(string label, string expected, params string[] payloads)
{
    string got;
    try { got = AggOf(payloads); }
    catch (Exception ex) { got = "ERROR " + ex.GetBaseException().GetType().Name; }
    if (got != expected) failures.Add(label + ": expected " + expected + ", got " + got);
}
// E06-5 matrix: the outcome comes from a parsed assignment in field position.
Row("bare true", "HIT", "matchFound: true");
Row("bare false", "MISS", "matchFound: false");
Row("equals form, capitalized name", "HIT", "MatchFound=True");
Row("quoted key true", "HIT", "\"matchFound\": true");
Row("json object true", "HIT", "{\"matchFound\":true}");
Row("quoted key false", "MISS", "\"matchFound\": false");
Row("quoted value true", "HIT", "\"matchFound\": \"true\"");
Row("assignment inside another value", "MISS", "{\"note\":\"matchFound: true\"}");
Row("matchingResult hit", "HIT", "{\"matchingResult\":\"matchFound\"}");
Row("matchingResult miss", "MISS", "{\"matchingResult\":\"attemptFailed\"}");
Row("matchingResult inside another value", "MISS", "{\"note\":\"matchingResult: matchFound\"}");
Row("cross-form conflict in one event", "MISS", "matchFound: false, \"matchingResult\": \"matchFound\"");
Row("trueish is not a literal", "MISS", "matchFound: trueish");
Row("bare word in prose", "MISS", "the matchFound token appeared in this event");
Row("empty text", "MISS", "");
Row("unterminated quote swallows the rest", "MISS", "{\"note\":\"matchFound: true");
Row("escaped tab is not true", "MISS", "{\"matchFound\":\"\\true\"}");
Row("nul-padded unicode escape is malformed", "MISS", "{\"matchFound\":\"\\u074\0rue\"}");
Row("unicode escape decodes to true", "HIT", "{\"matchFound\":\"\\u0074rue\"}");
Row("one event false then true", "MISS", "matchFound: false matchFound: true");
Row("one event true then false", "MISS", "matchFound: true matchFound: false");
Row("two events false then true", "HIT", "matchFound: false", "matchFound: true");
Row("two events true then false", "HIT", "matchFound: true", "matchFound: false");
Row("no rewrite event", "NONE");
if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("agg recognition acceptance passed");
''', "utf-8")
    label = "offline perf agg recognition: outcome parsed, never substring-matched"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "Agg.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"agg recognition build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"agg recognition acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"agg recognition build {attempt + 1}: source trees unchanged", source_manifests)


def test_word_index_flags(tmp: Path) -> None:
    """Offline .NET acceptance: word-index completeness flags are accurate (E08-3).

    The word cap must trip only when a genuinely new word is refused, never
    on a duplicate, and a value list truncated upstream at the value cap
    must mark the entry word_capped even when the visited words fit. When
    the CollectWords seam exists, the harness runs the seam cases against
    it; on the base it instead extracts the literal base word loop from
    engine/ValueIndex.cs and runs the two defect inputs against that text,
    so the red failure is the base production logic's own output. Requires
    the Windows .NET SDK; no Desktop connection.
    """
    import xml.etree.ElementTree as ET
    valueindex_cs = (S / "engine" / "ValueIndex.cs").read_text(encoding="utf-8")
    expect("E08-3 pin: Run propagates fetch and high-class truncation to CollectWords",
           re.search(r"CollectWords\(\s*values,\s*valueCap,\s*vault\.Hmac,\s*"
                     r"valuesTruncated \|\| \(cls == \"high\" && s\.Distinct > valueCap\)\s*\)",
                     valueindex_cs) is not None, {})
    expect("E08-3 pin: word_capped is set only when the result is capped",
           'if (wordCapped) entry["word_capped"] = true;' in valueindex_cs, {})
    expect("E08-3 pin: the value-cap entry flag includes fetch truncation",
           'if (s.Distinct > valueCap || valuesTruncated) entry["capped"] = true;' in valueindex_cs, {})
    helper = tmp / "word-index-flags"
    helper.mkdir()
    artifacts = tmp / "word-index-flags-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "Words.csproj", encoding="unicode")
    if "CollectWords" in valueindex_cs:
        program = r'''
using System.Text.Json.Nodes;
using PbzEngine;
using System.Reflection;

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }
var seam = typeof(ValueIndex).GetMethod("CollectWords", BindingFlags.NonPublic | BindingFlags.Static);
Check(seam != null, "seam: CollectWords exists");
(List<string> Hmacs, bool Capped) Collect(List<string> values, int cap, bool truncated)
{
    var result = seam!.Invoke(null, new object[] { values, cap, (Func<string, string>)(w => w.Substring(0, 1)), truncated })!;
    var t = result.GetType();
    return ((List<string>)t.GetField("Item1")!.GetValue(result)!, (bool)t.GetField("Item2")!.GetValue(result)!);
}
void Case(string label, List<string> values, int cap, bool truncated, string[] hmacs, bool capped)
{
    var r = Collect(values, cap, truncated);
    Check(r.Hmacs.SequenceEqual(hmacs) && r.Capped == capped,
        $"{label}: got [{string.Join(",", r.Hmacs)}] capped={r.Capped}");
}
Case("duplicates at cap", new() { "alpha bravo", "alpha bravo" }, 2, false, new[] { "a", "b" }, false);
Case("new word at cap", new() { "alpha bravo charlie" }, 2, false, new[] { "a", "b" }, true);
Case("mixed duplicate then new", new() { "alpha bravo", "alpha charlie" }, 2, false, new[] { "a", "b" }, true);
Case("source truncated under cap", new() { "alpha" }, 2, true, new[] { "a" }, true);
Case("under cap", new() { "alpha" }, 2, false, new[] { "a" }, false);
Case("exactly at cap", new() { "alpha bravo" }, 2, false, new[] { "a", "b" }, false);
Case("empty", new(), 2, false, Array.Empty<string>(), false);
Case("category list longer than cap is not truncation", new() { "alpha", "bravo", "alpha" }, 2, false, new[] { "a", "b" }, false);
if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("word index flags acceptance passed");
'''
    else:
        lines = valueindex_cs.splitlines()
        start = next(i for i, l in enumerate(lines) if "var words = new HashSet" in l)
        end = next(i for i, l in enumerate(lines) if 'entry["word_capped"] = true;' in l)
        block = lines[start:end + 1]
        indent = min(len(l) - len(l.lstrip()) for l in block if l.strip())
        loop_text = "\n".join(l[indent:] for l in block)
        program = r'''
using System.Text.Json.Nodes;
using PbzEngine;

static JsonArray ToArr(IEnumerable<string> xs) { var a = new JsonArray(); foreach (var x in xs) a.Add(x); return a; }
static IEnumerable<string> Words(string v) => ValueIndex.Words(v);

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }

(List<string> Hmacs, bool WordCapped) BaseLoop(List<string> values, int valueCap)
{
    var entry = new JsonObject();
    var vault = new StubVault();
''' + loop_text + r'''
    return (entry["word_hmacs"]!.AsArray().Select(n => (string)n!).ToList(), entry.ContainsKey("word_capped"));
}

// Defect (i): duplicates at cap set the base flag although nothing was dropped.
var dup = BaseLoop(new() { "alpha bravo", "alpha bravo" }, 2);
Check(!dup.WordCapped, "witness (i): duplicates at cap must not set word_capped");
Check(dup.Hmacs.SequenceEqual(new[] { "a", "b" }), "witness (i): the collected set is unchanged");
// Defect (ii): a truncated value list whose visited words fit leaves the base
// flag unset although words from unvisited values are missing.
var trunc = BaseLoop(new() { "alpha bravo" }, 2);
Check(trunc.WordCapped, "witness (ii): a truncated source must set word_capped");
if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("word index flags acceptance passed");

sealed class StubVault
{
    public string Hmac(string w) => w.Substring(0, 1);
}
'''
    (helper / "Program.cs").write_text(program, "utf-8")
    label = "offline word index flags: cap trips only on a genuinely new word; truncation is flagged"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "Words.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"word index flags build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"word index flags acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"word index flags build {attempt + 1}: source trees unchanged", source_manifests)


def test_engine_minor_t305() -> None:
    """Pin the production paths exercised by the synthetic boundary witnesses."""
    def source(name: str) -> str:
        path = S / "engine" / f"{name}.cs"
        return path.read_text(encoding="utf-8") if path.is_file() else ""

    memory = source("Memory")
    storage = memory.partition("static Storage ReadStorage(")[2].partition("\n    }")[0]
    expect("E03-9 pin: bounded per-run storage resolution cache shared with encodings",
           "cache" in storage.lower()
           and re.search(r"Dictionary<\(string\s+dimension,\s*string\s+tableId,\s*"
                         r"string\s+columnId,\s*\w+\s+mode\)", memory, re.I)
           and re.search(r"\.Count\s*<\s*(?:262_?144|MaxStorageResolutions)\b", memory)
           and re.search(r"ApplyEncodings\([^;]*cache", memory, re.I)
           and re.search(r"262_?144", memory), {})

    connect = source("Connect")
    load = connect.partition("Meta LoadMeta()")[2].partition("return meta;")[0]
    lookup = connect.partition("public TableMeta? FindTable(")[2].partition("return FindColumn(parsed.")[0]
    names = source("NameIndex")
    expect("E04-8 pin: LoadMeta publishes first-wins exact and ignore-case indexes",
           re.search(r"meta\.BuildIndex\(\);\s*$", load)
           and "FirstOrDefault(" not in lookup
           and all(token in names for token in
                   ("StringComparer.Ordinal", "StringComparer.OrdinalIgnoreCase", "TryAdd(", "TryGetValue(")), {})

    perf = source("Perf")
    plan = source("PlanScan")
    spools = plan.partition("int LargeSpools(")[2]
    expect("E06-10 pin: Perf delegates to regex-count and span spool scanning",
           "PlanScan.CountToken(" in perf and "PlanScan.LargeSpools(" in perf
           and "Regex.Count(" in plan and "EnumerateMatches(" in spools
           and "AsSpan(" in spools and ".Split(" not in spools, {})

    scrub = source("Scrub")
    paths = [scrub.partition(signature)[2].partition("\n    }")[0]
             for signature in ("public string Scrub(", "public static string StripQuoted(")]
    expect("E07-7 pin: scrub paths bypass segment string materialization",
           all(path and " in Segments(" not in path for path in paths)
           and "GetAlternateLookup<ReadOnlySpan<char>>(" in scrub
           and "IEnumerable<Seg> Segments(" in scrub, {})

    provenance = source("Provenance")
    canonical = source("Canonicalize")
    expect("E10-6 pin: both canonical array paths share one materialization",
           provenance.count("Canonicalize.Values(") == 2 and "OrderBy(" in canonical
           and canonical.count(".ToList(") == 1
           and not re.search(r"\.Where\([^;]*?\)\s*\.ToList\(", provenance), {})

    collect = source("Trace").partition("public List<Hit> Collect(")[2].partition("public void Dispose")[0]
    cursor = source("ReadinessCursor")
    expect("E11-6 pin: readiness evaluates a generation-checked slice outside the lock",
           "ReadinessCursor<" in collect and ".Poll(" in collect and "_hits.Any(ready)" not in collect
           and re.search(r"lock \(_gate\)\s*\{[^{}]*_generation[^{}]*\}[^{}]*\.Poll\(", collect)
           and re.search(r"\.Poll\([^;]*;\s*lock \(_gate\)[^;]*_generation", collect)
           and "generation" in cursor and "offset" in cursor.lower()
           and "Thread.Sleep(40)" in collect
           and "Thread.Sleep(ready == null ? Math.Min(waitMs, 250) : 80)" in collect, {})

    compile_run = source("Compiles").partition("public static JsonObject Run(")[2]
    cache = source("CompileCache")
    expect("E12-6 pin: cache exact successful queries after per-item guard and probe selection",
           "new CompileCache(" in compile_run
           and re.search(r"Dax\.Guard\([^;]+;\s*probeName = PickProbeName\([^;]+;"
                         r"\s*query = Query\([^;]+;\s*\w+\.Bind\(query,\s*\(\) => conn\.Rows\(",
                         compile_run)
           and re.search(r"cls == ErrorClass.TIMEOUT[^}]*\.Clear\(", compile_run)
           and "HashSet<string>" in cache and "StringComparer.Ordinal" in cache
           and re.search(r"\.Contains\([^;]+;[^;]*\bbind\(\);[^;]*\.Add\(", cache), {})

    refresh = source("Refresh")
    candidates = refresh.partition("foreach (var n in names)")[2].partition("\n                }")[0]
    expect("E13-8 pin: ordered unique refresh tables feed candidates without new lookups",
           "HashSet<string>(StringComparer.Ordinal)" in refresh
           and "List<TableMeta>" in refresh and "names.Contains(" not in refresh
           and "FindTable(" not in candidates
           and refresh.count("FindTable(") == 1, {})

    hmac = source("Vault").partition("public string HmacOf(")[2].partition("\n    }")[0]
    expect("E15-7 pin: use one-shot HMAC and write lowercase hex directly",
           all(token in hmac for token in
               ("HMACSHA256.HashData(", "stackalloc", "ArrayPool", "TryToHexStringLower("))
           and "new HMACSHA256(" not in hmac, {})

    deps = source("DepsCollect").partition("public static (JsonArray Edges, bool Truncated) Collect(")[2]
    mappers = re.findall(r"\b(type|name)\(r\[(\d)\]\)", deps)
    expect("E16-5 pin: map the six cells directly in order without a per-row array",
           mappers == [("type", "0"), ("name", "1"), ("name", "2"),
                       ("type", "3"), ("name", "4"), ("name", "5")]
           and not re.search(r"new\s*(?:string)?\s*\[", deps)
           and "seen.Add((" in deps, {})

    probe = source("Probe").partition("List<ColumnMeta> cols;")[2].partition("ColumnStats.Compute(")[0]
    expect("E17-5 pin: deduplicate resolved column references beside the ordered list",
           "HashSet<ColumnMeta>" in probe and "cols.Contains(" not in probe
           and re.search(r"if\s*\(\w+\.Add\(c\)\)\s*cols\.Add\(c\)", probe), {})


def test_engine_minor_t315(tmp: Path) -> None:
    """Check engine changes and measured-only controls with synthetic, offline inputs."""
    def source(name: str) -> str:
        return (S / "engine" / f"{name}.cs").read_text(encoding="utf-8")

    memory = source("Memory")
    storage = memory.partition("static Storage ReadStorage(")[2].partition("\n    }")[0]
    expect("E03-10 pin: ReadStorage attributes dictionaries before segments",
           "AttributeDictionaries(" in memory and "AttributeSegments(" in memory
           and 0 <= storage.find("AttributeDictionaries(") < storage.find("AttributeSegments(")
           and "StorageDmv(" not in storage, {})

    connect = source("Connect")
    meta = connect.partition("Meta LoadMeta()")[2].partition("public string LatestRefresh")[0]
    expect("E04-7 pin: LoadMeta uses six DMV visitors",
           "public void VisitDmv(" in connect and meta.count("VisitDmv(") == 6
           and re.search(r"(?<![A-Za-z])Dmv\(", meta) is None, {})

    perf = source("Perf")
    interpret = perf.partition("static Sample Interpret(")[2].partition("static bool SameSession")[0]
    expect("E06-9 pin: Perf normalizes the query once before the run loop",
           perf.count("NormalizeQuery(") == 3 and perf.count("NormalizeQuery(dax)") == 1
           and 0 <= perf.find("NormalizeQuery(dax)") < perf.find("for (int i = 0; i < runs")
           and "string needle" in interpret.partition("{")[0]
           and "NormalizeQuery" not in interpret.partition("{")[2], {})

    engine_log = source("Errors").partition("public static class EngineLog")[2]
    expect("E14-7 measured pin: EngineLog counts prefix matches with a full scan",
           "new StreamReader(" in engine_log and "while ((line = sr.ReadLine()) != null)" in engine_log
           and "line.StartsWith(prefix," in engine_log, {})

    smoke = source("Smoke")
    expect("E15-6 pin: Smoke guards queries before opening and disposes the connection",
           "IsExecutable(" in smoke and "NeedsConnection" not in smoke
           and 0 <= smoke.find("GuardQuery(") < smoke.find("Conn.Open(")
           and "finally" in smoke and "conn?.Dispose()" in smoke, {})

    import xml.etree.ElementTree as ET
    helper = tmp / "engine-minor-t315"
    helper.mkdir()
    artifacts = tmp / "engine-minor-t315-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "EngineMinorT315.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;
using System.Text.Json.Nodes;

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }

var scrubber = new Scrubber(Array.Empty<string>());
var words = typeof(Scrubber).GetField("_words", BindingFlags.Instance | BindingFlags.NonPublic);
Check(words?.GetValue(scrubber) is HashSet<string> { Count: 0 }, "E07-8: empty instance has no word entries");
var plain = scrubber.Scrub("the unknownword");
Check(plain.Contains("the") && plain.Contains("«w»") && !plain.Contains("unknownword"),
    "E07-8: common word preserved and unknown word masked");
Check(scrubber.Scrub("__pbz_c").Contains("__pbz_c"), "E07-8: engine name preserved");
Check(new Scrubber(new[] { "SyntheticModelToken" }).Scrub("SYNTHETICMODELTOKEN").Contains("SYNTHETICMODELTOKEN"),
    "E07-8: known token preserved case-insensitively");

const string expr = "SECRETEXPR";
var error = new Exception("syntax error near SECRETEXPR end");
string[] queryOnly = { "EVALUATE ROW(\"Result\", SECRETEXPR)" };
string[] echoes = { queryOnly[0], expr };
Check(Errors.Classify(error, echoes) == ErrorClass.SYNTAX, "E12-7 measured: expression echo preserves SYNTAX");
var dupError = new Exception("failure duplicate value end");
string[] dupQueryOnly = { "EVALUATE ROW(\"Result\", duplicate value)" };
string[] dupEchoes = { dupQueryOnly[0], "duplicate value" };
Check(Errors.Classify(dupError, dupEchoes) == ErrorClass.OTHER
    && Errors.Classify(dupError, dupQueryOnly) == ErrorClass.DUPLICATE_KEY,
    "E12-7 measured: dropping expression echo misclassifies as DUPLICATE_KEY");
var echoScrubber = new Scrubber(new[] { expr });
Check(!echoScrubber.Scrub(error.Message, echoes).Contains(expr)
    && echoScrubber.Scrub(error.Message, queryOnly).Contains(expr),
    "E12-7 measured: expression echo masks a token retained with query-only echoes");

const BindingFlags staticMethods = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
var executable = typeof(Smoke).GetMethod("IsExecutable", staticMethods);
Check(executable != null, "E15-6: IsExecutable exists");
if (executable != null)
{
    Check(executable.Invoke(null, new object?[] { " \t" }) is false, "E15-6: whitespace query is unsupported");
    Check(executable.Invoke(null, new object?[] { "EVALUATE { 1 }" }) is true, "E15-6: query is executable");
}

// E15-6 production path: port 1 has no engine, so any open attempt throws
// out of Smoke.Run; returning proves zero opens for no-query batches.
string SmokeStatuses(string visuals)
{
    var result = Smoke.Run(Req.Parse("{\"port\":1,\"visuals\":" + visuals + "}"), new Ctx("smoke"));
    return string.Join(",", result["visuals"]!.AsArray().Select(v => (string)v!["status"]!));
}
Check(SmokeStatuses("[]") == "", "E15-6: empty batch returns no visuals, no open");
Check(SmokeStatuses("[{\"id\":\"a\",\"dax\":\" \"}]") == "UNSUPPORTED",
    "E15-6: whitespace batch unsupported, no open");
Check(SmokeStatuses("[{\"id\":\"a\",\"dax\":\"SELECT 1\"}]") == "ERROR",
    "E15-6: guard-failing batch errors, no open");
Check(SmokeStatuses("[{\"id\":\"a\",\"dax\":\"SELECT 1\"},{\"id\":\"b\",\"dax\":\"\"}]") == "ERROR,UNSUPPORTED",
    "E15-6: mixed guard and whitespace batch ordered, no open");
bool openEscaped = false;
try { SmokeStatuses("[{\"id\":\"a\",\"dax\":\"SELECT 1\"},{\"id\":\"b\",\"dax\":\"EVALUATE {1}\"}]"); }
catch (EngineException ex) { openEscaped = ex.Class == ErrorClass.ENGINE_UNAVAILABLE; }
Check(openEscaped, "E15-6: open failure escapes Smoke.Run, not an item error");

if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("engine minor t315 acceptance passed");
''', "utf-8")
    label = "offline engine minor t315"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "EngineMinorT315.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"engine minor t315 build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"engine minor t315 acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"engine minor t315 build {attempt + 1}: source trees unchanged", source_manifests)


def test_emit_terminal(tmp: Path) -> None:
    """Offline .NET acceptance: Program.Emit is terminal (E01-2).

    A failed emission (a write fault after partial bytes, a flush fault, or
    a serialization-stage failure) must never be retried by a later call:
    the first attempt claims the emission, and every later call returns the
    first attempt's outcome without writing again. Requires the Windows
    .NET SDK; no Desktop connection. The harness reaches the private
    statics by reflection, tolerating the claim field's absence on the
    base, and collects every failing label before reporting.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "emit-terminal"
    helper.mkdir()
    artifacts = tmp / "emit-terminal-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "Emit.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using System.Text.Json;
using System.Text.Json.Nodes;
using PbzEngine;
using System.Reflection;

static FieldInfo F(string name) => typeof(PbzEngine.Program).GetField(name, BindingFlags.NonPublic | BindingFlags.Static)!;
static object LockObj() => F("EmitLock").GetValue(null)!;
static void Reset(Stream s)
{
    lock (LockObj())
    {
        F("_emitted").SetValue(null, false);
        typeof(PbzEngine.Program).GetField("_emitClaimed", BindingFlags.NonPublic | BindingFlags.Static)?.SetValue(null, false);
        F("_stdout").SetValue(null, s);
    }
}
static bool Emit(JsonObject? r) => (bool)typeof(PbzEngine.Program).GetMethod("Emit", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, new object?[] { r })!;

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }
var resp = new JsonObject { ["ok"] = true, ["verb"] = "ping" };

// A: the write fails after 3 bytes; a second Emit must not retry the write.
var a = new FaultStream { BytesBeforeThrow = 3 };
Reset(a);
Check(!Emit(resp), "A: first Emit returns false");
Check(!Emit(resp), "A: second Emit returns the first outcome (false)");
Check(a.WriteAttempts == 1, "A: exactly one write attempt");
Check(a.Inner.Length == 3, "A: exactly the 3 pre-fault bytes were written");

// B: the flush fails after a full write; a second Emit must not rewrite.
var b = new FaultStream { ThrowOnFlush = true };
Reset(b);
Check(!Emit(resp), "B: first Emit returns false");
long afterFirst = b.Inner.Length;
Check(!Emit(resp), "B: second Emit returns the first outcome (false)");
Check(b.WriteAttempts == 1 && b.Inner.Length == afterFirst, "B: no second write after a flush fault");

// C: a serialization-stage failure (a null response) is terminal too.
var c = new MemoryStream();
Reset(c);
Check(!Emit(null), "C: first Emit returns false");
Check(!Emit(resp), "C: second Emit returns the first outcome (false)");
Check(c.Length == 0, "C: nothing was written after the failed first attempt");

// D (control): a successful emission is written exactly once.
var d = new MemoryStream();
Reset(d);
Check(Emit(resp), "D: first Emit returns true");
Check(Emit(resp), "D: second Emit returns true");
var outOptions = new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
Check(System.Text.Encoding.UTF8.GetString(d.ToArray()) == resp.ToJsonString(outOptions),
    "D: stream holds exactly one serialization");

if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("emit terminal acceptance passed");

sealed class FaultStream : Stream
{
    public readonly MemoryStream Inner = new();
    public int WriteAttempts;
    public int BytesBeforeThrow = -1;
    public bool ThrowOnFlush;
    public override void Write(byte[] buffer, int offset, int count)
    {
        WriteAttempts++;
        if (BytesBeforeThrow >= 0)
        {
            int n = Math.Min(BytesBeforeThrow, count);
            Inner.Write(buffer, offset, n);
            throw new IOException("write fault");
        }
        Inner.Write(buffer, offset, count);
    }
    public override void Flush() { if (ThrowOnFlush) throw new IOException("flush fault"); Inner.Flush(); }
    public override bool CanWrite => true;
    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override long Length => Inner.Length;
    public override long Position { get => Inner.Position; set => throw new NotSupportedException(); }
    public override int Read(byte[] b, int o, int c) => throw new NotSupportedException();
    public override long Seek(long o, SeekOrigin l) => throw new NotSupportedException();
    public override void SetLength(long v) => throw new NotSupportedException();
}
''', "utf-8")
    label = "offline emit terminal: a failed emission is never retried"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "Emit.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"emit terminal build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"emit terminal acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"emit terminal build {attempt + 1}: source trees unchanged", source_manifests)


def test_compiles_probe(tmp: Path) -> None:
    """Offline .NET acceptance: the compiles probe measure is isolated (E12-1).

    PickProbeName must avoid model measures, bracketed references, and bare
    words already in the submitted expression (all case-insensitive, with
    DAX-aware lexing so bracket text inside strings and comments is not a
    reference), and the per-item scrubber must preserve exactly the chosen
    probe name. Requires the Windows .NET SDK; no Desktop connection. The
    harness reaches the new internal members by reflection and falls back
    to the base public surface, so the collision and seam cases fail on
    the base; failing labels are collected before reporting.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "compiles-probe"
    helper.mkdir()
    artifacts = tmp / "compiles-probe-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "Probe.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }

var pickM = typeof(Compiles).GetMethod("PickProbeName", BindingFlags.NonPublic | BindingFlags.Static);
var query3M = typeof(Compiles).GetMethods(BindingFlags.Public | BindingFlags.Static)
    .FirstOrDefault(m => m.Name == "Query" && m.GetParameters().Length == 3);
var itemScrubM = typeof(Compiles).GetMethod("ItemScrubber", BindingFlags.NonPublic | BindingFlags.Static);

string Pick(string expr, IReadOnlySet<string> taken) =>
    pickM == null ? Compiles.ProbeMeasure : (string)pickM.Invoke(null, new object[] { expr, taken })!;
string QueryFor(string table, string expr, string name) =>
    query3M == null ? Compiles.Query(table, expr) : (string)query3M.Invoke(null, new object[] { table, expr, name })!;
Scrubber? TryItemScrub(IEnumerable<string> names, string probe) =>
    itemScrubM == null ? null : (Scrubber)itemScrubM.Invoke(null, new object[] { names, probe })!;

var empty = new HashSet<string>();
// Selection cases.
Check(Pick("1 + 1", empty) == "__pbz_c", "S1: no collision keeps the default probe");
Check(QueryFor("Sales", "1 + 1", "__pbz_c") == Compiles.Query("Sales", "1 + 1"), "S1: default query is byte-identical to base");
string expr2 = "IF(FALSE(), [__pbz_c], 1)";
string pick2 = Pick(expr2, empty);
string query2 = QueryFor("Sales", expr2, pick2);
Check(pick2 == "__pbz_c_1", "S2: a bracketed reference moves the probe");
Check(query2.Contains("[__pbz_c_1] = " + expr2 + "\n"), "S2: DEFINE uses the chosen name and the expression is unchanged");
Check(query2.EndsWith("IF(FALSE(), [__pbz_c_1]))"), "S2: EVALUATE references the chosen name");
Check(Pick("1", new HashSet<string> { "__PBZ_C" }) == "__pbz_c_1", "S3: a taken default-comparer set still blocks case-insensitively");
Check(Pick("[__PBZ_C_2]", new HashSet<string> { "__PBZ_C", "__pbz_c_1" }) == "__pbz_c_3", "S4: taken names and a bracketed reference chain to the third candidate");
Check(Pick("VAR __pbz_c = 1 RETURN __pbz_c", empty) == "__pbz_c_1", "S5: a bare word moves the probe");
string expr6 = "\"[__pbz_c]\"";
Check(Pick(expr6, empty) == "__pbz_c" && QueryFor("Sales", expr6, "__pbz_c") == Compiles.Query("Sales", expr6),
    "S6: bracket text inside a string literal is not a reference");
string expr7 = "1 /* [__pbz_c] */";
Check(Pick(expr7, empty) == "__pbz_c" && QueryFor("Sales", expr7, "__pbz_c") == Compiles.Query("Sales", expr7),
    "S7: bracket text inside a comment is not a reference");
Check(Pick("\"[\" & [__pbz_c]", empty) == "__pbz_c_1", "S8: a genuine reference after a string literal moves the probe");
Check(Pick("'Sales'[__pbz_c]", empty) == "__pbz_c_1", "S9: a qualified reference moves the probe");

// Scrub seam cases. modelNames obeys the hygiene rule: no name in it is, or
// tokenizes to, any probe-family name the cases use.
var modelNames = new List<string> { "Sales", "Amount", "Person" };
var collisionNames = new List<string>(modelNames) { "__pbz_c" };
var seam = TryItemScrub(modelNames, "__pbz_c_1");
Check(seam != null, "seam: ItemScrubber exists");
if (seam != null)
{
    Check(seam.Scrub("The measure [__pbz_c_1] failed").Contains("__pbz_c_1"), "P1: bracketed chosen name preserved");
    Check(seam.Scrub("The measure '__pbz_c_1' failed").Contains("__pbz_c_1"), "P2: quoted chosen name preserved");
    Check(seam.Scrub("The measure [__PBZ_C_1] failed").Contains("__PBZ_C_1"), "P3: preservation is case-insensitive");
    Check(seam.Scrub("token __pbz_c_1 here").Contains("__pbz_c_1"), "P4: unquoted chosen name preserved on the collision path");
    Check(!seam.Scrub("The measure [__pbz_c_2] failed").Contains("pbz_c_2"), "M1: the next family name stays masked");
    Check(!seam.Scrub("The measure [__pbz_c_] failed").Contains("pbz_c_"), "M2: the bare suffix form stays masked");
    Check(!seam.Scrub("The measure [__pbz_c_1a] failed").Contains("pbz_c_1a"), "M3: the extended suffix stays masked");
    Check(!seam.Scrub("The measure [__pbz_cx] failed").Contains("pbz_cx"), "M4: the lookalike name stays masked");
    Check(seam.Scrub("token __pbz_c here") == "token __pbz_c here", "M5: unquoted default engine name preserved under the suffixed scrubber (E07-4)");
    var defSeam = TryItemScrub(modelNames, "__pbz_c");
    var plain = new Scrubber(modelNames);
    Check(defSeam != null, "seam: ItemScrubber exists for the default branch");
    if (defSeam != null)
        foreach (var msg in new[] { "The measure [__pbz_c_1] failed", "The measure [__pbz_c] failed", "token __pbz_c here", "token __pbz_c_1 here" })
            Check(defSeam.Scrub(msg) == plain.Scrub(msg), "D1: the default branch is byte-identical to the base scrubber for: " + msg);
    var colSeam = TryItemScrub(collisionNames, "__pbz_c_1");
    Check(colSeam != null, "seam: ItemScrubber exists for the collision set");
    if (colSeam != null)
    {
        Check(colSeam.Scrub("token __pbz_c here").Contains("__pbz_c"), "C-seam: unquoted default name preserved through the model name");
        Check(colSeam.Scrub("The measure [__pbz_c_1] failed").Contains("__pbz_c_1"), "C-seam: chosen name preserved alongside the collision");
    }
}
// Controls (green on base and after): the plain constructor's name-set semantics.
Check(new Scrubber(collisionNames).Scrub("token __pbz_c here").Contains("__pbz_c"),
    "C-control: a plain scrubber preserves a model name's unquoted form");
Check(!new Scrubber(modelNames).Scrub("The measure [__pbz_c_1] failed").Contains("__pbz_c_1"),
    "F-control: a plain scrubber masks the suffixed probe name");

if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("compiles probe acceptance passed");
''', "utf-8")
    label = "offline compiles probe: probe measure isolated from model and expression"
    compiles_cs = (S / "engine" / "Compiles.cs").read_text(encoding="utf-8")
    expect("E12-1 pin: exactly one KnownNames() call in Compiles.cs",
           compiles_cs.count("KnownNames()") == 1,
           {"count": compiles_cs.count("KnownNames()")})
    expect("E12-1 pin: the item error path goes through ItemScrubber(knownNames, probeName)",
           "ItemScrubber(knownNames, probeName)" in compiles_cs, {})
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "Probe.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"compiles probe build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"compiles probe acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"compiles probe build {attempt + 1}: source trees unchanged", source_manifests)


def test_scrub_truncation_unicode(tmp: Path) -> None:
    """Offline .NET acceptance: the scrubber's final truncation is Unicode-safe (E07-3).

    Scrubber.Scrub caps its output at Scrubber.MaxLength (300) UTF-16 code
    units. When the cut falls between the halves of a surrogate pair inside
    a kept known name, the base keeps the lone high surrogate; the fix must
    drop it, so the result is one unit shorter and stays well-formed. Cases
    1-2 (R1 bracketed, R2 quoted: a known name whose pair straddles the cap)
    fail on the base; controls 3-7 (a pair inside the cap, a pair beyond
    the cap, exactly 300 units, the incomplete-marker repair, a short
    message) pass on the base and after. Every case asserts the exact
    output of the public Scrubber on synthetic inputs, and failing labels
    are collected before reporting. Requires the Windows .NET SDK; no
    Desktop connection.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "scrub-truncation-unicode"
    helper.mkdir()
    artifacts = tmp / "scrub-truncation-unicode-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "ScrubTruncation.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }

// RED on the base, green after the fix: the 300-unit cut lands between the
// halves of a surrogate pair inside a kept known name, so the 300th unit is a
// lone high surrogate that must be dropped (299 units remain).
string name = new string('x', 298) + "\U0001F600" + "yyyy";
var known = new Scrubber(new[] { name });
Check(known.Scrub("[" + name + "]") == "[" + new string('x', 298),
    "E07-3 R1: a bracketed known name cut inside a surrogate pair drops the lone high surrogate");
Check(known.Scrub("'" + name + "'") == "'" + new string('x', 298),
    "E07-3 R2: a quoted known name cut inside a surrogate pair drops the lone high surrogate");

// Controls (green on base and after).
string name2 = new string('x', 290) + "\U0001F600" + "yy";
Check(new Scrubber(new[] { name2 }).Scrub("[" + name2 + "]") == "[" + name2 + "]",
    "E07-3 C3: a pair fully inside the cap is kept whole");
string name3 = new string('x', 305) + "\U0001F600";
Check(new Scrubber(new[] { name3 }).Scrub("[" + name3 + "]") == "[" + new string('x', 299),
    "E07-3 C4: a pair fully beyond the cap leaves the exact 300-unit cut");
string name4 = new string('x', 298);
Check(new Scrubber(new[] { name4 }).Scrub("[" + name4 + "]") == "[" + name4 + "]",
    "E07-3 C5: exactly 300 units are unchanged");
string the73 = string.Concat(Enumerable.Repeat("the ", 73));
Check(new Scrubber(Array.Empty<string>()).Scrub(the73 + "a zzz,zzz") == the73 + "a «w»,",
    "E07-3 C6: the cap cuts the second marker and the repair removes the fragment");
Check(new Scrubber(new[] { "Sales" }).Scrub("The measure [Sales] failed") == "The measure [Sales] failed",
    "E07-3 C7: a short message is unchanged");

if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("scrub truncation unicode acceptance passed");
''', "utf-8")
    label = "offline scrub truncation: surrogate-safe 300 cap"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "ScrubTruncation.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"scrub truncation unicode build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"scrub truncation unicode acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"scrub truncation unicode build {attempt + 1}: source trees unchanged", source_manifests)


def test_scrub_engine_names(tmp: Path) -> None:
    """Offline .NET acceptance: fixed engine identifiers are preserved unquoted (E07-4).

    The Scrubber keeps the five fixed engine identifiers (__pbz_c, __pbz_l,
    __pbz_r, __pbz_v, __pbz_x) when quoted or bracketed but masks them
    unquoted: the constructor adds them to the quoted/bracketed name set
    only, while caller-supplied known names are also tokenized into the
    unquoted allowlist. The approved fix adds the five identifiers to the
    unquoted allowlist too. The five unquoted
    cases and the case-insensitive case (original casing kept) fail on the
    base, as does case M5 in test_compiles_probe, amended for E07-4 (the
    unquoted default name under the suffixed scrubber). The controls pass
    on the base and after: quoted and bracketed forms stay preserved,
    unquoted lookalikes stay masked, and an independent witness name is
    masked unquoted until it is supplied as a known name, to a plain
    Scrubber or through Compiles.ItemScrubber (internal, reached by
    reflection). Requires the Windows .NET SDK; no Desktop connection;
    synthetic inputs only. Failing labels are collected before reporting.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "scrub-engine-names"
    helper.mkdir()
    artifacts = tmp / "scrub-engine-names-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "ScrubEngineNames.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }

var itemScrubM = typeof(Compiles).GetMethod("ItemScrubber", BindingFlags.NonPublic | BindingFlags.Static);
Scrubber? TryItemScrub(IEnumerable<string> names, string probe) =>
    itemScrubM == null ? null : (Scrubber)itemScrubM.Invoke(null, new object[] { names, probe })!;

var noNames = new Scrubber(new List<string>());
// Fail on the base: the fixed engine identifiers are masked unquoted.
foreach (var id in new[] { "__pbz_c", "__pbz_l", "__pbz_r", "__pbz_v", "__pbz_x" })
    Check(noNames.Scrub("token " + id + " here") == "token " + id + " here", "E07-4: unquoted " + id + " preserved");
Check(noNames.Scrub("token __PBZ_C here") == "token __PBZ_C here",
    "E07-4: unquoted preservation is case-insensitive and keeps the original casing");

// Controls (green on base and after).
Check(noNames.Scrub("The measure '__pbz_c' failed") == "The measure '__pbz_c' failed",
    "E07-4 control: quoted engine name preserved");
Check(noNames.Scrub("The measure [__pbz_c] failed") == "The measure [__pbz_c] failed",
    "E07-4 control: bracketed engine name preserved");
foreach (var lookalike in new[] { "__pbz_c_1", "__pbz_cx", "__pbz_q" })
    Check(noNames.Scrub("token " + lookalike + " here") == "token «w» here",
        "E07-4 control: unquoted lookalike " + lookalike + " stays masked");
// The witness is not an engine name, a lookalike, or an allowlist word.
var witnessNames = new List<string> { "__model_only_731" };
Check(noNames.Scrub("token __model_only_731 here") == "token «w» here",
    "E07-4 control: unquoted witness masked without known names");
Check(new Scrubber(witnessNames).Scrub("token __model_only_731 here") == "token __model_only_731 here",
    "E07-4 control: unquoted witness preserved as a known name by a plain scrubber");
var seam = TryItemScrub(witnessNames, "__pbz_c_1");
Check(seam != null, "E07-4 seam: ItemScrubber exists");
if (seam != null)
    Check(seam.Scrub("token __model_only_731 here") == "token __model_only_731 here",
        "E07-4 control: unquoted witness preserved as a known name through ItemScrubber");

if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("scrub engine names acceptance passed");
''', "utf-8")
    label = "offline scrub engine names: fixed identifiers preserved unquoted"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "ScrubEngineNames.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"scrub engine names build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"scrub engine names acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"scrub engine names build {attempt + 1}: source trees unchanged", source_manifests)


def test_scrub_approved_names(tmp: Path) -> None:
    """Offline .NET acceptance: approved names keep their interiors verbatim (E07-2).

    Scrubber.Scrub appends an approved quoted or bracketed known name
    verbatim, then runs the whitespace collapse and the word and number
    marker collapses over the whole output, so an approved name's interior
    (a doubled space, tabs, literal marker text) is rewritten. The fix
    makes the post-processing segment-aware: approved segments stay
    verbatim and normalization applies only to the unprotected runs
    between them. The equivalence is bounded: before truncation, text
    outside approved interiors is normalized exactly as before, but the
    global 300-character cap still applies to the joined output, so a
    preserved interior can cut a protected name or displace the text that
    follows it. R1-R11 are red (fail on the base, pass after the fix) and
    pin exact outputs, including a displaced suffix (R6) and a number
    marker pushed across the cap (R7); C1-C5 are controls that pass on
    both (unprotected collapse, unapproved masking, doubled delimiters, a
    long name cut at the cap, and the provenance-blind incomplete-marker
    repair, pinned rather than redesigned). Requires the Windows .NET SDK;
    no Desktop connection; synthetic inputs only. The harness calls the
    public Scrubber surface; failing labels are collected before reporting.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "scrub-approved-names"
    helper.mkdir()
    artifacts = tmp / "scrub-approved-names-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "ScrubApprovedNames.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }

// Red cases: the base normalizes the whole output and rewrites approved
// interiors; the segment-aware fix keeps them verbatim.
var spaced = new Scrubber(new[] { "Sales  Actual" });
Check(spaced.Scrub("The [Sales  Actual] failed") == "The [Sales  Actual] failed",
    "E07-2 R1: a bracketed approved name keeps its double space");
Check(spaced.Scrub("The 'Sales  Actual' failed") == "The 'Sales  Actual' failed",
    "E07-2 R2: a quoted approved name keeps its double space");
Check(new Scrubber(new[] { "«w»-«w»" }).Scrub("The [«w»-«w»] failed") == "The [«w»-«w»] failed",
    "E07-2 R3: literal word markers inside an approved name are not collapsed");
Check(new Scrubber(new[] { "«n».«n»" }).Scrub("The [«n».«n»] failed") == "The [«n».«n»] failed",
    "E07-2 R4: literal number markers inside an approved name are not collapsed");
Check(new Scrubber(new[] { "Sales\t\tActual" }).Scrub("The [Sales\t\tActual] failed") == "The [Sales\t\tActual] failed",
    "E07-2 R5: both tabs inside an approved name are kept");
// R6: the preserved double space makes the joined output 301 characters, so
// the cap cuts the final "!".
string dots = new string('.', 294);
Check(new Scrubber(new[] { "A  B" }).Scrub("[A  B]" + dots + "!") == "[A  B]" + dots,
    "E07-2 R6: the preserved interior displaces the suffix at the cap");
// R7: the preserved double space pushes the generated number marker across
// the cap; the incomplete-marker repair removes the fragment and Trim
// removes the space before it.
string longName = new string('x', 292) + "  y";
Check(new Scrubber(new[] { longName }).Scrub("[" + longName + "] 123") == "[" + longName + "]",
    "E07-2 R7: the preserved interior pushes the number marker across the cap");
Check(spaced.Scrub("The [Sales  Actual] SELECT secret FROM t failed", new[] { "SELECT secret FROM t" })
        == "The [Sales  Actual] «q» failed",
    "E07-2 R8: an echo beside an approved name is masked and the name stays verbatim");
Check(spaced.Scrub("[Sales  Actual] failed") == "[Sales  Actual] failed",
    "E07-2 R9: an approved name at the start keeps its interior");
Check(spaced.Scrub("The [Sales  Actual]") == "The [Sales  Actual]",
    "E07-2 R9: an approved name at the end keeps its interior");
// R10/R11 pin the segment-aware half: normalization still applies to the
// unprotected runs around an approved segment, so skipping all
// post-processing when an approved name is present would fail these.
Check(spaced.Scrub("The   [Sales  Actual]   failed") == "The [Sales  Actual] failed",
    "E07-2 R10: whitespace outside an approved name still collapses");
Check(spaced.Scrub("zzz-zzz [Sales  Actual] 123.456") == "«w» [Sales  Actual] «n»",
    "E07-2 R11: markers outside an approved name still collapse");

// Controls (green on the base and after the fix).
var none = new Scrubber(Array.Empty<string>());
Check(none.Scrub("the   the") == "the the", "E07-2 C1: unprotected whitespace still collapses");
Check(none.Scrub("zzz-zzz") == "«w»", "E07-2 C1: unprotected word markers still collapse");
Check(none.Scrub("123.456") == "«n»", "E07-2 C1: unprotected number markers still collapse");
Check(none.Scrub("[Secret Name]") == "«q»", "E07-2 C2: an unapproved bracketed name is still masked");
Check(new Scrubber(new[] { "A]B" }).Scrub("The [A]]B] failed") == "The [A]]B] failed",
    "E07-2 C3: a doubled closing bracket is re-escaped");
Check(new Scrubber(new[] { "O'Brien" }).Scrub("The 'O''Brien' failed") == "The 'O''Brien' failed",
    "E07-2 C3: a doubled quote is re-escaped");
string over = new string('x', 305);
Check(new Scrubber(new[] { over }).Scrub("[" + over + "]") == "[" + new string('x', 299),
    "E07-2 C4: a long approved name is cut at the cap");
// C5: the existing incomplete-marker repair is provenance-blind: at the
// cutoff it also removes from a literal « inside an approved name. Pinned,
// not redesigned.
string markerTail = new string('x', 297) + "«w";
Check(new Scrubber(new[] { markerTail }).Scrub("[" + markerTail + "]") == "[" + new string('x', 297),
    "E07-2 C5: an incomplete literal marker at the cutoff is removed");

if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("scrub approved names acceptance passed");
''', "utf-8")
    label = "offline scrub approved names: protected interiors verbatim"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "ScrubApprovedNames.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"scrub approved names build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"scrub approved names acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"scrub approved names build {attempt + 1}: source trees unchanged", source_manifests)


def test_index_stamp_binding(tmp: Path) -> None:
    """Offline .NET acceptance: the index model stamp binds the data collected (E08-4).

    Run captures the model stamp before collection and publishes through
    IndexFile.PublishGuardedIndex, which refuses (EngineException,
    ErrorClass.OTHER) without invoking the publish action when the stamp
    computed at document build differs, so a mid-run refresh cannot publish
    data collected under one refresh under another refresh's stamp. The
    offline witness is the seam plus source pins: a full Run drive needs a
    live Conn (Desktop), and TryLoad acceptance stays covered by the
    existing Desktop-only test_live_index_binding control. Requires the
    Windows .NET SDK; no Desktop connection.
    """
    import xml.etree.ElementTree as ET
    valueindex_cs = (S / "engine" / "ValueIndex.cs").read_text(encoding="utf-8")
    loop_at = valueindex_cs.find("foreach (var t in conn.Meta.UserTables)")
    capture_at = valueindex_cs.find("string stampBefore = IndexFile.ModelStamp(conn);")
    expect("E08-4 pin: the before-stamp is captured before the per-table loop",
           0 <= capture_at < loop_at, {"capture_at": capture_at, "loop_at": loop_at})
    expect("E08-4 pin: publication goes through PublishGuardedIndex(stampBefore, stampAfter, ...)",
           "PublishGuardedIndex(stampBefore, stampAfter," in valueindex_cs, {})
    expect("E08-4 pin: the stored stamp is the single after-value variable, not a third computation",
           '["model_stamp"] = stampAfter' in valueindex_cs
           and '["model_stamp"] = IndexFile.ModelStamp' not in valueindex_cs, {})
    expect("E08-4 pin: exactly two prefixed ModelStamp computations in Run (before and after)",
           valueindex_cs.count("IndexFile.ModelStamp(conn)") == 2,
           {"count": valueindex_cs.count("IndexFile.ModelStamp(conn)")})
    guard_at = valueindex_cs.find("PublishGuardedIndex(stampBefore, stampAfter,")
    atomic_at = valueindex_cs.find('Vault.WriteAtomic(Path.Combine(pd, "index.json")')
    protected_at = valueindex_cs.find('Vault.WriteProtected(Path.Combine(pd, "categories.bin")')
    expect("E08-4 pin: both artifact writes occur after the guarded call, in their original order",
           0 <= guard_at < atomic_at < protected_at,
           {"guard_at": guard_at, "atomic_at": atomic_at, "protected_at": protected_at})
    helper = tmp / "index-stamp-binding"
    helper.mkdir()
    artifacts = tmp / "index-stamp-binding-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "Stamp.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;

var failures = new List<string>();
void Check(bool ok, string label) { if (!ok) failures.Add(label); }
var seam = typeof(IndexFile).GetMethod("PublishGuardedIndex", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static);
Check(seam != null, "seam: PublishGuardedIndex exists");
if (seam != null)
{
    string dir = Path.Combine(Path.GetTempPath(), "pbz-e084-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);
    string sentinel = Path.Combine(dir, "index.json");
    File.WriteAllText(sentinel, "SENTINEL");
    int calls = 0;
    Action publish = () => { calls++; File.WriteAllText(sentinel, "OVERWRITTEN"); };
    Exception? caught = null;
    try { seam.Invoke(null, new object[] { "stamp-a", "stamp-b", publish }); }
    catch (TargetInvocationException tie) { caught = tie.InnerException; }
    Check(caught != null && caught.GetType().Name == "EngineException", "mismatch: an EngineException is thrown");
    Check(caught?.GetType().GetProperty("Class")?.GetValue(caught)?.ToString() == "OTHER",
        "mismatch: the error class is OTHER");
    Check(caught != null && caught.Message.Contains("model changed during index run"),
        "mismatch: the message names the mid-run change");
    Check(calls == 0, "mismatch: the publish action is never invoked");
    Check(File.ReadAllText(sentinel) == "SENTINEL", "mismatch: the pre-existing artifact keeps its bytes");
    calls = 0;
    seam.Invoke(null, new object[] { "stamp-a", "stamp-a", publish });
    Check(calls == 1, "match: the publish action is invoked exactly once");
    Directory.Delete(dir, true);
}
if (failures.Count > 0) throw new Exception(string.Join("; ", failures));
Console.WriteLine("index stamp binding acceptance passed");
''', "utf-8")
    label = "offline index stamp binding: publication refuses a mid-run model change"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "Stamp.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"index stamp binding build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"index stamp binding acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"index stamp binding build {attempt + 1}: source trees unchanged", source_manifests)


def test_tuple_hmac_spec() -> None:
    """E18-4: the contract defines a v2 tuple encoding exactly (framing, tags,
    guarantee scope, printed vectors); v1 remains the encoding of record."""
    contract = (S / "engine" / "CONTRACT.md").read_text(encoding="utf-8")
    readme = (S / "engine" / "README.md").read_text(encoding="utf-8")
    key = bytes(range(32))

    def frame(values) -> bytes:
        out = bytearray(b"pbz-tuple-v2\x00")
        for v in values:
            if v is None:
                tag, nb = "z", b""
            elif isinstance(v, bool):
                tag, nb = "b", norm_value(v).encode("utf-8")
            elif isinstance(v, (int, float)):
                tag, nb = "n", norm_value(v).encode("utf-8")
            elif isinstance(v, datetime):
                tag, nb = "d", norm_value(v).encode("utf-8")
            else:
                tag, nb = "s", norm_value(v).encode("utf-8")
            out += tag.encode("ascii") + str(len(nb)).encode("ascii") + b":" + nb
        return bytes(out)

    def digest(values) -> str:
        return hmac_mod.new(key, frame(values), hashlib.sha256).hexdigest()

    vectors = [
        (("a",), "70627a2d7475706c652d76320073313a61",
         "667864dbd4fb3b4125fe0a0b348224135338b142c9206382bbc50c064162d16c"),
        (("a\u001fb", "c"), "70627a2d7475706c652d76320073333a611f6273313a63",
         "05c754fd8b842195a4fa701c08e5303a1f7a3a874232dc26f3650398769c3f42"),
        (("a", "b\u001fc"), "70627a2d7475706c652d76320073313a6173333a621f63",
         "37938a40345f5cf64dbf254b4178de4897029f63f79e5212aae10e33eb4ac30e"),
        ((None,), "70627a2d7475706c652d7632007a303a",
         "87f069f1f5a6afc320492c2d07fce813adada3998c0932638728160698d52fdb"),
        (("∅blank",), "70627a2d7475706c652d76320073383ae28885626c616e6b",
         "8a58d292fee1a86dd8eaef5040bdab69838e559011927f966143e0aa9e781929"),
        (("sales", 1, datetime(2026, 1, 2, 3, 4, 5), True, None),
         "70627a2d7475706c652d76320073353a73616c65736e313a316431393a323032362d30312d30325430333a30343a303562343a747275657a303a",
         "3878565cd47873f9fc0238d2680d1bf6e858ed4910eb5bb55dad659251da25e2"),
        (("café ☕",), "70627a2d7475706c652d76320073393a636166c3a920e29895",
         "bbddd09b2d87f2f39d65cb22a214aa314e698dac3605cbaae1663516aa02f811"),
        ((), "70627a2d7475706c652d763200",
         "ae32cb6d2858bc5d1addcf91f39acedb4199b193dbaedbbd4b95f3227a7fcbb7"),
    ]
    for values, preimage, dig in vectors:
        expect(f"tuple v2 vector {values!r}: reference framing matches the printed preimage",
               frame(values).hex() == preimage)
        expect(f"tuple v2 vector {values!r}: CONTRACT.md prints preimage and digest on one row",
               any(preimage in ln and dig in ln for ln in contract.splitlines()))
        expect(f"tuple v2 vector {values!r}: recomputed digest matches the printed digest",
               digest(values) == dig)
    expect("tuple v2: the pair that collides under the v1 join differs under v2",
           digest(("a\u001fb", "c")) != digest(("a", "b\u001fc")))
    expect("tuple v2: blank and the literal blank text differ",
           digest((None,)) != digest(("∅blank",)))
    expect("tuple v2: the crafted scalar reproduces the 1-tuple preimage (no cross-domain claim)",
           hmac_hex(key, "pbz-tuple-v2\x00s1:a") == digest(("a",)))
    expect("tuple v2: CONTRACT.md states the framing, the test key and the tag forms",
           "pbz-tuple-v2" in contract
           and "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" in contract
           and "b4:true" in contract and "b5:false" in contract and "z0:" in contract)
    expect("tuple v2: README.md names the v2 framing beside the v1 join",
           "pbz-tuple-v2" in readme and "U+001F" in readme)
    expect("tuple v2: CONTRACT.md states the comparison rule (same encoding, same use)",
           "only ever compared against digests of the same encoding and the same use" in contract)
    expect("tuple v2: CONTRACT.md scopes the guarantee to injectivity within v2",
           "injective within v2" in contract)
    expect("tuple v2: CONTRACT.md keeps v1 as the encoding of record",
           "remains the encoding of record" in contract)
    expect("tuple v2: CONTRACT.md forbids mixing encodings within one snapshot identity",
           "never mixed within one snapshot identity" in contract)
    expect("tuple v2: CONTRACT.md labels the U+001F join as v1",
           any("U+001F" in ln and "v1" in ln for ln in contract.splitlines()))
    expect("tuple v2: README.md labels the U+001F join as v1",
           any("U+001F" in ln and "v1" in ln for ln in readme.splitlines()))
    expect("tuple v2: README.md states the within-v2 guarantee and the comparison limit",
           "injective within v2" in readme and "same encoding" in readme)


def test_snapshot_core(tmp: Path) -> None:
    """Offline .NET acceptance: execute the production snapshot comparison core on synthetic results.

    Requires the Windows .NET SDK; no Desktop connection or engine process.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "snapshot-core"
    helper.mkdir()
    artifacts = tmp / "snapshot-core-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "SnapshotCore.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using System.Reflection;
using System.Text.Json.Nodes;
using PbzEngine;

// PKG-T1-07: snapshot comparison correctness (E09-1 to E09-9). Collecting checks: one
// hosted run reports every failing label. Production entry points are reached by
// reflection so this harness compiles on the base: the shim prefers SnapshotCore (the
// seam this package adds) and falls back to the private Snapshots members on the base.
// Hand-built Results carry each key's rows in the order capture would have produced
// (the join sort in that capture's own column order), because Diff consumes stored
// order and does not sort.
var failures = new List<string>();
void T(bool ok, string label) { if (!ok) { failures.Add(label); Console.WriteLine("FAIL: " + label); } }

var asm = typeof(Snapshots).Assembly;
Type? coreType = asm.GetType("PbzEngine.SnapshotCore");
Type hostType = coreType ?? typeof(Snapshots);
Type resultType = (coreType?.GetNestedType("Result", BindingFlags.Public | BindingFlags.NonPublic)
                   ?? typeof(Snapshots).GetNestedType("Result", BindingFlags.Public | BindingFlags.NonPublic))!;
const BindingFlags SF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;
MethodInfo? DiffM = hostType.GetMethod("Diff", SF);
MethodInfo? FromJsonM = hostType.GetMethod("FromJson", SF);
MethodInfo? ToJsonM = hostType.GetMethod("ToJson", SF);
MethodInfo? BuildM = coreType?.GetMethod("Build", BindingFlags.Public | BindingFlags.Static);
MethodInfo? ValidateDocM = coreType?.GetMethod("ValidateDocument", BindingFlags.Public | BindingFlags.Static);
MethodInfo? LoadQueriesM = coreType?.GetMethod("LoadQueries", BindingFlags.Public | BindingFlags.Static);
MethodInfo? RefreshMovedM = coreType?.GetMethod("RefreshMoved", BindingFlags.Public | BindingFlags.Static);
MethodInfo? GuardedResultM = coreType?.GetMethod("GuardedResult", BindingFlags.Public | BindingFlags.Static);
MethodInfo? ShouldPublishM = coreType?.GetMethod("ShouldPublish", BindingFlags.Public | BindingFlags.Static);
T(DiffM != null && FromJsonM != null && ToJsonM != null, "shim: comparison entry points resolved");

object NewResult(string[] columns, int[] keyIdx)
{
    var r = Activator.CreateInstance(resultType, true)!;
    ((List<string>)resultType.GetField("Columns")!.GetValue(r)!).AddRange(columns);
    ((List<int>)resultType.GetField("KeyIdx")!.GetValue(r)!).AddRange(keyIdx);
    return r;
}
void PutRows(object r, string key, params string[][] rows)
    => ((Dictionary<string, List<List<string>>>)resultType.GetField("Rows")!.GetValue(r)!)[key]
       = rows.Select(c => c.ToList()).ToList();
void PutMs(object r, string h, int n)
    => ((Dictionary<string, int>)resultType.GetField("Multiset")!.GetValue(r)!)[h] = n;
(bool Same, List<string> Cols, long Groups) CallDiff(object a, object b)
{
    var res = DiffM!.Invoke(null, new[] { a, b })!;
    var t = res.GetType();
    return ((bool)t.GetField("Item1")!.GetValue(res)!,
            (List<string>)t.GetField("Item2")!.GetValue(res)!,
            (long)t.GetField("Item3")!.GetValue(res)!);
}
bool ThrowsBadRequest(Action act)
{
    try { act(); return false; }
    catch (TargetInvocationException ex) { return ex.InnerException is BadRequestException; }
    catch (BadRequestException) { return true; }
    catch { return false; }
}
bool ThrowsAny(Action act) { try { act(); return false; } catch { return true; } }
JsonObject J(string json) => JsonNode.Parse(json)!.AsObject();
string ColsOf((bool Same, List<string> Cols, long Groups) d) => string.Join("|", d.Cols);

// E09-1: duplicate-key rows pair by named values, not by capture order.
{
    var a = NewResult(new[] { "K", "A", "B" }, new[] { 0 });
    PutRows(a, "key1", new[] { "h1", "h2" }, new[] { "h2", "h1" });
    var b = NewResult(new[] { "K", "B", "A" }, new[] { 0 });
    PutRows(b, "key1", new[] { "h1", "h2" }, new[] { "h2", "h1" });
    var d = CallDiff(a, b);
    T(d.Same && d.Cols.Count == 0, "E09-1: duplicate-key reorder compares SAME");
}
// Class level: reorder plus exactly one changed cell attributes exactly that column.
{
    var a = NewResult(new[] { "K", "A", "B" }, new[] { 0 });
    PutRows(a, "key1", new[] { "h1", "h2" }, new[] { "h2", "h1" });
    var b = NewResult(new[] { "K", "B", "A" }, new[] { 0 });
    PutRows(b, "key1", new[] { "h1", "h2" }, new[] { "h2", "h3" });
    var d = CallDiff(a, b);
    T(!d.Same && ColsOf(d) == "A", "CLASS: reorder plus one changed cell attributes exactly the changed column");
}
// Unique drop: no identical tuples; only the drop test isolates the changed column.
{
    var a = NewResult(new[] { "K", "A", "B" }, new[] { 0 });
    PutRows(a, "key1", new[] { "t1", "t1" }, new[] { "t2", "t2" });
    var b = NewResult(new[] { "K", "A", "B" }, new[] { 0 });
    PutRows(b, "key1", new[] { "t0", "t2" }, new[] { "t3", "t1" });
    var d = CallDiff(a, b);
    T(!d.Same && ColsOf(d) == "A", "CLASS-DROP: unique drop-column attribution without identical tuples");
}
// Regression guard (passes on the base): the order-crossing fixture the canonical
// sort-only algorithm mispairs; the base already attributes exactly A here.
{
    var a = NewResult(new[] { "K", "A", "B" }, new[] { 0 });
    PutRows(a, "key1", new[] { "h1", "h1" }, new[] { "h2", "h2" });
    var b = NewResult(new[] { "K", "B", "A" }, new[] { 0 });
    PutRows(b, "key1", new[] { "h1", "h3" }, new[] { "h2", "h2" });
    var d = CallDiff(a, b);
    T(!d.Same && ColsOf(d) == "A", "GUARD: order-crossing fixture attributes exactly A (sort-only pairing regression guard)");
}
// E09-5: a key-only membership change attributes the key column.
{
    var a = NewResult(new[] { "K" }, new[] { 0 });
    PutRows(a, "key1", new[] { Array.Empty<string>() });
    var b = NewResult(new[] { "K" }, new[] { 0 });
    var d = CallDiff(a, b);
    T(!d.Same && ColsOf(d) == "K", "E09-5: key-only membership change attributes the key column");
}
// E09-6: an unkeyed column reorder is a difference, attributed to the moved columns.
{
    var a = NewResult(new[] { "A", "B", "C" }, new int[0]);
    PutMs(a, "r1", 1); PutMs(a, "r2", 1);
    var b = NewResult(new[] { "B", "A", "C" }, new int[0]);
    PutMs(b, "r1", 1); PutMs(b, "r2", 1);
    var d = CallDiff(a, b);
    T(!d.Same && ColsOf(d) == "A|B", "E09-6: unkeyed column reorder is DIFF attributed to the moved columns only");
}
// E09-7: multiset totals widen before aggregation (the base Sum overflows in int).
{
    var a = NewResult(new[] { "K", "V" }, new[] { 0 });
    PutRows(a, "key1", new[] { "x" });
    var b = NewResult(new[] { "K", "V" }, new int[0]);
    PutMs(b, "m1", 1500000000); PutMs(b, "m2", 1500000000);
    long groups = -1; bool threw = false;
    try { groups = CallDiff(a, b).Groups; } catch { threw = true; }
    T(!threw && groups == 3000000000L, "E09-7: multiset totals widen before aggregation");
}
// E09-2: FromJson rejects malformed per-query baselines as BAD_REQUEST.
void BadFromJson(string label, string json)
    => T(ThrowsBadRequest(() => FromJsonM!.Invoke(null, new object[] { J(json) })), "E09-2: " + label);
void GoodFromJson(string label, string json)
    => T(!ThrowsAny(() => FromJsonM!.Invoke(null, new object[] { J(json) })), "E09-2 control: " + label);
GoodFromJson("valid keyed baseline loads", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"rows\":{\"key1\":[[\"x\"]]}}");
GoodFromJson("valid unkeyed baseline loads", "{\"columns\":[\"A\"],\"key_columns\":[],\"multiset\":{\"m1\":2}}");
BadFromJson("missing columns rejected", "{\"key_columns\":[],\"multiset\":{}}");
BadFromJson("missing key_columns rejected", "{\"columns\":[\"A\"],\"multiset\":{}}");
BadFromJson("key index out of range rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[5],\"rows\":{}}");
BadFromJson("duplicate key indexes rejected", "{\"columns\":[\"K\",\"A\",\"B\"],\"key_columns\":[0,0],\"rows\":{}}");
BadFromJson("row wider than value columns rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"rows\":{\"key1\":[[\"x\",\"y\"]]}}");
BadFromJson("row narrower than value columns rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"rows\":{\"key1\":[[]]}}");
BadFromJson("negative multiset count rejected", "{\"columns\":[\"A\"],\"key_columns\":[],\"multiset\":{\"m1\":-1}}");
BadFromJson("fractional multiset count rejected", "{\"columns\":[\"A\"],\"key_columns\":[],\"multiset\":{\"m1\":1.5}}");
BadFromJson("string multiset count rejected", "{\"columns\":[\"A\"],\"key_columns\":[],\"multiset\":{\"m1\":\"3\"}}");
BadFromJson("duplicate normalized column names rejected", "{\"columns\":[\"K\",\"M\",\"m\"],\"key_columns\":[0],\"rows\":{}}");
BadFromJson("both rows and multiset rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"rows\":{},\"multiset\":{}}");
BadFromJson("neither rows nor multiset rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0]}");
BadFromJson("rows without keys rejected", "{\"columns\":[\"A\"],\"key_columns\":[],\"rows\":{\"r1\":[[\"x\"]]}}");
BadFromJson("multiset with keys rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"multiset\":{\"m1\":1}}");
BadFromJson("rows container of wrong type rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"rows\":[[\"x\"]]}");
BadFromJson("multiset container of wrong type rejected", "{\"columns\":[\"A\"],\"key_columns\":[],\"multiset\":[1]}");
BadFromJson("null cell rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"rows\":{\"key1\":[[null]]}}");
BadFromJson("numeric cell rejected", "{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"rows\":{\"key1\":[[3]]}}");
// E09-2: document validation and eager entry decoding (new API, probed by reflection).
T(ValidateDocM != null, "E09-2: ValidateDocument exists");
if (ValidateDocM != null)
{
    void BadDoc(string label, string json)
        => T(ThrowsBadRequest(() => ValidateDocM.Invoke(null, new object[] { J(json) })), "E09-2: " + label);
    BadDoc("version other than 1 rejected", "{\"version\":2,\"refreshed\":\"x\",\"queries\":{}}");
    BadDoc("missing version rejected", "{\"refreshed\":\"x\",\"queries\":{}}");
    BadDoc("missing queries rejected", "{\"version\":1,\"refreshed\":\"x\"}");
    BadDoc("queries of wrong type rejected", "{\"version\":1,\"refreshed\":\"x\",\"queries\":[]}");
    BadDoc("missing refreshed rejected", "{\"version\":1,\"queries\":{}}");
    BadDoc("non-string refreshed rejected", "{\"version\":1,\"refreshed\":7,\"queries\":{}}");
    T(!ThrowsAny(() => ValidateDocM.Invoke(null, new object[] { J("{\"version\":1,\"refreshed\":\"x\",\"queries\":{}}") })),
      "E09-2 control: well-formed document shell validates");
}
T(LoadQueriesM != null, "E09-2: LoadQueries exists");
if (LoadQueriesM != null)
{
    const string validEntry = "\"q2\":{\"columns\":[\"A\"],\"key_columns\":[],\"multiset\":{\"m1\":1}}";
    T(ThrowsBadRequest(() => LoadQueriesM.Invoke(null, new object[] { J("{\"version\":1,\"refreshed\":\"x\",\"queries\":{\"q1\":5," + validEntry + "}}") })),
      "E09-2: scalar query entry rejected at load");
    T(ThrowsBadRequest(() => LoadQueriesM.Invoke(null, new object[] { J("{\"version\":1,\"refreshed\":\"x\",\"queries\":{\"q1\":[]," + validEntry + "}}") })),
      "E09-2: array query entry rejected at load");
    T(ThrowsBadRequest(() => LoadQueriesM.Invoke(null, new object[] { J("{\"version\":1,\"refreshed\":\"x\",\"queries\":{\"q1\":null," + validEntry + "}}") })),
      "E09-2: null query entry rejected at load");
    var ok = LoadQueriesM.Invoke(null, new object[] { J("{\"version\":1,\"refreshed\":\"x\",\"queries\":{\"q1\":{\"columns\":[\"K\",\"A\"],\"key_columns\":[0],\"rows\":{\"key1\":[[\"x\"]]}}," + validEntry + "}}") });
    T(ok is System.Collections.IDictionary dict && dict.Count == 2, "E09-2 control: valid entries decode at load");
}
// E09-4: refresh guard semantics (new API, probed by reflection).
T(RefreshMovedM != null && GuardedResultM != null && ShouldPublishM != null, "E09-4: refresh guard functions exist");
if (RefreshMovedM != null && GuardedResultM != null && ShouldPublishM != null)
{
    T((bool)RefreshMovedM.Invoke(null, new object?[] { "a", "a" })! == false, "E09-4: stable stamp is not moved");
    T((bool)RefreshMovedM.Invoke(null, new object?[] { "a", "b" })! == true, "E09-4: changed stamp is moved");
    T((string)GuardedResultM.Invoke(null, new object?[] { "SAME", true })! == "STALE_DATA", "E09-4: SAME becomes STALE_DATA when moved");
    T((string)GuardedResultM.Invoke(null, new object?[] { "DIFF", true })! == "STALE_DATA", "E09-4: DIFF becomes STALE_DATA when moved");
    T((string)GuardedResultM.Invoke(null, new object?[] { "NEW", true })! == "NEW", "E09-4: NEW passes through when moved");
    T((string)GuardedResultM.Invoke(null, new object?[] { "ERROR", true })! == "ERROR", "E09-4: ERROR passes through when moved");
    T((string)GuardedResultM.Invoke(null, new object?[] { "SAME", false })! == "SAME", "E09-4: SAME stands when stable");
    T((string)GuardedResultM.Invoke(null, new object?[] { "DIFF", false })! == "DIFF", "E09-4: DIFF stands when stable");
    T((string)GuardedResultM.Invoke(null, new object?[] { "NEW", false })! == "NEW", "E09-4: NEW stands when stable");
    T((string)GuardedResultM.Invoke(null, new object?[] { "ERROR", false })! == "ERROR", "E09-4: ERROR stands when stable");
    T((bool)ShouldPublishM.Invoke(null, new object?[] { 1, false })! == true, "E09-4: publish when stored and stable");
    T((bool)ShouldPublishM.Invoke(null, new object?[] { 1, true })! == false, "E09-4: no publish when moved");
    T((bool)ShouldPublishM.Invoke(null, new object?[] { 0, false })! == false, "E09-4: no publish when nothing stored");
}
// Preservation: verdicts the base already gets right must not move.
{
    var a = NewResult(new[] { "K", "A" }, new[] { 0 }); PutRows(a, "key1", new[] { "x" });
    var b = NewResult(new[] { "K", "A" }, new[] { 0 }); PutRows(b, "key1", new[] { "x" });
    var d = CallDiff(a, b);
    T(d.Same && d.Cols.Count == 0, "PRESERVE: identical keyed results compare SAME");
}
{
    var a = NewResult(new[] { "A" }, new int[0]); PutMs(a, "m1", 3);
    var b = NewResult(new[] { "A" }, new int[0]); PutMs(b, "m1", 3);
    T(CallDiff(a, b).Same, "PRESERVE: identical unkeyed results compare SAME");
}
{
    var a = NewResult(new[] { "K", "A", "B" }, new[] { 0 }); PutRows(a, "key1", new[] { "x", "y" });
    var b = NewResult(new[] { "K", "A", "B" }, new[] { 0 }); PutRows(b, "key1", new[] { "z", "y" });
    var d = CallDiff(a, b);
    T(!d.Same && ColsOf(d) == "A", "PRESERVE: single-column change attributes that column");
}
{
    var a = NewResult(new[] { "K", "A", "B" }, new[] { 0 }); PutRows(a, "key1", new[] { "x", "y" });
    var b = NewResult(new[] { "K", "A", "B" }, new int[0]); PutMs(b, "m1", 1);
    var d = CallDiff(a, b);
    T(!d.Same && new HashSet<string>(d.Cols).SetEquals(new[] { "K", "A", "B" }),
      "PRESERVE: key-shape change attributes key and value columns");
}
{
    var a = NewResult(new[] { "A" }, new int[0]); PutMs(a, "m1", int.MaxValue); PutMs(a, "m2", int.MaxValue);
    var b = NewResult(new[] { "A" }, new int[0]);
    var d = CallDiff(a, b);
    T(!d.Same && d.Groups == 4294967294L, "PRESERVE: unkeyed delta accumulates exactly in 64-bit");
}
{
    var a = NewResult(new[] { "K", "A" }, new[] { 0 }); PutRows(a, "key1", new[] { "x" });
    var json1 = (JsonObject)ToJsonM!.Invoke(null, new[] { a })!;
    var back = FromJsonM!.Invoke(null, new object[] { json1.DeepClone() })!;
    var json2 = (JsonObject)ToJsonM.Invoke(null, new[] { back })!;
    T(JsonNode.DeepEquals(json1, json2) && CallDiff(a, back).Same, "PRESERVE: well-formed baseline round-trips unchanged");
}
// E09-3, E09-8, E09-9: capture shaping through Build (new API, probed by reflection).
string vaultDir = Path.Combine(Path.GetTempPath(), "pbz-snapcore-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(vaultDir);
try
{
    var vault = Vault.Open(vaultDir);
    T(BuildM != null, "E09-3/E09-8/E09-9: Build exists");
    if (BuildM != null)
    {
        object Build(List<string> cols, List<object?[]> rows, string[] keys)
            => BuildM.Invoke(null, new object?[] { cols, rows, keys, vault })!;
        T(ThrowsBadRequest(() => Build(new List<string> { "[M]", "M", "K" },
            new List<object?[]> { new object?[] { "1", "2", "3" } }, new[] { "M" })),
          "E09-3: ambiguous normalized result names refused at capture");
        // Build equals an independently computed reference shaping (small keyed case).
        var built = Build(new List<string> { "K", "A" },
            new List<object?[]> { new object?[] { "k1", "v1" }, new object?[] { "k1", "v2" }, new object?[] { "k2", "v1" } },
            new[] { "K" });
        var expected = NewResult(new[] { "K", "A" }, new[] { 0 });
        var g1 = new List<string[]> { new[] { vault.Hmac("v1") }, new[] { vault.Hmac("v2") } };
        g1.Sort((x, y) => string.CompareOrdinal(x[0], y[0]));
        PutRows(expected, vault.HmacTuple(new object?[] { "k1" }), g1.ToArray());
        PutRows(expected, vault.HmacTuple(new object?[] { "k2" }), new[] { vault.Hmac("v1") });
        var builtJson = (JsonObject)ToJsonM!.Invoke(null, new[] { built })!;
        var expectedJson = (JsonObject)ToJsonM.Invoke(null, new[] { expected })!;
        T(JsonNode.DeepEquals(builtJson, expectedJson), "E09-9 control: Build output equals reference shaping on a small keyed result");
        // E09-8: stored order equals the element-wise order and the join order.
        var rows = new List<object?[]>();
        for (int i = 0; i < 30; i++) rows.Add(new object?[] { "k", "val" + i, "w" + i });
        var big = Build(new List<string> { "K", "A", "B" }, rows, new[] { "K" });
        var bigRows = ((Dictionary<string, List<List<string>>>)resultType.GetField("Rows")!.GetValue(big)!)[vault.HmacTuple(new object?[] { "k" })];
        var elemSorted = bigRows.OrderBy(r => r, Comparer<List<string>>.Create((x, y) =>
        {
            for (int i = 0; i < Math.Min(x.Count, y.Count); i++) { int c = string.CompareOrdinal(x[i], y[i]); if (c != 0) return c; }
            return x.Count.CompareTo(y.Count);
        })).ToList();
        var joinSorted = bigRows.OrderBy(r => string.Join(",", r), StringComparer.Ordinal).ToList();
        T(bigRows.SequenceEqual(elemSorted) && bigRows.SequenceEqual(joinSorted),
          "E09-8: duplicate-key row order equals element-wise and join orders for hex cells");
        // E09-9: a wide composite-key result equals the reference shaping.
        var cols = Enumerable.Range(0, 40).Select(i => "c" + i).ToList();
        var wrows = new List<object?[]>();
        for (int r = 0; r < 50; r++)
        {
            var row = new object?[40];
            for (int c = 0; c < 40; c++) row[c] = "g" + (r / 3) + "v" + c + ((c == 3 || c == 17) ? "" : "x" + r);
            wrows.Add(row);
        }
        var wide = Build(cols, wrows, new[] { "c3", "c17" });
        var keyIdx = new List<int> { 3, 17 };
        var exp = NewResult(cols.ToArray(), keyIdx.ToArray());
        var expRows = (Dictionary<string, List<List<string>>>)resultType.GetField("Rows")!.GetValue(exp)!;
        foreach (var row in wrows)
        {
            string kh = vault.HmacTuple(keyIdx.Select(i => row[i]));
            var cells = new List<string>();
            for (int i = 0; i < row.Length; i++) if (!keyIdx.Contains(i)) cells.Add(vault.Hmac(row[i]));
            if (!expRows.TryGetValue(kh, out var l)) expRows[kh] = l = new List<List<string>>();
            l.Add(cells);
        }
        foreach (var l in expRows.Values)
            l.Sort((x, y) => { for (int i = 0; i < Math.Min(x.Count, y.Count); i++) { int c = string.CompareOrdinal(x[i], y[i]); if (c != 0) return c; } return x.Count.CompareTo(y.Count); });
        var wideJson = (JsonObject)ToJsonM!.Invoke(null, new[] { wide })!;
        var expJson = (JsonObject)ToJsonM.Invoke(null, new[] { exp })!;
        T(JsonNode.DeepEquals(wideJson, expJson), "E09-9: wide composite-key Build equals reference shaping");
        var vc = (List<string>)resultType.GetProperty("ValueColumns")!.GetValue(wide)!;
        T(vc.Count == 38 && vc[0] == "c0" && vc[3] == "c4", "E09-9: ValueColumns excludes exactly the key columns");
    }
}
finally { Directory.Delete(vaultDir, true); }

Console.WriteLine(failures.Count == 0 ? "snapshot core acceptance passed" : $"snapshot core acceptance FAILED ({failures.Count})");
Environment.ExitCode = failures.Count == 0 ? 0 : 1;
''', "utf-8")
    label = "offline snapshot core: exact verdicts, attribution, validation and guards"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "SnapshotCore.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"snapshot core build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"snapshot core acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"snapshot core build {attempt + 1}: source trees unchanged", source_manifests)


def test_numeric_precision(tmp: Path) -> None:
    """Offline .NET acceptance: exact engine value conversions (SynthQuery.ToNode, ColumnStats.L).

    Requires the Windows .NET SDK; no Desktop connection.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "numeric-precision"
    helper.mkdir()
    artifacts = tmp / "numeric-precision-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "NumericPrecision.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;
static void Assert(bool ok, string label) { if (!ok) throw new Exception(label); }
// SynthQuery.ToNode is private: invoke it by reflection. NodeText returns the node's JSON text, or a
// throw marker, so base behavior fails an assertion instead of crashing the harness.
var toNode = typeof(SynthQuery).GetMethod("ToNode", BindingFlags.NonPublic | BindingFlags.Static)!;
string NodeText(object? v) { try { var n = (System.Text.Json.Nodes.JsonNode?)toNode.Invoke(null, new object?[] { v }); return n?.ToJsonString() ?? "null"; } catch (Exception e) { return "<throw:" + (e.InnerException?.GetType().Name ?? e.GetType().Name) + ">"; } }
// PKG-T1-05: exact engine value conversions (E17-1, E17-2, E17-4, E08-5). Collecting checks: one
// hosted run reports every failing label before the single Assert at the end.
var t105Failures = new List<string>();
void T105(bool ok, string label) { if (!ok) t105Failures.Add(label); }
// E17-1: non-finite float values serialize as strings, as non-finite doubles already do.
T105(NodeText(float.NaN) == "\"NaN\"", "E17-1: float NaN serializes as string");
T105(NodeText(float.PositiveInfinity) == "\"Infinity\"", "E17-1: float +Infinity serializes as string");
T105(NodeText(float.NegativeInfinity) == "\"-Infinity\"", "E17-1: float -Infinity serializes as string");
T105(NodeText(double.NaN) == "\"NaN\"", "E17-1: double NaN control");
T105(NodeText(1.5f) == "1.5", "E17-1: finite float control");
// E17-2: decimal and ulong values keep every digit, and decimal keeps its scale.
T105(NodeText(0.1234567890123456789012345678m) == "0.1234567890123456789012345678", "E17-2: decimal precision preserved");
T105(NodeText(1.50m) == "1.50", "E17-2: decimal scale preserved");
T105(NodeText(18446744073709551615UL) == "18446744073709551615", "E17-2: ulong max exact");
T105(NodeText(9007199254740993UL) == "9007199254740993", "E17-2: ulong 2^53+1 exact");
T105(NodeText(9007199254740993L) == "9007199254740993", "E17-2: long control");
// E17-4: temporal values keep fractional seconds, the Utc kind and the DateTimeOffset offset.
T105(NodeText(new DateTime(2026, 1, 2, 3, 4, 5).AddTicks(1234567)) == "\"2026-01-02T03:04:05.1234567\"", "E17-4: fractional seconds preserved");
T105(NodeText(new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc).AddTicks(1000000)) == "\"2026-01-02T03:04:05.1Z\"", "E17-4: Utc kind marked with Z");
T105(NodeText(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.FromHours(-6)).AddTicks(2500000)) == "\"2026-01-02T03:04:05.25-06:00\"", "E17-4: DateTimeOffset keeps offset and fraction");
T105(NodeText(new DateTime(2026, 1, 2, 3, 4, 5)) == "\"2026-01-02T03:04:05\"", "E17-4: whole-second control unchanged");
// E08-5: ColumnStats.L keeps integral values exact, rounds decimals in decimal and throws on overflow.
T105(ColumnStats.L(9007199254740993L) == 9007199254740993L, "E08-5: long count exact");
T105(ColumnStats.L(9007199254740993UL) == 9007199254740993L, "E08-5: ulong count exact");
T105(ColumnStats.L(9007199254740993m) == 9007199254740993L, "E08-5: decimal count exact");
T105(ColumnStats.L(9007199254740993.4m) == 9007199254740993L, "E08-5: fractional decimal rounds in decimal");
T105(ColumnStats.L(9223372036854775806.6m) == 9223372036854775807L, "E08-5: fractional decimal near long max");
T105(ColumnStats.L(2.5m) == 2L, "E08-5: decimal midpoint 2.5 control");
T105(ColumnStats.L(3.5m) == 4L, "E08-5: decimal midpoint 3.5 control");
T105(ColumnStats.L(5) == 5L, "E08-5: small int control");
T105(ColumnStats.L(null) == 0L, "E08-5: null control");
T105(ColumnStats.L(true) == 1L, "E08-5: bool control");
T105(ColumnStats.L(2.5) == 2L, "E08-5: fractional rounding control");
bool ulongThrew = false; try { ColumnStats.L(ulong.MaxValue); } catch (OverflowException) { ulongThrew = true; }
T105(ulongThrew, "E08-5: ulong overflow is deliberate");
bool decimalThrew = false; try { ColumnStats.L(decimal.MaxValue); } catch (OverflowException) { decimalThrew = true; }
T105(decimalThrew, "E08-5: decimal overflow is deliberate");
bool doubleThrew = false; try { ColumnStats.L(1e30); } catch (OverflowException) { doubleThrew = true; }
T105(doubleThrew, "E08-5: double overflow is deliberate");
bool nanThrew = false; try { ColumnStats.L(double.NaN); } catch (OverflowException) { nanThrew = true; }
T105(nanThrew, "E08-5: NaN floating input throws under checked conversion");
bool twoTo63Threw = false; try { ColumnStats.L(9223372036854775808.0); } catch (OverflowException) { twoTo63Threw = true; }
T105(twoTo63Threw, "E08-5: exactly representable 2^63 double throws under checked conversion");
Assert(t105Failures.Count == 0, "numeric precision failures: " + string.Join("; ", t105Failures));
Console.WriteLine("numeric precision acceptance passed");
''', "utf-8")
    label = "offline numeric precision: exact integer, decimal, temporal and non-finite conversions"
    # Global settings also apply to implicit restore and referenced projects. The engine
    # sets BaseOutputPath itself, so override it along with the SDK artifacts layout.
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "NumericPrecision.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"numeric precision build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"numeric precision acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"numeric precision build {attempt + 1}: source trees unchanged", source_manifests)


def test_engine_minor_t245(tmp: Path) -> None:
    """Offline .NET acceptance and source pins for engine minor fixes."""
    # ADOMD cannot be faked offline. Scope the pin to Dispose because Reopen already uses finally.
    connect = (S / "engine" / "Connect.cs").read_text("utf-8")
    dispose = re.search(r"^    public void Dispose\(\)\n    \{\n(.*?)^    \}", connect, re.MULTILINE | re.DOTALL)
    expect("E04-3: Dispose closes with disposal in finally",
           dispose is not None and "try { c.Close(); } finally { c.Dispose(); }" in dispose[1])
    expect("E04-3: Dispose has no sequential close and dispose",
           dispose is not None and "{ c.Close(); c.Dispose(); }" not in dispose[1])

    dmv_names = {
        name
        for source in (S / "engine").glob("*.cs")
        for name in re.findall(r'\b(?:Visit)?Dmv\s*\(\s*"([^"]*)"', source.read_text("utf-8"))
    }
    expect("E04-4: engine DMV literals match the allowlist",
           dmv_names == {
               "DBSCHEMA_CATALOGS", "TMSCHEMA_TABLES", "TMSCHEMA_COLUMNS", "TMSCHEMA_MEASURES",
               "TMSCHEMA_PARTITIONS", "TMSCHEMA_HIERARCHIES", "TMSCHEMA_RELATIONSHIPS", "TMSCHEMA_MODEL",
           }, sorted(dmv_names))

    perf = (S / "engine" / "Perf.cs").read_text("utf-8")
    run = re.search(r"^    public static JsonObject Run\(Req req, Ctx ctx\)\n    \{\n(.*?)^    \}",
                    perf, re.MULTILINE | re.DOTALL)
    expect("E06-6: Perf.Run calls ValidateBaselineIdentity",
           run is not None and "ValidateBaselineIdentity(" in run[1])
    expect("E06-6: Perf.Run calls BaselineKey",
           run is not None and "BaselineKey(" in run[1])

    refresh = (S / "engine" / "Refresh.cs").read_text("utf-8")
    unsupported = re.search(
        r"^([ ]*)if \(decision == RefreshTablesDecision\.Unsupported\)\s*\{(.*?)^\1\}",
        refresh, re.MULTILINE | re.DOTALL)
    diagnostic = 'LogText("refresh unsupported table='
    expect("E13-5: refresh logs unsupported table only inside the Unsupported branch",
           unsupported is not None and diagnostic in unsupported[2] and refresh.count(diagnostic) == 1)

    probe = (S / "engine" / "Probe.cs").read_text("utf-8")
    probe_run = re.search(r"^    public static JsonObject Run\(Req req, Ctx ctx\)\n    \{\n(.*?)^    \}",
                          probe, re.MULTILINE | re.DOTALL)
    expect("E17-3: Probe.Run calls ProbeColumn",
           probe_run is not None and "ProbeColumn(" in probe_run[1])
    expect("E17-3: Probe.Run passes row count to ProbeColumn",
           probe_run is not None and "ctx.Strict, rows" in probe_run[1])

    import xml.etree.ElementTree as ET
    helper = tmp / "engine-minor-t245"
    helper.mkdir()
    artifacts = tmp / "engine-minor-t245-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "EngineMinorT245.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;
using System.Text.Json.Nodes;

static void Assert(bool ok, string label) { if (!ok) throw new Exception(label); }
var F = new List<string>();
void T(bool ok, string label) { if (!ok) F.Add(label); }
static MethodInfo? Method(Type type, string name) =>
    type.GetMethod(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance);

var refreshSignature = new[] { typeof(IReadOnlyList<(string, bool, IReadOnlyList<int>)>) };
var decideRefreshTables = typeof(Refresh).GetMethod(
    "DecideRefreshTables", BindingFlags.NonPublic | BindingFlags.Static, null, refreshSignature, null);
var firstUnsupported = typeof(Refresh).GetMethod(
    "FirstUnsupported", BindingFlags.NonPublic | BindingFlags.Static, null, refreshSignature, null);
T(decideRefreshTables != null, "E13-5 seam DecideRefreshTables missing");
T(firstUnsupported != null, "E13-5 seam FirstUnsupported missing");

var unknown = ("Missing", false, (IReadOnlyList<int>)Array.Empty<int>());
var empty = ("Empty", true, (IReadOnlyList<int>)Array.Empty<int>());
// Refresh supports source types 2 (calculated) and 7 (calculation group).
var mixed = ("Mixed", true, (IReadOnlyList<int>)new[] { 2, 0 });
var calculated = ("Calculated", true, (IReadOnlyList<int>)new[] { 2 });
var calculationGroup = ("CalculationGroup", true, (IReadOnlyList<int>)new[] { 7 });
(string Label, (string, bool, IReadOnlyList<int>)[] Tables, string Decision,
    (string Name, string Reason)? Diagnostic)[] refreshCases =
{
    ("unknown before empty", new[] { unknown, empty }, "UnknownObject", null),
    ("unknown after empty", new[] { empty, unknown }, "UnknownObject", null),
    ("unknown before disallowed source", new[] { unknown, mixed }, "UnknownObject", null),
    ("unknown after disallowed source", new[] { mixed, unknown }, "UnknownObject", null),
    ("empty before disallowed source", new[] { calculated, empty, mixed },
        "Unsupported", ("Empty", "no_partitions")),
    ("disallowed source before empty", new[] { calculated, mixed, empty },
        "Unsupported", ("Mixed", "unsupported_source_type")),
    ("all supported", new[] { calculated, calculationGroup }, "Execute", null),
};
foreach (var (label, tables, expectedDecision, expectedDiagnostic) in refreshCases)
{
    var argsForRefresh = new object[] { tables };
    var decision = decideRefreshTables?.Invoke(null, argsForRefresh)?.ToString();
    if (decideRefreshTables != null)
        T(decision == expectedDecision, $"E13-5 {label}: decision {decision}, expected {expectedDecision}");

    if (firstUnsupported == null) continue;
    // Reflection boxes a populated nullable tuple as its underlying ValueTuple.
    var diagnosticResult = firstUnsupported.Invoke(null, argsForRefresh);
    if (expectedDiagnostic is { } expected)
    {
        var name = diagnosticResult?.GetType().GetField("Item1")?.GetValue(diagnosticResult) as string;
        var reason = diagnosticResult?.GetType().GetField("Item2")?.GetValue(diagnosticResult) as string;
        T(name == expected.Name && reason == expected.Reason,
            $"E13-5 {label}: diagnostic ({name}, {reason}), expected {expected}");
    }
    else
    {
        T(diagnosticResult == null, $"E13-5 {label}: expected no unsupported diagnostic");
    }
    if (decideRefreshTables != null)
        T((decision == "Unsupported") == (diagnosticResult != null), $"E13-5 {label}: decision and diagnostic agree");
}

T(Dax.Cap("abc", 2) == "ab", "control cap");
T(Dax.Cap("abc", 0) == "", "E12-3: Cap zero limit");
T(Dax.Cap("abc", -1) == "", "E12-3: Cap negative limit");
T(Dax.Cap("a\u0001bc", 2) == "ab", "E12-3: Cap strips controls before truncation");
T(Dax.Cap("abcdef") == "abcdef", "E12-3: Cap default limit");
T(Dax.Cap("", 5) == "", "E12-3: Cap empty input");
T(Dax.Cap("abcdef", 3) == "abc", "E12-3: Cap positive limit");

var dmvQueryText = typeof(Dax).Assembly.GetType("PbzEngine.Connect")?.GetMethod(
    "DmvQueryText", BindingFlags.NonPublic | BindingFlags.Static, null,
    new[] { typeof(string), typeof(string[]) }, null);
if (dmvQueryText == null)
{
    T(false, "E04-4 seam DmvQueryText missing");
}
else
{
    (string Dmv, string[] Columns)[] valid =
    {
        ("DBSCHEMA_CATALOGS", new[] { "CATALOG_NAME", "COMPATIBILITY_LEVEL" }),
        ("TMSCHEMA_TABLES", new[] { "ID", "Name", "IsHidden", "IsPrivate", "ShowAsVariationsOnly" }),
        ("TMSCHEMA_COLUMNS", new[] { "ID", "TableID", "ExplicitName", "InferredName", "ExplicitDataType",
            "InferredDataType", "Type", "State", "ErrorMessage", "IsHidden" }),
        ("TMSCHEMA_COLUMNS", new[] { "ID", "Type" }),
        ("TMSCHEMA_MEASURES", new[] { "ID", "TableID", "Name", "State", "ErrorMessage" }),
        ("TMSCHEMA_PARTITIONS", new[] { "TableID", "Name", "State", "ErrorMessage", "RefreshedTime", "Type" }),
        ("TMSCHEMA_PARTITIONS", new[] { "RefreshedTime" }),
        ("TMSCHEMA_PARTITIONS", new[] { "TableID", "Mode" }),
        ("TMSCHEMA_HIERARCHIES", new[] { "TableID", "Name", "State" }),
        ("TMSCHEMA_HIERARCHIES", new[] { "ID", "TableID", "Name" }),
        ("TMSCHEMA_RELATIONSHIPS", new[] { "Name", "FromColumnID", "ToColumnID", "State", "IsActive" }),
        ("TMSCHEMA_RELATIONSHIPS", new[] { "ID", "Name", "FromColumnID", "ToColumnID", "IsActive" }),
        ("TMSCHEMA_MODEL", new[] { "DefaultMode" }),
        ("TMSCHEMA_MODEL", new[] { "ModifiedTime", "StructureModifiedTime" }),
    };
    foreach (var (dmv, columns) in valid)
    {
        string label = $"E04-4 accepts {dmv} ({string.Join(", ", columns)})";
        string expected = $"SELECT {string.Join(", ", columns.Select(column => $"[{column}]"))} FROM $SYSTEM.{dmv}";
        try
        {
            var query = dmvQueryText.Invoke(null, new object[] { dmv, columns }) as string;
            T(!string.IsNullOrEmpty(query), label);
            T(query == expected, $"{label}: exact query text");
        }
        catch (TargetInvocationException ex)
        {
            T(false, $"{label}: threw {ex.InnerException?.GetType().Name}");
        }
    }

    (string? Dmv, string?[]? Columns, string Label)[] invalid =
    {
        ("TMSCHEMA_EVIL", new[] { "Name" }, "TMSCHEMA_EVIL"),
        ("tmschema_tables", new[] { "Name" }, "tmschema_tables"),
        ("DBSCHEMA_CATALOGS_X", new[] { "Name" }, "DBSCHEMA_CATALOGS_X"),
        (null, new[] { "Name" }, "null DMV"),
        ("TMSCHEMA_TABLES", null, "null columns"),
        ("TMSCHEMA_TABLES", Array.Empty<string>(), "empty columns"),
        ("TMSCHEMA_TABLES", new string?[] { null }, "null column"),
        ("TMSCHEMA_TABLES", new[] { "Name\n" }, "trailing newline"),
        ("TMSCHEMA_TABLES", new[] { "Name];x" }, "Name];x"),
        ("TMSCHEMA_TABLES", new[] { "1Name" }, "1Name"),
        ("TMSCHEMA_TABLES", new[] { "" }, "empty column"),
    };
    foreach (var (dmv, columns, label) in invalid)
    {
        try
        {
            dmvQueryText.Invoke(null, new object?[] { dmv, columns });
            T(false, $"E04-4 rejects {label}: returned normally");
        }
        catch (TargetInvocationException ex)
        {
            T(ex.InnerException is InvalidOperationException,
                $"E04-4 rejects {label}: threw {ex.InnerException?.GetType().Name}");
        }
    }
}
var validateBaselineIdentity = typeof(Perf).GetMethod(
    "ValidateBaselineIdentity", BindingFlags.NonPublic | BindingFlags.Static, null,
    new[] { typeof(string), typeof(string) }, null);
if (validateBaselineIdentity == null)
{
    T(false, "E06-6 seam ValidateBaselineIdentity missing");
}
else
{
    (string? Project, string Baseline, bool Reject, string Label)[] identities =
    {
        ("a\nb", "c", true, "rejects LF in project"),
        ("a", "b\nc", true, "rejects LF in baseline"),
        ("a\r", "b", true, "rejects CR in project"),
        ("a", "b\rc", true, "rejects CR in baseline"),
        (null, "b", true, "rejects null project"),
        ("a", " ", true, "rejects whitespace baseline"),
        ("a", "b", false, "accepts valid identity"),
    };
    foreach (var (project, baseline, reject, label) in identities)
    {
        try
        {
            validateBaselineIdentity.Invoke(null, new object?[] { project, baseline });
            T(!reject, $"E06-6 {label}: returned normally");
        }
        catch (TargetInvocationException ex)
        {
            T(reject && ex.InnerException is BadRequestException,
                $"E06-6 {label}: threw {ex.InnerException?.GetType().Name}");
        }
    }
}

var baselineKey = typeof(Perf).GetMethod(
    "BaselineKey", BindingFlags.NonPublic | BindingFlags.Static, null,
    new[] { typeof(string), typeof(string), typeof(string) }, null);
if (baselineKey == null)
{
    T(false, "E06-6 seam BaselineKey missing");
}
else
{
    string? Key(string project, string baseline) =>
        baselineKey.Invoke(null, new object[] { project, baseline, "abc123" }) as string;
    try
    {
        var key = Key("a", "b");
        var otherProject = Key("c", "b");
        var otherBaseline = Key("a", "c");
        T(!string.IsNullOrEmpty(key) && key == Key("a", "b"), "E06-6 key is non-empty and deterministic");
        T(!string.IsNullOrEmpty(otherProject) && key != otherProject, "E06-6 project changes key");
        T(!string.IsNullOrEmpty(otherBaseline) && key != otherBaseline, "E06-6 baseline changes key");
    }
    catch (TargetInvocationException ex)
    {
        T(false, $"E06-6 derives keys for valid identities: threw {ex.InnerException?.GetType().Name}");
    }
}
var sharingViolation = new IOException("x", unchecked((int)0x80070020));
var lockViolation = new IOException("x", unchecked((int)0x80070021));
var accessDenied = new IOException("x", unchecked((int)0x80070005));
var isTransientLogError = typeof(EngineLog).GetMethod(
    "IsTransientLogError", BindingFlags.NonPublic | BindingFlags.Static, null,
    new[] { typeof(IOException) }, null);
T(isTransientLogError != null, "E14-3 seam IsTransientLogError missing");
if (isTransientLogError != null)
{
    T(isTransientLogError.Invoke(null, new object[] { sharingViolation }) is true,
        "E14-3 classifier accepts sharing violation");
    T(isTransientLogError.Invoke(null, new object[] { lockViolation }) is true,
        "E14-3 classifier accepts lock violation");
    T(isTransientLogError.Invoke(null, new object[] { accessDenied }) is false,
        "E14-3 classifier rejects access denied");
    T(isTransientLogError.Invoke(null, new object[] { new IOException("x") }) is false,
        "E14-3 classifier rejects plain IOException");
}

var retryLogWrite = typeof(EngineLog).GetMethod(
    "RetryLogWrite", BindingFlags.NonPublic | BindingFlags.Static, null,
    new[] { typeof(Func<string>), typeof(Action<int>) }, null);
T(retryLogWrite != null, "E14-3 seam RetryLogWrite missing");
if (retryLogWrite != null)
{
    void CheckRetry(string label, Func<int, string?> attempt, string? expectedId,
        int expectedCalls, int expectedSleeps)
    {
        int calls = 0;
        var sleeps = new List<int>();
        Func<string?> op = () => attempt(++calls);
        Action<int> sleep = sleeps.Add;
        try
        {
            var result = retryLogWrite.Invoke(null, new object[] { op, sleep });
            T(Equals(result, expectedId), $"E14-3 {label}: result");
        }
        catch (TargetInvocationException ex)
        {
            T(false, $"E14-3 {label}: threw {ex.InnerException?.GetType().Name}");
        }
        T(calls == expectedCalls, $"E14-3 {label}: expected {expectedCalls} calls, got {calls}");
        T(sleeps.Count == expectedSleeps && sleeps.All(ms => ms == 30),
            $"E14-3 {label}: expected {expectedSleeps} sleeps of 30 ms, got [{string.Join(", ", sleeps)}]");
    }

    CheckRetry("transient then success", call => call == 3 ? "log-id" : throw sharingViolation,
        "log-id", 3, 2);
    CheckRetry("non-transient", _ => throw accessDenied, null, 1, 0);
    CheckRetry("always transient", _ => throw lockViolation, null, 100, 99);
}

var probeColumn = typeof(Probe).GetMethod(
    "ProbeColumn", BindingFlags.NonPublic | BindingFlags.Static, null,
    new[] { typeof(string), typeof(string), typeof(bool), typeof(bool), typeof(bool), typeof(ColStats), typeof(bool) },
    null);
T(probeColumn != null, "E17-3 seam ProbeColumn missing");
if (probeColumn != null)
{
    var statsCases = new ColStats?[]
    {
        null,
        new ColStats { Blanks = 2, Distinct = 12, Negatives = true, Future = false },
        new ColStats { Blanks = 0, Distinct = 3, Negatives = false, Future = true },
    };
    foreach (var stats in statsCases)
    foreach (bool strict in new[] { true, false })
    foreach (var (numeric, date, binary) in new[]
    {
        (false, false, true), (false, false, false), (true, false, false),
        (false, true, false), (true, true, false),
    })
    {
        const string name = "SampleColumn";
        string type = binary ? "Binary" : "SampleType";
        string label = $"E17-3 numeric={numeric}, date={date}, binary={binary}, strict={strict}, blanks={stats?.Blanks}";
        bool missingRequiredStats = stats == null && !binary;
        try
        {
            var result = probeColumn.Invoke(null, new object?[] { name, type, numeric, date, binary, stats, strict })
                as JsonObject;
            if (missingRequiredStats)
            {
                T(false, $"{label}: returned normally with missing stats");
                continue;
            }

            var expected = new JsonObject { ["column"] = name, ["type"] = type };
            if (stats != null)
            {
                expected["has_blanks"] = stats.Blanks > 0;
                if (numeric) expected["has_negatives"] = stats.Negatives;
                if (date) expected["has_future_dates"] = stats.Future;
                if (!strict)
                {
                    expected["blank_bucket"] = Buckets.Share(stats.Blanks, stats.Blanks);
                    expected["card_bucket"] = Buckets.Count(stats.Distinct);
                    if (date) expected["year_span_bucket"] = "none";
                }
            }
            T(JsonNode.DeepEquals(result, expected), $"{label}: exact column shape and values");
        }
        catch (TargetInvocationException ex)
        {
            T(missingRequiredStats && ex.InnerException is EngineException error &&
                error.Class == ErrorClass.OTHER && error.Message == "probe stats missing for column",
                $"{label}: unexpected exception {ex.InnerException?.GetType().Name}");
        }
    }
}
Assert(F.Count == 0, "engine minor t245 failures: " + string.Join("; ", F));
Console.WriteLine("engine minor t245 acceptance passed");
''', "utf-8")
    label = "offline engine minor t245"
    # Global settings also apply to implicit restore and referenced projects. The engine
    # sets BaseOutputPath itself, so override it along with the SDK artifacts layout.
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "EngineMinorT245.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"engine minor t245 build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"engine minor t245 acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"engine minor t245 build {attempt + 1}: source trees unchanged", source_manifests)


def test_value_index_t311(tmp: Path) -> None:
    """Offline .NET acceptance and source pins for value index fixes."""
    index = (S / "engine" / "ValueIndex.cs").read_text("utf-8")
    run = re.search(r"^    public static JsonObject Run\(Req req, Ctx ctx\)\n    \{\n(.*?)^    \}",
                    index, re.MULTILINE | re.DOTALL)
    expect("E08-11: ValueIndex.Run uses StatsNeed",
           run is not None and re.search(r"\bStatsNeed\.", run[1]) is not None)
    policy = re.search(r"^public static class PolicyFile\b.*?^}", index, re.MULTILINE | re.DOTALL)
    load = re.search(r"^    static .*\bLoad\([^\n]*\)\n    \{\n(.*?)^    \}",
                     policy[0], re.MULTILINE | re.DOTALL) if policy else None
    expect("E08-12: PolicyFile.Load calls TryReadBounded",
           load is not None and re.search(r"\bTryReadBounded\s*\(", load[1]) is not None)
    expect("E08-12: PolicyFile has no File.ReadAllText(path)",
           policy is not None and re.search(r"\bFile\.ReadAllText\s*\(\s*path\b", policy[0]) is None)
    expect("E08-14: ValueIndex.Run passes a distinct count comparison to DistinctText",
           run is not None and re.search(r"\bDistinctText\s*\([^;]*?\.Distinct\s*>(?!=)", run[1]) is not None)
    category = re.search(r'if\s*\(cls == "category"\)\s*\{([^}]*)\}', run[1]) if run else None
    expect("E08-14: category truncation sets capped",
           category is not None and re.search(
               r'\bif\s*\(valuesTruncated\)\s*entry\["capped"\]\s*=\s*true\s*;', category[1]) is not None)
    connect = (S / "engine" / "Connect.cs").read_text("utf-8")
    rows = re.search(r"^    public List<object\?\[\]> Rows\([^\n]*\)\n    \{\n(.*?)^    \}",
                     connect, re.MULTILINE | re.DOTALL)
    expect("E08-14: Conn.Rows calls Accumulate with probe disabled",
           rows is not None and re.search(r"\bAccumulate\([^;]*?\bprobe:\s*false\b", rows[1]) is not None)

    import xml.etree.ElementTree as ET
    helper = tmp / "value-index-t311"
    helper.mkdir()
    artifacts = tmp / "value-index-t311-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "ValueIndexT311.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;
using System.Text.RegularExpressions;

static void Assert(bool ok, string label) { if (!ok) throw new Exception(label); }
var F = new List<string>();
void T(bool ok, string label) { if (!ok) F.Add(label); }
MethodInfo? Find(string label, Type type, string name, params Type[] signature)
{
    var method = type.GetMethod(name, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static,
        null, signature, null);
    T(method != null, $"{label}: {name} missing");
    return method;
}

void Check(string label, Action check)
{
    try { check(); }
    catch (Exception ex)
    {
        var error = ex is TargetInvocationException { InnerException: { } inner } ? inner : ex;
        F.Add($"{label}: {error.GetType().Name}: {error.Message}");
    }
}

var table = new TableMeta { Name = "T" };
table.Columns.AddRange(new[]
{
    new ColumnMeta { Table = table, Name = "A", DataType = 2 },
    new ColumnMeta { Table = table, Name = "B", DataType = 6 },
    new ColumnMeta { Table = table, Name = "C", DataType = 9 },
    new ColumnMeta { Table = table, Name = "D", DataType = 17 },
});

var statsNeed = typeof(ColumnStats).Assembly.GetType("PbzEngine.StatsNeed");
T(statsNeed?.IsEnum == true, "E08-11: StatsNeed enum missing");
if (statsNeed is { IsEnum: true })
{
    var buildStats = Find("E08-11", typeof(ColumnStats), "BuildStatsQuery",
        typeof(TableMeta), typeof(List<ColumnMeta>), statsNeed);
    if (buildStats != null)
    {
        foreach (var (flags, expectedAliases, expectedDistinct) in new[]
        {
            ("Full", 11, 3),
            ("DistinctTextOnly, Blanks", 5, 1),
            ("DistinctTextOnly", 2, 1),
            ("Distinct, DistinctTextOnly", 4, 3),
        })
        {
            string label = $"E08-11: {flags}";
            Check(label, () =>
            {
                var need = Enum.Parse(statsNeed, flags);
                var (query, aliases) = ((string, List<string>))buildStats.Invoke(
                    null, new object[] { table, table.Columns, need })!;
                T(aliases.Count == expectedAliases, $"{label} alias count");
                T(Regex.Matches(query, @"\bDISTINCTCOUNTNOBLANK\s*\(").Count == expectedDistinct,
                    $"{label} distinct count");
                if (flags == "DistinctTextOnly")
                    T(!query.Contains("CALCULATE"), $"{label} has no CALCULATE");
                if (flags == "DistinctTextOnly, Blanks")
                    T(!query.Contains("YEAR(") && !query.Contains("MIN("), $"{label} has no YEAR or MIN");
                if (flags == "Distinct, DistinctTextOnly")
                    T(aliases.SequenceEqual(new[] { "r", "d0", "d1", "d2" }), $"{label} aliases");
            });
        }
    }
}

var readBounded = Find("E08-12", typeof(PolicyFile), "TryReadBounded",
    typeof(TextReader), typeof(int), typeof(string).MakeByRefType());
if (readBounded != null)
{
    foreach (var (size, limit, maxRead, expected) in new[]
    {
        (10, 10, int.MaxValue, true),
        (11, 10, int.MaxValue, false),
        (2_000_000, 1_000_000, int.MaxValue, false),
        (10, 10, 3, true),
    })
    {
        string label = $"E08-12: size {size}, limit {limit}, max read {maxRead}";
        Check(label, () =>
        {
            using var reader = new CountingReader(size, maxRead);
            object?[] readArgs = { reader, limit, null };
            bool accepted = (bool)readBounded.Invoke(null, readArgs)!;
            T(accepted == expected, $"{label} acceptance");
            T(reader.Consumed == Math.Min(size, limit + 1), $"{label} consumed count");
            if (expected) T((string?)readArgs[2] == new string('a', size), $"{label} text");
        });
    }
}

var collectWords = Find("E08-13", typeof(ValueIndex), "CollectWords",
    typeof(IEnumerable<string>), typeof(int), typeof(Func<string, string>), typeof(bool));
if (collectWords != null)
{
    foreach (var (words, cap, collide, sourceTruncated, expectedWords, expectedCapped) in new[]
    {
        ("Alice Bob Alice Bob", 10, false, false, new[] { "Alice", "Bob" }, false),
        ("Alice Bob Alice", 2, false, false, new[] { "Alice", "Bob" }, false),
        ("Alice Bob Carol", 2, false, false, new[] { "Alice", "Bob" }, true),
        ("Alice Bob Carol", 1, true, false, new[] { "x" }, false),
        ("Alice Bob", 10, false, true, new[] { "Alice", "Bob" }, true),
    })
    {
        string label = $"E08-13: {words}, cap {cap}, collide {collide}, source truncated {sourceTruncated}";
        Check(label, () =>
        {
            int calls = 0;
            Func<string, string> hmac = word => { calls++; return collide ? "x" : word; };
            var (hmacs, capped) = ((List<string>, bool))collectWords.Invoke(
                null, new object[] { words.Split(' '), cap, hmac, sourceTruncated })!;
            T(hmacs.ToHashSet(StringComparer.Ordinal).SetEquals(expectedWords), $"{label} word set");
            T(capped == expectedCapped, $"{label} capped flag");
            if (cap == 10 && !sourceTruncated) T(calls == 2, $"{label} HMAC call count");
        });
    }
}

var distinctQuery = Find("E08-14", typeof(ValueIndex), "DistinctQuery",
    typeof(ColumnMeta), typeof(int), typeof(bool));
if (distinctQuery != null)
{
    foreach (bool bind in new[] { false, true })
    {
        string label = $"E08-14: DistinctQuery bind {bind}";
        Check(label, () =>
        {
            string query = (string)distinctQuery.Invoke(null, new object[] { table.Columns[0], 50, bind })!;
            T(bind ? query.Contains("TOPN(50") : !query.Contains("TOPN"), label);
        });
    }
}

var distinctSelect = Find("E08-14", typeof(ValueIndex), "DistinctSelect",
    typeof(Func<bool, int, List<string>>), typeof(int), typeof(bool));
if (distinctSelect != null)
{
    foreach (var (bind, stale, expectedCount, expectedTruncated, expectedCalls) in new[]
    {
        (false, false, 10, false, new[] { (false, 51) }),
        (true, false, 50, true, new[] { (true, 50) }),
        (false, true, 50, true, new[] { (false, 51), (true, 50) }),
    })
    {
        string label = $"E08-14: DistinctSelect bind {bind}, stale {stale}";
        Check(label, () =>
        {
            List<string> Values(int count) =>
                Enumerable.Range(0, count).Reverse().Select(i => $"value-{i:D2}").ToList();
            var calls = new List<(bool, int)>();
            Func<bool, int, List<string>> fetch = (bounded, limit) =>
            {
                calls.Add((bounded, limit));
                if (bounded) return Values(50);
                if (stale) return Values(51).Select(value => "stale-" + value).ToList();
                return Values(10);
            };
            var result = (ValueTuple<List<string>, bool>)distinctSelect.Invoke(null, new object[] { fetch, 50, bind })!;
            T(calls.SequenceEqual(expectedCalls), $"{label} fetch calls");
            T(result.Item1.SequenceEqual(Values(expectedCount).OrderBy(value => value, StringComparer.Ordinal)),
                $"{label} sorted values");
            T(result.Item2 == expectedTruncated, $"{label} truncated");
        });
    }
}

Assert(F.Count == 0, "value index t311 failures: " + string.Join("; ", F));
Console.WriteLine("value index t311 acceptance passed");

sealed class CountingReader(int length, int maxRead) : TextReader
{
    public int Consumed { get; private set; }

    public override int Read() => Consumed < length ? ReadChar() : -1;

    int ReadChar()
    {
        Consumed++;
        return 'a';
    }

    public override int Read(char[] buffer, int index, int count) => Read(buffer.AsSpan(index, count));

    public override int Read(Span<char> buffer)
    {
        int count = Math.Min(Math.Min(buffer.Length, maxRead), length - Consumed);
        buffer[..count].Fill('a');
        Consumed += count;
        return count;
    }
}
''', "utf-8")
    label = "offline value index t311"
    # Global settings also apply to implicit restore and referenced projects. The engine
    # sets BaseOutputPath itself, so override it along with the SDK artifacts layout.
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "ValueIndexT311.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"value index t311 build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"value index t311 acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"value index t311 build {attempt + 1}: source trees unchanged", source_manifests)


def test_engine_minor_t245_split2(tmp: Path) -> None:
    """Offline .NET acceptance and source pins for engine minor fixes, split 2."""
    engine = S / "engine"
    value_index = (engine / "ValueIndex.cs").read_text("utf-8")
    doc = "\n".join(line.strip() for line in value_index.splitlines() if line.lstrip().startswith("///"))
    expect("E08-18: ValueIndex documents version 2",
           "v2:" in doc or "version 2" in doc.lower())
    expect("E08-18: ValueIndex drops v1.1 wording", "v1.1" not in value_index)
    run = re.search(r"^    public static JsonObject Run\(Req req, Ctx ctx\)\n    \{\n(.*?)^    \}",
                    value_index, re.MULTILINE | re.DOTALL)
    expect("E08-18: ValueIndex.Run calls RequirePrivateDir once",
           run is not None and run[1].count("RequirePrivateDir()") == 1)
    expect("E08-18: ValueIndex uses LinkGuard.IsLinkDeep", "LinkGuard.IsLinkDeep" in value_index)

    boundary = (engine / "boundary-tests" / "Program.cs").read_text("utf-8")
    deps = (engine / "Deps.cs").read_text("utf-8")
    expect("E16-3: boundary tests use DepsScrub",
           "DepsScrub" in boundary and "v as string" not in boundary)
    expect("E16-3: Deps uses DepsScrub", "DepsScrub" in deps and "Convert.ToString" not in deps)

    import xml.etree.ElementTree as ET
    helper = tmp / "engine-minor-t245-split2"
    helper.mkdir()
    artifacts = tmp / "engine-minor-t245-split2-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "EngineMinorT245Split2.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Globalization;
using System.Reflection;

static void Assert(bool ok, string label) { if (!ok) throw new Exception(label); }
var F = new List<string>();
void T(bool ok, string label) { if (!ok) F.Add(label); }

var isNameLike = typeof(ValueIndex).GetMethod("IsNameLikeColumn",
    BindingFlags.NonPublic | BindingFlags.Static, null, new[] { typeof(string) }, null);
if (isNameLike == null)
{
    T(false, "E08-7 seam IsNameLikeColumn missing");
}
else
{
    string[] matches =
    {
        "Name", "CustomerName", "Customer Name", "Username", "fullname", "Owner", "accountowner",
        "project_pm", "PM", "PMName", "Sales Lead", "Lead", "MemberId", "Employee Name",
        "USER", "contact_email", "Lead Time Owner", "LeadTimeOwner",
    };
    string[] nonMatches =
    {
        "Tournament", "Remember", "Lead Time", "LeadTime", "PMO", "Title", "Email", "Capacity",
        "Username2x", "Namesake",
    };
    foreach (string column in matches)
        T(isNameLike.Invoke(null, new object[] { column }) is true, $"E08-7 matches {column}");
    foreach (string column in nonMatches)
        T(isNameLike.Invoke(null, new object[] { column }) is false, $"E08-7 excludes {column}");

    var previousCulture = Thread.CurrentThread.CurrentCulture;
    try
    {
        try { Thread.CurrentThread.CurrentCulture = CultureInfo.GetCultureInfo("tr-TR"); }
        catch (CultureNotFoundException) { }
        foreach (string column in new[] { "SUPERVISOR", "ASSIGNEE" })
            T(isNameLike.Invoke(null, new object[] { column }) is true, $"E08-7 culture match {column}");
    }
    finally { Thread.CurrentThread.CurrentCulture = previousCulture; }
}

static EngineTrace NewTrace() => (EngineTrace)Activator.CreateInstance(typeof(EngineTrace),
    BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public, null, null, null)!;

static Exception? Capture(Action action)
{
    try { action(); return null; }
    catch (TargetInvocationException ex) { return ex.InnerException; }
    catch (Exception ex) { return ex; }
}

using (var fresh = NewTrace())
    T(Capture(fresh.Arm) == null, "E11-2 fresh trace can arm");

{
    var trace = NewTrace();
    const BindingFlags instancePrivate = BindingFlags.Instance | BindingFlags.NonPublic;
    var traceType = typeof(EngineTrace);
    var captureToken = traceType.GetMethod("CaptureToken", instancePrivate, null, Type.EmptyTypes, null);
    var admit = traceType.GetMethod("Admit", instancePrivate, null,
        new[] { typeof(EngineTrace.Hit), typeof(int) }, null);
    T(captureToken != null, "E11-2 seam CaptureToken missing");
    T(admit != null, "E11-2 seam Admit missing");

    traceType.GetProperty(nameof(EngineTrace.Started))!.SetValue(trace, true);
    var hits = (List<EngineTrace.Hit>)traceType.GetField("_hits", instancePrivate)!.GetValue(trace)!;
    var hit = new EngineTrace.Hit();
    T(Capture(trace.Arm) == null, "E11-2 trace can arm before Dispose");
    var token = captureToken?.Invoke(trace, null);
    hits.Add(hit);
    trace.Dispose();

    T(!trace.Started, "E11-2 Dispose resets Started");
    T(hits.Count == 0, "E11-2 Dispose clears hits");
    if (admit != null && captureToken != null)
    {
        T(admit.Invoke(trace, new object?[] { hit, token }) is false, "E11-2 rejects stale token");
        T(hits.Count == 0, "E11-2 rejected hit does not repopulate buffer");
    }
    T(Capture(trace.Arm) is ObjectDisposedException, "E11-2 Arm throws after Dispose");
    T(Capture(() => trace.Collect(0, null)) is ObjectDisposedException, "E11-2 Collect throws after Dispose");
    T(Capture(trace.Dispose) == null, "E11-2 repeated Dispose succeeds");
}
Assert(F.Count == 0, "engine minor t245 split2 failures: " + string.Join("; ", F));
Console.WriteLine("engine minor t245 split2 acceptance passed");
''', "utf-8")
    label = "offline engine minor t245 split2"
    # Global settings also apply to implicit restore and referenced projects. The engine
    # sets BaseOutputPath itself, so override it along with the SDK artifacts layout.
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "EngineMinorT245Split2.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"engine minor t245 split2 build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"engine minor t245 split2 acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"engine minor t245 split2 build {attempt + 1}: source trees unchanged", source_manifests)


def test_tmdl_cleanup(tmp: Path) -> None:
    """Offline .NET acceptance: exercise TMDL snapshot cleanup on Windows.

    Requires the Windows .NET SDK; no Desktop connection or engine process.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "tmdl-cleanup"
    helper.mkdir()
    artifacts = tmp / "tmdl-cleanup-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "TmdlCleanup.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using System.Collections;
using System.Diagnostics;
using System.Reflection;
using PbzEngine;

var failures = new List<string>();
void T(bool ok, string label) { if (!ok) { failures.Add(label); Console.WriteLine("FAIL: " + label); } }

Type tv = typeof(TmdlValidate);
MethodInfo sweepM = tv.GetMethod("SweepSnapshots", BindingFlags.NonPublic | BindingFlags.Static)!;
MethodInfo cleanupM = tv.GetMethod("CleanupSnapshot", BindingFlags.NonPublic | BindingFlags.Static)!;
FieldInfo activeF = tv.GetField("ActiveSnapshots", BindingFlags.NonPublic | BindingFlags.Static)!;
FieldInfo? hookF = tv.GetField("DuringSnapshotCleanupForTests",
    BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static);
var activeDict = (IDictionary)activeF.GetValue(null)!;
var root = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
var folder = Path.Combine(root, "candidate");

static string Marker(string tree) => tree + ".pbz-owner";
static FileStream OpenMarker(string tree) =>
    new(Marker(tree), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
static bool CanOpenMarker(string tree)
{
    try { using var stream = OpenMarker(tree); return true; }
    catch (IOException) { return false; }
    catch (UnauthorizedAccessException) { return false; }
}
static bool IsReadOnly(string path) => (File.GetAttributes(path) & FileAttributes.ReadOnly) != 0;
static void SetReadOnly(string path) => File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);

static string MakeTree(string parent, string name, int fileCount)
{
    var tree = Directory.CreateDirectory(Path.Combine(parent, name)).FullName;
    var dirs = Enumerable.Range(0, 4)
        .Select(i => Directory.CreateDirectory(Path.Combine(tree, "files-" + i)).FullName).ToArray();
    for (int i = 0; i < fileCount; i++)
        File.WriteAllText(Path.Combine(dirs[i % dirs.Length], i + ".txt"), "snapshot");
    return tree;
}
static string MkStale(string privateDir, string name, int fileCount)
{
    var tree = MakeTree(privateDir, name, fileCount);
    File.WriteAllText(Marker(tree), "owner");
    return tree;
}
static (bool ok, string output) RunCommand(ProcessStartInfo start)
{
    start.UseShellExecute = false;
    start.RedirectStandardOutput = true;
    start.RedirectStandardError = true;
    try
    {
        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(60000))
        {
            try { process.Kill(true); } catch { }
            return (false, "command timed out after 60s: " + start.FileName);
        }
        return (process.ExitCode == 0, stdout.GetAwaiter().GetResult() + stderr.GetAwaiter().GetResult());
    }
    catch (Exception ex) { return (false, ex.ToString()); }
}
static (bool ok, string output) MakeJunction(string link, string target) =>
    RunCommand(new ProcessStartInfo("cmd.exe", $"/d /c mklink /J \"{link}\" \"{target}\""));
static (bool ok, string output) Icacls(params string[] args)
{
    var start = new ProcessStartInfo("icacls.exe");
    foreach (var arg in args) start.ArgumentList.Add(arg);
    return RunCommand(start);
}
static bool IsLinkEntry(string path)
{
    try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
    catch { return false; }
}
static string AttrTag(string path)
{
    try { return ((int)File.GetAttributes(path)).ToString(); }
    catch { return "err"; }
}
static List<string> SnapshotState(string root)
{
    var entries = new List<string>();
    void Visit(string dir)
    {
        foreach (var path in Directory.EnumerateFileSystemEntries(dir))
        {
            var relative = Path.GetRelativePath(root, path);
            if (IsLinkEntry(path)) entries.Add(relative + "|link|" + AttrTag(path));
            else if (Directory.Exists(path))
            {
                entries.Add(relative + "|dir|" + AttrTag(path));
                Visit(path);
            }
            else entries.Add(relative + "|file|" + AttrTag(path) + "|" + File.ReadAllText(path));
        }
    }
    entries.Add(".|root|" + AttrTag(root));
    Visit(root);
    entries.Sort(StringComparer.Ordinal);
    return entries;
}
static void ForceDelete(string root)
{
    // Delete reparse points by name, before clearing attributes on real entries.
    void Prepare(string path)
    {
        try
        {
            var attrs = File.GetAttributes(path);
            bool directory = (attrs & FileAttributes.Directory) != 0;
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                if (directory) Directory.Delete(path, false);
                else File.Delete(path);
                return;
            }
            if ((attrs & FileAttributes.ReadOnly) != 0)
                File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
            if (directory)
                foreach (var child in Directory.EnumerateFileSystemEntries(path)) Prepare(child);
            else File.Delete(path);
        }
        catch { }
    }
    Prepare(root);
    try { if (!IsLinkEntry(root) && Directory.Exists(root)) Directory.Delete(root, true); }
    catch { }
}
static void DeleteMarker(string tree)
{
    try { File.Delete(Marker(tree)); }
    catch { }
}
static Exception Unwrap(Exception ex)
{
    if (ex is AggregateException aggregate && aggregate.InnerExceptions.Count == 1)
        return Unwrap(aggregate.InnerExceptions[0]);
    if (ex is TargetInvocationException invocation && invocation.InnerException is Exception inner)
        return Unwrap(inner);
    return ex;
}
void Case(string name, Action body)
{
    try { body(); }
    catch (Exception ex)
    {
        var failure = Unwrap(ex);
        T(false, name + " harness exception: " + failure.GetType().Name);
        Console.WriteLine(failure);
    }
}
void Sweep(string privateDir) => sweepM.Invoke(null, new object[] { privateDir, folder });
Task StartSweep(string privateDir) => Task.Run(() => Sweep(privateDir));
bool JoinSweep(Task task)
{
    bool done;
    try { done = task.Wait(TimeSpan.FromSeconds(30)); }
    catch (Exception ex)
    {
        T(false, "E05-1 harness: sweep threw " + Unwrap(ex));
        done = task.IsCompleted;
    }
    if (done) return true;
    T(false, "E05-1 harness: sweep did not finish in 30s");
    // Never let a live sweep run into later cases or teardown: if it is
    // still running after a further bounded wait, end the helper process.
    try { done = task.Wait(TimeSpan.FromSeconds(120)); }
    catch (Exception ex)
    {
        T(false, "E05-1 harness: sweep threw " + Unwrap(ex));
        done = task.IsCompleted;
    }
    if (done) return true;
    T(false, "E05-1 harness: sweep still running after 150s; aborting helper");
    Environment.Exit(1);
    return false;
}
bool Cleanup(string tree, FileStream? lease, string label)
{
    try { cleanupM.Invoke(null, new object?[] { tree, lease }); return true; }
    catch (Exception ex)
    {
        Console.WriteLine(label + " :: " + Unwrap(ex));
        return false;
    }
}

void LeaseReproduction()
{
    var pd = Path.Combine(root, "lease-repro");
    if (hookF != null)
    {
        var tree = MkStale(pd, "tmdl-validate-e05-1", 20);
        using var entered = new ManualResetEventSlim();
        using var releaseEv = new ManualResetEventSlim();
        bool timedOut = false;
        Exception? hookFailure = null;
        Action<string> del = _ =>
        {
            try
            {
                entered.Set();
                timedOut = !releaseEv.Wait(TimeSpan.FromSeconds(30));
            }
            catch (Exception ex) { hookFailure = ex; }
        };
        string probeOutcome = "no signal";
        hookF.SetValue(null, del);
        Task? task = null;
        bool signaled = false;
        bool joined = false;
        try
        {
            task = StartSweep(pd);
            signaled = entered.Wait(TimeSpan.FromSeconds(30));
            if (!signaled)
                T(false, "E05-1 harness: cleanup entered signal not observed");
            else
            {
                try { using var stream = OpenMarker(tree); probeOutcome = "success"; }
                catch (IOException ex) when ((uint)ex.HResult == 0x80070020) { probeOutcome = "sharing"; }
                catch (Exception ex) { probeOutcome = "inconclusive:" + ex.GetType().Name; }
            }
        }
        catch (Exception) when (task is null)
        {
            // Report the failed start after resetting the hook.
        }
        finally
        {
            releaseEv.Set();
            hookF.SetValue(null, null);
            if (task != null) joined = JoinSweep(task);
        }
        if (task is null)
        {
            T(false, "E05-1 harness: sweep did not start");
            return;
        }
        if (!joined || !signaled) return;
        if (hookFailure != null) T(false, "E05-1 harness: hook threw " + hookFailure);
        if (timedOut) T(false, "E05-1 harness: hook window timed out");
        else if (probeOutcome == "success")
            T(false, Directory.Exists(tree) ? "E05-1: cleanup did not complete"
                : "E05-1: marker exclusively openable during cleanup (lease not held)");
        else if (probeOutcome == "sharing")
            T(!Directory.Exists(tree), "E05-1: conclusive sharing denial observed but tree not deleted");
        else T(false, "E05-1 harness: probe inconclusive (" + probeOutcome + ")");
    }
    else
    {
        var tree = MkStale(pd, "tmdl-validate-e05-1", 5000);
        var deadline = Stopwatch.StartNew();
        var task = StartSweep(pd);
        bool conclusiveViolation = false;
        bool joined = false;
        try
        {
            while (!task.IsCompleted && deadline.Elapsed < TimeSpan.FromSeconds(180))
            {
                bool claimBefore = activeDict.Contains(tree);
                if (claimBefore)
                {
                    bool success = false;
                    bool existsWhileHolding = false;
                    try
                    {
                        using (var stream = OpenMarker(tree))
                        {
                            existsWhileHolding = Directory.Exists(tree);
                        }
                        success = true;
                    }
                    catch (Exception) { }
                    bool claimAfter = activeDict.Contains(tree);
                    conclusiveViolation = success && existsWhileHolding && claimAfter;
                    if (conclusiveViolation) break;
                }
                Thread.Sleep(1);
            }
        }
        finally { joined = JoinSweep(task); }
        if (!joined) return;
        if (Directory.Exists(tree))
            T(false, "E05-1: cleanup did not complete");
        else if (conclusiveViolation)
            T(false, "E05-1: marker exclusively openable during cleanup (lease not held)");
        else T(false, "E05-1 harness: observation inconclusive");
    }
}

void LinkedTree(string name, string outsideName, string subdir, string prefix)
{
    var snap = Path.Combine(root, name);
    var outside = Path.Combine(root, outsideName);
    var link = Path.Combine(snap, subdir, "link");
    var victim = Path.Combine(outside, "victim.txt");
    var realSub = Path.Combine(outside, "realsub");
    var own = Path.Combine(snap, "own.txt");
    try
    {
        Directory.CreateDirectory(Path.Combine(snap, subdir));
        Directory.CreateDirectory(realSub);
        File.WriteAllText(victim, "victim");
        SetReadOnly(victim);
        SetReadOnly(realSub);
        var (ok, output) = MakeJunction(link, outside);
        if (!ok)
        {
            foreach (var dependent in new[]
            {
                "cleanup of linked tree returns without throwing",
                "victim attributes cleared through descendant link",
                "outside subdirectory attributes cleared through descendant link",
                "refused cleanup modified in-tree file",
                "refused cleanup changed tree entries",
                "refused cleanup removed tree or marker"
            })
                T(false, prefix + dependent + " :: junction creation failed: " + output);
            return;
        }
        File.WriteAllText(own, "own");
        SetReadOnly(own);
        File.WriteAllText(Marker(snap), "owner");

        var before = SnapshotState(snap);
        var markerContent = File.ReadAllText(Marker(snap));
        var markerAttrs = AttrTag(Marker(snap));
        var victimAttrs = File.GetAttributes(victim) & FileAttributes.ReadOnly;
        var realSubAttrs = File.GetAttributes(realSub) & FileAttributes.ReadOnly;
        var victimContent = File.ReadAllText(victim);
        var ownContent = File.ReadAllText(own);
        var label = prefix + "cleanup of linked tree returns without throwing";
        T(Cleanup(snap, null, label), label);
        T(File.Exists(victim) && File.ReadAllText(victim) == victimContent && victimAttrs != 0 && IsReadOnly(victim),
            prefix + "victim attributes cleared through descendant link");
        T(Directory.Exists(realSub) && realSubAttrs != 0 && IsReadOnly(realSub),
            prefix + "outside subdirectory attributes cleared through descendant link");
        T(File.Exists(own) && File.ReadAllText(own) == ownContent && IsReadOnly(own),
            prefix + "refused cleanup modified in-tree file");
        T(IsLinkEntry(link) && before.SequenceEqual(SnapshotState(snap)),
            prefix + "refused cleanup changed tree entries");
        T(File.Exists(Marker(snap)) && File.ReadAllText(Marker(snap)) == markerContent && AttrTag(Marker(snap)) == markerAttrs && Directory.Exists(snap),
            prefix + "refused cleanup removed tree or marker");
    }
    finally
    {
        ForceDelete(snap);
        ForceDelete(outside);
        DeleteMarker(snap);
    }
}

try
{
    Directory.CreateDirectory(folder);
    Case("E05-1", LeaseReproduction);
    Case("E05-1 completion control", () =>
    {
        var pd = Path.Combine(root, "done");
        var tree = MkStale(pd, "tmdl-validate-done", 50);
        Sweep(pd);
        T(!Directory.Exists(tree) && !File.Exists(Marker(tree)) && !activeDict.Contains(tree),
            "E05-1 control: plain stale tree fully cleaned");
    });
    Case("E05-1 live-owner control", () =>
    {
        var pd = Path.Combine(root, "owned");
        var tree = MkStale(pd, "tmdl-validate-owned", 10);
        var held = OpenMarker(tree);
        try
        {
            Sweep(pd);
            T(Directory.Exists(tree) && File.Exists(Marker(tree)), "E05-1 control: live-owned tree skipped");
            bool heldUsable;
            try { heldUsable = held.CanRead && held.Length >= 0; } catch { heldUsable = false; }
            T(heldUsable, "E05-1 control: live-owner handle unaffected by sweep");
        }
        finally { held.Dispose(); }
    });
    Case("E05-1 missing-marker control", () =>
    {
        var pd = Path.Combine(root, "unowned");
        var tree = MakeTree(pd, "tmdl-validate-unowned", 10);
        Sweep(pd);
        T(Directory.Exists(tree), "E05-1 control: unowned tree without marker left alone");
    });
    Case("E05-1 in-process-claim control", () =>
    {
        var pd = Path.Combine(root, "claimed");
        var tree = MkStale(pd, "tmdl-validate-claimed", 10);
        activeDict[tree] = (byte)0;
        try
        {
            Sweep(pd);
            T(Directory.Exists(tree), "E05-1 control: in-process claimed tree left alone");
            T(activeDict.Contains(tree), "E05-1 control: pre-existing claim preserved");
        }
        finally { activeDict.Remove(tree); }
        T(CanOpenMarker(tree), "E05-1 control: failed claim released its stream");
    });
    Case("E05-2", () => LinkedTree("snap-repro", "outside-repro", "sub", "E05-2: "));
    Case("E05-2 depth", () => LinkedTree("snap-depth", "outside-depth", Path.Combine("a", "b"), "E05-2 depth: "));
    Case("E05-2 plain-tree control", () =>
    {
        var snap = MkStale(root, "snap-plain", 4);
        foreach (var file in Directory.EnumerateFiles(snap, "*.txt", SearchOption.AllDirectories))
            SetReadOnly(file);
        using var lease = OpenMarker(snap);
        const string label = "E05-2 control: plain tree cleaned with lease";
        T(Cleanup(snap, lease, label) && !Directory.Exists(snap) && !File.Exists(Marker(snap)), label);
        T(!lease.CanRead, "E05-2 control: cleanup disposed the passed lease");
    });
    Case("E05-2 scan failure", () =>
    {
        var snap = Path.Combine(root, "snap-scanfail");
        var denied = Path.Combine(snap, "denied");
        const string attrLabel = "E05-2 scan failure: root attribute cleared before scan error";
        bool denyApplied = false;
        try
        {
            Directory.CreateDirectory(denied);
            SetReadOnly(snap);
            File.WriteAllText(Path.Combine(snap, "keep.txt"), "keep");
            File.WriteAllText(Marker(snap), "owner");
            var (ok, output) = Icacls(denied, "/deny", "*S-1-1-0:(RD)");
            if (!ok)
            {
                T(false, attrLabel + " :: icacls failed: " + output);
                return;
            }
            denyApplied = true;
            bool denialArmed = false;
            try { Directory.EnumerateFileSystemEntries(denied).ToList(); }
            catch (UnauthorizedAccessException) { denialArmed = true; }
            T(denialArmed, "E05-2 scan failure: denial armed (enumeration throws)");
            if (!denialArmed) return;

            activeDict[snap] = (byte)0;
            using var lease = OpenMarker(snap);
            const string label = "E05-2 scan failure: cleanup returns without throwing";
            T(Cleanup(snap, lease, label), label);
            T(Directory.Exists(snap) && IsReadOnly(snap), attrLabel);
            T(File.Exists(Marker(snap)) && !lease.CanRead && CanOpenMarker(snap),
                "E05-2 scan failure: tree and marker retained, lease released");
            T(!activeDict.Contains(snap), "E05-2 scan failure: claim removed after scan error");
        }
        finally
        {
            activeDict.Remove(snap);
            if (denyApplied)
            {
                var (rmOk, rmOutput) = Icacls(denied, "/remove:d", "*S-1-1-0");
                if (!rmOk) T(false, "E05-2 scan failure: deny ACE removal failed: " + rmOutput);
            }
            ForceDelete(snap);
            DeleteMarker(snap);
        }
    });
    Case("E05-2 refusal outcome control", () =>
    {
        var snap = Path.Combine(root, "snap-dangling");
        var sub = Path.Combine(snap, "sub");
        var link = Path.Combine(sub, "link");
        var outside = Path.Combine(root, "outside-dangling");
        const string label = "E05-2 control: dangling-junction tree retained without throwing";
        try
        {
            Directory.CreateDirectory(sub);
            Directory.CreateDirectory(outside);
            File.WriteAllText(Marker(snap), "owner");
            var (ok, output) = MakeJunction(link, outside);
            if (!ok)
            {
                T(false, label + " :: junction creation failed: " + output);
                return;
            }
            ForceDelete(outside);
            if (Directory.Exists(outside))
            {
                T(false, label + " :: setup: junction target was not removed");
                return;
            }
            T(Cleanup(snap, null, label) && Directory.Exists(snap) && File.Exists(Marker(snap)), label);
        }
        finally
        {
            try { Directory.Delete(link, false); }
            catch { }
            ForceDelete(snap);
            ForceDelete(outside);
            DeleteMarker(snap);
        }
    });
    Case("class mixed sweep", () =>
    {
        var pd = Path.Combine(root, "mixed");
        var clean = MkStale(pd, "tmdl-validate-mix-clean", 50);
        var owned = MkStale(pd, "tmdl-validate-mix-owned", 10);
        var linked = MkStale(pd, "tmdl-validate-mix-linked", 10);
        var outside = Path.Combine(root, "outside-mix");
        var victim = Path.Combine(outside, "victim.txt");
        const string linkedLabel = "class: linked stale tree refused whole in mixed sweep";
        try
        {
            Directory.CreateDirectory(outside);
            File.WriteAllText(victim, "mixed victim");
            SetReadOnly(victim);
            var sub = Directory.CreateDirectory(Path.Combine(linked, "sub")).FullName;
            var linkedOwn = Directory.EnumerateFiles(linked, "*.txt", SearchOption.AllDirectories).First();
            SetReadOnly(linkedOwn);
            var (ok, output) = MakeJunction(Path.Combine(sub, "link"), outside);
            if (!ok)
            {
                T(false, linkedLabel + " :: junction creation failed: " + output);
                T(false, "class: outside victim modified in mixed sweep :: junction creation failed: " + output);
            }
            var ownedMarkerContent = File.ReadAllText(Marker(owned));
            var ownedMarkerAttrs = AttrTag(Marker(owned));
            var held = OpenMarker(owned);
            try
            {
                var ownedBefore = SnapshotState(owned);
                var linkedBefore = SnapshotState(linked);
                var linkedMarkerContent = File.ReadAllText(Marker(linked));
                var linkedMarkerAttrs = AttrTag(Marker(linked));
                var victimAttrs = File.GetAttributes(victim) & FileAttributes.ReadOnly;
                var victimContent = File.ReadAllText(victim);
                Sweep(pd);
                T(!Directory.Exists(clean) && !File.Exists(Marker(clean)),
                    "class: clean stale tree cleaned in mixed sweep");
                T(Directory.Exists(owned) && ownedBefore.SequenceEqual(SnapshotState(owned)) && File.Exists(Marker(owned)),
                    "class: live-owned tree untouched in mixed sweep");
                bool heldUsable;
                try { heldUsable = held.CanRead && held.Length >= 0; } catch { heldUsable = false; }
                T(heldUsable, "class: live-owner handle unaffected in mixed sweep");
                if (ok)
                {
                    T(Directory.Exists(linked) && linkedBefore.SequenceEqual(SnapshotState(linked)) && File.Exists(Marker(linked))
                        && File.ReadAllText(Marker(linked)) == linkedMarkerContent && AttrTag(Marker(linked)) == linkedMarkerAttrs,
                        linkedLabel);
                    T(File.Exists(victim) && File.ReadAllText(victim) == victimContent && victimAttrs != 0 && IsReadOnly(victim),
                        "class: outside victim modified in mixed sweep");
                }
                T(!activeDict.Contains(clean) && !activeDict.Contains(owned) && !activeDict.Contains(linked),
                    "class: claims removed after mixed sweep");
            }
            finally { held.Dispose(); }
            T(File.Exists(Marker(owned)) && File.ReadAllText(Marker(owned)) == ownedMarkerContent && AttrTag(Marker(owned)) == ownedMarkerAttrs,
                "class: live-owned marker unchanged in mixed sweep");
        }
        finally
        {
            foreach (var tree in new[] { clean, owned, linked })
            {
                ForceDelete(tree);
                DeleteMarker(tree);
            }
            ForceDelete(outside);
        }
    });
}
finally { ForceDelete(root); }

Console.WriteLine(failures.Count == 0 ? "tmdl cleanup acceptance passed" : $"tmdl cleanup acceptance FAILED ({failures.Count})");
return failures.Count == 0 ? 0 : 1;
''', "utf-8")
    label = "offline tmdl cleanup: lease retention, descendant-link refusal and scan failure"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "TmdlCleanup.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"tmdl cleanup build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"tmdl cleanup acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"tmdl cleanup build {attempt + 1}: source trees unchanged", source_manifests)


def test_truncation_seams(tmp: Path) -> None:
    """Offline .NET acceptance: truncation disclosure seams (Connect.Accumulate/CappedRows, Memory coverage, TmdlValidate.CapEntries).

    Requires the Windows .NET SDK; no Desktop connection.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "truncation-seams"
    helper.mkdir()
    artifacts = tmp / "truncation-seams-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "TruncationSeams.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;
using System.Text.Json.Nodes;

static void Assert(bool ok, string label) { if (!ok) throw new Exception(label); }
var t106Failures = new List<string>();
void T106(bool ok, string label) { if (!ok) t106Failures.Add(label); }

var asm = typeof(Conn).Assembly;
Type? connectType = asm.GetType("PbzEngine.Connect");
const BindingFlags SF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;
const BindingFlags IF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance;
// Exact-signature resolution: candidates are matched by name, binding flags, exact declared
// parameter types, and exact return type, with open generic methods excluded. The default
// reflection binder is never asked to choose an overload (it would accept widened parameter
// types, and invoking an open generic would throw outside the harness's catches). A missing
// or mismatched seam resolves to null, so every check below fails as a collected label and
// the invocation helpers only ever receive validated methods.
static MethodInfo? Resolve(Type type, string name, BindingFlags flags, Type ret, params Type[] ps) =>
    type.GetMethods(flags).FirstOrDefault(m => m.Name == name && !m.IsGenericMethodDefinition
        && m.ReturnType == ret && m.GetParameters().Select(p => p.ParameterType).SequenceEqual(ps));
var accumulateM = connectType is null ? null : Resolve(connectType, "Accumulate", SF,
    typeof((List<object?[]>, bool)), typeof(Func<bool>), typeof(Func<object?[]>), typeof(int), typeof(bool));
var cappedM = connectType is null ? null : Resolve(connectType, "CappedRows", SF,
    typeof((List<object?[]>, bool)), typeof(Func<bool>), typeof(Func<object?[]>), typeof(int));
var storageColsM = Resolve(typeof(Conn), "StorageColumnsFor", SF, typeof(string[]), typeof(string));
var isSmallM = Resolve(typeof(Memory), "IsSmallModel", SF, typeof(bool), typeof(long), typeof(bool));
var storageType = typeof(Memory).GetNestedType("Storage", BindingFlags.Public | BindingFlags.NonPublic);
var addCoverageM = storageType is null ? null : Resolve(typeof(Memory), "AddCoverage", SF,
    typeof(void), typeof(JsonObject), storageType);
var capEntriesM = Resolve(typeof(TmdlValidate), "CapEntries", SF,
    typeof((List<JsonObject>, bool)), typeof(IEnumerable<JsonObject>), typeof(int));

static (Func<bool> Adv, Func<object?[]> Cur, Func<int> Advances, Func<int> Materialized)
    MakeSrc(int rows, int throwAtAdvance = -1, int throwAtMaterialize = -1)
{
    int advances = 0, materialized = 0;
    bool Adv()
    {
        advances++;
        if (advances == throwAtAdvance) throw new InvalidOperationException("advance boom");
        return advances <= rows;
    }
    object?[] Cur()
    {
        materialized++;
        if (materialized == throwAtMaterialize) throw new InvalidOperationException("materialize boom");
        return new object?[] { materialized };
    }
    return (Adv, Cur, () => advances, () => materialized);
}

static (List<object?[]> Rows, bool Truncated) InvokeAccum(MethodInfo m, object?[] args)
{
    var result = m.Invoke(null, args)!;
    var type = result.GetType();
    return ((List<object?[]>)type.GetField("Item1")!.GetValue(result)!,
        (bool)type.GetField("Item2")!.GetValue(result)!);
}

static (List<object?[]> Rows, bool Truncated)? TryAccum(MethodInfo? m, object?[] args)
{
    if (m is null) return null;
    try { return InvokeAccum(m, args); }
    catch (TargetInvocationException) { return null; }
}

static bool Throws<T>(MethodInfo? m, object?[] args, string? message = null) where T : Exception
{
    if (m is null) return false;
    try { m.Invoke(null, args); return false; }
    catch (TargetInvocationException ex)
    {
        return ex.InnerException is T inner && (message is null || inner.Message == message);
    }
}

T106(accumulateM?.ReturnType == typeof((List<object?[]>, bool))
    && cappedM?.ReturnType == typeof((List<object?[]>, bool)), "E04-6: Connect.Accumulate/CappedRows seam present");

// Each result check fails independently when reflection finds no method.
var src = MakeSrc(3);
var result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 10, false });
T106(result?.Rows.Count == 3, "E04-6 accumulate probe-off under-cap: rows");
T106(result?.Truncated == false, "E04-6 accumulate probe-off under-cap: not truncated");
T106(result.HasValue && src.Materialized() == 3, "E04-6 accumulate probe-off under-cap: materializations");

src = MakeSrc(5);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 5, false });
T106(result?.Rows.Count == 5, "E04-6 accumulate probe-off at-cap: rows");
T106(result.HasValue && src.Advances() == 5, "E04-6 accumulate probe-off at-cap: no advance past cap");
T106(result?.Truncated == false, "E04-6 accumulate probe-off at-cap: not truncated");

src = MakeSrc(5, throwAtAdvance: 6);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 5, false });
T106(result?.Rows.Count == 5, "E04-6 accumulate probe-off: throwing advance past cap not observed");

src = MakeSrc(8);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 5, false });
T106(result?.Rows.Count == 5, "E04-6 accumulate probe-off over-cap: rows capped");
T106(result.HasValue && src.Advances() == 5, "E04-6 accumulate probe-off over-cap: advances stop at cap");
T106(result?.Truncated == false, "E04-6 accumulate probe-off over-cap: truncated not reported");

src = MakeSrc(3);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 0, false });
T106(result?.Rows.Count == 0 && result.HasValue && src.Advances() == 0, "E04-6 accumulate probe-off zero limit: empty without advancing");

src = MakeSrc(3);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, -1, false });
T106(result?.Rows.Count == 0 && result.HasValue && src.Advances() == 0, "E04-6 accumulate probe-off negative limit: empty without advancing");

src = MakeSrc(3);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 10, true });
T106(result?.Rows.Count == 3, "E04-6 accumulate probe-on under-cap: rows");
T106(result?.Truncated == false, "E04-6 accumulate probe-on under-cap: not truncated");

src = MakeSrc(5);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 5, true });
T106(result?.Rows.Count == 5, "E04-6 accumulate probe-on at-cap: rows");
T106(result?.Truncated == false, "E04-6 accumulate probe-on at-cap: not truncated");
T106(result.HasValue && src.Advances() == 6, "E04-6 accumulate probe-on at-cap: one probe advance");

src = MakeSrc(8);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 5, true });
T106(result?.Rows.Count == 5, "E04-6 accumulate probe-on over-cap: rows");
T106(result?.Truncated == true, "E04-6 accumulate probe-on over-cap: truncated");
T106(result.HasValue && src.Advances() == 6, "E04-6 accumulate probe-on over-cap: exactly one probe advance");
T106(result.HasValue && src.Materialized() == 5, "E04-6 accumulate probe-on over-cap: probe row not materialized");

src = MakeSrc(2);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 0, true });
T106(result?.Rows.Count == 0, "E04-6 accumulate probe-on zero limit: empty");
T106(result?.Truncated == true, "E04-6 accumulate probe-on zero limit: truncated when rows exist");
T106(result.HasValue && src.Advances() == 1, "E04-6 accumulate probe-on zero limit: single probe advance");

src = MakeSrc(0);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, 0, true });
T106(result?.Truncated == false, "E04-6 accumulate probe-on zero limit: not truncated when empty");

src = MakeSrc(5, throwAtAdvance: 6);
T106(Throws<InvalidOperationException>(accumulateM, new object?[] { src.Adv, src.Cur, 5, true }),
    "E04-6 accumulate probe-on: probe exception propagates");

src = MakeSrc(3);
result = TryAccum(accumulateM, new object?[] { src.Adv, src.Cur, int.MaxValue, true });
T106(result?.Rows.Count == 3, "E04-6 accumulate probe-on unbounded: rows");
T106(result?.Truncated == false, "E04-6 accumulate probe-on unbounded: not truncated");

src = MakeSrc(10);
result = TryAccum(cappedM, new object?[] { src.Adv, src.Cur, 3 });
T106(result?.Rows.Count == 4, "E04-6 capped rows: sentinel-inclusive count");
T106(result?.Truncated == true, "E04-6 capped rows: truncated");
T106(result.HasValue && src.Advances() == 4, "E04-6 capped rows: exactly cap+1 advances");
T106(result.HasValue && src.Materialized() == 4, "E04-6 capped rows: exactly cap+1 materializations");

src = MakeSrc(10, throwAtAdvance: 5);
result = TryAccum(cappedM, new object?[] { src.Adv, src.Cur, 3 });
T106(result?.Rows.Count == 4 && result?.Truncated == true,
    "E04-6 capped rows: advance past sentinel never observed");

src = MakeSrc(3);
result = TryAccum(cappedM, new object?[] { src.Adv, src.Cur, 3 });
T106(result?.Rows.Count == 3 && result?.Truncated == false, "E04-6 capped rows: exactly cap not truncated");

src = MakeSrc(2);
result = TryAccum(cappedM, new object?[] { src.Adv, src.Cur, 3 });
T106(result?.Rows.Count == 2 && result?.Truncated == false, "E04-6 capped rows: under cap not truncated");

src = MakeSrc(10, throwAtMaterialize: 4);
T106(Throws<InvalidOperationException>(cappedM, new object?[] { src.Adv, src.Cur, 3 }),
    "E04-6 capped rows: sentinel materialization exception propagates");

src = MakeSrc(10);
T106(Throws<ArgumentOutOfRangeException>(cappedM, new object?[] { src.Adv, src.Cur, -1 }),
    "E04-6 capped rows: negative cap rejected");
src = MakeSrc(10);
T106(Throws<ArgumentOutOfRangeException>(cappedM, new object?[] { src.Adv, src.Cur, int.MaxValue }),
    "E04-6 capped rows: int.MaxValue cap rejected");

var rowsFlaggedM = Resolve(typeof(Conn), "RowsFlagged", IF,
    typeof((List<object?[]>, bool)), typeof(string), typeof(int));
T106(rowsFlaggedM != null, "E04-6 wiring: Conn.RowsFlagged present");
var tableFlaggedM = Resolve(typeof(Conn), "TableFlagged", IF,
    typeof((List<string>, List<object?[]>, bool)), typeof(string), typeof(int));
T106(tableFlaggedM != null, "E04-6 wiring: Conn.TableFlagged present");
var storageCappedM = Resolve(typeof(Conn), "StorageDmv", IF, typeof(List<object?[]>),
    typeof(string), typeof(int), typeof(bool).MakeByRefType());
T106(storageCappedM != null && storageCappedM.GetParameters()[2].IsOut,
    "E04-6 wiring: Conn.StorageDmv capped overload present");
T106(cappedM != null, "E04-6 wiring: Connect.CappedRows present");
T106(storageColsM?.ReturnType == typeof(string[]), "E04-6 wiring: Conn.StorageColumnsFor present");

bool StorageColumnsMatch(string dmv, string[] expected)
{
    try
    {
        return storageColsM?.Invoke(null, new object?[] { dmv }) is IEnumerable<string> columns
            && columns.SequenceEqual(expected);
    }
    catch (TargetInvocationException) { return false; }
}
T106(StorageColumnsMatch("DISCOVER_STORAGE_TABLE_COLUMNS",
        new[] { "DIMENSION_NAME", "TABLE_ID", "COLUMN_ID", "COLUMN_TYPE", "DICTIONARY_SIZE" }),
    "E04-6 storage allowlist: table columns list");
T106(StorageColumnsMatch("DISCOVER_STORAGE_TABLE_COLUMN_SEGMENTS",
        new[] { "DIMENSION_NAME", "TABLE_ID", "COLUMN_ID", "USED_SIZE" }),
    "E04-6 storage allowlist: column segments list");
T106(Throws<InvalidOperationException>(storageColsM, new object?[] { "TMSCHEMA_TABLES" }, "storage DMV not allowed"),
    "E04-6 storage allowlist: non-storage DMV refused");

T106((bool?)isSmallM?.Invoke(null, new object?[] { 50L * 1024 * 1024, false }) == true,
    "E03-2 IsSmallModel: small total not truncated is small");
T106((bool?)isSmallM?.Invoke(null, new object?[] { 50L * 1024 * 1024, true }) == false,
    "E03-2 IsSmallModel: truncated low total is not small");
T106((bool?)isSmallM?.Invoke(null, new object?[] { 200L * 1024 * 1024, false }) == false,
    "E03-2 IsSmallModel: large total is not small");

var truncatedF = storageType?.GetField("Truncated");
var unattributedF = storageType?.GetField("Unattributed");
foreach (var (truncated, unattributed, label) in new[]
{
    (false, 0, "E03-2 AddCoverage (false, 0): FULL + storage_truncated false"),
    (true, 0, "E03-2 AddCoverage (true, 0): PARTIAL + storage_truncated true"),
    (false, 2, "E03-2 AddCoverage (false, 2): PARTIAL + storage_truncated false"),
    (true, 2, "E03-2 AddCoverage (true, 2): PARTIAL + storage_truncated true"),
})
{
    if (addCoverageM is null || storageType is null || truncatedF is null || unattributedF is null)
    {
        T106(false, label);
        continue;
    }
    var st = Activator.CreateInstance(storageType, true)!;
    truncatedF.SetValue(st, truncated);
    unattributedF.SetValue(st, unattributed);
    var resp = new JsonObject();
    addCoverageM.Invoke(null, new object?[] { resp, st });
    var expected = unattributed == 0 && !truncated ? "FULL" : "PARTIAL";
    T106(resp["coverage"]?.GetValue<string>() == expected
        && resp["storage_truncated"]?.GetValue<bool>() == truncated, label);
}

static IEnumerable<JsonObject> LazyCounted(int n, Action onItem)
{
    for (int i = 0; i < n; i++)
    {
        onItem();
        yield return new JsonObject { ["i"] = i };
    }
}

(int Count, bool Truncated)? CapEntries(int n, int total, Action onItem)
{
    if (capEntriesM is null) return null;
    var entries = capEntriesM.Invoke(null, new object?[] { LazyCounted(n, onItem), total })!;
    var type = entries.GetType();
    return (((System.Collections.IList)type.GetField("Item1")!.GetValue(entries)!).Count,
        (bool)type.GetField("Item2")!.GetValue(entries)!);
}

int enumerated = 0;
var capped = CapEntries(60, 60, () => enumerated++);
T106(capped?.Count == 50, "E05-7 CapEntries: capped at 50 entries");
T106(capped?.Truncated == true, "E05-7 CapEntries: truncated when total exceeds cap");
T106(capped.HasValue && enumerated == 50, "E05-7 CapEntries: source enumerated at most 50");
capped = CapEntries(50, 50, () => { });
T106(capped?.Count == 50 && capped?.Truncated == false, "E05-7 CapEntries: exactly 50 not truncated");
capped = CapEntries(50, 60, () => { });
T106(capped?.Count == 50 && capped?.Truncated == true, "E05-7 CapEntries: flag follows total, not enumerated count");
capped = CapEntries(0, 0, () => { });
T106(capped?.Count == 0 && capped?.Truncated == false, "E05-7 CapEntries: empty not truncated");

Assert(t106Failures.Count == 0, "truncation seams failures: " + string.Join("; ", t106Failures));
Console.WriteLine("truncation seams acceptance passed");
''', "utf-8")
    label = "offline truncation seams: capped accumulation, storage coverage and resolution-error caps"
    # Global settings also apply to implicit restore and referenced projects. The engine
    # sets BaseOutputPath itself, so override it along with the SDK artifacts layout.
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "TruncationSeams.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"truncation seams build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            return
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"truncation seams acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "stdout": proc.stdout.decode("utf-8", "replace"),
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"truncation seams build {attempt + 1}: source trees unchanged", source_manifests)

    defs = SCHEMA["$defs"]
    mem = defs["memory"]; tv = defs["tmdlValidate"]
    expect("E03-2 schema: memory storage_truncated is an optional boolean",
           (mem["properties"].get("storage_truncated") or {}).get("type") == "boolean" and "storage_truncated" not in mem["required"])
    mem_base_properties = {'ok': {'const': True}, 'verb': {'const': 'memory'}, 'model': {'type': 'object', 'additionalProperties': False, 'required': ['size_band'], 'properties': {'size_band': {'$ref': '#/$defs/sizeBand'}}}, 'tables': {'type': 'array', 'items': {'type': 'object', 'additionalProperties': False, 'required': ['name', 'columns', 'hierarchies'], 'properties': {'name': {'$ref': '#/$defs/name'}, 'size_band': {'$ref': '#/$defs/sizeBand'}, 'share_band': {'$ref': '#/$defs/storageShareBand'}, 'columns': {'type': 'array', 'items': {'type': 'object', 'additionalProperties': False, 'required': ['name', 'dictionary_heavy'], 'properties': {'name': {'$ref': '#/$defs/name'}, 'size_band': {'$ref': '#/$defs/sizeBand'}, 'share_band': {'$ref': '#/$defs/storageShareBand'}, 'dictionary_heavy': {'type': 'boolean'}, 'time_part': {'type': 'boolean'}, 'fractional': {'type': 'boolean'}, 'long_text': {'type': 'boolean'}, 'encoding': {'enum': ['Hash', 'Value']}, 'segment_band': {'$ref': '#/$defs/countBucket'}, 'ri': {'enum': ['RI_OK', 'RI_VIOLATION']}, 'ri_count': {'$ref': '#/$defs/countBucket'}}}}, 'hierarchies': {'type': 'array', 'items': {'type': 'object', 'additionalProperties': False, 'required': ['name'], 'properties': {'name': {'$ref': '#/$defs/name'}, 'size_band': {'$ref': '#/$defs/sizeBand'}}}}}}}, 'relationships': {'type': 'array', 'items': {'type': 'object', 'additionalProperties': False, 'required': ['name'], 'properties': {'name': {'$ref': '#/$defs/name'}, 'from': {'type': 'string', 'maxLength': 1100, 'pattern': '^[^\\u0000-\\u001f]+\\[[^\\u0000-\\u001f]+\\]$'}, 'to': {'type': 'string', 'maxLength': 1100, 'pattern': '^[^\\u0000-\\u001f]+\\[[^\\u0000-\\u001f]+\\]$'}, 'size_band': {'$ref': '#/$defs/sizeBand'}, 'ri': {'enum': ['RI_OK', 'RI_VIOLATION']}, 'ri_count': {'$ref': '#/$defs/countBucket'}}}}, 'other': {'$ref': '#/$defs/memoryBands'}, 'auto_datetime': {'$ref': '#/$defs/memoryBands'}, 'coverage': {'enum': ['FULL', 'PARTIAL']}, 'predicates': {'enum': ['OFF', 'DONE', 'PARTIAL']}}
    expect("E03-2 schema: memory required list and pre-existing properties unchanged",
           mem["required"] == ["ok", "verb", "tables", "relationships", "coverage", "predicates"]
           and {k: v for k, v in mem["properties"].items() if k != "storage_truncated"} == mem_base_properties)
    expect("E05-7 schema: tmdlValidate resolution error fields are optional",
           (tv["properties"].get("resolution_errors_total") or {}).get("type") == "integer"
           and (tv["properties"].get("resolution_errors_truncated") or {}).get("type") == "boolean"
           and "resolution_errors_total" not in tv["required"] and "resolution_errors_truncated" not in tv["required"])
    tv_base_properties = {'ok': {'const': True}, 'verb': {'const': 'tmdl-validate'}, 'valid': {'type': 'boolean'}, 'errors': {'type': 'array', 'items': {'type': 'object', 'additionalProperties': False, 'required': ['file', 'class', 'message'], 'properties': {'file': {'$ref': '#/$defs/relPath'}, 'line': {'type': 'integer', 'minimum': 1}, 'class': {'$ref': '#/$defs/errorClass'}, 'message': {'$ref': '#/$defs/message'}}}}, 'missing_refs': {'type': 'array', 'items': {'$ref': '#/$defs/relPath'}}, 'orphan_files': {'type': 'array', 'items': {'$ref': '#/$defs/relPath'}}}
    expect("E05-7 schema: tmdlValidate required list and pre-existing properties unchanged",
           tv["required"] == ["ok", "verb", "valid", "errors", "missing_refs", "orphan_files"]
           and {k: v for k, v in tv["properties"].items() if k not in ("resolution_errors_total", "resolution_errors_truncated")} == tv_base_properties)


def test_numeric_boundaries(tmp: Path) -> None:
    """Offline .NET acceptance: exact J.Int boundaries, memory budget seams (Memory.OptionalCaps/PhaseDeadline/QueryTimeoutSeconds) and per-query timeout plumbing.

    Requires the Windows .NET SDK; no Desktop connection. Source checks then confirm that both optional
    memory phases share one clock and that every dispatch passes its allocation.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "numeric-boundaries"
    helper.mkdir()
    artifacts = tmp / "numeric-boundaries-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "NumericBoundaries.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;
using System.Text.Json.Nodes;

static void Assert(bool ok, string label) { if (!ok) throw new Exception(label); }
// PKG-T1-13: exact J.Int boundaries (E14-1) and the memory verb's shared budget seams (E03-3).
// Collecting checks: one hosted run reports every failing label before the single Assert at the end.
var t113Failures = new List<string>();
void T113(bool ok, string label) { if (!ok) t113Failures.Add(label); }
const BindingFlags SF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;
// Exact-signature resolution, as in the truncation seams acceptance: a missing or mismatched seam
// resolves to null, so its checks fail as collected labels instead of crashing the harness.
static MethodInfo? Resolve(Type type, string name, BindingFlags flags, Type ret, params Type[] ps) =>
    type.GetMethods(flags).FirstOrDefault(m => m.Name == name && !m.IsGenericMethodDefinition
        && m.ReturnType == ret && m.GetParameters().Select(p => p.ParameterType).SequenceEqual(ps));

// E14-1: J.Int on one JSON value: the integer (invariant culture), "null", BAD_REQUEST, or a throw
// marker for any other exception.
static string Probe(string literal)
{
    var o = JsonNode.Parse("{\"x\":" + literal + "}")!.AsObject();
    try { var v = J.Int(o, "x"); return v.HasValue ? v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : "null"; }
    catch (Exception e) { return e.GetType().Name == "BadRequestException" ? "BAD_REQUEST" : "<throw:" + e.GetType().Name + ">"; }
}
static string ProbeAbsent()
{
    var o = JsonNode.Parse("{}")!.AsObject();
    try { var v = J.Int(o, "x"); return v.HasValue ? v.Value.ToString(System.Globalization.CultureInfo.InvariantCulture) : "null"; }
    catch (Exception e) { return e.GetType().Name == "BadRequestException" ? "BAD_REQUEST" : "<throw:" + e.GetType().Name + ">"; }
}
// Defect inputs: non-integers inside the old 1e-9 tolerance, and exact values at the ends of the int range.
T113(Probe("1.0000000001") == "BAD_REQUEST", "E14-1: 1.0000000001 rejected");
T113(Probe("5e-324") == "BAD_REQUEST", "E14-1: 5e-324 rejected");
T113(Probe("1.5") == "BAD_REQUEST", "E14-1: 1.5 rejected");
T113(Probe("2147483647.0") == "2147483647", "E14-1: 2147483647.0 accepted");
T113(Probe("-2147483647.0") == "-2147483647", "E14-1: -2147483647.0 accepted");
T113(Probe("-2147483648.0") == "-2147483648", "E14-1: -2147483648.0 accepted");
T113(Probe("2147483646.9999999999") == "2147483647", "E14-1: 2147483646.9999999999 parses to exactly 2147483647.0 and is accepted");
T113(Probe("2147483648.0") == "BAD_REQUEST", "E14-1: 2147483648.0 rejected");
T113(Probe("-2147483649.0") == "BAD_REQUEST", "E14-1: -2147483649.0 rejected");
// Controls: behavior that must not change.
T113(Probe("5") == "5", "E14-1 control: 5");
T113(Probe("5.0") == "5", "E14-1 control: 5.0");
T113(Probe("1e2") == "100", "E14-1 control: 1e2");
T113(Probe("-0.0") == "0", "E14-1 control: -0.0");
T113(Probe("2147483646.0") == "2147483646", "E14-1 control: 2147483646.0");
T113(Probe("2147483647") == "2147483647", "E14-1 control: 2147483647");
T113(Probe("-2147483648") == "-2147483648", "E14-1 control: -2147483648");
T113(Probe("9007199254740993") == "BAD_REQUEST", "E14-1 control: 9007199254740993 rejected");
T113(Probe("\"5\"") == "BAD_REQUEST", "E14-1 control: string rejected");
T113(Probe("true") == "BAD_REQUEST", "E14-1 control: boolean rejected");
T113(Probe("null") == "null", "E14-1 control: null field");
T113(ProbeAbsent() == "null", "E14-1 control: absent field");
// Class-level: 4194303.9999999993 parses to a non-integer double within 1e-9 of 4194304.
T113(Probe("4194303.9999999993") == "BAD_REQUEST", "class: J.Int 4194303.9999999993 rejected");

// E03-3 seams: OptionalCaps(T) gives the (predicates, integrity, total) caps, PhaseDeadline(start, cap,
// total) a phase's deadline on the shared clock, and QueryTimeoutSeconds(remaining, T) the whole seconds
// one query may use.
var capsM = Resolve(typeof(Memory), "OptionalCaps", SF, typeof((double, double, double)), typeof(int));
var deadlineM = Resolve(typeof(Memory), "PhaseDeadline", SF, typeof(double), typeof(double), typeof(double), typeof(double));
var allocM = Resolve(typeof(Memory), "QueryTimeoutSeconds", SF, typeof(int), typeof(double), typeof(int));
T113(capsM != null, "S1: Memory.OptionalCaps seam present");
T113(deadlineM != null, "S1: Memory.PhaseDeadline seam present");
T113(allocM != null, "S1: Memory.QueryTimeoutSeconds seam present");

static (double, double, double)? Caps(MethodInfo? m, int t)
{
    if (m is null) return null;
    try { var r = m.Invoke(null, new object?[] { t })!; var ty = r.GetType();
        return ((double)ty.GetField("Item1")!.GetValue(r)!, (double)ty.GetField("Item2")!.GetValue(r)!, (double)ty.GetField("Item3")!.GetValue(r)!); }
    catch (TargetInvocationException) { return null; }
}
static double? Deadline(MethodInfo? m, double a, double b, double c)
{
    if (m is null) return null;
    try { return (double)m.Invoke(null, new object?[] { a, b, c })!; } catch (TargetInvocationException) { return null; }
}
static int? Alloc(MethodInfo? m, double r, int t)
{
    if (m is null) return null;
    try { return (int)m.Invoke(null, new object?[] { r, t })!; } catch (TargetInvocationException) { return null; }
}

T113(Caps(capsM, 1) == (30.0, 15.0, 45.0), "E03-3 caps: T=1");
T113(Caps(capsM, 45) == (225.0, 90.0, 315.0), "E03-3 caps: T=45");
T113(Caps(capsM, 60) == (300.0, 120.0, 420.0), "E03-3 caps: T=60");
T113(Caps(capsM, 90) == (450.0, 180.0, 630.0), "E03-3 caps: T=90");
T113(Caps(capsM, 3600) == (900.0, 300.0, 1200.0), "E03-3 caps: T=3600");
T113(Deadline(deadlineM, 0, 225, 315) == 225.0, "E03-3 PhaseDeadline: (0, 225, 315)");
T113(Deadline(deadlineM, 400, 180, 630) == 580.0, "E03-3 PhaseDeadline: (400, 180, 630)");
T113(Deadline(deadlineM, 500, 180, 630) == 630.0, "class: PhaseDeadline(500, 180, 630) total cap binds");
T113(Alloc(allocM, 30.5, 60) == 30, "E03-3 QueryTimeoutSeconds: (30.5, 60)");
T113(Alloc(allocM, 0.5, 60) == 0, "E03-3 QueryTimeoutSeconds: (0.5, 60)");
T113(Alloc(allocM, 0.999, 60) == 0, "E03-3 QueryTimeoutSeconds: (0.999, 60)");
T113(Alloc(allocM, 1.0, 60) == 1, "E03-3 QueryTimeoutSeconds: (1.0, 60)");
T113(Alloc(allocM, 500, 60) == 60, "E03-3 QueryTimeoutSeconds: (500, 60)");
T113(Alloc(allocM, 45, 30) == 30, "E03-3 QueryTimeoutSeconds: (45, 30)");
T113(Alloc(allocM, 120, 3600) == 120, "E03-3 QueryTimeoutSeconds: (120, 3600)");
T113(Alloc(allocM, 90.0, 45) == 45, "E03-3 QueryTimeoutSeconds: (90.0, 45)");
T113(Alloc(allocM, 89.2, 45) == 45, "E03-3 QueryTimeoutSeconds: (89.2, 45)");
T113(Alloc(allocM, 44.2, 45) == 44, "class: QueryTimeoutSeconds(44.2, 45) floor at T=45");

// S2: Conn.Rows, Table and Row1 take an optional per-query timeout (int?, default null) as their last parameter.
static bool HasOptionalTimeout(MethodInfo m)
{
    var ps = m.GetParameters();
    return ps.Length > 0 && ps[ps.Length - 1].ParameterType == typeof(int?)
        && ps[ps.Length - 1].HasDefaultValue && ps[ps.Length - 1].DefaultValue is null;
}
T113(typeof(Conn).GetMethods().Where(m => m.Name == "Rows").Any(HasOptionalTimeout), "S2: Conn.Rows optional timeout parameter");
T113(typeof(Conn).GetMethods().Where(m => m.Name == "Table").Any(HasOptionalTimeout), "S2: Conn.Table optional timeout parameter");
T113(typeof(Conn).GetMethods().Where(m => m.Name == "Row1").Any(HasOptionalTimeout), "S2: Conn.Row1 optional timeout parameter");

if (t113Failures.Count > 0)
{
    foreach (var f in t113Failures) Console.WriteLine("numeric boundaries failure: " + f);
    Console.WriteLine("numeric boundaries failures: " + t113Failures.Count);
    return 1;
}
Console.WriteLine("numeric boundaries acceptance passed");
return 0;
''', "utf-8")
    label = "offline numeric boundaries: exact J.Int values, budget seams and dispatch plumbing"
    # Global settings also apply to implicit restore and referenced projects. The engine
    # sets BaseOutputPath itself, so override it along with the SDK artifacts layout.
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    last_labels: list[str] = []
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "NumericBoundaries.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"numeric boundaries build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            break
        out_lines = proc.stdout.decode("utf-8", "replace").splitlines()
        # The harness prints one line per collected failure; surface each as its own
        # expect below (the runner truncates long detail values, which would hide
        # the tail of the list if it were passed through as one detail string).
        last_labels = [l[len("numeric boundaries failure: "):] for l in out_lines
                       if l.startswith("numeric boundaries failure: ")]
        failure_count = next((int(l.rsplit(" ", 1)[1]) for l in out_lines
                              if l.startswith("numeric boundaries failures: ")), None)
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"numeric boundaries acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "failures": failure_count,
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"numeric boundaries build {attempt + 1}: source trees unchanged", source_manifests)
    for lab in last_labels:
        expect(f"numeric boundaries check: {lab}", False)

    # S3-S9: the shared clock, the budget wiring and the per-query timeout plumbing live in method
    # bodies that reflection cannot see, so they are checked in the engine sources.
    memory_src = (S / "engine" / "Memory.cs").read_text("utf-8")
    connect_src = (S / "engine" / "Connect.cs").read_text("utf-8")

    def _cs_body(src: str, signature: str) -> str:
        # Brace-matched body after the first occurrence of signature; "" when the method is missing or
        # its braces never balance, so a missing method fails its checks instead of crashing the run.
        try:
            j = src.index("{", src.index(signature))
        except ValueError:
            return ""
        depth = 0
        for k in range(j, len(src)):
            if src[k] == "{":
                depth += 1
            elif src[k] == "}":
                depth -= 1
                if depth == 0:
                    return src[j:k + 1]
        return ""

    run_body = _cs_body(memory_src, "public static JsonObject Run(Req req, Ctx ctx)")
    integrity_body = _cs_body(memory_src, "static RiMaps RunIntegrity")
    predicates_body = _cs_body(memory_src, "static Dictionary<ColumnMeta, bool> RunPredicates")
    rows_body = _cs_body(connect_src, "public List<object?[]> Rows(string text")
    table_body = _cs_body(connect_src, "public (List<string> Columns, List<object?[]> Rows) Table(string text")
    row1_body = _cs_body(connect_src, "public object?[] Row1(string text")

    # S3: Memory.Run starts the only stopwatch and hands the shared clock and the caps to both phases.
    expect("S3: RunIntegrity starts no stopwatch",
           bool(integrity_body) and "Stopwatch.StartNew" not in integrity_body, {"body_found": bool(integrity_body)})
    expect("S3: RunPredicates starts no stopwatch",
           bool(predicates_body) and "Stopwatch.StartNew" not in predicates_body, {"body_found": bool(predicates_body)})
    expect("S3: Memory.Run starts exactly one shared stopwatch", run_body.count("Stopwatch.StartNew()") == 1,
           {"count": run_body.count("Stopwatch.StartNew()")})
    expect("S3: shared clock and caps passed to both phases",
           re.search(r"var clock = Stopwatch\.StartNew\(\);", run_body) is not None
           and re.search(r"RunPredicates\(conn, ctx, chosen, clock, caps\)", run_body) is not None
           and re.search(r"RunIntegrity\(conn, ctx, ids, clock, caps\)", run_body) is not None,
           {"body_found": bool(run_body)})
    def _cs_signature(src: str, prefix: str) -> str:
        # The full parameter list after prefix, with balanced parentheses (the caps
        # parameter is a named tuple, so a [^)]* pattern would stop at its close).
        try:
            i = src.index(prefix)
            j = src.index("(", i)
        except ValueError:
            return ""
        depth = 0
        for k in range(j, len(src)):
            if src[k] == "(":
                depth += 1
            elif src[k] == ")":
                depth -= 1
                if depth == 0:
                    return src[j:k + 1]
        return ""

    integrity_sig = _cs_signature(memory_src, "static RiMaps RunIntegrity")
    predicates_sig = _cs_signature(memory_src, "static Dictionary<ColumnMeta, bool> RunPredicates")
    expect("S3: both phase signatures accept the shared Stopwatch and the caps",
           "Stopwatch clock" in integrity_sig and "Total) caps" in integrity_sig
           and "Stopwatch clock" in predicates_sig and "Total) caps" in predicates_sig,
           {"integrity": integrity_sig, "predicates": predicates_sig})

    # S4: each phase deadline is PhaseDeadline over its own caps fields: predicates start at 0,
    # integrity at the shared clock reading taken when the integrity phase starts.
    expect("S4: Memory.Run computes caps via OptionalCaps",
           re.search(r"var caps = OptionalCaps\(ctx\.TimeoutSec\);", run_body) is not None,
           {"body_found": bool(run_body)})
    expect("S4: predicates deadline from PhaseDeadline at phase start 0",
           re.search(r"double deadline = PhaseDeadline\(0, caps\.Predicates, caps\.Total\);", predicates_body) is not None,
           {"body_found": bool(predicates_body)})
    expect("S4: integrity deadline from PhaseDeadline at its phase start",
           re.search(r"double deadline = PhaseDeadline\(clock\.Elapsed\.TotalSeconds, caps\.Integrity, caps\.Total\);",
                     integrity_body) is not None,
           {"body_found": bool(integrity_body)})
    _dl = integrity_body.find("double deadline = PhaseDeadline(")
    _loop = integrity_body.find("foreach")
    expect("S4: integrity deadline is assigned before the relationship loop",
           0 <= _dl < _loop, {"deadline_at": _dl, "loop_at": _loop})

    # S5/S6: at each dispatch site the allocation is the phase deadline minus a fresh shared-clock
    # reading, capped by the request timeout, computed after the query assignment is complete; a
    # zero allocation breaks before the dispatch without a reset, and the dispatch passes it.
    alloc_rx = re.compile(r"(?:int|var)\s+(\w+)\s*=\s*QueryTimeoutSeconds\(\s*deadline\s*-\s*clock\.Elapsed\.TotalSeconds\s*,"
                          r"\s*ctx\.TimeoutSec\s*\)")

    def _site(body: str, dispatch: str, label: str, construction: tuple[str, ...]) -> None:
        alloc = alloc_rx.search(body)
        var = alloc.group(1) if alloc else None
        assign = body.find("string q = ")
        assign_end = body.find(";", assign) if assign >= 0 else -1
        statement = body[assign:assign_end] if assign >= 0 and assign_end >= 0 else ""
        expect(f"S5: {label} allocation form and order",
               alloc is not None and assign_end >= 0 and alloc.start() > assign_end
               and all(part in statement for part in construction),
               {"allocation": var, "assignment_complete": assign_end >= 0, "statement": statement})
        after = body[alloc.end():] if alloc else ""
        call = re.search(dispatch.replace("VAR", re.escape(var)), after) if var else None
        expect(f"S5/S6: {label} dispatch passes the allocation", call is not None, {"allocation": var})
        gap = after[:call.start()] if call else ""
        expect(f"S6: {label} zero allocation breaks without reset",
               call is not None and "conn.Reset()" not in gap
               and re.search(r"if\s*\(\s*" + re.escape(var) + r"\s*==\s*0\s*\)\s*break;", gap) is not None,
               {"allocation": var, "dispatch_found": call is not None})

    fallback_at = predicates_body.find("foreach (var c in cols)")
    grouped_body = predicates_body[:fallback_at] if fallback_at >= 0 else predicates_body
    fallback_body = predicates_body[fallback_at:] if fallback_at >= 0 else ""
    _site(integrity_body, r"conn\.Row1\(q,\s*VAR\)", "integrity", ("EVALUATE ROW(", "COUNTROWS"))
    _site(grouped_body, r"conn\.Table\(q,\s*1,\s*VAR\)", "grouped", ("EVALUATE ROW(", 'string.Join(", ", parts)'))
    _site(fallback_body, r"conn\.Row1\(q,\s*VAR\)", "fallback", ("EVALUATE ROW(", "PredicateExpr(c)"))

    # S7/S8: Row1 forwards its timeout; Rows and Table apply it to the command timeout and pass it
    # to the guard, and the null path keeps the existing guard call (no seconds argument).
    expect("S7: Conn.Row1 forwards its timeout to Rows",
           re.search(r"Rows\(text,\s*1,\s*timeoutSec\)", row1_body) is not None, {"body_found": bool(row1_body)})
    for name, body in (("Rows", rows_body), ("Table", table_body)):
        expect(f"S8: Conn.{name} applies the timeout to CommandTimeout",
               re.search(r"cmd\.CommandTimeout = timeoutSec \?\? _ctx\.TimeoutSec;"
                         r"|cmd\.CommandTimeout = timeoutSec\.HasValue \? timeoutSec\.Value : _ctx\.TimeoutSec;", body) is not None,
               {"body_found": bool(body)})
        expect(f"S8: Conn.{name} passes the timeout to Guard and keeps the null guard path",
               re.search(r"timeoutSec\.HasValue \? _ctx\.Guard\(work, timeoutSec\.Value\) : _ctx\.Guard\(work\)", body) is not None,
               {"body_found": bool(body)})

    # S9: per loop site, the coarse deadline check and break remain, and each catch keeps its own
    # timeout recovery (reset, then break or continue as at the base).
    coarse_rx = r"clock\.Elapsed\.TotalSeconds >= deadline\) break;"
    timeout_rx = r"ErrorClass\.TIMEOUT\)\s*\{\s*try \{ conn\.Reset\(\); \} catch \{ \}\s*%s;"
    expect("S9: RunIntegrity resets exactly once", integrity_body.count("conn.Reset()") == 1,
           {"count": integrity_body.count("conn.Reset()")})
    expect("S9: RunPredicates resets exactly twice", predicates_body.count("conn.Reset()") == 2,
           {"count": predicates_body.count("conn.Reset()")})
    expect("S9: integrity loop keeps its coarse deadline check",
           len(re.findall(coarse_rx, integrity_body)) == 1, {"count": len(re.findall(coarse_rx, integrity_body))})
    expect("S9: grouped loop keeps its coarse deadline check",
           len(re.findall(coarse_rx, grouped_body)) == 1, {"count": len(re.findall(coarse_rx, grouped_body))})
    expect("S9: fallback loop keeps its coarse deadline check",
           len(re.findall(coarse_rx, fallback_body)) == 1, {"count": len(re.findall(coarse_rx, fallback_body))})
    for _region, _dispatch, _label in ((integrity_body, "conn.Row1(", "integrity"),
                                       (grouped_body, "conn.Table(", "grouped"),
                                       (fallback_body, "conn.Row1(", "fallback")):
        _coarse = _region.find("clock.Elapsed.TotalSeconds >= deadline")
        _call = _region.find(_dispatch)
        expect(f"S9: {_label} coarse check precedes its dispatch",
               0 <= _coarse < _call, {"coarse_at": _coarse, "dispatch_at": _call})
    expect("S9: integrity TIMEOUT branch resets then breaks",
           re.search(timeout_rx % "break", integrity_body) is not None, {"body_found": bool(integrity_body)})
    expect("S9: grouped TIMEOUT branch resets then continues",
           re.search(timeout_rx % "continue", grouped_body) is not None, {"body_found": bool(grouped_body)})
    expect("S9: fallback TIMEOUT branch resets then breaks",
           re.search(timeout_rx % "break", fallback_body) is not None, {"body_found": bool(fallback_body)})

    # T115-E04: Reopen binds the catalog only under the bounded guard, publishes the identity to Meta
    # only after that, and clears _c on failure; Reset refuses a reopened catalog with another name.
    reopen_body = _cs_body(connect_src, "void Reopen(")
    reset_body = _cs_body(connect_src, "public void Reset(")
    _change_at = [m.start() for m in re.finditer(r"ChangeDatabase\(", reopen_body)]
    _guard_spans = []
    for _cd in _change_at:
        _g = reopen_body.rfind("_ctx.Guard(", 0, _cd)
        _args = _cs_signature(reopen_body[_g:], "_ctx.Guard") if _g >= 0 else ""
        _end = _g + reopen_body[_g:].index("(") + len(_args) if _args else -1
        _guard_spans.append((_g, _end, reopen_body[_g:_end] if _args else ""))
    _guarded = bool(_change_at) and all(0 <= g < cd < end and "Math.Min(_ctx.TimeoutSec, 60)" in span
                                        for cd, (g, end, span) in zip(_change_at, _guard_spans))
    expect("T115-E04: every Reopen ChangeDatabase is inside a _ctx.Guard bounded by Math.Min(_ctx.TimeoutSec, 60)",
           _guarded,
           {"body_found": bool(reopen_body), "change_at": _change_at, "guards": [(g, end) for g, end, _ in _guard_spans]})
    _catch_blocks = [_cs_body(reopen_body[m.start():], "catch") for m in re.finditer(r"\bcatch\b", reopen_body)]
    expect("T115-E04: a Reopen catch block clears _c",
           any(re.search(r"\b_c = null;", blk) for blk in _catch_blocks),
           {"body_found": bool(reopen_body), "catch_blocks": len(_catch_blocks)})
    _publish_at = reopen_body.find("Meta.DatabaseName =")
    # Only a guard span that actually contains ChangeDatabase counts, so the Open guard cannot satisfy it.
    _guard_end = max((end for _, end, _ in _guard_spans), default=-1) if _guarded else -1
    expect("T115-E04: Reopen publishes Meta.DatabaseName only after the guarded ChangeDatabase",
           0 <= _guard_end <= _publish_at, {"guarded": _guarded, "guard_end": _guard_end, "publish_at": _publish_at})
    _reopen_sig = _cs_signature(connect_src, "void Reopen")
    expect("T115-E04: Reopen takes an expected-identity parameter",
           _reopen_sig not in ("", "()"), {"signature": _reopen_sig})
    expect("T115-E04: Reset passes its retained identity to Reopen",
           re.search(r"Reopen\(keep\b", reset_body) is not None,
           {"body_found": bool(reset_body)})
    _sig_inner = _reopen_sig.strip().strip("()").split("=")[0].strip()
    _first_param = _sig_inner.split(",")[0].strip() if _sig_inner else ""
    _param = _first_param.split()[-1] if _first_param else ""
    _dmv_at = reopen_body.find("DBSCHEMA_CATALOGS")
    _window = reopen_body[_dmv_at:_publish_at] if 0 <= _dmv_at < _publish_at else ""
    _cmp = re.search(rf"\b{re.escape(_param)}\b[^;]*?(!=|Equals\()", _window) if _param else None
    _cmp_at = _cmp.start() if _cmp else -1
    _throw_w = _window.find("throw new EngineException", _cmp_at) if _cmp else -1
    _dispose_w = _window.find("Dispose", _cmp_at) if _cmp else -1
    expect("T115-E04: Reopen compares the expected identity and disposes and throws before publishing",
           _cmp is not None and _throw_w > _cmp_at and _dispose_w > _cmp_at,
           {"dmv_at": _dmv_at, "publish_at": _publish_at, "param": _param,
            "cmp_at": _cmp_at, "throw_at": _throw_w, "dispose_at": _dispose_w})

    # T115-E08: ColumnStats.Compute checks every emitted alias for presence and type before it
    # converts, and normalizes conversion overflow; PolicyFile fails closed on an invalid snapshot.
    valueindex_src = (S / "engine" / "ValueIndex.cs").read_text("utf-8")
    compute_body = _cs_body(valueindex_src,
                            "internal static (long Rows, Dictionary<ColumnMeta, ColStats> Stats) Compute(")
    _convert = re.search(r"GetValueOrDefault|\bL\(", compute_body)
    _convert_at = _convert.start() if _convert else len(compute_body)
    _presence = re.search(r"\bContainsKey\(|\bTryGetValue\(", compute_body)
    _presence_at = _presence.start() if _presence else -1
    _throw_at = compute_body.find("throw new EngineException", _presence_at) if _presence else -1
    _loop_spans = []
    for _lm in re.finditer(r"\bforeach\s*\(|\bfor\s*\(", compute_body):
        try:
            _j = compute_body.index("{", _lm.start())
        except ValueError:
            continue
        _depth = 0
        for _k in range(_j, len(compute_body)):
            if compute_body[_k] == "{":
                _depth += 1
            elif compute_body[_k] == "}":
                _depth -= 1
                if _depth == 0:
                    _loop_spans.append((_lm.start(), _k))
                    break
    _in_loop = any(lo < _presence_at and _throw_at < hi for lo, hi in _loop_spans)
    expect("T115-E08: Compute validates every alias in a loop and throws EngineException before converting",
           _in_loop and 0 <= _presence_at < _throw_at < _convert_at,
           {"body_found": bool(compute_body), "loop_spans": _loop_spans, "presence_at": _presence_at,
            "throw_at": _throw_at, "convert_at": _convert_at})
    expect("T115-E08: Compute normalizes OverflowException in a catch",
           re.search(r"catch\s*\(\s*OverflowException", compute_body) is not None,
           {"body_found": bool(compute_body)})
    policy_body = _cs_body(valueindex_src, "public static class PolicyFile")
    expect("T115-E08: PolicyFile raises EngineException", "EngineException" in policy_body,
           {"body_found": bool(policy_body)})
    for _name, _sig in (("CategoryMax", "public static int CategoryMax("),
                        ("RevealColumns", "public static HashSet<string> RevealColumns(")):
        _body = _cs_body(policy_body, _sig)
        expect(f"T115-E08: PolicyFile.{_name} throws EngineException and has no BadRequestException fallback",
               "throw new EngineException" in _body
               and re.search(r"catch\s*\(\s*BadRequestException", _body) is None,
               {"body_found": bool(_body)})

    # T115-E13: Refresh.Run decides the targets on the execution session before any trace or execute.
    refresh_body = _cs_body((S / "engine" / "Refresh.cs").read_text("utf-8"),
                            "public static JsonObject Run(Req req, Ctx ctx)")
    _decide_match = re.search(r"RefreshTargets\.Decide\(names\b", refresh_body)
    _decide_at = _decide_match.start() if _decide_match else -1
    expect("T115-E13: Refresh.Run calls RefreshTargets.Decide with the canonical names first",
           _decide_at >= 0, {"body_found": bool(refresh_body)})
    _connect_at = refresh_body.find("server.Connect(")
    _execute_at = refresh_body.find("server.Execute")
    _trace_at = refresh_body.find("EngineTrace.TryStart")
    expect("T115-E13: Decide follows server.Connect and precedes EngineTrace.TryStart and server.Execute",
           0 <= _connect_at < _decide_at and _decide_at < _execute_at and _decide_at < _trace_at,
           {"connect_at": _connect_at, "decide_at": _decide_at, "trace_at": _trace_at, "execute_at": _execute_at})

    # T115-E15: LinkGuard refuses a link anywhere on the path, and the vault refuses before it touches a file.
    linkguard_src = (S / "engine" / "LinkGuard.cs").read_text("utf-8")
    expect("T115-E15: LinkGuard has the ancestor-aware IsLinkDeep and RefuseDeep",
           all(tok in linkguard_src for tok in ("IsLinkDeep", "RefuseDeep", "GetFullPath")),
           {tok: tok in linkguard_src for tok in ("IsLinkDeep", "RefuseDeep", "GetFullPath")})
    vault_src = (S / "engine" / "Vault.cs").read_text("utf-8")
    for _name, _sig, _effects in (("Open", "public static Vault Open(", ("File.ReadAllBytes", "File.WriteAllBytes")),
                                  ("WriteProtected", "public static void WriteProtected(", ("File.WriteAllBytes",)),
                                  ("WriteAtomic", "public static void WriteAtomic(", ("File.WriteAllText",))):
        _body = _cs_body(vault_src, _sig)
        _deep = _body.find("RefuseDeep")
        _at = {eff: _body.find(eff) for eff in _effects}
        expect(f"T115-E15: Vault.{_name} calls RefuseDeep before its first file side effect",
               _deep >= 0 and all(_deep < at for at in _at.values()),
               {"body_found": bool(_body), "refuse_deep_at": _deep, "effects_at": _at})


def test_trace_bands_refresh_names(tmp: Path) -> None:
    """Offline .NET acceptance: E11-3 trace band boundaries, E13-4 ambiguous refresh names.

    Requires the Windows .NET SDK; no Desktop connection. The E11-3 characterization tables are
    green on the base by design (the finding is undocumented semantics); the red vehicle is the
    semantic documentation source pin below. The E13-4 harness builds the candidate collection
    the way the DurationObjects parameter type dictates: an ordinal HashSet with the base Allow
    Printable filter (deduplicating, as base Run does) or the replacement List<string> fed to the
    counting path unfiltered. The same logical fixtures therefore demonstrate the incorrectly
    attributed entry on the base and suppression after the change; a missing seam is never the
    red evidence.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "trace-bands-refresh-names"
    helper.mkdir()
    artifacts = tmp / "trace-bands-refresh-names-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "TraceBandsRefreshNames.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using PbzEngine;
using System.Reflection;
using System.Text.Json.Nodes;

// PKG-T2-01 E11-3/E13-4. Collecting checks: one hosted run reports every failing label.
var failures = new List<string>();
void T(bool ok, string label) { if (!ok) failures.Add(label); }
const BindingFlags SF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;

// E11-3 characterization: exact outputs at every transition (green on the base by design).
foreach (var (ms, msLabel, want) in new (double, string, string)[]
{
    (double.NaN, "NaN", "LT_100MS"),
    (double.NegativeInfinity, "negative infinity", "LT_100MS"),
    (-1, "-1", "LT_100MS"),
    (0, "0", "LT_100MS"),
    (99.999, "99.999", "LT_100MS"),
    (100, "100", "100_500MS"),
    (499.999, "499.999", "100_500MS"),
    (500, "500", "500MS_2S"),
    (1999.999, "1999.999", "500MS_2S"),
    (2000, "2000", "2_10S"),
    (9999.999, "9999.999", "2_10S"),
    (10000, "10000", "GT_10S"),
    (double.PositiveInfinity, "positive infinity", "GT_10S"),
})
    T(TraceBands.Duration(ms) == want,
      $"E11-3 Duration({msLabel}) == {want}, got {TraceBands.Duration(ms)}");
foreach (var (n, nLabel, want) in new (int, string, string)[]
{
    (int.MinValue, "int.MinValue", "0"),
    (-1, "-1", "0"),
    (0, "0", "0"),
    (1, "1", "1_5"),
    (2, "2", "1_5"),
    (5, "5", "1_5"),
    (6, "6", "6_20"),
    (20, "20", "6_20"),
    (21, "21", "21_100"),
    (100, "100", "21_100"),
    (101, "101", "GT_100"),
    (int.MaxValue, "int.MaxValue", "GT_100"),
})
    T(TraceBands.Events(n) == want,
      $"E11-3 Events({nLabel}) == {want}, got {TraceBands.Events(n)}");
foreach (var (n, nLabel, want) in new (int, string, string)[]
{
    (int.MinValue, "int.MinValue", "0"),
    (-1, "-1", "0"),
    (0, "0", "0"),
    (1, "1", "1"),
    (2, "2", "2_5"),
    (5, "5", "2_5"),
    (6, "6", "6_20"),
    (20, "20", "6_20"),
    (21, "21", "GT_20"),
    (100, "100", "GT_20"),
    (101, "101", "GT_20"),
    (int.MaxValue, "int.MaxValue", "GT_20"),
})
    T(TraceBands.Plan(n) == want,
      $"E11-3 Plan({nLabel}) == {want}, got {TraceBands.Plan(n)}");

// E13-4: DurationObjects over synthetic candidate universes. Each candidate entry is one
// distinct object (database, table, or partition) in the emitted universe, so a repeated
// name is two distinct objects sharing it.
var durM = typeof(Refresh).GetMethods(SF)
    .FirstOrDefault(m => m.Name == "DurationObjects" && m.GetParameters().Length == 2);
T(durM != null, "E13-4: DurationObjects present");
static bool PrintableMirror(string name)
{
    if (name.Length is < 1 or > 512) return false;
    foreach (char c in name)
        if (c < ' ') return false;
    return true;
}
string Objects(string[] candidates, (string cls, string raw, long dur)[] hits)
{
    if (durM == null) return "<missing>";
    var hitList = hits.Select(h => new EngineTrace.Hit
    {
        Class = h.cls,
        ObjectName = h.raw,
        Duration = h.dur,
    }).ToList();
    Type paramType = durM.GetParameters()[1].ParameterType;
    object arg;
    if (paramType == typeof(HashSet<string>))
    {
        // Base shape: Run's Allow filtered Printable names into an ordinal HashSet,
        // deduplicating distinct objects that share a bare name before matching.
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in candidates)
            if (PrintableMirror(c)) set.Add(c);
        arg = set;
    }
    else if (paramType == typeof(List<string>))
    {
        // Replacement shape: multiplicity reaches the counting path unfiltered;
        // the counts map applies the Printable filter.
        arg = new List<string>(candidates);
    }
    else
    {
        return "<unexpected-param:" + paramType.Name + ">";
    }
    try
    {
        var result = (JsonArray?)durM.Invoke(null, new object?[] { hitList, arg });
        return result?.ToJsonString() ?? "<null>";
    }
    catch (TargetInvocationException e)
    {
        return "<throw:" + (e.InnerException?.GetType().Name ?? "?") + ">";
    }
}
static (string, string, long) H(string raw, long dur = 150) => ("ProgressReportEnd", raw, dur);
static string Obj(string name, string band) =>
    "[{\"name\":\"" + name + "\",\"duration_band\":\"" + band + "\"}]";
static string Obj2(string n1, string b1, string n2, string b2) =>
    "[{\"name\":\"" + n1 + "\",\"duration_band\":\"" + b1
    + "\"},{\"name\":\"" + n2 + "\",\"duration_band\":\"" + b2 + "\"}]";
const string Null = "<null>";
void Case(string label, string[] candidates, (string, string, long)[] hits, string want)
{
    string got = Objects(candidates, hits);
    T(got == want, $"E13-4 {label}: expected {want}, got {got}");
}

// Ambiguous bare names are suppressed entirely, including exact raw matches.
Case("table and partition share a bare name",
     new[] { "Db", "Sales", "Sales" }, new[] { H("Sales") }, Null);
Case("same partition name in two tables",
     new[] { "Db", "Alpha", "Sales", "Beta", "Sales" }, new[] { H("Sales") }, Null);
Case("database name equals a table name",
     new[] { "Sales", "Sales" }, new[] { H("Sales") }, Null);
Case("qualified raw into a shared bare name",
     new[] { "Sales", "Sales" }, new[] { H("Db.Sales") }, Null);
Case("literal dotted name and its tail both allowed, exact raw",
     new[] { "Db", "A.Sales", "Sales" }, new[] { H("A.Sales") }, Null);
Case("suffix chain with dotted name and tail both allowed",
     new[] { "A.Sales", "Sales" }, new[] { H("X.A.Sales") }, Null);
Case("duplicated dotted name plus tail",
     new[] { "A.Sales", "A.Sales", "Sales" }, new[] { H("A.Sales") }, Null);
Case("dotted name plus duplicated tail",
     new[] { "A.Sales", "Sales", "Sales" }, new[] { H("A.Sales") }, Null);
Case("ambiguous name suppressed, unambiguous name still emitted",
     new[] { "Sales", "Sales", "Orders" }, new[] { H("Sales"), H("Orders", 600) },
     Obj("Orders", "500MS_2S"));

// Preservation controls: unambiguous, unknown, and base-ignored cases are unchanged.
Case("control: unambiguous qualified raw",
     new[] { "Db", "Sales" }, new[] { H("Db.Sales") }, Obj("Sales", "100_500MS"));
Case("control: unambiguous exact raw in a requested subset",
     new[] { "Db", "Sales", "Part1" }, new[] { H("Sales") }, Obj("Sales", "100_500MS"));
Case("control: unambiguous partition qualified raw",
     new[] { "Db", "Sales", "Part1" }, new[] { H("Db.Part1") }, Obj("Part1", "100_500MS"));
Case("control: only the dotted name allowed, suffix chain stays ignored as on base",
     new[] { "A.Sales" }, new[] { H("X.A.Sales") }, Null);
Case("control: only the dotted name allowed, exact raw emitted",
     new[] { "A.Sales" }, new[] { H("A.Sales") }, Obj("A.Sales", "100_500MS"));
Case("control: qualified dotted name stays ignored as on base",
     new[] { "A.Sales" }, new[] { H("Db.A.Sales") }, Null);
Case("control: unknown names ignored",
     new[] { "Sales" }, new[] { H("Unknown"), H("Db.Unknown") }, Null);
Case("control: non-ProgressReportEnd events ignored",
     new[] { "Sales" }, new[] { ("QueryEnd", "Sales", 150L) }, Null);
Case("control: negative duration clamped",
     new[] { "Sales" }, new[] { H("Sales", -50) }, Obj("Sales", "LT_100MS"));
Case("control: exactly 10000 ms bands GT_10S",
     new[] { "Sales" }, new[] { H("Sales", 10000) }, Obj("Sales", "GT_10S"));
Case("control: case-only-differing names stay distinct",
     new[] { "Sales", "SALES" }, new[] { H("Db.Sales"), H("Db.SALES", 600) },
     Obj2("SALES", "500MS_2S", "Sales", "100_500MS"));
Case("control: unprintable candidate name excluded",
     new[] { "Bad\nName", "Sales" }, new[] { H("Bad\nName") }, Null);
string overlong = new string('x', 513);
Case("control: overlong candidate name excluded",
     new[] { overlong, "Sales" }, new[] { H(overlong) }, Null);
Case("control: max duration wins and ordering is unchanged",
     new[] { "Beta", "Alpha" }, new[] { H("Alpha"), H("Beta", 600), H("Alpha", 50) },
     Obj2("Alpha", "100_500MS", "Beta", "500MS_2S"));
Case("control: trailing-dot raw ignored",
     new[] { "Sales" }, new[] { H("Sales.") }, Null);
Case("control: no hits emits nothing",
     new[] { "Sales" }, Array.Empty<(string, string, long)>(), Null);
Case("control: empty candidate universe emits nothing",
     Array.Empty<string>(), new[] { H("Sales") }, Null);

if (failures.Count > 0)
{
    foreach (var f in failures) Console.WriteLine("trace bands refresh names failure: " + f);
    Console.WriteLine("trace bands refresh names failures: " + failures.Count);
    return 1;
}
Console.WriteLine("trace bands refresh names acceptance passed");
return 0;
''', "utf-8")
    label = "offline trace bands and refresh names: exact band boundaries and ambiguous-name suppression"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    last_labels: list[str] = []
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "TraceBandsRefreshNames.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"trace bands refresh names build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            break
        out_lines = proc.stdout.decode("utf-8", "replace").splitlines()
        last_labels = [line[len("trace bands refresh names failure: "):] for line in out_lines
                       if line.startswith("trace bands refresh names failure: ")]
        failure_count = next((int(line.rsplit(" ", 1)[1]) for line in out_lines
                              if line.startswith("trace bands refresh names failures: ")), None)
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"trace bands refresh names acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "failures": failure_count,
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"trace bands refresh names build {attempt + 1}: source trees unchanged",
                                  source_manifests)
    for lab in last_labels:
        expect(f"trace bands refresh names check: {lab}", False)

    # E11-3 red vehicle: the boundary documentation on each TraceBands method states the exact
    # intervals (semantic text, scoped to the doc block directly above each method).
    trace_lines = (S / "engine" / "Trace.cs").read_text("utf-8").splitlines()

    def _doc_before(signature: str) -> str:
        for i, line in enumerate(trace_lines):
            if signature in line:
                doc = []
                j = i - 1
                while j >= 0 and trace_lines[j].lstrip().startswith("///"):
                    doc.append(trace_lines[j].lstrip()[3:])
                    j -= 1
                text = " ".join(reversed(doc))
                text = re.sub(r"<[^>]+>", "", text)
                return " ".join(text.split())
        return ""

    doc_phrases = {
        "public static string Duration(double ms)": (
            "NaN, negative infinity, negatives, zero, and values below 100 map to LT_100MS",
            "[100, 500) maps to 100_500MS",
            "[500, 2000) maps to 500MS_2S",
            "[2000, 10000) maps to 2_10S",
            "10000 and above, including exactly 10000 and positive infinity, maps to GT_10S",
            "boundary is greater-than-or-equal",
        ),
        "public static string Events(int n)": (
            "Zero and negatives map to 0",
            "1-5 map to 1_5",
            "6-20 map to 6_20",
            "21-100 map to 21_100",
            "above 100 maps to GT_100",
        ),
        "public static string Plan(int n)": (
            "Zero and negatives map to 0",
            "1 maps to 1",
            "2-5 map to 2_5",
            "6-20 map to 6_20",
            "above 20 maps to GT_20",
        ),
    }
    docs = {}
    for signature, phrases in doc_phrases.items():
        method = signature.split("(")[0].rsplit(" ", 1)[-1]
        docs[method] = _doc_before(signature)
        for phrase in phrases:
            expect(f"E11-3: TraceBands.{method} documentation states {phrase!r}",
                   phrase in docs[method], {"doc": docs[method]})
    expect("E11-3: band documentation claims no cross-implementation parity",
           all("UNAVAILABLE" not in doc and "parity" not in doc.lower() for doc in docs.values()),
           {"docs": docs})

    # E13-4 supplementary wiring pin: Run itself needs a live connection, so pin that both
    # branches feed object names into the counting path. Repeated table requests are
    # collapsed by resolved name, while shared names of distinct objects are counted.
    refresh_src = (S / "engine" / "Refresh.cs").read_text("utf-8")

    def _cs_body(src: str, signature: str) -> str:
        try:
            j = src.index("{", src.index(signature))
        except ValueError:
            return ""
        depth = 0
        for k in range(j, len(src)):
            if src[k] == "{":
                depth += 1
            elif src[k] == "}":
                depth -= 1
                if depth == 0:
                    return src[j:k + 1]
        return ""

    run_body = _cs_body(refresh_src, "public static JsonObject Run(Req req, Ctx ctx)")
    compact_run = " ".join(run_body.split())
    expect("E13-4 wiring: Run collects candidates into a List<string>",
           "var candidates = new List<string>();" in run_body, {"body_found": bool(run_body)})
    expect("E13-4 wiring: database name feeds the counting path",
           "Allow(candidates, dbName);" in run_body, {"body_found": bool(run_body)})
    expect("E13-4 wiring: all-tables branch feeds table names",
           "Allow(candidates, t.Name);" in run_body, {"body_found": bool(run_body)})
    expect("E13-4 wiring: requested-subset branch feeds resolved tables",
           "else { foreach (var tm in distinctTables) { Allow(candidates, tm.Name); "
           "foreach (var p in tm.Partitions) Allow(candidates, p.Name); } }" in compact_run,
           {"body_found": bool(run_body)})
    expect("E13-4 wiring: both branches feed partition names",
           run_body.count("Allow(candidates, p.Name);") == 2,
           {"count": run_body.count("Allow(candidates, p.Name);")})
    expect("E13-4 wiring: ordinal set deduplicates resolved tables before counting candidates",
           "var resolved = tables.Select(t => conn.Meta.FindTable(t)).ToList();" in run_body
           and "var seen = new HashSet<string>(StringComparer.Ordinal); "
           "foreach (var tm in resolved) { if (!seen.Add(tm!.Name)) continue; "
           "names.Add(tm.Name); distinctTables.Add(tm); }" in compact_run
           and "DurationObjects(hits, candidates)" in run_body
           and ".Distinct(" not in run_body
           and "if (Printable(name)) candidates.Add(name);" in _cs_body(
               refresh_src, "static void Allow(List<string> candidates, string name)"),
           {"body_found": bool(run_body)})


def test_fail_closed_engine_seams(tmp: Path) -> None:
    """Offline .NET acceptance: PKG-T2-07 engine fail-closed seams.

    E01-5 Ctx.Ok envelope-key collisions throw; E01-6 Program.IsSafeVerb seam
    (internal static bool IsSafeVerb(string)); E03-4 Memory relationship
    attribution via reflection on the existing private Attribute; E06-2
    TryReadBaseline spread strictness with DPAPI-protected synthetic
    baselines; E06-3 Perf.Verdict non-finite/negative matrix; E12-2
    Dax.ParseColRef/ResultName expression-character denylist; E13-1 refresh
    decision seam (internal static Refresh.DecideRefreshTables over
    IReadOnlyList<(string Name, bool Exists, IReadOnlyList<int>
    PartitionSourceTypes)>, result stringified as UnknownObject /
    Unsupported / Execute); E15-4 Smoke.ValidateBatch seam (internal static,
    JsonArray -> list of (Id, Dax)) plus Smoke.Run ordering with no server.
    Requires the Windows .NET SDK; no Desktop connection. Every matrix row is
    collected so one hosted run reports all failing labels.
    """
    import xml.etree.ElementTree as ET
    helper = tmp / "fail-closed-seams"
    helper.mkdir()
    artifacts = tmp / "fail-closed-seams-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "FailClosedSeams.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using System.Collections;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using PbzEngine;

var failures = new List<string>();
void T(bool ok, string label) { if (!ok) failures.Add(label); }
const BindingFlags SF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;
const BindingFlags IF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance;
MethodInfo? Seam(Type type, string name) =>
    type.GetMethods(SF).FirstOrDefault(m => m.Name == name && !m.IsGenericMethodDefinition);

// ---- E01-5: Ctx.Ok refuses ok/verb payload keys, control unchanged.
foreach (var (label, fields) in new (string, JsonObject)[]
{
    ("ok alone", new JsonObject { ["ok"] = false }),
    ("verb alone", new JsonObject { ["verb"] = "other" }),
    ("both", new JsonObject { ["ok"] = false, ["verb"] = "other", ["x"] = 1 }),
})
{
    bool threw = false;
    try { Ctx.Ok("ping", fields); }
    catch (InvalidOperationException) { threw = true; }
    T(threw, "E01-5 Ctx.Ok throws on " + label);
}
var okControl = Ctx.Ok("ping", new JsonObject { ["version"] = "1" });
T(okControl["ok"]!.GetValue<bool>() && okControl["verb"]!.GetValue<string>() == "ping"
    && okControl["version"]!.GetValue<string>() == "1", "E01-5 Ctx.Ok nonconflicting control unchanged");

// ---- E01-6: IsSafeVerb seam; trailing newline is not safe (base regex $ matched it).
// typeof(Program) would be this helper's own top-level Program, not the engine's.
var programType = typeof(Ctx).Assembly.GetType("PbzEngine.Program", throwOnError: true)!;
var isSafeVerb = Seam(programType, "IsSafeVerb");
T(isSafeVerb != null, "E01-6 Program.IsSafeVerb seam present");
bool Safe(string v) => isSafeVerb != null && isSafeVerb.Invoke(null, new object[] { v }) is true;
foreach (var (verb, want) in new (string, bool)[]
{
    ("ping", true), ("snapshot-save", true), ("a_b-C9", true), ("", true),
    (new string('a', 64), true), (new string('a', 65), false),
    ("ping\n", false), ("ping\r\n", false), ("ping ", false), (" ping", false),
    ("bad!", false), ("a/b", false), ("a.b", false), ("a\tb", false),
})
    T(Safe(verb) == want, $"E01-6 IsSafeVerb({verb.Replace("\n", "\\n").Replace("\r", "\\r").Replace("\t", "\\t")}) == {want}");

// ---- E06-3 (C# half): Verdict refuses non-finite/negative inputs as NOISY.
foreach (var (oldMs, newMs, spread, want) in new (double, double, double, string)[]
{
    (double.PositiveInfinity, 100, 0, "NOISY"),
    (100, -50, 0, "NOISY"),
    (100, 200, -1, "NOISY"),
    (100, 200, double.NaN, "NOISY"),
    (double.NaN, 100, 0, "NOISY"),
    (100, double.NaN, 0, "NOISY"),
    (100, double.PositiveInfinity, 0, "NOISY"),
    (100, 200, double.PositiveInfinity, "NOISY"),
    (double.NegativeInfinity, 100, 0, "NOISY"),
    (0, 100, 0, "NOISY"),
    (-5, 100, 0, "NOISY"),
    (100, 0, 0, "FASTER"),       // newMs == 0 stays valid
    (100, 100, 0, "SAME"),
    (100, 200, 0, "SLOWER"),
    (200, 100, 0, "FASTER"),
    (100, 110, 0, "SAME"),
    (100, 200, 150, "NOISY"),    // spread covering the delta
})
    T(Perf.Verdict(oldMs, newMs, spread) == want,
        $"E06-3 Verdict({oldMs},{newMs},{spread}) == {want}");

// ---- E12-2: unquoted table expression characters rejected; quoted permissive.
foreach (char ch in "+-*/=<>(){},;&|!%^~\"`")
{
    string text = "A" + ch + "B[Amount]";
    T(Dax.ParseColRef(text) == null, $"E12-2 ParseColRef rejects unquoted '{ch}'");
    T(Dax.ResultName(text) == text, $"E12-2 ResultName leaves rejected '{ch}' raw");
}
foreach (string text in new[] { "A\u0001B[Amount]", "A\u001fB[Amount]", "A\nB[Amount]", "A\tB[Amount]",
                                "1 + Sales[Amount]", "P&L[Amount]", "Sales-2024[Amount]" })
{
    T(Dax.ParseColRef(text) == null, "E12-2 ParseColRef rejects " + text.Replace("\n", "\\n").Replace("\t", "\\t"));
    T(Dax.ResultName(text) == text.Trim(), "E12-2 ResultName raw for " + text.Replace("\n", "\\n").Replace("\t", "\\t"));
}
foreach (var (text, table) in new (string, string)[]
{
    ("Sales[Amount]", "Sales"), ("My Table[Amount]", "My Table"),
    ("Sales.Data[Amount]", "Sales.Data"), ("Sales_Data[Amount]", "Sales_Data"),
    ("T2[Amount]", "T2"), ("Sales Data Mart[Amount]", "Sales Data Mart"),
})
{
    var parsed = Dax.ParseColRef(text);
    T(parsed != null && parsed.Value.Table == table && parsed.Value.Column == "Amount",
        "E12-2 ParseColRef accepts " + text);
    T(Dax.ResultName(text) == table + "[Amount]", "E12-2 ResultName accepts " + text);
}
foreach (var (text, table) in new (string, string)[]
{
    ("'P&L'[Amount]", "P&L"), ("'1 + Sales'[Amount]", "1 + Sales"),
    ("'O''Brien'[Amount]", "O'Brien"), ("'A-B'[Amount]", "A-B"), ("'A/B'[Amount]", "A/B"),
})
{
    var parsed = Dax.ParseColRef(text);
    T(parsed != null && parsed.Value.Table == table && parsed.Value.Column == "Amount",
        "E12-2 ParseColRef quoted permissive " + text);
    T(Dax.ResultName(text) == table + "[Amount]", "E12-2 ResultName quoted " + text);
}
T(Dax.ResultName("[Amount]") == "Amount", "E12-2 ResultName bare column control");

// ---- E13-1: refresh decision seam; UNKNOWN_OBJECT wins in both orderings.
var decide = Seam(typeof(Refresh), "DecideRefreshTables");
T(decide != null, "E13-1 Refresh.DecideRefreshTables seam present");
string Decide(params (string, bool, int[])[] rows)
{
    if (decide == null) return "<missing seam>";
    var input = rows.Select(r => (r.Item1, r.Item2, (IReadOnlyList<int>)r.Item3)).ToList();
    try { return decide.Invoke(null, new object[] { input })?.ToString() ?? "<null>"; }
    catch (Exception ex) { return "<" + ex.GetBaseException().GetType().Name + ">"; }
}
var validCalc = ("Calc", true, new[] { 2 });
var validGroup = ("Group", true, new[] { 7, 2 });
var unsupported = ("Data", true, new[] { 1 });
var zeroParts = ("Empty", true, Array.Empty<int>());
var missing = ("Gone", false, Array.Empty<int>());
T(Decide(unsupported, missing) == "UnknownObject", "E13-1 unsupported-then-missing is UnknownObject");
T(Decide(missing, unsupported) == "UnknownObject", "E13-1 missing-then-unsupported is UnknownObject");
T(Decide(zeroParts, missing) == "UnknownObject", "E13-1 zero-partitions-then-missing is UnknownObject");
T(Decide(unsupported, validCalc) == "Unsupported", "E13-1 unsupported-then-valid is Unsupported");
T(Decide(validCalc, unsupported) == "Unsupported", "E13-1 valid-then-unsupported is Unsupported");
T(Decide(zeroParts, validCalc) == "Unsupported", "E13-1 zero partitions is Unsupported");
T(Decide(validCalc, validGroup) == "Execute", "E13-1 all calculated/group executes");
T(Decide(missing) == "UnknownObject", "E13-1 missing alone is UnknownObject");

// ---- E15-4: ValidateBatch seam + Smoke.Run validates before Conn.Open.
var validateBatch = Seam(typeof(Smoke), "ValidateBatch");
T(validateBatch != null, "E15-4 Smoke.ValidateBatch seam present");
List<(string?, string?)>? Batch(string json)
{
    if (validateBatch == null) return null;
    var visuals = JsonNode.Parse(json)!.AsArray();
    object? result;
    try { result = validateBatch.Invoke(null, new object[] { visuals }); }
    catch (TargetInvocationException) { return null; }
    if (result is not IEnumerable items) return null;
    var rows = new List<(string?, string?)>();
    foreach (var item in items)
    {
        if (item == null) { rows.Add((null, null)); continue; }
        var t = item.GetType();
        object? id = t.GetField("Item1")?.GetValue(item) ?? t.GetProperty("Id")?.GetValue(item);
        object? dax = t.GetField("Item2")?.GetValue(item) ?? t.GetProperty("Dax")?.GetValue(item);
        rows.Add((id as string, dax as string));
    }
    return rows;
}
bool BatchThrows(string json)
{
    if (validateBatch == null) return false;
    var visuals = JsonNode.Parse(json)!.AsArray();
    try { validateBatch.Invoke(null, new object[] { visuals }); return false; }
    catch (TargetInvocationException ex) { return ex.InnerException is BadRequestException; }
}
T(BatchThrows("[{\"id\":\"a\",\"dax\":\"EVALUATE {1}\"},{\"id\":123}]"),
    "E15-4 ValidateBatch rejects later numeric id");
T(BatchThrows("[{\"id\":\"a\",\"dax\":\"EVALUATE {1}\"},\"x\"]"),
    "E15-4 ValidateBatch rejects later non-object element");
T(BatchThrows("[{\"dax\":\"EVALUATE {1}\"}]"), "E15-4 ValidateBatch rejects missing id");
T(BatchThrows("[{\"id\":\"a\",\"dax\":123}]"), "E15-4 ValidateBatch rejects numeric dax");
var goodBatch = Batch("[{\"id\":\"a\",\"dax\":\"EVALUATE {1}\"},{\"id\":\"b\",\"dax\":\"\"},{\"id\":\"c\"}]");
T(goodBatch != null && goodBatch.Count == 3 && goodBatch[0] == ("a", "EVALUATE {1}")
    && goodBatch[1].Item1 == "b" && string.IsNullOrWhiteSpace(goodBatch[1].Item2)
    && goodBatch[2].Item1 == "c" && string.IsNullOrWhiteSpace(goodBatch[2].Item2),
    "E15-4 ValidateBatch valid batch order and empty-dax preserved");
string SmokeRun(string json)
{
    try { Smoke.Run(Req.Parse(json), new Ctx("smoke")); return "<returned>"; }
    catch (BadRequestException) { return "BAD_REQUEST"; }
    catch (EngineException ex) { return ex.Class.ToString(); }
    catch (Exception ex) { return "<" + ex.GetType().Name + ">"; }
}
T(SmokeRun("{\"port\":1,\"visuals\":[{\"id\":\"a\",\"dax\":\"EVALUATE {1}\"},{\"id\":123}]}") == "BAD_REQUEST",
    "E15-4 Smoke.Run malformed later element is BAD_REQUEST before open");
T(SmokeRun("{\"port\":1,\"visuals\":[{\"id\":\"a\",\"dax\":\"EVALUATE {1}\"},\"x\"]}") == "BAD_REQUEST",
    "E15-4 Smoke.Run non-object element is BAD_REQUEST before open");
T(SmokeRun("{\"port\":1}") == "BAD_REQUEST", "E15-4 Smoke.Run missing visuals is BAD_REQUEST before open");
T(SmokeRun("{\"port\":1,\"visuals\":[{\"id\":\"a\",\"dax\":\"\"}]}") == "<returned>",
    "E15-6 Smoke.Run valid empty-dax batch opens no connection (port 1 fail-on-open)");

// ---- E06-2: TryReadBaseline spread strictness over DPAPI synthetic baselines.
var tryRead = Seam(typeof(Perf), "TryReadBaseline");
var baselinePath = Seam(typeof(Perf), "BaselinePath");
T(tryRead != null && baselinePath != null, "E06-2 TryReadBaseline/BaselinePath present");
string baselineDir = Path.Combine(Path.GetTempPath(), "pbz-t207-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(baselineDir);
try
{
    (bool Ok, double Median, double Spread) ReadBaseline(string json, string workload = "w1")
    {
        if (tryRead == null || baselinePath == null) return (false, -1, -1);
        string path = (string)baselinePath.Invoke(null, new object[] { baselineDir, "check" })!;
        File.WriteAllBytes(path, Dpapi.Protect(Encoding.UTF8.GetBytes(json)));
        var args = new object?[] { baselineDir, "check", workload, 0.0, 0.0 };
        bool ok = (bool)tryRead.Invoke(null, args)!;
        return (ok, (double)args[3]!, (double)args[4]!);
    }
    string Body(string spreadField) =>
        "{\"version\":2,\"workload\":\"w1\",\"median\":100" + spreadField + "}";
    T(!ReadBaseline(Body("")).Ok, "E06-2 missing spread refused");
    T(!ReadBaseline(Body(",\"spread\":\"x\"")).Ok, "E06-2 string spread refused");
    T(!ReadBaseline(Body(",\"spread\":-1")).Ok, "E06-2 negative spread refused");
    T(!ReadBaseline(Body(",\"spread\":null")).Ok, "E06-2 null spread refused");
    T(!ReadBaseline(Body(",\"spread\":true")).Ok, "E06-2 boolean spread refused");
    T(!ReadBaseline(Body(",\"spread\":NaN")).Ok, "E06-2 NaN literal spread refused (parse control)");
    T(!ReadBaseline(Body(",\"spread\":Infinity")).Ok, "E06-2 Infinity literal spread refused (parse control)");
    var valid = ReadBaseline(Body(",\"spread\":5"));
    T(valid.Ok && valid.Median == 100 && valid.Spread == 5, "E06-2 valid version-2 baseline accepted");
    var zeroSpread = ReadBaseline(Body(",\"spread\":0"));
    T(zeroSpread.Ok && zeroSpread.Spread == 0, "E06-2 zero spread accepted");
    T(!ReadBaseline("{\"version\":1,\"workload\":\"w1\",\"median\":100,\"spread\":5}").Ok,
        "E06-2 version check preserved");
    T(!ReadBaseline(Body(",\"spread\":5"), "other").Ok, "E06-2 workload check preserved");
    T(!ReadBaseline("{\"version\":2,\"workload\":\"w1\",\"median\":0,\"spread\":5}").Ok,
        "E06-2 zero median refused");
    T(!ReadBaseline("{\"version\":2,\"workload\":\"w1\",\"spread\":5}").Ok,
        "E06-2 missing median refused");
    T(!ReadBaseline("{\"version\":2,\"workload\":\"w1\",\"median\":\"x\",\"spread\":5}").Ok,
        "E06-2 string median refused");
}
finally { try { Directory.Delete(baselineDir, true); } catch { } }

// ---- E03-4: relationship attribution requires the storage table to match From.
var idsType = typeof(Memory).GetNestedType("Ids", BindingFlags.NonPublic)!;
var relType = typeof(Memory).GetNestedType("RelInfo", BindingFlags.NonPublic)!;
var storageType = typeof(Memory).GetNestedType("Storage", BindingFlags.Public | BindingFlags.NonPublic)!;
var attribute = Seam(typeof(Memory), "Attribute");
T(attribute != null, "E03-4 Memory.Attribute present");
object Field(object o, string name) => o.GetType().GetField(name, IF)!.GetValue(o)!;
long LongField(object o, string name) => (long)Field(o, name);
IDictionary DictField(object o, string name) => (IDictionary)Field(o, name);

(TableMeta Sales, TableMeta Other, TableMeta Dim, ColumnMeta SalesAmt, ColumnMeta OtherAmt,
 ColumnMeta DimKey, object Ids, object Storage) Setup()
{
    var sales = new TableMeta { Id = 1, Name = "Sales" };
    var other = new TableMeta { Id = 2, Name = "Other" };
    var dim = new TableMeta { Id = 3, Name = "Dim" };
    var salesAmt = new ColumnMeta { Id = 10, Table = sales, Name = "Amount" };
    var otherAmt = new ColumnMeta { Id = 20, Table = other, Name = "Amount" };
    var dimKey = new ColumnMeta { Id = 30, Table = dim, Name = "Key" };
    sales.Columns.Add(salesAmt); other.Columns.Add(otherAmt); dim.Columns.Add(dimKey);
    var meta = new Meta();
    meta.Tables.Add(sales); meta.Tables.Add(other); meta.Tables.Add(dim);
    object ids = Activator.CreateInstance(idsType, true)!;
    idsType.GetField("Meta", IF)!.SetValue(ids, meta);
    var tables = (IDictionary)idsType.GetField("Tables", IF)!.GetValue(ids)!;
    tables[1UL] = sales; tables[2UL] = other; tables[3UL] = dim;
    var columns = (IDictionary)idsType.GetField("Columns", IF)!.GetValue(ids)!;
    columns[10UL] = salesAmt; columns[20UL] = otherAmt; columns[30UL] = dimKey;
    object storage = Activator.CreateInstance(storageType, true)!;
    return (sales, other, dim, salesAmt, otherAmt, dimKey, ids, storage);
}
void AddRel(object ids, ulong id, string name, ColumnMeta? from, ColumnMeta? to)
{
    object rel = Activator.CreateInstance(relType, IF, null,
        new object?[] { id, name, from, to, true }, null)!;
    ((IDictionary)idsType.GetField("Relationships", IF)!.GetValue(ids)!)[id] = rel;
}
void Attribute(object storage, object ids, string dimension, string tableId, long bytes)
{
    if (attribute == null) return;
    attribute.Invoke(null, new object[] { storage, ids, dimension, tableId, "ignored (1)", bytes, false });
}
bool Credited(object storage, ulong relId, long bytes) =>
    DictField(storage, "Relationships").Contains(relId)
    && (long)DictField(storage, "Relationships")[relId]! == bytes;
bool HomeIs(object storage, ulong relId, TableMeta table) =>
    DictField(storage, "RelationshipHome").Contains(relId)
    && ReferenceEquals(DictField(storage, "RelationshipHome")[relId], table);

{   // ID match, From table matches storage table: credited (control).
    var s = Setup(); AddRel(s.Ids, 100, "RelA", s.SalesAmt, s.DimKey);
    Attribute(s.Storage, s.Ids, "Sales", "R$Sales (1)$RelA (100)", 1000);
    T(Credited(s.Storage, 100, 1000) && HomeIs(s.Storage, 100, s.Sales)
        && LongField(s.Storage, "Total") == 1000 && LongField(s.Storage, "Other") == 0
        && (int)Field(s.Storage, "Unattributed") == 0,
        "E03-4 ID match matching From credited");
}
{   // ID match, From table mismatches storage table: Unattributed, no credit/home.
    var s = Setup(); AddRel(s.Ids, 100, "RelA", s.SalesAmt, s.DimKey);
    Attribute(s.Storage, s.Ids, "Other", "R$Other (2)$RelA (100)", 1000);
    T(!DictField(s.Storage, "Relationships").Contains(100UL)
        && !DictField(s.Storage, "RelationshipHome").Contains(100UL)
        && LongField(s.Storage, "Total") == 1000 && LongField(s.Storage, "Other") == 1000
        && (int)Field(s.Storage, "Unattributed") == 1
        && DictField(s.Storage, "TableRest").Contains(s.Other)
        && (long)DictField(s.Storage, "TableRest")[s.Other]! == 1000,
        "E03-4 ID match mismatching From unattributed");
}
{   // Name fallback, matching From: credited (control).
    var s = Setup(); AddRel(s.Ids, 100, "RelA", s.SalesAmt, s.DimKey);
    Attribute(s.Storage, s.Ids, "Sales", "R$Sales (1)$RelA (999)", 1000);
    T(Credited(s.Storage, 100, 1000) && HomeIs(s.Storage, 100, s.Sales),
        "E03-4 name fallback matching From credited");
}
{   // Name fallback, mismatching From: unattributed.
    var s = Setup(); AddRel(s.Ids, 100, "RelA", s.SalesAmt, s.DimKey);
    Attribute(s.Storage, s.Ids, "Other", "R$Other (2)$RelA (999)", 1000);
    T(!DictField(s.Storage, "Relationships").Contains(100UL)
        && !DictField(s.Storage, "RelationshipHome").Contains(100UL)
        && LongField(s.Storage, "Other") == 1000 && (int)Field(s.Storage, "Unattributed") == 1,
        "E03-4 name fallback mismatching From unattributed");
}
{   // Name fallback ambiguous across tables resolves by From-table filter.
    var s = Setup();
    AddRel(s.Ids, 103, "Dup", s.SalesAmt, s.DimKey);
    AddRel(s.Ids, 104, "Dup", s.OtherAmt, s.DimKey);
    Attribute(s.Storage, s.Ids, "Sales", "R$Sales (1)$Dup (999)", 1000);
    T(Credited(s.Storage, 103, 1000) && !DictField(s.Storage, "Relationships").Contains(104UL)
        && HomeIs(s.Storage, 103, s.Sales),
        "E03-4 name fallback ambiguous names filtered by From table");
}
{   // Name fallback still ambiguous within the storage table: unattributed.
    var s = Setup();
    AddRel(s.Ids, 103, "Dup", s.SalesAmt, s.DimKey);
    AddRel(s.Ids, 105, "Dup", s.SalesAmt, s.DimKey);
    Attribute(s.Storage, s.Ids, "Sales", "R$Sales (1)$Dup (999)", 1000);
    T(DictField(s.Storage, "Relationships").Count == 0
        && LongField(s.Storage, "Other") == 1000 && (int)Field(s.Storage, "Unattributed") == 1,
        "E03-4 name fallback ambiguous within table unattributed");
}
{   // Missing From, ID match: storage table is the only evidence, credited.
    var s = Setup(); AddRel(s.Ids, 102, "RelC", null, s.DimKey);
    Attribute(s.Storage, s.Ids, "Sales", "R$Sales (1)$RelC (102)", 1000);
    T(Credited(s.Storage, 102, 1000) && HomeIs(s.Storage, 102, s.Sales),
        "E03-4 missing From ID match credited via storage table");
}
{   // Missing From, name fallback: credited via storage table.
    var s = Setup(); AddRel(s.Ids, 102, "RelC", null, s.DimKey);
    Attribute(s.Storage, s.Ids, "Other", "R$Other (2)$RelC (999)", 1000);
    T(Credited(s.Storage, 102, 1000) && HomeIs(s.Storage, 102, s.Other),
        "E03-4 missing From name fallback credited via storage table");
}
{   // Conservation: matching + mismatching rows, no double credit, home from match only.
    var s = Setup(); AddRel(s.Ids, 100, "RelA", s.SalesAmt, s.DimKey);
    Attribute(s.Storage, s.Ids, "Other", "R$Other (2)$RelA (100)", 2000);
    Attribute(s.Storage, s.Ids, "Sales", "R$Sales (1)$RelA (100)", 1000);
    T(LongField(s.Storage, "Total") == 3000 && Credited(s.Storage, 100, 1000)
        && LongField(s.Storage, "Other") == 2000 && HomeIs(s.Storage, 100, s.Sales)
        && (int)Field(s.Storage, "Unattributed") == 1,
        "E03-4 byte conservation across rejected and accepted rows");
}
{   // Rejected attribution never updates a pre-existing RelationshipHome.
    var s = Setup(); AddRel(s.Ids, 100, "RelA", s.SalesAmt, s.DimKey);
    DictField(s.Storage, "RelationshipHome")[100UL] = s.Dim;
    Attribute(s.Storage, s.Ids, "Other", "R$Other (2)$RelA (100)", 1000);
    T(HomeIs(s.Storage, 100, s.Dim) && !DictField(s.Storage, "Relationships").Contains(100UL),
        "E03-4 rejected attribution leaves RelationshipHome untouched");
}

if (failures.Count > 0)
{
    foreach (var f in failures) Console.WriteLine("fail closed seams failure: " + f);
    Console.WriteLine("fail closed seams failures: " + failures.Count);
    return 1;
}
Console.WriteLine("fail closed seams acceptance passed");
return 0;
''', "utf-8")
    label = "offline fail-closed seams: envelope, verb, verdict, dax, refresh, smoke, baseline, memory"
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    last_labels: list[str] = []
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project", str(helper / "FailClosedSeams.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(f"fail-closed seams build {attempt + 1}: source trees unchanged",
                                      source_manifests, after_failure=True)
            break
        out_lines = proc.stdout.decode("utf-8", "replace").splitlines()
        last_labels = [line[len("fail closed seams failure: "):] for line in out_lines
                       if line.startswith("fail closed seams failure: ")]
        failure_count = next((int(line.rsplit(" ", 1)[1]) for line in out_lines
                              if line.startswith("fail closed seams failures: ")), None)
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"fail closed seams acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "failures": failure_count,
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(f"fail-closed seams build {attempt + 1}: source trees unchanged",
                                  source_manifests)
    for lab in last_labels:
        expect(f"fail-closed seams check: {lab}", False)


def test_diagnostic_truthfulness(tmp: Path) -> None:
    """Offline .NET acceptance: E08-6, E14-2, E14-4 (PKG-T2-04).

    E08-6: index-load failures are diagnosable and the index version is
    checked. The seam contract this harness pins (green implements it in
    engine/ValueIndex.cs): a closed internal enum IndexLoadReason nested in
    IndexFile with exactly the members Missing, Incomplete, BadGeneration,
    Link, HashMismatch, IdentityMismatch, StaleStamp, BadVersion, Unreadable,
    and a core method

        internal static (JsonObject? Index, IndexLoadReason? Reason)
            TryLoadCore(string privateDir, string databaseId, int port,
                        string modelStamp, Action<string>? log = null)

    Reason is null exactly when Index is non-null. Mapping: Missing = no
    index-current.json manifest; Incomplete = manifest complete is not true;
    BadGeneration = generation missing or not matching the anchored
    \\Aindex-[0-9a-f]{32}\\z (a trailing newline rejects); Link = a LinkGuard
    refusal on the manifest, generation directory, or an artifact;
    HashMismatch = an artifact hash differs from the manifest;
    IdentityMismatch = database_id or port differs; StaleStamp = model_stamp
    differs; BadVersion = index version is not 2 (1, 3, and missing all
    reject; 2 accepts); Unreadable = anything else (malformed JSON, missing
    artifact, DPAPI or IO failure). The log delegate is invoked at most
    once, only for the anomalous reasons Incomplete, BadGeneration, Link,
    HashMismatch, BadVersion, Unreadable, with exactly the closed
    snake_case reason token (incomplete, bad_generation, link,
    hash_mismatch, bad_version, unreadable) and nothing else: never a path,
    never exception text. Routine reasons Missing, IdentityMismatch,
    StaleStamp and success do not log. A throwing log delegate is swallowed
    and the (null, reason) result stands. TryLoad keeps its null contract
    for its sole caller: it delegates to TryLoadCore with the connection
    identity and a lazy stamp provider (() => ModelStamp(conn)), logs
    through EngineLog, and returns only the index. The provider overload
    TryLoadCore(string, string, int, Func<string>, Action<string>?) invokes
    the provider only at the stale-stamp check, after every earlier
    validation has passed: a missing or invalid index never invokes it, and
    a throwing provider classifies as Unreadable, logs only the closed
    "unreadable" token (never exception text), and returns a null index.
    The string-stamp overload above delegates to the provider overload.
    On the base the seam is absent, so the seam checks and source pins fail
    (E08-4 precedent) while the E14 cases below fail on behavior.

    E14-2: Errors.ClassifyMessage narrows the broad transport/socket
    triggers to word-boundary matching with inflection coverage
    (transportation does not classify ENGINE_UNAVAILABLE; transport-level
    and sockets still do) and UNKNOWN_OBJECT takes precedence over
    TYPE_MISMATCH, while ENGINE_UNAVAILABLE still precedes UNKNOWN_OBJECT.
    Genuine type-mismatch, socket/connection, conversion, quoted-name, and
    timeout controls are unmoved.

    E14-4: EngineException normalizes an undefined ErrorClass to OTHER at
    construction, Errors.Classify of it returns OTHER (a defined member),
    and every named member round-trips through construction and Classify.

    Requires the Windows .NET SDK; no Desktop connection. Every row is
    collected so one hosted run reports all failing labels.
    """
    import xml.etree.ElementTree as ET
    valueindex_cs = (S / "engine" / "ValueIndex.cs").read_text(encoding="utf-8")
    errors_cs = (S / "engine" / "Errors.cs").read_text(encoding="utf-8")
    expect("E08-6 pin: generation regex is anchored \\A...\\z",
           re.search(r"\\Aindex-\[0-9a-f\]\{32\}\\z", valueindex_cs) is not None, {})
    expect("E08-6 pin: TryLoadCore seam exists in ValueIndex.cs",
           "TryLoadCore" in valueindex_cs, {})
    expect("E08-6 pin: index version is read on load, not only written",
           valueindex_cs.count('"version"') >= 2,
           {"count": valueindex_cs.count('"version"')})
    expect("E08-6 pin: anomalous index-load reasons log via EngineLog",
           "EngineLog.Write" in valueindex_cs, {})
    expect("E08-6 pin: TryLoad defers the model stamp behind a lazy provider",
           "() => ModelStamp(conn)" in valueindex_cs
           and "Func<string>" in valueindex_cs, {})
    expect("E14-4 pin: EngineException construction guards with Enum.IsDefined",
           "Enum.IsDefined" in errors_cs, {})
    helper = tmp / "diagnostic-truthfulness"
    helper.mkdir()
    artifacts = tmp / "diagnostic-truthfulness-artifacts"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable", "Nullable": "enable"}.items():
        ET.SubElement(properties, key).text = value
    refs = ET.SubElement(project, "ItemGroup")
    ET.SubElement(refs, "ProjectReference", Include=str(S / "engine" / "PbzEngine.csproj"))
    ET.ElementTree(project).write(helper / "DiagnosticTruthfulness.csproj", encoding="unicode")
    (helper / "Program.cs").write_text(r'''
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using PbzEngine;

var failures = new List<string>();
void T(bool ok, string label) { if (!ok) failures.Add(label); }
const BindingFlags SF = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;

// ---- E14-2: ClassifyMessage fixture table.
foreach (var (message, want) in new (string, ErrorClass)[]
{
    // Finding example: UNKNOWN_OBJECT precedence over TYPE_MISMATCH.
    ("Object of type Measure cannot be found", ErrorClass.UNKNOWN_OBJECT),
    ("The column of data type Text cannot be found", ErrorClass.UNKNOWN_OBJECT),
    // ENGINE_UNAVAILABLE still precedes UNKNOWN_OBJECT.
    ("A transport-level error occurred: the object cannot be found", ErrorClass.ENGINE_UNAVAILABLE),
    // Narrowed triggers: transportation is not transport.
    ("Transportation of the result set failed", ErrorClass.OTHER),
    ("The transportation object cannot be found", ErrorClass.UNKNOWN_OBJECT),
    // Inflection coverage the narrowing must keep.
    ("A transport-level error occurred when receiving results", ErrorClass.ENGINE_UNAVAILABLE),
    ("The sockets were closed by the remote host", ErrorClass.ENGINE_UNAVAILABLE),
    // Controls that must not move.
    ("A socket error occurred", ErrorClass.ENGINE_UNAVAILABLE),
    ("Unable to connect to the server", ErrorClass.ENGINE_UNAVAILABLE),
    ("Operand of data type Text is invalid for this operator", ErrorClass.TYPE_MISMATCH),
    ("The value is of type Text and cannot be used here", ErrorClass.TYPE_MISMATCH),
    ("Cannot convert the value to a number", ErrorClass.CONVERSION),
    ("Conversion failed for the supplied value", ErrorClass.CONVERSION),
    ("Measure 'Transportation' cannot be found", ErrorClass.UNKNOWN_OBJECT),
    ("Measure 'socket' cannot be found", ErrorClass.UNKNOWN_OBJECT),
    ("Column cannot be found", ErrorClass.UNKNOWN_OBJECT),
    ("The operation timed out", ErrorClass.TIMEOUT),
    ("Something unexpected happened", ErrorClass.OTHER),
})
    T(Errors.ClassifyMessage(message) == want,
        $"E14-2 ClassifyMessage \"{message}\" -> {want} (got {Errors.ClassifyMessage(message)})");

// ---- E14-4: closed vocabulary at construction.
foreach (var value in new[] { 99, -1, 10 })
{
    var ex = new EngineException((ErrorClass)value, "synthetic undefined class");
    T(ex.Class == ErrorClass.OTHER,
        $"E14-4 (ErrorClass){value} normalizes to OTHER (got {ex.Class})");
    T(Errors.Classify(ex) == ErrorClass.OTHER && Enum.IsDefined(Errors.Classify(ex)),
        $"E14-4 Classify of (ErrorClass){value} returns defined OTHER (got {Errors.Classify(ex)})");
    T(ex.Message == "synthetic undefined class",
        $"E14-4 (ErrorClass){value} normalization preserves the message");
}
foreach (var member in Enum.GetValues<ErrorClass>())
{
    var ex = new EngineException(member, "synthetic named class");
    T(ex.Class == member && Errors.Classify(ex) == member && ex.Class.ToString() == member.ToString(),
        $"E14-4 named member {member} round-trips");
}

// ---- E08-6: index-load seam.
var tryLoad = typeof(IndexFile).GetMethods(SF).FirstOrDefault(m => m.Name == "TryLoad");
T(tryLoad != null && tryLoad.ReturnType == typeof(JsonObject),
    "E08-6 control: IndexFile.TryLoad keeps the JsonObject-or-null contract");
// Two overloads share the name; select each by its full signature so the
// harness never depends on reflection enumeration order.
var core = typeof(IndexFile).GetMethods(SF)
    .FirstOrDefault(m => m.Name == "TryLoadCore" && !m.IsGenericMethodDefinition
        && m.GetParameters().Length == 5
        && m.GetParameters()[3].ParameterType == typeof(string));
T(core != null, "E08-6 seam: IndexFile.TryLoadCore present");
var providerCore = typeof(IndexFile).GetMethods(SF)
    .FirstOrDefault(m => m.Name == "TryLoadCore" && !m.IsGenericMethodDefinition
        && m.GetParameters().Length == 5
        && m.GetParameters()[0].ParameterType == typeof(string)
        && m.GetParameters()[1].ParameterType == typeof(string)
        && m.GetParameters()[2].ParameterType == typeof(int)
        && m.GetParameters()[3].ParameterType == typeof(Func<string>)
        && m.GetParameters()[4].ParameterType == typeof(Action<string>));
T(providerCore != null,
    "E08-6 seam: TryLoadCore(string, string, int, Func<string>, Action<string>) provider overload present");
var reasonType = typeof(IndexFile).GetNestedType("IndexLoadReason",
                     BindingFlags.Public | BindingFlags.NonPublic)
                 ?? typeof(IndexFile).Assembly.GetType("PbzEngine.IndexLoadReason");
T(reasonType is { IsEnum: true }, "E08-6 seam: closed IndexLoadReason enum present");
if (reasonType is { IsEnum: true })
{
    var names = Enum.GetNames(reasonType);
    var wantNames = new[]
    {
        "Missing", "Incomplete", "BadGeneration", "Link", "HashMismatch",
        "IdentityMismatch", "StaleStamp", "BadVersion", "Unreadable",
    };
    T(names.Length == wantNames.Length && wantNames.All(n => names.Contains(n)),
        $"E08-6 seam: IndexLoadReason members are exactly the closed set (got {string.Join(",", names)})");
}
bool signatureOk = false;
if (core != null)
{
    var ps = core.GetParameters();
    signatureOk = ps.Length == 5
        && ps[0].ParameterType == typeof(string) && ps[1].ParameterType == typeof(string)
        && ps[2].ParameterType == typeof(int) && ps[3].ParameterType == typeof(string)
        && ps[4].ParameterType == typeof(Action<string>);
    T(signatureOk,
        "E08-6 seam: TryLoadCore(string, string, int, string, Action<string>) signature");
}

if (core != null && signatureOk)
{
    const string Gen = "index-0123456789abcdef0123456789abcdef";
    var roots = new List<string>();
    string Root(string name)
    {
        string dir = Path.Combine(Path.GetTempPath(),
            "pbz-t204-" + Guid.NewGuid().ToString("N") + "-" + name);
        Directory.CreateDirectory(dir);
        roots.Add(dir);
        return dir;
    }
    static string Sha(byte[] raw) =>
        Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();

    // Writes the three generation artifacts into genDir and returns their hashes.
    Dictionary<string, string> WriteArtifacts(string genDir,
        Action<JsonObject>? mutateIndex = null, string? indexText = null)
    {
        Directory.CreateDirectory(genDir);
        var index = new JsonObject
        {
            ["version"] = 2, ["database_id"] = "db-1", ["port"] = 12345,
            ["model_stamp"] = "stamp-1", ["columns"] = new JsonArray(),
        };
        mutateIndex?.Invoke(index);
        var files = new Dictionary<string, byte[]>
        {
            ["index.json"] = Encoding.UTF8.GetBytes(indexText ?? index.ToJsonString()),
            ["categories.bin"] = Dpapi.Protect(Encoding.UTF8.GetBytes("{\"synthetic\":true}")),
            ["index-summary.json"] = Encoding.UTF8.GetBytes("{}"),
        };
        var hashes = new Dictionary<string, string>();
        foreach (var (name, raw) in files)
        {
            File.WriteAllBytes(Path.Combine(genDir, name), raw);
            hashes[name] = Sha(raw);
        }
        return hashes;
    }

    void WriteManifest(string dir, Dictionary<string, string> hashes,
        Action<JsonObject>? mutateManifest = null, string? generation = null,
        string? manifestText = null)
    {
        var hashObj = new JsonObject();
        foreach (var (name, hash) in hashes) hashObj[name] = hash;
        var manifest = new JsonObject
        {
            ["complete"] = true, ["generation"] = generation ?? Gen, ["sha256"] = hashObj,
        };
        mutateManifest?.Invoke(manifest);
        File.WriteAllText(Path.Combine(dir, "index-current.json"),
            manifestText ?? manifest.ToJsonString());
    }

    string Fixture(string name, Action<JsonObject>? mutateIndex = null,
        Action<JsonObject>? mutateManifest = null, string? generation = null,
        string? manifestText = null, string? indexText = null, bool corruptHash = false)
    {
        string dir = Root(name);
        var hashes = WriteArtifacts(Path.Combine(dir, Gen), mutateIndex, indexText);
        if (corruptHash) hashes["index.json"] = new string('0', 64);
        WriteManifest(dir, hashes, mutateManifest, generation, manifestText);
        return dir;
    }

    (JsonObject? Index, string? Reason, List<string> Logs, string? Threw) Load(
        string dir, bool throwLog = false, bool nullLog = false)
    {
        var logs = new List<string>();
        Action<string>? log = nullLog ? null
            : throwLog ? _ => throw new InvalidOperationException("synthetic log failure")
            : logs.Add;
        try
        {
            var result = core.Invoke(null,
                new object?[] { dir, "db-1", 12345, "stamp-1", log })!;
            var type = result.GetType();
            var index = type.GetField("Item1")!.GetValue(result) as JsonObject;
            var reason = type.GetField("Item2")!.GetValue(result)?.ToString();
            return (index, reason, logs, null);
        }
        catch (TargetInvocationException tie)
        {
            return (null, null, logs, tie.InnerException?.GetType().Name ?? "unknown");
        }
    }

    var classReasons = new List<string?>();
    void Case(string label, string dir, string? wantReason, string? wantLog,
        bool throwLog = false, bool nullLog = false)
    {
        var r = Load(dir, throwLog, nullLog);
        classReasons.Add(r.Reason);
        T(r.Threw == null, $"E08-6 {label}: TryLoadCore does not throw (threw {r.Threw})");
        if (wantReason == null)
            T(r.Index != null && r.Reason == null,
                $"E08-6 {label}: accepted with no reason (reason {r.Reason ?? "null"})");
        else
            T(r.Index == null && r.Reason == wantReason,
                $"E08-6 {label}: rejected as {wantReason} (got {r.Reason ?? "null"})");
        if (wantLog == null)
            T(r.Logs.Count == 0,
                $"E08-6 {label}: no log line (got {string.Join(",", r.Logs)})");
        else
            T(r.Logs.Count == 1 && r.Logs[0] == wantLog,
                $"E08-6 {label}: logs exactly the closed reason \"{wantLog}\" "
                + $"(got {string.Join(",", r.Logs)})");
        T(r.Logs.All(l => !l.Contains(dir) && !l.Contains("SECRET-MARKER")
                          && !l.Contains("synthetic log failure")),
            $"E08-6 {label}: log carries no path and no exception text");
    }

    // Routine reasons and success do not log.
    Case("missing manifest", Root("missing"), "Missing", null);
    Case("identity mismatch database", Fixture("identity-db",
        mutateIndex: o => o["database_id"] = "db-other"), "IdentityMismatch", null);
    Case("identity mismatch port", Fixture("identity-port",
        mutateIndex: o => o["port"] = 9999), "IdentityMismatch", null);
    Case("stale stamp", Fixture("stale",
        mutateIndex: o => o["model_stamp"] = "stamp-other"), "StaleStamp", null);
    var acceptedDir = Fixture("accepted");
    Case("version 2 accepted", acceptedDir, null, null);
    var accepted = Load(acceptedDir);
    T(accepted.Index != null && accepted.Index["version"]!.GetValue<int>() == 2
        && accepted.Index["database_id"]!.GetValue<string>() == "db-1"
        && accepted.Index["categories"] != null,
        "E08-6 version 2 accepted: index returned with categories attached");

    // Anomalous reasons log the closed reason only.
    Case("incomplete manifest", Fixture("incomplete",
        mutateManifest: o => o["complete"] = false), "Incomplete", "incomplete");
    Case("trailing-newline generation", Fixture("badgen-newline",
        generation: Gen + "\n"), "BadGeneration", "bad_generation");
    Case("malformed generation", Fixture("badgen-plain",
        generation: "index-xyz"), "BadGeneration", "bad_generation");
    Case("hash mismatch", Fixture("hash", corruptHash: true),
        "HashMismatch", "hash_mismatch");
    Case("version 1", Fixture("version1", mutateIndex: o => o["version"] = 1),
        "BadVersion", "bad_version");
    Case("version 3", Fixture("version3", mutateIndex: o => o["version"] = 3),
        "BadVersion", "bad_version");
    Case("version missing", Fixture("version-missing",
        mutateIndex: o => o.Remove("version")), "BadVersion", "bad_version");
    Case("malformed manifest", Fixture("unreadable-manifest",
        manifestText: "{not json SECRET-MARKER"), "Unreadable", "unreadable");
    Case("malformed index", Fixture("unreadable-index",
        indexText: "{not json SECRET-MARKER"), "Unreadable", "unreadable");

    // Link refusal: the generation directory is a junction to a valid tree.
    string linkDir = Root("link");
    string linkTarget = Root("link-target");
    var linkHashes = WriteArtifacts(linkTarget);
    WriteManifest(linkDir, linkHashes);
    string junction = Path.Combine(linkDir, Gen);
    bool junctionOk;
    try
    {
        var start = new ProcessStartInfo("cmd.exe",
            $"/d /c mklink /J \"{junction}\" \"{linkTarget}\"")
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        using var proc = Process.Start(start)!;
        proc.StandardOutput.ReadToEnd();
        proc.StandardError.ReadToEnd();
        junctionOk = proc.WaitForExit(60000) && proc.ExitCode == 0;
    }
    catch { junctionOk = false; }
    T(junctionOk, "E08-6 link setup: junction creation succeeds on hosted Windows");
    if (junctionOk)
    {
        Case("generation directory is a link", linkDir, "Link", "link");
        try { Directory.Delete(junction, false); } catch { }
    }

    // Distinct reasons per failure class (the nine closed members, each
    // observed at least once across the cases above, success excluded).
    var observed = classReasons.Where(r => r != null).Distinct().ToList();
    T(observed.Count == 9,
        $"E08-6 distinct reasons per failure class: 9 observed (got {observed.Count}: "
        + string.Join(",", observed) + ")");

    // Logging failure still returns null (with the reason), never throws.
    Case("logging failure on bad version", Fixture("log-failure",
        mutateIndex: o => o["version"] = 1), "BadVersion", null, throwLog: true);
    // A null log delegate is accepted on an anomalous path.
    Case("null log delegate on hash mismatch", Fixture("null-log", corruptHash: true),
        "HashMismatch", null, nullLog: true);

    // E08-6 lazy stamp provider: invoked only at the stale-stamp check.
    if (providerCore != null)
    {
        (JsonObject? Index, string? Reason, List<string> Logs, string? Threw) LoadProvider(
            string dir, Func<string> provider)
        {
            var logs = new List<string>();
            try
            {
                var result = providerCore!.Invoke(null,
                    new object?[] { dir, "db-1", 12345, provider, (Action<string>)logs.Add })!;
                var type = result.GetType();
                var index = type.GetField("Item1")!.GetValue(result) as JsonObject;
                var reason = type.GetField("Item2")!.GetValue(result)?.ToString();
                return (index, reason, logs, null);
            }
            catch (TargetInvocationException tie)
            {
                return (null, null, logs, tie.InnerException?.GetType().Name ?? "unknown");
            }
        }

        int providerCalls = 0;
        Func<string> countingProvider = () => { providerCalls++; return "stamp-1"; };

        var missingProvider = LoadProvider(Root("provider-missing"), countingProvider);
        T(missingProvider.Threw == null && missingProvider.Index == null
            && missingProvider.Reason == "Missing" && providerCalls == 0
            && missingProvider.Logs.Count == 0,
            $"E08-6 provider not invoked on missing index "
            + $"(reason {missingProvider.Reason ?? "null"}, calls {providerCalls})");
        var invalidProvider = LoadProvider(
            Fixture("provider-invalid", mutateIndex: o => o["version"] = 1),
            countingProvider);
        T(invalidProvider.Threw == null && invalidProvider.Index == null
            && invalidProvider.Reason == "BadVersion" && providerCalls == 0
            && invalidProvider.Logs.Count == 1 && invalidProvider.Logs[0] == "bad_version",
            $"E08-6 provider not invoked on invalid index "
            + $"(reason {invalidProvider.Reason ?? "null"}, calls {providerCalls})");
        var identityProvider = LoadProvider(
            Fixture("provider-identity", mutateIndex: o => o["database_id"] = "db-other"),
            countingProvider);
        T(identityProvider.Threw == null && identityProvider.Index == null
            && identityProvider.Reason == "IdentityMismatch" && providerCalls == 0
            && identityProvider.Logs.Count == 0,
            $"E08-6 provider not invoked on identity mismatch "
            + $"(reason {identityProvider.Reason ?? "null"}, calls {providerCalls})");

        // Controls at the stamp point: matching stamp accepts, other rejects.
        var acceptedProvider = LoadProvider(Fixture("provider-accepted"), countingProvider);
        T(acceptedProvider.Threw == null && acceptedProvider.Index != null
            && acceptedProvider.Reason == null && providerCalls == 1
            && acceptedProvider.Logs.Count == 0,
            $"E08-6 provider invoked once at stamp check, matching stamp accepted "
            + $"(reason {acceptedProvider.Reason ?? "null"}, calls {providerCalls})");
        providerCalls = 0;
        var staleProvider = LoadProvider(Fixture("provider-stale"),
            () => { providerCalls++; return "stamp-other"; });
        T(staleProvider.Threw == null && staleProvider.Index == null
            && staleProvider.Reason == "StaleStamp" && providerCalls == 1
            && staleProvider.Logs.Count == 0,
            $"E08-6 provider stamp mismatch is StaleStamp without logging "
            + $"(reason {staleProvider.Reason ?? "null"}, calls {providerCalls})");

        providerCalls = 0;
        var throwingProvider = LoadProvider(Fixture("provider-throwing"), () =>
        {
            providerCalls++;
            throw new InvalidOperationException("SECRET-MARKER synthetic stamp failure");
        });
        T(throwingProvider.Threw == null && throwingProvider.Index == null
            && throwingProvider.Reason == "Unreadable" && providerCalls == 1,
            $"E08-6 throwing stamp provider classified Unreadable, null index, no throw "
            + $"(reason {throwingProvider.Reason ?? "null"}, "
            + $"threw {throwingProvider.Threw ?? "null"}, calls {providerCalls})");
        T(throwingProvider.Logs.Count == 1 && throwingProvider.Logs[0] == "unreadable"
            && throwingProvider.Logs.All(l => !l.Contains("SECRET-MARKER")
                                              && !l.Contains("synthetic stamp failure")),
            $"E08-6 throwing stamp provider logs exactly the closed token "
            + $"(got {string.Join(",", throwingProvider.Logs)})");
    }

    foreach (var root in roots)
        try { Directory.Delete(root, true); } catch { }
}

if (failures.Count > 0)
{
    foreach (var f in failures) Console.WriteLine("diagnostic truthfulness failure: " + f);
    Console.WriteLine("diagnostic truthfulness failures: " + failures.Count);
    return 1;
}
Console.WriteLine("diagnostic truthfulness acceptance passed");
return 0;
''', "utf-8")
    label = ("offline diagnostic truthfulness: index-load reasons, classification "
             "triggers, closed error vocabulary (E08-6, E14-2, E14-4)")
    source_manifests = {source: _tree_manifest(source) for source in (helper, S / "engine")}
    last_labels: list[str] = []
    for attempt in range(2):
        try:
            proc = subprocess.run(["dotnet", "run", "--project",
                                   str(helper / "DiagnosticTruthfulness.csproj"),
                                   "--artifacts-path", str(artifacts),
                                   f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                                  capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            expect(label, False, {"reason": f"{type(exc).__name__}: {exc}"})
            _expect_sources_unchanged(
                f"diagnostic truthfulness build {attempt + 1}: source trees unchanged",
                source_manifests, after_failure=True)
            break
        out_lines = proc.stdout.decode("utf-8", "replace").splitlines()
        last_labels = [line[len("diagnostic truthfulness failure: "):] for line in out_lines
                       if line.startswith("diagnostic truthfulness failure: ")]
        failure_count = next((int(line.rsplit(" ", 1)[1]) for line in out_lines
                              if line.startswith("diagnostic truthfulness failures: ")), None)
        expect(f"{label} (build {attempt + 1})",
               proc.returncode == 0 and b"diagnostic truthfulness acceptance passed" in proc.stdout,
               {"exit": proc.returncode, "failures": failure_count,
                "stderr": proc.stderr.decode("utf-8", "replace")})
        _expect_sources_unchanged(
            f"diagnostic truthfulness build {attempt + 1}: source trees unchanged",
            source_manifests)
    for lab in last_labels:
        expect(f"diagnostic truthfulness check: {lab}", False)


def test_ci_controls() -> None:
    # T115-R03: controls() validates every record before it runs any git command or creates any
    # temporary directory, and names the offending record in a ValueError.
    import ci_manifest
    from unittest import mock

    def attempt(records, entries=(), check_scripts=False):
        try:
            ci_manifest.controls(list(entries), records, check_scripts=check_scripts)
        except Exception as ex:  # noqa: BLE001 - the raised type is the observation
            return type(ex).__name__, str(ex)
        return None, ""

    def names_record(msg: str, rid, index: int) -> bool:
        return (bool(rid) and rid in msg) or re.search(
            rf"(?:record|control|index|entry)\s*(?:#|\[)?{index}\b", msg, re.I) is not None

    base = {"id": "x1", "purpose": "injected", "reason": "r", "exit_code": 3, "argv": ["tests/test_engine.py"]}
    raised, msg = attempt([dict(base)])
    expect("T115-R03 control: the base injected record is accepted", raised is None, {"raised": raised, "msg": msg})

    def drop(key):
        rec = dict(base)
        del rec[key]
        return rec

    # (label, record, control?) where control means the base already raises ValueError for it.
    cases = [
        ("a missing purpose", drop("purpose"), False),
        ("b exit_code True", dict(base, exit_code=True), False),
        ("c exit_code 0", dict(base, exit_code=0), True),
        ("c exit_code -3", dict(base, exit_code=-3), True),
        ("d argv string", dict(base, argv="tests/test_engine.py"), False),
        ("e argv empty", dict(base, argv=[]), False),
        ("f id missing", drop("id"), False),
        ("f id empty", dict(base, id=""), False),
        ("f reason empty", dict(base, reason=""), True),
        ("g purpose bogus", dict(base, purpose="bogus"), True),
        ("h revision not 40-hex", dict(base, revision="abc", script="tests/test_engine.py"), True),
        ("h sha256 malformed", dict(base, revision="0" * 40, script="tests/test_engine.py", sha256="XYZ"), False),
    ]
    for label, rec, control in cases:
        raised, msg = attempt([rec])
        prefix = "T115-R03 control" if control else "T115-R03"
        expect(f"{prefix}: {label} raises ValueError", raised == "ValueError", {"raised": raised, "msg": msg})
        expect(f"T115-R03: {label} ValueError names the record",
               raised == "ValueError" and names_record(msg, rec.get("id"), 0), {"raised": raised, "msg": msg})

    # Batch: a malformed later record is refused before the earlier valid historical record runs git
    # or allocates a control directory.
    blob = b"print('historical control')\n"
    sha = hashlib.sha256(blob).hexdigest()
    calls = []

    def stub(*args, **kwargs):
        calls.append(args)
        return blob

    entries = [{"id": "engine", "argv": ["tests/test_engine.py"], "windows": True, "engine": True}]
    rec1 = {"id": "engine", "purpose": "historical", "reason": "known failure", "exit_code": 3,
            "revision": "a" * 40, "script": "tests/test_engine.py", "sha256": sha, "argv": ["tests/test_engine.py"]}
    rec2 = {"id": "bad2", "purpose": "injected", "reason": "x", "exit_code": True, "argv": ["tests/test_engine.py"]}
    allocs = []
    real_td = ci_manifest.tempfile.TemporaryDirectory

    def td_spy(*args, **kwargs):
        allocs.append(args)
        return real_td(*args, **kwargs)

    dirs_before = len(ci_manifest._CONTROL_DIRS)
    with mock.patch.object(ci_manifest.subprocess, "check_output", stub), \
            mock.patch.object(ci_manifest.tempfile, "TemporaryDirectory", td_spy):
        raised, msg = attempt([rec1, rec2], entries, check_scripts=True)
    expect("T115-R03: batch with a malformed second record raises ValueError", raised == "ValueError",
           {"raised": raised, "msg": msg})
    expect("T115-R03: batch ValueError names the second record",
           raised == "ValueError" and names_record(msg, "bad2", 1), {"msg": msg})
    expect("T115-R03: batch runs no git show before refusing", not calls, {"calls": len(calls)})
    expect("T115-R03: batch calls the control-directory allocator zero times before refusing",
           not allocs, {"allocs": len(allocs)})
    expect("T115-R03: batch allocates no control directory before refusing",
           len(ci_manifest._CONTROL_DIRS) == dirs_before,
           {"before": dirs_before, "after": len(ci_manifest._CONTROL_DIRS)})

    calls.clear()
    allocs.clear()
    dirs_mid = len(ci_manifest._CONTROL_DIRS)
    outcome = None
    with mock.patch.object(ci_manifest.subprocess, "check_output", stub), \
            mock.patch.object(ci_manifest.tempfile, "TemporaryDirectory", td_spy):
        try:
            outcome = ci_manifest.controls(entries, [dict(rec1)], check_scripts=True)
        except Exception as ex:  # noqa: BLE001 - the raised type is the observation
            outcome = ex
    expect("T115-R03 control: a valid historical batch runs git show once and maps the expected failure",
           isinstance(outcome, tuple) and len(calls) == 1 and "engine" in outcome[1],
           {"outcome": repr(outcome)[:200], "calls": len(calls)})
    expect("T115-R03 control: the allocator spy observes the valid batch's control directory",
           len(allocs) == 1 and len(ci_manifest._CONTROL_DIRS) == dirs_mid + 1,
           {"allocs": len(allocs), "dirs": len(ci_manifest._CONTROL_DIRS) - dirs_mid})


def test_pkg_t4_04_split2_boundary(tmp: Path) -> None:
    """Run the engine-backed cases from the boundary harness on Windows."""
    import xml.etree.ElementTree as ET

    helper = tmp / "pkg-t4-04-split2"
    helper.mkdir()
    artifacts = helper / "artifacts"
    engine = S / "engine"
    project = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
    properties = ET.SubElement(project, "PropertyGroup")
    for key, value in {"OutputType": "Exe", "TargetFramework": "net10.0",
                       "RuntimeIdentifier": "win-x64", "ImplicitUsings": "enable",
                       "Nullable": "enable", "DefineConstants": "PKG_T4_04_SPLIT2"}.items():
        ET.SubElement(properties, key).text = value
    items = ET.SubElement(project, "ItemGroup")
    ET.SubElement(items, "ProjectReference", Include=str(engine / "PbzEngine.csproj"))
    ET.SubElement(items, "Compile", Include=str(engine / "boundary-tests" / "Program.cs"))
    path = helper / "PkgT404Split2.csproj"
    ET.ElementTree(project).write(path, encoding="unicode")
    label = "PKG-T4-04 split 2 boundary (E05-9, E08-15, A-tokens-4)"
    try:
        proc = subprocess.run(["dotnet", "run", "--project", str(path),
                               "--artifacts-path", str(artifacts),
                               f"-p:BaseOutputPath={artifacts / 'bin'}/"],
                              capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        expect(label, False, str(exc))
        return
    expect(label, proc.returncode == 0 and "ALL PASS" in proc.stdout,
           {"exit": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr})


def test_offline(env: Env, tmp: Path) -> None:
    test_grouped_streaming(tmp)
    test_perf_agg_recognition(tmp)
    test_word_index_flags(tmp)
    test_index_stamp_binding(tmp)
    test_emit_terminal(tmp)
    test_compiles_probe(tmp)
    test_engine_minor_t315(tmp)
    test_engine_minor_t305()
    test_scrub_truncation_unicode(tmp)
    test_scrub_engine_names(tmp)
    test_scrub_approved_names(tmp)
    test_tuple_hmac_spec()
    test_snapshot_core(tmp)
    test_numeric_precision(tmp)
    test_engine_minor_t245(tmp)
    test_engine_minor_t245_split2(tmp)
    test_pkg_t4_04_split2_boundary(tmp)
    test_value_index_t311(tmp)
    test_tmdl_cleanup(tmp)
    test_truncation_seams(tmp)
    test_numeric_boundaries(tmp)
    test_trace_bands_refresh_names(tmp)
    test_fail_closed_engine_seams(tmp)
    test_diagnostic_truthfulness(tmp)
    test_ci_controls()
    r = engine("ping", None, "ping-empty", raw=b"")
    expect("ping without private_dir", r and r.get("ok") is True and r.get("version") == "1", r)
    r = engine("ping", {"private_dir": str(env.pd)}, "ping")
    expect("ping creates private_dir/logs/snapshots", r and r["ok"] and (env.pd / "logs").is_dir() and (env.pd / "snapshots").is_dir(), r)
    r = engine("no-such-verb", {"private_dir": str(env.pd)}, "unknown-verb")
    expect("unknown verb -> BAD_REQUEST without log_id (E01-1)", r and r["ok"] is False and r["class"] == "BAD_REQUEST" and "log_id" not in r, r)
    r = engine("health", None, "bad-json", raw=b"{not json")
    expect("invalid JSON -> BAD_REQUEST", r and r["ok"] is False and r["class"] == "BAD_REQUEST", r)
    r = engine("health", {"port": 1}, "no-private-dir")
    expect("missing private_dir -> BAD_REQUEST without log_id", r and r["class"] == "BAD_REQUEST" and "log_id" not in r, r)
    r = engine("health", {"private_dir": "relative\\dir", "port": 1}, "relative-private-dir")
    expect("relative private_dir -> BAD_REQUEST", r and r["class"] == "BAD_REQUEST", r)
    r = engine("probe", {"private_dir": str(env.pd), "port": 1, "table": "Hours", "disclosure": "loose"}, "bad-disclosure")
    expect("bad disclosure -> BAD_REQUEST", r and r["class"] == "BAD_REQUEST", r)
    r = engine("connect", {"private_dir": str(env.pd)}, "no-port")
    expect("missing port -> BAD_REQUEST", r and r["class"] == "BAD_REQUEST", r)
    r = engine("connect", {"private_dir": str(env.pd), "port": 1}, "closed-port")
    expect("closed port -> ENGINE_UNAVAILABLE", r and r["ok"] is False and r["class"] == "ENGINE_UNAVAILABLE", r)

    # E01-1: validate before creating anything. Rejected requests create no
    # directories and carry no log_id. Precedence: (1) unsafe verb charset
    # (verb replaced "invalid"), (2) unknown verb, (3) missing/relative
    # private_dir, (4) LinkGuard on logs/snapshots/results, (5) timeout_s,
    # (6) disclosure. Pairs whose classes coincide are pinned by verb echo,
    # log_id absence and directory absence; LinkGuard pairs are pinned by
    # OTHER beating BAD_REQUEST. The Fail envelope carries a "reason" only
    # for closed synth reasons (Ctx.Fail), never for private_dir/timeout_s/
    # disclosure, so pairs (3)>(5), (3)>(6) and (5)>(6) share one observable:
    # BAD_REQUEST, verb echo, no log_id, no reason, no directories created.
    # The combined cases below pin that observable for each pair; they cannot
    # (and do not claim to) distinguish which same-class check fired first.
    def fresh_pd(name: str) -> Path:
        return tmp / f"e011-{name}"

    def expect_rejected_no_dirs(label: str, verb: str, req: dict, want_verb: str,
                                pd: Path | None) -> None:
        r = engine(verb, req, label)
        expect(f"E01-1 {label}: BAD_REQUEST, verb {want_verb!r}, no log_id, no directories",
               r and r["ok"] is False and r["verb"] == want_verb and r["class"] == "BAD_REQUEST"
               and "log_id" not in r and "reason" not in r
               and (pd is None or not pd.exists()), r)

    pd = fresh_pd("unknown")
    expect_rejected_no_dirs("unknown-verb-fresh", "no-such-verb", {"private_dir": str(pd)},
                            "no-such-verb", pd)
    pd = fresh_pd("unsafe")
    expect_rejected_no_dirs("unsafe-verb-fresh", "bad verb!", {"private_dir": str(pd)},
                            "invalid", pd)
    expect_rejected_no_dirs("unsafe-verb-relative-pd", "bad verb!",
                            {"private_dir": "relative\\dir"}, "invalid", None)
    pd = fresh_pd("unknown-timeout-disclosure")
    expect_rejected_no_dirs("unknown-verb-beats-timeout-disclosure", "no-such-verb",
                            {"private_dir": str(pd), "timeout_s": 0, "disclosure": "bogus"},
                            "no-such-verb", pd)
    pd = fresh_pd("timeout-zero")
    expect_rejected_no_dirs("timeout-zero", "health",
                            {"private_dir": str(pd), "port": 1, "timeout_s": 0}, "health", pd)
    pd = fresh_pd("timeout-high")
    expect_rejected_no_dirs("timeout-too-high", "health",
                            {"private_dir": str(pd), "port": 1, "timeout_s": 3601}, "health", pd)
    pd = fresh_pd("disclosure")
    expect_rejected_no_dirs("bad-disclosure-fresh", "health",
                            {"private_dir": str(pd), "port": 1, "disclosure": "bogus"}, "health", pd)
    pd = fresh_pd("ping-timeout")
    expect_rejected_no_dirs("ping-timeout-zero", "ping",
                            {"private_dir": str(pd), "timeout_s": 0}, "ping", pd)
    pd = fresh_pd("ping-disclosure")
    expect_rejected_no_dirs("ping-bad-disclosure", "ping",
                            {"private_dir": str(pd), "disclosure": "bogus"}, "ping", pd)
    expect_rejected_no_dirs("missing-pd-beats-timeout", "health",
                            {"port": 1, "timeout_s": 0}, "health", None)
    expect_rejected_no_dirs("relative-pd-beats-disclosure", "health",
                            {"private_dir": "relative\\dir", "port": 1, "disclosure": "bogus"},
                            "health", None)
    pd = fresh_pd("timeout-disclosure")
    expect_rejected_no_dirs("timeout-and-disclosure-both-invalid", "health",
                            {"private_dir": str(pd), "port": 1, "timeout_s": 0,
                             "disclosure": "bogus"}, "health", pd)
    expect_rejected_no_dirs("missing-pd-beats-timeout-and-disclosure", "health",
                            {"port": 1, "timeout_s": 0, "disclosure": "bogus"},
                            "health", None)
    pd = fresh_pd("valid-ping")
    r = engine("ping", {"private_dir": str(pd)}, "e011-valid-ping")
    expect("E01-1 valid ping creates private_dir/logs/snapshots/results",
           r and r["ok"] is True and (pd / "logs").is_dir() and (pd / "snapshots").is_dir()
           and (pd / "snapshots" / "results").is_dir(), r)
    from _junction import make_junction as _make_junction_e011
    link_pd = tmp / "e011-link-pd"
    link_pd.mkdir()
    link_target = tmp / "e011-link-target"
    link_target.mkdir()
    if _make_junction_e011(None, str(link_pd / "logs"), str(link_target)):
        r = engine("no-such-verb", {"private_dir": str(link_pd)}, "e011-unknown-beats-linkguard")
        expect("E01-1 unknown verb beats LinkGuard: BAD_REQUEST, no log_id",
               r and r["ok"] is False and r["verb"] == "no-such-verb"
               and r["class"] == "BAD_REQUEST" and "log_id" not in r, r)
        r = engine("bad verb!", {"private_dir": str(link_pd)}, "e011-unsafe-beats-linkguard")
        expect("E01-1 unsafe verb beats LinkGuard: BAD_REQUEST, verb invalid, no log_id",
               r and r["ok"] is False and r["verb"] == "invalid"
               and r["class"] == "BAD_REQUEST" and "log_id" not in r, r)
        r = engine("health", {"private_dir": str(link_pd), "port": 1, "timeout_s": 0},
                   "e011-linkguard-beats-timeout")
        expect("E01-1 LinkGuard beats timeout_s: OTHER, no log_id, no snapshots/results",
               r and r["ok"] is False and r["class"] == "OTHER" and "log_id" not in r
               and not (link_pd / "snapshots").exists(), r)
        r = engine("health", {"private_dir": str(link_pd), "port": 1, "disclosure": "bogus"},
                   "e011-linkguard-beats-disclosure")
        expect("E01-1 LinkGuard beats disclosure: OTHER, no log_id, no snapshots/results",
               r and r["ok"] is False and r["class"] == "OTHER" and "log_id" not in r
               and not (link_pd / "snapshots").exists()
               and not any(link_target.iterdir()), r)
    elif os.name == "nt":
        # Hosted Windows must be able to create a junction; unavailability
        # (e.g. cmd missing) is a failure here, never a silent skip.
        expect("E01-1 LinkGuard precedence: junction available on Windows", False,
               {"os_name": os.name})
    else:
        print("SKIP E01-1 LinkGuard precedence: creating a junction is unavailable")

    # E15-4 (exe ordering): malformed smoke batch is BAD_REQUEST before any
    # connection attempt; a valid empty-dax batch reaches the connection.
    pd = fresh_pd("smoke")
    r = engine("smoke", {"private_dir": str(pd), "port": 1, "visuals": [
        {"id": "a", "dax": "EVALUATE {1}"}, {"id": 123}]}, "e154-smoke-numeric-id")
    expect("E15-4 smoke malformed later element -> BAD_REQUEST before open",
           r and r["ok"] is False and r["class"] == "BAD_REQUEST", r)
    r = engine("smoke", {"private_dir": str(pd), "port": 1, "visuals": [
        {"id": "a", "dax": "EVALUATE {1}"}, "x"]}, "e154-smoke-non-object")
    expect("E15-4 smoke non-object element -> BAD_REQUEST before open",
           r and r["ok"] is False and r["class"] == "BAD_REQUEST", r)
    r = engine("smoke", {"private_dir": str(pd), "port": 1}, "e154-smoke-missing-visuals")
    expect("E15-4 smoke missing visuals -> BAD_REQUEST before open",
           r and r["ok"] is False and r["class"] == "BAD_REQUEST", r)
    r = engine("smoke", {"private_dir": str(pd), "port": 1, "visuals": [
        {"id": "a", "dax": ""}]}, "e154-smoke-empty-dax")
    expect("E15-6 smoke valid empty-dax batch opens no connection -> UNSUPPORTED",
           r and r["ok"] is True and r["visuals"][0]["status"] == "UNSUPPORTED", r)


    # tmdl-validate: the fixture itself
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(MODEL_DEF)}, "tmdl-fixture")
    expect("tmdl-validate fixture: valid, no errors/missing/orphans",
           r and r["ok"] and r["valid"] is True and r["errors"] == [] and r["missing_refs"] == [] and r["orphan_files"] == [], r)

    # tmdl-validate: broken copies (outside S; deleted at the end)
    def variant(name: str, rel: str, old: str, new: str) -> Path:
        d = tmp / name
        shutil.copytree(MODEL_DEF, d)
        f = d / rel
        text = f.read_text("utf-8")
        assert old in text, (name, rel)
        f.write_text(text.replace(old, new, 1), "utf-8")
        return d

    bad, strc, ind, col = req_canary("-TMDLBAD-"), req_canary("-TMDLSTR-"), req_canary("-TMDLIND-"), req_canary("-COL-")
    d = variant("syn1", "tables/Person.tmdl", "sourceColumn: [Email]", f'{bad} === "{strc}"\n\t\tsourceColumn: [Email]')
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-syntax")
    e = (r or {}).get("errors") or [{}]
    expect("tmdl syntax error: SYNTAX in tables/Person.tmdl with a line number",
           r and r["valid"] is False and e[0].get("class") == "SYNTAX" and e[0].get("file") == "tables/Person.tmdl" and isinstance(e[0].get("line"), int), r)
    d = variant("syn2", "tables/Project.tmdl", "\tcolumn Title", f"   column '{ind}'")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-indent")
    e = (r or {}).get("errors") or [{}]
    expect("tmdl indentation error with quoted canary line: SYNTAX, file Project", r and e[0].get("class") == "SYNTAX" and e[0].get("file") == "tables/Project.tmdl", r)
    d = variant("syn3", "tables/Hours.tmdl", "dataType: double", "dataType: nonsense")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-value")
    e = (r or {}).get("errors") or [{}]
    expect("tmdl bad property value: SYNTAX, file Hours", r and e[0].get("class") == "SYNTAX" and e[0].get("file") == "tables/Hours.tmdl", r)
    d = variant("ref1", "relationships.tmdl", "toColumn: Person.Name", f"toColumn: Person.'{col}'")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-reference")
    e = (r or {}).get("errors") or [{}]
    expect("tmdl broken relationship: UNKNOWN_OBJECT in relationships.tmdl",
           r and r["valid"] is False and e[0].get("class") == "UNKNOWN_OBJECT" and e[0].get("file") == "relationships.tmdl", r)
    expect("tmdl broken relationship: resolution_errors_total/truncated disclosed",
           r and r.get("resolution_errors_total") == len(e) and r.get("resolution_errors_truncated") is False, r)
    d = variant("ghost", "model.tmdl", "ref table Notes", "ref table Notes\nref table Ghost")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-missing-ref")
    expect("tmdl missing ref: missing_refs = tables/Ghost.tmdl, invalid", r and r["valid"] is False and r["missing_refs"] == ["tables/Ghost.tmdl"], r)
    d = variant("orph", "model.tmdl", "ref table Notes", "")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-orphan")
    expect("tmdl orphan: orphan_files = tables/Notes.tmdl, still valid", r and r["valid"] is True and r["orphan_files"] == ["tables/Notes.tmdl"], r)
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(tmp / "nope")}, "tmdl-no-folder")
    expect("tmdl missing folder -> BAD_REQUEST", r and r["class"] == "BAD_REQUEST", r)

    # tmdl-validate: indented reference lines (E05-3, redesign revision 2). Each
    # variant makes the indented line the target's only reference and preserves
    # the rest. The inventory is asserted on its own expect; where the hosted
    # logs witness the serializer's SYNTAX error for model.tmdl on both the base
    # and the fixed tree, a separate companion expect pins that error surface
    # (class SYNTAX, file model.tmdl; the message and line are not matched).
    # The serializer rejects an indented ref line itself, so no case here
    # asserts valid is True for an indented-ref file.
    def e053_syntax(r):
        return any(e.get("class") == "SYNTAX" and e.get("file") == "model.tmdl"
                   for e in ((r or {}).get("errors") or []))

    d = variant("e053sp", "model.tmdl", "ref table Notes", "  ref table Notes")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-indent-spaces")
    expect("tmdl indented ref (spaces) inventory: existing target is neither missing nor orphan",
           r and r["missing_refs"] == [] and r["orphan_files"] == [], r)
    expect("tmdl indented ref (spaces) serializer companion: SYNTAX in model.tmdl", e053_syntax(r), r)
    d = variant("e053tab", "model.tmdl", "ref table Notes", "\tref table Notes")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-indent-tab")
    expect("tmdl indented ref (tab) inventory: existing target is neither missing nor orphan",
           r and r["missing_refs"] == [] and r["orphan_files"] == [], r)
    expect("tmdl indented ref (tab) serializer companion: SYNTAX in model.tmdl", e053_syntax(r), r)
    d = variant("e053miss", "model.tmdl", "ref table Notes", "ref table Notes\n  ref table Ghost")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-indent-missing")
    expect("tmdl indented ref to a missing target inventory: missing_refs = tables/Ghost.tmdl, invalid",
           r and r["valid"] is False and r["missing_refs"] == ["tables/Ghost.tmdl"] and r["orphan_files"] == [], r)
    d = tmp / "e053quoted"
    shutil.copytree(MODEL_DEF, d)
    (d / "tables" / "Notes.tmdl").rename(d / "tables" / "Quoted Name.tmdl")
    qf = d / "tables" / "Quoted Name.tmdl"
    qtext = qf.read_text("utf-8")
    qf.write_text(qtext.replace("table Notes", "table 'Quoted Name'").replace(
        "partition Notes = m", "partition 'Quoted Name' = m"), "utf-8")
    mf = d / "model.tmdl"
    mtext = mf.read_text("utf-8")
    mf.write_text(mtext.replace('annotation PBI_QueryOrder = ["Notes"]',
                                'annotation PBI_QueryOrder = ["Quoted Name"]').replace(
        "ref table Notes", "  ref table 'Quoted Name'"), "utf-8")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-quoted")
    expect("tmdl indented quoted ref inventory: neither missing nor orphan",
           r and r["missing_refs"] == [] and r["orphan_files"] == [], r)
    expect("tmdl indented quoted ref serializer companion: SYNTAX in model.tmdl", e053_syntax(r), r)
    d = variant("e053resume", "model.tmdl", "ref table Notes",
                "ref table Notes\nannotation PBI_E053Context = \"\"\"\n\tref table Ghost\n\"\"\"\n  ref table Specter")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-resumes")
    expect("tmdl recognition resumes after a multiline string inventory: missing_refs = tables/Specter.tmdl",
           r and r["valid"] is False and r["missing_refs"] == ["tables/Specter.tmdl"] and r["orphan_files"] == [], r)
    d = variant("e053comment", "model.tmdl", "ref table Notes", "ref table Notes\n// \"\"\"\n  ref table Specter")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-comment")
    expect("tmdl comment delimiter text does not suppress a genuine ref inventory: missing_refs = tables/Specter.tmdl",
           r and r["missing_refs"] == ["tables/Specter.tmdl"] and r["orphan_files"] == [], r)
    # E05-3 controls: pass before and after. The multiline control's fixture
    # shape is itself rejected by the serializer, so it asserts the inventory
    # outcome (the string content is not a directive) plus the SYNTAX companion.
    d = variant("e053ctx", "model.tmdl", "ref table Notes",
                "ref table Notes\nannotation PBI_E053Context = \"\"\"\n\tref table Ghost\n\"\"\"")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-context")
    expect("tmdl multiline string content is not a directive inventory: no missing or orphans from the content",
           r and r["missing_refs"] == [] and r["orphan_files"] == [], r)
    expect("tmdl multiline string content serializer companion: SYNTAX in model.tmdl", e053_syntax(r), r)
    d = variant("e053qdelim", "model.tmdl", "ref table Person", "ref table 'A\"\"\"B'\nref table Person")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-quoted-delim")
    expect("tmdl quoted name containing a delimiter sequence: Person stays referenced, exact missing entry",
           r and r["orphan_files"] == [] and r["missing_refs"] == ["tables/A%22%22%22B.tmdl"], r)
    d = variant("e053norm", "model.tmdl", "ref table Person", "annotation PBI_E053Normal = \"a\"\"\"\nref table Person")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-normal-string")
    expect("tmdl normal string containing a delimiter sequence: Person stays referenced",
           r and r["missing_refs"] == [] and r["orphan_files"] == [], r)
    d = variant("e053prose", "model.tmdl", "ref table Person", " reference table Person")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-e05-3-prose")
    expect("tmdl prose line is not a directive: orphan_files = tables/Person.tmdl",
           r and r["orphan_files"] == ["tables/Person.tmdl"] and r["missing_refs"] == [], r)

    # tmdl-validate: inventory parity cases (P2 commit 1)
    from _junction import make_junction

    def copy_model(name: str) -> Path:
        d = tmp / name
        shutil.copytree(MODEL_DEF, d)
        return d

    def expect_surface(label: str, r, valid: bool, error_pairs: list, missing: list, orphans: list) -> None:
        resp = r or {}
        errors = resp.get("errors")
        pairs = [(e.get("file"), e.get("class")) for e in errors] if isinstance(errors, list) else None
        expect(label,
               resp.get("ok") is True and resp.get("valid") is valid and pairs == error_pairs
               and resp.get("missing_refs") == missing and resp.get("orphan_files") == orphans, r)

    def expect_rejection(label: str, r, cls: str) -> None:
        resp = r or {}
        expect(label,
               resp.get("ok") is False and resp.get("verb") == "tmdl-validate" and resp.get("class") == cls
               and "valid" not in resp and "errors" not in resp
               and "missing_refs" not in resp and "orphan_files" not in resp, r)

    def append_refs(path: Path, *refs: str) -> None:
        text = path.read_text("utf-8")
        if not text.endswith("\n"):
            text += "\n"
        path.write_text(text + "".join(f"{ref}\n" for ref in refs), "utf-8")

    d = copy_model("c2")
    append_refs(d / "model.tmdl", "ref table Ghost", "ref role 'Ghost Role'")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c2")
    expect_surface("tmdl-parity-c2", r, False, [], ["tables/Ghost.tmdl", "roles/Ghost Role.tmdl"], [])

    d = copy_model("c3")
    (d / "tables/Person.tmdl").rename(d / "tables/person.tmdl")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c3")
    expect_surface("tmdl-parity-c3", r, True, [], [], [])

    d = copy_model("c4")
    shutil.copyfile(d / "roles/Canary Reader.tmdl", d / "roles/Canary%20Reader.tmdl")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c4")
    expect_surface("tmdl-parity-c4", r, False, [("roles/Canary%20Reader.tmdl", "SYNTAX")], [], [])

    d = copy_model("c5")
    model = d / "model.tmdl"
    lines = model.read_text("utf-8").splitlines(keepends=True)
    model.write_text("".join(line for line in lines if line.strip() not in {
        "ref table Notes", "ref role 'Canary Reader'",
    }), "utf-8")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c5")
    expect_surface("tmdl-parity-c5", r, True, [], [], ["tables/Notes.tmdl", "roles/Canary Reader.tmdl"])

    d = copy_model("c6")
    person = (d / "tables/Person.tmdl").read_bytes()
    (d / "tables/b.tmdl").write_bytes(person.replace(b"table Person", b"table b", 1))
    (d / "tables/C.tmdl").write_bytes(person.replace(b"table Person", b"table C", 1))
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c6")
    expect_surface("tmdl-parity-c6", r, False, [("tables/b.tmdl", "SYNTAX")], [], ["tables/C.tmdl", "tables/b.tmdl"])

    d = copy_model("c7")
    (d / "model.tmdl").unlink()
    append_refs(d / "database.tmdl", "ref model X")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c7")
    expect_surface("tmdl-parity-c7", r, False, [], ["model.tmdl"], [
        "tables/DimDate.tmdl", "tables/ExceptionType.tmdl", "tables/Hours.tmdl",
        "tables/Notes.tmdl", "tables/Person.tmdl", "tables/Project.tmdl", "roles/Canary Reader.tmdl",
    ])

    d = copy_model("c8")
    append_refs(d / "model.tmdl", "ref table Ghost", "ref table Ghost", "ref table ghost")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c8")
    expect_surface("tmdl-parity-c8", r, False, [], ["tables/Ghost.tmdl", "tables/ghost.tmdl"], [])

    d = copy_model("c9")
    append_refs(d / "model.tmdl", "ref table 'A/B'")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c9")
    expect_surface("tmdl-parity-c9", r, False, [], ["tables/A%2FB.tmdl"], [])

    d = copy_model("c10")
    append_refs(d / "model.tmdl", "ref perspective X")
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c10")
    expect_surface("tmdl-parity-c10", r, False, [], ["perspectives/X.tmdl"], [])

    d = copy_model("c11")
    append_refs(d / "model.tmdl", "ref gadget Gizmo", "ref Table Gadget")
    person = (d / "tables/Person.tmdl").read_bytes()
    (d / "tables/Gadget.tmdl").write_bytes(person.replace(b"table Person", b"table Gadget", 1))
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c11")
    expect_surface("tmdl-parity-c11", r, False, [("model.tmdl", "SYNTAX")], [], ["tables/Gadget.tmdl"])

    def gen_model(name: str, refs: list[str]) -> Path:
        d = copy_model(name)
        src = (MODEL_DEF / "tables" / "Person.tmdl").read_text("utf-8")
        for i in range(400):
            body = src.replace("table Person", f"table T{i:04d}", 1)
            (d / "tables" / f"T{i:04d}.tmdl").write_text(body, "utf-8")
        text = (d / "model.tmdl").read_text("utf-8")
        if not text.endswith("\n"):
            text += "\n"
        text += "".join(f"ref table {n}\n" for n in refs)
        (d / "model.tmdl").write_text(text, "utf-8")
        return d

    d = gen_model("c12a", [f"T{i:04d}" for i in range(400)])
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c12a")
    expect_surface("tmdl-parity-c12a", r, False, [("tables/T0000.tmdl", "SYNTAX")], [], [])

    d = gen_model("c12b", [f"T{i:04d}" for i in range(200)] + [f"A{i:04d}" for i in range(200)])
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c12b")
    expect_surface("tmdl-parity-c12b", r, False, [("tables/T0000.tmdl", "SYNTAX")],
                   [f"tables/A{i:04d}.tmdl" for i in range(200)],
                   [f"tables/T{i:04d}.tmdl" for i in range(200, 400)])

    d = gen_model("c12c", [f"T{i:04d}" for i in range(400)])
    for i in range(200, 400):
        (d / "tables" / f"T{i:04d}.tmdl").unlink()
    r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c12c")
    expect_surface("tmdl-parity-c12c", r, False, [("tables/T0000.tmdl", "SYNTAX")], [f"tables/T{i:04d}.tmdl" for i in range(200, 400)], [])

    # Copy-stage control: CopyTree refuses links before Inventory runs.
    d = copy_model("c13")
    (d / "tables").rename(tmp / "c13-real-tables")
    if make_junction(None, str(d / "tables"), str(tmp / "c13-real-tables")):
        r = engine("tmdl-validate", {"private_dir": str(env.pd), "folder": str(d)}, "tmdl-parity-c13")
        expect_rejection("tmdl-parity-c13: junction in tables refused at copy stage", r, "OTHER")
    else:
        print("SKIP tmdl-parity-c13: creating a junction is unavailable")

    # perf / refresh / memory contract shapes (no Desktop)
    perf_ok = {
        "ok": True, "verb": "perf", "timing": "BANDED", "duration_band": "100_500MS",
        "fe_share": "LOW", "se_queries": "1_5", "dq_events": "0", "cache_hit": "NONE",
        "callback": False, "agg_rewrite": "NONE", "trace": "CAPTURED", "verdict": "SAME",
        "baseline": "SAVED",
        "plan": {"CallbackDataID": "0", "Spool_Iterator": "1", "CrossApply": "2_5", "LargeMaterialization": "0"},
    }
    perf_down = {"ok": True, "verb": "perf", "timing": "UNAVAILABLE", "trace": "UNAVAILABLE"}
    perf_raw = dict(perf_ok)
    perf_raw["milliseconds"] = 12
    perf_unbanded = {"ok": True, "verb": "perf", "timing": "BANDED", "trace": "CAPTURED"}
    expect("perf banded example validates", not list(VALIDATOR.iter_errors(perf_ok)))
    expect("perf unavailable example validates without a duration", not list(VALIDATOR.iter_errors(perf_down)))
    expect("perf rejects a raw timing field", list(VALIDATOR.iter_errors(perf_raw)))
    expect("perf BANDED requires duration_band", list(VALIDATOR.iter_errors(perf_unbanded)))
    refresh_old = {"ok": True, "verb": "refresh", "status": "PASS"}
    refresh_new = {"ok": True, "verb": "refresh", "status": "PASS",
                   "objects": [{"name": "Sales", "duration_band": "LT_100MS"}]}
    expect("refresh without objects still validates", not list(VALIDATOR.iter_errors(refresh_old)))
    expect("refresh duration objects validate", not list(VALIDATOR.iter_errors(refresh_new)))
    mem_old = {
        "ok": True, "verb": "memory", "tables": [{
            "name": "Sales", "columns": [{"name": "Id", "dictionary_heavy": False}], "hierarchies": [],
        }], "relationships": [], "coverage": "FULL", "predicates": "OFF",
    }
    mem_new = {
        "ok": True, "verb": "memory", "tables": [{
            "name": "Sales", "columns": [{
                "name": "Id", "dictionary_heavy": False, "encoding": "Hash", "segment_band": "1-9",
                "ri": "RI_OK", "ri_count": "0",
            }], "hierarchies": [],
        }], "relationships": [{"name": "SalesDate", "from": "Sales[Id]", "to": "Date[Id]",
                               "ri": "RI_VIOLATION", "ri_count": "1-9"}],
        "coverage": "FULL", "predicates": "OFF",
    }
    expect("memory column without the new fields still validates", not list(VALIDATOR.iter_errors(mem_old)))
    expect("memory column with encoding, segment_band and ri validates", not list(VALIDATOR.iter_errors(mem_new)))

    r = engine("perf", {"private_dir": str(env.pd), "port": 1, "dax": "SELECT 1", "runs": 1}, "perf-not-dax")
    expect("perf refuses a query that is not DEFINE or EVALUATE", r and r.get("ok") is False and r.get("class") == "BAD_REQUEST", r)
    r = engine("perf", {"private_dir": str(env.pd), "port": 1, "dax": "EVALUATE INFO.TABLES()", "runs": 1}, "perf-info")
    expect("perf refuses INFO", r and r.get("ok") is False and r.get("class") == "BAD_REQUEST", r)
    r = engine("perf", {"private_dir": str(env.pd), "port": 1, "dax": "EVALUATE EVALUATEANDLOG(1)", "runs": 1}, "perf-eal")
    expect("perf refuses EVALUATEANDLOG", r and r.get("ok") is False and r.get("class") == "BAD_REQUEST", r)
    r = engine("perf", {"private_dir": str(env.pd), "port": 1, "dax": "EVALUATE ROW(\"v\", 1)", "runs": 0}, "perf-runs")
    expect("perf runs must be from 1 to 20", r and r.get("class") == "BAD_REQUEST", r)
    r = engine("perf", {"private_dir": str(env.pd), "port": 1, "dax": "EVALUATE ROW(\"v\", 1)", "runs": 1, "action": "drop"}, "perf-action")
    expect("perf action must be save or compare", r and r.get("class") == "BAD_REQUEST", r)
    r = engine("perf", {"private_dir": str(env.pd), "port": 1, "dax": "EVALUATE ROW(\"v\", 1)", "runs": 1, "action": "save"}, "perf-baseline")
    expect("perf save requires a baseline name", r and r.get("class") == "BAD_REQUEST", r)
    r = engine("perf", {"private_dir": str(env.pd), "port": 1, "dax": "EVALUATE ROW(\"v\", 1)", "runs": 1}, "perf-closed")
    expect("perf on a closed port is ENGINE_UNAVAILABLE after the guard", r and r.get("ok") is False and r.get("class") == "ENGINE_UNAVAILABLE", r)

    # pbz/engine.py wrapper
    spec = importlib.util.spec_from_file_location("pbz_engine_wrapper", S / "pbz" / "engine.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    r = mod.call("ping", {"private_dir": str(env.pd)})
    expect("engine.py call(ping) returns ok, verb, version, and snapshot_layout", r == {"ok": True, "verb": "ping", "version": "1", "snapshot_layout": "project-v1"}, r)
    saved = mod.ENGINE_EXE
    try:
        mod.ENGINE_EXE = S / "engine" / "bin" / "missing-engine.exe"
        r = mod.call("health", {"private_dir": str(env.pd), "port": 1})
        expect("engine.py: missing exe -> ENGINE_UNAVAILABLE", r == {"ok": False, "verb": "health", "class": "ENGINE_UNAVAILABLE"}, r)
        mod.ENGINE_EXE = Path(sys.executable)
        r = mod.call("-V", {"private_dir": str(env.pd)})
        expect("engine.py: unparseable output -> ENGINE_UNAVAILABLE", r == {"ok": False, "verb": "-V", "class": "ENGINE_UNAVAILABLE"}, r)
    finally:
        mod.ENGINE_EXE = saved


def ensure_desktop(env: Env) -> bool:
    inst = find_fixture_instance()
    if inst is None:
        print("INFO fixture not open in Desktop: opening it", flush=True)
        os.startfile(str(PBIP))  # noqa: S606 (file association -> Power BI Desktop)
        env.opened_here = True
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline and inst is None:
            time.sleep(3)
            inst = find_fixture_instance()
    if inst is None:
        expect("fixture Desktop instance found", False, {"reason": "no PBIDesktop with the fixture open"})
        return False
    env.pid, env.port = inst
    deadline = time.monotonic() + 300
    r = None
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining < 1:
            break
        r = engine("connect", env.req(), "connect-wait", timeout=int(remaining))
        if r and r.get("ok") and set(r.get("tables", [])) == FIXTURE_TABLES:
            break
        time.sleep(3)
    ok = expect("connect: TMSCHEMA tables are exactly the fixture's (safety gate)",
                r and r.get("ok") and set(r.get("tables", [])) == FIXTURE_TABLES and int(r.get("compat_level", 0)) >= 1500, r)
    return bool(ok)


def publish_index(env: Env, summary: dict, project: str) -> None:
    """Use the production hardener and publisher for live reader tests."""
    if summary is None:
        expect(f"publish_index {project}: no usable engine response; publication stopped", False)
        return
    sys.path.insert(0, str(S))
    from types import SimpleNamespace
    from pbz import checks, index_store
    checks.harden_index(SimpleNamespace(private=str(env.pd)), {})
    summary["tables"] = checks._rebuild_summary(str(env.pd), summary.get("tables", []))
    index_store.publish(str(env.pd), project, summary)


def test_live_index_binding(env: Env, tmp: Path) -> None:
    """Real A/B Desktop models sharing a private store; index A LAST, then check B."""
    global PBIP
    sys.path.insert(0, str(S))
    from pbz import dpapi, index_store
    original_pbip = PBIP
    b = Env()
    b.pd = env.pd
    directory = tmp / "index-project-b"
    shutil.copytree(FIXTURE, directory, ignore=shutil.ignore_patterns(".pbi"))
    table_file = directory / "Canary.SemanticModel" / "definition" / "tables" / "Project.tmdl"
    table = table_file.read_text("utf-8")
    # Keep Closed in both A and B: a raw reveal in B would pass a membership-only gate.
    # Add enough distinct Status values to cross the policy's default category_max.
    start = table.index("DATATABLE(")
    table = table[:start] + ('DATATABLE("ProjectID", INTEGER, "Title", STRING, "Status", STRING, '
        '"PlannedEnd", DATETIME, {' + ",".join(
            '{' + str(1000 + i) + ',"fixture","' + ("Closed" if i == 0 else f"Status-{i}")
            + '","2026-01-01"}' for i in range(60)) + '})\n')
    table_file.write_text(table, "utf-8")
    try:
        PBIP = directory / "Canary.pbip"
        if not expect("binding fixture Desktop is available", ensure_desktop(b)):
            return
        engine("refresh", b.req(), "binding-b-refresh")
        rb = engine("index", b.req(), "binding-index-b")
        if rb is None:
            expect("binding-index-b: no usable engine response; dependent assertions stopped", False)
            return
        publish_index(b, rb, "B")
        expect("binding B: Status exceeds category_max", any(
            t["table"] == "Project" and any(c["column"] == "Status" and c.get("class") == "high"
                                             for c in t["columns"]) for t in rb["tables"]), rb)
        ra = engine("index", env.req(), "binding-index-a-LAST")
        if ra is None:
            expect("binding-index-a-LAST: no usable engine response; dependent assertions stopped", False)
            return
        publish_index(env, ra, "A")

        def grouped(target, label, where=None):
            r = engine("check", target.req(reveal=["Project[Status]"], checks=[{
                "id": "binding", "kind": "equal", "left": "1", "right": "0",
                "by": ["Project[Status]"], "where": where or ["NOT ISBLANK(Project[Status])"]}]), label)
            if r is None:
                expect(f"{label}: no usable engine response; dependent assertions stopped", False)
                return {"checks": [{"groups": []}], "results": [{"groups": []}]}
            return r

        shared = ['Project[Status] = "Closed"']
        raw_b = grouped(b, "binding-check-b-shared", shared)
        groups = raw_b.get("checks", raw_b.get("results", []))[0].get("groups", [])
        expect("B never reveals even a member of A's list", groups and all(
            "hmac" in g["Project[Status]"] for g in groups), raw_b)
        raw_a = grouped(env, "binding-check-a-member", shared)
        groups = raw_a.get("checks", raw_a.get("results", []))[0].get("groups", [])
        expect("A genuine category member still reveals", groups == [
            {"Project[Status]": {"reveal": "Closed"}}], raw_a)
        # A complete, hash-valid generation still needs the live model stamp.
        manifest_path = env.pd / "index-current.json"
        stamped_manifest = manifest_path.read_bytes()
        manifest = json.loads(stamped_manifest)
        unstamped = "index-" + os.urandom(16).hex()
        unstamped_dir = env.pd / unstamped
        shutil.copytree(env.pd / manifest["generation"], unstamped_dir)
        index_path = unstamped_dir / "index.json"
        idx = json.loads(index_path.read_bytes())
        expect("binding source generation has a model stamp", bool(idx.get("model_stamp")))
        idx.pop("model_stamp", None)
        index_path.write_bytes(json.dumps(idx).encode("utf-8"))
        manifest["generation"] = unstamped
        manifest["sha256"] = {name: hashlib.sha256((unstamped_dir / name).read_bytes()).hexdigest()
                              for name in index_store.FILES}
        try:
            manifest_path.write_text(json.dumps(manifest), "utf-8")
            expect("unstamped generation is complete and hash-valid", index_store.load(str(env.pd), "A") is not None)
            unstamped_result = grouped(env, "binding-check-a-unstamped", shared)
            groups = unstamped_result.get("checks", unstamped_result.get("results", []))[0].get("groups", [])
            expect("missing model stamp prevents category reveal", groups and all(
                set(g["Project[Status]"]) == {"hmac"} for g in groups), unstamped_result)
        finally:
            manifest_path.write_bytes(stamped_manifest)

        many = grouped(b, "binding-check-b-max-ten")
        groups = many.get("checks", many.get("results", []))[0].get("groups", [])
        expect("failing grouped equal returns at most ten HMAC groups", len(groups) == 10 and all(
            "hmac" in g["Project[Status]"] for g in groups), many)

        # Change only the disposable B model through TOM. Index it at low cardinality,
        # then add a real row on the same database/port without reindexing.
        helper = tmp / "index-row-mutation"
        helper.mkdir()
        import xml.etree.ElementTree as ET
        project_xml = ET.Element("Project", Sdk="Microsoft.NET.Sdk")
        props = ET.SubElement(project_xml, "PropertyGroup")
        ET.SubElement(props, "OutputType").text = "Exe"
        ET.SubElement(props, "TargetFramework").text = "net10.0"
        refs = ET.SubElement(project_xml, "ItemGroup")
        for dll in EXE.parent.glob("Microsoft.AnalysisServices*.dll"):
            ref = ET.SubElement(refs, "Reference", Include=dll.stem)
            ET.SubElement(ref, "HintPath").text = str(dll)
        ET.ElementTree(project_xml).write(helper / "Mutation.csproj", encoding="unicode")
        (helper / "Program.cs").write_text(r"""
using System;
using System.IO;
using System.Linq;
using Microsoft.AnalysisServices.Tabular;
using var server = new Server();
server.Connect("Data Source=localhost:" + args[0] + ";");
if (server.Databases.Count != 1) throw new Exception("fixture database count");
var database = server.Databases[0];
if (database.ID != args[1]) throw new Exception("fixture identity mismatch");
if (!database.Model.Tables.Select(t => t.Name).ToHashSet().SetEquals(
    new[] { "Person", "Project", "Hours", "DimDate", "ExceptionType", "Notes" }))
    throw new Exception("fixture table mismatch");
var table = database.Model.Tables["Project"];
((CalculatedPartitionSource)table.Partitions[0].Source).Expression = File.ReadAllText(args[2]);
table.RequestRefresh(RefreshType.Full);
database.Model.SaveChanges();
""", "utf-8")
        connection = engine("connect", b.req(), "row-add-identity")
        if connection is None:
            expect("row-add-identity: no usable engine response; dependent assertions stopped", False)
            return
        database_id = connection["database_id"]

        def change_rows(statuses):
            expression = ('DATATABLE("ProjectID", INTEGER, "Title", STRING, "Status", STRING, '
                '"PlannedEnd", DATETIME, {' + ",".join(
                    '{' + str(1000 + i) + ',"fixture","' + status + '","2026-01-01"}'
                    for i, status in enumerate(statuses)) + '})')
            expression_file = helper / "partition.dax"
            expression_file.write_text(expression, "utf-8")
            try:
                proc = subprocess.run(["dotnet", "run", "--project", str(helper / "Mutation.csproj"),
                                       "--", str(b.port), database_id, str(expression_file)],
                                      capture_output=True, timeout=300)
            except subprocess.TimeoutExpired as exc:
                out, err = exc.stdout or b"", exc.stderr or b""
                OUTPUTS.append(("row-mutation", out, err))
                return expect("disposable B row mutation succeeds", False,
                              {"transport": "timeout", "stderr_bytes": len(err)})
            except OSError:
                OUTPUTS.append(("row-mutation", b"", b""))
                return expect("disposable B row mutation succeeds", False,
                              {"transport": "launch", "stderr_bytes": 0})
            return expect("disposable B row mutation succeeds", proc.returncode == 0,
                          {"exit": proc.returncode, "stderr_bytes": len(proc.stderr)})

        if not change_rows(["Closed", "Active"]):
            return
        rb = engine("index", b.req(), "index-before-row-add")
        if rb is None:
            expect("index-before-row-add: no usable engine response; dependent assertions stopped", False)
            return
        publish_index(b, rb, "B")
        control = grouped(b, "binding-b-before-row-add", shared)
        groups = control.get("checks", control.get("results", []))[0].get("groups", [])
        expect("B category member reveals before mutation", groups == [
            {"Project[Status]": {"reveal": "Closed"}}], control)
        if not change_rows(["Closed", "Active", "NewStatus"]):
            return
        stale = grouped(b, "binding-new-live-value", ['Project[Status] IN {"Closed", "NewStatus"}'])
        groups = stale.get("checks", stale.get("results", []))[0].get("groups", [])
        key = dpapi.load_key(str(env.pd), create=False)
        expect("refresh invalidates all grouped reveals without reindex", len(groups) == 2
            and all(set(g["Project[Status]"]) == {"hmac"} for g in groups)
            and {g["Project[Status]"]["hmac"] for g in groups}
                == {dpapi.hmac_hex(key, value) for value in ("Closed", "NewStatus")}, stale)
    finally:
        PBIP = original_pbip
        if b.pid and b.opened_here:
            print("INFO closing binding fixture Desktop:", close_desktop(b.pid), flush=True)


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest().upper()


def perf_workload_digest(query):
    # Match the production token boundaries, including exact strings/identifiers
    # and line/block comment extents. Comment whitespace is normalized only inside
    # the token, so a newline ending a line comment cannot swallow executable DAX.
    tokens = re.findall(
        r'//[^\r\n]*|--[^\r\n]*|/\*[\s\S]*?(?:\*/|$)|'
        r'"(?:[^"]|"")*"|\'(?:[^\']|\'\')*\'|\[(?:[^\]]|\]\])*\]|'
        r'[+\-*/^&=<>(),{}.:;!|]|[^\s"\'\[+*/^&=<>(),{}.:;!|\-]+', query)
    tokens = [re.sub(r"\s+", " ", token) if token.startswith(("//", "--", "/*"))
              else token for token in tokens]
    return digest("\x1f".join(tokens))


def perf_result_private(value, query, project):
    workload = perf_workload_digest(query)

    def private(node):
        if isinstance(node, str):
            return query not in node and project not in node and workload not in node
        if isinstance(node, dict):
            return all("fingerprint" not in key.lower() and "workload" not in key.lower()
                       and private(child) for key, child in node.items())
        if isinstance(node, list):
            return all(private(child) for child in node)
        return True

    return private(value)


def test_perf_baseline_workloads(env: Env) -> None:
    """Windows/Desktop acceptance: actual protected baseline save/read, never a mocked save."""
    query_a = 'EVALUATE ROW("workload", "a b", "probe", SUMX(GENERATESERIES(1, 1000000), SIN([Value])))'
    query_b = query_a.replace('"a b"', '"ab"')

    def call(project, check, query, action):
        result = engine("perf", env.req(project_identity=project, baseline=check,
                                        dax=query, runs=20, action=action), "perf-workload") or {}
        expect("perf workload identity stays private", perf_result_private(result, query, project), result)
        return result

    saved = call("project-one", "check:one", query_a, "save")
    expect("perf same-query control save succeeded", saved.get("baseline") == "SAVED", saved)
    control = call("project-one", "check:one", query_a, "compare")
    expect("perf same-query PASS control", control.get("verdict") in ("SAME", "FASTER")
           and control.get("ratio_verdict") == "WITHIN_LIMIT", control)
    mismatch = call("project-one", "check:one", query_b, "compare")
    expect("perf literal-only different query has no comparable baseline",
           mismatch.get("baseline") == "MISSING" and "verdict" not in mismatch, mismatch)
    for project, check, query in (("project-one", "check:two", query_b),
                                  ("project-two", "check:one", query_b),
                                  ("project-two", "check:two", query_a)):
        result = call(project, check, query, "save")
        expect("perf interleaved save succeeds", result.get("baseline") == "SAVED", result)
    for project, check, query in (("project-one", "check:one", query_a),
                                  ("project-one", "check:two", query_b),
                                  ("project-two", "check:one", query_b),
                                  ("project-two", "check:two", query_a)):
        result = call(project, check, query, "compare")
        expect("perf project/check baseline remains comparable", "verdict" in result, result)
        other = query_b if query == query_a else query_a
        result = call(project, check, other, "compare")
        expect("perf project/check isolation", result.get("baseline") == "MISSING" and "verdict" not in result, result)
    # Replace the matching file with a protected legacy body, to prove version and
    # workload checks reject it even if a legacy file reaches the new storage path.
    sys.path.insert(0, str(S))
    from pbz import dpapi
    workload = perf_workload_digest(query_a)
    key = digest("project-one\ncheck:one\n" + workload)
    path = env.pd / "perf" / (digest(key) + ".bin")
    expect("perf legacy test reaches saved baseline", path.exists())
    from pbz import perf as perf_mod
    expect("perf derived filename matches engine-written baseline",
           perf_mod._baseline_filename("project-one", "check:one", query_a) == path.name)
    path.write_bytes(dpapi.protect(json.dumps({"median": 1, "spread": 0}).encode("utf-8")))
    result = call("project-one", "check:one", query_a, "compare")
    expect("perf legacy unbound baseline ignored", result.get("baseline") == "MISSING" and "verdict" not in result, result)


def test_result_guard_battery() -> None:
    submitted_ids = ["eq-status", "uq-email"]
    equality = {"id": "eq-status", "status": "FAIL"}
    unique = {"id": "uq-email", "status": "FAIL"}
    later_equality = {"id": "eq-status", "status": "PASS"}
    extra = {"id": "extra", "status": "PASS"}
    for name, items, wanted in (
        ("duplicate", [equality, unique, later_equality], ["duplicate result: eq-status"]),
        ("unexpected", [equality, unique, extra], ["unexpected result: extra"]),
        ("missing-only", [unique], ["missing result: eq-status"]),
        ("faithful", [equality, unique], []),
        ("combined", [equality, later_equality], ["duplicate result: eq-status", "missing result: uq-email"]),
    ):
        lookup, problems = check_lookup(items, submitted_ids)
        raw_problems = _id_problems(items, submitted_ids)
        for guard, actual in (("check_lookup", problems), ("_id_problems", raw_problems)):
            ok = sorted(actual) == sorted(wanted)
            expect(f"result guards: {guard} {name}", ok, {"expected": wanted, "actual": actual})
        if name == "faithful":
            expect("result guards: check_lookup faithful mapping",
                   lookup == {"eq-status": equality, "uq-email": unique}, lookup)

    problems = _grouping_problems({"mismatch": "FEW", "groups": []})
    expect("result guards: quoted grouping rejects empty groups", bool(problems), problems)
    problems = _strict_problems(by_id([unique]))
    expect("result guards: strict rejects absent eq-status", bool(problems), problems)
    problems = _strict_problems(by_id([later_equality, unique]))
    expect("result guards: strict rejects PASS eq-status", bool(problems), problems)


def test_live(env: Env, key_holder: dict) -> None:
    # v1.1: the engine never refreshes M partitions (Desktop refuses external mashup refreshes)
    r = engine("refresh", env.req(), "refresh-calculate")
    expect("refresh (database calculate, no data refresh) -> PASS", r and r.get("ok") and r.get("status") == "PASS", r)
    r = engine("refresh", env.req(tables=["Hours", "DimDate"]), "refresh-calculated-tables")
    expect("refresh of calculated tables (DAX recalc) -> PASS", r and r.get("ok") and r.get("status") == "PASS", r)
    r = engine("refresh", env.req(tables=["Notes"]), "refresh-m-table")
    expect("refresh of a table with an M partition -> UNSUPPORTED, not attempted", r and r.get("ok") and r.get("status") == "UNSUPPORTED", r)
    r = engine("refresh", env.req(tables=["Hours", "Notes"]), "refresh-mixed")
    expect("refresh of a list containing an M table -> UNSUPPORTED", r and r.get("ok") and r.get("status") == "UNSUPPORTED", r)
    r = engine("refresh", env.req(tables=["NoSuchTable"]), "refresh-unknown")
    expect("refresh unknown table -> UNKNOWN_OBJECT", r and r["ok"] is False and r["class"] == "UNKNOWN_OBJECT", r)

    # health
    r = engine("health", env.req(), "health")
    errs = (r or {}).get("errors", [])
    expect("health: object counts", r and r.get("objects") == {"tables": 6, "columns": 17, "measures": 4, "relationships": 3}, r)
    expect("health: exactly the planted broken measure, UNKNOWN_OBJECT, scrubbed message",
           len(errs) == 1 and errs[0].get("kind") == "measure" and errs[0].get("table") == "Hours"
           and errs[0].get("name") == "Broken Measure" and errs[0].get("class") == "UNKNOWN_OBJECT"
           and "«q»" in errs[0].get("message", ""), r)
    expect("health: only the M table may be unprocessed (calculated tables load on open)",
           r and set(r.get("unprocessed_tables", [])) <= {"Notes"}, r)

    # index
    def text_classes(resp):
        return {(t["table"], c["column"]): c.get("class")
                for t in (resp or {}).get("tables", []) for c in t["columns"] if c.get("type") == "string"}

    r_low = engine("index", env.req(category_max=1), "index-cut-low")
    r = engine("index", env.req(category_max=100000), "index")
    expect("index: request category_max does not move the class boundary",
           r_low and r and r.get("ok") and text_classes(r_low) == text_classes(r)
           and set(text_classes(r).values()) <= {"category", "high", "empty"}, r)
    cls = {(t["table"], c["column"]): c for t in (r or {}).get("tables", []) for c in t["columns"]}
    expect("index: non-text columns carry no class", all("class" not in cls[k] for k in cls if cls[k]["type"] != "string"), r)
    tb = {t["table"]: t for t in (r or {}).get("tables", [])}
    expect("index: row buckets", tb.get("Hours", {}).get("rows_bucket") == "10-99" and tb.get("DimDate", {}).get("rows_bucket") == "100-999", r)
    expect("index: blank share bucket and no exact years",
           cls.get(("Hours", "Person"), {}).get("blank_bucket") == "1-10%"
           and all("year_min" not in c and "year_max" not in c for c in cls.values()), r)
    key = dpapi_unprotect((env.pd / "key.bin").read_bytes())
    key_holder["key"] = key
    expect("key.bin: DPAPI-protected 32-byte key readable from Python", len(key) == 32)
    idx = json.loads((env.pd / "index.json").read_text("utf-8"))
    cols = idx.get("columns", {})
    problems = _index_hmac_problems(cols, key, {"Person[Name]": PERSONS})
    expect("index.json: Person[Name] category pin and high-column HMACs valid",
           not problems, problems)
    expect("index.json: numeric/date columns have no hmacs", all("hmacs" not in v for k, v in cols.items() if v.get("type") != "string"))
    wh = set(cols.get("Person[Name]", {}).get("word_hmacs", []))
    expect("index.json v1.1: word_hmacs on name-like columns (Person[Name], Hours[Person]) only",
           wh and "word_hmacs" in cols.get("Hours[Person]", {}) and "word_hmacs" not in cols.get("Project[Title]", {})
           and "word_hmacs" not in cols.get("Person[Email]", {}))
    expect("index.json v1.1: word HMAC of a stripped planted word matches", all(hmac_hex(key, w) in wh for w in words(PERSONS[1])))
    cats = json.loads(dpapi_unprotect((env.pd / "categories.bin").read_bytes()).decode("utf-8"))
    high_cols = [k for k, v in cols.items() if v.get("class") == "high"]
    expect("categories.bin: DPAPI JSON with category values (high-cardinality columns absent)",
           cats.get("Project[Status]") == ["Active", "Closed", "On Hold"] and len(cats.get("ExceptionType[Code]", [])) == 3
           and all(k not in cats for k in high_cols))
    r = engine("index", env.req(category_max=3, disclosure="strict"), "index-strict")
    if r is None:
        expect("index-strict: no usable engine response; dependent assertions stopped", False)
        return
    flat = [c for t in (r or {}).get("tables", []) for c in t["columns"]]
    expect("index strict: no buckets or years", r and r.get("ok") and all(not ({"card_bucket", "blank_bucket", "year_min", "year_max"} & set(c)) for c in flat)
           and all("rows_bucket" not in t for t in r["tables"]), r)

    partial = engine("check", env.req(reveal=["Person[Name]"], checks=[{
        "id": "partial", "kind": "equal", "left": "1", "right": "0", "by": ["Person[Name]"],
        "where": ["NOT ISBLANK(Person[Name])"]}]), "index-unpublished-personal")
    if partial is None:
        expect("index-unpublished-personal: no usable engine response; dependent assertions stopped", False)
        groups = []
    else:
        groups = partial.get("checks", partial.get("results", []))[0].get("groups", [])
    expect("unpublished low-cardinality personal index is never accepted", groups and all(
        "hmac" in g["Person[Name]"] for g in groups), partial)
    publish_index(env, r, "Canary")

    # probe
    r = engine("probe", env.req(table="Hours"), "probe-hours")
    pc = {c["column"]: c for c in (r or {}).get("columns", [])}
    expect("probe Hours: rows bucket, blanks, negatives, future dates",
           r and r.get("rows_bucket") == "10-99" and pc["Person"]["has_blanks"] is True and pc["Hours"]["has_negatives"] is True
           and pc["ProjectID"]["has_negatives"] is False and pc["Date"]["has_future_dates"] is False
           and "year_min" not in pc["Date"] and "year_max" not in pc["Date"], r)
    r = engine("probe", env.req(table="Project", columns=["PlannedEnd", "Status"], disclosure="strict"), "probe-strict")
    pc = {c["column"]: c for c in (r or {}).get("columns", [])}
    expect("probe strict: booleans only (future date planted)",
           r and pc.get("PlannedEnd", {}).get("has_future_dates") is True and "rows_bucket" not in r
           and all(not ({"blank_bucket", "card_bucket", "year_min", "year_max"} & set(c)) for c in pc.values()), r)
    r = engine("probe", env.req(table="NoSuchTable"), "probe-unknown")
    expect("probe unknown table -> UNKNOWN_OBJECT", r and r["ok"] is False and r["class"] == "UNKNOWN_OBJECT", r)

    # compiles
    items = [
        {"id": "ok", "table": "Hours", "expression": "[Total Hours] * 2"},
        {"id": "unknown-col", "table": "Hours", "expression": f"SUM(Hours[{req_canary('-COL-')}])"},
        {"id": "syntax", "table": "Hours", "expression": f"SUM(Hours[Hours] + \"{req_canary('-SYN-')}\""},
        {"id": "naked", "table": "Hours", "expression": "Hours[Hours] + 1"},
        {"id": "error-fn", "table": "Hours", "expression": f"ERROR(\"{req_canary('-ERRFN-')}\")"},
        {"id": "conversion", "table": "Hours", "expression": f"VALUE(\"{req_canary('-CONV-')}\")"},
        {"id": "unknown-func", "table": "Hours", "expression": "NOSUCHFUNCTION(1)"},
        {"id": "bad-table", "table": "NoSuchTable", "expression": "1"},
        {"id": "inject", "table": "Hours", "expression": "1\nEVALUATE Person"},
    ]
    r = engine("compiles", env.req(items=items), "compiles")
    ci = by_id((r or {}).get("items"))
    expect("compiles: valid expression PASS", ci.get("ok", {}).get("status") == "PASS", r)
    expect("compiles: unknown column -> UNKNOWN_OBJECT with scrubbed message",
           ci.get("unknown-col", {}).get("class") == "UNKNOWN_OBJECT" and "«q»" in ci["unknown-col"].get("message", ""), r)
    expect("compiles: syntax error -> SYNTAX", ci.get("syntax", {}).get("class") == "SYNTAX", r)
    expect("compiles: naked column -> ERROR (bind-time)", ci.get("naked", {}).get("status") == "ERROR", r)
    expect("compiles: ERROR() and conversion are not evaluated (PASS)",
           ci.get("error-fn", {}).get("status") == "PASS" and ci.get("conversion", {}).get("status") == "PASS", r)
    expect("compiles: unknown function / table -> UNKNOWN_OBJECT",
           ci.get("unknown-func", {}).get("class") == "UNKNOWN_OBJECT" and ci.get("bad-table", {}).get("class") == "UNKNOWN_OBJECT", r)
    expect("compiles: EVALUATE injection -> BAD_REQUEST without message",
           ci.get("inject", {}).get("class") == "BAD_REQUEST" and "message" not in ci.get("inject", {}), r)

    # check (shape tier)
    closed_pid = INT_CANARIES[3]  # a Closed project id (normalization check for numbers)
    checks = [
        {"id": "exec-ok", "kind": "executes", "expr": "[Total Hours]"},
        {"id": "exec-errfn", "kind": "executes", "expr": f"ERROR(\"{req_canary('-ERRFN-')}\")"},
        {"id": "exec-conv", "kind": "executes", "expr": f"VALUE(\"{req_canary('-CONV-')}\") + 1"},
        {"id": "exec-unk", "kind": "executes", "expr": f"SUM(Hours[{req_canary('-COL-')}])"},
        {"id": "nb-ok", "kind": "nonblank", "expr": "[Total Hours]"},
        {"id": "nb-fail", "kind": "nonblank", "expr": "CALCULATE([Total Hours], Project[Status] = \"Nope\")"},
        {"id": "nb-where", "kind": "nonblank", "expr": "[Total Hours]", "where": ["Project[Status] = \"Active\""]},
        {"id": "ne-ok", "kind": "nonempty", "expr": "VALUES(Person[Name])"},
        {"id": "ne-fail", "kind": "nonempty", "expr": "FILTER(Person, FALSE())"},
        {"id": "eq-ok", "kind": "equal", "left": "[Total Hours]", "right": "[Active Hours] + CALCULATE([Total Hours], Project[Status] <> \"Active\")"},
        {"id": "eq-status", "kind": "equal", "left": "[Total Hours]", "right": "[Active Hours]", "by": ["Project[Status]"]},
        {"id": "eq-status-q", "kind": "equal", "left": "[Total Hours]", "right": "[Active Hours]", "by": ["'Project'[Status]"]},
        {"id": "eq-person", "kind": "equal", "left": "[Total Hours]", "right": "[Canary Person Hours]", "by": ["'Person'[Name]"]},
        {"id": "eq-pid", "kind": "equal", "left": "[Total Hours]", "right": "[Active Hours]", "by": ["Hours[ProjectID]"]},
        {"id": "eq-date", "kind": "equal", "left": "[Total Hours]", "right": "[Active Hours]", "by": ["Hours[Date]"]},
        {"id": "eq-year", "kind": "equal", "left": "[Total Hours]", "right": "[Total Hours] * 1", "by": ["DimDate[Year]"]},
        {"id": "add-status", "kind": "additive", "expr": "[Total Hours]", "by": ["Project[Status]"]},
        {"id": "add-year", "kind": "additive", "expr": "[Total Hours]", "by": ["DimDate[Year]"]},
        {"id": "add-fail", "kind": "additive", "expr": "DISTINCTCOUNT(Hours[Person])", "by": ["Project[Status]"]},
        {"id": "uq-pid", "kind": "unique", "column": "Project[ProjectID]"},
        {"id": "uq-email", "kind": "unique", "column": "Person[Email]"},
        {"id": "uq-name", "kind": "unique", "column": "'Person'[Name]"},
        {"id": "orph-proj", "kind": "no_orphans", "from": "Hours[ProjectID]", "to": "Project[ProjectID]"},
        {"id": "orph-person", "kind": "no_orphans", "from": "Hours[Person]", "to": "Person[Name]"},
        {"id": "orph-date", "kind": "no_orphans", "from": "Hours[Date]", "to": "DimDate[Date]"},
        {"id": "nbk-person", "kind": "no_blank_keys", "column": "Hours[Person]"},
        {"id": "nbk-pid", "kind": "no_blank_keys", "column": "Hours[ProjectID]"},
        {"id": "nbk-dim", "kind": "no_blank_keys", "column": "Project[ProjectID]"},
        # nbk-where tests that an outer where filter on the key column (Hours[Person] <> "")
        # is preserved by KEEPFILTERS and not clobbered by the blank predicate (Hours[Person] = "")
        {"id": "nbk-where", "kind": "no_blank_keys", "column": "Hours[Person]", "where": ["Hours[Person] <> \"\""]},
        {"id": "sign-pos", "kind": "sign", "expr": "[Total Hours]"},
        {"id": "sign-neg", "kind": "sign", "expr": "CALCULATE(SUM(Hours[Hours]), Hours[Hours] < 0)", "expect": ["NEG"]},
        {"id": "sign-blank", "kind": "sign", "expr": "CALCULATE([Total Hours], Project[Status] = \"Nope\")"},
        {"id": "sign-zero", "kind": "sign", "expr": "[Total Hours] - [Total Hours]", "expect": "POS"},
        {"id": "sub-pid", "kind": "subset", "column": "Hours[ProjectID]", "of": "Project[ProjectID]"},
        {"id": "sub-person", "kind": "subset", "column": "Hours[Person]", "of": "Person[Name]"},
        {"id": "unsupported", "kind": "between", "expr": "[Total Hours]"},
        {"id": "inject", "kind": "executes", "expr": "1)\nEVALUATE Person\n//"},
        {"id": "bad-col", "kind": "unique", "column": "Person[NoSuchColumn]"},
        {"id": "info-fn", "kind": "nonblank", "expr": "COUNTROWS(INFO.STORAGETABLES())"},
    ]
    r = engine("check", env.req(reveal=["Project[Status]", "DimDate[Year]"], checks=checks), "check")
    c, problems = check_lookup((r or {}).get("checks"), [check["id"] for check in checks])
    expect("check: all submitted result IDs present", not problems, problems)
    st = {k: v.get("status") for k, v in c.items()}
    expect("check executes: PASS / ERROR OTHER (ERROR()) / CONVERSION / UNKNOWN_OBJECT, class only",
           st.get("exec-ok") == "PASS" and c.get("exec-errfn", {}).get("class") == "OTHER"
           and c.get("exec-conv", {}).get("class") == "CONVERSION" and c.get("exec-unk", {}).get("class") == "UNKNOWN_OBJECT"
           and all("message" not in c.get(k, {}) for k in ("exec-errfn", "exec-conv", "exec-unk")), r)
    env.log_ids["errfn"] = c.get("exec-errfn", {}).get("log_id", "")
    expect("check nonblank / nonempty", (st.get("nb-ok"), st.get("nb-fail"), st.get("nb-where"), st.get("ne-ok"), st.get("ne-fail"))
           == ("PASS", "FAIL", "PASS", "PASS", "FAIL"), r)
    expect("check equal ungrouped identity PASS", st.get("eq-ok") == "PASS", r)
    g = c.get("eq-status", {})
    expect("check equal by revealed category: FAIL FEW, groups Closed/On Hold/blank",
           g.get("status") == "FAIL" and g.get("mismatch") == "FEW"
           and sorted(json.dumps(x, sort_keys=True) for x in g.get("groups", [])) == sorted(json.dumps(x, sort_keys=True) for x in [
               {"Project[Status]": {"reveal": "Closed"}}, {"Project[Status]": {"reveal": "On Hold"}}, {"Project[Status]": {"blank": True}}]), r)
    gq = c.get("eq-status-q", {})
    expect("check v1.1: group keyed by the exact by-string, not revealed unless that exact string is in reveal",
           not _grouping_problems(gq), r)
    key = key_holder["key"]
    gp = c.get("eq-person", {})
    hm = {v.get("hmac") for x in gp.get("groups", []) for v in x.values()}
    expect("check equal by hidden text key: FAIL FEW, HMAC keys match Python HMAC, blank key flagged",
           gp.get("mismatch") == "FEW" and hmac_hex(key, PERSONS[1]) in hm and hmac_hex(key, PERSONS[0]) not in hm
           and any(v.get("blank") for x in gp.get("groups", []) for v in x.values()), r)
    hm = {v.get("hmac") for x in c.get("eq-pid", {}).get("groups", []) for v in x.values()}
    expect("check equal by hidden integer key: Python number normalization matches", hmac_hex(key, closed_pid) in hm, r)
    hm = {v.get("hmac") for x in c.get("eq-date", {}).get("groups", []) for v in x.values()}
    expect("check equal by hidden date key: Python date normalization matches", hmac_hex(key, datetime(2025, 7, 2)) in hm, r)
    expect("check equal by year PASS with mismatch NONE", st.get("eq-year") == "PASS" and c.get("eq-year", {}).get("mismatch") == "NONE", r)
    expect("check additive PASS, PASS, FAIL", (st.get("add-status"), st.get("add-year"), st.get("add-fail")) == ("PASS", "PASS", "FAIL"), r)
    expect("check unique: ids PASS, planted duplicate email FAIL, names PASS (+ offenders buckets)",
           (st.get("uq-pid"), st.get("uq-email"), st.get("uq-name")) == ("PASS", "FAIL", "PASS")
           and c.get("uq-email", {}).get("offenders_bucket") == "1-9" and c.get("uq-pid", {}).get("offenders_bucket") == "0", r)
    expect("check no_orphans: planted orphans FAIL; blank FK ignored; dates PASS",
           (st.get("orph-proj"), st.get("orph-person"), st.get("orph-date")) == ("FAIL", "PASS", "PASS"), r)
    expect("check no_blank_keys: planted blank FAIL; ids PASS; dimension blank row not counted; where PASS",
           (st.get("nbk-person"), st.get("nbk-pid"), st.get("nbk-dim"), st.get("nbk-where")) == ("FAIL", "PASS", "PASS", "PASS"), r)
    expect("check sign: POS / NEG / BLANK / ZERO vs expect POS -> FAIL",
           (c.get("sign-pos", {}).get("sign"), c.get("sign-neg", {}).get("sign"), c.get("sign-blank", {}).get("sign"), c.get("sign-zero", {}).get("sign"))
           == ("POS", "NEG", "BLANK", "ZERO") and st.get("sign-neg") == "PASS" and st.get("sign-zero") == "FAIL", r)
    expect("check subset FAIL / PASS", (st.get("sub-pid"), st.get("sub-person")) == ("FAIL", "PASS"), r)
    expect("check unknown kind UNSUPPORTED, injection BAD_REQUEST, unknown column UNKNOWN_OBJECT, INFO.* refused",
           st.get("unsupported") == "UNSUPPORTED" and c.get("inject", {}).get("class") == "BAD_REQUEST"
           and c.get("bad-col", {}).get("class") == "UNKNOWN_OBJECT" and c.get("info-fn", {}).get("class") == "BAD_REQUEST", r)

    r = engine("check", env.req(disclosure="strict", reveal=["Project[Status]"], checks=[
        {"id": "eq-status", "kind": "equal", "left": "[Total Hours]", "right": "[Active Hours]", "by": ["Project[Status]"]},
        {"id": "uq-email", "kind": "unique", "column": "Person[Email]"}]), "check-strict")
    items = (r or {}).get("checks")
    problems = _id_problems(items, ["eq-status", "uq-email"])
    expect("check strict: all submitted result IDs present", not problems, problems)
    c = by_id(items)
    expect("check strict: no mismatch bucket, no groups, no offenders bucket",
           not _strict_problems(c), r)

    # snapshots
    q1 = {"id": "q1", "dax": "EVALUATE SUMMARIZECOLUMNS(DimDate[Year], \"m\", [Total Hours])", "keys": ["DimDate[Year]"]}
    q1b = {"id": "q1", "dax": "EVALUATE SUMMARIZECOLUMNS(DimDate[Year], \"m\", [Active Hours])", "keys": ["DimDate[Year]"]}
    q2 = {"id": "q2", "dax": "EVALUATE ROW(\"t\", [Total Hours])"}
    q3 = {"id": "q3", "dax": "EVALUATE SUMMARIZECOLUMNS(Project[Status], \"m\", [Total Hours], \"a\", [Active Hours])", "keys": ["Project[Status]"]}
    q3b = {"id": "q3", "dax": "EVALUATE SUMMARIZECOLUMNS(Project[Status], \"m\", [Total Hours], \"a\", [Total Hours])", "keys": ["Project[Status]"]}
    qerr = {"id": "qerr", "dax": f"EVALUATE ROW(\"e\", ERROR(\"{req_canary('-SNAPERR-')}\"))"}
    r = engine("snapshot-save", env.req(name="t1", queries=[q1, q2, q3, qerr]), "snapshot-save")
    s = {q["id"]: q for q in (r or {}).get("queries", [])}
    expect("snapshot-save: SAVED x3, failing query ERROR with class only",
           [s.get(k, {}).get("result") for k in ("q1", "q2", "q3")] == ["SAVED"] * 3 and s.get("qerr", {}).get("result") == "ERROR"
           and s.get("qerr", {}).get("class") == "OTHER", r)
    snap = json.loads((env.pd / "snapshots" / "results" / "t1.json").read_text("utf-8"))
    expect("snapshot file: HMAC rows + refreshed stamp, no raw cells",
           all(re.fullmatch(r"[0-9a-f]{64}", k) for k in snap["queries"]["q1"]["rows"]) and "refreshed" in snap
           and all(re.fullmatch(r"[0-9a-f]{64}", k) for k in snap["queries"]["q2"]["multiset"]))
    r = engine("snapshot-compare", env.req(name="t1", queries=[q1, q2, q3]), "snapshot-same")
    expect("snapshot-compare unchanged: SAME x3", [q.get("result") for q in (r or {}).get("queries", [])] == ["SAME"] * 3, r)
    r = engine("snapshot-compare", env.req(name="t1", queries=[q1b, q3b, {"id": "q9", "dax": "EVALUATE ROW(\"x\", 1)"}]), "snapshot-diff")
    s = {q["id"]: q for q in (r or {}).get("queries", [])}
    expect("snapshot-compare changed: DIFF(columns, mismatch), NEW, MISSING",
           s.get("q1") == {"id": "q1", "result": "DIFF", "columns": ["m"], "mismatch": "FEW"}
           and s.get("q3") == {"id": "q3", "result": "DIFF", "columns": ["a"], "mismatch": "FEW"}
           and s.get("q9", {}).get("result") == "NEW" and s.get("q2", {}).get("result") == "MISSING", r)
    r = engine("snapshot-compare", env.req(name="never-saved", queries=[q1]), "snapshot-new")
    expect("snapshot-compare without baseline: NEW", [q.get("result") for q in (r or {}).get("queries", [])] == ["NEW"], r)

    # PR A: a save where every query fails must not publish (real engine).
    qerr2 = {"id": "qerr2", "dax": f"EVALUATE ROW(\"e\", ERROR(\"{req_canary('-SNAPERR-')}\"))"}
    r = engine("snapshot-save", env.req(name="af", queries=[q1, q2]), "snapshot-af-seed")
    expect("snapshot af seed save: ok", bool((r or {}).get("ok")), r)
    s = {q["id"]: q for q in (r or {}).get("queries", [])}
    expect("snapshot af seed save: verdicts SAVED x2",
           s.get("q1", {}).get("result") == "SAVED" and s.get("q2", {}).get("result") == "SAVED", r)
    af_path = env.pd / "snapshots" / "results" / "af.json"
    expect("snapshot af seed save: baseline file exists", af_path.is_file(), r)
    af_bytes = af_path.read_bytes() if af_path.is_file() else None
    r = engine("snapshot-save", env.req(name="af", queries=[qerr, qerr2]), "snapshot-af-all-failed")
    s = {q["id"]: q for q in (r or {}).get("queries", [])}
    expect("snapshot all-failed save: verdicts ERROR x2",
           s.get("qerr", {}).get("result") == "ERROR" and s.get("qerr2", {}).get("result") == "ERROR", r)
    expect("snapshot all-failed save: baseline bytes unchanged",
           af_bytes is not None and af_path.is_file() and af_path.read_bytes() == af_bytes, r)
    r = engine("snapshot-save", env.req(name="af-never", queries=[qerr]), "snapshot-af-first")
    expect("snapshot first all-failed save: verdict ERROR",
           ((r or {}).get("queries") or [{}])[0].get("result") == "ERROR", r)
    expect("snapshot first all-failed save: no result file created",
           not (env.pd / "snapshots" / "results" / "af-never.json").exists(), r)
    qzero = {"id": "qzero", "dax": "EVALUATE TOPN(0, SUMMARIZECOLUMNS(DimDate[Year], \"m\", [Total Hours]))"}
    r = engine("snapshot-save", env.req(name="af-zero", queries=[qzero]), "snapshot-af-zero")
    expect("snapshot zero-row success: verdict SAVED",
           [q.get("result") for q in (r or {}).get("queries", [])] == ["SAVED"], r)
    expect("snapshot zero-row success: result file written",
           (env.pd / "snapshots" / "results" / "af-zero.json").is_file(), r)
    r = engine("snapshot-save", env.req(name="../escape", queries=[q1]), "snapshot-bad-name")
    expect("snapshot bad name -> BAD_REQUEST", r and r["ok"] is False and r["class"] == "BAD_REQUEST", r)
    r = engine("snapshot-save", env.req(name="t2", queries=[{"id": "tmsl", "dax": "{\"refresh\": {\"type\": \"full\", \"objects\": []}}"}]), "snapshot-tmsl")
    expect("snapshot query that is not DAX (TMSL) -> BAD_REQUEST", r and r["ok"] is False and r["class"] == "BAD_REQUEST", r)
    engine("refresh", env.req(tables=["DimDate"]), "refresh-for-stale")
    r = engine("snapshot-compare", env.req(name="t1", queries=[q1, q1b | {"id": "q1b"}]), "snapshot-stale")
    s = {q["id"]: q for q in (r or {}).get("queries", [])}
    expect("snapshot-compare after refresh: unchanged query stays SAME, unknown id is NEW",
           s.get("q1", {}).get("result") == "SAME" and s.get("q1b", {}).get("result") == "NEW", r)
    r = engine("snapshot-compare", env.req(name="t1", queries=[q1b]), "snapshot-stale-diff")
    s = {q["id"]: q for q in (r or {}).get("queries", [])}
    expect("snapshot-compare after refresh with a changed query: STALE_DATA", s.get("q1", {}).get("result") == "STALE_DATA", r)

    # snapshot namespace: monthly and monthly.spec do not collide in results/
    r_monthly = engine("snapshot-save", env.req(name="monthly", queries=[q1]), "snapshot-monthly")
    r_spec = engine("snapshot-save", env.req(name="monthly.spec", queries=[q2]), "snapshot-monthly-spec")
    expect("snapshot non-collision: both monthly and monthly.spec save successfully",
           bool((r_monthly or {}).get("ok") and (r_spec or {}).get("ok")))
    expect("snapshot results files: separate results/monthly.json and results/monthly.spec.json exist",
           (env.pd / "snapshots" / "results" / "monthly.json").is_file()
           and (env.pd / "snapshots" / "results" / "monthly.spec.json").is_file())
    r_cmp_monthly = engine("snapshot-compare", env.req(name="monthly", queries=[q1]), "compare-monthly")
    r_cmp_spec = engine("snapshot-compare", env.req(name="monthly.spec", queries=[q2]), "compare-monthly-spec")
    expect("snapshot compare non-collision: both compare independently as SAME",
           [q.get("result") for q in (r_cmp_monthly or {}).get("queries", [])] == ["SAME"]
           and [q.get("result") for q in (r_cmp_spec or {}).get("queries", [])] == ["SAME"])

    # snapshot legacy fallback: read-only fallback to private_dir/snapshots/<name>.json
    # 1. Save fresh baseline named 'legacy' with [q1, q2, q3]
    r_save_leg = engine("snapshot-save", env.req(name="legacy", queries=[q1, q2, q3]), "snapshot-save-legacy")
    expect("snapshot save fresh legacy baseline -> ok", bool((r_save_leg or {}).get("ok")))
    primary_leg_file = env.pd / "snapshots" / "results" / "legacy.json"
    legacy_file = env.pd / "snapshots" / "legacy.json"
    # 2. Move result file to snapshots/legacy.json (primary becomes absent)
    primary_bytes = primary_leg_file.read_bytes()
    legacy_file.write_bytes(primary_bytes)
    primary_leg_file.unlink()
    # 3. Compare without intervening refresh: should read from legacy fallback, leave legacy bytes untouched
    r_legacy = engine("snapshot-compare", env.req(name="legacy", queries=[q1, q2, q3]), "compare-legacy-fallback")
    leg_queries = (r_legacy or {}).get("queries", [])
    expect("snapshot legacy fallback: reads from snapshots/legacy.json when results/ missing",
           not primary_leg_file.exists()
           and legacy_file.read_bytes() == primary_bytes
           and [q.get("id") for q in leg_queries] == ["q1", "q2", "q3"]
           and [q.get("result") for q in leg_queries] == ["SAME", "SAME", "SAME"])

    # snapshot legacy fallback: does not misread a spec file as a result document
    spec_only_file = env.pd / "snapshots" / "unmigrated.spec.json"
    spec_only_file.write_text(json.dumps({"queries": [{"id": "q1", "dax": "EVALUATE {1}"}]}), encoding="utf-8")
    r_spec_only = engine("snapshot-compare", env.req(name="unmigrated.spec", queries=[q1]), "compare-spec-only")
    expect("snapshot legacy fallback: does not misread a spec file as a result document (reports NEW)",
           [q.get("result") for q in (r_spec_only or {}).get("queries", [])] == ["NEW"])

    # smoke
    r = engine("smoke", env.req(visuals=[
        {"id": "page/card", "dax": "EVALUATE TOPN(1, SUMMARIZECOLUMNS(\"Total Hours\", [Total Hours]))"},
        {"id": "page/empty", "dax": "EVALUATE TOPN(1, FILTER(VALUES(Person[Name]), FALSE()))"},
        {"id": "page/error", "dax": f"EVALUATE ROW(\"e\", ERROR(\"{req_canary('-SMOKE-')}\"))"},
        {"id": "page/dmv", "dax": "SELECT * FROM $SYSTEM.DISCOVER_STORAGE_TABLES"},
        {"id": "page/unsupported"}]), "smoke")
    v = by_id((r or {}).get("visuals"))
    expect("smoke: OK / EMPTY / ERROR(class) / UNSUPPORTED; storage DMV text refused",
           (v.get("page/card", {}).get("status"), v.get("page/empty", {}).get("status"), v.get("page/error", {}).get("status"),
            v.get("page/unsupported", {}).get("status")) == ("OK", "EMPTY", "ERROR", "UNSUPPORTED")
           and v["page/error"].get("class") == "OTHER" and v.get("page/dmv", {}).get("class") == "BAD_REQUEST", r)

    # deps: engine dependency list, identity columns only, names limited to TMSCHEMA names
    r = engine("deps", env.req(), "deps")
    edges = {tuple(e) for e in (r or {}).get("edges", [])}
    expect("deps: measure -> measure and measure -> column edges from DISCOVER_CALC_DEPENDENCY",
           ("MEASURE", "Hours", "Active Hours", "MEASURE", "Hours", "Total Hours") in edges
           and any(e[0] == "MEASURE" and e[2] == "Total Hours" and e[3] in ("COLUMN", "CALC_COLUMN") and e[5] == "Hours"
                   for e in edges), r)
    expect("deps: every name is a model object name, \"\" or \"?\"",
           all(len(e) == 6 for e in edges) and not any("=" in x or "(" in x for e in edges for x in e), r)

    # the raw text of a forced error exists only inside the DPAPI log
    log_id = env.log_ids.get("errfn", "")
    found = False
    for line in (env.pd / "logs" / "engine.log").read_text("utf-8").splitlines():
        lid, _, payload = line.partition("\t")
        if lid == log_id:
            found = req_canary("-ERRFN-") in dpapi_unprotect(base64.b64decode(payload)).decode("utf-8")
    expect("engine.log: forced ERROR() text is present only inside the DPAPI payload", found)


def test_norm_reference() -> None:
    """Python number normalization vs strings produced by the .NET 10 runtime (G12 then "R")."""
    golden = [(1e15, "1000000000000000"), (123456789012345.0, "123456789012000"), (1e-5, "1E-05"), (0.0001, "0.0001"),
              (1.5e-05, "1.5E-05"), (0.1 + 0.2, "0.3"), (1.0 / 3, "0.333333333333"), (-0.0, "0"),
              (12345678901234567.0, "12345678901200000"), (2.5e20, "2.5E+20"), (100.0, "100"), (1e14, "100000000000000"),
              (999999999999.5, "1000000000000"), (0.000123456789012345, "0.000123456789012"), (1e16, "10000000000000000"),
              (1e17, "1E+17"), (1.5e17, "1.5E+17"), (9.99e16, "99900000000000000"), (1.2345e18, "1.2345E+18"),
              (123456789012e6, "1.23456789012E+17"), (5e-4, "0.0005"), (5e-5, "5E-05")]
    bad = [i for i, (v, want) in enumerate(golden) if norm_number(v) != want]
    expect("python number normalization matches .NET G12 + R golden strings", not bad, {"index": bad})
    expect("python text/date/blank/bool normalization",
           norm_value("  ÉCOLE ") == "école" and norm_value(datetime(2025, 7, 2)) == "2025-07-02T00:00:00"
           and norm_value(None) == BLANK and norm_value(True) == "true" and norm_value(918) == "918")


def test_fixture_sanity() -> None:
    sources = [p for p in FIXTURE.rglob("*") if p.is_file() and p.suffix.lower() in (".tmdl", ".json", ".pbism", ".pbir", ".pbip") and ".pbi" not in p.parts]
    text = "\n".join(p.read_text("utf-8", "replace") for p in sources)
    missing = [i for i, s in enumerate(CAN["canary-strings"]) if s not in text]
    expect("sanity: every planted canary string exists in the fixture sources", not missing, {"missing_index": missing})
    missing = [i for i, n in enumerate(CAN["canary-numbers"]) if not re.search(r"(?<![0-9.])" + re.escape(n) + r"(?![0-9])", text)]
    expect("sanity: every planted canary number exists in the fixture sources", not missing, {"missing_index": missing})
    notes = (MODEL_DEF / "tables" / "Notes.tmdl").read_text("utf-8")
    blob = re.search(r'Binary\.FromText\("([^"]+)"', notes).group(1)
    rows = json.loads(zlib.decompress(base64.b64decode(blob), -15).decode("utf-8"))
    expect("sanity: Enter Data blob decodes to the blob canaries", sorted(r[0] for r in rows) == sorted(CAN["canary-blob-strings"])
           and not any(s in text for s in CAN["canary-blob-strings"]))
    expect("sanity: test code holds no canary literal", canary_hits(Path(__file__).read_text("utf-8"), FILE_PATTERNS) == 0)


def scan_all(env: Env) -> None:
    hits = [label for label, out, err in OUTPUTS if canary_hits(out.decode("utf-8", "replace"), OUT_PATTERNS) or err]
    expect(f"canary scan: {len(OUTPUTS)} engine stdout/stderr captures are clean", not hits, {"labels": hits[:10]})

    def file_texts(p: Path) -> list[str]:
        b = p.read_bytes()
        return [b.decode("latin-1"), b.decode("utf-16-le", "ignore")]

    result = scan([S])
    expect(f"canary scan: {result['files']} files read", result['ok'], result['failures'][:10])

    bad = []
    blobs = 0
    for p in env.pd.rglob("*"):
        if not p.is_file():
            continue
        if p.name in ("key.bin", "categories.bin"):
            dpapi_unprotect(p.read_bytes())  # must be a DPAPI blob
            blobs += 1
            continue
        if p.name == "engine.log":
            for line in p.read_text("utf-8").splitlines():
                if not re.fullmatch(r"e-\d{8}-\d{4,}\t[A-Za-z0-9+/=]+", line):
                    bad.append("engine.log format")
                    break
                dpapi_unprotect(base64.b64decode(line.split("\t", 1)[1]))
            blobs += 1
            continue
        if any(canary_hits(t, OUT_PATTERNS) for t in file_texts(p)):
            bad.append(str(p.relative_to(env.pd)))
    expect(f"canary scan: private_dir clean outside {blobs} DPAPI blobs", not bad, {"files": bad[:10]})


# Scanner fixtures run without a Windows engine; no existing engine checks are skipped.
import unittest
from unittest.mock import patch


class PerfPrivacyTests(unittest.TestCase):
    def test_workload_digest_spacing_and_comment_extents(self):
        for left, right, equal in (
            ("EVALUATE {1+2}", "EVALUATE {1 + 2}", True),
            ("EVALUATE {1=1||2=3}", "EVALUATE {1=1 || 2=3}", True),
            ("EVALUATE {1 -- note\n+2}", "EVALUATE {1 -- note +2}", False),
            ("EVALUATE {1 // note\n+2}", "EVALUATE {1 // note +2}", False),
            ("EVALUATE {1 /* note */+2}", "EVALUATE {1 /* note */ + 2}", True),
            ("EVALUATE {1 /* note +2 */}", "EVALUATE {1 /* note */+2}", False),
        ):
            with self.subTest(query=left):
                if equal:
                    self.assertEqual(perf_workload_digest(left), perf_workload_digest(right))
                else:
                    self.assertNotEqual(perf_workload_digest(left), perf_workload_digest(right))

    def test_normalize_query_engine_vectors(self):
        # A-perf-2: exact port of Perf.cs NormalizeQuery; the grouped-streaming
        # .NET harness asserts the same joins against the production engine.
        from pbz import perf

        sep = "\x1f"
        cases = [
            ("EVALUATE {1+2}", sep.join(["EVALUATE", "{", "1", "+", "2", "}"])),
            ("a--b", sep.join(["a", "--b"])),
            ("a-b", sep.join(["a", "-", "b"])),
            ("a/b", sep.join(["a", "/", "b"])),
            ("a//b\nc", sep.join(["a", "//b", "c"])),
            ("a/*x*/b", sep.join(["a", "/*x*/", "b"])),
            ("a/*x", sep.join(["a", "/*x"])),
            ('EVALUATE "a ""b" c', sep.join(["EVALUATE", '"a ""b"', "c"])),
            ("'a''b'[x]]y", sep.join(["'a''b'", "[x]]y"])),
            ("-- note\r\nEVALUATE {1}", sep.join(["-- note", "EVALUATE", "{", "1", "}"])),
            ("-- note\rEVALUATE {1}", sep.join(["-- note", "EVALUATE", "{", "1", "}"])),
            ("/* a\u2028 b */x", sep.join(["/* a b */", "x"])),
            ("/* a\u00a0 b */x", sep.join(["/* a b */", "x"])),
            ("EVALUATE\u00a0{1}", sep.join(["EVALUATE", "{", "1", "}"])),
            ("EVALUATE\u2028{1}", sep.join(["EVALUATE", "{", "1", "}"])),
            ("a\x1fb", "a\x1fb"),
            ('"//not comment"', '"//not comment"'),
            ("x--\u2029y\nz", sep.join(["x", "-- y", "z"])),
        ]
        for query, expected in cases:
            with self.subTest(query=query):
                self.assertEqual(perf._normalize_query(query), expected)

    def test_baseline_filename_chain(self):
        from pbz import perf

        identity = "ab" * 32
        workload = digest("\x1f".join(["EVALUATE", "{", "1", "}"]))
        expected = digest(digest(identity + "\nb1\n" + workload)) + ".bin"
        self.assertEqual(perf._baseline_filename(identity, "b1", "EVALUATE {1}"), expected)
        self.assertIsNone(perf._baseline_filename(identity, "b1", "EVALUATE {\ud800}"))

    def test_nested_workload_digest_value_is_private(self):
        query = 'EVALUATE ROW("workload", "a b")'
        workload = perf_workload_digest(query)
        self.assertEqual(workload, digest("\x1f".join([
            "EVALUATE", "ROW", "(", '\"workload\"', ",", '\"a b\"', ")"])))
        self.assertFalse(perf_result_private(
            {"safe": [{"detail": "prefix " + workload + " suffix"}]}, query, "project-one"))

    def test_legitimate_results_stay_private(self):
        query = 'EVALUATE ROW("workload", "a b")'
        for result in ({"baseline": "SAVED"}, {"verdict": "SAME", "ratio_verdict": "WITHIN_LIMIT"},
                       {"baseline": "MISSING"}, {"detail": [{"status": "PASS", "count": 1}]}):
            self.assertTrue(perf_result_private(result, query, "project-one"))


class GroupedStreamingLauncherTests(unittest.TestCase):
    def test_source_tree_manifest_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "engine" / "bin" / "pbz-engine.exe"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"original")
            before = _tree_manifest(root)
            self.assertEqual(set(before), {"engine/bin/pbz-engine.exe"})
            self.assertEqual(_manifest_changes(before, _tree_manifest(root)), [])

            added = executable.parent / "new.dll"
            added.write_bytes(b"new")
            self.assertEqual(_manifest_changes(before, _tree_manifest(root)),
                             ["added: engine/bin/new.dll"])
            before = _tree_manifest(root)
            executable.write_bytes(b"modified")  # Same size; content must be compared.
            self.assertEqual(_manifest_changes(before, _tree_manifest(root)),
                             ["content-changed: engine/bin/pbz-engine.exe"])
            before = _tree_manifest(root)
            added.unlink()
            self.assertEqual(_manifest_changes(before, _tree_manifest(root)),
                             ["removed: engine/bin/new.dll"])

            before = _tree_manifest(root)
            build_output = root / "engine" / "build" / "output.dll"
            build_output.parent.mkdir()
            build_output.write_bytes(b"output")
            executable.unlink()
            self.assertEqual(_manifest_changes(before, _tree_manifest(root)),
                             ["added: engine/build/output.dll", "removed: engine/bin/pbz-engine.exe"])

    def assert_launch_failure(self, error):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(subprocess, "run", side_effect=error) as run, \
             patch.object(sys.modules[__name__], "expect") as record:
            test_grouped_streaming(Path(directory))
            self.assertEqual(record.call_count, 2)
            name, ok, detail = record.call_args_list[0].args
            self.assertIn("offline grouped streaming", name)
            self.assertFalse(ok)
            self.assertIn(type(error).__name__, detail["reason"])
            self.assertIn(str(error), detail["reason"])
            mname, mok, mdetail = record.call_args_list[1].args
            self.assertEqual(mname, "grouped streaming build 1: source trees unchanged")
            self.assertTrue(mok)
            self.assertEqual(mdetail["paths"], {})
            self.assertTrue(mdetail["after_failure"])
            command = run.call_args.args[0]
            artifacts = Path(directory) / "grouped-streaming-artifacts"
            self.assertEqual(command[command.index("--artifacts-path") + 1], str(artifacts))
            self.assertIn(f"-p:BaseOutputPath={artifacts / 'bin'}/", command)

    def test_missing_sdk_is_recorded(self):
        self.assert_launch_failure(FileNotFoundError("dotnet SDK missing"))

    def test_timeout_is_recorded(self):
        self.assert_launch_failure(subprocess.TimeoutExpired(["dotnet", "run"], 300))

    def test_timeout_mutation_is_recorded_by_manifest_check(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            def fake_run(command, **kwargs):
                project = Path(command[command.index("--project") + 1])
                (project.parent / "probe.txt").write_text("mutated", "utf-8")
                raise subprocess.TimeoutExpired(command, 300)
            with patch.object(subprocess, "run", side_effect=fake_run), \
                    patch.object(sys.modules[__name__], "expect") as record:
                test_grouped_streaming(Path(directory))
            self.assertEqual(record.call_count, 2)
            self.assertFalse(record.call_args_list[0].args[1])
            mname, mok, mdetail = record.call_args_list[1].args
            self.assertEqual(mname, "grouped streaming build 1: source trees unchanged")
            self.assertFalse(mok)
            self.assertTrue(mdetail["after_failure"])
            self.assertTrue(any("probe.txt" in change
                                for changes in mdetail["paths"].values()
                                for change in changes))

    def test_all_build_sites_check_manifests_after_timeout(self):
        from unittest.mock import patch
        sites = [
            (test_grouped_streaming, "grouped streaming"),
            (test_perf_agg_recognition, "agg recognition"),
            (test_word_index_flags, "word index flags"),
            (test_emit_terminal, "emit terminal"),
            (test_compiles_probe, "compiles probe"),
            (test_scrub_truncation_unicode, "scrub truncation unicode"),
            (test_scrub_engine_names, "scrub engine names"),
            (test_scrub_approved_names, "scrub approved names"),
            (test_index_stamp_binding, "index stamp binding"),
            (test_snapshot_core, "snapshot core"),
            (test_numeric_precision, "numeric precision"),
            (test_tmdl_cleanup, "tmdl cleanup"),
            (test_truncation_seams, "truncation seams"),
            (test_numeric_boundaries, "numeric boundaries"),
            (test_trace_bands_refresh_names, "trace bands refresh names"),
            (test_diagnostic_truthfulness, "diagnostic truthfulness"),
        ]
        for func, label in sites:
            with self.subTest(site=label), tempfile.TemporaryDirectory() as directory:
                def fake_run(command, **kwargs):
                    project = Path(command[command.index("--project") + 1])
                    (project.parent / "probe.txt").write_text("mutated", "utf-8")
                    raise subprocess.TimeoutExpired(command, 300)
                with patch.object(subprocess, "run", side_effect=fake_run), \
                        patch.object(sys.modules[__name__], "expect") as record:
                    func(Path(directory))
                manifest_records = [c.args for c in record.call_args_list
                                    if c.args[0] == f"{label} build 1: source trees unchanged"]
                self.assertEqual(len(manifest_records), 1)
                self.assertFalse(manifest_records[0][1])
                self.assertTrue(manifest_records[0][2]["after_failure"])
                self.assertTrue(any("probe.txt" in change
                                    for changes in manifest_records[0][2]["paths"].values()
                                    for change in changes))
                manifest_index = next(i for i, c in enumerate(record.call_args_list)
                                      if c.args[0] == f"{label} build 1: source trees unchanged")
                launch_records = [c.args for c in record.call_args_list[:manifest_index]
                                  if not c.args[1] and "TimeoutExpired" in str(c.args[2])]
                self.assertTrue(launch_records)

    def test_manifest_reread_failure_is_per_root(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            root_a = Path(directory) / "a"
            root_b = Path(directory) / "b"
            root_a.mkdir(); root_b.mkdir()
            (root_b / "new.txt").write_text("x", "utf-8")
            manifests = {root_a: {}, root_b: {}}
            real = _tree_manifest
            def flaky(root):
                if root == root_a:
                    raise OSError("unreadable")
                return real(root)
            with patch.object(sys.modules[__name__], "_tree_manifest", flaky), \
                    patch.object(sys.modules[__name__], "expect", return_value=False) as record:
                result = _expect_sources_unchanged("probe build 1: source trees unchanged",
                                                   manifests, after_failure=True)
            self.assertFalse(result)
            record.assert_called_once()
            name, ok, detail = record.call_args.args
            self.assertFalse(ok)
            self.assertIn(str(root_a), detail["unreadable"])
            self.assertIn("OSError", detail["unreadable"][str(root_a)])
            self.assertTrue(any("new.txt" in c for c in detail["paths"][str(root_b)]))

    def test_launch_failure_plus_reread_failure_preserves_both_records(self):
        from unittest.mock import patch
        real = _tree_manifest
        calls = {"n": 0}
        def flaky(root):
            calls["n"] += 1
            if calls["n"] == 3:
                raise OSError("unreadable")
            return real(root)
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(subprocess, "run",
                             side_effect=subprocess.TimeoutExpired(["dotnet", "run"], 300)), \
                patch.object(sys.modules[__name__], "_tree_manifest", flaky), \
                patch.object(sys.modules[__name__], "expect") as record:
            test_grouped_streaming(Path(directory))
        self.assertEqual(record.call_count, 2)
        self.assertFalse(record.call_args_list[0].args[1])
        mname, mok, mdetail = record.call_args_list[1].args
        self.assertFalse(mok)
        self.assertEqual(len(mdetail["unreadable"]), 1)
        self.assertGreaterEqual(calls["n"], 4)

    def test_success_plus_reread_failure_does_not_propagate(self):
        from unittest.mock import patch
        real = _tree_manifest
        calls = {"n": 0}
        def flaky(root):
            calls["n"] += 1
            if calls["n"] == 3:
                raise OSError("unreadable")
            return real(root)
        completed = subprocess.CompletedProcess(
            ["dotnet"], 0, stdout=b"grouped streaming acceptance passed", stderr=b"")
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(subprocess, "run", return_value=completed), \
                patch.object(sys.modules[__name__], "_tree_manifest", flaky), \
                patch.object(sys.modules[__name__], "expect") as record:
            test_grouped_streaming(Path(directory))
        manifest_records = [c.args for c in record.call_args_list
                            if "source trees unchanged" in c.args[0]]
        self.assertTrue(manifest_records)
        self.assertFalse(manifest_records[0][1])
        self.assertEqual(len(manifest_records[0][2]["unreadable"]), 1)


class FinalizationTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        self._results = []
        patcher = patch.object(sys.modules[__name__], "RESULTS", self._results)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_case(self, body_exc=None, scan_exc=None, cleanup_exc=None):
        import contextlib
        import io
        from unittest.mock import patch
        events = []

        def fake_scan(env):
            events.append("scan")
            if scan_exc is not None:
                raise scan_exc

        def cleanup():
            events.append("cleanup")
            if cleanup_exc is not None:
                raise cleanup_exc

        out = io.StringIO()
        raised = None
        with patch.object(sys.modules[__name__], "scan_all", fake_scan), \
                contextlib.redirect_stdout(out):
            try:
                with _scan_before_cleanup(object(), cleanup):
                    events.append("body")
                    if body_exc is not None:
                        raise body_exc
            except BaseException as exc:  # noqa: BLE001 - identity asserted below
                raised = exc
        return events, raised, out.getvalue()

    def test_success_scans_once_before_cleanup(self):
        events, raised, _ = self.run_case()
        self.assertIsNone(raised)
        self.assertEqual(events, ["body", "scan", "cleanup"])

    def test_body_failure_still_scans_before_cleanup(self):
        body = RuntimeError("body")
        events, raised, _ = self.run_case(body_exc=body)
        self.assertIs(raised, body)
        self.assertEqual(events, ["body", "scan", "cleanup"])

    def test_body_and_scan_failure_preserves_body_and_prints_secondary(self):
        body = RuntimeError("body")
        events, raised, out = self.run_case(body_exc=body, scan_exc=ValueError("scan"))
        self.assertIs(raised, body)
        self.assertEqual(events, ["body", "scan", "cleanup"])
        self.assertIn("FAIL canary scan: secondary failure", out)
        self.assertIn(("canary scan: secondary failure", False), self._results)

    def test_scan_only_failure_propagates(self):
        scan = ValueError("scan")
        events, raised, _ = self.run_case(scan_exc=scan)
        self.assertIs(raised, scan)
        self.assertEqual(events, ["body", "scan", "cleanup"])

    def test_body_and_cleanup_failure_preserves_body(self):
        body = RuntimeError("body")
        events, raised, out = self.run_case(body_exc=body, cleanup_exc=OSError("cleanup"))
        self.assertIs(raised, body)
        self.assertEqual(events, ["body", "scan", "cleanup"])
        self.assertIn("FAIL cleanup: secondary failure", out)
        self.assertIn(("cleanup: secondary failure", False), self._results)

    def test_scan_and_cleanup_failure_preserves_scan(self):
        scan = ValueError("scan")
        events, raised, out = self.run_case(scan_exc=scan, cleanup_exc=OSError("cleanup"))
        self.assertIs(raised, scan)
        self.assertEqual(events, ["body", "scan", "cleanup"])
        self.assertIn("FAIL cleanup: secondary failure", out)
        self.assertIn(("cleanup: secondary failure", False), self._results)

    def test_all_three_failures_preserve_body(self):
        body = RuntimeError("body")
        events, raised, out = self.run_case(
            body_exc=body, scan_exc=ValueError("scan"), cleanup_exc=OSError("cleanup"))
        self.assertIs(raised, body)
        self.assertEqual(events, ["body", "scan", "cleanup"])
        self.assertIn("FAIL canary scan: secondary failure", out)
        self.assertIn("FAIL cleanup: secondary failure", out)
        self.assertIn(("canary scan: secondary failure", False), self._results)
        self.assertIn(("cleanup: secondary failure", False), self._results)

    def test_cleanup_only_failure_propagates(self):
        cleanup = OSError("cleanup")
        events, raised, _ = self.run_case(cleanup_exc=cleanup)
        self.assertIs(raised, cleanup)
        self.assertEqual(events, ["body", "scan", "cleanup"])

    def test_body_failure_plus_scan_interrupt_preserves_body(self):
        body = RuntimeError("body")
        events, raised, out = self.run_case(body_exc=body, scan_exc=KeyboardInterrupt())
        self.assertIs(raised, body)
        self.assertEqual(events, ["body", "scan", "cleanup"])
        self.assertIn("FAIL canary scan: secondary failure", out)
        self.assertIn(("canary scan: secondary failure", False), self._results)

    def test_body_interrupt_still_scans_before_cleanup(self):
        body = KeyboardInterrupt()
        events, raised, _ = self.run_case(body_exc=body)
        self.assertIs(raised, body)
        self.assertEqual(events, ["body", "scan", "cleanup"])

    def test_secondary_reporting_failure_still_cleans_up(self):
        from unittest.mock import patch
        body = RuntimeError("body")
        events = []
        def fake_scan(env):
            events.append("scan")
            raise ValueError("scan")
        def cleanup():
            events.append("cleanup")
        with patch.object(sys.modules[__name__], "scan_all", fake_scan), \
                patch.object(sys.modules[__name__], "expect",
                             side_effect=BrokenPipeError("pipe")):
            with self.assertRaises(RuntimeError) as caught:
                with _scan_before_cleanup(object(), cleanup):
                    events.append("body")
                    raise body
        self.assertIs(caught.exception, body)
        self.assertEqual(events, ["body", "scan", "cleanup"])

    def test_run_engine_phases_scans_before_removing_dirs(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory) / "tmp"
            tmp.mkdir()
            env = Env()
            env.pd = Path(directory) / "private"
            env.pd.mkdir()
            seen = []

            def fake_scan(scan_env):
                seen.append((tmp.is_dir(), env.pd.is_dir()))

            args = SimpleNamespace(offline=True, close=False, keep=False)
            with patch.object(sys.modules[__name__], "test_fixture_sanity",
                              side_effect=RuntimeError("phase")), \
                    patch.object(sys.modules[__name__], "scan_all", fake_scan):
                with self.assertRaises(RuntimeError):
                    _run_engine_phases(env, tmp, args, {})
            self.assertEqual(seen, [(True, True)])
            self.assertFalse(tmp.exists())
            self.assertFalse(env.pd.exists())


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(S))
        from pbz import engine
        self.engine = engine

    # E05-9: pin the default policy and bounded stream copy in the production source.
    def test_e05_9_copy_tree_budget_policy(self):
        source = (S / "engine" / "TmdlValidate.cs").read_text(encoding="utf-8")
        code = re.sub(r"(?<=\d)_(?=\d)", "", source)
        for limit in (r"200000", r"50000", r"512\s*\*\s*1024\s*\*\s*1024|536870912", r"64"):
            with self.subTest(limit=limit):
                self.assertRegex(code, rf"\b(?:{limit})\b")
        self.assertIn('BadRequestException("candidate folder exceeds snapshot budget")', source)

    def test_e05_9_copy_tree_streams_in_chunks(self):
        source = (S / "engine" / "TmdlValidate.cs").read_text(encoding="utf-8")
        copy = source[source.index("static void CopyTree("):source.index("static JsonObject RunSnapshot(")]
        self.assertNotIn("File.Copy(", copy)
        self.assertRegex(source, r"\b(?:64\s*\*\s*1024|65_?536)\b")
        self.assertRegex(copy, r"\.Read\s*\(")
        self.assertRegex(copy, r"\.Write\s*\(")
        self.assertIn("ThrowIfCancellationRequested()", copy)

    # A-tokens-4: the numeric-ID path uses bounded distinct values and emits HMACs.
    def test_a_tokens_4_numeric_id_hmac_indexing(self):
        source = (S / "engine" / "ValueIndex.cs").read_text(encoding="utf-8")
        run = re.search(r"(?ms)^    public static JsonObject Run\(Req req, Ctx ctx\).*?^    }", source)
        self.assertIsNotNone(run)
        self.assertRegex(run[0], r"(?s)c\.IsNumeric\s*&&\s*IsIdColumn\(c\.Name\).*?\[\s*\"hmacs\"\s*\]")
        self.assertRegex(source, r"\bTryCanonicalNumericId\(")
        self.assertRegex(source, r"(?i)TOPN\(")
        self.assertRegex(source, r"\b(?:valueCap|cap)\s*\+\s*1\b")
        self.assertIn("vault.Hmac", source)
        self.assertIn('["capped"]', run[0])

    # E08-15: strict projection keeps the boolean while removing the year bucket.
    def test_e08_15_strict_drops_year_span_bucket(self):
        date = {"column": "Date", "type": "dateTime", "year_span_bucket": "51+",
                "has_future_dates": True}
        response = {"ok": True, "verb": "probe", "table": "Sales", "columns": [date]}
        request = {"table": "Sales", "columns": ["Date"]}
        with self.subTest(disclosure="shape"):
            self.assertEqual(self.engine._project("probe", response, request), response)
        with self.subTest(disclosure="strict"):
            strict = self.engine._project("probe", response, {**request, "disclosure": "strict"})
            self.assertEqual(strict["columns"], [{"column": "Date", "type": "dateTime",
                                                  "has_future_dates": True}])

    def test_e10_5_validation_precedes_connection(self):
        source = (S / "engine" / "Provenance.cs").read_text(encoding="utf-8")
        limit = re.search(r"\bMaxAgeLimit\s*\(", source)
        connection = re.search(r"\bConn\.Open\s*\(", source)
        self.assertTrue(limit and connection and limit.start() < connection.start(),
                        "Provenance.Run must call MaxAgeLimit before Conn.Open")

    def test_e01_4_emit_uses_utf8_writer(self):
        source = (S / "engine" / "Program.cs").read_text(encoding="utf-8")
        emit = re.search(r"(?ms)^    public static bool Emit\(JsonObject response\).*?^    }", source)
        self.assertIsNotNone(emit)
        body = emit.group()
        sites = re.findall(r"\b(?:ToJsonString|Encoding\.UTF8\.GetBytes)\s*\(", body)
        self.assertEqual(len(sites), 0, "E01-4 prohibited invocation sites in Emit")
        self.assertIn("Utf8JsonWriter", body)

    @unittest.skipUnless(EXE.is_file(), "published engine required")
    def test_e01_4_ping_stdout_bytes(self):
        ping = subprocess.run([str(EXE), "ping"], input=b"{}", capture_output=True, timeout=30)
        self.assertEqual((ping.returncode, ping.stderr), (0, b""))
        self.assertEqual(ping.stdout,
                         b'{"ok":true,"verb":"ping","version":"1","snapshot_layout":"project-v1"}')

    def test_s01_12_warm_contract_verb_lookup(self):
        engine = self.engine
        validate_document = engine._check_document
        inspections = 0

        class Definition(dict):
            def get(self, key, *args):
                nonlocal inspections
                inspections += key == "properties"
                return super().get(key, *args)

        def counted_document(schema):
            return {name: Definition(node) for name, node in validate_document(schema).items()}

        with tempfile.TemporaryDirectory(dir=S) as tmp:
            schema = Path(tmp) / "engine" / "contract.schema.json"
            schema.parent.mkdir()
            shutil.copyfile(S / "engine" / schema.name, schema)
            probe = {"ok": True, "verb": "probe", "table": "Sample", "columns": []}
            with patch.object(engine, "__file__", str(Path(tmp) / "pbz" / "engine.py")), \
                    patch.object(engine, "_contract_cache", None), \
                    patch.object(engine, "_check_document", counted_document):
                self.assertEqual(engine._contract_project("probe", probe), probe)
                inspections = 0
                with self.assertRaisesRegex(ValueError, "^verb$"):
                    engine._contract_project("nope", {"ok": True, "verb": "nope"})
                self.assertEqual(inspections, 0, "S01-12 warm verb inspections")

    def test_a_engine_1_contract_schema_cache(self):
        engine = self.engine
        failure = {"ok": False, "verb": "probe", "class": "BAD_REQUEST"}
        probe = {"ok": True, "verb": "probe", "table": "Sample", "columns": []}
        unavailable = {**failure, "class": "ENGINE_UNAVAILABLE"}
        read_text = Path.read_text
        reads = 0

        def count_reads(path, *args, **kwargs):
            nonlocal reads
            if path == schema:
                reads += 1
            return read_text(path, *args, **kwargs)

        with tempfile.TemporaryDirectory(dir=S) as tmp:
            schema = Path(tmp) / "engine" / "contract.schema.json"
            schema.parent.mkdir()
            shutil.copyfile(S / "engine" / schema.name, schema)
            with patch.object(engine, "__file__", str(Path(tmp) / "pbz" / "engine.py")), \
                    patch.object(Path, "read_text", count_reads):
                for _ in range(2):
                    self.assertEqual(engine._project("probe", probe, {"table": "Sample"}), probe)
                    self.assertEqual(engine._contract_project("probe", failure), failure)
                initial_reads = reads
                stamp = schema.stat()
                os.utime(schema, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 2_000_000_000))
                self.assertEqual(engine._project("probe", failure), failure)
                self.assertEqual(reads - initial_reads, 1)
                schema.write_text("{", encoding="utf-8")
                with self.subTest(schema="malformed"):
                    self.assertEqual(engine._project("probe", failure), unavailable)
                shutil.copyfile(S / "engine" / schema.name, schema)
                self.assertEqual(engine._project("probe", failure), failure)
                schema.unlink()
                with self.subTest(schema="deleted"):
                    self.assertEqual(engine._project("probe", failure), unavailable)
        self.assertEqual(initial_reads, 1)

    def test_check_identity_and_hard_ratio_fail_closed(self):
        from pbz import common, perf
        with tempfile.TemporaryDirectory() as root:
            ws = common.Workspace(root)
            project = common.Project(ws, "One")
            with patch("pbz.perf.desktop.require_port", return_value=1), \
                 patch("pbz.perf.checks.spend", return_value=True), \
                 patch("pbz.perf.engine_call") as call:
                for verdict, ratio, status in (("NOISY", "WITHIN_LIMIT", "PASS"),
                                               ("NOISY", "OVER_LIMIT", "FAIL")):
                    call.return_value = {"ok": True, "verb": "perf", "timing": "BANDED", "trace": "CAPTURED",
                                         "verdict": verdict, "ratio_verdict": ratio}
                    self.assertEqual(perf.expect(ws, project, "EVALUATE {1}")["status"], status)

    def test_perf_invalid_options_refuse_before_port_or_budget(self):
        from pbz import common, perf
        with tempfile.TemporaryDirectory() as root:
            ws = common.Workspace(root)
            project = common.Project(ws, "One")
            invalid = [
                {"runs": True}, {"runs": 1.5}, {"runs": "2"},
                {"runs": 0}, {"runs": 21}, {"action": "unknown"},
                {"action": "save", "baseline": "  "},
                {"action": "compare", "baseline": 7},
            ]
            with patch("pbz.perf.desktop.require_port") as require_port, \
                 patch("pbz.perf.checks.spend") as spend:
                for options in invalid:
                    with self.subTest(options=options):
                        with self.assertRaises(common.PbzError) as caught:
                            perf.run(ws, project, "EVALUATE {1}", **options)
                        self.assertEqual(caught.exception.code, "BAD_REQUEST")
                require_port.assert_not_called()
                spend.assert_not_called()

    def test_perf_unhashable_engine_class_fails_closed(self):
        from pbz import common, perf
        with tempfile.TemporaryDirectory() as root:
            ws = common.Workspace(root)
            project = common.Project(ws, "One")
            with patch("pbz.perf.desktop.require_port", return_value=1), \
                 patch("pbz.perf.checks.spend", return_value=True), \
                 patch("pbz.perf.engine_call", return_value={"ok": False, "class": []}):
                with self.assertRaises(Exception) as caught:
                    perf.run(ws, project, "EVALUATE {1}")
            self.assertIsInstance(caught.exception, common.PbzError)
            self.assertEqual(caught.exception.code, "ENGINE_UNAVAILABLE")

    def test_perf_identity_uses_project_pbip_path(self):
        # A-perf-4: identity derives from project.pbip (the path desktop uses),
        # not a reconstruction from ws.root and project.name.
        from pbz import common, perf
        with tempfile.TemporaryDirectory() as root:
            ws = common.Workspace(root)
            project = common.Project(ws, "One")
            project.pbip = os.path.join(root, "elsewhere", "Renamed.pbip")
            with patch("pbz.perf.desktop.require_port", return_value=1), \
                 patch("pbz.perf.checks.spend", return_value=True), \
                 patch("pbz.perf.engine_call", return_value={"ok": True, "verb": "perf"}) as call:
                perf.run(ws, project, "EVALUATE {1}")
            expected = hashlib.sha256(os.path.normcase(os.path.abspath(project.pbip)).encode("utf-8")).hexdigest()
            self.assertEqual(call.call_args.args[1]["project_identity"], expected)

    def test_perf_missing_pbip_refuses_before_port_or_budget(self):
        from types import SimpleNamespace

        from pbz import common, perf
        with tempfile.TemporaryDirectory() as root:
            ws = common.Workspace(root)
            for project in (object(), SimpleNamespace(pbip=""), SimpleNamespace(pbip=None)):
                with patch("pbz.perf.desktop.require_port") as require_port, \
                     patch("pbz.perf.checks.spend") as spend:
                    with self.assertRaises(common.PbzError) as caught:
                        perf.run(ws, project, "EVALUATE {1}")
                    self.assertEqual(caught.exception.code, "BAD_REQUEST")
                    require_port.assert_not_called()
                    spend.assert_not_called()

    def test_probe_requires_verb(self):
        request = {"table": "Sales", "columns": ["Amount"], "disclosure": "shape"}
        response = {"ok": True, "table": "Sales", "columns": []}
        for verb in (None, "health"):
            obj = {**response, **({"verb": verb} if verb else {})}
            self.assertEqual(self.engine._project("probe", obj, request)["class"], "ENGINE_UNAVAILABLE")
        self.assertTrue(self.engine._project("probe", {**response, "verb": "probe"}, request)["ok"])

    def test_failure_verb_must_match(self):
        self.assertEqual(self.engine._project("deps", {"ok": False, "verb": "health", "class": "TIMEOUT"}),
                         {"ok": False, "verb": "deps", "class": "ENGINE_UNAVAILABLE"})
        self.assertEqual(self.engine._project("deps", {"ok": False, "verb": "deps", "class": "TIMEOUT"})["class"], "TIMEOUT")

    def test_deps_positions(self):
        edge = ["MEASURE", "Sales", "Total", "COLUMN", "Sales", "Amount"]
        good = {"ok": True, "verb": "deps", "edges": [edge]}
        self.assertEqual(self.engine._project("deps", good), good)
        for i in range(6):
            wrong = edge[:]
            wrong[i] = 12
            self.assertEqual(self.engine._project("deps", {**good, "edges": [wrong]})["class"], "ENGINE_UNAVAILABLE")

    def test_unusable_contract(self):
        for error in (FileNotFoundError("missing"), PermissionError("unreadable")):
            with patch.object(Path, "read_text", side_effect=error):
                self.assertEqual(self.engine._project("deps", {"ok": True})["class"], "ENGINE_UNAVAILABLE")
        for schema in ({}, [], {"$defs": []}, {"$defs": {"bad": []}}):
            with self.subTest(schema=schema), patch.object(Path, "read_text", return_value=json.dumps(schema)):
                self.assertEqual(self.engine._project("deps", {"ok": True})["class"], "ENGINE_UNAVAILABLE")

    def test_non_object_group_key_union_fails_closed(self):
        contract = json.loads((S / "engine" / "contract.schema.json").read_text())
        response = {"ok": True, "verb": "check", "checks": [
            {"id": "fixture", "status": "FAIL", "groups": [{"Region": {"reveal": "public"}}]}]}
        self.assertEqual(self.engine._project("check", response), response)
        contract["$defs"]["groupKey"]["oneOf"] = [None]
        with patch.object(Path, "read_text", return_value=json.dumps(contract)):
            self.assertEqual(self.engine._project("check", response),
                             {"ok": False, "verb": "check", "class": "ENGINE_UNAVAILABLE"})


    # ---- PKG-T2-07 S01-6 / S01-7 / E06-3 (python half) ----
    _FAILURE_DEF = {"type": "object", "additionalProperties": False,
                    "required": ["ok", "verb", "class"],
                    "properties": {"ok": {"const": False}, "verb": {"type": "string"},
                                   "class": {"type": "string"}}}
    _PING_VALID = {"type": "object", "additionalProperties": False,
                   "required": ["ok", "verb", "version"],
                   "properties": {"ok": {"const": True}, "verb": {"const": "ping"},
                                  "version": {"const": "1"}}}
    _PING_RESP = {"ok": True, "verb": "ping", "version": "1"}
    _PING_FAIL = {"ok": False, "verb": "ping", "class": "ENGINE_UNAVAILABLE"}

    def _project_doc(self, doc, response=None, verb="ping", request=None):
        with patch.object(Path, "read_text", return_value=json.dumps(doc)):
            return self.engine._project(verb, self._PING_RESP if response is None else response,
                                        request)

    def _doc(self, ping_schema, defs=None, root=None):
        doc = {"$defs": {"failure": self._FAILURE_DEF, "ping": ping_schema, **(defs or {})}}
        if root:
            doc.update(root)
        return doc

    def _assert_support(self, schema, ok, defs=None):
        # Pure support check: the schema sits in an anyOf option beside a
        # string option that the value matches, so only the
        # response-independent support check can refuse it.
        ping = {"type": "object", "additionalProperties": False, "required": ["ok", "verb"],
                "properties": {"ok": {"const": True}, "verb": {"const": "ping"},
                               "x": {"anyOf": [schema, {"type": "string"}]}}}
        result = self._project_doc(self._doc(ping, defs),
                                   {"ok": True, "verb": "ping", "x": "s"})
        with self.subTest(schema=str(schema)[:100], ok=ok):
            if ok:
                self.assertIs(result.get("ok"), True, (schema, result))
            else:
                self.assertEqual(result, self._PING_FAIL, schema)

    @staticmethod
    def _value_label(value):
        # Short label only: repr() of a deeply nested value recurses (and
        # can raise RecursionError), so measure depth iteratively first.
        depth, stack = 0, [(value, 0)]
        while stack:
            node, level = stack.pop()
            depth = max(depth, level)
            if depth > 8:
                return f"<{type(value).__name__} depth>8>"
            if isinstance(node, dict):
                stack.extend((child, level + 1) for child in node.values())
            elif isinstance(node, list):
                stack.extend((child, level + 1) for child in node)
        return repr(value)[:60]

    def _assert_x(self, schema, value, ok, defs=None):
        ping = {"type": "object", "additionalProperties": False, "required": ["ok", "verb"],
                "properties": {"ok": {"const": True}, "verb": {"const": "ping"}, "x": schema}}
        result = self._project_doc(self._doc(ping, defs),
                                   {"ok": True, "verb": "ping", "x": value})
        label = self._value_label(value)
        with self.subTest(schema=str(schema)[:100], value=label, ok=ok):
            if ok:
                self.assertIs(result.get("ok"), True, (schema, label, result))
            else:
                self.assertEqual(result, self._PING_FAIL, (schema, label, result))

    def test_s016_exhaustive_real_contract_support(self):
        import copy
        contract = json.loads((S / "engine" / "contract.schema.json").read_text())
        self.assertEqual(self._project_doc(contract), self._PING_RESP)
        for name, node in contract["$defs"].items():
            with self.subTest(definition=name):
                doc = copy.deepcopy(contract)
                doc["$defs"]["ping"] = {
                    "type": "object", "additionalProperties": False,
                    "required": ["ok", "verb"],
                    "properties": {"ok": {"const": True}, "verb": {"const": "ping"},
                                   "x": {"anyOf": [copy.deepcopy(node),
                                                   {"type": "string"}]}}}
                result = self._project_doc(
                    doc, {"ok": True, "verb": "ping", "x": "s"})
                self.assertIs(result.get("ok"), True, (name, result))

    def test_s016_audit_self_test_cases(self):
        # contract_audit.py --self-test cases as production tests: the audit
        # document's defs ride along, ping references def a from an anyOf.
        cases = [
            ({"a": {"type": "object", "properties": {"x": {"$ref": "#/$defs/a"}}}}, True),
            ({"a": {"type": "array", "items": {"$ref": "#/$defs/a"}}}, True),
            ({"a": {"$ref": "#/$defs/a"}}, False),
            ({"a": {"properties": []}}, False),
            ({"a": {"items": False}}, False),
            ({"a": {"additionalProperties": 123}}, False),
            ({"a": {"type": None}}, False),
            ({"a": {"required": None}}, False),
            ({"a": {"enum": [1, 1.0]}}, False),
            ({"a": {"enum": [1, True]}}, True),
            ({"a": {"$ref": "#/$defs/a/b"}}, False),
            ({"a": {"enum": [9007199254740992, 9007199254740993]}}, True),
            ({"a": {"enum": [{"x": 1}, {"x": 1.0}]}}, False),
            ({"a": {"enum": [{"x": 1}, {"x": True}]}}, True),
            ({"a": {"oneOf": [{"type": "object",
                               "properties": {"x": {"$ref": "#/$defs/b"}}},
                              {"$ref": "#/$defs/b"}]},
              "b": {"$ref": "#/$defs/a"}}, False),
            # Mixed consuming + non-consuming cycle, branch order swapped.
            ({"a": {"oneOf": [{"$ref": "#/$defs/b"},
                              {"type": "object",
                               "properties": {"x": {"$ref": "#/$defs/b"}}}]},
              "b": {"$ref": "#/$defs/a"}}, False),
            ({"a": {"required": [[1]]}}, False),
            ({"a": {"type": [{}]}}, False),
            ({"a": {"const": float("nan")}}, False),
            ({"a": {"enum": [[float("inf")]]}}, False),
            ({"a": {"minimum": 10 ** 400, "maximum": -(10 ** 400)}}, True),
        ]
        for defs, ok in cases:
            with self.subTest(defs=str(defs)[:80], ok=ok):
                self._assert_support({"$ref": "#/$defs/a"}, ok, defs)
        # Document-level shape cases from the audit self-tests.
        for doc in ({"$defs": []}, {"$defs": {"a": 5}}):
            with self.subTest(doc=str(doc)):
                self.assertEqual(self._project_doc(doc), self._PING_FAIL)

    def test_s016_unsupported_keywords_every_context(self):
        for kw in ("allOf", "contains", "dependentRequired", "propertyNames",
                   "unevaluatedProperties", "multipleOf", "uniqueItems", "format",
                   "default", "examples", "readOnly", "contentEncoding", "$schema",
                   "$id", "$defs", "$anchor", "bogusKeyword"):
            with self.subTest(context="PROJECTION", keyword=kw):
                self._assert_support({kw: []}, False)
        for kw, val in (("additionalProperties", False), ("items", {}),
                        ("prefixItems", [{}]), ("$ref", "#/$defs/failure"),
                        ("minLength", 1), ("maxLength", 2), ("pattern", "a"),
                        ("minimum", 1), ("maximum", 2), ("minItems", 1),
                        ("maxItems", 2), ("allOf", [{}])):
            with self.subTest(context="CONDITION", keyword=kw):
                self._assert_support({"if": {kw: val}, "then": {"required": ["a"]}}, False)
        for kw, val in (("type", "object"), ("const", 1), ("enum", [1]),
                        ("properties", {}), ("additionalProperties", False),
                        ("items", {}), ("prefixItems", [{}]), ("oneOf", [{}]),
                        ("$ref", "#/$defs/failure"), ("minLength", 1),
                        ("pattern", "a"), ("minimum", 1), ("allOf", [{}])):
            with self.subTest(context="BRANCH", keyword=kw):
                self._assert_support({"if": {"required": ["f"]}, "then": {kw: val}}, False)

    def test_s016_supported_keywords_every_context(self):
        # PROJECTION keywords are accepted (support) and enforced below.
        for schema in ({"type": "string"}, {"const": 1}, {"enum": [1]},
                       {"minLength": 1}, {"maxLength": 2}, {"pattern": "a"},
                       {"minimum": 1}, {"maximum": 2}, {"minProperties": 1},
                       {"maxProperties": 2}, {"required": ["a"]},
                       {"properties": {"a": {}}}, {"additionalProperties": False},
                       {"additionalProperties": {"type": "string"}},
                       {"minItems": 1}, {"maxItems": 2}, {"prefixItems": [{}]},
                       {"items": {}}, {"anyOf": [{}]}, {"oneOf": [{}]},
                       {"not": {}}, {"if": {}, "then": {}, "else": {}},
                       {"description": "d", "title": "t"}):
            with self.subTest(context="PROJECTION", schema=str(schema)):
                self._assert_support(schema, True)
        # CONDITION keywords.
        for cond in ({"properties": {"a": {"const": 1}}}, {"required": ["a"]},
                     {"const": {"a": 1}}, {"enum": [{"a": 1}]}, {"type": "object"},
                     {"not": {"required": ["a"]}}, {"anyOf": [{"required": ["a"]}]},
                     {"oneOf": [{"required": ["a"]}]},
                     {"if": {"required": ["a"]}, "then": {"required": ["b"]},
                      "else": {"required": ["c"]}},
                     {"minProperties": 1}, {"maxProperties": 2},
                     {"description": "d", "title": "t"}):
            with self.subTest(context="CONDITION", schema=str(cond)):
                self._assert_support({"if": cond, "then": {"required": ["a"]}}, True)
        # BRANCH keywords.
        for branch in ({"required": ["a"]}, {"minProperties": 1}, {"maxProperties": 2},
                       {"not": {"required": ["a"]}}, {"anyOf": [{"required": ["a"]}]},
                       {"if": {"required": ["a"]}, "then": {"required": ["b"]},
                        "else": {"required": ["c"]}},
                       {"description": "d", "title": "t"}):
            with self.subTest(context="BRANCH", schema=str(branch)):
                self._assert_support({"if": {"required": ["f"]}, "then": branch}, True)

    def test_s016_context_transitions(self):
        # properties values in CONDITION are CONDITION matchers.
        self._assert_support({"if": {"properties": {"k": {"minLength": 2}}},
                              "then": {"required": ["a"]}}, False)
        self._assert_support({"if": {"properties": {"k": {"const": "m"}}},
                              "then": {"required": ["a"]}}, True)
        # additionalProperties / items / prefixItems enter PROJECTION.
        self._assert_support({"additionalProperties": {"minLength": 2}}, True)
        self._assert_support({"items": {"minLength": 2}}, True)
        self._assert_support({"prefixItems": [{"minLength": 2}]}, True)
        # Union options inherit context: CONDITION anyOf option stays CONDITION,
        # BRANCH anyOf options stay BRANCH (oneOf and type rejected there).
        self._assert_support({"if": {"anyOf": [{"minLength": 1}]},
                              "then": {"required": ["a"]}}, False)
        self._assert_support({"if": {"required": ["f"]},
                              "then": {"anyOf": [{"type": "object"}]}}, False)
        self._assert_support({"if": {"required": ["f"]},
                              "then": {"anyOf": [{"oneOf": [{"required": ["a"]}]}]}}, False)
        self._assert_support({"if": {"oneOf": [{"required": ["a"]}]},
                              "then": {"required": ["b"]}}, True)
        # Paired branch-direct-rejected vs nested-condition-accepted.
        self._assert_support({"if": {"required": ["f"]}, "then": {"type": "object"}}, False)
        self._assert_support({"if": {"required": ["f"]},
                              "then": {"not": {"type": "string"}}}, True)
        self._assert_support({"if": {"required": ["f"]},
                              "then": {"properties": {"a": {}}}}, False)
        self._assert_support({"if": {"required": ["f"]},
                              "then": {"not": {"properties": {"a": {"const": 1}}}}}, True)
        # Branch anyOf accepted, branch oneOf rejected (also in else and rest).
        self._assert_support({"if": {"required": ["f"]},
                              "else": {"oneOf": [{"required": ["a"]}]}}, False)
        self._assert_support({"anyOf": [{}], "oneOf": [{}]}, False)
        self._assert_support({"then": {"required": ["a"]}}, False)
        self._assert_support({"else": {"required": ["a"]}}, False)
        self._assert_support({"if": {"required": ["f"]}}, True)
        # Annotations accepted, contents never traversed; property names are
        # not keywords.
        self._assert_x({"type": "string", "description": {"allOf": [1]},
                        "title": {"bogus": 1}}, "s", True)
        self._assert_x({"type": "object", "properties": {"allOf": {"type": "string"}}},
                       {"allOf": "x"}, True)
        self._assert_x({"type": "object", "properties": {"allOf": {"type": "string"}}},
                       {"allOf": 123}, False)

    def test_s016_value_shapes(self):
        bad = [
            {"type": "bogus"}, {"type": []}, {"type": ["string", "string"]},
            {"type": [123]}, {"type": 123}, {"required": "a"}, {"required": [1]},
            {"required": ["a", "a"]}, {"properties": []}, {"properties": {"a": 5}},
            {"items": 5}, {"additionalProperties": "x"}, {"prefixItems": []},
            {"prefixItems": {}}, {"prefixItems": [5]}, {"anyOf": []},
            {"oneOf": []}, {"anyOf": {}}, {"anyOf": [5]}, {"oneOf": [None]},
            {"if": 5, "then": {}}, {"if": {}, "then": []}, {"if": {}, "else": "x"},
            {"not": 5}, {"minimum": True}, {"minimum": float("nan")},
            {"maximum": float("inf")}, {"maximum": "5"},
            {"minLength": True}, {"minLength": -1}, {"minLength": 1.5},
            {"maxItems": -1}, {"minProperties": "1"}, {"pattern": "["},
            {"pattern": 5}, {"enum": []}, {"enum": "x"}, {"enum": [1, 1]},
            {"const": float("inf")}, {"$ref": "#/defs/a"},
            {"$ref": "#/$defs/missing"}, {"$ref": 5},
            {"$ref": "https://example.invalid/schema"},
        ]
        for schema in bad:
            with self.subTest(schema=str(schema)):
                self._assert_support(schema, False)
        for schema in ({"type": ["string", "null"]}, {"minimum": 10 ** 400},
                       {"pattern": "^a+$"}, {"enum": [1, True, "x", None]},
                       {"minLength": 0}, {"required": []}):
            with self.subTest(schema=str(schema)):
                self._assert_support(schema, True)

    def test_s016_ref_rules_and_cycles(self):
        defs = {"a": {"type": "string"}}
        self._assert_x({"$ref": "#/$defs/a"}, "s", True, defs)
        self._assert_x({"$ref": "#/$defs/a"}, 1, False, defs)
        self._assert_support({"$ref": "#/$defs/a", "type": "string"}, False, defs)
        self._assert_support({"$ref": "#/$defs/a", "required": ["x"]}, False, defs)
        self._assert_x({"$ref": "#/$defs/a", "description": "d", "title": "t"},
                       "s", True, defs)
        # Non-consuming cycles through if/not/then/anyOf/rest are rejected.
        self._assert_support({"$ref": "#/$defs/a"}, False,
                             {"a": {"if": {"$ref": "#/$defs/a"}, "then": {}}})
        self._assert_support({"$ref": "#/$defs/a"}, False,
                             {"a": {"not": {"$ref": "#/$defs/a"}}})
        self._assert_support({"$ref": "#/$defs/a"}, False,
                             {"a": {"anyOf": [{"$ref": "#/$defs/a"}]}})
        # Consuming cycles accepted and evaluate (properties and items forms).
        deep = {}
        cursor = deep
        for _ in range(50):
            cursor["x"] = {}
            cursor = cursor["x"]
        self._assert_x({"$ref": "#/$defs/a"}, deep, True,
                       {"a": {"type": "object",
                              "properties": {"x": {"$ref": "#/$defs/a"}}}})
        nested = []
        cursor = nested
        for _ in range(50):
            child = []
            cursor.append(child)
            cursor = child
        self._assert_x({"$ref": "#/$defs/a"}, nested, True,
                       {"a": {"type": "array", "items": {"$ref": "#/$defs/a"}}})
        # Deep response against a consuming cycle: envelope, never an escape.
        too_deep = {}
        cursor = too_deep
        for _ in range(3000):
            cursor["x"] = {}
            cursor = cursor["x"]
        self._assert_x({"$ref": "#/$defs/a"}, too_deep, False,
                       {"a": {"type": "object",
                              "properties": {"x": {"$ref": "#/$defs/a"}}}})

    def test_s016_unsupported_anywhere_refused(self):
        # Unselected union option, unselected branches, nested conditional,
        # referenced def, unreferenced def, union rest.
        self._assert_x({"anyOf": [{"type": "string"}, {"allOf": [{}]}]}, "s", False)
        self._assert_x({"if": {"required": ["f"]}, "then": {"required": ["a"]},
                        "else": {"allOf": [{}]}}, {"f": 1, "a": 1}, False)
        self._assert_x({"if": {"required": ["f"]}, "then": {"allOf": [{}]},
                        "else": {"required": ["a"]}}, {"a": 1}, False)
        self._assert_x({"if": {"required": ["f"]},
                        "then": {"if": {"required": ["g"]},
                                 "then": {"required": ["a"]},
                                 "else": {"allOf": [{}]}}},
                       {"f": 1, "g": 1, "a": 1}, False)
        self._assert_x({"$ref": "#/$defs/a"}, "s", False,
                       {"a": {"type": "string", "allOf": [{}]}})
        self._assert_x({"type": "string"}, "s", False,
                       {"unused": {"allOf": [{}]}})
        self._assert_x({"anyOf": [{"type": "string"}], "allOf": [{}]}, "s", False)

    def test_s016_union_rest(self):
        # Permitted rest (BRANCH matcher) accepted and enforced; projection
        # is the matched option's.
        schema = {"anyOf": [{"type": "object", "additionalProperties": False,
                             "properties": {"a": {"type": "integer"}}}],
                  "required": ["a"]}
        self._assert_x(schema, {"a": 1}, True)
        self._assert_x(schema, {}, False)
        schema = {"oneOf": [{"type": "object", "additionalProperties": False,
                             "properties": {"a": {"type": "integer"}}}],
                  "maxProperties": 1}
        self._assert_x(schema, {"a": 1}, True)
        self._assert_x(schema, {"a": 1, "b": 2}, False)
        # Projection-bearing rest refused as unsupported.
        for rest in ({"properties": {"a": {}}}, {"type": "object"},
                     {"additionalProperties": False}, {"items": {}},
                     {"oneOf": [{"required": ["a"]}]}, {"minLength": 1}):
            with self.subTest(rest=str(rest)):
                self._assert_support({"anyOf": [{}], **rest}, False)
        # Annotation rest is not rest at all.
        self._assert_x({"anyOf": [{"type": "string"}], "description": "d",
                        "title": "t"}, "s", True)
        # Root rest: metadata excluded, required accepted, properties refused.
        root = {"$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "synthetic", "title": "t", "description": "d",
                "oneOf": [{"$ref": "#/$defs/ping"}], "required": ["ok"]}
        self.assertEqual(self._project_doc(self._doc(self._PING_VALID, root=root)),
                         self._PING_RESP)
        root_bad = {**root, "properties": {"ok": {}}}
        self.assertEqual(self._project_doc(self._doc(self._PING_VALID, root=root_bad)),
                         self._PING_FAIL)

    def test_s016_projection_enforcement(self):
        cases = [
            ({"type": "string"}, "s", True), ({"type": "string"}, 1, False),
            ({"type": ["string", "null"]}, None, True),
            ({"type": ["string", "null"]}, 1, False),
            ({"type": "integer"}, 1, True), ({"type": "integer"}, True, False),
            ({"type": "integer"}, 1.0, False), ({"type": "number"}, 1.5, True),
            ({"type": "number"}, True, False), ({"type": "boolean"}, True, True),
            ({"type": "boolean"}, 1, False), ({"type": "null"}, None, True),
            ({"type": "null"}, False, False),
            ({"minLength": 2}, "ab", True), ({"minLength": 2}, "a", False),
            ({"maxLength": 2}, "ab", True), ({"maxLength": 2}, "abc", False),
            ({"pattern": "b"}, "b", True), ({"pattern": "b"}, "abc", False),
            ({"pattern": "^a+$"}, "aa", True), ({"pattern": "^a+$"}, "a\n", False),
            ({"minimum": 5}, 5, True), ({"minimum": 5}, 4, False),
            ({"maximum": 5}, 5, True), ({"maximum": 5}, 6, False),
            ({"minimum": 10 ** 400}, 10 ** 400, True),
            ({"minimum": 10 ** 400}, 10 ** 400 - 1, False),
            ({"maximum": -(10 ** 400)}, -(10 ** 400), True),
            ({"maximum": -(10 ** 400)}, -(10 ** 400) + 1, False),
            ({"type": "number"}, 10 ** 400, True),
            ({"type": "number"}, -(10 ** 400), True),
            ({"minItems": 1}, [1], True), ({"minItems": 1}, [], False),
            ({"maxItems": 1}, [1], True), ({"maxItems": 1}, [1, 2], False),
            ({"items": {"type": "string"}}, ["a"], True),
            ({"items": {"type": "string"}}, ["a", 1], False),
            ({"prefixItems": [{"type": "string"}], "items": {"type": "integer"}},
             ["a", 1], True),
            ({"prefixItems": [{"type": "string"}], "items": {"type": "integer"}},
             ["a", "b"], False),
            ({"prefixItems": [{"type": "string"}]}, [1], False),
            ({"required": ["a"]}, {"a": 1}, True), ({"required": ["a"]}, {}, False),
            ({"properties": {"a": {"type": "string"}}}, {"a": "s"}, True),
            ({"properties": {"a": {"type": "string"}}}, {"a": 1}, False),
            ({"additionalProperties": {"type": "string"}}, {"a": "s"}, True),
            ({"additionalProperties": {"type": "string"}}, {"a": 1}, False),
            ({"not": {"type": "string"}}, 1, True),
            ({"not": {"type": "string"}}, "s", False),
        ]
        for schema, value, ok in cases:
            with self.subTest(schema=str(schema), value=repr(value)[:40], ok=ok):
                self._assert_x(schema, value, ok)

    def test_s016_union_rest_memoization_no_id_reuse_skip(self):
        # Valid-rest union first must not let a later projection-bearing
        # rest skip support validation via id() reuse of temporaries.
        from pbz.engine import _check_document
        good = {"anyOf": [{"type": "string"}], "required": ["a"]}
        for bad in ({"anyOf": [{"type": "string"}],
                     "properties": {"a": {"type": "string"}}},
                    {"anyOf": [{}], "required": 123},
                    {"anyOf": [{}], "type": "string"}):
            with self.subTest(bad=repr(bad)[:60]):
                with self.assertRaises(ValueError):
                    _check_document({"$defs": {"a": good, "b": bad}})
                with self.assertRaises(ValueError):
                    _check_document({"$defs": {"b": bad, "a": good}})

    def test_s016_cardinality_counts_all_keys(self):
        # PROJECTION incl. properties + additionalProperties-schema combination.
        # additionalProperties is a schema (not False), so "junk" is allowed by
        # it and only maxProperties counting every key can refuse the pair.
        schema = {"type": "object", "properties": {"a": {}},
                  "additionalProperties": {"type": "integer"}, "maxProperties": 1}
        self._assert_x(schema, {"a": 1}, True)
        self._assert_x(schema, {"a": 1, "junk": 2}, False)
        schema = {"type": "object", "properties": {"a": {}},
                  "additionalProperties": {"type": "integer"}, "minProperties": 2}
        self._assert_x(schema, {"a": 1, "junk": 2}, True)
        self._assert_x(schema, {"a": 1}, False)
        # CONDITION cardinality sees undeclared keys.
        schema = {"if": {"properties": {"a": {}}, "minProperties": 2},
                  "then": {"required": ["b"]}, "else": {"required": ["c"]}}
        self._assert_x(schema, {"a": 1, "junk": 2, "c": 3}, False)
        self._assert_x(schema, {"a": 1, "junk": 2, "b": 3}, True)
        # One key: condition (minProperties 2) unmet, else branch wants "c".
        self._assert_x(schema, {"c": 3}, True)
        # Two keys count toward the condition even though "c" is undeclared:
        # condition met, then branch wants "b", so this refuses.
        self._assert_x(schema, {"a": 1, "c": 3}, False)
        # CONDITION maxProperties determines the branch, counting every
        # original key: "b" and "junk" are undeclared in the condition, so
        # three original keys exceed maxProperties 2 and the else branch
        # wants "c". Ignoring the condition maximum (or counting only the
        # declared "a") would select the then branch, whose "b" is present,
        # and incorrectly succeed.
        schema = {"if": {"properties": {"a": {}}, "maxProperties": 2},
                  "then": {"required": ["b"]}, "else": {"required": ["c"]}}
        self._assert_x(schema, {"a": 1, "b": 2, "junk": 3}, False)
        # Valid control at the maximum: two original keys ("b" undeclared)
        # meet the condition and the then branch's "b" is present.
        self._assert_x(schema, {"a": 1, "b": 2}, True)
        # BRANCH cardinality.
        schema = {"if": {"required": ["f"]}, "then": {"maxProperties": 2}}
        self._assert_x(schema, {"f": 1, "a": 1}, True)
        self._assert_x(schema, {"f": 1, "a": 1, "junk": 2}, False)
        # BRANCH minProperties, then and else: the branch minimum is the
        # only constraint that can refuse the below-minimum values (no
        # properties/required/type constraint is present), and undeclared
        # original keys count toward reaching the minimum at success.
        schema = {"if": {"required": ["f"]}, "then": {"minProperties": 3}}
        self._assert_x(schema, {"f": 1, "junk": 2}, False)
        self._assert_x(schema, {"f": 1, "junk": 2, "extra": 3}, True)
        schema = {"if": {"required": ["f"]}, "else": {"minProperties": 3}}
        self._assert_x(schema, {"junk": 1, "extra": 2}, False)
        self._assert_x(schema, {"junk": 1, "extra": 2, "more": 3}, True)

    def test_s016_conditional_and_union_enforcement(self):
        # Nested conditional selection.
        schema = {"if": {"properties": {"kind": {"not": {"const": "measure"}}}},
                  "then": {"not": {"required": ["message"]}}}
        self._assert_x(schema, {"kind": "column"}, True)
        self._assert_x(schema, {"kind": "column", "message": "m"}, False)
        self._assert_x(schema, {"kind": "measure", "message": "m"}, True)
        schema = {"if": {"properties": {"status": {"const": "ERROR"}}},
                  "then": {"required": ["class"]}, "else": {"maxProperties": 2}}
        self._assert_x(schema, {"status": "ERROR", "class": "OTHER"}, True)
        self._assert_x(schema, {"status": "ERROR"}, False)
        self._assert_x(schema, {"status": "PASS", "id": "a"}, True)
        self._assert_x(schema, {"status": "PASS", "id": "a", "class": "OTHER"}, False)
        # Nested if inside else (snapshotCompare shape).
        schema = {"if": {"properties": {"result": {"const": "ERROR"}}},
                  "then": {"required": ["class"]},
                  "else": {"if": {"properties": {"result": {"not": {"const": "DIFF"}}}},
                           "then": {"not": {"anyOf": [{"required": ["columns"]}]}}}}
        self._assert_x(schema, {"result": "SAME"}, True)
        self._assert_x(schema, {"result": "SAME", "columns": []}, False)
        self._assert_x(schema, {"result": "DIFF", "columns": []}, True)
        self._assert_x(schema, {"result": "ERROR"}, False)
        # Branch anyOf-of-required enforcement.
        schema = {"if": {"properties": {"status": {"const": "ERROR"}}},
                  "then": {"not": {"anyOf": [{"required": ["sign"]},
                                             {"required": ["groups"]}]}}}
        self._assert_x(schema, {"status": "ERROR", "class": "OTHER"}, True)
        self._assert_x(schema, {"status": "ERROR", "sign": "POS"}, False)
        self._assert_x(schema, {"status": "FAIL", "sign": "POS"}, True)
        # CONDITION matcher enforcement: const/enum/type/required/not/oneOf.
        schema = {"if": {"enum": [{"a": 1}]}, "then": {"required": ["b"]},
                  "else": {"required": ["c"]}}
        self._assert_x(schema, {"a": 1, "b": 2}, False)  # enum object no longer equal
        self._assert_x(schema, {"a": 1}, False)
        self._assert_x(schema, {"c": 1}, True)
        schema = {"if": {"oneOf": [{"required": ["a"]}, {"required": ["b"]}]},
                  "then": {"required": ["c"]}, "else": {"required": ["d"]}}
        self._assert_x(schema, {"a": 1, "c": 1}, True)
        self._assert_x(schema, {"a": 1, "b": 1, "d": 1}, True)
        self._assert_x(schema, {"a": 1, "b": 1, "c": 1}, False)
        # Union matching: zero/one/multiple oneOf; anyOf projection is first match.
        one = {"oneOf": [{"type": "object", "additionalProperties": False,
                          "required": ["a"], "properties": {"a": {"type": "integer"}}},
                         {"type": "object", "additionalProperties": False,
                          "required": ["b"], "properties": {"b": {"type": "integer"}}}]}
        self._assert_x(one, {"a": 1}, True)
        self._assert_x(one, {"b": 1}, True)
        self._assert_x(one, {}, False)
        self._assert_x(one, {"a": 1, "b": 1}, False)
        # Genuine multiple match in PROJECTION: 1 matches both overlapping
        # options, so oneOf refuses it even though each option matches on
        # its own (the closed-object {"a": 1, "b": 1} case above matches
        # neither option). 1.5 matches only the number option.
        overlapping = {"oneOf": [{"type": "integer"}, {"type": "number"}]}
        self._assert_x(overlapping, 1, False)
        self._assert_x(overlapping, 1.5, True)
        any_schema = {"anyOf": [{"type": "string"}, {"type": "integer"}]}
        self._assert_x(any_schema, "s", True)
        self._assert_x(any_schema, 1, True)
        self._assert_x(any_schema, 1.5, False)
        # oneOf exactness sees through $ref options (closed objects).
        defs = {"optReveal": {"type": "object", "additionalProperties": False,
                              "required": ["reveal"],
                              "properties": {"reveal": {"type": "string"}}},
                "optHmac": {"type": "object", "additionalProperties": False,
                            "required": ["hmac"],
                            "properties": {"hmac": {"type": "string"}}}}
        ref_one = {"oneOf": [{"$ref": "#/$defs/optReveal"}, {"$ref": "#/$defs/optHmac"}]}
        self._assert_x(ref_one, {"reveal": "x"}, True, defs)
        self._assert_x(ref_one, {"reveal": "x", "junk": 1}, False, defs)
        self._assert_x(ref_one, {"hmac": "x", "junk": 1}, False, defs)

    def test_s016_enum_const_equality(self):
        cases = [
            ({"enum": [1]}, 1, True), ({"enum": [1]}, 1.0, True),
            ({"enum": [1]}, True, False),
            ({"const": 1}, 1.0, True), ({"const": 1}, True, False),
            ({"const": {"x": 1}}, {"x": 1.0}, True),
            ({"const": {"x": 1}}, {"x": True}, False),
            ({"enum": [{"x": 1}]}, {"x": 1.0}, True),
            ({"enum": [{"x": 1}]}, {"x": True}, False),
            ({"enum": [9007199254740992]}, 9007199254740992, True),
            ({"enum": [9007199254740992]}, 9007199254740993, False),
            ({"const": [1, [2]]}, [1.0, [2.0]], True),
            ({"const": [1, [2]]}, [True, [2]], False),
        ]
        for schema, value, ok in cases:
            with self.subTest(schema=str(schema), value=repr(value), ok=ok):
                self._assert_x(schema, value, ok)

    def test_s016_real_contract_conditional_outcomes(self):
        counts = {"tables": 1, "columns": 1, "measures": 1, "relationships": 1}

        def health(errors, unprocessed=None):
            return {"ok": True, "verb": "health", "objects": counts,
                    "errors": errors, "unprocessed_tables": unprocessed or []}

        err = {"kind": "column", "table": "Sales", "name": "Amount", "class": "OTHER"}
        self.assertTrue(self.engine._project("health", health([err]))["ok"])
        self.assertEqual(self.engine._project(
            "health", health([{**err, "message": "boom"}])).get("class"),
            "ENGINE_UNAVAILABLE")
        self.assertTrue(self.engine._project(
            "health", health([{**err, "kind": "measure", "message": "boom"}]))["ok"])
        self.assertEqual(self.engine._project(
            "health", health([{**err, "kind": "measure", "message": "boom\n"}])).get("class"),
            "ENGINE_UNAVAILABLE")
        self.assertEqual(self.engine._project(
            "health", health([], ["Sales\n"])).get("class"), "ENGINE_UNAVAILABLE")

        def compiles(items):
            return {"ok": True, "verb": "compiles", "items": items}

        self.assertTrue(self.engine._project(
            "compiles", compiles([{"id": "a", "status": "PASS"}]))["ok"])
        self.assertEqual(self.engine._project(
            "compiles", compiles([{"id": "a", "status": "ERROR"}])).get("class"),
            "ENGINE_UNAVAILABLE")
        self.assertTrue(self.engine._project(
            "compiles", compiles([{"id": "a", "status": "ERROR", "class": "OTHER",
                                   "message": "boom"}]))["ok"])
        self.assertEqual(self.engine._project(
            "compiles", compiles([{"id": "a", "status": "PASS", "class": "OTHER"}])).get("class"),
            "ENGINE_UNAVAILABLE")

        def check(items):
            return {"ok": True, "verb": "check", "checks": items}

        self.assertTrue(self.engine._project(
            "check", check([{"id": "a", "status": "FAIL"}]))["ok"])
        self.assertEqual(self.engine._project(
            "check", check([{"id": "a", "status": "ERROR"}])).get("class"),
            "ENGINE_UNAVAILABLE")
        self.assertEqual(self.engine._project(
            "check", check([{"id": "a", "status": "ERROR", "class": "OTHER",
                             "sign": "POS"}])).get("class"), "ENGINE_UNAVAILABLE")
        self.assertEqual(self.engine._project(
            "check", check([{"id": "a", "status": "FAIL", "class": "OTHER"}])).get("class"),
            "ENGINE_UNAVAILABLE")
        self.assertTrue(self.engine._project(
            "check", check([{"id": "a", "status": "FAIL",
                             "groups": [{"Region": {"reveal": "public"}}]}]))["ok"])
        self.assertTrue(self.engine._project(
            "check", check([{"id": "a", "status": "FAIL",
                             "groups": [{"Region": {"blank": True}}]}]))["ok"])
        self.assertEqual(self.engine._project(
            "check", check([{"id": "a", "status": "FAIL",
                             "groups": [{"Region": {"reveal": "x", "junk": 1}}]}])).get("class"),
            "ENGINE_UNAVAILABLE")
        self.assertEqual(self.engine._project(
            "check", check([{"id": "a", "status": "FAIL",
                             "groups": [{"Region": {}}]}])).get("class"),
            "ENGINE_UNAVAILABLE")

        def compare(queries):
            return {"ok": True, "verb": "snapshot-compare", "name": "snap",
                    "project_id": "123e4567-e89b-12d3-a456-426614174000",
                    "snapshot_layout": "project-v1", "queries": queries}

        self.assertTrue(self.engine._project(
            "snapshot-compare", compare([{"id": "a", "result": "SAME"}]))["ok"])
        self.assertEqual(self.engine._project(
            "snapshot-compare", compare([{"id": "a", "result": "ERROR"}])).get("class"),
            "ENGINE_UNAVAILABLE")
        self.assertEqual(self.engine._project(
            "snapshot-compare", compare([{"id": "a", "result": "ERROR",
                                          "class": "OTHER",
                                          "columns": ["Sales[Amount]"]}])).get("class"),
            "ENGINE_UNAVAILABLE")
        self.assertTrue(self.engine._project(
            "snapshot-compare", compare([{"id": "a", "result": "DIFF",
                                          "columns": ["Sales[Amount]"]}]))["ok"])
        self.assertEqual(self.engine._project(
            "snapshot-compare", compare([{"id": "a", "result": "SAME",
                                          "columns": ["Sales[Amount]"]}])).get("class"),
            "ENGINE_UNAVAILABLE")

        # Pattern full-match on failure envelope fields (trailing newline).
        self.assertEqual(self.engine._project(
            "ping\n", {"ok": False, "verb": "ping\n", "class": "TIMEOUT"}),
            {"ok": False, "verb": "ping\n", "class": "ENGINE_UNAVAILABLE"})
        self.assertEqual(self.engine._project(
            "ping", {"ok": False, "verb": "ping", "class": "TIMEOUT",
                     "log_id": "e-12345678-1234\n"}), self._PING_FAIL)
        self.assertEqual(self.engine._project(
            "ping", {"ok": False, "verb": "ping", "class": "TIMEOUT",
                     "log_id": "e-12345678-1234"})["class"], "TIMEOUT")

    def test_s017_non_dict_request_shapes(self):
        import tempfile as _tempfile
        missing = Path(_tempfile.gettempdir()) / "pbz-engine-definitely-missing.exe"
        for request in ("x", 123, ["a"], [], "", 0, False):
            with self.subTest(request=repr(request)):
                # Request-shape validation precedes exe availability.
                with patch.object(self.engine, "ENGINE_EXE", missing):
                    self.assertEqual(self.engine.call("probe", request),
                                     {"ok": False, "verb": "probe", "class": "BAD_REQUEST"})
                with patch.object(self.engine.subprocess, "run",
                                  side_effect=AssertionError("engine ran")):
                    self.assertEqual(self.engine.call("probe", request),
                                     {"ok": False, "verb": "probe", "class": "BAD_REQUEST"})
        # None is treated as {}: missing exe wins, valid run sends {}.
        with patch.object(self.engine, "ENGINE_EXE", missing):
            self.assertEqual(self.engine.call("ping", None),
                             {"ok": False, "verb": "ping", "class": "ENGINE_UNAVAILABLE"})
        handle = _tempfile.NamedTemporaryFile(prefix="pbz-engine-", delete=False)
        handle.close()
        self.addCleanup(os.remove, handle.name)
        seen = {}

        def fake_run(args, input=None, **_kwargs):
            seen["input"] = input
            return subprocess.CompletedProcess(
                args, 0, stdout=b'{"ok": true, "verb": "ping", "version": "1"}')

        with patch.object(self.engine, "ENGINE_EXE", Path(handle.name)), \
                patch.object(self.engine.subprocess, "run", side_effect=fake_run):
            self.assertTrue(self.engine.call("ping", None)["ok"])
        self.assertEqual(json.loads(seen["input"].decode("utf-8")), {})

    def test_s017_probe_projection_shapes(self):
        request = {"table": "Sales", "columns": ["Amount"], "disclosure": "shape"}
        response = {"ok": True, "verb": "probe", "table": "Sales",
                    "columns": [{"column": "Amount", "type": "double"}]}
        self.assertTrue(self.engine._project("probe", response, request)["ok"])
        fail = {"ok": False, "verb": "probe", "class": "ENGINE_UNAVAILABLE"}
        for bad_request in ("x", 123, ["a"], [], "", 0, False, None):
            with self.subTest(request=repr(bad_request)):
                self.assertEqual(self.engine._project("probe", response, bad_request), fail)
        # Malformed successful probe responses return the envelope, never raise.
        for bad_response in ("x", ["x"], 123,
                             {"ok": True, "verb": "probe", "table": "Sales",
                              "columns": "nope"},
                             {"ok": True, "verb": "probe", "table": "Sales",
                              "columns": ["Amount"]},
                             {"ok": True, "verb": "probe", "table": "Sales",
                              "columns": [123]},
                             {"ok": True, "verb": "probe", "table": "Sales",
                              "columns": [None]},
                             {"ok": True, "verb": "probe", "table": 123, "columns": []}):
            with self.subTest(response=repr(bad_response)[:60]):
                self.assertEqual(self.engine._project("probe", bad_response, request), fail)

    def test_e063_python_verdict_matrix(self):
        import math
        from pbz import perf
        cases = [
            (math.inf, 100, 0, "NOISY"), (100, -50, 0, "NOISY"),
            (100, 200, -1, "NOISY"), (100, 200, math.nan, "NOISY"),
            (math.nan, 100, 0, "NOISY"), (100, math.nan, 0, "NOISY"),
            (100, math.inf, 0, "NOISY"), (100, 200, math.inf, "NOISY"),
            (-math.inf, 100, 0, "NOISY"), (0, 100, 0, "NOISY"),
            (-5, 100, 0, "NOISY"), (100, 0, 0, "FASTER"),
            (100, 100, 0, "SAME"), (100, 200, 0, "SLOWER"),
            (200, 100, 0, "FASTER"), (100, 110, 0, "SAME"),
            (100, 200, 150, "NOISY"),
        ]
        for old, new, spread, want in cases:
            with self.subTest(old=old, new=new, spread=spread):
                self.assertEqual(perf.verdict(old, new, spread), want)


class CanaryScanTests(unittest.TestCase):
    def test_r05_12_decodes_once_per_encoding(self):
        decodes = 0

        class CountingBytes(bytes):
            def decode(self, *args, **kwargs):
                nonlocal decodes
                decodes += 1
                return super().decode(*args, **kwargs)

        patterns = [re.compile(f"SyntheticMarker{i}") for i in range(8)]
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fixture.txt").touch()

            def scanned(data):
                return scan([tmp], excluded=[], patterns=patterns, read=lambda _path: data)

            out = scanned(CountingBytes(b"clean synthetic metadata"))
            self.assertEqual((out["ok"], out["files"], out["failures"]), (True, 1, []))
            self.assertFalse(scanned(b"SyntheticMarker7")["ok"])
            self.assertFalse(scanned("SyntheticMarker0".encode("utf-16-le"))["ok"])
        self.assertEqual(decodes, 2, "R05-12 decodes for one file and eight patterns")

    def test_clean_positive_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'clean.txt').write_text('safe metadata')
            result = scan([tmp], excluded=[])
            self.assertTrue(result['ok'])
            self.assertEqual(result['files'], 1)
            self.assertTrue(result['completed'])

    def test_fixture_prefix_sibling_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp, 'fixture')
            sibling = Path(tmp, 'fixture-output')
            fixture.mkdir()
            sibling.mkdir()
            for folder in (fixture, sibling):
                (folder / 'value.txt').write_text(CAN['canary-strings'][0])
            result = scan([tmp], excluded=[fixture])
            self.assertFalse(result['ok'])
            self.assertTrue(result['completed'])
            self.assertEqual(len(result['failures']), 1)
            self.assertIn('fixture-output', result['failures'][0]['path'])

    def test_read_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'blocked').touch()
            def denied(path):
                raise OSError('injected')
            result = scan([tmp], read=denied)
            self.assertFalse(result['ok'])
            self.assertFalse(result['completed'])
            self.assertEqual(result['files'], 0)
            self.assertEqual(result['failures'][0]['reason'], 'read error')

    def test_read_error_marks_scan_incomplete_with_partial_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'clean.txt').write_text('safe metadata')
            Path(tmp, 'blocked.txt').touch()
            def selective(path):
                if path.name == 'blocked.txt':
                    raise OSError('injected')
                return path.read_bytes()
            result = scan([tmp], excluded=[], read=selective)
            self.assertFalse(result['ok'])
            self.assertFalse(result['completed'])
            self.assertEqual(result['files'], 1)
            self.assertEqual(len(result['failures']), 1)
            self.assertEqual(result['failures'][0]['reason'], 'read error')

    def test_missing_root_and_enumeration_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = scan([Path(tmp, 'absent')])
            self.assertFalse(missing['ok'])
            self.assertFalse(missing['completed'])
            def broken(root, onerror):
                onerror(OSError(5, 'injected', str(root)))
                return []
            result = scan([tmp], walk=broken)
            self.assertFalse(result['ok'])
            self.assertFalse(result['completed'])
            def raised(root, onerror):
                raise OSError('enumeration failed')
            self.assertFalse(scan([tmp], walk=raised)['completed'])

    def test_filename_less_walk_error_uses_supplied_root(self):
        def broken(root, onerror):
            onerror(OSError('injected'))
            return []

        with tempfile.TemporaryDirectory() as tmp:
            result = scan([tmp], patterns=[], walk=broken)
        self.assertFalse(result['ok'])
        self.assertFalse(result['completed'])
        self.assertEqual(result['failures'], [
            {'path': str(Path(tmp).absolute()), 'reason': 'enumeration error'}])

    def test_derived_comma_grouping_and_boundaries(self):
        import canary_scan

        empty = {key: [] for key in CAN}
        for digits, grouped in [('1234', '1,234'), ('12345', '12,345'),
                                ('123456', '123,456'), ('1234567', '1,234,567'),
                                ('0123456789', '0,123,456,789')]:
            with patch.object(canary_scan, 'CAN', empty), patch.object(
                    canary_scan, 'DERIVED', [digits + '.5']):
                patterns = scan_patterns(False)
            for form in ('{}', '({})', '{}.', 'x{}', '{}x', '{}.56', '{},567',
                         '9{}', '{}9', '.{}', '9,{}'):
                with self.subTest(length=len(digits), form=form):
                    matched = any(p.search(form.format(grouped)) for p in patterns)
                    self.assertEqual(matched, form in ('{}', '({})', '{}.'))

    def test_derived_grouped_decimal_forms(self):
        import canary_scan

        empty = {key: [] for key in CAN}
        with patch.object(canary_scan, 'CAN', empty), patch.object(
                canary_scan, 'DERIVED', ['1234.56', '1234567.00']):
            patterns = scan_patterns(False)
        for text, expected in [('1,234.56', True), ('$1,234.56', True),
                               ('1,234,567.00', True), ('1,234,5678', False),
                               ('1,234.567', False), ('x1,234.56', False)]:
            with self.subTest(text=text):
                self.assertEqual(any(p.search(text) for p in patterns), expected)

    def test_derived_grouped_decimal_trailing_zeros(self):
        import canary_scan

        empty = {key: [] for key in CAN}
        for derived, cases in [
                ('1234.5', [('1,234.5', True), ('1,234.50', True), ('1,234.500', True),
                            ('1,234.51', False), ('1,234.05', False), ('1,234.5x', False)]),
                ('1234.0', [('1,234.0', True), ('1,234.00', True), ('1,234.000', True),
                            ('1,234.01', False), ('1,234.', True)]),
                ('1234.50', [('1,234.5', True), ('1,234.50', True), ('1,234.501', False)]),
                # an integer derived value also matches its grouped form with a zero fraction
                ('1234', [('1,234', True), ('1,234.0', True), ('1,234.00', True),
                          ('1,234.56', False), ('1,234.01', False)])]:
            with patch.object(canary_scan, 'CAN', empty), patch.object(
                    canary_scan, 'DERIVED', [derived]):
                patterns = scan_patterns(False)
            for text, expected in cases:
                with self.subTest(derived=derived, text=text):
                    self.assertEqual(any(p.search(text) for p in patterns), expected)

    def test_derived_grouped_after_comma_delimiter(self):
        import canary_scan

        empty = {key: [] for key in CAN}
        for derived, cases in [
                ('1234.5', [('Revenue,1,234.50', True), (',1,234.5', True), ('a,b,1,234.5,c', True),
                            ('9,1,234.50', False), ('Revenue,1,234.51', False)]),
                ('1234', [('Revenue,1,234', True), ('Revenue,1,234,x', True),
                          ('9,1,234', False), ('Revenue,1,234.5', False)])]:
            with patch.object(canary_scan, 'CAN', empty), patch.object(
                    canary_scan, 'DERIVED', [derived]):
                patterns = scan_patterns(False)
            for text, expected in cases:
                with self.subTest(derived=derived, text=text):
                    self.assertEqual(any(p.search(text) for p in patterns), expected)

    def test_excluded_root_is_not_traversed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            excluded = root / 'excluded'
            excluded.mkdir()
            (excluded / 'value.txt').write_text(CAN['canary-strings'][0])
            calls = []
            def recording(walk_root, onerror):
                calls.append(walk_root)
                onerror(OSError(5, 'injected', str(walk_root)))
                return []
            result = scan([excluded], excluded=[excluded], walk=recording)
            self.assertTrue(result['ok'], result['failures'])
            self.assertTrue(result['completed'])
            self.assertEqual(result['files'], 0)
            self.assertEqual(result['failures'], [])
            self.assertEqual(calls, [])
            sub = excluded / 'sub'
            sub.mkdir()
            sub_result = scan([sub], excluded=[excluded], walk=recording)
            self.assertTrue(sub_result['ok'], sub_result['failures'])
            self.assertTrue(sub_result['completed'])
            self.assertEqual(sub_result['files'], 0)
            self.assertEqual(sub_result['failures'], [])
            self.assertEqual(calls, [])

    def test_excluded_missing_root_and_mixed_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            absent = root / 'absent'
            result = scan([absent], excluded=[absent])
            self.assertTrue(result['ok'], result['failures'])
            self.assertTrue(result['completed'])
            self.assertEqual(result['files'], 0)
            self.assertEqual(result['failures'], [])
            excluded = root / 'excluded'
            excluded.mkdir()
            (excluded / 'value.txt').write_text(CAN['canary-strings'][0])
            flagged = root / 'flagged'
            flagged.mkdir()
            (flagged / 'value.txt').write_text(CAN['canary-strings'][0])
            mixed = scan([excluded, flagged], excluded=[excluded])
            self.assertFalse(mixed['ok'])
            self.assertTrue(mixed['completed'])
            self.assertEqual(mixed['files'], 1)
            self.assertEqual(len(mixed['failures']), 1)
            self.assertEqual(mixed['failures'][0]['reason'], 'canary')
            self.assertIn('flagged', mixed['failures'][0]['path'])

    def test_missing_root_symlink_dotdot_escape_is_not_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'excluded').mkdir()
            (root / 'outside' / 'sub').mkdir(parents=True)
            if os.name == 'nt':
                from _junction import make_junction
                make_junction(self, str(root / 'excluded' / 'link'),
                              str(root / 'outside' / 'sub'))
            else:
                os.symlink(root / 'outside' / 'sub',
                           root / 'excluded' / 'link')
            result = scan([root / 'excluded' / 'link' / '..' / 'absent'],
                          excluded=[root / 'excluded'])
            self.assertFalse(result['ok'])
            self.assertFalse(result['completed'])
            self.assertEqual(result['files'], 0)
            self.assertEqual(len(result['failures']), 1)
            self.assertEqual(result['failures'][0]['reason'], 'missing root')

    def test_missing_root_dangling_link_escape_is_not_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'excluded').mkdir()
            (root / 'outside').mkdir()
            if os.name == 'nt':
                from _junction import make_junction
                (root / 'outside' / 'missing').mkdir()
                make_junction(self, str(root / 'excluded' / 'link'),
                              str(root / 'outside' / 'missing'))
                os.rmdir(root / 'outside' / 'missing')
            else:
                os.symlink(root / 'outside' / 'missing',
                           root / 'excluded' / 'link')
            for supplied in (root / 'excluded' / 'link' / '..' / 'absent',
                             root / 'excluded' / 'link' / 'child'):
                with self.subTest(supplied=supplied.name):
                    result = scan([supplied], excluded=[root / 'excluded'])
                    self.assertFalse(result['ok'])
                    self.assertFalse(result['completed'])
                    self.assertEqual(result['files'], 0)
                    self.assertEqual(len(result['failures']), 1)
                    self.assertEqual(result['failures'][0]['reason'],
                                     'missing root')

    def test_missing_root_inverse_link_disagreement_is_not_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'excluded' / 'sub').mkdir(parents=True)
            (root / 'outside').mkdir()
            if os.name == 'nt':
                from _junction import make_junction
                make_junction(self, str(root / 'outside' / 'link2'),
                              str(root / 'excluded' / 'sub'))
            else:
                os.symlink(root / 'excluded' / 'sub',
                           root / 'outside' / 'link2')
            result = scan([root / 'outside' / 'link2' / '..' / 'absent'],
                          excluded=[root / 'excluded'])
            self.assertFalse(result['ok'])
            self.assertFalse(result['completed'])
            self.assertEqual(result['files'], 0)
            self.assertEqual(len(result['failures']), 1)
            self.assertEqual(result['failures'][0]['reason'], 'missing root')

    def test_excluded_and_root_paths_resolve_consistently(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'x').mkdir()
            fixture = root / 'fixture'
            fixture.mkdir()
            (fixture / 'value.txt').write_text(CAN['canary-strings'][0])
            (root / 'clean.txt').write_text('safe metadata')
            alias_root = scan([root / 'x' / '..'], excluded=[fixture])
            self.assertTrue(alias_root['ok'], alias_root['failures'])
            self.assertTrue(alias_root['completed'])
            self.assertEqual(alias_root['files'], 1)
            equivalent = scan([root, root / 'x' / '..'], excluded=[fixture])
            self.assertTrue(equivalent['ok'], equivalent['failures'])
            self.assertEqual(equivalent['files'], 1)
            alias_excluded = scan([root], excluded=[root / 'x' / '..' / 'fixture'])
            self.assertTrue(alias_excluded['ok'], alias_excluded['failures'])
            self.assertTrue(alias_excluded['completed'])
            self.assertEqual(alias_excluded['files'], 1)

    def test_missing_intermediate_root_never_scans_resolved_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / 'fixture'
            fixture.mkdir()
            (fixture / 'clean.txt').write_text('safe metadata')
            invalid = root / 'nope' / '..' / 'fixture'
            result = scan([invalid], excluded=[])
            if os.name == 'nt':
                self.assertTrue(result['ok'], result['failures'])
                self.assertTrue(result['completed'])
                self.assertEqual(result['files'], 1)
            else:
                self.assertFalse(result['ok'])
                self.assertFalse(result['completed'])
                self.assertEqual(result['files'], 0)
                self.assertEqual(len(result['failures']), 1)
                self.assertEqual(result['failures'][0]['reason'], 'missing root')
                self.assertEqual(result['failures'][0]['path'], str(invalid))
            for roots in ([fixture, invalid], [invalid, fixture]):
                mixed = scan(roots, excluded=[])
                if os.name == 'nt':
                    self.assertTrue(mixed['ok'], mixed['failures'])
                    self.assertTrue(mixed['completed'])
                    self.assertEqual(mixed['files'], 1)
                    self.assertEqual(mixed['failures'], [])
                else:
                    self.assertFalse(mixed['ok'])
                    self.assertFalse(mixed['completed'])
                    self.assertEqual(mixed['files'], 1)
                    self.assertEqual(len(mixed['failures']), 1)
                    self.assertEqual(mixed['failures'][0]['reason'], 'missing root')

    def test_resolution_failures_fail_closed(self):
        real_resolve = Path.resolve
        def guarded(self, strict=False):
            if self.name == 'resolve-marker':
                raise OSError('injected resolution failure')
            return real_resolve(self, strict)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'clean.txt').write_text('safe metadata')
            with patch.object(Path, 'resolve', guarded):
                excluded_result = scan([root], excluded=[root / 'resolve-marker'])
            self.assertFalse(excluded_result['ok'])
            self.assertFalse(excluded_result['completed'])
            self.assertEqual(excluded_result['files'], 0)
            self.assertEqual([f['reason'] for f in excluded_result['failures']],
                             ['resolution error'])
            with patch.object(Path, 'resolve', guarded):
                root_result = scan([root / 'resolve-marker', root], excluded=[])
            self.assertFalse(root_result['ok'])
            self.assertFalse(root_result['completed'])
            self.assertEqual(root_result['files'], 1)
            self.assertEqual([f['reason'] for f in root_result['failures']],
                             ['resolution error'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'clean.txt').write_text('safe metadata')
            (root / 'resolve-marker').write_text('safe metadata')
            read_paths = []
            def recording(path):
                read_paths.append(path.name)
                return path.read_bytes()
            with patch.object(Path, 'resolve', guarded):
                file_result = scan([root], excluded=[], read=recording)
            self.assertFalse(file_result['ok'])
            self.assertFalse(file_result['completed'])
            self.assertEqual(file_result['files'], 1)
            self.assertEqual(read_paths, ['clean.txt'])
            self.assertEqual([f['reason'] for f in file_result['failures']],
                             ['resolution error'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'clean.txt').write_text('safe metadata')
            marker_dir = root / 'resolve-marker'
            marker_dir.mkdir()
            (marker_dir / 'inner.txt').write_text('safe metadata')
            read_paths = []
            def recording_dir(path):
                read_paths.append(path.name)
                return path.read_bytes()
            with patch.object(Path, 'resolve', guarded):
                dir_result = scan([root], excluded=[], read=recording_dir)
            self.assertFalse(dir_result['ok'])
            self.assertFalse(dir_result['completed'])
            self.assertEqual(dir_result['files'], 1)
            self.assertEqual(read_paths, ['clean.txt'])
            self.assertEqual([f['reason'] for f in dir_result['failures']],
                             ['resolution error'])

    def test_alias_into_excluded_content_is_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / 'fixture'
            fixture.mkdir()
            (fixture / 'value.txt').write_text(CAN['canary-strings'][0])
            (root / 'clean.txt').write_text('safe metadata')
            if os.name == 'nt':
                from _junction import make_junction
                make_junction(self, str(root / 'alias'), str(fixture))
            else:
                os.symlink(fixture / 'value.txt', root / 'alias.txt')
            result = scan([root], excluded=[fixture])
            self.assertTrue(result['ok'], result['failures'])
            self.assertTrue(result['completed'])
            self.assertEqual(result['files'], 1)

    def test_excluded_root_outward_alias_is_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / 'fixture'
            (fixture / 'sub').mkdir(parents=True)
            outside = root / 'outside'
            outside.mkdir()
            (outside / 'value.txt').write_text('safe metadata')
            if os.name == 'nt':
                from _junction import make_junction
                make_junction(self, str(fixture / 'alias'), str(outside))
                make_junction(self, str(fixture / 'sub' / 'alias'),
                              str(outside))
            else:
                os.symlink(outside / 'value.txt', fixture / 'alias.txt')
                os.symlink(outside / 'value.txt',
                           fixture / 'sub' / 'alias.txt')
            read_paths = []
            def recording(path):
                read_paths.append(path.name)
                return path.read_bytes()
            for supplied in (fixture, fixture / 'sub'):
                result = scan([supplied], excluded=[fixture], read=recording)
                self.assertTrue(result['ok'], result['failures'])
                self.assertTrue(result['completed'])
                self.assertEqual(result['files'], 0)
            self.assertEqual(read_paths, [])

    def test_real_resolution_failure_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'clean.txt').write_text('safe metadata')
            missing_excluded = scan([root], excluded=[root / 'no-such-dir'])
            self.assertFalse(missing_excluded['ok'])
            self.assertFalse(missing_excluded['completed'])
            self.assertEqual(missing_excluded['files'], 0)
            self.assertEqual(
                [f['reason'] for f in missing_excluded['failures']],
                ['resolution error'])
            if os.name == 'nt':
                control = scan([root], excluded=[root / 'clean.txt'])
                self.assertTrue(control['ok'], control['failures'])
                self.assertEqual(control['files'], 0)
            else:
                os.symlink(root / 'loop-b', root / 'loop-a')
                os.symlink(root / 'loop-a', root / 'loop-b')
                loop_excluded = scan([root], excluded=[root / 'loop-a'])
                self.assertFalse(loop_excluded['ok'])
                self.assertFalse(loop_excluded['completed'])
                self.assertEqual(loop_excluded['files'], 0)
                self.assertEqual(
                    [f['reason'] for f in loop_excluded['failures']],
                    ['resolution error'])

    def test_hex_canary_matching_is_case_insensitive(self):
        from canary_scan import redact
        # Built from code points: fragment concatenation constant-folds into
        # the compiled bytecode, where the scanner would flag its own test.
        tokens = [''.join(map(chr, codes)) for codes in
                  ([55, 70, 51, 65, 50], [53, 66, 57, 68, 49],
                   [55, 70, 51, 97, 50], [53, 66, 57, 100, 49])]
        for token in tokens:
            with self.subTest(token=token):
                with tempfile.TemporaryDirectory() as tmp:
                    Path(tmp, 'value.txt').write_text('prefix ' + token + ' suffix')
                    result = scan([tmp], excluded=[])
                    self.assertFalse(result['ok'])
                    self.assertTrue(result['completed'])
                    self.assertEqual(result['failures'][0]['reason'], 'canary')
                self.assertEqual(redact('prefix ' + token + ' suffix'),
                                 'prefix <<REDACTED>> suffix')
        embedded = 'a' + tokens[0] + 'b'
        out_of_class = ''.join(map(chr, [55, 70, 51, 65, 53]))
        for token in (embedded, out_of_class):
            with self.subTest(token=token):
                with tempfile.TemporaryDirectory() as tmp:
                    Path(tmp, 'value.txt').write_text('prefix ' + token + ' suffix')
                    result = scan([tmp], excluded=[])
                    self.assertTrue(result['ok'])
                    self.assertTrue(result['completed'])
                self.assertEqual(redact('prefix ' + token + ' suffix'),
                                 'prefix ' + token + ' suffix')

    def test_canary_fails_shard_without_engine_and_aggregate(self):
        import copy
        import ci_equivalence
        import run_offline
        from ci_manifest import MANIFEST, allocate
        entries = json.loads(MANIFEST.read_text())
        groups = allocate(entries, 2)
        identity = {k: 'fixture' for k in ('python', 'os', 'image', 'dotnet', 'dependencies',
                                         'nuget', 'source', 'project', 'payload')}
        base = dict(sha='fixture', identity=identity, ok=True, scan=dict(completed=True, ok=True))
        def rows(entries):
            return [dict(e, exit_code=0, skip_reasons=[], error=None, failure_reason=None) for e in entries]
        reference = dict(copy.deepcopy(base), shard='serial', executed=rows(entries))
        shards = [dict(copy.deepcopy(base), shard=i, executed=rows(group)) for i, group in enumerate(groups)]
        planted_index = next(i for i, group in enumerate(groups) if all(e['id'] != 'engine-offline' for e in group))
        with tempfile.TemporaryDirectory() as tmp, patch.object(run_offline, 'identity', return_value=identity), patch.object(run_offline.subprocess, 'check_output', return_value='fixture'):
            output = Path(tmp, 'output')
            output.mkdir()
            def child(argv, **kwargs):
                (output / 'leak.txt').write_text(CAN['canary-strings'][0])
                return subprocess.CompletedProcess(argv, 0)
            report = run_offline.execute(groups[planted_index], shard=planted_index, output=output,
                                         run=child, scanner=lambda roots: scan([output]))
            self.assertFalse(report['ok'])
            self.assertTrue(report['scan']['completed'])
            shards[planted_index] = report
            evidence = Path(tmp, 'reports')
            evidence.mkdir()
            for i, data in enumerate([reference, *shards]):
                (evidence / f'{i}.json').write_text(json.dumps(data))
            with patch.object(sys, 'argv', ['ci_equivalence.py', str(evidence)]), self.assertRaisesRegex(ValueError, 'incomplete or failed scan'):
                ci_equivalence.main()


class EngineTransportTests(unittest.TestCase):
    """T04-3: engine() transport failures are recorded, structured failures.

    The transport is stubbed, so these cases need neither the engine binary
    nor Desktop. Each case restores RESULTS and OUTPUTS to their incoming
    lengths so the script phases sharing this process keep their own summary.
    """

    def setUp(self):
        self._results_len = len(RESULTS)
        self._outputs_len = len(OUTPUTS)

    def tearDown(self):
        del RESULTS[self._results_len:]
        del OUTPUTS[self._outputs_len:]

    def _stub_run(self, run):
        import types
        stub = types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired,
                                     CompletedProcess=subprocess.CompletedProcess)
        return patch.object(sys.modules[__name__], "subprocess", stub)

    def test_engine_timeout_records_partial_output(self):
        def run(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"),
                                            output=b"partial-out", stderr=b"partial-err")
        with self._stub_run(run):
            resp = engine("ping", None, "fake-timeout", raw=b"", timeout=7)
        self.assertIsNone(resp)
        self.assertEqual(OUTPUTS[self._outputs_len:],
                         [("fake-timeout", b"partial-out", b"partial-err")])
        new_results = RESULTS[self._results_len:]
        self.assertEqual(len(new_results), 1)
        self.assertEqual(new_results[0][0], "[fake-timeout] envelope: exit 0, no stderr, schema-valid")
        self.assertFalse(new_results[0][1])

    def test_engine_launch_failure_records_structured_failure(self):
        def run(argv, **kwargs):
            raise FileNotFoundError("no such executable")
        with self._stub_run(run):
            resp = engine("ping", None, "fake-launch", raw=b"", timeout=7)
        self.assertIsNone(resp)
        self.assertEqual(OUTPUTS[self._outputs_len:], [("fake-launch", b"", b"")])
        new_results = RESULTS[self._results_len:]
        self.assertEqual(len(new_results), 1)
        self.assertEqual(new_results[0][0], "[fake-launch] envelope: exit 0, no stderr, schema-valid")
        self.assertFalse(new_results[0][1])

    def test_ensure_desktop_bounds_connect_attempt_by_remaining_budget(self):
        import types
        clock = {"t": 1000.0}
        grants = []

        def fake_now():
            return clock["t"]

        def fake_sleep(seconds):
            clock["t"] += seconds

        stub_time = types.SimpleNamespace(time=fake_now, monotonic=fake_now, sleep=fake_sleep)

        def fake_engine(verb, req, label, raw=None, timeout=300):
            grants.append((timeout, clock["t"]))
            clock["t"] += 200
            return None

        env = Env()
        env.pd = Path(tempfile.mkdtemp())
        module = sys.modules[__name__]
        with patch.object(module, "time", stub_time), \
                patch.object(module, "engine", fake_engine), \
                patch.object(module, "find_fixture_instance", return_value=(4242, 9999)):
            ok = ensure_desktop(env)
        self.assertFalse(ok)
        self.assertEqual([grant for grant, _at in grants], [300, 97])
        for grant, at in grants:
            self.assertLessEqual(grant, 1300.0 - at)

    def test_publish_index_stops_without_response(self):
        sys.path.insert(0, str(S))
        from pbz import checks, index_store
        published = []
        env = Env()
        env.pd = Path(tempfile.mkdtemp())
        with patch.object(checks, "harden_index", lambda *a, **k: None), \
                patch.object(checks, "_rebuild_summary", lambda *a, **k: []), \
                patch.object(index_store, "publish", lambda *a, **k: published.append((a, k))):
            publish_index(env, None, "Canary")
        new_results = RESULTS[self._results_len:]
        self.assertEqual(len(new_results), 1)
        self.assertFalse(new_results[0][1])
        self.assertEqual(published, [])


class EngineExitStatusTests(unittest.TestCase):
    """S01-8: a nonzero engine exit status overrides any parsed envelope.

    The engine exits 0 whenever it emits (ok true or false) and 1 only when
    emission failed, so a schema-valid envelope beside a nonzero exit cannot
    come from a healthy engine. Both the plain subprocess.run path and the
    inheriting Popen path must collapse ok:true and ok:false envelopes at
    exit 3 to ENGINE_UNAVAILABLE, preserving payload_state on the inheriting
    path; exit 0 controls pass both envelope kinds through unchanged, and
    timeout / launch-failure classification is unchanged. Pure fakes: no
    engine binary, no Desktop.
    """

    OK = {"ok": True, "verb": "ping", "version": "1"}
    FAIL = {"ok": False, "verb": "ping", "class": "TIMEOUT"}
    UNAVAILABLE = {"ok": False, "verb": "ping", "class": "ENGINE_UNAVAILABLE"}

    def setUp(self):
        sys.path.insert(0, str(S))
        from pbz import engine as pbz_engine
        self.mod = pbz_engine

    def _plain(self, envelope, returncode):
        completed = subprocess.CompletedProcess(
            ["pbz-engine", "ping"], returncode,
            stdout=json.dumps(envelope).encode("utf-8"), stderr=b"")
        with patch.object(self.mod, "ENGINE_EXE", Path(__file__)), \
                patch.object(subprocess, "run", return_value=completed):
            return self.mod.call("ping", {})

    def _inheriting(self, envelope, returncode):
        from unittest import mock
        child = mock.Mock()
        child.returncode = returncode
        child.communicate.return_value = (
            json.dumps(envelope).encode("utf-8"), None)
        with patch.object(self.mod, "ENGINE_EXE", Path(__file__)), \
                patch.object(subprocess, "Popen", return_value=child):
            return self.mod.call("ping", {}, pass_fds=(1,))

    def test_plain_nonzero_exit_overrides_ok_true_envelope(self):
        self.assertEqual(self._plain(self.OK, 3), self.UNAVAILABLE)

    def test_plain_nonzero_exit_overrides_ok_false_envelope(self):
        # The engine's own class (TIMEOUT) is not trusted from a process
        # that then exited nonzero.
        self.assertEqual(self._plain(self.FAIL, 3), self.UNAVAILABLE)

    def test_inheriting_nonzero_exit_overrides_ok_true_and_keeps_payload_state(self):
        self.assertEqual(self._inheriting(self.OK, 3),
                         dict(self.UNAVAILABLE, payload_state="may_have_been_sent"))

    def test_inheriting_nonzero_exit_overrides_ok_false_and_keeps_payload_state(self):
        self.assertEqual(self._inheriting(self.FAIL, 3),
                         dict(self.UNAVAILABLE, payload_state="may_have_been_sent"))

    def test_plain_zero_exit_controls_pass_through(self):
        self.assertEqual(self._plain(self.OK, 0), self.OK)
        self.assertEqual(self._plain(self.FAIL, 0), self.FAIL)

    def test_inheriting_zero_exit_controls_pass_through(self):
        self.assertEqual(self._inheriting(self.OK, 0),
                         dict(self.OK, payload_state="may_have_been_sent"))
        self.assertEqual(self._inheriting(self.FAIL, 0),
                         dict(self.FAIL, payload_state="may_have_been_sent"))

    def test_plain_timeout_and_launch_failure_controls_unchanged(self):
        with patch.object(self.mod, "ENGINE_EXE", Path(__file__)), \
                patch.object(subprocess, "run",
                             side_effect=subprocess.TimeoutExpired(["pbz-engine"], 1)):
            self.assertEqual(self.mod.call("ping", {}),
                             {"ok": False, "verb": "ping", "class": "TIMEOUT"})
        with patch.object(self.mod, "ENGINE_EXE", Path(__file__)), \
                patch.object(subprocess, "run", side_effect=OSError("spawn failure")):
            self.assertEqual(self.mod.call("ping", {}), self.UNAVAILABLE)


class JobContainmentTests(unittest.TestCase):
    """S01-3: a job-bound engine child is created suspended, assigned to the
    job, and only then resumed, so no engine code runs before containment.

    Pure fakes: the pbz.engine module's subprocess.Popen, subprocess
    .STARTUPINFO, ctypes.WinDLL, ctypes.WinError and ctypes.get_last_error
    references are replaced per case (create=True for the Windows-only
    attributes POSIX lacks). The cases need neither the engine binary nor
    Windows. On the base the suspended flag, the resume call, and the
    assign-resume-communicate order are absent, so the cases that assert
    them fail. Split 2 also checks stream cleanup on containment failures.
    """

    HANDLE = 4660

    def setUp(self):
        sys.path.insert(0, str(S))
        from pbz import engine as pbz_engine
        self.mod = pbz_engine

    def _run(self, *, job=None, handles=(), options=None, assign_ret=1,
             resume_ret=0, kill_fails=False, stdin_close_fails=False,
             stdout_close_fails=False):
        from unittest import mock
        events = []
        child = mock.Mock()
        child.returncode = 0
        child._handle = self.HANDLE
        child.stdin = mock.Mock()
        child.stdout = mock.Mock()

        def close_stdin():
            events.append("stdin_close")
            if stdin_close_fails:
                raise OSError("stdin close failed")

        def close_stdout():
            events.append("stdout_close")
            if stdout_close_fails:
                raise OSError("stdout close failed")

        child.stdin.close.side_effect = close_stdin
        child.stdout.close.side_effect = close_stdout

        def communicate(payload=None, timeout=None):
            events.append("communicate")
            return b"canned", None

        def kill():
            events.append("kill")
            if kill_fails:
                raise OSError("kill failed")

        def wait(timeout=None):
            events.append("wait")
            if kill_fails:
                raise OSError("wait failed")
            return 0

        child.communicate.side_effect = communicate
        child.kill.side_effect = kill
        child.wait.side_effect = wait
        popen_calls = []

        def fake_popen(argv, **kwargs):
            events.append("spawn")
            popen_calls.append(kwargs)
            return child

        class FakeStartupInfo:
            def __init__(self):
                self.lpAttributeList = None

        kernel32 = mock.Mock()
        toggle = mock.Mock(return_value=1)
        toggle.side_effect = lambda h, mask, flags: events.append(
            ("toggle", h, flags)) or 1
        kernel32.SetHandleInformation = toggle
        assign = mock.Mock(return_value=assign_ret)
        assign.side_effect = lambda j, h: events.append("assign") or assign_ret
        kernel32.AssignProcessToJobObject = assign
        ntdll = mock.Mock()
        resume = mock.Mock(return_value=resume_ret)
        resume.side_effect = lambda h: events.append("resume") or resume_ret
        ntdll.NtResumeProcess = resume
        dlls = {"kernel32": kernel32, "ntdll": ntdll}

        def fake_windll(name, use_last_error=False):
            events.append(("windll", name))
            return dlls[name]

        winerror_calls = []

        def fake_winerror(err):
            winerror_calls.append(err)
            return OSError(err, "fake winerror")

        opts = {} if options is None else dict(options)
        with patch.object(subprocess, "Popen", fake_popen), \
                patch.object(subprocess, "STARTUPINFO", FakeStartupInfo, create=True), \
                patch.object(ctypes, "WinDLL", fake_windll, create=True), \
                patch.object(ctypes, "WinError", fake_winerror, create=True), \
                patch.object(ctypes, "get_last_error", lambda: 5, create=True):
            result = self.mod._run_inheriting(["exe"], b"payload", 5, opts,
                                              (), list(handles), job)
        return result, events, popen_calls, resume, winerror_calls

    def test_job_success_suspends_assigns_resumes_then_communicates(self):
        result, events, popen_calls, resume, _ = self._run(
            job=object(), options={"creationflags": 0x08000000})
        self.assertEqual(result, (b"canned", None, "may_have_been_sent"))
        self.assertEqual(popen_calls[0]["creationflags"], 0x08000004 | 0x08000000)
        self.assertLess(events.index("assign"), events.index("resume"))
        self.assertLess(events.index("resume"), events.index("communicate"))
        self.assertNotIn("stdout_close", events)
        self.assertEqual(resume.call_count, 1)
        arg = resume.call_args[0][0]
        self.assertIsInstance(arg, ctypes.c_void_p)
        self.assertEqual(arg.value, self.HANDLE)
        self.assertEqual(resume.argtypes, [ctypes.c_void_p])
        self.assertEqual(resume.restype, ctypes.c_long)

    def test_assignment_failure_never_resumes(self):
        result, events, _, resume, _ = self._run(job=object(), assign_ret=0)
        self.assertEqual(result, (None, "ENGINE_UNAVAILABLE", "not_sent"))
        self.assertEqual(resume.call_count, 0)
        self.assertNotIn("communicate", events)
        self.assertIn("kill", events)
        self.assertIn("stdout_close", events)
        self.assertLess(events.index("kill"), events.index("stdin_close"))
        self.assertLess(events.index("stdin_close"), events.index("stdout_close"))

    def test_resume_failure_terminates_without_communicating(self):
        result, events, _, resume, winerror_calls = self._run(
            job=object(), resume_ret=-1073741790)
        self.assertEqual(result, (None, "ENGINE_UNAVAILABLE", "not_sent"))
        self.assertNotIn("communicate", events)
        self.assertIn("kill", events)
        self.assertIn("stdin_close", events)
        self.assertIn("stdout_close", events)
        self.assertLess(events.index("kill"), events.index("stdin_close"))
        self.assertLess(events.index("stdin_close"), events.index("stdout_close"))
        self.assertEqual(winerror_calls, [])

    def test_stdin_close_failure_still_closes_stdout(self):
        result, events, _, _, _ = self._run(job=object(), assign_ret=0, stdin_close_fails=True)
        self.assertEqual(result, (None, "ENGINE_UNAVAILABLE", "not_sent"))
        self.assertIn("stdout_close", events)
        self.assertLess(events.index("stdin_close"), events.index("stdout_close"))

    def test_stdout_close_failure_preserves_classification(self):
        result, events, _, _, _ = self._run(job=object(), assign_ret=0, stdout_close_fails=True)
        self.assertEqual(result, (None, "ENGINE_UNAVAILABLE", "not_sent"))
        self.assertIn("stdout_close", events)

    def test_resume_failure_with_unconfirmed_cleanup_is_unconfirmed(self):
        result, events, _, _, _ = self._run(
            job=object(), resume_ret=-1073741790, kill_fails=True)
        self.assertEqual(result, (None, "ENGINE_UNAVAILABLE", "unconfirmed"))
        self.assertNotIn("communicate", events)

    def test_resume_positive_status_succeeds(self):
        result, events, _, resume, _ = self._run(job=object(), resume_ret=258)
        self.assertEqual(result, (b"canned", None, "may_have_been_sent"))
        self.assertEqual(resume.call_count, 1)

    def test_resume_non_int_status_is_not_a_failure(self):
        from unittest import mock
        result, events, _, resume, _ = self._run(
            job=object(), resume_ret=mock.Mock())
        self.assertEqual(result, (b"canned", None, "may_have_been_sent"))
        self.assertEqual(resume.call_count, 1)

    def test_no_job_and_no_handles_loads_no_dll(self):
        result, events, popen_calls, _, _ = self._run()
        self.assertEqual(result, (b"canned", None, "may_have_been_sent"))
        self.assertEqual([e for e in events if isinstance(e, tuple)], [])
        self.assertNotIn("creationflags", popen_calls[0])

    def test_handles_without_job_loads_kernel32_only(self):
        result, events, popen_calls, _, _ = self._run(handles=[111, 222])
        self.assertEqual(result, (b"canned", None, "may_have_been_sent"))
        self.assertEqual([e for e in events
                          if isinstance(e, tuple) and e[0] == "windll"],
                         [("windll", "kernel32")])
        self.assertNotIn("creationflags", popen_calls[0])
        startup = popen_calls[0]["startupinfo"]
        self.assertEqual(startup.lpAttributeList, {"handle_list": [111, 222]})
        self.assertLess(events.index(("toggle", 111, 1)), events.index("spawn"))
        self.assertLess(events.index("spawn"), events.index(("toggle", 111, 0)))
        self.assertLess(events.index(("toggle", 111, 0)),
                        events.index("communicate"))

    def test_job_and_handles_split_controls_and_new_assertions(self):
        result, events, popen_calls, resume, _ = self._run(
            job=object(), handles=[111], options={"creationflags": 0x08000000})
        self.assertEqual(result, (b"canned", None, "may_have_been_sent"))
        startup = popen_calls[0]["startupinfo"]
        self.assertEqual(startup.lpAttributeList, {"handle_list": [111]})
        self.assertLess(events.index(("toggle", 111, 1)), events.index("spawn"))
        self.assertLess(events.index("spawn"), events.index(("toggle", 111, 0)))
        self.assertLess(events.index(("toggle", 111, 0)), events.index("assign"))
        self.assertEqual(popen_calls[0]["creationflags"], 0x08000004 | 0x08000000)
        self.assertLess(events.index("assign"), events.index("resume"))
        self.assertLess(events.index("resume"), events.index("communicate"))


def _run_engine_phases(env: Env, tmp: Path, args, key_holder: dict) -> None:
    def cleanup() -> None:
        shutil.rmtree(tmp, ignore_errors=True)
        if not args.keep:
            shutil.rmtree(env.pd, ignore_errors=True)
        if env.pid and (args.close or env.opened_here):
            print("INFO closing fixture Desktop:", close_desktop(env.pid), flush=True)

    with _scan_before_cleanup(env, cleanup):
        test_fixture_sanity()
        test_norm_reference()
        test_offline(env, tmp)
        test_result_guard_battery()
        if not args.offline and ensure_desktop(env):
            test_perf_baseline_workloads(env)
            test_live(env, key_holder)
            test_live_index_binding(env, tmp)


class TraceCompletenessTests(unittest.TestCase):
    # PKG-T4-04 E11-5
    def run_source(self, name):
        source = (S / "engine" / f"{name}.cs").read_text(encoding="utf-8")
        return source.split("public static JsonObject Run(", 1)[1].split("\n    }", 1)[0]

    def test_perf_rejects_incomplete_capture(self):
        run = self.run_source("Perf")
        self.assertIn(".CollectComplete(", run, "consumer must collect with completeness")
        self.assertRegex(run, r"if\s*\(\s*\w*[Ii]ncomplete\s*\)\s*\{?\s*collected\s*=\s*false")

    def test_perf_operation_latch_wraps_run_loop(self):
        run = self.run_source("Perf")
        before_loop, loop, after = run.partition("for (int i = 0; i < runs; i++)")
        self.assertTrue(loop)
        self.assertIn("ResetOperationLatch()", before_loop)
        self.assertNotIn("ResetOperationLatch()", after)
        latch = re.search(r"if\s*\([^\n]*\.OperationIncomplete[^\n]*\)\s*\{([^}]+)\}",
                          after.split("return Finish(", 1)[0])
        self.assertIsNotNone(latch)
        self.assertIn("samples.Clear();", latch[1])
        self.assertIn("collected = false;", latch[1])

    def test_refresh_emits_incomplete_trace_without_objects(self):
        run = self.run_source("Refresh")
        self.assertIn(".CollectComplete(", run, "consumer must collect with completeness")
        fields = run.split('["status"] = "PASS"', 1)[1]
        self.assertRegex(fields, r'if\s*\(\s*\w*[Ii]ncomplete\s*\)\s*\{?\s*'
                         r'fields\["trace"\]\s*=\s*"INCOMPLETE";')
        self.assertRegex(fields, r'(?s)(?:else\s*\{|if\s*\(\s*!\w*[Ii]ncomplete\s*\)\s*\{?)'
                         r'[^}]*fields\["objects"\]\s*=')

    def test_refresh_trace_projection(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        with patch.object(sys, "path", [str(S), *sys.path]):
            from pbz import checks

        ws = SimpleNamespace(private="synthetic-private")
        project = SimpleNamespace(name="Synthetic")
        base = {"verb": "refresh", "project": "Synthetic", "status": "PASS"}
        for fields, expected in (
            ({"trace": "INCOMPLETE"}, {**base, "trace": "INCOMPLETE"}),
            ({"trace": "CAPTURED", "objects": [{"duration_band": "FAST"}]}, base),
            ({"objects": [{"duration_band": "FAST"}]}, base),
            ({}, base),
        ):
            with self.subTest(fields=fields), \
                 patch.object(checks.desktop, "require_port", return_value=1), \
                 patch.object(checks, "engine_call", return_value={"ok": True, "status": "PASS", **fields}):
                self.assertEqual(checks.refresh(ws, project, None), expected)


class ChecksInitializationPins(unittest.TestCase):
    @staticmethod
    def source():
        return (S / "engine" / "Checks.cs").read_text(encoding="utf-8")

    def test_additive_transfer_parity(self):
        # E02-7 measured-not-shipped: eight grouping columns plus one value.
        body = self.source().split("static void Additive(", 1)[1].split("public sealed class AdditiveAggregate", 1)[0]
        self.assertIn('new AdditiveAggregate(cols.Count)', body)
        self.assertIn(r'"SUMMARIZECOLUMNS(" + string.Join(", ", cols.Select(c => c.Ref)) + ", \"__pbz_v\", " + expr + ")"', body)
        self.assertNotIn("SELECTCOLUMNS", body)

    def test_group_key_prescan(self):
        source = self.source()
        run = source.split("public static JsonObject Run(", 1)[1].split("\n    }", 1)[0]
        order = [
            'bool needsGroups = !ctx.Strict && NeedsGroupKeys(checks);',
            'var allow = needsGroups ? PolicyFile.RevealColumns(ctx.RequirePrivateDir()) : new HashSet<string>();',
            'var vault = needsGroups ? Vault.Open(ctx.RequirePrivateDir()) : null!;',
            'string privateDir = ctx.RequirePrivateDir();', 'Conn.Open(ctx, port)',
            'foreach (var node in checks)', 'if (node is not JsonObject chk)', 'string id = J.Id(chk);',
            'RunOne(id, chk, conn, vault, reveal, allow, index, ctx)',
        ]
        for fragment in order:
            self.assertIn(fragment, run)
        positions = [run.index(fragment) for fragment in order]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(run.count("PolicyFile.RevealColumns("), 1)
        self.assertEqual(run.count("Vault.Open("), 1)
        prescan = source.split("static bool NeedsGroupKeys(", 1)[1].split("\n    }", 1)[0]
        self.assertIn('foreach (var node in checks)', prescan)
        self.assertIn('node is JsonObject check', prescan)
        self.assertIn('check["kind"] is JsonValue kind', prescan)
        self.assertIn('kind.TryGetValue<string>(out var name) && name == "equal"', prescan)
        self.assertIn('check["by"] is JsonNode by && by is not JsonArray { Count: 0 }', prescan)
        self.assertNotIn("J.", prescan)
        self.assertRegex(prescan, r"catch \(Exception\)\s*\{\s*//[^\n]*\n\s*return true;")
        self.assertEqual(source.count("GroupFactory(index, by, cols, reveal, allow, vault)"), 1)
        run_one = source.split("static JsonObject RunOne(", 1)[1].split("case \"additive\"", 1)[0]
        self.assertIn('string? kind = J.Str(chk, "kind");', run_one)
        self.assertIn('if (kind == null || !Kinds.Contains(kind))', run_one)
        self.assertIn('switch (kind)', run_one)
        self.assertEqual(run_one.count('case "equal":'), 1)
        self.assertIn('Equal(chk, where, res, conn, vault, reveal, allow, index, ctx);', run_one)
        # Negative pin: every vault/allow mention is in the known consumer chain.
        self.assertEqual(source.count("vault"), 11)
        self.assertEqual(source.count("allow"), 17)
        equal = source.split("static void Equal(", 1)[1].split("\n    }", 1)[0]
        self.assertIn('var by = J.StrList(chk, "by") ?? new List<string>();', equal)
        self.assertRegex(equal, r"(?s)if \(by.Count == 0\).*?return;.*?if \(!ctx.Strict\)\s*\{[^}]*GroupFactory\(")

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true", help="skip verbs that need Power BI Desktop")
    ap.add_argument("--close", action="store_true", help="close the fixture's Desktop window at the end")
    ap.add_argument("--keep", action="store_true", help="keep the temporary private_dir")
    args = ap.parse_args()

    # A scanner-suite failure must not hide the engine phases below: run
    # them regardless (when the engine exists) and fold the scanner result
    # into the final exit status.
    scanner_tests = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromNames(["ChecksInitializationPins", "TraceCompletenessTests", "CanaryScanTests", "ProjectionTests", "GroupedStreamingLauncherTests", "PerfPrivacyTests", "EngineTransportTests", "EngineExitStatusTests", "JobContainmentTests", "FinalizationTests", "IndexHmacAssertionTests"], module=sys.modules[__name__]))
    if not EXE.is_file():
        print("FAIL engine not built: run dotnet publish (see engine/README.md)")
        return 1 if not scanner_tests.wasSuccessful() else 2
    base = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "pbz"
    base.mkdir(parents=True, exist_ok=True)
    env = Env()
    env.pd = Path(tempfile.mkdtemp(prefix="test-engine-", dir=base))
    tmp = Path(tempfile.mkdtemp(prefix="pbz-tmdl-"))
    key_holder: dict = {}
    _run_engine_phases(env, tmp, args, key_holder)
    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed or not scanner_tests.wasSuccessful() else 0


if __name__ == "__main__":
    if "--launcher-tests" in sys.argv:
        unittest.main(argv=[sys.argv[0]], defaultTest="GroupedStreamingLauncherTests")
    if "--projection-tests" in sys.argv:
        unittest.main(argv=[sys.argv[0]], defaultTest="ProjectionTests")
    if "--scan-tests" in sys.argv:
        unittest.main(argv=[sys.argv[0]], defaultTest="CanaryScanTests")
    sys.exit(main())
