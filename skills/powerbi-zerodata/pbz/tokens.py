"""Reversible tokenization of sensitive literals in TMDL and PBIR text.

Tokens look like «Project Info[Owner]#4» (column-bound), «lit#3», «pii#1», «num#2» or
«payload:Table#1». The token map (DPAPI-protected, private store) records, per token, the exact
raw text it replaced in each context, so detokenize(tokenize(x)) == x byte for byte.
"""
from __future__ import annotations

import errno
import json
import os
import re
import tempfile
import stat
import time

from . import dpapi, lexers, pbir, tmdl
from .classify import PII_IN_TEXT, looks_like_long_digits, looks_like_phone
from .common import PbzError, _reparse_link, read_checked, sha

TOKEN_RE = re.compile(r"«[^«»\r\n]{1,300}»")
FULL_JSON_TOKEN_RE = re.compile(r'"(«[^«»"\r\n]{1,300}»)"')
BASE64_RE = re.compile(r"^[A-Za-z0-9+/=\s]{200,}$")
# Embedded files (images in themes, buttons, image URLs; base64 blobs inside longer strings) are opaque
# payloads: an image can show data, and its bytes are useless to read. A whole string that is a data: URI
# becomes one token; a base64 data: URI inside a longer string (HTML, a DAX SVG template) is cut out.
DATA_URI_RE = re.compile(r"(?i)^\s*data:(?:[a-z0-9.+-]+/[a-z0-9.+-]+)?(?:;[a-z0-9=.+_-]+)*,")  # not "Data: Q1"
# A token written back by a JSON tool that escapes non-ASCII (\u00ab ... \u00bb): still a token.
ESC_TOKEN_RE = re.compile(r"\\u00[aA][bB]((?:[^\"\\\r\n]|\\u[0-9a-fA-F]{4}){1,300}?#\d{1,7})\\u00[bB][bB]")
EMBEDDED_B64_URI_RE = re.compile(r"(?i)data:[a-z0-9.+/-]*(?:;[a-z0-9.+=_-]+)*;base64,[A-Za-z0-9+/=]{16,}")

COLUMN_VALUE_FUNCS = {"SELECTEDVALUE", "VALUES", "DISTINCT", "MAX", "MIN", "MAXA", "MINA", "FIRSTNONBLANK",
                      "LASTNONBLANK", "ALLSELECTED", "FILTERS"}
CMP_OPS = {"=", "==", "<>", "<", ">", "<=", ">="}
SUBSTRING_FUNCS = {"CONTAINSSTRING", "CONTAINSSTRINGEXACT", "SEARCH", "FIND", "TEXT.CONTAINS",
                   "TEXT.STARTSWITH", "TEXT.ENDSWITH", "STARTSWITH", "ENDSWITH"}
STRUCTURAL_KEYS = {"$schema", "Entity", "Property", "Name", "Source", "visualType", "name", "id", "queryRef",
                   "nativeQueryRef", "Hierarchy", "Level", "type", "pageBinding", "parent", "activeSectionIndex",
                   "objectName", "dataRole", "role", "fieldType", "howCreated", "layoutOptimization",
                   "displayOption", "version", "versionMetadata", "path", "url", "resourcePackages", "items",
                   "themeCollection", "baseTheme", "reportVersionAtImport", "pageOrder", "activePageName"}


# ---------------------------------------------------------------- token map

def _note_tighten_blocked() -> None:
    """Test seam. Unset PBZ_TIGHTEN_HOLD is a no-op.

    A loser that fails the non-blocking lock write records blocked-<pid> so a
    test can see the process is inside the lock spin, not still starting.
    """
    hold = os.environ.get("PBZ_TIGHTEN_HOLD")
    if not hold:
        return
    try:
        os.makedirs(hold, exist_ok=True)
        fd = os.open(
            os.path.join(hold, "blocked-" + str(os.getpid())),
            os.O_CREAT | os.O_WRONLY,
            0o600,
        )
        os.close(fd)
    except OSError:
        return


class WorkspaceLock:
    """Process-owned allocator lock; keep its inode so waiting writers share it.

    Lock order: project commit lock, then workspace allocator lock. Checks release
    their state lock before taking this lock, and never hold it across engine calls.
    """

    def __init__(self, private_dir: str):
        self.directory = private_dir
        self.fd = -1

    def __enter__(self):
        path = os.path.join(self.directory, "tokens.lock")
        if _reparse_link(self.directory) or _reparse_link(path):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
        os.makedirs(self.directory, exist_ok=True)
        self.fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            self._verify_identity(path)
            if os.fstat(self.fd).st_size == 0:
                try:
                    os.write(self.fd, b"\0")
                except OSError:
                    # A competing initializer may already hold the byte lock.
                    pass
            os.lseek(self.fd, 0, os.SEEK_SET)
            if os.name == "nt":
                import msvcrt
                deadline = time.monotonic() + 120
                while True:
                    try:
                        msvcrt.locking(self.fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                            raise
                        if time.monotonic() >= deadline:
                            raise PbzError("COMMIT_BUSY", "workspace allocator lock timed out") from None
                        _note_tighten_blocked()
                        time.sleep(0.02)
            else:
                import fcntl
                deadline = time.monotonic() + 120
                while True:
                    try:
                        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                            raise
                        if time.monotonic() >= deadline:
                            raise PbzError("COMMIT_BUSY", "workspace allocator lock timed out") from None
                        _note_tighten_blocked()
                        time.sleep(0.02)
            self._verify_identity(path)
            if os.fstat(self.fd).st_size == 0:
                os.lseek(self.fd, 0, os.SEEK_SET)
                os.write(self.fd, b"\0")
        except BaseException:
            os.close(self.fd)
            self.fd = -1
            raise
        return self

    def _verify_identity(self, path):
        opened = os.fstat(self.fd)
        try:
            live = os.stat(path)
        except FileNotFoundError:
            raise PbzError("UNSAFE_PATH", "lock path changed while opening") from None
        if (_reparse_link(path) or not stat.S_ISREG(opened.st_mode)
                or getattr(opened, "st_nlink", 1) > 1
                or (opened.st_dev, opened.st_ino) != (live.st_dev, live.st_ino)):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")

    def __exit__(self, *exc):
        # Closing releases the OS lock, including on process death. Never unlink.
        os.close(self.fd)
        self.fd = -1


def _flush_windows_directory(directory: str) -> None:
    import ctypes
    from ctypes import wintypes as wt

    try:
        kernel = ctypes.windll.kernel32
        create = kernel.CreateFileW
        create.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                           wt.DWORD, wt.DWORD, wt.HANDLE]
        create.restype = wt.HANDLE
        flush = kernel.FlushFileBuffers
        flush.argtypes = [wt.HANDLE]
        flush.restype = wt.BOOL
        close = kernel.CloseHandle
        close.argtypes = [wt.HANDLE]
        close.restype = wt.BOOL
        # GENERIC_WRITE, share read/write/delete, OPEN_EXISTING, BACKUP_SEMANTICS.
        handle = create(directory, 0x40000000, 7, None, 3, 0x02000000, None)
        if handle in (None, ctypes.c_void_p(-1).value):
            raise OSError("directory open failed")
        try:
            if not flush(handle):
                raise OSError("directory flush failed")
        finally:
            close(handle)
    except (OSError, AttributeError):
        raise PbzError("REFUSED", "token map directory durability could not be established") from None


def _safe_label(label: str) -> str:
    cleaned = re.sub(r'[«»"\\\x00-\x1f\x7f]', "_", label)
    # Reserve space for # and seven counter digits in the 300-character interior.
    if len(cleaned) > 292:
        return cleaned[:283] + "~" + sha(label)[:8]
    return cleaned


class TokenMap:
    def __init__(self, private_dir: str):
        self.path = os.path.join(private_dir, "tokens.bin")
        raw = dpapi.read_protected(self.path)
        if raw is None:
            self.data = {"version": 1, "next": {}, "tokens": {}, "keys": {}}
        else:
            try:
                self.data = json.loads(raw.decode("utf-8"))
                self._validate()
            except (ValueError, RecursionError):
                raise PbzError("REFUSED", "token map could not be read") from None
        self._hmac_indexes = {}
        self.dirty = False
        self.marker_path = os.path.join(private_dir, "tokens.durable")
        self._unconfirmed = False
        if os.path.exists(self.path):
            digest = sha(read_checked(self.path, root=private_dir)).encode("ascii")
            self._unconfirmed = (not os.path.exists(self.marker_path) or
                                 read_checked(self.marker_path, root=private_dir) != digest)

    def _validate(self) -> None:
        data = self.data
        if (not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1
                or not all(isinstance(data.get(field), dict) for field in ("next", "tokens", "keys"))):
            raise ValueError()
        counters = data["next"]
        if (any(type(value) is not int or value < 0 for value in counters.values())
                or any(not isinstance(value, str) for value in data["keys"].values())):
            raise ValueError()
        for token, record in data["tokens"].items():
            if (not isinstance(record, dict)
                    or not all(isinstance(record.get(field), str) for field in ("label", "kind"))):
                raise ValueError()
            raws = record.get("raws", {})
            if not isinstance(raws, dict) or not all(isinstance(value, str) for value in raws.values()):
                raise ValueError()
            # Use the label in the token key, since that is what _new can overwrite.
            match = re.fullmatch(r"«(.*)#([1-9][0-9]*)»", token, re.DOTALL)
            if match and counters.get(match[1], 0) < int(match[2]):
                raise ValueError()

    def save(self) -> None:
        if not (self.dirty or self._unconfirmed):
            return
        directory = os.path.dirname(os.path.abspath(self.path)) or "."
        if _reparse_link(directory) or _reparse_link(self.path):
            raise PbzError("UNSAFE_PATH", "refusing to write through a link")
        os.makedirs(directory, exist_ok=True)
        payload = dpapi.protect(json.dumps(self.data, ensure_ascii=False).encode("utf-8"))
        fd, tmp = tempfile.mkstemp(prefix=".tokens-", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            self._unconfirmed = True
            os.replace(tmp, self.path)
            tmp = ""
            if os.name != "nt":
                dir_fd = os.open(directory, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            else:
                _flush_windows_directory(directory)
            if _reparse_link(self.marker_path):
                raise PbzError("UNSAFE_PATH", "refusing to write through a link")
            fd, tmp = tempfile.mkstemp(prefix=".tokens-", suffix=".tmp", dir=directory)
            with os.fdopen(fd, "wb") as handle:
                handle.write(sha(payload).encode("ascii"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.marker_path)
            tmp = ""
        finally:
            if tmp:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        self.dirty = False
        self._unconfirmed = False

    def _new(self, label: str, key: str, rec: dict) -> str:
        existing = self.data["keys"].get(key)
        if existing:
            return existing
        safe = _safe_label(label)
        n = self.data["next"].get(safe, 0) + 1
        self.data["next"][safe] = n
        tok = f"«{safe}#{n}»"
        rec["label"] = label
        self.data["tokens"][tok] = rec
        indexes = self.__dict__.get("_hmac_indexes")
        if indexes is not None:
            indexes.clear()
        self.data["keys"][key] = tok
        self.dirty = True
        return tok

    @staticmethod
    def lit_key(label: str, value, vtype: str, raw: str) -> str:
        # Include the raw spelling so equal values can restore distinct source text.
        return f"lit\0{label}\0{vtype}\0{json.dumps(value, ensure_ascii=False)}\0{raw}"

    def lit(self, label: str, value, vtype: str, ctx: str, raw: str) -> str:
        key = self.lit_key(label, value, vtype, raw)
        keys = self.data["keys"]
        if key not in keys:
            legacy = keys.get(key.removesuffix(f"\0{raw}"))
            record = self.data["tokens"].get(legacy)
            if record is not None and all(spelling == raw for spelling in record.get("raws", {}).values()):
                keys[key] = legacy
                self.dirty = True
        tok = self._new(label, key, {"kind": "lit", "value": value, "vtype": vtype, "raws": {}})
        raws = self.data["tokens"][tok].setdefault("raws", {})
        if ctx not in raws:
            raws[ctx] = raw
            self.dirty = True
        return tok

    def raw(self, label: str, raw: str, ctx: str, value: str | None = None) -> str:
        key = f"raw\0{label}\0{sha(raw)}\0{ctx}"
        tok = self._new(label, key, {"kind": "raw", "value": value if value is not None else raw, "raws": {}})
        raws = self.data["tokens"][tok].setdefault("raws", {})
        if ctx not in raws:
            raws[ctx] = raw
            self.dirty = True
        return tok

    def get(self, tok: str) -> dict | None:
        return self.data["tokens"].get(tok)

    def known(self) -> set[str]:
        return set(self.data["tokens"])

    def find_by_hmac(self, key: bytes, label: str, digest: str) -> str | None:
        """Find the first matching literal. Existing lookup fields are immutable after indexing."""
        cache_key = (label, sha(key))
        indexes = self.__dict__.setdefault("_hmac_indexes", {})
        state = indexes.get(cache_key)
        if state is None:
            state = ({}, enumerate(self.data["tokens"].items()), None)
            indexes[cache_key] = state
        matches, records, failed = state
        # The scan pauses on failure, so all indexed hits precede that record.
        if digest in matches:
            return matches[digest][1]
        if failed is not None:
            pos, tok, rec = failed
            if rec.get("label") == label and rec.get("kind") == "lit":
                actual = dpapi.hmac_hex(key, rec.get("value"))
                indexes[cache_key] = (matches, records, None)
                matches.setdefault(actual, (pos, tok))
                if actual == digest:
                    return tok
            else:
                indexes[cache_key] = (matches, records, None)
        for pos, (tok, rec) in records:
            try:
                if rec.get("label") != label or rec.get("kind") != "lit":
                    continue
                actual = dpapi.hmac_hex(key, rec.get("value"))
            except BaseException:
                indexes[cache_key] = (matches, records, (pos, tok, rec))
                raise
            matches.setdefault(actual, (pos, tok))
            if actual == digest:
                return tok
        return None

    def opaque(self, label: str, digest: str) -> str:
        """Token for a group key known only by HMAC (from engine output)."""
        return self._new(label + "@g", f"hmac\0{label}\0{digest}", {"kind": "hmac", "hmac": digest, "column": label, "raws": {}})


def data_uri_label(uri: str) -> str:
    return "payload:image" if uri.strip()[5:11].lower() == "image/" else "payload:data"


def _overlaps(s: int, e: int, spans: list[tuple[int, int, str]]) -> bool:
    return any(s < ue and e > us for us, ue, _r in spans)


def apply_edits(text: str, edits: list[tuple[int, int, str]]) -> str:
    out, pos = [], 0
    for s, e, rep in sorted(edits, key=lambda x: x[0]):
        if s < pos:
            continue  # overlapping edit: keep the first
        out.append(text[pos:s])
        out.append(rep)
        pos = e
    out.append(text[pos:])
    return "".join(out)


# ---------------------------------------------------------------- DAX / M binding

def _match_close(sig, i, open_="(", close=")"):
    depth = 0
    for j in range(i, len(sig)):
        if sig[j].kind == "op" and sig[j].text == open_:
            depth += 1
        elif sig[j].kind == "op" and sig[j].text == close:
            depth -= 1
            if depth == 0:
                return j
    return len(sig) - 1


def _match_open(sig, j, open_="(", close=")"):
    depth = 0
    for i in range(j, -1, -1):
        if sig[i].kind == "op" and sig[i].text == close:
            depth += 1
        elif sig[i].kind == "op" and sig[i].text == open_:
            depth -= 1
            if depth == 0:
                return i
    return 0


def _split_args(sig, open_idx, close_idx):
    """Top-level argument index ranges inside a call's parentheses."""
    args, depth, start = [], 0, open_idx + 1
    for k in range(open_idx + 1, close_idx):
        t = sig[k]
        if t.kind == "op" and t.text in ("(", "{", "["):
            depth += 1
        elif t.kind == "op" and t.text in (")", "}", "]"):
            depth -= 1
        elif t.kind == "op" and t.text == "," and depth == 0:
            args.append((start, k))
            start = k + 1
    args.append((start, close_idx))
    return [(a, b) for a, b in args if a < b]


def _split_args_keep(sig, open_idx, close_idx):
    """Top-level argument index ranges inside a call's parentheses, keeping empty arguments."""
    args, depth, start = [], 0, open_idx + 1
    for k in range(open_idx + 1, close_idx):
        t = sig[k]
        if t.kind == "op" and t.text in ("(", "{", "["):
            depth += 1
        elif t.kind == "op" and t.text in (")", "}", "]"):
            depth -= 1
        elif t.kind == "op" and t.text == "," and depth == 0:
            args.append((start, k))
            start = k + 1
    args.append((start, close_idx))
    return args


def _match_span(sig, i, open_text, close_text):
    depth = 0
    for j in range(i, len(sig)):
        t = sig[j]
        if t.kind == "op" and t.text == open_text:
            depth += 1
        elif t.kind == "op" and t.text == close_text:
            depth -= 1
            if depth == 0:
                return j
    return None


def _balanced(sig, a, b):
    stack = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    for k in range(a, b):
        t = sig[k]
        if t.kind != "op":
            continue
        if t.text in pairs:
            stack.append(pairs[t.text])
        elif t.text in "})]":
            if not stack or stack.pop() != t.text:
                return False
    return not stack


def _split_commas(sig, a, b):
    depths = {"{": 0, "(": 0, "[": 0}
    opens = {"}": "{", ")": "(", "]": "["}
    parts, start = [], a
    for k in range(a, b):
        t = sig[k]
        if t.kind != "op":
            continue
        if t.text in depths:
            depths[t.text] += 1
        elif t.text in opens:
            depths[opens[t.text]] -= 1
        elif t.text == "," and not any(depths.values()):
            parts.append((start, k))
            start = k + 1
    parts.append((start, b))
    return parts


def _extract_header(sig, a, b):
    if not _balanced(sig, a, b) or a == b:
        return None
    if sig[a].text == "{" and _match_span(sig, a, "{", "}") == b - 1:
        if a + 1 == b - 1:
            return [], []
        indices = []
        for start, end in _split_commas(sig, a + 1, b - 1):
            if start == end:
                return None
            if end - start != 1 or sig[start].kind != "str":
                return None
            indices.append(start)
        return [sig[k].value for k in indices], indices
    if b - a >= 4 and all(sig[a + k].kind == "ident" and sig[a + k].text == name
                          for k, name in enumerate(("type", "table"))) \
            and sig[a + 2].kind == "op" and sig[a + 2].text == "[" \
            and _match_span(sig, a + 2, "[", "]") == b - 1:
        if a + 3 == b - 1:
            return [], []
        names = []
        for start, end in _split_commas(sig, a + 3, b - 1):
            if start == end:
                return None
            name = sig[start]
            if end - start < 2 or name.kind not in ("ident", "qident", "bracket") \
                    or sig[start + 1].kind != "op" or sig[start + 1].text != "=":
                return None
            names.append(name.value.split("=")[0].strip() if name.kind == "bracket" else name.value)
        return names, []
    return None


_M_ROW_CONSTRUCTORS = ("TABLE.FROMROWS", "TABLE.FROMCOLUMNS", "TABLE.FROMRECORDS", "TABLE.FROMLIST")


def bind_literals(sig: list, lang: str, cur_table: str | None, model) -> tuple[dict, list[tuple[int, int]]]:
    """Return literal bindings and inclusive sig ranges to withhold as one opaque payload token each."""
    binding: dict[int, object] = {}
    opaque_spans: list[tuple[int, int]] = []
    colref: dict[int, tuple] = {}   # index of the token that *ends* a column ref -> (table, col)
    start_of: dict[int, int] = {}   # end index -> start index of that ref
    tables = model.tables if model else {}

    def is_col(table, col):
        return bool(model and model.column(table, col))

    for i, t in enumerate(sig):
        if t.kind != "bracket":
            continue
        prev = sig[i - 1] if i > 0 else None
        if prev is not None and prev.end == t.start and prev.kind in ("table", "ident") and lang == "dax":
            colref[i] = (prev.value, t.value)
            start_of[i] = i - 1
        elif cur_table and is_col(cur_table, t.value):
            colref[i] = (cur_table, t.value)
            start_of[i] = i
        elif lang == "m" and cur_table:
            colref[i] = (cur_table, t.value)
            start_of[i] = i

    var_col: dict[str, tuple] = {}

    def operand_col(j):
        """Column constrained by the operand ending at index j."""
        if j < 0:
            return None
        if j in colref:
            return colref[j]
        t = sig[j]
        if t.kind == "op" and t.text == ")":
            o = _match_open(sig, j)
            if o > 0 and sig[o - 1].kind == "ident" and sig[o - 1].text.upper() in COLUMN_VALUE_FUNCS:
                for k in range(o + 1, j):
                    if k in colref:
                        return colref[k]
            return None
        if t.kind == "ident" and t.text in var_col:
            return var_col[t.text]
        return None

    def bind(k, col):
        if col and k not in binding:
            binding[k] = col

    lits = {i for i, t in enumerate(sig) if t.kind in ("str", "num")}

    def lits_in(a, b):
        return {k for k in range(a, b) if k in lits}

    def constructor_head(m):
        t = sig[m]
        if t.kind == "ident" and t.text.upper() in ("DATATABLE", *_M_ROW_CONSTRUCTORS):
            return m + 1 < len(sig) and sig[m + 1].text == "("
        return t.text == "#" and m + 2 < len(sig) and sig[m + 1].text == "table" and sig[m + 2].text == "("

    def list_span(a, b):
        return a < b and sig[a].text == "{" and _match_span(sig, a, "{", "}") == b - 1

    def assign(local, indices, name):
        for k in indices:
            local[k] = (cur_table, name, "row")

    def _validate_rows(sig, cand_a, cand_b, names, local):
        for a, b in _split_commas(sig, cand_a + 1, cand_b - 1):
            if not lits_in(a, b):
                continue
            if not list_span(a, b):
                return False
            for pos, (ca, cb) in enumerate(_split_commas(sig, a + 1, b - 1)):
                cell = lits_in(ca, cb)
                if cell:
                    if pos >= len(names):
                        return False
                    assign(local, cell, names[pos])
        return True

    def _validate_columns(sig, cand_a, cand_b, names, local):
        for pos, (a, b) in enumerate(_split_commas(sig, cand_a + 1, cand_b - 1)):
            column = lits_in(a, b)
            if column:
                if pos >= len(names) or not list_span(a, b):
                    return False
                assign(local, column, names[pos])
        return True

    def _validate_records(sig, cand_a, cand_b, names, local):
        for a, b in _split_commas(sig, cand_a + 1, cand_b - 1):
            if not lits_in(a, b):
                continue
            if sig[a].text != "[" or _match_span(sig, a, "[", "]") != b - 1:
                return False
            for fa, fb in _split_commas(sig, a + 1, b - 1):
                if fb - fa < 2 or sig[fa].kind not in ("ident", "qident") \
                        or sig[fa + 1].kind != "op" or sig[fa + 1].text != "=":
                    return False
                assign(local, lits_in(fa + 2, fb), sig[fa].value)
        return True

    def _validate_list(sig, cand_a, cand_b, names, local):
        assign(local, lits_in(cand_a + 1, cand_b - 1), names[0])
        return True

    def process_candidate(a, b, header, validate):
        indices = lits_in(a, b)
        if not indices:
            if header is not None:
                for k in header[1]:
                    binding[k] = "skip"
            return
        local = {}
        if header is None or cur_table is None or not list_span(a, b) \
                or not _balanced(sig, a, b) \
                or any(constructor_head(k) for k in range(a + 1, b)) \
                or not validate(sig, a, b, header[0], local) or indices != local.keys():
            opaque_spans.append((a, b - 1))
            return
        binding.update(local)
        for k in header[1]:
            binding[k] = "skip"

    def withhold_tail(a):
        if lits_in(a, len(sig)):
            opaque_spans.append((a, len(sig) - 1))

    for i, t in enumerate(sig):
        up = t.text.upper() if t.kind == "ident" else ""
        # VAR x = SELECTEDVALUE('T'[C])  /  VAR x = 'T'[C]
        if up == "VAR" and i + 2 < len(sig) and sig[i + 1].kind == "ident" and sig[i + 2].text == "=":
            k = i + 3
            if k < len(sig) and sig[k].kind == "ident" and sig[k].text.upper() in COLUMN_VALUE_FUNCS \
                    and k + 1 < len(sig) and sig[k + 1].text == "(":
                close = _match_close(sig, k + 1)
                for m in range(k + 2, close):
                    if m in colref:
                        var_col[sig[i + 1].text] = colref[m]
                        break
            else:
                for m in range(k, min(k + 3, len(sig))):
                    if m in colref:
                        var_col[sig[i + 1].text] = colref[m]
                        break
        # DATATABLE("A", STRING, "B", INTEGER, {{...}})
        if up == "DATATABLE" and i + 1 < len(sig) and sig[i + 1].text == "(":
            close = _match_span(sig, i + 1, "(", ")")
            limit = len(sig) if close is None else close
            a = next((k for k in range(i + 2, limit) if sig[k].text == "{"), limit)
            if close is None:
                withhold_tail(a)
                continue
            if a < close:
                indices = list(range(i + 2, a, 4))
                valid = a > i + 2 and (a - i - 2) % 4 == 0 and all(
                    sig[k].kind == "str" and sig[k + 1].text == ","
                    and sig[k + 2].kind == "ident" and sig[k + 3].text == ","
                    for k in indices
                )
                header = ([sig[k].value for k in indices], indices) if valid else None
                process_candidate(a, close, header, _validate_rows)
                continue
            close = _match_close(sig, i + 1)
            names, k = [], i + 2
            while k < close and sig[k].text != "{":
                if sig[k].kind == "str":
                    names.append(sig[k].value)
                    binding[k] = "skip"
                k += 1
            row, pos = 0, 0
            depth = 0
            for m in range(k, close):
                tm_ = sig[m]
                if tm_.text == "{":
                    depth += 1
                    if depth == 2:
                        pos = 0
                elif tm_.text == "}":
                    depth -= 1
                elif tm_.text == "," and depth == 2:
                    pos += 1
                elif m in lits and depth >= 2 and cur_table and pos < len(names):
                    bind(m, (cur_table, names[pos], "row"))
        # #table(type table [A = text], {...}) or #table({"A","B"}, {...})
        if lang == "m" and t.kind == "op" and t.text == "#" and i + 2 < len(sig) and sig[i + 1].text == "table" \
                and sig[i + 2].text == "(":
            close = _match_span(sig, i + 2, "(", ")")
            if close is None:
                parts = _split_commas(sig, i + 3, len(sig))
                if len(parts) > 1:
                    withhold_tail(parts[1][0])
                continue
            args = _split_args_keep(sig, i + 2, close)
            if len(args) > 1 and args[1][0] < args[1][1] and sig[args[1][0]].text == "{":
                process_candidate(*args[1], _extract_header(sig, *args[0]), _validate_rows)
                continue
            close = _match_close(sig, i + 2)
            args = _split_args(sig, i + 2, close)
            names = []
            if args:
                a0, b0 = args[0]
                for m in range(a0, b0):
                    if sig[m].kind == "str":
                        names.append(sig[m].value)
                        binding[m] = "skip"
                    elif sig[m].kind == "bracket" and sig[m].value:
                        names.append(sig[m].value.split("=")[0].strip())
                    elif sig[m].kind == "ident" and m + 1 < b0 and sig[m + 1].text == "=" and sig[m - 1].text in ("[", ","):
                        names.append(sig[m].text)
            if len(args) > 1:
                a1, b1 = args[1]
                depth, pos = 0, 0
                for m in range(a1, b1):
                    tm_ = sig[m]
                    if tm_.text == "{":
                        depth += 1
                        if depth == 2:
                            pos = 0
                    elif tm_.text == "}":
                        depth -= 1
                    elif tm_.text == "," and depth == 2:
                        pos += 1
                    elif m in lits and depth >= 2 and cur_table and pos < len(names):
                        bind(m, (cur_table, names[pos], "row"))
        if lang == "m" and up in _M_ROW_CONSTRUCTORS and i + 1 < len(sig) and sig[i + 1].text == "(":
            close = _match_span(sig, i + 1, "(", ")")
            if close is None:
                continue
            args = _split_args_keep(sig, i + 1, close)
            header_idx = 2 if up == "TABLE.FROMLIST" else 1
            header = _extract_header(sig, *args[header_idx]) if len(args) > header_idx else None
            candidate = args and args[0][0] < args[0][1] and sig[args[0][0]].text == "{"
            if up == "TABLE.FROMLIST":
                if header is not None and len(header[0]) != 1:
                    header = None
                if candidate:
                    splitter_ok = (len(args) > 1 and args[1][1] - args[1][0] == 1
                                   and sig[args[1][0]].kind == "ident" and sig[args[1][0]].text == "null")
                    process_candidate(*args[0], header if splitter_ok else None, _validate_list)
                if len(args) > 3:
                    a, b = args[3]
                    if lits_in(a, b):
                        if header is not None and cur_table is not None and b - a == 1:
                            assign(binding, (a,), header[0][0])
                        else:
                            opaque_spans.append((a, b - 1))
            elif candidate:
                if up == "TABLE.FROMRECORDS":
                    process_candidate(*args[0], header or ([], []), _validate_records)
                else:
                    validate = _validate_columns if up == "TABLE.FROMCOLUMNS" else _validate_rows
                    process_candidate(*args[0], header, validate)
        # IN { ... }
        if up == "IN" and i + 1 < len(sig) and sig[i + 1].text == "{":
            col = operand_col(i - 1)
            close = _match_close(sig, i + 1, "{", "}")
            for m in range(i + 2, close):
                if m in lits:
                    bind(m, col)
        # TREATAS({...}, 'T'[C], ...)
        if up == "TREATAS" and i + 2 < len(sig) and sig[i + 1].text == "(" and sig[i + 2].text == "{":
            close = _match_close(sig, i + 1)
            bclose = _match_close(sig, i + 2, "{", "}")
            cols = [colref[m] for m in range(bclose, close) if m in colref]
            if cols:
                depth, pos = 0, 0
                for m in range(i + 2, bclose):
                    tm_ = sig[m]
                    if tm_.text == "(":
                        depth += 1
                        pos = 0
                    elif tm_.text == ")":
                        depth -= 1
                    elif tm_.text == "," and depth == 1:
                        pos += 1
                    elif m in lits:
                        bind(m, cols[min(pos, len(cols) - 1)] if depth >= 1 else cols[0])
        # List.Contains({...}, [C])
        if lang == "m" and up in ("LIST.CONTAINS", "LIST.CONTAINSANY") and i + 2 < len(sig) and sig[i + 1].text == "(":
            close = _match_close(sig, i + 1)
            cols = [colref[m] for m in range(i + 2, close) if m in colref]
            if cols:
                for m in range(i + 2, close):
                    if m in lits:
                        bind(m, cols[0])
        # CONTAINSSTRING([C], "x"), SEARCH("x", [C]), Text.Contains([C], "x")
        if up in SUBSTRING_FUNCS and i + 1 < len(sig) and sig[i + 1].text == "(":
            close = _match_close(sig, i + 1)
            cols = [colref[m] for m in range(i + 2, close) if m in colref]
            if cols:
                for m in range(i + 2, close):
                    if m in lits:
                        bind(m, cols[0])
        # LOOKUPVALUE(result, search1, value1, ...)
        if up == "LOOKUPVALUE" and i + 1 < len(sig) and sig[i + 1].text == "(":
            close = _match_close(sig, i + 1)
            args = _split_args(sig, i + 1, close)
            for a in range(1, len(args) - 1, 2):
                sa, sb = args[a]
                va, vb = args[a + 1]
                col = next((colref[m] for m in range(sa, sb) if m in colref), None)
                for m in range(va, vb):
                    if m in lits:
                        bind(m, col)
        # SWITCH('T'[C], "a", ..., "b", ...)
        if up == "SWITCH" and i + 1 < len(sig) and sig[i + 1].text == "(":
            close = _match_close(sig, i + 1)
            args = _split_args(sig, i + 1, close)
            if args:
                a0, b0 = args[0]
                col = operand_col(b0 - 1)
                for a in range(1, len(args) - 1, 2):
                    va, vb = args[a]
                    if vb - va == 1 and va in lits:
                        bind(va, col)

    # comparisons: col op lit  /  lit op col
    for k in lits:
        if k in binding:
            continue
        p = k - 1
        if p >= 0 and sig[p].kind == "op" and sig[p].text == "-" and p - 1 >= 0 and sig[p - 1].kind == "op":
            p -= 1
        if p >= 0 and sig[p].kind == "op" and sig[p].text in CMP_OPS:
            col = operand_col(p - 1)
            if col:
                bind(k, col)
                continue
        nx = k + 1
        if nx + 1 < len(sig) and sig[nx].kind == "op" and sig[nx].text in CMP_OPS:
            j = nx + 1
            end = next((e for e, s in start_of.items() if s == j), None)
            if end is not None:
                bind(k, colref[end])
    normalized = []
    for a, b in sorted(opaque_spans, key=lambda span: (span[0], -span[1])):
        if not normalized or b > normalized[-1][1]:
            normalized.append((a, b))
    return binding, normalized


# ---------------------------------------------------------------- TMDL

def _table_of(node) -> str | None:
    n = node
    while n is not None:
        if n.kind in ("table", "tablePermission"):  # an RLS filter's row context is the table it filters
            return n.name
        n = n.parent
    return None


def _dq_map(inner: str) -> tuple[str, list[int]]:
    """Decode doubled double-quotes inside a DAX/M string body; positions map decoded -> raw."""
    out, pos, i = [], [], 0
    while i < len(inner):
        out.append(inner[i])
        pos.append(i)
        i += 2 if inner[i] == '"' and i + 1 < len(inner) and inner[i + 1] == '"' else 1
    pos.append(len(inner))
    return "".join(out), pos


def _num_value(text: str):
    try:
        return int(text)
    except ValueError:
        try:
            return float(text)
        except ValueError:
            return text


TRANSLATED_PROPS = ("caption", "description", "displayFolder")
# Colon properties whose values are types, refs, enums or ids. Anything else that looks like free
# text is tokenized whole: heuristic free-text screening must not leave an unknown property visible.
STRUCTURAL_COLON_PROPS = TRANSLATED_PROPS + (
    "dataType", "formatString", "displayFolder", "sourceColumn", "sortByColumn", "dataCategory",
    "summarizeBy", "lineageTag", "sourceLineageTag", "alignment", "isAvailableInMdx", "isHidden",
    "isKey", "isUnique", "isNullable", "fromColumn", "toColumn", "crossFilteringBehavior",
    "joinOnDateBehavior", "fromCardinality", "toCardinality", "securityFilteringBehavior",
    "relyOnReferentialIntegrity", "isActive", "mode", "column", "ordinal", "compatibilityLevel",
    "culture", "defaultMode", "discourageImplicitMeasures", "queryGroup", "permission",
    "modelPermission", "metadataPermission", "relationship", "modifiedTime", "state",
    "defaultPowerBIDataSourceVersion", "sourceQueryCulture", "groupByColumn",
)
_ENUM_VALUE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_NUM_VALUE = re.compile(r"^-?\d+(?:\.\d+)?$")
_GUID_VALUE = re.compile(r"^[0-9a-fA-F-]{32,}$")
# report / page / visualContainer schemas this build knows how to screen. Others are fail-closed.
# Full URI prefix is required so a spoofed host with the same suffix cannot pass.
PBIR_SCHEMA_PREFIX = "https://developer.microsoft.com/json-schemas/fabric/item/report/definition/"
PBIR_SCHEMA_RE = re.compile(
    r"^https://developer\.microsoft\.com/json-schemas/fabric/item/report/definition/"
    r"(report|page|visualContainer)/(\d+\.\d+\.\d+)/schema\.json$")
KNOWN_PBIR_SCHEMA = {
    "report": frozenset({"3.3.0"}),
    "page": frozenset({"2.1.0"}),
    "visualContainer": frozenset({"2.4.0", "2.10.0"}),
}
def visual_schema_state(schema_value) -> tuple[str, str | None]:
    """Classify a visual.json $schema value: (state, version).

    The value is stripped, then must full-match PBIR_SCHEMA_RE with kind "visualContainer"
    (the same parsing rule as _pbir_declared_schema). A matching
    version in KNOWN_PBIR_SCHEMA["visualContainer"] is "known"; any other matching
    version is "unsupported" (version returned): recognized but not modeled by this
    build, and read generically like any other visual.
    Anything else (missing, not a string, not a full Fabric definition URL, or naming
    another file kind) is "unrecognized" (version None). Pure; never raises.
    """
    if isinstance(schema_value, pbir.JStr):
        schema_value = schema_value.value
    if not isinstance(schema_value, str):
        return "unrecognized", None
    match = PBIR_SCHEMA_RE.fullmatch(schema_value.strip())
    if match is None or match.group(1) != "visualContainer":
        return "unrecognized", None
    kind, version = match.groups()
    if version in KNOWN_PBIR_SCHEMA["visualContainer"]:
        return "known", version
    return "unsupported", version


def visual_masked(state: str, keys) -> bool:
    """True when a document with this declared state is in whole-object masked form:
    state is "unsupported" or "unrecognized", none of the structural keys
    ("name", "position", "visual", "visualGroup") is among the document's readable keys,
    and every other member key is a tokenizer placeholder. A readable document that
    merely lacks structural members is not masked. A document with no non-$schema
    members at all (the schema-only limiting case) is masked: there is no readable
    member to diagnose."""
    keys = list(keys)
    if state not in ("unsupported", "unrecognized"):
        return False
    if any(key in keys for key in ("name", "position", "visual", "visualGroup")):
        return False
    return all(key == "$schema" or TOKEN_RE.fullmatch(key) is not None for key in keys)


# pbir._NUM_RE accepts any Unicode digit; a JSON number has ASCII digits only.
ASCII_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


def _literal_bearing(val: str) -> bool:
    """Free text or a quoted literal, not an enum token, number or guid."""
    v = val.strip()
    if len(v) < 3 or v.lower() in ("true", "false", "none", "null"):
        return False
    if _NUM_VALUE.match(v) or _GUID_VALUE.match(v) or _ENUM_VALUE.match(v):
        return False
    return True


def _report_document(relpath: str) -> bool:
    """Report definition JSON. Semantic-model files that share this tokenizer are not included."""
    norm = "/" + relpath.replace("\\", "/").lower().lstrip("/")
    if ".semanticmodel/" in norm:
        return False
    name = norm.rsplit("/", 1)[-1]
    if name in ("report.json", "page.json", "visual.json"):
        return True
    return "/definition/" in norm


class _Unrecognized:
    """A report.json, page.json or visual.json whose `$schema` declaration is unusable. Fail closed."""


UNRECOGNIZED = _Unrecognized()


def _pbir_declared_schema(relpath: str, root):
    """The (kind, version) a report.json, page.json or visual.json declares, UNRECOGNIZED, or None.

    None: not one of those three files. UNRECOGNIZED: the root is not an object, `$schema` is missing or
    not a string, its stripped value is not a Fabric definition URL, or it names another file kind.
    The version is returned whether or not this build knows it.
    """
    name = relpath.replace("\\", "/").rsplit("/", 1)[-1].lower()
    kind = {"report.json": "report", "page.json": "page", "visual.json": "visualContainer"}.get(name)
    if kind is None:
        return None
    node = root.get("$schema") if isinstance(root, pbir.JObj) else None
    m = PBIR_SCHEMA_RE.fullmatch(node.value.strip()) if isinstance(node, pbir.JStr) else None
    if not m or m.group(1) != kind:
        return UNRECOGNIZED
    return m.group(1), m.group(2)


def tokenize_tmdl(text: str, relpath: str, model, clf, tm: TokenMap) -> str:
    doc = tmdl.parse(relpath, text)
    edits: list[tuple[int, int, str]] = []
    if relpath.lower().startswith("cultures/"):
        # Q&A linguistic schema (synonyms, phrasings, examples) can be data-derived: one opaque payload.
        # Translated captions, descriptions and folders are names, still screened as free text.
        lines = doc.text.splitlines(keepends=True)
        pos = 0
        for raw_line in lines:
            line = raw_line.rstrip("\r\n")
            m = tmdl.PROP_RE.match(line)
            if m and m.group("prop") in TRANSLATED_PROPS:
                vs = pos + m.start("val")
                val = m.group("val")
                for s, e, lab in clf.free_text(val, numbers=m.group("prop") == "description"):
                    edits.append((vs + s, vs + e, tm.raw(lab, val[s:e], "tmdl")))
            pos += len(raw_line)
    for reg in doc.regions:
        seg = text[reg.start:reg.end]
        if reg.node.kind == "linguisticMetadata":
            lead = len(seg) - len(seg.lstrip(" \t"))
            if seg[lead:].strip():
                edits.append((reg.start + lead, reg.end, tm.raw("payload:linguisticMetadata", seg[lead:], "tmdl")))
            continue
        if reg.kind in ("dax", "m"):
            toks = (lexers.lex_dax if reg.kind == "dax" else lexers.lex_m)(seg, reg.start)
            sig = lexers.significant(toks)
            cur = _table_of(reg.node)
            binding, opaque = bind_literals(sig, reg.kind, cur, model)
            covered = set()
            opaque_offsets = []
            for a, b in opaque:
                covered.update(range(a, b + 1))
                start, end = sig[a].start, sig[b].end
                opaque_offsets.append((start, end))
                edits.append((start, end, tm.raw(f"payload:{cur or 'rows'}", text[start:end], "tmdl")))
            for k, t in enumerate(sig):
                if k in covered:
                    continue
                b = binding.get(k)
                if b == "skip":
                    continue
                col = b[:2] if isinstance(b, tuple) else None
                in_row = isinstance(b, tuple) and len(b) == 3  # embedded table rows are data
                # Embedded cells are data, even when their magnitude resembles a flag or ordinal.
                if t.kind == "num" and in_row:
                    lab = clf.label(*col)
                    edits.append((t.start, t.end, tm.lit(lab, _num_value(t.text), "number", "tmdl", t.text)))
                    continue
                if t.kind == "str":
                    inner = t.text[1:-1] if t.text.endswith('"') and len(t.text) >= 2 else t.text[1:]
                    if reg.kind == "m" and BASE64_RE.match(t.value or ""):
                        edits.append((t.start + 1, t.start + 1 + len(inner),
                                      tm.raw(f"payload:{cur or 'blob'}", inner, "tmdl")))
                        continue
                    label = clf.literal(t.value, "string", col)
                    if not label and in_row and clf.mode == "heuristic" and clf.column_class(*col) == "unknown" \
                            and clf._specific(t.value):
                        label = clf.label(*col)  # embedded row under a header the model does not know: fail closed
                    if label:
                        edits.append((t.start + 1, t.start + 1 + len(inner),
                                      tm.lit(label, t.value, "string", "tmdl", inner)))
                    else:
                        decoded, pos = _dq_map(inner)
                        # an embedded image (a logo inside an SVG measure) is cut out; the template stays readable
                        uris = [(t.start + 1 + pos[m.start()], t.start + 1 + pos[m.end()],
                                 tm.raw(data_uri_label(m.group(0)), inner[pos[m.start()]:pos[m.end()]], "tmdl"))
                                for m in EMBEDDED_B64_URI_RE.finditer(decoded)]
                        edits += uris
                        for s, e, lab in clf.free_text(decoded):
                            rs, re_ = pos[s], pos[e]
                            if not _overlaps(t.start + 1 + rs, t.start + 1 + re_, uris):
                                edits.append((t.start + 1 + rs, t.start + 1 + re_, tm.raw(lab, inner[rs:re_], "tmdl")))
                elif t.kind == "num" and col:
                    label = clf.literal(_num_value(t.text), "number", col)
                    if label:
                        edits.append((t.start, t.end, tm.lit(label, _num_value(t.text), "number", "tmdl", t.text)))
            for t in toks:
                if t.kind == "comment" and not any(s <= t.start and t.end <= e for s, e in opaque_offsets):
                    for s, e, lab in clf.free_text(t.text, numbers=True):
                        edits.append((t.start + s, t.start + e, tm.raw(lab, t.text[s:e], "tmdl")))
        elif reg.kind == "text":
            for s, e, lab in clf.free_text(seg, numbers=reg.prop == "description"):
                edits.append((reg.start + s, reg.start + e, tm.raw(lab, seg[s:e], "tmdl")))
        elif reg.kind == "member":
            edits.append((reg.start, reg.end, tm.raw("pii", seg, "tmdl")))
    # Unknown `prop: value` lines are not expression regions. A heuristic miss must not leave them visible.
    pos = 0
    for raw_line in text.splitlines(keepends=True):
        line = raw_line.rstrip("\r\n")
        pm = tmdl.PROP_RE.match(line)
        # Unknown colon props: fail closed — tokenize any non-empty value (no short/word/number bypass).
        # Schema enums and refs stay in STRUCTURAL_COLON_PROPS so the mirror remains valid TMDL.
        if pm and pm.group("prop") not in STRUCTURAL_COLON_PROPS and pm.group("val").strip():
            vs = pos + pm.start("val")
            ve = vs + len(pm.group("val"))
            if not _overlaps(vs, ve, edits):
                edits.append((vs, ve, tm.raw("lit", pm.group("val"), "tmdl")))
        # Captions, descriptions and folders are names, but a phone or email inside them is not.
        elif pm and pm.group("prop") in TRANSLATED_PROPS and pm.group("val"):
            vs = pos + pm.start("val")
            val = pm.group("val")
            for s, e, lab in clf.free_text(val, numbers=pm.group("prop") == "description"):
                if not _overlaps(vs + s, vs + e, edits):
                    edits.append((vs + s, vs + e, tm.raw(lab, val[s:e], "tmdl")))
        pos += len(raw_line)
    return apply_edits(text, edits)


def detokenize_tmdl(text: str, tm: TokenMap) -> tuple[str, list[str]]:
    unknown: list[str] = []

    def repl(m):
        rec = tm.get(m.group(0))
        if not rec:
            unknown.append(m.group(0))
            return m.group(0)
        raw = rec.get("raws", {}).get("tmdl")
        if raw is not None:
            return raw
        if rec.get("kind") == "hmac":
            unknown.append(m.group(0))
            return m.group(0)
        v = rec.get("value")
        if rec.get("vtype") in ("number", "int", "double"):
            return str(v)
        return str(v).replace('"', '""')

    return TOKEN_RE.sub(repl, text), unknown


# ---------------------------------------------------------------- PBIR

def _decode_map(raw_inner: str) -> tuple[str, list[int]]:
    """Decode the inside of a JSON string; positions[k] = raw offset of decoded char k."""
    out, pos = [], []
    i, n = 0, len(raw_inner)
    while i < n:
        c = raw_inner[i]
        if c == "\\" and i + 1 < n:
            e = raw_inner[i + 1]
            if e == "u" and i + 5 < n:
                cp = int(raw_inner[i + 2:i + 6], 16)
                step = 6
                if 0xD800 <= cp < 0xDC00 and i + 12 <= n and raw_inner[i + 6:i + 8] == "\\u":
                    lo = int(raw_inner[i + 8:i + 12], 16)
                    if 0xDC00 <= lo <= 0xDFFF:
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                        step = 12
                out.append(chr(cp))
                pos.append(i)
                i += step
                continue
            out.append({"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}.get(e, e))
            pos.append(i)
            i += 2
            continue
        out.append(c)
        pos.append(i)
        i += 1
    pos.append(n)
    return "".join(out), pos


def _json_escape(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)[1:-1]


class _DenebMalformed:
    """Embedded Vega/Deneb text that is not valid JSON. The whole literal stays opaque."""


_DENEB_MALFORMED = _DenebMalformed()


def _deneb_values_spans(decoded: str):
    """Spans of inline data inside a Vega/Deneb spec, or a malformed marker.

    A non-empty values array, a non-array values payload, and datasets are inline data.
    None means this literal is not an embedded spec. A malformed spec is not treated as
    ordinary text: the caller opaques the whole literal instead of publishing its values.
    """
    if not (decoded.startswith("'") and decoded.endswith("'")):
        return None
    quoted_obj = decoded[1:].lstrip().startswith("{")
    if '"$schema"' not in decoded and '"data"' not in decoded and not quoted_obj:
        return None
    inner_pos, inner = [], []
    i = 1
    while i < len(decoded) - 1:
        if decoded[i] == "'" and decoded[i + 1] == "'":
            inner.append("'")
            inner_pos.append(i)
            i += 2
            continue
        inner.append(decoded[i])
        inner_pos.append(i)
        i += 1
    inner_pos.append(len(decoded) - 1)
    spec = "".join(inner)
    try:
        root = pbir.parse_json(spec)
    except pbir.JsonError:
        return _DENEB_MALFORMED
    spans = []

    def visit(node):
        if isinstance(node, pbir.JObj):
            for k, v in node.pairs:
                inline = k.value == "datasets" or (
                    k.value == "values" and (not isinstance(v, pbir.JArr) or bool(v.items)))
                if inline:
                    spans.append((inner_pos[v.start], inner_pos[v.end]))
                else:
                    visit(v)
        elif isinstance(node, pbir.JArr):
            for v in node.items:
                visit(v)

    visit(root)
    return spans


def _opaque_unknown_object(text: str, root: pbir.JObj, tm: TokenMap) -> str:
    """Keep a known Fabric `$schema`. Every other top-level key and value is one raw token.

    Numeric and boolean canaries are opaque, and detokenize restores the original slices.
    """
    edits = []

    def tok(node) -> str:
        raw = text[node.start:node.end]
        return '"' + tm.raw("payload:schema", raw, "pbir_full") + '"'

    schema_kept = False
    for key, value in root.pairs:
        recognized = key.value == "$schema" and isinstance(value, pbir.JStr) and \
            PBIR_SCHEMA_RE.fullmatch(value.value.strip()) is not None
        if recognized:
            schema_kept = True
            continue
        if key.value != "$schema":
            edits.append((key.start, key.end, tok(key)))
        edits.append((value.start, value.end, tok(value)))
    if not schema_kept and not edits:
        return text
    return apply_edits(text, edits)


def tokenize_pbir(text: str, relpath: str, model, clf, tm: TokenMap) -> str:
    try:
        root = pbir.parse_json(text)
    except pbir.JsonError:
        raise PbzError("REFUSED", "malformed report JSON") from None
    # Unknown versions of report.json and page.json are opaque, as is any unrecognized
    # declaration. A recognized visualContainer declaration takes the standard walk
    # below whatever its version: reads are generic, with no per-version modeling.
    # Other report JSON keeps its structure and is screened by the literal walk.
    if _report_document(relpath):
        if not isinstance(root, pbir.JObj):
            raise PbzError("REFUSED", "malformed report JSON")
        declared = _pbir_declared_schema(relpath, root)
        if declared is UNRECOGNIZED or (declared is not None and declared[0] != "visualContainer"
                                        and declared[1] not in KNOWN_PBIR_SCHEMA[declared[0]]):
            return _opaque_unknown_object(text, root, tm)
    edits: list[tuple[int, int, str]] = []
    handled: set[int] = set()

    def whole_uri(node) -> None:  # the whole JSON string is one data: URI (theme image, image URL literal)
        raw_full = text[node.start:node.end]
        edits.append((node.start, node.end, '"' + tm.raw(data_uri_label(node.value.strip("'")), raw_full, "pbir_full") + '"'))

    for site in pbir.walk_literals(root, model):
        handled.add(site.node.start)
        value, vtype = pbir.decode_literal(site.raw)
        raw_full = text[site.node.start:site.node.end]
        if vtype == "string" and isinstance(value, str):
            if DATA_URI_RE.match(value):
                whole_uri(site.node)
                continue
            spans = _deneb_values_spans(site.raw)
            if spans is _DENEB_MALFORMED:
                edits.append((site.node.start, site.node.end,
                              '"' + tm.raw("payload:deneb", raw_full, "pbir_full") + '"'))
                continue
            if spans:
                inner_raw = raw_full[1:-1]
                decoded, pos = _decode_map(inner_raw)
                deneb = []
                for s, e in spans:
                    rs, re_ = pos[s] + 1, pos[e] + 1
                    deneb.append((site.node.start + rs, site.node.start + re_,
                                  tm.raw("payload:deneb", raw_full[rs:re_], "pbir_inner")))
                edits.extend(deneb)
                uris = [u for u in _uri_edits(text, site.node, tm) if not _overlaps(u[0], u[1], deneb)]
                edits.extend(uris)
                _free_text_edits(text, site.node, value, clf, tm, edits, numbers=False, avoid=(*deneb, *uris))
                continue
        label = None
        if vtype in ("string", "int", "double", "bool", "datetime", "datetimeoffset"):
            clf_vtype = {"int": "number", "double": "number", "datetimeoffset": "datetime"}.get(vtype, vtype)
            label = clf.literal(value, clf_vtype, site.column)
        if label:
            edits.append((site.node.start, site.node.end, '"' + tm.lit(label, value, vtype, "pbir_full", raw_full) + '"'))
        elif vtype == "string" and isinstance(value, str):
            uris = _uri_edits(text, site.node, tm)
            edits.extend(uris)
            if site.column is None:
                _free_text_edits(text, site.node, value, clf, tm, edits, numbers=False, avoid=uris)
    for key, node in pbir.string_nodes(root):
        if node.start in handled:
            continue
        if DATA_URI_RE.match(node.value):
            whole_uri(node)
            continue
        uris = _uri_edits(text, node, tm)
        edits.extend(uris)
        if key in STRUCTURAL_KEYS:
            if key in ("name", "url", "path"):
                _free_text_edits(text, node, node.value, clf, tm, edits, numbers=False, avoid=uris, pii_only=True)
            continue
        numbers = key == "value" and '"textRuns"' in text
        _free_text_edits(text, node, node.value, clf, tm, edits, numbers=numbers, avoid=uris)
    return apply_edits(text, edits)


def _uri_edits(text, node, tm) -> list[tuple[int, int, str]]:
    """Base64 data: URIs inside one JSON string (HTML, a Vega spec, an SVG) as inner payload tokens."""
    inner_raw = text[node.start + 1:node.end - 1]
    if "base64," not in inner_raw.lower():
        return []
    decoded, pos = _decode_map(inner_raw)
    out = []
    for m in EMBEDDED_B64_URI_RE.finditer(decoded):
        rs, re_ = pos[m.start()], pos[m.end()]
        out.append((node.start + 1 + rs, node.start + 1 + re_,
                    tm.raw(data_uri_label(m.group(0)), inner_raw[rs:re_], "pbir_inner")))
    return out


def _sq_unquote(decoded: str) -> tuple[str, list[int]] | None:
    """PBIR single-quoted literal -> (unquoted text, decoded index of each unquoted char).

    Doubled single quotes collapse to one apostrophe. The last map entry is the exclusive end
    (the closing quote). None when `decoded` is not one quoted literal.
    """
    if len(decoded) < 2 or decoded[0] != "'" or decoded[-1] != "'":
        return None
    out, mp = [], []
    i, end = 1, len(decoded) - 1
    while i < end:
        if decoded[i] == "'" and i + 1 < end and decoded[i + 1] == "'":
            out.append("'")
            mp.append(i)
            i += 2
            continue
        if decoded[i] == "'":
            return None
        out.append(decoded[i])
        mp.append(i)
        i += 1
    mp.append(end)
    return "".join(out), mp


def _value_to_decoded(decoded: str, value: str) -> list[int] | None:
    """Map indexes in the unquoted literal `value` onto `decoded` (JSON-unescaped) text."""
    if decoded == value:
        return list(range(len(decoded) + 1))
    unq = _sq_unquote(decoded)
    if unq is not None and unq[0] == value:
        return unq[1]
    return None


def _pii_kept(value: str, span: tuple) -> bool:
    s, e, lab = span
    if lab == "pii":
        return True
    piece = value[s:e]
    return bool(PII_IN_TEXT.search(piece) or looks_like_phone(piece) or looks_like_long_digits(piece))


def _free_text_edits(text, node, value, clf, tm, edits, numbers, avoid=(), pii_only=False):
    """Hide free-text spans inside one JSON string.

    `value` is the unquoted literal (PBIR decode) or the JSON string itself. Spans are mapped
    through doubled single quotes and JSON escapes so an email, phone or name is not dropped
    when the raw text is longer than the screened value.
    """
    if not isinstance(value, str) or not value:
        return
    inner_raw = text[node.start + 1:node.end - 1]
    decoded, pos = _decode_map(inner_raw)
    mapping = _value_to_decoded(decoded, value)
    if mapping is None:
        return
    spans = clf.free_text(value, numbers=numbers)
    if pii_only:
        spans = [span for span in spans if _pii_kept(value, span)]
    if not spans:
        return
    for s, e, lab in spans:
        if s < 0 or e >= len(mapping):
            continue
        ds, de = mapping[s], mapping[e]
        if ds < 0 or de >= len(pos):
            continue
        rs, re_ = pos[ds], pos[de]
        if avoid and _overlaps(node.start + 1 + rs, node.start + 1 + re_, list(avoid)):
            continue
        edits.append((node.start + 1 + rs, node.start + 1 + re_,
                      tm.raw(lab, inner_raw[rs:re_], "pbir_inner", value[s:e])))


def detokenize_pbir(text: str, tm: TokenMap) -> tuple[str, list[str]]:
    unknown: list[str] = []

    def esc(m):  # \u00ab...\u00bb escaped by a JSON writer: the same token
        try:
            tok = "«" + json.loads('"' + m.group(1) + '"') + "»"
        except ValueError:
            return m.group(0)
        if tm.get(tok) is None:
            unknown.append(tok)
            return m.group(0)
        return tok

    text = ESC_TOKEN_RE.sub(esc, text)

    def full(m):
        tok = m.group(1)
        rec = tm.get(tok)
        if not rec or rec.get("kind") == "hmac":
            unknown.append(tok)
            return m.group(0)
        raws = rec.get("raws", {})
        if "pbir_full" in raws:
            return raws["pbir_full"]
        if rec.get("kind") == "lit":
            vtype = rec.get("vtype", "string")
            vtype = {"number": "double"}.get(vtype, vtype)
            if vtype == "double" and isinstance(rec.get("value"), int):
                vtype = "int"
            return json.dumps(pbir.encode_literal(rec.get("value"), vtype), ensure_ascii=False)
        return '"' + raws.get("pbir_inner", _json_escape(str(rec.get("value", "")))) + '"'

    def inner(m):
        tok = m.group(0)
        rec = tm.get(tok)
        if not rec or rec.get("kind") == "hmac":
            unknown.append(tok)
            return tok
        raws = rec.get("raws", {})
        if "pbir_inner" in raws:
            return raws["pbir_inner"]
        full_raw = raws.get("pbir_full")
        # An inner lit token (free text such as a title) restores the value
        # (North, 12, 3.5) however often it occurs. Only a raw payload restores the
        # interior of its stored JSON string literal verbatim: it is already the
        # exact escaped spelling (https:\/\/, A).
        if (rec.get("kind") == "raw" and isinstance(full_raw, str)
                and full_raw[:1] == '"' and full_raw[-1:] == '"'):
            try:
                if isinstance(json.loads(full_raw), str):
                    return full_raw[1:-1]
            except ValueError:
                pass
        return _json_escape(str(rec.get("value", "")))

    text = FULL_JSON_TOKEN_RE.sub(full, text)
    return TOKEN_RE.sub(inner, text), unknown


def detokenize_dax(expr: str, tm: TokenMap) -> tuple[str, list[str]]:
    """For agent-written DAX (check specs): tokens inside strings -> escaped value, else literal."""
    return detokenize_tmdl(expr, tm)
