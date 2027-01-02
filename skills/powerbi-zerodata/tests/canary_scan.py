"""Fail-closed canary scanner; never print matched values."""
import os
import re
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / 'fixture'

_REQUIRED_SECTIONS = (
    'canary-strings', 'canary-blob-strings', 'canary-request-strings',
    'canary-stems', 'canary-numbers', 'canary-derived-numbers',
    'canary-exempt-columns',
)


def load_canaries(text: str | None = None) -> dict[str, list[str]]:
    """Load and validate the canary fixture (R05-3).

    Exactly the seven required sections, no duplicates, none empty, no
    unknown canary-* section, no duplicate lines within a section, and the
    numeric sections in their declared formats. Errors name the section,
    rule and line index only, never a canary value.
    """
    if text is None:
        text = (FIXTURE / "CANARIES.md").read_text("utf-8")
    if not isinstance(text, str):
        raise ValueError('canary fixture: text must be a string')
    blocks: dict[str, list[str]] = {}
    headers = []
    for header in re.finditer(r"```(canary-[^\r\n`]*)(?:\r?\n|\Z)", text):
        info = header.group(1).strip()
        if info not in _REQUIRED_SECTIONS:
            raise ValueError(f'canary fixture: unknown section {info}')
        if info in headers:
            raise ValueError(f'canary fixture: duplicate section {info}')
        headers.append(info)
    for m in re.finditer(r"```(canary-[^\s`]+)[ \t]*\r?\n(.*?)```", text, re.S):
        name = m.group(1)
        if name not in _REQUIRED_SECTIONS:
            raise ValueError(f'canary fixture: unknown section {name}')
        if name in blocks:
            raise ValueError(f'canary fixture: duplicate section {name}')
        lines = [ln.strip() for ln in m.group(2).splitlines() if ln.strip()]
        if not lines:
            raise ValueError(f'canary fixture: section {name} is empty')
        seen = set()
        for index, line in enumerate(lines):
            if line in seen:
                raise ValueError(
                    f'canary fixture: section {name} line {index} '
                    'duplicates an earlier line')
            seen.add(line)
        blocks[name] = lines
    if sorted(headers) != sorted(blocks):
        raise ValueError('canary fixture: unterminated section')
    for name in _REQUIRED_SECTIONS:
        if name not in blocks:
            raise ValueError(f'canary fixture: missing section {name}')
    numbers = blocks['canary-numbers']
    for index, line in enumerate(numbers):
        if not re.fullmatch(r'-?\d+(\.\d+)?', line):
            raise ValueError(
                f'canary fixture: section canary-numbers line {index} '
                'is not a number')
    if sum(1 for line in numbers if re.fullmatch(r'\d{6}', line)) < 3:
        raise ValueError(
            'canary fixture: section canary-numbers must contain at '
            'least three six-digit integers')
    for index, line in enumerate(blocks['canary-derived-numbers']):
        if not re.fullmatch(r'\d{4,}\.\d+', line):
            raise ValueError(
                f'canary fixture: section canary-derived-numbers line '
                f'{index} is not a derived number')
    if blocks['canary-exempt-columns'] != ['Project[Status]', 'ExceptionType[Label]']:
        raise ValueError(
            'canary fixture: section canary-exempt-columns must list exactly '
            'the two approved columns')
    return blocks


CAN = load_canaries()
INT_CANARIES = sorted(int(n) for n in CAN['canary-numbers'] if re.fullmatch(r'\d{6}', n))
DERIVED = CAN['canary-derived-numbers']

def scan_patterns(for_files: bool) -> list[re.Pattern]:
    pats: list[re.Pattern] = []
    for s in CAN["canary-strings"] + CAN["canary-blob-strings"] + CAN["canary-request-strings"] + CAN["canary-stems"]:
        pats.append(re.compile(re.escape(s), re.I))
    pats.append(re.compile(r"(?<![0-9a-fA-F])(?:7f3a[1-49]|5b9d[12])(?![0-9a-fA-F])", re.I))
    for n in CAN["canary-numbers"]:
        core = n.lstrip("-")
        if for_files and re.fullmatch(r"\d+", core) and int(core) == INT_CANARIES[2]:
            continue  # bare value shared with tests/test_mirror.py synthetic data (see CANARIES.md)
        tail = r"(?![0-9A-Za-z])" if re.fullmatch(r"\d+", core) else r"(?![0-9])"
        pats.append(re.compile(r"(?<![0-9A-Za-z.])" + re.escape(core) + tail))
    for n in DERIVED:
        ip = n.split(".")[0]
        pats.append(re.compile(r"(?<![0-9A-Za-z.])" + re.escape(ip) + r"(?![0-9])"))
        sign, digits = ("-", ip[1:]) if ip.startswith("-") else ("", ip)
        if len(digits) <= 3:
            continue  # no thousands separator: the bare pattern above already covers it
        first = len(digits) % 3 or 3
        grouped = sign + ",".join([digits[:first]] + [digits[i:i + 3] for i in range(first, len(digits), 3)])
        # grouped form plus its fraction with trailing zeros free; an integer has a zero fraction
        # (1234.5 -> 1,234.5, 1,234.50; 1234 and 1234.0 -> 1,234.0, 1,234.000; never 1,234.51)
        frac = n.split(".", 1)[1].rstrip("0") if "." in n else ""
        forms = [re.escape(grouped),
                 re.escape(grouped) + (r"\." + re.escape(frac) + "0*" if frac else r"\.0+")]
        # a comma before the value is a delimiter (CSV) unless a digit precedes it (larger number)
        for form in forms:
            pats.append(re.compile(r"(?<![0-9A-Za-z.])(?<![0-9],)" + form
                                   + r"(?![0-9A-Za-z]|\.[0-9]|,[0-9])"))
    return pats



FILE_PATTERNS = scan_patterns(True)


def scan(roots, excluded=(FIXTURE,), patterns=None, read=None, walk=None):
    patterns = FILE_PATTERNS if patterns is None else patterns
    read = (lambda p: p.read_bytes()) if read is None else read
    walk = os.walk if walk is None else walk
    result = {'completed': True, 'files': 0, 'failures': []}

    def fail(path, reason, error=None, operation=None):
        if reason in ('missing root', 'enumeration error', 'read error', 'resolution error'):
            result['completed'] = False
        entry = {'path': str(path), 'reason': reason}
        if error is not None:
            diagnostic = {
                'operation': operation,
                'error_type': type(error).__name__,
                'errno': getattr(error, 'errno', None),
            }
            winerror = getattr(error, 'winerror', None)
            if winerror is not None:
                diagnostic['winerror'] = winerror
            entry['diagnostic'] = diagnostic
        result['failures'].append(entry)

    def resolved_form(path):
        absolute = Path(path).absolute()
        anchor = absolute.parts[0]
        current = Path(anchor)
        tail = []
        for part in absolute.parts[1:]:
            if part in ('', '.'):
                continue
            if part == '..':
                if tail:
                    tail.pop()
                elif current != Path(anchor):
                    current = current.parent
                continue
            if tail:
                tail.append(part)
                continue
            candidate = current / part
            try:
                current = candidate.resolve(strict=True)
            except FileNotFoundError:
                if candidate.is_symlink() or (
                        hasattr(os.path, 'isjunction')
                        and os.path.isjunction(candidate)):
                    return None
                tail.append(part)
            except (OSError, RuntimeError):
                return None
        return current.joinpath(*tail) if tail else current

    def resolved_within(path, ancestor):
        resolved_path = resolved_form(path)
        resolved_ancestor = resolved_form(ancestor)
        if resolved_path is None or resolved_ancestor is None:
            return False
        if not (resolved_path == resolved_ancestor
                or resolved_ancestor in resolved_path.parents):
            return False
        lexical_path = Path(os.path.normpath(Path(path).absolute()))
        lexical_ancestor = Path(os.path.normpath(Path(ancestor).absolute()))
        return (lexical_path == lexical_ancestor
                or lexical_ancestor in lexical_path.parents)

    supplied_roots = list(dict.fromkeys(Path(r).absolute() for r in roots))
    excluded = list(excluded)
    excluded_absolute = [Path(entry).absolute() for entry in excluded]
    excluded_resolved = []
    for entry, absolute in zip(excluded, excluded_absolute):
        try:
            excluded_resolved.append(Path(entry).resolve(strict=True))
        except FileNotFoundError as e:
            if any(resolved_within(s, absolute) for s in supplied_roots):
                continue
            fail(entry, 'resolution error', e, 'resolve')
            result['ok'] = False
            return result
        except (OSError, RuntimeError) as e:
            fail(entry, 'resolution error', e, 'resolve')
            result['ok'] = False
            return result

    def classify(path):
        try:
            resolved = Path(path).resolve(strict=True)
        except (OSError, RuntimeError):
            return None
        return any(resolved == x or x in resolved.parents
                   for x in excluded_resolved)

    walked = set()
    for supplied in supplied_roots:
        try:
            resolved = supplied.resolve(strict=True)
        except FileNotFoundError:
            if any(resolved_within(supplied, x) for x in excluded_absolute):
                continue
            fail(supplied, 'missing root')
            continue
        except (OSError, RuntimeError) as e:
            fail(supplied, 'resolution error', e, 'resolve')
            continue
        if not supplied.is_dir():
            fail(supplied, 'missing root')
            continue
        if any(resolved == x or x in resolved.parents
               for x in excluded_resolved):
            continue
        if resolved in walked:
            continue
        walked.add(resolved)
        try:
            for directory, dirs, files in walk(
                    supplied,
                    onerror=lambda e: fail(
                        e.filename or supplied, 'enumeration error', e, 'enumerate')):
                base = Path(directory)
                kept = []
                for name in dirs:
                    verdict = classify(base / name)
                    if verdict is None:
                        fail(base / name, 'resolution error')
                    elif not verdict:
                        kept.append(name)
                dirs[:] = kept
                for name in files:
                    path = base / name
                    verdict = classify(path)
                    if verdict is None:
                        fail(path, 'resolution error')
                        continue
                    if verdict:
                        continue
                    try:
                        data = read(path)
                        result['files'] += 1
                        texts = (data.decode('latin-1'), data.decode('utf-16-le', 'ignore'))
                        if any(p.search(t) for p in patterns for t in texts):
                            fail(path, 'canary')
                    except OSError as e:
                        fail(path, 'read error', e, 'read')
        except OSError as error:
            fail(error.filename or supplied, 'enumeration error', error, 'enumerate')
    result['ok'] = not result['failures']
    return result


OUTPUT_PATTERNS = scan_patterns(False)


def redact(text):
    for pattern in OUTPUT_PATTERNS:
        text = pattern.sub('<<REDACTED>>', text)
    return text
