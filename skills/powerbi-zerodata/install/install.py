"""Point Claude, Codex, and ChatGPT at this repo, then register their guard hooks.

  python install/install.py            apply
  python install/install.py --what-if  show what would change, change nothing
  python install/install.py --mcp      also register the pbz MCP server for Claude Code and Codex
  python install/install.py --uninstall  (also removes the MCP registrations)
  python install/install.py --report-json  emit a machine-readable operation report

Skill folders become Windows directory junctions to this skill directory, so `git pull`
updates the files those agents load. Cursor reads the Claude and Codex skill folders, so
the same junctions cover it. Hook entries stay in each host's settings and run
`pbz/guard.py` through the agents junction. Details: docs/install.md.

Every settings file it edits is backed up first.
"""
from __future__ import annotations

from contextlib import contextmanager
import base64
import time
import datetime as dt
import tempfile
import json
import os
import re
import shutil
import stat
import subprocess
import sys

SKILL = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = os.path.expanduser("~")
NAME = "powerbi-zerodata"
# Junctions to this skill directory. CANON is the path the hook command runs.
# Claude Code reads .claude; Codex and ChatGPT Codex read .codex; both also
# accept the shared .agents folder. Cursor reads the Claude and Codex folders.
SKILL_LINK_DIRS = (
    os.path.join(".agents", "skills", NAME),
    os.path.join(".claude", "skills", NAME),
    os.path.join(".codex", "skills", NAME),
)
LINKS = [os.path.join(HOME, rel) for rel in SKILL_LINK_DIRS]
CANON = LINKS[0]
CLAUDE_SETTINGS = os.path.join(HOME, ".claude", "settings.json")
CODEX_HOOKS = os.path.join(HOME, ".codex", "hooks.json")
RULE_FILES = [os.path.join(HOME, ".claude", "CLAUDE.md"), os.path.join(HOME, ".codex", "AGENTS.md")]
CLAUDE_JSON = os.path.join(HOME, ".claude.json")
CODEX_CONFIG = os.path.join(HOME, ".codex", "config.toml")
MCP_NAME = "pbz"
FLAGS = ("--what-if", "--uninstall", "--mcp", "--report-json")
_settings_log: dict[str, tuple[bool, bool]] = {}
_mcp_log: list[str] = []
_mcp_preflight_skips: dict[str, str] = {}
BEGIN, END = "<!-- powerbi-zerodata:begin -->", "<!-- powerbi-zerodata:end -->"
DENY_RULES = [
    "Read(//**/.pbi/**)", "Read(//**/*.abf)", "Read(//**/*.abf.stale)",
    "Read(~/Microsoft/Power BI Desktop Store App/**)", "Read(~/AppData/Local/pbz/**)", "Read(~/.pbz-private/**)",
    "Read(//**/*.measurekiller)", "Read(~/AppData/Roaming/Measure Killer/**)",
]
RULE_BLOCK = f"""{BEGIN}
# Power BI zero-data rule (always on)

If the workspace or any path you touch holds a Power BI project (*.pbip, *.SemanticModel,
*.Report), company data must never enter your context. Load the `{NAME}` skill first. Edit only
the sanitized mirror in pbz-workspace\\ through `pbz pull` / `pbz push`. Never open data files,
real definition folders, .pbi caches, or query a Power BI engine or REST API directly; use pbz.
Never screenshot Power BI. Never write data values (amounts, counts, names) into memory or notes.
External files need exact-file `pbz consent` approval after the user verifies no sensitive data;
read them only through the consent broker. Real model/report/cache/private paths stay prohibited.
{END}
"""


def stamp() -> str:
    return dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")


# A path of SAFE characters stays literal inside double quotes under POSIX sh
# and Windows cmd, given the backslash rules in _hook_path. BARE paths need no quotes.
_SAFE = r"[A-Za-z0-9 ._\-/:\\()+@~]"
_BARE = r"[A-Za-z0-9._\-/:]"


def _platform_path(path: str) -> str:
    """The one normalization rule: forward slashes on Windows, POSIX paths as derived."""
    return path.replace("\\", "/") if os.name == "nt" else path


def python_exe() -> str:
    return _platform_path(sys.executable)


def _hook_path(path: str) -> str:
    """Return a derived path as a hook command token, or refuse it."""
    emitted = _platform_path(path)
    # Check backslashes on the raw path, before Windows normalization erases UNC,
    # doubled, or trailing ones; a lone inner backslash is literal in quotes.
    if "\\\\" in path or path.endswith("\\") or not re.fullmatch(f"{_SAFE}*", emitted):
        raise SystemExit(f"unsafe path character or backslash, hook command would need quoting: {path}")
    return emitted if re.fullmatch(f"{_BARE}*", emitted) else f'"{emitted}"'


def hook_cmd(agent: str) -> str:
    python = _hook_path(python_exe())
    guard = _hook_path(os.path.join(CANON, "pbz", "guard.py"))
    return f"{python} -I -S {guard} --agent {agent}"


def _refuse_spaced_paths() -> None:
    """Refuse an unrepresentable Python, skill, or guard path before any junction."""
    # sys.executable is the raw path that python_exe() normalizes on Windows.
    for path in (sys.executable, python_exe(), SKILL, os.path.join(CANON, "pbz", "guard.py")):
        _hook_path(path)


def backup(path: str, what_if: bool) -> None:
    if os.path.exists(path) and not what_if:
        fd, dest = tempfile.mkstemp(prefix=os.path.basename(path) + ".bak-pbz-" + stamp() + "-", dir=os.path.dirname(path))
        os.close(fd)
        shutil.copy2(path, dest)


def load_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


class InstallConflict(ValueError):
    """A named conflict leaves the affected file unchanged."""


def _load_object(path: str) -> dict:
    try:
        data = load_json(path)
    except (ValueError, OSError) as error:
        raise InstallConflict(f"{path}: {error}") from error
    if not isinstance(data, dict):
        raise InstallConflict(f"{path}: expected a JSON object")
    return data


def _remove_created_sidecar(lock, identity, still_absent):
    """Remove a closed sidecar only if it is still ours and the target is absent."""
    if not still_absent:
        return
    try:
        current = os.stat(lock)
        if (current.st_dev, current.st_ino) == identity:
            os.unlink(lock)
    except OSError:
        pass


@contextmanager
def file_lock(path: str, what_if: bool = False):
    """Serialize a transaction, retaining sidecars except for absent no-op targets."""
    if what_if:
        yield
        return
    path = os.path.realpath(path)
    parent = os.path.dirname(path)
    target_absent = not os.path.exists(path)
    created_parents = []
    deferred_identity = None
    lock = path + '.pbz-lock'
    deadline = time.monotonic() + 60
    try:
        while True:
            # A no-op holder can remove these directories before we retry.
            missing = []
            ancestor = parent
            while not os.path.exists(ancestor):
                missing.append(ancestor)
                ancestor = os.path.dirname(ancestor)
            for directory in reversed(missing):
                try:
                    os.mkdir(directory)
                    if directory not in created_parents:
                        created_parents.append(directory)
                except FileExistsError:
                    if not os.path.isdir(directory):
                        raise
            try:
                handle = open(lock, 'x+b')
                lock_created = True
            except FileExistsError:
                handle = open(lock, 'a+b')
                lock_created = False
            with handle:
                if os.name == 'nt':
                    import msvcrt
                    handle.seek(0, os.SEEK_END)
                    if handle.tell() == 0:
                        handle.write(b'0')
                        handle.flush()
                else:
                    import fcntl
                while True:
                    try:
                        if os.name == 'nt':
                            handle.seek(0)
                            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                        else:
                            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError as error:
                        if time.monotonic() >= deadline:
                            raise InstallConflict(f'{path}: installer lock timeout') from error
                        time.sleep(0.05)
                try:
                    descriptor = os.fstat(handle.fileno())
                    try:
                        current = os.stat(lock)
                    except FileNotFoundError:
                        current = None
                    if current is None or (descriptor.st_dev, descriptor.st_ino) != (current.st_dev, current.st_ino):
                        if time.monotonic() >= deadline:
                            raise InstallConflict(f'{path}: installer lock timeout')
                        continue
                    try:
                        yield
                    finally:
                        if target_absent and not os.path.exists(path) and lock_created:
                            if os.name == 'nt':
                                # Windows cannot unlink our open handle. Remember
                                # its identity for cleanup after closing it.
                                deferred_identity = (descriptor.st_dev, descriptor.st_ino)
                            else:
                                # Unlink while locked so waiters must re-open and
                                # validate the replacement inode before entering.
                                try:
                                    os.unlink(lock)
                                except OSError:
                                    pass
                    return
                finally:
                    if os.name == 'nt':
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    finally:
        if deferred_identity is not None:
            _remove_created_sidecar(lock, deferred_identity, target_absent and not os.path.exists(path))
        if target_absent and not os.path.exists(path):
            for directory in reversed(created_parents):
                try:
                    os.rmdir(directory)
                except OSError:
                    break


def _write_content(handle, text):
    handle.write(text)
    handle.flush()
    os.fsync(handle.fileno())


def atomic_text(path: str, text: str | bytes, what_if: bool = False):
    if what_if:
        return
    path = os.path.realpath(path)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + '.tmp-pbz-', dir=directory)
    try:
        handle = (os.fdopen(fd, 'wb') if isinstance(text, bytes)
                  else os.fdopen(fd, 'w', encoding='utf-8', newline='\n'))
        with handle:
            _write_content(handle, text)
        if os.path.exists(path):
            os.chmod(tmp, stat.S_IMODE(os.stat(path).st_mode))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def _json_text(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + '\n'


def save_json(path: str, data: dict, what_if: bool) -> None:
    atomic_text(path, _json_text(data), what_if)


def update_json(path, merge, what_if=False, expected=None):
    with file_lock(path, what_if):
        before = _load_object(path)
        if expected is not None and before != expected:
            raise InstallConflict(f'{path}: JSON changed since read')
        new, how = merge(json.loads(json.dumps(before)))
        if new != before:
            backup(path, what_if)
            save_json(path, new, what_if)
        return how


def _read_toml(path: str) -> str:
    import tomllib

    try:
        try:
            with open(path, encoding='utf-8', newline='') as handle:
                text = handle.read()
        except FileNotFoundError:
            text = ''
        tomllib.loads(text)
    except (ValueError, OSError) as error:
        raise InstallConflict(f"{path}: {error}") from error
    return text


def update_toml(path, uninstall, what_if=False):
    with file_lock(path, what_if):
        text = _read_toml(path)
        new, how = merge_codex_toml(text, uninstall)
        if new != text:
            backup(path, what_if)
            atomic_text(path, new, what_if)
        return how


def is_ours(entry: dict) -> bool:
    guards = {_platform_path(os.path.join(base, "pbz", "guard.py"))
              for base in [CANON, *LINKS]}
    token = rf'(?:"({_SAFE}+)"|([^\s;&|<>]+))'
    for hook in entry.get("hooks", []):
        command = hook.get("command", "")
        if not isinstance(command, str):
            continue
        for agent in ("claude", "codex"):
            try:
                if command == hook_cmd(agent):
                    return True
            except SystemExit:
                pass
        # The installer emits bare or double-quoted paths and isolated Python
        # invocations. Retain recognition of the old trailing --old migration marker.
        match = re.fullmatch(rf"{token} -I -S {token} --agent (claude|codex)(?: --old)?", command)
        if not match:
            continue
        python, guard = match[1] or match[2], match[3] or match[4]
        if (re.fullmatch(r"python(?:\d+(?:\.\d+)*)?(?:\.exe)?",
                         _platform_path(python).rsplit("/", 1)[-1], re.IGNORECASE)
                and _platform_path(guard) in guards):
            return True
    return False


def merge_hooks(data: dict, agent: str, uninstall: bool, owned: dict | None = None) -> dict:
    owned = owned if owned is not None else {}
    rec = owned.get("hooks", {})
    allow_adoption = not rec
    if uninstall:
        hooks = data.get("hooks", {})
        for addition in rec.get("additions", []):
            event, child = addition["event"], addition["child"]
            entries = hooks.get(event, [])
            candidates = [i for i, entry in enumerate(entries)
                          if entry.get("matcher") == addition["shell"].get("matcher")
                          and child in entry.get("hooks", [])]
            # Prefer the recorded shell after removing one matching child.
            def shell_matches(i):
                shell = json.loads(json.dumps(entries[i]))
                shell["hooks"].remove(child)
                return shell == addition["shell"]
            if candidates:
                index = next((i for i in candidates if shell_matches(i)), candidates[0])
                entry = entries[index]
                entry["hooks"].remove(child)
                if not entry["hooks"] and entry == addition["shell"]:
                    entries.pop(index)
            if not entries and event in rec.get("events", []):
                hooks.pop(event, None)
        if not hooks and rec.get("container"):
            data.pop("hooks", None)
        owned.pop("hooks", None)
        return data
    if not rec:
        rec = {"container": "hooks" not in data, "events": [], "additions": []}
        owned["hooks"] = rec
    hooks = data.setdefault("hooks", {})
    for event, matcher in (("PreToolUse", ".*"), ("SessionStart", None)):
        child = {"type": "command", "command": hook_cmd(agent), "timeout": 15}
        adopted = False
        entries = hooks.get(event, [])
        for index in range(len(entries) - 1, -1, -1):
            entry = entries[index]
            removed_stale = False
            for old in list(entry.get("hooks", [])):
                if not is_ours({"hooks": [old]}):
                    continue
                if old == child:
                    if entry.get("matcher") == matcher:
                        addition = {"event": event, "child": child,
                                    "shell": {**entry, "hooks": list(entry["hooks"])}}
                        addition["shell"]["hooks"].remove(child)
                        recorded = any(a["event"] == event and a["child"] == child
                                       and a["shell"] == addition["shell"] for a in rec["additions"])
                        if not recorded:
                            for prior in rec["additions"]:
                                if (prior["event"] == event and prior["child"] == child
                                        # Sibling edits do not change the group's identity.
                                        and {k: v for k, v in prior["shell"].items() if k != "hooks"}
                                        == {k: v for k, v in entry.items() if k != "hooks"}):
                                    prior["shell"] = addition["shell"]
                                    recorded = True
                                    break
                        if allow_adoption and not recorded:
                            rec["additions"].append(addition)
                        adopted = adopted or allow_adoption or recorded
                elif old.get("command") != child["command"]:
                    entry["hooks"].remove(old)
                    removed_stale = True
                    rec["additions"] = [a for a in rec["additions"]
                                        if not (a["event"] == event and a["child"] == old)]
            if removed_stale and not entry.get("hooks") and set(entry) <= {"hooks", "matcher"}:
                entries.pop(index)
        if adopted:
            continue
        if event not in hooks:
            rec["events"].append(event)
        entry = {"hooks": [child]}
        if matcher:
            entry["matcher"] = matcher
        hooks.setdefault(event, []).append(entry)
        addition = {"event": event, "child": child, "shell": {**entry, "hooks": []}}
        if addition not in rec["additions"]:
            rec["additions"].append(addition)
    if not rec["additions"]:
        owned.pop("hooks", None)
    return data


def merge_denies(data: dict, uninstall: bool, owned: dict | None = None) -> dict:
    owned = owned if owned is not None else {}
    rec = owned.get("denies", {})
    if uninstall:
        perms = data.get("permissions", {})
        deny = perms.get("deny", [])
        for rule in rec.get("additions", []):
            if rule in deny:
                deny.remove(rule)
        if not deny and rec.get("list"):
            perms.pop("deny", None)
        if not perms and rec.get("container"):
            data.pop("permissions", None)
        owned.pop("denies", None)
        return data
    if not rec:
        rec = {"container": "permissions" not in data,
               "list": "deny" not in data.get("permissions", {}), "additions": []}
        owned["denies"] = rec
    deny = data.setdefault("permissions", {}).setdefault("deny", [])
    for rule in DENY_RULES:
        if rule not in deny:
            deny.append(rule)
            rec["additions"].append(rule)
    if not rec["additions"]:
        owned.pop("denies", None)
    return data


def _merge_settings(path, before, previous, agent, uninstall, denies):
    try:
        owned = json.loads(json.dumps(previous))
        new = merge_hooks(json.loads(json.dumps(before)), agent, uninstall, owned)
        if denies:
            new = merge_denies(new, uninstall, owned)
    except (AttributeError, IndexError, KeyError, TypeError) as error:
        raise InstallConflict(f"{path}: settings or ownership merge conflict: {error}") from error
    return new, owned


def _validate_settings_bytes(path, before, previous, agent, uninstall, denies, settings_absent):
    """Preflight form of the apply step's after-image computation: merge, then
    encode exactly the images apply would write, so unencodable content (for
    example a lone surrogate from an escaped JSON string) refuses here."""
    new, owned = _merge_settings(path, before, previous, agent, uninstall, denies)
    created_file = previous.get("created_file", False)
    if uninstall:
        owned.pop("created_file", None)
    elif settings_absent and new != before:
        owned["created_file"] = True
    remove_settings = uninstall and created_file and not new
    if new != before and not remove_settings:
        _json_text(new).encode("utf-8")
    if owned != previous and owned:
        _json_text(owned).encode("utf-8")


def _read_image(path: str) -> bytes | None:
    try:
        with open(path, 'rb') as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def _settings_object(path, image):
    try:
        data = {} if image is None else json.loads(image.decode('utf-8'))
    except ValueError as error:
        raise InstallConflict(f"{path}: {error}") from error
    if not isinstance(data, dict):
        raise InstallConflict(f"{path}: expected a JSON object")
    return data


def _pending_settings(path, record_path, journal_path):
    journal = _read_image(journal_path)
    if journal is None:
        return None
    try:
        data = json.loads(journal.decode('utf-8'))
        if type(data["version"]) is not int or data["version"] != 1:
            raise ValueError("unsupported version")

        def decode(image):
            if image is None:
                return None
            if not isinstance(image, str):
                raise ValueError("expected a base64 string or null")
            return base64.b64decode(image, validate=True)

        before, after = (
            tuple(decode(data[key][state]) for key in ("settings", "record"))
            for state in ("before", "after")
        )
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        raise InstallConflict(
            f"{journal_path}: malformed settings journal ({error}). "
            f"Preserve copies of {path}, {record_path}, and the journal aside. "
            "Then move the journal aside. Ownership of rules from an interrupted install is unknown."
        ) from error

    files = (path, record_path)
    observed = tuple(_read_image(file) for file in files)
    if observed not in {before, (after[0], before[1]), after}:
        edited = [file for file, current, old, new in zip(files, observed, before, after)
                  if current not in (old, new)]
        raise InstallConflict(
            f"{journal_path}: divergent settings transaction at {', '.join(edited or files)}. "
            f"Preserve copies of {path}, {record_path}, and the journal. "
            "Restore both files from the before images or both from the after images, "
            "removing any file whose chosen image is null. Verify both files match the "
            "chosen pair, then delete the journal and re-apply intended edits from the copies."
        )
    return observed, after


def _settings_step(path: str, agent: str, what_if: bool, uninstall: bool, denies: bool = False) -> bool:
    """Ownership covers hook children and deny rules only; absent records remove nothing."""
    record_path = path + ".pbz-owned.json"
    journal_path = path + ".pbz-txn.json"
    pending = _pending_settings(path, record_path, journal_path)
    settings_reconciled = False
    record_reconciled = False
    if pending is None:
        settings_image, record_image = _read_image(path), _read_image(record_path)
    else:
        observed, after = pending
        settings_image, record_image = after
        if not what_if:
            settings_reconciled = observed[0] != settings_image
            record_reconciled = observed[1] != record_image
            for file, current, image in zip((path, record_path), observed, after):
                if current != image:
                    if file == path and current is not None:
                        backup(file, False)
                    if image is None:
                        os.remove(file)
                    else:
                        atomic_text(file, image)
            os.remove(journal_path)
    before = _settings_object(path, settings_image)
    previous = _settings_object(record_path, record_image)
    new, owned = _merge_settings(path, before, previous, agent, uninstall, denies)
    created_file = previous.get("created_file", False)
    if uninstall:
        owned.pop("created_file", None)
    elif settings_image is None and new != before:
        owned["created_file"] = True
    settings_changed = new != before
    ownership_changed = owned != previous
    remove_settings = uninstall and created_file and not new
    if not what_if and (settings_changed or ownership_changed):
        after_settings = settings_image
        if settings_changed:
            after_settings = None if remove_settings else _json_text(new).encode('utf-8')
        after_record = record_image
        if ownership_changed:
            after_record = _json_text(owned).encode('utf-8') if owned else None

        def images(before, after):
            return {state: None if image is None else base64.b64encode(image).decode('ascii')
                    for state, image in (("before", before), ("after", after))}

        save_json(journal_path, {
            "version": 1,
            "settings": images(settings_image, after_settings),
            "record": images(record_image, after_record),
        }, False)
        if settings_changed:
            backup(path, False)
            if remove_settings:
                os.remove(path)
            else:
                save_json(path, new, False)
        if ownership_changed:
            if owned:
                save_json(record_path, owned, False)
            elif record_image is not None:
                os.remove(record_path)
        os.remove(journal_path)
    changed = settings_changed or settings_reconciled
    _settings_log[path] = (changed, ownership_changed or record_reconciled)
    return changed


def settings_step(path: str, agent: str, what_if: bool, uninstall: bool, denies: bool = False) -> bool:
    with file_lock(path, what_if):
        return _settings_step(path, agent, what_if, uninstall, denies)


def junction(link: str, what_if: bool, uninstall: bool) -> str:
    target = os.path.realpath(SKILL)
    if os.path.lexists(link):
        if os.path.realpath(link) == target:
            if uninstall:
                if what_if:
                    return f"would remove {link}"
                os.rmdir(link)  # removes the junction only
                return f"removed {link}"
            return f"ok {link}"
        if not uninstall:
            return f"SKIP {link} exists and points elsewhere; remove it manually"
        return f"left {link} (not ours)"
    if uninstall:
        return f"absent {link}"
    if what_if:
        return f"would create junction {link} -> {target}"
    os.makedirs(os.path.dirname(link), exist_ok=True)
    try:
        subprocess.run(["cmd", "/c", "mklink", "/J", link, target], check=True, capture_output=True)
    except FileNotFoundError:
        return f"FAILED junction {link} -> {target}: cmd executable missing"
    except subprocess.CalledProcessError as error:
        diagnostic = error.stderr or error.stdout or ""
        if isinstance(diagnostic, bytes):
            diagnostic = diagnostic.decode(errors="replace")
        return f"FAILED junction {link} -> {target}: exit {error.returncode}: {diagnostic.strip()}"
    return f"junction {link} -> {target}"


def _rule_block(path: str, what_if: bool, uninstall: bool) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except FileNotFoundError:
        text = ""
    if text.count(BEGIN) != text.count(END) or text.count(BEGIN) > 1 or (END in text and text.index(END) < text.index(BEGIN)):
        raise InstallConflict(f'{path}: conflicting rule block markers')
    if BEGIN in text and END in text:
        head, rest = text.split(BEGIN, 1)
        tail = rest.split(END, 1)[1].lstrip("\n")
        new = head.rstrip("\n") + ("\n\n" + RULE_BLOCK if not uninstall else "\n") + (("\n" + tail) if tail else "")
    else:
        if uninstall:
            return f"absent {path}"
        new = text.rstrip("\n") + "\n\n" + RULE_BLOCK
    if new == text:
        return f"ok {path}"
    if what_if:
        return f"{'would remove block from' if uninstall else 'would update rule block ->'} {path}"
    backup(path, what_if)
    atomic_text(path, new, what_if)
    return f"{'removed block from' if uninstall else 'rule block ->'} {path}"


def rule_block(path: str, what_if: bool, uninstall: bool) -> str:
    with file_lock(path, what_if):
        return _rule_block(path, what_if, uninstall)


def mcp_args() -> list[str]:
    return ["-I", _platform_path(os.path.join(CANON, "pbz", "cli.py")), "mcp"]


def _ours(args) -> bool:
    if (not isinstance(args, list) or len(args) != 3 or args[0] != "-I"
            or args[2] != "mcp" or not isinstance(args[1], str)):
        return False
    paths = {_platform_path(os.path.join(base, "pbz", "cli.py"))
             for base in [CANON, *LINKS]}
    return _platform_path(args[1]) in paths


def merge_claude_mcp(data: dict, uninstall: bool) -> tuple[dict, str]:
    """mcpServers.pbz in ~/.claude.json (user scope, like `claude mcp add --scope user`)."""
    servers = data.get("mcpServers", {})
    if not isinstance(servers, dict):
        return data, "SKIP conflict mcpServers (not an object)"
    cur = servers.get(MCP_NAME)
    if MCP_NAME in servers:
        entry_name = f"mcpServers.{MCP_NAME}"
        if not isinstance(cur, dict):
            return data, f"SKIP conflict {entry_name} (not an object)"
        if (set(cur) - {"type", "command", "args", "env"} or cur.get("env", {}) != {}
                or cur.get("type", "stdio") != "stdio"
                or ("command" in cur and not isinstance(cur["command"], str))):
            return data, f"SKIP conflict {entry_name} (host-owned configuration)"
        if not _ours(cur.get("args")):
            return data, f"SKIP {entry_name} exists and is not ours"
    if uninstall:
        if cur is None:
            return data, "absent"
        servers.pop(MCP_NAME)
        if servers:
            data["mcpServers"] = servers
        else:
            data.pop("mcpServers", None)
        return data, "removed"
    entry = {"type": "stdio", "command": python_exe(), "args": mcp_args(), "env": {}}
    if cur == entry:
        return data, "ok"
    data["mcpServers"] = {**servers, MCP_NAME: entry}
    return data, "registered"


def _toml_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)  # a JSON string is a valid TOML basic string


# Keep strings and comments whole so their brackets and newlines never
# affect statement boundaries. The document is parsed before scanning.
_TOML_TOKENS = re.compile(
    r'"{3}(?:\\[\s\S]|"(?!"")|[^"\\])*"{3,5}'
    r"|'{3}(?:'(?!'')|[^'])*'{3,5}"
    r'|"(?:\\.|[^"\\\r\n])*"'
    r"|'[^'\r\n]*'"
    r'|#[^\r\n]*|\r?\n|[^\t ]'
)


def _toml_statements(text):
    start = None
    depth = 0
    for match in _TOML_TOKENS.finditer(text):
        token = match[0]
        if token.startswith("#"):
            continue
        if token in ("\n", "\r\n"):
            if start is not None and depth == 0:
                yield start, match.end()
                start = None
            continue
        if start is None:
            start = text.rfind("\n", 0, match.start()) + 1
        if token == "[":
            depth += 1
        elif token == "]":
            depth -= 1
    if start is not None:
        yield start, len(text)


def _toml_registration_spans(text, loads):
    """Return each registration table's path and statement spans."""
    target = ("mcp_servers", MCP_NAME)
    regions = []
    region = None
    for start, end in _toml_statements(text):
        statement = text[start:end]
        if statement.lstrip(" \t").startswith("["):
            # Parsing just the header decodes quoted and escaped keys.
            node = loads(statement)
            path = []
            while node:
                key, node = next(iter(node.items()))
                path.append(key)
                if isinstance(node, list):
                    node = node[0]
            region = None
            if tuple(path[:2]) == target:
                region = [(start, end)]
                regions.append((tuple(path), region))
        elif region is not None:
            region.append((start, end))
    return regions


def merge_codex_toml(text: str, uninstall: bool) -> tuple[str, str]:
    """[mcp_servers.pbz] in ~/.codex/config.toml, edited as text (stdlib has no TOML writer)."""
    import tomllib

    entry_name = f"mcp_servers.{MCP_NAME}"
    unlocated = f"SKIP conflict {entry_name} (cannot be located)"
    # Reuse one NaN value so unchanged NaNs compare equal in parsed containers.
    nan = float("nan")

    def parse_float(value):
        return nan if value.lstrip("+-") == "nan" else float(value)

    def loads(source):
        return tomllib.loads(source, parse_float=parse_float)

    try:
        parsed = loads(text)
    except tomllib.TOMLDecodeError as error:
        return text, f"SKIP config.toml parse conflict: {error}"
    servers = parsed.get("mcp_servers", {})
    if not isinstance(servers, dict):
        return text, f"SKIP conflict {entry_name} (mcp_servers is not a table)"
    current = servers.get(MCP_NAME)
    desired = {"command": python_exe(), "args": mcp_args()}
    fields = {
        "command": f'command = {_toml_str(desired["command"])}',
        "args": f'args = [{", ".join(_toml_str(arg) for arg in desired["args"])}]',
    }
    if MCP_NAME not in servers:
        if uninstall:
            return text, "absent"
        separator = "" if not text or text.endswith("\n") else "\n"
        new = text + separator + f"[{entry_name}]\n" + "\n".join(fields.values()) + "\n"
        action = "registered"
    else:
        if not isinstance(current, dict):
            return text, f"SKIP conflict {entry_name} (not a table)"
        try:
            regions = _toml_registration_spans(text, loads)
        except tomllib.TOMLDecodeError:
            return text, unlocated
        if not regions:
            return text, unlocated
        for path, _ in regions:
            if len(path) > 2:
                return text, f"SKIP conflict {entry_name}.{path[2]} (host-owned table)"
        if len(regions) != 1:
            return text, unlocated
        extras = sorted(current.keys() - desired.keys())
        if extras:
            return text, f"SKIP conflict {entry_name}.{extras[0]} (host-owned key/table)"
        if any(isinstance(value, dict) for value in current.values()):
            return text, f"SKIP conflict {entry_name} (host-owned table)"
        if "command" in current and not isinstance(current["command"], str):
            return text, f"SKIP conflict {entry_name}.command (host-owned key/table)"
        if not _ours(current.get("args")):
            return text, f"SKIP [{entry_name}] exists and is not ours"
        if not uninstall and current == desired:
            return text, "ok"

        _, (header, *assignments) = regions[0]
        keys = []
        try:
            for start, end in assignments:
                keys.extend(loads(text[start:end]))
        except tomllib.TOMLDecodeError:
            return text, unlocated
        if len(assignments) != len(keys) or sorted(keys) != sorted(current):
            return text, unlocated

        # Splice only statements belonging to the registration.
        parts = []
        offset = 0
        for (start, end), key in zip([header, *assignments], [None, *keys]):
            parts.append(text[offset:start])
            if not uninstall:
                statement = text[start:end]
                if key is not None and current[key] != desired[key]:
                    newline = "\r\n" if statement.endswith("\r\n") else "\n"
                    statement = fields[key] + newline
                parts.append(statement)
                if key is None and "command" not in current:
                    newline = "\r\n" if statement.endswith("\r\n") else "\n"
                    parts.append(fields["command"] + newline)
            offset = end
        parts.append(text[offset:])
        new = "".join(parts)
        action = "removed" if uninstall else "updated"

    try:
        result = loads(new)
    except tomllib.TOMLDecodeError:
        return text, unlocated
    if uninstall:
        servers.pop(MCP_NAME)
        if not servers and "mcp_servers" not in result:
            parsed.pop("mcp_servers")
    else:
        parsed.setdefault("mcp_servers", {})[MCP_NAME] = desired
    if result != parsed:
        return text, unlocated
    return new, action


def mcp_step(what_if: bool, uninstall: bool) -> list[str]:
    how = _mcp_preflight_skips.get(CLAUDE_JSON)
    if how is None:
        how = update_json(CLAUDE_JSON, lambda data: merge_claude_mcp(data, uninstall), what_if)
    claude_line = f"{how} mcpServers.{MCP_NAME} -> {CLAUDE_JSON}"
    _mcp_log[:] = [claude_line]
    codex_how = _mcp_preflight_skips.get(CODEX_CONFIG)
    if codex_how is None:
        codex_how = update_toml(CODEX_CONFIG, uninstall, what_if)
    return [claude_line, f"{codex_how} [mcp_servers.{MCP_NAME}] -> {CODEX_CONFIG}"]


def _settings_targets():
    return ((CLAUDE_SETTINGS, "claude", True), (CODEX_HOOKS, "codex", False))


def _preflight(uninstall, with_mcp):
    problems = []
    path_refusal = None
    rule_conflicts = {}
    mcp_conflicts = {}
    pending_journals = {}

    def check(step, path, validate):
        try:
            return validate()
        except Exception as error:
            problems.append((step, f"{path}: {type(error).__name__}: {error}", True))
            return None

    if not uninstall:
        for relative in ("SKILL.md", "pbz/guard.py", "pbz/cli.py"):
            path = os.path.join(SKILL, relative)
            if not os.path.isfile(path):
                problems.append(("skill files", f"{path}: required skill file missing", True))
        try:
            _refuse_spaced_paths()
        except SystemExit as error:
            path_refusal = error
            problems.append(("hook paths", str(error), True))
        target = os.path.realpath(SKILL)
        for link in LINKS:
            if os.path.lexists(link) and os.path.realpath(link) != target:
                problems.append(("junction", f"{link} exists and points elsewhere; remove it manually", True))

    for path, agent, denies in _settings_targets():
        step = f"{agent} hook settings ({path})"
        ownership_path = path + ".pbz-owned.json"
        journal_path = path + ".pbz-txn.json"
        pending = check(step, journal_path, lambda: _pending_settings(path, ownership_path, journal_path))
        if pending is None:
            settings_absent = not os.path.exists(path)
            before = check(step, path, lambda: _load_object(path))
            previous = check(step, ownership_path, lambda: _load_object(ownership_path))
        else:
            pending_journals[path] = journal_path
            settings_image, record_image = pending[1]
            settings_absent = settings_image is None
            before = check(step, path, lambda: _settings_object(path, settings_image))
            previous = check(step, ownership_path, lambda: _settings_object(ownership_path, record_image))
        if before is not None and previous is not None and (uninstall or path_refusal is None):
            check(step, path, lambda: _validate_settings_bytes(
                path, before, previous, agent, uninstall, denies, settings_absent))

    for path in RULE_FILES:
        try:
            _rule_block(path, True, uninstall)
        except Exception as error:
            detail = f"{path}: {type(error).__name__}: {error}"
            marker_conflict = (isinstance(error, InstallConflict)
                               and str(error) == f"{path}: conflicting rule block markers")
            if marker_conflict:
                rule_conflicts[path] = detail
            problems.append(("rule block", detail, not marker_conflict))

    if with_mcp or uninstall:
        data = check("Claude MCP registration", CLAUDE_JSON, lambda: _load_object(CLAUDE_JSON))
        if data is not None:
            def merged_claude_mcp():
                merged = merge_claude_mcp(json.loads(json.dumps(data)), uninstall)
                if merged[0] != data:
                    _json_text(merged[0]).encode("utf-8")
                return merged

            result = check("Claude MCP registration", CLAUDE_JSON, merged_claude_mcp)
            if result is not None and (how := result[1]).startswith("SKIP "):
                mcp_conflicts[CLAUDE_JSON] = how
                problems.append(("Claude MCP registration", f"{CLAUDE_JSON}: {how}", False))
        text = check("Codex MCP registration", CODEX_CONFIG, lambda: _read_toml(CODEX_CONFIG))
        if text is not None:
            result = check("Codex MCP registration", CODEX_CONFIG, lambda: merge_codex_toml(text, uninstall))
            if result is not None and (how := result[1]).startswith("SKIP "):
                mcp_conflicts[CODEX_CONFIG] = how
                problems.append(("Codex MCP registration", f"{CODEX_CONFIG}: {how}", False))

    return problems, path_refusal, rule_conflicts, mcp_conflicts, pending_journals


def _line_state(line):
    return {
        "SKIP": "conflict",
        "FAILED": "failed",
        "ok": "unchanged",
        "left": "unchanged",
        "absent": "absent",
        "removed": "removed",
        "would": "planned",
    }.get(line.split(" ", 1)[0], "changed")


def _main(operations, errors, report_json) -> None:
    args = sys.argv[1:]
    for token in args:
        if token not in FLAGS:
            errors.append(f"unknown argument {token!r}; documented flags: {', '.join(FLAGS)}")
            if not report_json:
                print(f"REFUSE {errors[-1]}")
            return

    what_if = "--what-if" in args
    uninstall = "--uninstall" in args
    with_mcp = "--mcp" in args
    _settings_log.clear()

    def record(step, state, detail, line=None):
        if what_if and state in ("changed", "removed"):
            state = "planned"
        operations.append({"step": step, "state": state, "detail": detail})
        if not report_json:
            print(" ", detail if line is None else line)

    problems, path_refusal, rule_conflicts, mcp_conflicts, pending_journals = _preflight(uninstall, with_mcp)
    if any(fatal for _, _, fatal in problems):
        for step, detail, _ in problems:
            errors.append(detail)
            if report_json:
                record(step, "conflict", detail)
            elif path_refusal is None or step != "hook paths":
                print(f"REFUSE {detail}")
        if path_refusal is not None and not report_json:
            raise path_refusal
        return

    if not report_json:
        print(("WHAT-IF: " if what_if else "") + ("uninstall" if uninstall else "install") + f" {NAME} from {SKILL}")
    for link in LINKS:
        line = junction(link, what_if, uninstall)
        record("junction", _line_state(line), line)
    if any(operation["state"] in ("conflict", "failed") for operation in operations):
        for step, detail, _ in problems:
            record(step, "conflict", detail, f"REFUSE {detail}")
        return

    for path, agent, denies in _settings_targets():
        step = f"{agent} hook settings ({path})"
        if what_if and path in pending_journals:
            record(step, "planned", f"would reconcile settings journal {pending_journals[path]}")
        try:
            if denies:
                changed = settings_step(path, agent, what_if, uninstall, denies=True)
            else:
                changed = settings_step(path, agent, what_if, uninstall)
        except OSError as error:
            detail = f"{path}: {type(error).__name__}: {error}"
            errors.append(detail)
            record(step, "failed", detail, f"FAILED {detail}")
            return
        changed, ownership_changed = _settings_log.pop(path, (changed, False))
        if changed:
            line = f"hooks + deny rules -> {path}" if denies else f"hooks -> {path} (trust them once in Codex with /hooks)"
            detail = line
        elif ownership_changed:
            action = "would update ownership record" if what_if else "ownership record"
            line = f"{action} -> {path}"
            detail = "ownership record only"
        else:
            detail = line = f"ok {path}"
        record(step, "changed" if changed or ownership_changed else "unchanged",
               detail, line)

    for path in RULE_FILES:
        if path in rule_conflicts:
            detail = rule_conflicts[path]
            record("rule block", "conflict", detail, f"REFUSE {detail}")
            continue
        line = rule_block(path, what_if, uninstall)
        record("rule block", _line_state(line), line)
    if with_mcp or uninstall:
        def record_registration(step, line):
            state = _line_state(line)
            if what_if and state in ("changed", "removed"):
                how, _, rest = line.partition(" ")
                verb = {"registered": "register", "updated": "update", "removed": "remove"}.get(how, how)
                line = f"would {verb} {rest}"
            record(step, state, line)

        _mcp_log.clear()
        _mcp_preflight_skips.update(mcp_conflicts)
        try:
            lines = mcp_step(what_if, uninstall)
        except (Exception, SystemExit):
            for line in _mcp_log:
                record_registration("Claude MCP registration", line)
            raise
        finally:
            _mcp_preflight_skips.clear()
        for step, line in zip(("Claude MCP registration", "Codex MCP registration"), lines):
            record_registration(step, line)

    if not report_json and not uninstall and not any(
        operation["state"] in ("failed", "conflict") for operation in operations
    ):
        print(f"  hook command: {hook_cmd('claude')}")
        if with_mcp:
            print(f"  mcp server: {python_exe()} {' '.join(mcp_args())}  (Claude Code alternative: "
                  f"claude mcp add --scope user {MCP_NAME} -- {python_exe()} {' '.join(mcp_args())})")


def main() -> int:
    report_json = "--report-json" in sys.argv[1:]
    operations = []
    errors = []
    failed = False
    try:
        _main(operations, errors, report_json)
    except InstallConflict as error:
        errors.append(str(error))
        if not report_json:
            print(f"REFUSE {error}")
    except SystemExit as error:
        if not report_json:
            raise
        errors.append(str(error))
    except Exception as error:
        if not report_json:
            raise
        failed = True
        errors.append(f"{type(error).__name__}: {error}")

    states = {operation["state"] for operation in operations}
    if failed or "failed" in states:
        result = "failed"
    elif errors or "conflict" in states:
        result = "conflict"
    else:
        result = "ok"
    if report_json:
        print(json.dumps({"operations": operations, "result": result, "errors": errors}))
    return int(result != "ok")


if __name__ == "__main__":
    sys.exit(main())
