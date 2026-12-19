"""Power BI Desktop control without screenshots: find, open, close, reload, engine port."""
from __future__ import annotations

import json
import ntpath
import os
import re
import subprocess
import time

from .common import TOOLS_BIN, PbzError, Project, child_env, engine_call


def _env_kwargs() -> dict[str, dict[str, str]]:
    """Pass stripped child env when PBZ_UNSAFE is present, preserving default-off test doubles."""
    if any(k == "PBZ_UNSAFE" or (os.name == "nt" and k.upper() == "PBZ_UNSAFE") for k in os.environ):
        return {"env": child_env()}
    return {}

BRIDGE = os.path.join(TOOLS_BIN, "powerbi-desktop.cmd")


class _DeadlineExceeded(Exception):
    """Internal signal: a positive wait budget expired before a conclusive probe."""


class _DeadlineBeforeProbe(_DeadlineExceeded):
    """Budget exhausted before the next probe started; prior conclusive
    evidence remains valid, unlike expiration during a probe."""


# Deadline threading (A-desktop-1): for wait > 0 a single monotonic deadline
# caps every timeout-capable blocking probe at min(default, remaining),
# checked before and after each probe; a result returning at or after the
# deadline is expiration, not a usable observation. Synchronous residuals
# cannot be bounded in-process and are not hidden: os.startfile, the bridge
# existence check in bridge_status, the local port-file read in engine_port
# (deadline-checked immediately before and after), and process-launch
# overhead generally. Worst case is the requested wait plus scheduling slack
# plus those residuals. deadline=None preserves the unbounded defaults, which
# is also the exact wait=0 contract.
def _check_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise _DeadlineExceeded


def _timeout_for(default: float, deadline: float | None) -> tuple[float, bool]:
    """(effective timeout, capped by the deadline) for one blocking probe."""
    if deadline is None:
        return default, False
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _DeadlineBeforeProbe
    return min(default, remaining), remaining <= default


def _is_windows() -> bool:
    return os.name == "nt"


_LAUNCH_WINERRORS = {2, 3, 5, 193, 1920, 267}


def _is_launch_failure(exc: BaseException) -> bool:
    """True only for a classified pre-execution CreateProcess failure.

    A present winerror in the creation-code set is the only qualifying
    shape, at baseline recovery entry and candidate advancement alike.
    Errno-only errors and TimeoutExpired-context errors (the subprocess
    kill path after a started script timed out) never qualify.
    """
    if not isinstance(exc, OSError):
        return False
    if isinstance(exc.__context__, subprocess.TimeoutExpired):
        return False
    return getattr(exc, "winerror", None) in _LAUNCH_WINERRORS


def _eligible_candidate(path: str) -> str | None:
    """Normalized fully qualified non-alias candidate path, or None."""
    cleaned = path.strip().strip('"').strip()
    if not cleaned:
        return None
    drive, tail = ntpath.splitdrive(cleaned)
    if not drive or not tail.startswith(("\\", "/")):
        return None
    if drive.startswith("\\\\"):
        if len([part for part in drive.split("\\") if part]) < 2:
            return None
    elif not (len(drive) == 2 and drive[1] == ":"):
        return None
    normalized = ntpath.normpath(cleaned)
    parts = [part.lower() for part in normalized.replace("/", "\\").split("\\")]
    if "windowsapps" in parts:
        return None
    return normalized


def _resolve_recovery_candidates(environ, isfile) -> list[str]:
    """Explicit real PowerShell executables for recovery, in defined order.

    Pure function of injected inputs plus ntpath. Never raises; each
    filesystem probe is individually guarded. No cache, no lock:
    discovery runs per recovery entry on the failure path only.
    """
    env = {}
    try:
        for key, value in dict(environ).items():
            env.setdefault(str(key).lower(), value)
    except Exception:
        return []

    def roots(name):
        value = env.get(name.lower())
        return [value] if isinstance(value, str) and value else []

    path_entries = [entry.strip().strip('"').strip()
                    for entry in str(env.get("path") or "").split(";") if entry.strip()]
    groups = []
    groups.append([ntpath.join(entry, "pwsh.exe") for entry in path_entries])
    fixed = []
    for root_name in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
        for root in roots(root_name):
            fixed.append(ntpath.join(root, "PowerShell", "7", "pwsh.exe"))
    groups.append(fixed)
    groups.append([ntpath.join(entry, "powershell.exe") for entry in path_entries])
    system = []
    for root in roots("SystemRoot") or roots("WINDIR"):
        system.append(ntpath.join(root, "System32", "WindowsPowerShell", "v1.0",
                                  "powershell.exe"))
    groups.append(system)

    candidates = []
    seen = set()
    for group in groups:
        for raw in group:
            candidate = _eligible_candidate(raw)
            if candidate is None:
                continue
            key = ntpath.normcase(candidate)
            if key in seen:
                continue
            try:
                if not isfile(candidate):
                    continue
            except Exception:
                continue
            seen.add(key)
            candidates.append(candidate)
    return candidates


def _bounded_cleanup(proc) -> None:
    """Kill and reap with a bounded wait; never block indefinitely."""
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.communicate(timeout=5)
    except Exception:
        pass


def _recover_ps(script: str, timeout: int, deadline: float | None) -> str | None:
    """Explicit-path recovery after a classified baseline launch failure."""
    candidates = _resolve_recovery_candidates(os.environ, os.path.isfile)
    _check_deadline(deadline)
    for exe in candidates:
        try:
            effective, capped = _timeout_for(timeout, deadline)
        except _DeadlineBeforeProbe:
            raise _DeadlineExceeded from None
        start = time.monotonic()
        try:
            proc = subprocess.Popen([exe, "-NoProfile", "-NonInteractive",
                                     "-Command", script],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    **_env_kwargs())
        except OSError as exc:
            if _is_launch_failure(exc) and time.monotonic() - start < effective:
                continue
            _check_deadline(deadline)
            return None
        refreshed = effective - (time.monotonic() - start)
        if refreshed <= 0:
            _bounded_cleanup(proc)
            _check_deadline(deadline)
            return None
        try:
            stdout, _stderr = proc.communicate(timeout=refreshed)
        except subprocess.TimeoutExpired:
            _bounded_cleanup(proc)
            if capped:
                raise _DeadlineExceeded from None
            _check_deadline(deadline)
            return None
        except Exception:
            _bounded_cleanup(proc)
            _check_deadline(deadline)
            return None
        _check_deadline(deadline)
        if proc.returncode != 0:
            return None
        return stdout.decode("utf-8", errors="replace")
    _check_deadline(deadline)
    return None


def _ps(script: str, timeout: int = 60, deadline: float | None = None) -> str | None:
    """Run a PowerShell snippet. None when PowerShell is missing or the process fails.

    An empty string is a successful run with no output. Callers must not treat None as that.
    With a deadline, each executable attempt recomputes the remaining budget,
    so the pwsh-to-powershell fallback cannot consume the budget twice; a
    probe expiring at or past the deadline raises _DeadlineExceeded instead
    of returning None, while an ordinary failure before it still returns None.

    The baseline bare-name sequence runs first, exactly as before. Only a
    classified pre-execution launch failure on Windows (present winerror
    creation code, surfacing before the attempt effective timeout elapsed)
    enters explicit-path recovery; every other outcome is terminal.
    """
    attempted = False
    for exe in ("pwsh", "powershell"):
        try:
            effective, capped = _timeout_for(timeout, deadline)
        except _DeadlineBeforeProbe:
            if attempted:
                raise _DeadlineExceeded from None
            raise
        attempted = True
        start = time.monotonic()
        try:
            p = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script],
                               capture_output=True, timeout=effective, **_env_kwargs())
        except FileNotFoundError as exc:
            if exe == "pwsh":
                continue
            if _is_windows() and _is_launch_failure(exc) \
                    and time.monotonic() - start < effective:
                return _recover_ps(script, timeout, deadline)
            _check_deadline(deadline)
            return None
        except subprocess.TimeoutExpired:
            if capped:
                raise _DeadlineExceeded from None
            _check_deadline(deadline)
            return None
        except OSError as exc:
            if _is_windows() and _is_launch_failure(exc) \
                    and time.monotonic() - start < effective:
                return _recover_ps(script, timeout, deadline)
            _check_deadline(deadline)
            return None
        _check_deadline(deadline)
        if p.returncode != 0:
            return None
        return p.stdout.decode("utf-8", errors="replace")
    _check_deadline(deadline)
    return None


def _json_list(text: str) -> list:
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        raise PbzError("ENGINE_UNAVAILABLE", "Desktop process probe failed")
    return data if isinstance(data, list) else [data]


def processes(deadline: float | None = None) -> list[dict]:
    """PBIDesktop.exe processes with their command lines (file paths are metadata)."""
    out = _ps("$ErrorActionPreference = 'Stop'; Get-CimInstance Win32_Process -Filter \"Name='PBIDesktop.exe'\" | "
              "Select-Object ProcessId, CommandLine | ConvertTo-Json -Compress", deadline=deadline)
    if out is None:
        raise PbzError("ENGINE_UNAVAILABLE", "Desktop process probe failed")
    if not out.strip():
        return []
    result = [{"pid": int(p["ProcessId"]), "cmd": p.get("CommandLine") or ""} for p in _json_list(out)]
    _check_deadline(deadline)
    return result


def _dirty_state(inst: dict) -> bool | None:
    """Retain unknown; a missing bridge capability is never proof of clean state."""
    values = [inst[k] for k in ("hasUnsavedChanges", "unsaved", "isDirty") if isinstance(inst.get(k), bool)]
    return True if True in values else False if values else None


def bridge_status(deadline: float | None = None) -> list[dict]:
    _check_deadline(deadline)
    if not os.path.exists(BRIDGE):
        _check_deadline(deadline)
        return []
    effective, capped = _timeout_for(60, deadline)
    try:
        p = subprocess.run([BRIDGE, "status"], capture_output=True, timeout=effective, **_env_kwargs())
    except subprocess.TimeoutExpired:
        if capped:
            raise _DeadlineExceeded from None
        _check_deadline(deadline)
        return []
    except (subprocess.SubprocessError, OSError):
        _check_deadline(deadline)
        return []
    _check_deadline(deadline)
    if p.returncode != 0:
        return []
    try:
        data = json.loads(p.stdout.decode("utf-8", errors="replace") or "{}")
    except ValueError:
        _check_deadline(deadline)
        return []
    insts = data.get("instances") if isinstance(data, dict) else None
    out = []
    for inst in insts or []:
        if not isinstance(inst, dict):
            continue
        pid = inst.get("pid") or inst.get("processId")
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            continue
        if pid <= 0:
            continue
        paths = [str(v) for k, v in inst.items() if isinstance(v, str) and re.search(r"(?i)path|file", k)]
        out.append({"pid": int(pid) if pid else None, "paths": paths,
                    "unsaved": _dirty_state(inst)})
    _check_deadline(deadline)
    return out


def _norm(p: str) -> str:
    return os.path.normcase(os.path.normpath(p.strip().strip('"')))


def find_instance(project: Project, deadline: float | None = None) -> dict | None:
    target = _norm(project.pbip)
    matches: dict[int, dict] = {}
    for inst in bridge_status(deadline=deadline):
        if any(_norm(p) == target for p in inst["paths"]):
            matches[inst["pid"]] = {"pid": inst["pid"], "via": "bridge", "unsaved": inst["unsaved"]}
    for proc in processes(deadline=deadline):
        args = [quoted or bare for quoted, bare in re.findall(r'"([^"]*)"|(\S+)', proc["cmd"])]
        if any(_norm(arg) == target for arg in args):
            matches.setdefault(proc["pid"], {"pid": proc["pid"], "via": "process", "unsaved": None})
    _check_deadline(deadline)
    if len(matches) > 1:
        raise PbzError("AMBIGUOUS_DESKTOP", "multiple Desktop instances match this project; close the extra instance")
    return next(iter(matches.values()), None)


def engine_port(pid: int, deadline: float | None = None) -> int | None:
    """Port of the msmdsrv.exe started by this PBIDesktop process."""
    out = _ps("Get-CimInstance Win32_Process -Filter \"Name='msmdsrv.exe'\" | "
              "Select-Object ProcessId, ParentProcessId, CommandLine | ConvertTo-Json -Compress",
              deadline=deadline)
    if out is None:
        raise PbzError("ENGINE_UNAVAILABLE", "Desktop process probe failed")
    if not out.strip():
        return None
    for m in _json_list(out):
        if int(m.get("ParentProcessId") or 0) != pid:
            continue
        cmd = m.get("CommandLine") or ""
        mm = re.search(r'-s\s+"([^"]+)"', cmd) or re.search(r"-s\s+(\S+)", cmd)
        if mm:
            pf = os.path.join(mm.group(1), "msmdsrv.port.txt")
            # The port-file read itself has no timeout (synchronous
            # residual); it is deadline-checked immediately before and after.
            _check_deadline(deadline)
            try:
                with open(pf, "rb") as f:
                    raw = f.read()
            except OSError:
                raw = None
            _check_deadline(deadline)
            if raw is not None:
                encoding = "utf-16-le" if raw.startswith(b"\xff\xfe") or raw[1:2] == b"\x00" else "utf-8"
                digits = raw.decode(encoding, errors="replace").strip(" \t\r\n\ufeff\x00")
                if re.fullmatch("[0-9]{1,5}", digits) and 1 <= int(digits) <= 65535:
                    return int(digits)
        ports = _ps(f"Get-NetTCPConnection -OwningProcess {int(m['ProcessId'])} -State Listen -ErrorAction "
                    "SilentlyContinue | Select-Object -ExpandProperty LocalPort", deadline=deadline)
        if ports is None:
            raise PbzError("ENGINE_UNAVAILABLE", "Desktop process probe failed")
        if not ports.strip():
            continue
        nums = {int(x) for x in ports.split() if re.fullmatch("[0-9]{1,5}", x) and 1 <= int(x) <= 65535}
        if nums:
            _check_deadline(deadline)
            return nums.pop() if len(nums) == 1 else None
    _check_deadline(deadline)
    return None


def _instance_status(project: Project, inst: dict | None, ready: bool = False) -> dict:
    if not inst:
        return {"verb": "desktop", "project": project.name, "open": False, "engine": "NOT_READY"}
    return {"verb": "desktop", "project": project.name, "open": True, "pid": inst.get("pid"),
            "via": inst.get("via"), "unsaved_changes": inst.get("unsaved"),
            "engine": "READY" if ready else "NOT_READY"}


def _ready(project: Project, inst: dict | None, deadline: float | None = None) -> bool:
    port = engine_port(inst["pid"], deadline=deadline) if inst and inst.get("pid") else None
    if not port:
        return False
    effective, _capped = _timeout_for(30, deadline)
    res = engine_call("connect", {"private_dir": project.ws.private, "port": port}, timeout=effective)
    _check_deadline(deadline)
    return res.get("ok") is True


def status(project: Project) -> dict:
    inst = find_instance(project)
    return _instance_status(project, inst, _ready(project, inst))


def open_(project: Project, wait: int = 240) -> dict:
    # wait > 0: the deadline starts before the initial probe and bounds every
    # blocking probe. wait <= 0: deadline stays None, preserving the current
    # zero-wait contract exactly (default probe timeouts, one loop pass, an
    # early READY returned before any deadline check).
    deadline = time.monotonic() + wait if wait > 0 else None
    unset = object()
    last_conclusive: object = unset  # instance dict, or None for conclusively absent
    launch_pending = False
    already_open = False

    def timeout_response() -> dict:
        if launch_pending or last_conclusive is unset:
            # Never established, or launched but no instance established yet:
            # omit open/pid rather than claim an unestablished fact.
            return {"verb": "desktop", "project": project.name, "engine": "NOT_READY",
                    "result": "TIMEOUT", "action": "timeout"}
        return {**_instance_status(project, last_conclusive),  # type: ignore[arg-type]
                "result": "TIMEOUT", "action": "timeout"}

    try:
        inst = find_instance(project, deadline=deadline)
        _check_deadline(deadline)
        last_conclusive = inst
        already_open = inst is not None
        if not already_open:
            # Launch only after conclusive absence with budget remaining; an
            # inconclusive (deadline-expired) discovery never launches.
            _check_deadline(deadline)
            launch_pending = True
            # File association supports the Store build as well as the desktop
            # build. os.startfile cannot be bounded in-process (residual).
            os.startfile(project.pbip)
            _check_deadline(deadline)
        while True:
            _check_deadline(deadline)
            inst = find_instance(project, deadline=deadline)
            _check_deadline(deadline)
            if inst is not None:
                last_conclusive = inst
                launch_pending = False
            elif not launch_pending:
                # Established-then-absent (or still absent pre-launch expiry):
                # the last conclusive observation supplies the status. While
                # a launch is pending, absence does not clear launch_pending.
                last_conclusive = None
            ready = _ready(project, inst, deadline=deadline)
            _check_deadline(deadline)
            if ready:
                return {**_instance_status(project, inst, True), "result": "READY",
                        "action": "already_open" if already_open else "opened"}
            if deadline is None:
                return {**_instance_status(project, inst), "result": "TIMEOUT", "action": "timeout"}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return timeout_response()
            time.sleep(min(2, remaining))
    except _DeadlineExceeded:
        return timeout_response()


def close(project: Project, wait: int = 60) -> dict:
    # wait > 0: the deadline starts before the initial probe and bounds the
    # close request and every alive probe. wait <= 0: deadline stays None,
    # preserving all four zero-wait outcomes and fields exactly, including
    # the affirmative-alive WAITING_ON_DIALOG exempt from expiration rules.
    deadline = time.monotonic() + wait if wait > 0 else None
    unknown_hint = "Desktop close could not be confirmed. It may still be open."
    try:
        inst = find_instance(project, deadline=deadline)
        _check_deadline(deadline)
    except _DeadlineExceeded:
        # Expiry during initial discovery: omit open/pid.
        return {"verb": "desktop", "project": project.name,
                "action": "unknown", "result": "UNKNOWN", "hint": unknown_hint}
    if not inst:
        return {"verb": "desktop", "project": project.name, "open": False,
                "action": "not_open", "result": "NOT_OPEN"}
    # A close request cannot save or dismiss a modal. Never force-kill Desktop.
    pid = int(inst["pid"])

    def unknown() -> dict:
        return {"verb": "desktop", "project": project.name, "open": True, "pid": pid,
                "action": "unknown", "result": "UNKNOWN", "hint": unknown_hint}

    def waiting() -> dict:
        return {"verb": "desktop", "project": project.name, "open": True,
                "action": "WAITING_ON_DIALOG", "result": "WAITING_ON_DIALOG", "reason": "UNKNOWN",
                "hint": "Desktop did not close. Ask the user to inspect pending dialogs; no dialog contents were read."}

    try:
        _ps(f"$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; if ($p) {{ [void]$p.CloseMainWindow() }}",
            deadline=deadline)
        _check_deadline(deadline)
    except _DeadlineExceeded:
        # Expiry during (or immediately after) the close request: delivery
        # cannot be confirmed, and no pending dialog is inferred.
        return unknown()
    alive_confirmed = False
    while True:
        if deadline is not None and time.monotonic() >= deadline:
            # Budget exhausted before another probe starts: WAITING only
            # after confirmed-alive evidence, otherwise UNKNOWN.
            return waiting() if alive_confirmed else unknown()
        try:
            alive = _ps(
                f"$errs = $null; $p = Get-Process -Id {pid} -ErrorAction SilentlyContinue -ErrorVariable errs; "
                f"if ($p) {{ 'alive' }} elseif ($errs | Where-Object {{ $_.FullyQualifiedErrorId -notlike 'NoProcessFoundForGivenId*' }}) {{ exit 1 }}",
                deadline=deadline)
            _check_deadline(deadline)
        except _DeadlineBeforeProbe:
            # Budget exhausted before this probe started: confirmed-alive
            # evidence stands (WAITING_ON_DIALOG); without it, UNKNOWN.
            return waiting() if alive_confirmed else unknown()
        except _DeadlineExceeded:
            # A probe expiring without a conclusive result (including a
            # first affirmative returning at or after expiration) is
            # UNKNOWN: the process may have exited while it ran.
            return unknown()
        if alive is None:
            return unknown()
        if not alive:
            return {"verb": "desktop", "project": project.name, "open": False,
                    "action": "closed", "result": "CLOSED"}
        if deadline is None:
            return waiting()
        alive_confirmed = True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return waiting()
        time.sleep(min(2, remaining))


def reload(project: Project) -> str:
    """Legacy string contract, with fail-closed dirty-state checks at the operation boundary."""
    inst = find_instance(project)
    if not inst or not os.path.exists(BRIDGE):
        return "NOT_AVAILABLE"
    if inst.get("unsaved") is True:
        return "DESKTOP_DIRTY"
    if inst.get("unsaved") is not False:
        return "DESKTOP_STATE_UNKNOWN"
    try:
        p = subprocess.run([BRIDGE, "reload", "--pid", str(inst["pid"])], capture_output=True, timeout=180,
                           **_env_kwargs())
        data = json.loads(p.stdout.decode("utf-8", errors="replace") or "{}")
    except (ValueError, subprocess.SubprocessError, OSError):
        return "RELOAD_FAILED"
    ok = p.returncode == 0 and isinstance(data, dict) and data.get("ok") is True and not data.get("error")
    return "RELOADED" if ok else "RELOAD_FAILED"


def require_port(project: Project) -> int:
    """Engine port of the Desktop instance holding this project, cross-checked against its tables."""
    inst = find_instance(project)
    if not inst or not inst.get("pid"):
        raise PbzError("ENGINE_UNAVAILABLE", "open the project in Desktop first (`pbz desktop open`)")
    port = engine_port(int(inst["pid"]))
    if not port:
        raise PbzError("ENGINE_UNAVAILABLE", "Desktop is open but its engine port was not found yet")
    res = engine_call("connect", {"private_dir": project.ws.private, "port": port}, timeout=120)
    if not res.get("ok"):
        klass = res.get("class")
        raise PbzError(klass if isinstance(klass, str) else "ENGINE_UNAVAILABLE",
                       "engine did not accept the connection")
    from . import tmdl
    expected = set(tmdl.load_model(os.path.join(project.model_dir, "definition")).tables)
    live = set(res.get("tables", []))
    live_user = {t for t in live if not t.startswith(("LocalDateTable_", "DateTableTemplate_"))}
    expected_user = {t for t in expected if not t.startswith(("LocalDateTable_", "DateTableTemplate_"))}
    if not expected_user or live_user != expected_user:
        raise PbzError("ENGINE_MISMATCH", "the open model's tables differ from this project; refusing to query it")
    return port
