"""The audit log: one JSON line per gateway decision, hash-chained.

Rule from the design doc: the log proves what happened without becoming a
second copy of the personal data. So we record argument *names*, never
argument *values*, and field names removed, never their contents.

Tamper evidence
- Every entry carries `seq` (0, 1, 2, ...) and `prev`, the SHA-256 of the
  entry before it. Changing, deleting, reordering or inserting any line breaks
  the chain from that point on, and `verify` names the first broken line.
- A hash chain alone can be rewritten end to end by someone who can write the
  file. Two things stop that:
  1. An optional secret key (`--log-key`). Each entry then also carries a MAC
     (HMAC-SHA256 of its hash), which can't be recomputed without the key.
     Keep the key somewhere the log's writers can read but log readers can't.
  2. Anchoring. `verify` prints the head hash; record it somewhere else
     (a ticket, a second system). `verify --anchor HASH` later proves every
     entry up to that point is still there, unchanged.
- Retention pruning removes old entries from the start of the log and appends
  a `retention_prune` entry recording exactly what was removed, so pruning is
  itself verifiable and can't be used to hide a quiet deletion. It refuses to
  run when something looks wrong (a clock in the future, more than half the
  log going at once, or a call still waiting for review) unless forced, and a
  forced prune says so in its entry.

Human review
- A data-changing call whose outcome is unknown (it timed out, or the tool
  server disconnected) is logged with `outcome_unknown`. `open_reviews` lists
  the ones nobody has signed off yet; `resolve_review` appends a
  `review_resolved` entry naming the reviewer, so the sign-off is part of the
  same tamper-evident chain.

File safety
- Owner-only (0600), never opened through a symlink, regular files only.
- Appends from several processes are serialized with a lock file, so two
  sessions writing at once can't fork the chain.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

LOG_FILE_MODE = 0o600
"""Owner read/write only. The log holds no personal data, but it is still
evidence about what agents did, so other users on the machine can't read it."""

GENESIS = "0" * 64
"""The `prev` of the very first entry in a log."""

CHAIN_FIELDS = ("seq", "prev", "mac")
"""Fields the log adds itself. An event can't set them."""

FUTURE_SKEW = timedelta(minutes=5)
"""prune refuses a log whose newest entry is further in the future than this: the clock is probably wrong."""

MAX_PRUNE_SHARE = 0.5
"""prune refuses to remove more than this share of the log in one run, unless forced."""

MAX_NOTE_CHARS = 500

MIN_KEY_BYTES = 32
MAX_KEY_BYTES = 4096
MAX_LINE_BYTES = 1_000_000

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_APPEND_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW
"""O_NOFOLLOW: if someone plants a symlink where the log should be, opening
fails instead of writing into (and re-permissioning) whatever it points at."""

fcntl: Any
try:  # POSIX: lock across processes. Windows falls back to an in-process lock.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


class AuditLogError(Exception):
    """The log can't be safely written or read. OtterGate must stop, not carry on unlogged."""


_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def open_regular(path: Path, flags: int, *, must_own: bool = False, mode: int = LOG_FILE_MODE) -> int:
    """Open `path` safely: never through a symlink, only a regular file, never hanging.

    - O_NOFOLLOW: a planted symlink can't redirect us to another file.
    - O_NONBLOCK: a planted named pipe (FIFO) can't make the open wait forever;
      the file type is checked right after, and only then is the descriptor
      switched back to normal (blocking) mode.
    - must_own: refuse a file owned by another user (they could hold its lock,
      or have written its contents). Root-owned files are accepted.
    """
    try:
        fd = os.open(path, flags | _NOFOLLOW | _NONBLOCK, mode)
    except IsADirectoryError:
        raise PermissionError(f"not a regular file: {path}") from None
    except OSError as err:
        if path.is_symlink():
            raise PermissionError(f"refusing to use a symlink: {path}") from None
        if err.errno == errno.ENXIO:  # a FIFO with no reader, opened for writing
            raise PermissionError(f"not a regular file: {path}") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"not a regular file: {path}")
        if must_own and sys.platform != "win32" and st.st_uid not in (os.geteuid(), 0):
            raise PermissionError(f"{path} is owned by another user")
        if _NONBLOCK and fcntl is not None:
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~_NONBLOCK)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_checked(path: Path, flags: int, *, must_own: bool = False) -> int:
    return open_regular(path, flags, must_own=must_own)


def _open_log(path: Path) -> int:
    return _open_checked(path, _APPEND_FLAGS, must_own=True)


def canonical(entry: dict[str, Any]) -> bytes:
    """The exact bytes that get hashed: sorted keys, no spaces, UTF-8."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(entry: dict[str, Any]) -> str:
    """SHA-256 of an entry, not counting its MAC."""
    body = {k: v for k, v in entry.items() if k != "mac"}
    return hashlib.sha256(canonical(body)).hexdigest()


def _mac(key: bytes, digest: str) -> str:
    return hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


class _LineTooLong(ValueError):
    pass


def _bounded_lines(f) -> Iterator[bytes]:
    """Lines of a binary file, never reading more than MAX_LINE_BYTES for one line."""
    while True:
        line = f.readline(MAX_LINE_BYTES + 2)
        if not line:
            return
        if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
            raise _LineTooLong("line too long")
        yield line


def parse_line(line: bytes | str) -> dict[str, Any]:
    """Parse one log line strictly. Raises ValueError on anything odd."""
    if isinstance(line, bytes):
        if len(line) > MAX_LINE_BYTES:
            raise ValueError("line too long")
        line = line.decode("utf-8")
    entry = json.loads(line, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    if not isinstance(entry, dict):
        raise ValueError("not an object")
    return entry


# --- Keys ---------------------------------------------------------------------

def load_key(path: str | os.PathLike) -> bytes:
    """Read a log key, refusing anything another user could read or swap."""
    path = Path(path)
    try:
        fd = _open_checked(path, os.O_RDONLY)
    except FileNotFoundError:
        raise AuditLogError(f"log key not found: {path}") from None
    except PermissionError as err:
        raise AuditLogError(str(err)) from None
    try:
        st = os.fstat(fd)
        if sys.platform != "win32":
            if st.st_mode & 0o077:
                raise AuditLogError(f"log key {path} must be readable by its owner only; run: chmod 600 {path}")
            if st.st_uid not in (os.geteuid(), 0):
                raise AuditLogError(f"log key {path} is owned by another user")
        data = os.read(fd, MAX_KEY_BYTES + 1)
    finally:
        os.close(fd)
    key = data.strip()
    if not (MIN_KEY_BYTES <= len(key) <= MAX_KEY_BYTES):
        raise AuditLogError(f"log key must be {MIN_KEY_BYTES} to {MAX_KEY_BYTES} bytes")
    return key


def generate_key(path: str | os.PathLike) -> None:
    """Write a new random key, owner-only. Never overwrites an existing file."""
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(secrets.token_hex(32) + "\n")


# --- Writing ------------------------------------------------------------------

def _last_line(fd: int) -> bytes | None:
    """The last non-empty line of an open file, read from the end."""
    end = os.lseek(fd, 0, os.SEEK_END)
    if end == 0:
        return None
    chunk = 8192
    buf = b""
    pos = end
    while pos > 0:
        step = min(chunk, pos)
        pos -= step
        os.lseek(fd, pos, os.SEEK_SET)
        buf = os.read(fd, step) + buf
        stripped = buf.rstrip(b"\n")
        if b"\n" in stripped:
            return stripped.rsplit(b"\n", 1)[1]
        if len(buf) > MAX_LINE_BYTES + chunk:
            raise AuditLogError("last log line is too long")
    stripped = buf.rstrip(b"\n")
    return stripped or None


def _check_folder(folder: Path) -> None:
    """Whoever can write to the log's folder can swap the log; refuse that, unless the folder is sticky (like /tmp)."""
    if sys.platform == "win32":
        return
    mode = os.stat(folder).st_mode
    if mode & (stat.S_IWGRP | stat.S_IWOTH) and not mode & stat.S_ISVTX:
        raise PermissionError(f"audit log folder {folder} is writable by other users; run: chmod go-w {folder}")


class AuditLog:
    def __init__(self, path: str | Path, key: bytes | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _check_folder(self.path.parent)
        self.key = key
        self._thread_lock = threading.Lock()
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        # Create the file owner-only, and tighten it if it already exists.
        fd = _open_log(self.path)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, LOG_FILE_MODE)
        finally:
            os.close(fd)
        # Refuse to start on a log whose last entry we can't chain from.
        with self._locked():
            self._tail()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with self._thread_lock:
            if fcntl is None:  # pragma: no cover
                yield
                return
            fd = _open_checked(self._lock_path, os.O_RDWR | os.O_CREAT, must_own=True)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def _tail(self) -> tuple[str, int]:
        """(hash of the last entry, its seq + 1), or the genesis values for an empty log."""
        fd = _open_checked(self.path, os.O_RDONLY, must_own=True)
        try:
            last = _last_line(fd)
        finally:
            os.close(fd)
        if last is None:
            return GENESIS, 0
        try:
            entry = parse_line(last)
            seq = entry["seq"]
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
                raise ValueError("bad seq")
        except (ValueError, KeyError, UnicodeDecodeError) as err:
            raise AuditLogError(f"can't continue the audit log: its last line is not a valid entry ({err})") from None
        if self.key is not None:
            mac = entry.get("mac")
            if not isinstance(mac, str) or not hmac.compare_digest(mac, _mac(self.key, entry_hash(entry))):
                raise AuditLogError("can't continue the audit log: its last entry fails the key check")
        return entry_hash(entry), seq + 1

    def record(self, **event: Any) -> dict:
        try:
            with self._locked():
                return self._append_locked(event)
        except AuditLogError:
            raise
        except OSError as err:  # the lock file couldn't be opened or locked
            raise AuditLogError(f"can't write the audit log: {err.strerror or err}") from None

    def _append_locked(self, event: dict[str, Any]) -> dict:
        """Append one entry. The caller holds the lock."""
        clash = set(event) & {*CHAIN_FIELDS, "ts"}
        if clash:
            raise ValueError(f"events can't set {sorted(clash)}")
        try:
            prev, seq = self._tail()
            entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                     **event, "seq": seq, "prev": prev}
            if self.key is not None:
                entry["mac"] = _mac(self.key, entry_hash(entry))
            with os.fdopen(_open_log(self.path), "ab") as f:
                f.write(canonical(entry) + b"\n")
                f.flush()
                os.fsync(f.fileno())
        except AuditLogError:
            raise
        except OSError as err:
            raise AuditLogError(f"can't write the audit log: {err.strerror or err}") from None
        return entry

    def _read_verified_locked(self) -> tuple[list[bytes], list[dict]]:
        """Read the whole log and verify it. The caller holds the lock."""
        try:
            with self.path.open("rb") as f:
                lines = list(_bounded_lines(f))
        except _LineTooLong:
            raise AuditLogError("the log fails verification: a line is too long") from None
        report = verify_lines(lines, key=self.key)
        if not report.ok:
            raise AuditLogError(f"the log fails verification: line {report.line}: {report.problem}")
        entries = [parse_line(raw.rstrip(b"\n")) for raw in lines]
        if self.key is None and any("mac" in e for e in entries):
            raise AuditLogError("this log is signed; pass its key (--log-key) so new entries are signed too")
        return lines, entries

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open("rb") as f:
            return [parse_line(line) for line in _bounded_lines(f) if line.strip()]


# --- Verifying ----------------------------------------------------------------

@dataclass
class Report:
    ok: bool
    entries: int = 0
    head: str = GENESIS
    problem: str | None = None
    line: int | None = None
    notes: list[str] = field(default_factory=list)


def verify_log(path: str | Path, key: bytes | None = None, anchor: str | None = None) -> Report:
    """Verify the log file at `path`. See `verify_lines`."""
    path = Path(path)
    try:
        fd = _open_checked(path, os.O_RDONLY)
    except (FileNotFoundError, PermissionError) as err:
        return Report(ok=False, problem=f"can't open the log: {err}")
    with os.fdopen(fd, "rb") as f:
        try:
            return verify_lines(_bounded_lines(f), key=key, anchor=anchor)
        except _LineTooLong:
            return Report(ok=False, problem="a line is too long to be a log entry")


def verify_lines(lines: Iterator[bytes] | list[bytes], key: bytes | None = None, anchor: str | None = None) -> Report:
    """Walk the chain and report the first broken line, if any.

    Checks every line is a strictly valid entry, `seq` counts up by one,
    `prev` matches the hash of the entry before, and (with a key) every MAC.
    A log that starts after entry 0 must say why: a later `retention_prune`
    entry has to record exactly what was removed.
    """
    report = Report(ok=True)
    first: dict[str, Any] | None = None
    prunes: list[dict[str, Any]] = []
    expected_prev: str | None = None
    expected_seq: int | None = None
    anchor_seen = anchor is None
    unkeyed_macs = False

    def broken(line_no: int, why: str) -> Report:
        return Report(ok=False, entries=report.entries, head=report.head, problem=why, line=line_no)

    for line_no, raw in enumerate(lines, start=1):
        if not raw.strip():
            return broken(line_no, "blank line")
        try:
            entry = parse_line(raw.rstrip(b"\n"))
        except (ValueError, UnicodeDecodeError) as err:
            return broken(line_no, f"not a valid entry ({err})")
        seq, prev = entry.get("seq"), entry.get("prev")
        if not isinstance(seq, int) or isinstance(seq, bool) or not isinstance(prev, str):
            return broken(line_no, "missing or invalid seq/prev")
        if not isinstance(entry.get("ts"), str) or not isinstance(entry.get("event"), str):
            return broken(line_no, "missing ts or event")
        try:
            datetime.fromisoformat(entry["ts"])
        except ValueError:
            return broken(line_no, "timestamp isn't a valid date")
        if first is None:
            first = entry
            if seq == 0 and prev != GENESIS:
                return broken(line_no, "first entry doesn't start the chain")
        else:
            if seq != expected_seq:
                return broken(line_no, f"expected entry #{expected_seq}, found #{seq} (missing, extra or reordered lines)")
            if prev != expected_prev:
                # seq is in order, so nothing was removed here: line_no - 1 was edited
                # (or this line's link to it was).
                return broken(line_no - 1, f"line {line_no - 1} was changed (line {line_no} no longer matches it)")
        digest = entry_hash(entry)
        if key is not None:
            mac = entry.get("mac")
            if not isinstance(mac, str) or not hmac.compare_digest(mac, _mac(key, digest)):
                return broken(line_no, "fails the key check (changed, forged, or written with a different key)")
        elif "mac" in entry:
            unkeyed_macs = True
        if entry["event"] == "retention_prune":
            prunes.append(entry)
        if anchor is not None and hmac.compare_digest(digest, anchor):
            anchor_seen = True
        expected_prev, expected_seq = digest, seq + 1
        report.entries += 1
        report.head = digest

    if first is not None and first["seq"] != 0:
        explained = any(
            p.get("removed_through_seq") == first["seq"] - 1 and p.get("removed_head") == first["prev"]
            for p in prunes
        )
        if not explained:
            return broken(1, "log starts mid-chain and no retention_prune entry explains what was removed")
        report.notes.append(f"entries before #{first['seq']} were removed by retention pruning, as recorded")
    if not anchor_seen:
        return broken(report.entries, "anchored entry not found: the log was cut short or rewritten")
    if unkeyed_macs:
        report.notes.append("entries carry MACs; pass the key to check them too")
    if key is None and anchor is None:
        report.notes.append("without a key, a change to the last entry or a cut-short log is only caught with --anchor")
    return report


# --- Retention ----------------------------------------------------------------

class PruneRefused(AuditLogError):
    """prune found something odd and stopped. `--force` overrides it, and the prune entry records that."""


def _aware(ts: str) -> datetime:
    value = datetime.fromisoformat(ts)
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def prune(log: AuditLog, retention_days: int, now: datetime | None = None, force: bool = False) -> int:
    """Remove entries older than `retention_days` from the start of the log.

    Refuses to touch a log that doesn't verify: pruning must never destroy
    evidence of tampering. Also refuses, unless `force`, when:
    - the newest entry is more than 5 minutes in the future (a wrong clock
      would make prune delete the wrong things),
    - one run would remove more than half of the log, or all of it,
    - an entry it would remove is a call still waiting for human review.
    Appends a `retention_prune` entry recording what was removed (and which
    checks were overridden), and swaps the file in atomically. Returns entries removed.
    """
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=retention_days)
    with log._locked():
        # Read once, then verify and rewrite those exact bytes: nothing can change in between.
        try:
            lines, entries = log._read_verified_locked()
        except AuditLogError as err:
            raise AuditLogError(f"refusing to prune: {err}") from None
        if not entries:
            return 0
        problems: list[str] = []
        if max(_aware(e["ts"]) for e in entries) > now + FUTURE_SKEW:
            problems.append("future_timestamp")
        removed = 0
        for entry in entries:
            if entry["event"] == "retention_prune" or _aware(entry["ts"]) >= cutoff:
                break
            removed += 1
        if removed == 0:
            if problems and not force:
                raise PruneRefused("refusing to prune: the newest entry is in the future (check the clock); "
                                   "use --force to override")
            return 0
        last_removed = entries[removed - 1]
        if removed == len(entries):
            problems.append("removes_everything")
        elif removed > len(entries) * MAX_PRUNE_SHARE:
            problems.append("removes_over_half")
        waiting = [e["seq"] for e in open_reviews(entries) if e["seq"] <= last_removed["seq"]]
        if waiting:
            problems.append("unresolved_reviews")
        if problems and not force:
            why = {
                "future_timestamp": "the newest entry is in the future (check the clock)",
                "removes_everything": f"it would remove every entry ({removed})",
                "removes_over_half": f"it would remove {removed} of {len(entries)} entries, more than half",
                "unresolved_reviews": f"entries waiting for review would be removed: {waiting[:10]}",
            }
            raise PruneRefused("refusing to prune: " + "; ".join(why[p] for p in problems)
                               + ". Use --force to override; the prune entry will record it.")
        kept = lines[removed:]
        last = entries[-1]
        marker = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": "retention_prune",
            "retention_days": retention_days,
            "removed_count": removed,
            "removed_through_seq": last_removed["seq"],
            "removed_head": entry_hash(last_removed),
            "seq": last["seq"] + 1,
            "prev": entry_hash(last),
        }
        if force:
            marker["forced"] = True
            marker["overrode"] = problems
        if log.key is not None:
            marker["mac"] = _mac(log.key, entry_hash(marker))
        fd, tmp = tempfile.mkstemp(dir=log.path.parent, prefix=f".{log.path.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as f:  # mkstemp creates the file owner-only (0600)
                f.writelines(kept)
                f.write(canonical(marker) + b"\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, log.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return removed


# --- Human review -------------------------------------------------------------

def open_reviews(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Data-changing calls with an unknown outcome that nobody has signed off yet."""
    resolved = {e.get("resolves") for e in entries if e.get("event") == "review_resolved"}
    return [e for e in entries
            if e.get("event") == "tool_call" and e.get("outcome") == "outcome_unknown"
            and e.get("seq") not in resolved]


def resolve_review(log: AuditLog, seq: int, note: str, reviewer: str) -> dict:
    """Sign off one `outcome_unknown` call: append a `review_resolved` entry.

    The log must verify first. The note is free text a person typed, so it's
    masked like a tool result: an email or card number in it never lands in the log.
    """
    from ottergate.minimize import Masked, mask_text, strip_invisible

    cleaned = strip_invisible(note).strip()
    if not 1 <= len(cleaned) <= MAX_NOTE_CHARS:
        raise ValueError(f"the note must be 1 to {MAX_NOTE_CHARS} characters")
    found = Masked()
    masked_note = mask_text(cleaned, found)
    with log._locked():
        _, entries = log._read_verified_locked()
        target = next((e for e in open_reviews(entries) if e["seq"] == seq), None)
        if target is None:
            raise ValueError(f"entry #{seq} isn't a call waiting for review")
        event: dict[str, Any] = dict(event="review_resolved", resolves=seq, session=target.get("session"),
                                     tool=target.get("tool"), reviewer=reviewer, note=masked_note)
        if found.counts:
            event["note_masked"] = found.counts
        return log._append_locked(event)


def is_ottergate_log(path: str | Path) -> bool:
    """True if `path` is empty or every line is an OtterGate audit entry.

    Used before the demo clears a log, so `--log` can never wipe an
    unrelated file by mistake.
    """
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        return False
    try:
        with path.open("rb") as f:
            for line in f:
                if not line.strip():
                    continue
                entry = parse_line(line.rstrip(b"\n"))
                if not ("event" in entry and "ts" in entry):
                    return False
    except (UnicodeDecodeError, ValueError):
        return False
    return True
