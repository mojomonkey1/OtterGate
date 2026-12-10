"""The audit log: one JSON line per gateway decision.

Rule from the design doc: the log proves what happened without becoming a
second copy of the personal data. So we record argument *names*, never
argument *values*, and (later) field names removed, never their contents.

Milestone 4 adds hash chaining so edits are detectable. For now it's a plain
append-only JSONL file.
"""

from __future__ import annotations

import json
import os
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOG_FILE_MODE = 0o600
"""Owner read/write only. The log holds no personal data, but it is still
evidence about what agents did, so other users on the machine can't read it."""

_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
"""O_NOFOLLOW: if someone plants a symlink where the log should be, opening
fails instead of writing into (and re-permissioning) whatever it points at."""


def _open_log(path: Path) -> int:
    """Open the log for appending: never through a symlink, only a regular file."""
    try:
        fd = os.open(path, _OPEN_FLAGS, LOG_FILE_MODE)
    except OSError as err:
        if path.is_symlink():
            raise PermissionError(f"refusing to write audit log through a symlink: {path}") from None
        raise err
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise PermissionError(f"audit log path is not a regular file: {path}")
    return fd


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        # Create the file owner-only, and tighten it if it already exists.
        fd = _open_log(self.path)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, LOG_FILE_MODE)
        finally:
            os.close(fd)

    def record(self, **event: Any) -> dict:
        entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **event}
        line = json.dumps(entry, sort_keys=True)
        with self._lock:
            with os.fdopen(_open_log(self.path), "a", encoding="utf-8") as f:
                f.write(line + "\n")
        return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]


def is_ottergate_log(path: str | Path) -> bool:
    """True if `path` is empty or every line is an OtterGate audit entry.

    Used before the demo clears a log, so `--log` can never wipe an
    unrelated file by mistake.
    """
    path = Path(path)
    if not path.is_file():
        return False
    try:
        with path.open(encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                entry = json.loads(line)
                if not (isinstance(entry, dict) and "event" in entry and "ts" in entry):
                    return False
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return True
