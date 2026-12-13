"""Single-host file lock from the public Harmonizer runtime."""
from __future__ import annotations
import errno
import json
import os
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def utc_now_str() -> str:
    return datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reject_symlink_chain(path: Path, stop_at: Path) -> None:
    cur = path
    stop = stop_at.resolve()
    while True:
        if cur.is_symlink() or getattr(os.path, "isjunction", lambda _: False)(cur):
            raise ValueError(f"Refusing redirected symlink path: {cur}")
        if cur == stop or cur.parent == cur:
            break
        cur = cur.parent


def create_exclusive_json(path: Path, payload: dict[str, Any]) -> None:
    """Publish a complete message exactly once, including for concurrent readers."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".message-", suffix=".tmp")
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        if os.name == "nt":
            os.rename(tmp, path)  # Windows rename refuses an existing destination.
        else:
            os.link(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _try_guard(fd: int) -> bool:
    """Try one process-scoped lock on a stable file. Closing the handle releases it."""
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
            return False
        raise
    return True


@contextmanager
def file_lock(lock_path: Path, *, timeout_sec: float = 10.0, stale_sec: float = 60.0) -> Iterator[None]:
    """Single-host lock. A live holder keeps ownership regardless of elapsed time."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    guard = lock_path.with_name(lock_path.name + ".guard")
    _reject_symlink_chain(guard, lock_path.parent)
    deadline = time.monotonic() + timeout_sec
    marker = {"pid": os.getpid(), "utc": utc_now_str(), "kernel_guard": True}
    # Keep the guard inode stable across acquisitions. The adjacent JSON exists only
    # while occupied and also keeps older O_EXCL clients from claiming a busy slot.
    with guard.open("a+b") as handle:
        handle.seek(0)
        while not _try_guard(handle.fileno()):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out waiting for lock {lock_path}")
            time.sleep(0.02)
        while True:
            try:
                create_exclusive_json(lock_path, marker)
                break
            except FileExistsError:
                _reject_symlink_chain(lock_path, lock_path.parent)
                try:
                    old = json.loads(lock_path.read_text(encoding="utf-8"))
                    age = time.time() - lock_path.stat().st_mtime
                except FileNotFoundError:
                    continue
                except (ValueError, UnicodeError):
                    old, age = {}, 0
                if isinstance(old, dict) and old.get("kernel_guard") is True:
                    # Only a dead guarded process can have left a marker at this point.
                    lock_path.unlink(missing_ok=True)
                    continue
                if time.monotonic() >= deadline:
                    detail = " (legacy marker; confirm its owner has stopped)" if age >= stale_sec else ""
                    raise TimeoutError(f"Timed out waiting for lock {lock_path}{detail}")
                time.sleep(0.02)
        try:
            yield
        finally:
            lock_path.unlink(missing_ok=True)
