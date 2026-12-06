"""Local process-safe publication ownership and generation reader pins.

Locks are kernel-owned and released on process exit. Lock files are permanent
coordination names, never PID-based ownership claims or data assets.
"""
from __future__ import annotations

from contextlib import contextmanager
from enum import Enum
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Iterator


class ReferenceState(str, Enum):
    REFERENCED = "REFERENCED"
    UNREFERENCED = "UNREFERENCED"
    UNKNOWN = "UNKNOWN"


_registry_lock = threading.Lock()
_threads: dict[tuple[int, str], threading.RLock] = {}
_local = threading.local()


def _windows_lock(stream: Any, *, shared: bool = False, unlock: bool = False) -> None:
    import ctypes
    from ctypes import wintypes
    import msvcrt
    class Overlapped(ctypes.Structure):
        _fields_ = [('Internal',ctypes.c_size_t),('InternalHigh',ctypes.c_size_t),
                    ('Offset',wintypes.DWORD),('OffsetHigh',wintypes.DWORD),('hEvent',wintypes.HANDLE)]
    kernel = ctypes.WinDLL('kernel32',use_last_error=True)
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(stream.fileno()))
    overlap = Overlapped()
    if unlock:
        function = kernel.UnlockFileEx
        function.argtypes = [wintypes.HANDLE,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,ctypes.POINTER(Overlapped)]
        result = function(handle,0,1,0,ctypes.byref(overlap))
    else:
        function = kernel.LockFileEx
        function.argtypes = [wintypes.HANDLE,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,wintypes.DWORD,ctypes.POINTER(Overlapped)]
        result = function(handle,1 | (0 if shared else 2),0,1,0,ctypes.byref(overlap))
    if not result:
        error = ctypes.get_last_error()
        if error == 33:
            raise BlockingIOError('Lock range busy')
        raise ctypes.WinError(error)


def _file_lock(stream: Any, *, shared: bool, blocking: bool) -> None:
    stream.seek(0)
    if os.name == "nt":
        _windows_lock(stream,shared=shared)
    else:
        import fcntl
        mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
        fcntl.flock(stream.fileno(), mode | (0 if blocking else fcntl.LOCK_NB))


def _unlock(stream: Any) -> None:
    stream.seek(0)
    if os.name == "nt":
        _windows_lock(stream,unlock=True)
    else:
        import fcntl
        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


@contextmanager
def asset_lock(root: Path, name: str, *, shared: bool = False,
               timeout: float = 120.0) -> Iterator[None]:
    directory = root.resolve()/'.publication-locks'
    directory.mkdir(exist_ok=True)
    key = hashlib.sha256(name.encode()).hexdigest()
    path = directory/(key+'.lock')
    # Open/create without truncating an existing lock byte.
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(fd, 'r+b', buffering=0) as stream:
        # Windows permits byte-range locks beyond EOF. Leaving new files empty
        # avoids racing an initialization write against a first reader's lock.
        deadline = time.monotonic()+timeout
        while True:
            try:
                _file_lock(stream, shared=shared, blocking=False)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f'Ownership busy: {name}') from exc
                time.sleep(.02)
        try:
            yield
        finally:
            _unlock(stream)


def _pointer_identity(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return None


@contextmanager
def writer_lease(root: Path, *, timeout: float = 120.0) -> Iterator[None]:
    """Serialize supported producers and retention, reentrant in one thread."""
    root = root.resolve()
    key = (os.getpid(), os.path.normcase(str(root)))
    with _registry_lock:
        gate = _threads.setdefault(key, threading.RLock())
    if not gate.acquire(timeout=timeout):
        raise TimeoutError('Publication ownership busy in this process')
    states = getattr(_local, 'states', None)
    if states is None:
        states = _local.states = {}
    try:
        if key in states:
            yield
            return
        with asset_lock(root, 'publication', timeout=timeout):
            indexes = root/'data/indexes'
            pointers = {p.name:_pointer_identity(p) for p in indexes.glob('*.json')}
            states[key] = pointers
            try:
                yield
            finally:
                del states[key]
    finally:
        gate.release()


def require_expected_parent(root: Path, pointer_file: str = 'active.json') -> None:
    key = (os.getpid(), os.path.normcase(str(root.resolve())))
    pointers = getattr(_local, 'states', {}).get(key)
    if pointers is None:
        raise RuntimeError('Publication requires writer ownership')
    if _pointer_identity(root/'data/indexes'/pointer_file) != pointers.get(pointer_file):
        raise RuntimeError('Active parent changed during publication; retry from the new parent')


def record_published_parent(root: Path, pointer_file: str = 'active.json') -> None:
    key = (os.getpid(), os.path.normcase(str(root.resolve())))
    getattr(_local, 'states', {})[key][pointer_file] = _pointer_identity(root/'data/indexes'/pointer_file)


def serialized_writer(function: Any) -> Any:
    @wraps(function)
    def owned(root: Path, *args: Any, **kwargs: Any) -> Any:
        with writer_lease(Path(root)):
            return function(root, *args, **kwargs)
    return owned


def generation_pin(root: Path, generation: str, *, exclusive: bool = False,
                   timeout: float = 120.0) -> Any:
    return asset_lock(root, 'generation:'+generation, shared=not exclusive, timeout=timeout)


def object_pin(root: Path, path: Path, *, exclusive: bool = False, timeout: float = 120.0) -> Any:
    return asset_lock(root, 'object:'+os.path.normcase(str(path.resolve())),
                      shared=not exclusive, timeout=timeout)


def reference_state(root: Path, *, generation: str | None = None,
                    asset: Path | None = None, ignore_generation: str | None = None) -> ReferenceState:
    """Unknown or unreadable reference inventories never authorize deletion."""
    indexes = root/'data/indexes'
    unknown = False
    try:
        try:
            inventory = list(indexes.iterdir())
        except FileNotFoundError:
            return ReferenceState.UNREFERENCED
        pointers = [p for p in inventory if p.suffix=='.json']
        directories = [p for p in inventory if p.name.startswith('generation-')]
        for path in pointers:
            try:
                if path.is_symlink():
                    unknown = True
                    continue
                value = json.loads(path.read_text(encoding='utf-8'))
                if not isinstance(value, dict):
                    unknown = True
                elif generation and generation in (value.get('generation'), value.get('previous_generation')):
                    return ReferenceState.REFERENCED
                elif (not isinstance(value.get('generation'),str) or
                        not isinstance(value.get('manifest_hash'),str) or
                        not (indexes/value['generation']/'manifest.json').is_file()):
                    unknown = True
            except (OSError, ValueError):
                unknown = True
        for directory in directories:
            if directory.name == ignore_generation:
                continue
            if generation and directory.name == generation:
                continue
            try:
                if directory.is_symlink():
                    unknown = True
                    continue
                value = json.loads((directory/'manifest.json').read_text(encoding='utf-8'))
                if not isinstance(value, dict) or value.get('format') not in (1, 2):
                    unknown = True
                    continue
                if (not isinstance(value.get('files'),dict) or
                        not isinstance(value.get('mapping'),list) or
                        not isinstance(value.get('snapshots'),list)):
                    unknown = True
                    continue
                recovery = value.get('recovery') or {}
                if generation and (value.get('parent_generation') == generation or
                        isinstance(recovery, dict) and recovery.get('predecessor_generation') == generation):
                    return ReferenceState.REFERENCED
                stores = value.get('stores')
                if value['format'] == 2 and not isinstance(stores, dict):
                    unknown = True
                    continue
                if isinstance(stores, dict):
                    for meta in stores.values():
                        if not isinstance(meta, dict) or not isinstance(meta.get('path'), str):
                            unknown = True
                            continue
                        path = (root/meta['path']).resolve()
                        if asset is not None and path == asset.resolve():
                            return ReferenceState.REFERENCED
                        if generation and (meta.get('source_generation') == generation or
                                path.is_relative_to((indexes/generation).resolve())):
                            return ReferenceState.REFERENCED
                elif asset is not None and (directory/'metadata.sqlite').resolve() == asset.resolve():
                    return ReferenceState.REFERENCED
            except (OSError, ValueError, TypeError):
                unknown = True
    except OSError:
        unknown = True
    return ReferenceState.UNKNOWN if unknown else ReferenceState.UNREFERENCED
