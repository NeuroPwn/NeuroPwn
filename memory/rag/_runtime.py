"""Explicit fail-closed binding to a real active native runtime."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib,json,os
from pathlib import Path
class RuntimeUnavailable(RuntimeError):pass
def file_sha256(path:Path)->str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(8*1024**2),b''):h.update(b)
    return h.hexdigest()
@dataclass(frozen=True)
class RuntimeSettings:
    root:Path
    generation:str
    manifest_sha256:str
    pointer_sha256:str
    startup_timeout_seconds:float=600
    @classmethod
    def from_file(cls,path:Path|str|None=None)->'RuntimeSettings':
        value=path or os.environ.get('NEUROPWN_RAG_CONFIG') or Path(__file__).resolve().parents[2]/'config/runtime.json'
        if not value:raise RuntimeUnavailable('Set NEUROPWN_RAG_CONFIG to an explicit reviewed runtime JSON; no database/demo fallback exists')
        p=Path(value).expanduser()
        p=p.resolve()
        if not p.is_file():raise RuntimeUnavailable('Reviewed runtime configuration file unavailable; no fallback')
        d=json.loads(p.read_text(encoding='utf-8'))
        allowed={'runtime_root','generation','expected_manifest_sha256','expected_active_pointer_sha256','startup_timeout_seconds','mode','experimental_options'}
        if set(d)-allowed or d.get('experimental_options') is not False or d.get('mode')!='PRODUCTION_DEFAULTS_READ_ONLY':raise RuntimeUnavailable('Only active production-default read-only configuration is accepted')
        root=Path(d['runtime_root'])
        if not root.is_absolute():root=p.parent/root
        if not root.is_dir():raise RuntimeUnavailable('Configured runtime directory unavailable; no fallback')
        return cls(root.resolve(),d['generation'],d['expected_manifest_sha256'],d['expected_active_pointer_sha256'],float(d.get('startup_timeout_seconds',600)))

