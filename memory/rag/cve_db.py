"""Team-compatible database adapter over native manifest resolution/SQLite APIs."""
from __future__ import annotations
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator,Any
import sqlite3
from ._runtime import RuntimeSettings,RuntimeUnavailable,file_sha256

def resolve_assets(settings:RuntimeSettings)->dict[str,Any]:
    # Native pointer verification must precede its unindexed fallback resolver.
    from intelligence.storage.descriptor import read_generation_pointer,resolve_active_database_paths
    pointer_path=settings.root/'data/indexes/active.json'
    if not pointer_path.is_file() or file_sha256(pointer_path)!=settings.pointer_sha256:raise RuntimeUnavailable('Active pointer missing or changed; refusing fallback/activation')
    directory,pointer,manifest=read_generation_pointer(settings.root)
    if pointer['generation']!=settings.generation or pointer['manifest_hash']!=settings.manifest_sha256:raise RuntimeUnavailable('Configured generation does not match current active generation')
    if file_sha256(directory/'manifest.json')!=settings.manifest_sha256:raise RuntimeUnavailable('Active manifest hash differs')
    if manifest.get('backend')=='numpy-fixture' or manifest.get('encoder',{}).get('fixture'):raise RuntimeUnavailable('Synthetic/demo assets cannot serve the team production interface')
    assets=resolve_active_database_paths(settings.root)
    if assets['format']!=2:raise RuntimeUnavailable('Reviewed real format-2 asset binding required')
    for key in ('structured_db','knowledge_db','graph_db'):
        path=assets[key]
        if not path.is_file():raise RuntimeUnavailable('Required native store unavailable: '+key)
    # Format-2 chunk/vector bindings live in the manifest, not mapping.json.
    for key in ('index.faiss','vectors.npy'):
        if not (directory/key).is_file():raise RuntimeUnavailable('Required native vector/index asset unavailable: '+key)
    model=settings.root/'models/bge-small-en-v1.5'
    if not model.is_dir():raise RuntimeUnavailable('Pinned local BGE model unavailable; downloads are forbidden')
    return {**assets,'directory':directory,'model_directory':model}

def resolve_db_path(db_path:str|None=None,*,settings:RuntimeSettings|None=None)->Path:
    settings=settings or RuntimeSettings.from_file();assets=resolve_assets(settings)
    if db_path is not None and Path(db_path).resolve()!=assets['structured_db'].resolve():raise RuntimeUnavailable('Legacy DB override is not the configured native structured store; a single demo/cache DB cannot replace the RAG asset bundle')
    return assets['structured_db']

@contextmanager
def get_connection(db_path:str|None=None,*,settings:RuntimeSettings|None=None)->Iterator[sqlite3.Connection]:
    from intelligence.storage.database import connect
    with connect(resolve_db_path(db_path,settings=settings),readonly=True) as db:yield db

def lookup_cve(cve_id:str,*,settings:RuntimeSettings|None=None)->dict[str,Any]|None:
    from intelligence.storage.database import cve_lookup
    with get_connection(settings=settings) as db:return cve_lookup(db,cve_id)

