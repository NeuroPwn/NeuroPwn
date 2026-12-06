"""Naming-compatible ingestion boundary; native ingestion capabilities retained.

Production V1 exposes preflight only. Acquisition/build/migration is never
invoked by this adapter or by cve_rag_search. The unchanged native ingestion
modules remain packaged for a separately authorized offline maintenance phase.
"""
from __future__ import annotations
from typing import Any
from ._runtime import RuntimeSettings
from .cve_db import resolve_assets
def preflight(config_path=None)->dict[str,Any]:
    settings=RuntimeSettings.from_file(config_path);assets=resolve_assets(settings)
    return {'ready_for_native_startup':True,'read_only':True,'generation':settings.generation,'structured_db':str(assets['structured_db']),'knowledge_db':str(assets['knowledge_db']),'graph_db':str(assets['graph_db']),'native_ingestion_modules_retained':True,'ingestion_executed':False}
def source_registry(config_path=None):
    from intelligence.ingest.registry import Registry
    settings=RuntimeSettings.from_file(config_path)
    return Registry(settings.root/'sources.yaml')
def ingest(*args,**kwargs):
    raise PermissionError('Ingestion/build/download is disabled in Production V1 preparation. Unchanged intelligence.ingest modules are retained; use a separately authorized isolated maintenance workflow.')
def main():
    import json
    print(json.dumps(preflight(),indent=2))
if __name__=='__main__':main()

