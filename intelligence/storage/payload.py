"""Complete model-free vector, mapping and metadata payload validation."""
from __future__ import annotations

from pathlib import Path
from typing import Any
import json
import numpy as np

from ..common import digest
from .database import connect


def source_provenance(row: dict[str, Any]) -> dict[str, Any]:
    """Optional normalized columns cannot erase source-backed metadata."""
    provenance = dict(json.loads(row.get('relations_json', '{}') or '{}').get('provenance', {}))
    for key in ('document_version', 'section_path', 'vulnerability_category', 'retrieved_at', 'doc_type'):
        if row.get(key) is not None and row.get(key) != '':
            provenance[key] = row[key]
        elif key in row:
            provenance.setdefault(key, row[key])
    return provenance


def validate_index_payload(stores: Any, manifest: dict[str, Any]) -> tuple[Any, Any, list[dict[str, Any]]]:
    """Return validated open payloads; release mappings on every failed check."""
    vectors = None
    try:
        required={'vectors.npy'}
        if stores.format==1:
            required.add('metadata.sqlite')
        if manifest.get('backend')=='faiss':
            required.add('index.faiss')
        if not required.issubset(manifest.get('files',{})):
            raise ValueError('Required payload hash is missing')
        count, dimensions = manifest['count'], manifest['dimensions']
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError('Invalid vector count')
        if isinstance(dimensions, bool) or not isinstance(dimensions, int) or dimensions < 1:
            raise ValueError('Invalid vector dimensions')
        metadata = manifest['encoder']
        if metadata.get('dimensions') != dimensions:
            raise ValueError('Encoder dimensions mismatch')
        mapping = manifest['mapping']
        if len(mapping) != count or len({r['chunk_id'] for r in mapping}) != count:
            raise ValueError('Duplicate or invalid chunk mapping')
        vectors = np.load(stores.vectors_path, mmap_mode='r', allow_pickle=False)
        if vectors.shape != (count, dimensions) or vectors.dtype != np.float32:
            raise ValueError('Index shape/mapping mismatch')
        for start in range(0, count, 1024):
            block = vectors[start:start+1024]
            if not np.isfinite(block).all():
                raise ValueError('Invalid vectors')
            if not metadata.get('fixture') and not np.allclose(np.linalg.norm(block, axis=1), 1.0, atol=1e-4):
                raise ValueError('Vector normalization mismatch')
        faiss_index = None
        if manifest['backend'] == 'faiss':
            import faiss
            if stores.faiss_path is None or not Path(stores.faiss_path).is_file():
                raise ValueError('Missing FAISS index path')
            faiss_index = faiss.read_index(str(stores.faiss_path))
            if faiss_index.d != dimensions or faiss_index.ntotal != count:
                raise ValueError('FAISS mapping mismatch')
            for start in range(0, count, 1024):
                block = vectors[start:start+1024]
                if not np.array_equal(block, faiss_index.reconstruct_n(start, len(block))):
                    raise ValueError('FAISS vector payload disagrees with vector mapping')
        elif manifest['backend'] == 'faiss-reconstructed':
            import faiss
            faiss_index = faiss.IndexFlatIP(dimensions)
            faiss_index.add(np.ascontiguousarray(vectors))
        elif manifest['backend'] != 'numpy-fixture' or not metadata.get('fixture'):
            raise ValueError('Invalid index backend')
        with connect(stores.knowledge_db, True) as db:
            columns = {r[1] for r in db.execute('PRAGMA table_info(documents)')}
            extra = "d.trust_tier,d.type doc_type,d.external_id," if {'trust_tier','type','external_id'} <= columns else "'tier_1_authoritative' trust_tier,d.type doc_type,d.external_id,"
            provenance_sql = "d.relations_json,d.document_version,d.section_path,d.vulnerability_category,d.retrieved_at," if 'relations_json' in columns else ""
            rows = [dict(r) for r in db.execute(
                'SELECT c.id chunk_id,c.text,c.text_hash,d.id document_id,d.title,d.section,'
                'd.source_url,d.license,'+extra+provenance_sql+'s.revision,s.id snapshot_id,s.source_id,s.active,s.status '
                'FROM chunks c JOIN documents d ON d.id=c.document_id JOIN snapshots s ON s.id=d.snapshot_id')]
            spans = {r['chunk_id']:dict(r) for r in db.execute('SELECT chunk_id,start,end FROM evidence_spans')} if db.execute("SELECT 1 FROM sqlite_master WHERE name='evidence_spans'").fetchone() else {}
            if spans:
                for r in db.execute('SELECT c.id,c.text,d.body,p.start,p.end FROM chunks c JOIN documents d ON d.id=c.document_id JOIN evidence_spans p ON p.chunk_id=c.id'):
                    if r['text'] != r['body'][r['start']:r['end']]:
                        raise ValueError('Citation source-span mismatch')
        for row in rows:
            row['provenance'] = source_provenance(row)
            row.pop('relations_json', None)
            if row['chunk_id'] in spans:
                row['provenance']['source_span'] = spans[row['chunk_id']]
        if {r['chunk_id']:r['text_hash'] for r in rows} != {r['chunk_id']:r['text_hash'] for r in mapping}:
            raise ValueError('Chunk metadata mismatch')
        if any(digest(r['text']) != r['text_hash'] for r in rows):
            raise ValueError('Chunk text payload mismatch')
        return vectors, faiss_index, rows
    except BaseException:
        if vectors is not None:
            mmap = getattr(vectors, '_mmap', None)
            if mmap is not None:
                mmap.close()
        raise
