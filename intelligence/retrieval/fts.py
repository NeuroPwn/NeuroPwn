"""Exact FTS5 top-k optimization with deterministic boundary-tie fallback."""
from __future__ import annotations
import re
from typing import Any
_ORDER=re.compile(r'ORDER BY bm25\(chunk_fts,([0-9,]+)\) ASC,chunk_fts\.chunk_id LIMIT \?$')
def ranked_candidates(db: Any, sql: str, params: list[Any]) -> list[str]:
 match=_ORDER.search(sql)
 if not match or not sql.startswith('SELECT chunk_fts.chunk_id FROM chunk_fts') or not params or type(params[-1]) is not int:
  return [r[0] for r in db.execute(sql,params)]
 limit=params[-1]
 fast=sql.replace('SELECT chunk_fts.chunk_id FROM chunk_fts','SELECT chunk_fts.chunk_id,rank FROM chunk_fts',1)
 fast=fast.replace('chunk_fts MATCH ?',"chunk_fts MATCH ? AND rank MATCH 'bm25("+match[1]+")'",1)
 fast=_ORDER.sub('ORDER BY rank LIMIT ?',fast)
 rows=list(db.execute(fast,[*params[:-1],limit+1]))
 # A score tie crossing the cutoff requires the original complete tie sort.
 if len(rows)>limit and rows[limit-1][1]==rows[limit][1]:
  return [r[0] for r in db.execute(sql,params)]
 return [r[0] for r in sorted(rows,key=lambda r:(r[1],r[0]))[:limit]]
