from __future__ import annotations

import hashlib
import json
import re
import threading
from pathlib import Path
from typing import Any, Protocol

import numpy as np

from ..common import digest, file_digest

class Encoder(Protocol):
    max_tokens: int
    dimensions: int
    metadata: dict[str, Any]
    def tokens(self, text: str) -> list[Any]: ...
    def decode(self, tokens: list[Any]) -> str: ...
    def encode(self, texts: list[str], query: bool = False) -> np.ndarray: ...

def normalize(vectors: np.ndarray) -> np.ndarray:
    vectors = np.asarray(vectors, dtype=np.float32)
    norm = np.linalg.norm(vectors, axis=1, keepdims=True)
    return np.ascontiguousarray(vectors / np.where(norm == 0, 1, norm), dtype=np.float32)

class FixtureEncoder:
    """Deterministic lexical hash vectors. NOT learned semantic embeddings."""
    max_tokens = 512
    dimensions = 384
    metadata = {"name":"fixture-hash", "revision":"sha256-token-v1", "dimensions":384, "tokenizer":"regex-v1", "max_tokens":512, "pooling":"signed-hash", "query_prefix":"", "dtype":"float32", "normalization":"L2", "fixture":True}

    def tokens(self, text: str) -> list[str]:
        return re.findall(r"\w+|[^\w\s]", text)

    def decode(self, tokens: list[str]) -> str:
        return " ".join(tokens)

    def encode(self, texts: list[str], query: bool = False) -> np.ndarray:
        result = np.zeros((len(texts), self.dimensions), dtype=np.float32)
        for i, text in enumerate(texts):
            for token in re.findall(r"[a-z0-9]+", text.lower()):
                value = hashlib.sha256(token.encode()).digest()
                result[i, int.from_bytes(value[:4], "big") % self.dimensions] += 1 if value[4] & 1 else -1
        return normalize(result)

class BGEEncoder:
    max_tokens = 512
    dimensions = 384
    prefix = "Represent this sentence for searching relevant passages: "

    def __init__(self, model_path: Path) -> None:
        # Offline-only, local safetensors, no unpickling and no remote custom code.
        manifest = json.loads((model_path / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("model") != "BAAI/bge-small-en-v1.5" or not re.fullmatch(r"[a-f0-9]{40}", manifest.get("revision", "")):
            raise ValueError("Unpinned model manifest")
        for name, expected in manifest["files"].items():
            if Path(name).name != name or file_digest(model_path / name) != expected:
                raise ValueError("Model artifact hash mismatch")
        import torch
        from transformers import AutoModel, AutoTokenizer
        torch.set_num_threads(min(4, torch.get_num_threads()))
        self.torch = torch
        self._lock = threading.Lock()
        self.tokenizer = AutoTokenizer.from_pretrained(str(model_path), local_files_only=True, trust_remote_code=False)
        self.model = AutoModel.from_pretrained(str(model_path), local_files_only=True, trust_remote_code=False, use_safetensors=True).to("cpu").eval()
        if self.model.config.hidden_size != self.dimensions or self.tokenizer.model_max_length < self.max_tokens:
            raise ValueError("Model dimensions/tokenizer limit mismatch")
        self.metadata = {"name":manifest["model"], "revision":manifest["revision"], "dimensions":384, "tokenizer":manifest["files"], "max_tokens":512, "pooling":"CLS", "query_prefix":self.prefix, "dtype":"float32", "normalization":"L2", "fixture":False}

    def tokens(self, text: str) -> list[int]:
        # Long source sections are tokenized only to form bounded chunks. The
        # actual model-input limit is separately enforced in encode/chunk.
        with self._lock:
            return self.tokenizer.encode(text, add_special_tokens=False, verbose=False)

    def decode(self, tokens: list[int]) -> str:
        with self._lock:
            return self.tokenizer.decode(tokens, skip_special_tokens=True)

    def encode(self, texts: list[str], query: bool = False) -> np.ndarray:
        if not texts:
            return np.zeros((0, self.dimensions), dtype=np.float32)
        prefixed = [(self.prefix + text) if query else text for text in texts]
        with self._lock:
            if any(len(self.tokenizer.encode(text, add_special_tokens=False, verbose=False)) + 2 > self.max_tokens for text in prefixed):
                raise ValueError("Actual model tokenizer limit exceeded")
            rows = []
            with self.torch.inference_mode():
                for start in range(0, len(prefixed), 16):
                    batch = self.tokenizer(prefixed[start:start+16], padding=True, truncation=False, return_tensors="pt")
                    rows.append(self.model(**batch).last_hidden_state[:, 0].cpu().numpy())
        return normalize(np.concatenate(rows))
