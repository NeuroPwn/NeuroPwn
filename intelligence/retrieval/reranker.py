"""Pluggable strictly-offline cross-encoder reranker interface (disabled by default)."""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any, Protocol

from ..common import file_digest


class Reranker(Protocol):
    """Protocol for optional offline query-passage rerankers."""

    metadata: dict[str, Any]

    def score(self, query: str, passages: list[str]) -> list[float]:
        """Return relevance scores aligned with passages (higher is more relevant)."""
        ...


class NoOpReranker:
    """Explicit disabled reranker preserving retrieval order."""

    metadata: dict[str, Any] = {"name": "disabled", "revision": "none", "enabled": False}

    def score(self, query: str, passages: list[str]) -> list[float]:
        return [0.0 for _ in passages]


class LocalCrossEncoderReranker:
    """Locally cached HuggingFace sequence-classification cross-encoder on CPU.

    Requires an explicit verified manifest.json with SHA-256 digests and never
    performs network downloads (`local_files_only=True`, `trust_remote_code=False`).
    """

    max_tokens: int = 512

    def __init__(self, model_path: Path) -> None:
        manifest_path = model_path / "manifest.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Reranker manifest not found: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        model_name = manifest.get("model", "")
        revision = manifest.get("revision", "")
        if not model_name or not re.fullmatch(r"[a-f0-9]{40}", revision):
            raise ValueError("Unpinned reranker manifest")
        if not {"config.json", "model.safetensors"}.issubset(manifest.get("files", {})):
            raise ValueError("Reranker manifest must hash configuration and safetensors weights")
        for name, expected in manifest.get("files", {}).items():
            if Path(name).name != name or file_digest(model_path / name) != expected:
                raise ValueError(f"Reranker artifact hash mismatch: {name}")

        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        torch.set_num_threads(min(4, torch.get_num_threads()))
        self._torch = torch
        self._lock = threading.Lock()
        self.tokenizer = AutoTokenizer.from_pretrained(
            str(model_path), local_files_only=True, trust_remote_code=False
        )
        self.model = (
            AutoModelForSequenceClassification.from_pretrained(
                str(model_path),
                local_files_only=True,
                trust_remote_code=False,
                use_safetensors=True,
            )
            .to("cpu")
            .eval()
        )
        self.metadata = {
            "name": model_name,
            "revision": revision,
            "enabled": True,
            "files": manifest["files"],
            "max_tokens": self.max_tokens,
            "device": "cpu",
        }

    def score(self, query: str, passages: list[str]) -> list[float]:
        if not passages:
            return []
        with self._lock, self._torch.inference_mode():
            inputs = self.tokenizer(
                [query] * len(passages),
                passages,
                padding=True,
                truncation=True,
                max_length=self.max_tokens,
                return_tensors="pt",
            )
            logits = self.model(**inputs).logits
            if logits.ndim == 2 and logits.shape[1] == 1:
                values = logits[:, 0]
            elif logits.ndim == 2 and logits.shape[1] >= 2:
                values = logits[:, -1] - logits[:, 0]
            else:
                values = logits.reshape(-1)
            return [float(x) for x in values.cpu().tolist()]


def try_load_reranker(model_path: Path) -> tuple[Reranker | None, str]:
    """Load a local reranker if cached and verified; fall back cleanly when unavailable."""
    if not (model_path / "manifest.json").is_file():
        return None, f"reranker_unavailable: {model_path} not cached locally"
    try:
        return LocalCrossEncoderReranker(model_path), "loaded"
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        return None, f"reranker_unavailable: {type(exc).__name__}: {exc}"
