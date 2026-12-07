"""Generate JSON Schema files from Pydantic v2 contract models."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_server.core.models import ToolManifest  # noqa: E402

SCHEMAS_DIR = REPO_ROOT / "mcp_server" / "schemas"

SCHEMA_MODELS = {
    "tool_manifest.json": ToolManifest,
}


def render_schemas() -> dict[str, str]:
    """Serialize all contract JSON Schemas deterministically with trailing newlines."""
    rendered: dict[str, str] = {}
    for filename, model in SCHEMA_MODELS.items():
        schema_dict = model.model_json_schema()
        rendered[filename] = json.dumps(schema_dict, indent=2, sort_keys=True) + "\n"
    return rendered


def export_schemas(target_dir: Path = SCHEMAS_DIR) -> list[Path]:
    """Write all contract JSON Schema files into target_dir."""
    target_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for filename, content in render_schemas().items():
        out_path = target_dir / filename
        out_path.write_text(content, encoding="utf-8", newline="\n")
        written.append(out_path)
    return written


def main() -> int:
    """CLI entry point to regenerate JSON Schema artifacts."""
    paths = export_schemas()
    for path in paths:
        print(f"Wrote {path.relative_to(SCHEMAS_DIR.parent.parent).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
