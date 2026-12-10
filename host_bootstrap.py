"""Host-only launcher; reuse frozen Python/packages and the approved assets in place."""

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
from pathlib import Path, PurePosixPath

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX hosts
    msvcrt = None  # type: ignore[assignment]
    import fcntl


class SourceManifestError(RuntimeError):
    """A required reviewed source binding is unavailable or does not verify."""


def _unique_manifest_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SourceManifestError("source manifest has duplicate JSON keys")
        result[key] = value
    return result


def verify_source_manifest(source_root, manifest_path, expected_sha256):
    """Verify a separately reviewed, pinned source set; never generate trust."""
    root = Path(source_root).resolve()
    if not isinstance(expected_sha256, str) or not re.fullmatch(
        r"[0-9a-f]{64}", expected_sha256
    ):
        raise SourceManifestError(
            "expected_source_manifest_sha256 must be a reviewed SHA256"
        )
    try:
        raw = Path(manifest_path).read_bytes()
    except OSError as exc:
        raise SourceManifestError(
            "required SOURCE_BINDING_MANIFEST.json is missing or unreadable next to the private binding"
        ) from exc
    if len(raw) > 1024 * 1024:
        raise SourceManifestError("source manifest exceeds the allowed size")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise SourceManifestError(
            "source manifest SHA256 differs from the reviewed binding pin"
        )
    try:
        reviewed = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_manifest_keys
        )
    except (ValueError, UnicodeError) as exc:
        raise SourceManifestError("source manifest is not valid UTF-8 JSON") from exc
    fields = {"format", "purpose", "source_set", "base_commit", "overlay_source_sha256"}
    if (
        not isinstance(reviewed, dict)
        or set(reviewed) != fields
        or type(reviewed["format"]) is not int
        or reviewed["format"] != 1
        or any(
            not isinstance(reviewed[k], str) or not reviewed[k]
            for k in ("purpose", "source_set")
        )
        or not isinstance(reviewed["base_commit"], str)
        or not re.fullmatch(r"[0-9a-f]{40}", reviewed["base_commit"])
        or not isinstance(reviewed["overlay_source_sha256"], dict)
    ):
        raise SourceManifestError("source manifest schema is invalid")
    sources = reviewed["overlay_source_sha256"]
    for rel, expected in sources.items():
        path = PurePosixPath(rel)
        if (
            not rel
            or path.is_absolute()
            or ".." in path.parts
            or "\\" in rel
            or ":" in rel
            or path.as_posix() != rel
            or not isinstance(expected, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected)
        ):
            raise SourceManifestError(
                "source manifest contains an invalid relative path or SHA256"
            )
    required = {"host_bootstrap.py", "memory/schema.sql"}
    for folder in ("intelligence", "memory"):
        required.update(
            p.relative_to(root).as_posix() for p in (root / folder).rglob("*.py")
        )
    if set(sources) != required:
        raise SourceManifestError(
            "source manifest does not cover exactly the serving source set"
        )
    for rel, expected in sources.items():
        path = (root / rel).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise SourceManifestError(
                "source manifest file is missing or escapes the source root: " + rel
            )
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise SourceManifestError("reviewed source SHA256 mismatch: " + rel)
    return {
        "sha256": expected_sha256,
        "source_set": reviewed["source_set"],
        "base_commit": reviewed["base_commit"],
        "covered_files": len(sources),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binding", required=True)
    args = parser.parse_args()
    binding = json.loads(Path(args.binding).read_text(encoding="utf-8"))
    root = Path(binding["delivery_root"]).resolve()
    overlay = Path(__file__).resolve().parent
    source_verification = verify_source_manifest(
        overlay,
        Path(args.binding).resolve().with_name("SOURCE_BINDING_MANIFEST.json"),
        binding.get("expected_source_manifest_sha256"),
    )
    state = Path(binding["state_directory"])
    state.mkdir(parents=True, exist_ok=True)
    lock = (state / "host.lock").open("a+b")
    lock.seek(0)
    try:
        if msvcrt is not None:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("Host already running for this binding.", file=sys.stderr)
        return 2
    for path, expected in (
        (root / "config/runtime.json", binding["expected_runtime_config_sha256"]),
        (root / "ASSET_MANIFEST.json", binding["expected_asset_manifest_sha256"]),
        (
            overlay / "memory/rag/_native_adapter.py",
            binding["expected_original_adapter_sha256"],
        ),
        (overlay / "memory/rag/contracts.py", binding["expected_contract_sha256"]),
    ):
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise RuntimeError("Host binding changed; review required")
    config = json.loads((root / "config/runtime.json").read_text(encoding="utf-8"))
    runtime = Path(config["runtime_root"])
    if not runtime.is_absolute():
        runtime = (root / "config" / runtime).resolve()
    if runtime != root:
        raise RuntimeError("Unexpected runtime root")
    sys.path[:0] = [str(overlay), str(Path(binding["api_additions"]).resolve())]
    os.environ.update(
        NEUROPWN_RAG_CONFIG=str(root / "config/runtime.json"),
        RAG_API_KEYS_FILE=str(Path(binding["private_directory"]) / "host-keys.json"),
        HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1",
        HF_HOME=str(state / "hf-home"),
        HF_TOKEN_PATH=str(state / "hf-home/token"),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONUTF8="1",
        PYTHONIOENCODING="utf-8",
        TEMP=str(state / "tmp"),
        TMP=str(state / "tmp"),
        OMP_NUM_THREADS="4",
        MKL_NUM_THREADS="4",
        OTEL_SDK_DISABLED="true",
    )
    (state / "tmp").mkdir(exist_ok=True)
    (state / "hf-home").mkdir(exist_ok=True)
    # Normal retrieval may connect only to loopback sockets for its API transport.
    denied_network = []

    def offline_guard(event, values):
        if event == "socket.connect":
            address = values[1]
            if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1"):
                denied_network.append({"event": event, "host": str(address[0])})
                raise RuntimeError("Outbound retrieval network forbidden")
        if event == "socket.getaddrinfo" and values[0] not in (
            "127.0.0.1",
            "::1",
            "localhost",
            None,
        ):
            denied_network.append({"event": event, "host": str(values[0])})
            raise RuntimeError("Outbound retrieval DNS forbidden")

    sys.addaudithook(offline_guard)
    import uvicorn

    from memory.rag.remote_api import Limits, create_app

    app = create_app(limits=Limits(**binding["limits"]))
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=binding["port"],
            workers=1,
            reload=False,
            access_log=False,
            proxy_headers=False,
            server_header=False,
            timeout_keep_alive=5,
            limit_concurrency=64,
            h11_max_incomplete_event_size=16384,
            timeout_graceful_shutdown=65,
            log_level="warning",
        )
    )
    record = {
        "source_manifest": source_verification,
        "pid": os.getpid(),
        "bootstrap": str(Path(__file__).resolve()),
        "binding": str(Path(args.binding).resolve()),
        "host": "127.0.0.1",
        "port": binding["port"],
    }
    (state / "process.json").write_text(json.dumps(record, indent=2), encoding="utf-8")

    def monitor():
        recorded = False
        while not server.should_exit:
            try:
                if (
                    json.loads((state / "stop.json").read_text(encoding="utf-8")).get("pid")
                    == os.getpid()
                ):
                    server.should_exit = True
            except (OSError, ValueError):
                pass
            if not recorded and app.state.scheduler.ready:
                try:
                    names = (
                        "memory.rag.rag_engine",
                        "memory.rag._preserved_rag_engine",
                        "memory.rag._runtime",
                        "memory.rag.cve_db",
                        "intelligence.service",
                        "intelligence.retrieval.query",
                        "intelligence.normalize.applicability",
                    )
                    modules = {
                        name: {
                            "path": str(Path(sys.modules[name].__file__).resolve()),
                            "sha256": hashlib.sha256(
                                Path(sys.modules[name].__file__).read_bytes()
                            ).hexdigest(),
                        }
                        for name in names
                        if name in sys.modules
                    }
                    (state / "loaded-adapter.json").write_text(
                        json.dumps(
                            {
                                "pid": os.getpid(),
                                "bootstrap": str(Path(__file__).resolve()),
                                "interpreter": sys.executable,
                                "runtime_root": str(
                                    app.state.scheduler.backend.engine.settings.root
                                ),
                                "engine_class": type(
                                    app.state.scheduler.backend.engine
                                ).__module__
                                + "."
                                + type(app.state.scheduler.backend.engine).__name__,
                                "modules": modules,
                                "generation": app.state.scheduler.backend.engine.settings.generation,
                                "recorded_after_native_ready": True,
                                "source_manifest": source_verification,
                            },
                            indent=2,
                        ),
                        encoding="utf-8",
                    )
                    recorded = True
                except Exception:
                    pass
            time.sleep(0.2)

    threading.Thread(target=monitor, name="rag-scoped-stop", daemon=True).start()
    try:
        server.run()
    finally:
        scheduler = app.state.scheduler
        (state / "runtime-receipt.json").write_text(
            json.dumps(
                {
                    "native_initializations": scheduler.start_count,
                    "peak_active": scheduler.peak_active,
                    "completed": scheduler.completed,
                    "execution_timeouts": scheduler.timeouts,
                    "outbound_denials": denied_network,
                    "graceful_shutdown": True,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        (state / "stopped.json").write_text(
            json.dumps({"pid": os.getpid(), "stopped": True}),
            encoding="utf-8",
        )
        lock.seek(0)
        if msvcrt is not None:
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        lock.close()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SourceManifestError as exc:
        print("Host startup failed: " + str(exc), file=sys.stderr)
        raise SystemExit(1)
    except Exception:
        print(
            "Host startup failed; check the reviewed binding, restricted credentials and compatible API additions.",
            file=sys.stderr,
        )
        raise SystemExit(1)
