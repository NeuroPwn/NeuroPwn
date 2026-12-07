# Docker Execution Architecture & Operations

> Status: Shared hardened Docker runner, `DockerExecutor`, startup orphan cleanup, health status provider, and host scripts implemented and offline-verified in P04.

## 1. Architecture

NeuroPwn separates tool containers from the MCP server host control plane using three principles:

1. **One Shared Engine:** Every `kind: "docker"` tool declared in `mcp_server/config/tools.jsonl` executes through one module ([`docker_runner.py`](../mcp_server/core/docker_runner.py)) — tools never invoke `subprocess` or `docker` directly.
2. **One Pinned Image per Tool:** Each tool uses its own purpose-built container image (`allowed_image_prefixes` enforced; `:latest` forbidden; runtime pulls forbidden via `--pull never`).
3. **One Ephemeral Container per Call:** Every call starts a fresh container named `neuropwn-<execution_id>` with `--rm` and `neuropwn.managed=true`. Leftover containers from crashes are removed automatically at server startup (`cleanup_orphans()`).

```text
ExecutionService (13-step pipeline)
   |
   +--> DockerExecutor.run(job)
           1. runner.available()      -> DOCKER_UNAVAILABLE if daemon unreachable
           2. runner.image_exists()   -> IMAGE_MISSING if not built locally
           3. prepare_out_dir()       -> (ONLY if output.mode == "file")
           4. runner.run(job)         -> two-thread stdout/stderr drain, cap & timeout
           5. collect_out_files()     -> regular files only, zero symlink following
```

## 2. Exact `docker run` Command Shape (MASTER 5.12)

Generated exclusively by pure function `build_docker_command(job, policies, execution_id, user)` (verified by [`test_print_exact_command_shape_for_docs`](../mcp_server/tests/test_docker_command.py)):

```text
docker run --rm --name neuropwn-exec-20261202T120000Z-abcdef12 --label neuropwn.managed=true --label neuropwn.execution_id=exec-20261202T120000Z-abcdef12 --init --pull never --entrypoint nmap --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,size=64m -e HOME=/tmp --memory 512m --memory-swap 512m --cpus 1.0 --pids-limit 256 --user 10001:10001 --network bridge neuropwn/nmap:7.95-r1 -sT -Pn -oX - 127.0.0.1
```

Optional segments emitted strictly in order when enabled:
- `--cap-add <cap>` immediately after `--cap-drop ALL` (only capabilities listed in `policies.allowed_capabilities`).
- `--add-host host.docker.internal:host-gateway` immediately after `--network <mode>` when `policies.docker.add_host_gateway == true`.
- `-v <exec_out_dir>:/out:rw` immediately before `<image>` **only** when `manifest.output.mode == "file"`.

## 3. Why Each Flag Exists

| Flag | Security / Reliability Purpose |
| :--- | :--- |
| `--rm` | Auto-removes the container immediately after exit. |
| `--name neuropwn-<execution_id>` | Deterministic container name used for targeted `docker kill` + `docker rm -f` on timeout. |
| `--label neuropwn.managed=true`, `--label neuropwn.execution_id=...` | Allows startup `cleanup_orphans()` to remove only NeuroPwn-owned leftover containers. |
| `--init` | Runs a minimal tini-style init PID 1 to reap zombie processes and forward signals reliably. |
| `--pull never` | Guarantees no unexpected network traffic or supply-chain pulls during execution (`IMAGE_MISSING` if absent). |
| `--entrypoint <entrypoint>` | Pins the tool executable explicitly (combined with manifest `argv`, LLM inputs cannot override the binary). |
| `--cap-drop ALL` (and optional `--cap-add`) | Strips all Linux kernel capabilities by default; only policy-approved caps may be re-added. |
| `--security-opt no-new-privileges` | Prevents setuid/setgid privilege escalation inside the container. |
| `--read-only` | Mounts the container root filesystem read-only so compromised tools cannot modify binaries or persist artifacts inside the image. |
| `--tmpfs /tmp:rw,nosuid,size=64m` + `-e HOME=/tmp` | Gives tools bounded scratch space without allowing suid execution or persistence, while giving HOME-reading tools a writable home. |
| `--memory <m>m --memory-swap <m>m` | Caps RAM and disables extra swap spill so runaway tools cannot OOM-hang the host. |
| `--cpus <c>` | Caps CPU time per container. |
| `--pids-limit <p>` | Prevents fork bombs inside the container. |
| `--user <uid:gid>` | Enforces non-root execution (resolved via `resolve_user(policies)`). |
| `--network <mode>` | Defaults to `bridge` (`policies.docker.network_mode`). |

**Forbidden (never emitted):** `--privileged`, `docker.sock` bind mounts, host PID/IPC/UTS namespaces, `--env-file` or arbitrary host env passthrough, extra bind mounts outside `/out`, and runtime pulls.

## 4. `/out` Directory Permissions & `docker.user: "auto"`

When `output.mode == "file"`, the server creates `mcp_server/storage/evidence/<engagement_id>/<execution_id>/out` on the host and mounts it read-write at `/out` inside the container:

- **On Linux:** Running a container as an arbitrary non-root UID (for example `10001:10001`) against a host directory owned by your user UID can fail with `Permission denied` unless permissions match. Setting `"user": "auto"` in `policies.json` makes `resolve_user()` resolve to `f"{os.getuid()}:{os.getgid()}"` on Linux, so container and server share ownership cleanly (and `ArtifactManager.prepare_out_dir` also sets POSIX directory permissions cleanly for `/out` traversal).
- **On Windows & macOS:** Docker Desktop manages Linux VM file-sharing permissions automatically across the hypervisor boundary, so `"auto"` resolves safely to non-root `"10001:10001"`.
- **Reading artifacts safely (`S12`):** `DockerExecutor` and `ExecutionService` read `/out` strictly via `ArtifactManager.collect_out_files()`, which inspects only regular files directly under `/out` using `os.lstat()` + `os.O_NOFOLLOW` and ignores subdirectories or symlinks planted by an untrusted container.

## 5. Local-Lab Networking Notes

Remember a classic container pitfall: **`127.0.0.1` inside a container points to the container itself, not the host machine.**

- **Linux hosts:**
  - Option A (simplest for local services bound to `127.0.0.1` on the host): set `"docker": {"network_mode": "host"}` in `mcp_server/config/policies.json`.
  - Option B (isolated bridge + host gateway): keep `"network_mode": "bridge"`, set `"add_host_gateway": true` in `policies.json`, target `host.docker.internal` in `scope.json` (`allowed_targets: ["host.docker.internal"]`, `allow_private_ips: true`), or bind local vulnerable lab containers onto the same Docker bridge.
- **Windows / macOS (Docker Desktop):**
  - Target host-exposed lab apps using `host.docker.internal` **when the lab binds `0.0.0.0` (for example `-p 3000:3000`)**, OR target the lab container's bridge IP directly (for example `docker inspect -f "{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}" juice-shop`). Note that with `pin_ip: true`, `host.docker.internal` resolves on the Windows host to the host NIC IP rather than `127.0.0.1`, so a `-p 127.0.0.1:3000:3000` binding will refuse connections to that resolved NIC IP.
  - Add the target IP or `"host.docker.internal"` to `scope.json` -> `allowed_targets`, and set `"allow_private_ips": true`.

## 6. Resource Advice for Weak Laptops

- In Docker Desktop (Windows WSL2 / macOS), cap VM memory in `~/.wslconfig` or Docker Desktop Settings (for example `2GB`–`4GB` RAM, `2` CPUs) so WSL2 does not starve the IDE and AI agent.
- Keep `"max_concurrent_executions": 1` in `policies.json` to serialize scans and avoid CPU/RAM spikes.
- Keep default container limits conservative (`memory_mb: 512`, `cpus: 1.0`, `pids: 256`, ceiling `memory_mb: 1024`).

## 7. Host Preparation & Verification Scripts

```bash
# 1. Check host prerequisites (Python >= 3.11, mcp pin, Docker), create storage dirs, seed scope.json
python scripts/setup_host.py

# 2. Validate configuration & manifest rules V1-V16
python -m mcp_server.main --check

# 3. Build enabled Docker tool images (e.g., neuropwn/nmap:7.95-r1)
python scripts/build_images.py --only run_nmap

# 4. Verify local image presence and check for root default USER warnings
python scripts/check_images.py
```

## 8. Running Live Nmap Integration Tests Against a Local Lab

1. Start an authorized local lab target (for example, OWASP Juice Shop on port `3000`):

```bash
docker run -d --rm --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v17.1.1
```

2. Point the live test at the reachable target IP/host (for example, the bridge IP of `juice-shop`, or `-p 3000:3000` with `host.docker.internal` on Windows/macOS, or `127.0.0.1` on Linux with `"network_mode": "host"`):

```powershell
$env:NEUROPWN_LIVE_TESTS = "1"
$env:NEUROPWN_LAB_HOST = (docker inspect -f "{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}" juice-shop).Trim()
$env:NEUROPWN_LAB_PORT = "3000"
python -m pytest -v -m "docker and live" mcp_server/tests/test_nmap_e2e_mock_docker.py
```
