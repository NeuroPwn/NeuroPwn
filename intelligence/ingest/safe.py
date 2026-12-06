"""Bounded TLS acquisition, without proxy/credential discovery or automatic redirects."""
from __future__ import annotations

import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import sqlite3
import ssl
import tarfile
import time
import zipfile
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path, PurePosixPath
from typing import IO, Any, Iterator
from urllib.parse import urljoin, urlsplit

from ..common import atomic_json, digest, disk_bytes, file_digest, utcnow
from .registry import Source

class ResourceLimit(ValueError):
    pass


def read_bounded_member(stream: IO[bytes], declared_size: int, limit: int) -> bytes:
    """Bound one JSON allocation independently of aggregate archive expansion."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("Invalid member byte ceiling")
    if declared_size < 0 or declared_size > limit:
        raise ResourceLimit("JSON member exceeds byte ceiling; reviewed handling required")
    chunks = []; count = 0
    while block := stream.read(min(65536, limit + 1 - count)):
        count += len(block)
        if count > limit or count > declared_size:
            raise ResourceLimit("JSON member expansion exceeds byte ceiling")
        chunks.append(block)
    if count != declared_size:
        raise ValueError("Archive member size mismatch")
    return b"".join(chunks)

def validate_url(url: str, hosts: list[str]) -> tuple[str, list[str]]:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username or parts.password or parts.port not in (None, 443) or parts.hostname not in hosts:
        raise PermissionError("Unreviewed HTTPS destination")
    addresses = sorted({item[4][0] for item in socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)})
    if not addresses or any(not ipaddress.ip_address(a).is_global for a in addresses):
        raise PermissionError("Nonpublic destination")
    return parts.hostname, addresses

class PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to an already checked address, verifying TLS against the source host."""
    def __init__(self, host: str, address: str, timeout: int) -> None:
        super().__init__(host, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self) -> None:
        sock = socket.create_connection((self.address, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise

@dataclass
class Budget:
    root: Path
    download_limit: int
    disk_limit: int
    downloaded: int = 0
    reserve_bytes: int = 1024*1024

    def consume(self, count: int) -> None:
        if self.downloaded + count > self.download_limit:
            raise ResourceLimit("Download budget exhausted")
        self.downloaded += count

    def check_disk(self, reserve: int = 0) -> None:
        import shutil
        used = disk_bytes(self.root / "data") + disk_bytes(self.root / "models")
        if used + reserve > self.disk_limit or shutil.disk_usage(self.root).free < reserve + self.reserve_bytes:
            raise ResourceLimit("Disk budget/free-space reserve exhausted")

class TransactionBudgetGuard:
    """Conservative bounded write credits, including rollback-journal headroom.

    Call before normalized writes with their estimated worst-case storage cost;
    zero forces a final real disk check inside the source transaction. Credits
    avoid walking the data tree for every individual CPE/EPSS row.
    """
    def __init__(self, budget: Budget) -> None:
        self.budget=budget
        self.credit=0

    def __call__(self, anticipated_bytes: int) -> None:
        margin=min(32*1024**2,max(2*1024**2,self.budget.disk_limit//32))
        if anticipated_bytes==0:
            self.budget.check_disk(margin)
            self.credit=0
            return
        if self.credit<anticipated_bytes:
            reserve=max(margin,anticipated_bytes)
            self.budget.check_disk(reserve+margin)
            self.credit=reserve
        self.credit-=anticipated_bytes


class Downloader:
    def __init__(self, budget: Budget, timeout: int = 30, retries: int = 3) -> None:
        self.budget, self.timeout, self.retries = budget, timeout, retries
        self.last_request: dict[str, float] = {}

    def throttle(self, host: str) -> None:
        if host == "services.nvd.nist.gov":
            # Share anonymous API pacing across separate sync processes/restarts.
            # A short SQLite write reservation also serializes concurrent callers.
            self.budget.check_disk(16384)
            path = self.budget.root / "data/databases/acquisition-rate.sqlite"
            path.parent.mkdir(parents=True, exist_ok=True)
            db = sqlite3.connect(path, timeout=30)
            try:
                db.execute("CREATE TABLE IF NOT EXISTS requests(host TEXT PRIMARY KEY,last_at REAL NOT NULL)")
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT last_at FROM requests WHERE host=?", (host,)).fetchone()
                delay = max(0.0, 6.1 - (time.time() - row[0])) if row else 0.0
                if delay > 30:
                    raise OSError("NVD rate checkpoint is ahead of the clock; resume after clock recovery")
                if delay:
                    time.sleep(delay)
                db.execute("INSERT OR REPLACE INTO requests VALUES(?,?)", (host,time.time()))
                db.commit()
            except BaseException:
                db.rollback()
                raise
            finally:
                db.close()
        else:
            delay = max(0.0, 0.5 - (time.monotonic() - self.last_request.get(host, 0)))
            if delay:
                time.sleep(delay)
        self.last_request[host] = time.monotonic()

    def fetch(self, source: Source, url: str, expected_sha256: str | None = None) -> dict[str, Any]:
        if not source.acquisition_approved:
            raise PermissionError("Prepared offline approval does not permit acquisition")
        if not source.enabled or source.license_review != "reviewed":
            raise PermissionError("Source terms unavailable")
        self.budget.check_disk(source.size_limit)
        raw = self.budget.root / "data" / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        temp = raw / (source.source_id + ".part")
        current = url
        attempts = 0
        redirects = 0
        resume_count = 0
        resume_offset = 0
        resume_total: int | None = None
        resume_validator: str | None = None
        resume_validator_kind: str | None = None
        try:
            while True:
                host, addresses = validate_url(current, source.allowed_hosts)
                self.throttle(host)
                conn = PinnedHTTPS(host, addresses[0], self.timeout)
                try:
                    parsed = urlsplit(current)
                    req_headers = {"User-Agent": "NeuroPwn-Intelligence/0.1", "Accept-Encoding": "identity"}
                    if resume_offset > 0 and resume_total is not None and self.retries > 0:
                        req_headers["Range"] = f"bytes={resume_offset}-"
                        if resume_validator:
                            req_headers["If-Range"] = resume_validator
                    conn.request("GET", parsed.path + (("?" + parsed.query) if parsed.query else ""), headers=req_headers)
                    response = conn.getresponse()
                    if response.status in (301, 302, 303, 307, 308):
                        redirects += 1
                        if redirects > 5:
                            raise ValueError("Redirect limit")
                        current = urljoin(current, response.getheader("Location", ""))
                        continue
                    if response.status == 429 or response.status >= 500:
                        if attempts >= self.retries:
                            raise OSError(f"HTTP {response.status}; retries exhausted")
                        retry = response.getheader("Retry-After")
                        wait = float(2 ** attempts)
                        if retry:
                            try:
                                wait = float(retry)
                            except ValueError:
                                wait = max(0, parsedate_to_datetime(retry).timestamp() - time.time())
                        if wait > 30:
                            raise OSError("Retry-After exceeds bounded request wait; resume later")
                        attempts += 1
                        time.sleep(max(0, wait))
                        continue
                    if response.status == 206 and resume_offset > 0 and resume_total is not None:
                        crange = response.getheader("Content-Range", "")
                        m = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", crange.strip())
                        if not m or int(m.group(1)) != resume_offset or int(m.group(3)) != resume_total:
                            raise ValueError("Invalid Content-Range on resumed transfer")
                        end = int(m.group(2))
                        if end < resume_offset or end >= resume_total:
                            raise ValueError("Invalid Content-Range end")
                        response_length = response.getheader("Content-Length")
                        if response_length is not None and int(response_length) != end - resume_offset + 1:
                            raise ValueError("Content-Length disagrees with Content-Range")
                        resp_validator = response.getheader(resume_validator_kind) if resume_validator_kind else None
                        if resume_validator and resp_validator != resume_validator:
                            raise ValueError("Upstream validator changed during resumed transfer")
                        if not resume_validator and not expected_sha256:
                            raise ValueError("Resumed transfer lacks a verifiable representation identity")
                        declared_total = int(m.group(3))
                        response_end = end + 1
                        open_mode = "ab"
                        count = resume_offset
                    elif response.status == 200:
                        declared = response.getheader("Content-Length")
                        declared_total = int(declared) if declared is not None else None
                        if declared_total is not None and declared_total > min(source.size_limit, self.budget.download_limit - self.budget.downloaded):
                            raise ResourceLimit("Source size limit")
                        etag = response.getheader("ETag")
                        resume_validator_kind = "ETag" if etag and not etag.startswith("W/") else "Last-Modified"
                        resume_validator = response.getheader(resume_validator_kind)
                        if not resume_validator:
                            resume_validator_kind = None
                        resume_total = declared_total
                        response_end = declared_total
                        open_mode = "wb"
                        count = 0
                    else:
                        raise OSError(f"HTTP {response.status}")

                    bytes_this_attempt = 0
                    try:
                        with temp.open(open_mode) as stream:
                            while response_end is None or count < response_end:
                                remaining = min(65536, source.size_limit - count, self.budget.download_limit - self.budget.downloaded)
                                if response_end is not None:
                                    remaining = min(remaining, response_end - count)
                                if remaining <= 0:
                                    raise ResourceLimit("Transfer byte ceiling reached before confirmed end")
                                block = response.read(remaining)
                                if not block:
                                    break
                                count += len(block)
                                bytes_this_attempt += len(block)
                                self.budget.consume(len(block))
                                if count > source.size_limit:
                                    raise ResourceLimit("Source size limit")
                                self.budget.check_disk(len(block))
                                stream.write(block)
                            stream.flush()
                            os.fsync(stream.fileno())
                    except (socket.timeout, ConnectionError, http.client.IncompleteRead, ssl.SSLError) as stream_err:
                        if self.retries > 0 and (resume_validator or expected_sha256) and resume_total is not None and 0 < count < resume_total and resume_count < 8:
                            resume_offset = count
                            resume_count += 1
                            time.sleep(min(4.0, float(2 ** min(attempts, 2))))
                            continue
                        if attempts >= self.retries:
                            raise OSError("Transport retries exhausted") from stream_err
                        attempts += 1
                        resume_offset = 0
                        time.sleep(2 ** attempts)
                        continue

                    if declared_total is not None and count != declared_total:
                        if self.retries > 0 and (resume_validator or expected_sha256) and 0 < count < declared_total and resume_count < 8:
                            resume_offset = count
                            resume_count += 1
                            time.sleep(min(4.0, float(2 ** min(attempts, 2))))
                            continue
                        raise ValueError("Truncated transfer")
                    data_hash = file_digest(temp)
                    if expected_sha256 and data_hash.lower() != expected_sha256.lower():
                        raise ValueError("SHA256 mismatch")
                    path = raw / data_hash
                    os.replace(temp, path)
                    return {"source_id": source.source_id, "original_url": url, "resolved_url": current, "fetched_at": utcnow(), "sha256": data_hash, "path": path.relative_to(self.budget.root).as_posix(), "size": count, "license_url": source.license_url, "license": source.license, "attribution": source.attribution}
                except (socket.timeout, ConnectionError, http.client.IncompleteRead, ssl.SSLError) as error:
                    if attempts >= self.retries:
                        raise OSError("Transport retries exhausted") from error
                    time.sleep(2 ** attempts)
                    attempts += 1
                finally:
                    conn.close()
        finally:
            temp.unlink(missing_ok=True)

def validate_zip_entries(entries: list[zipfile.ZipInfo], limit: int, max_members: int = 10000) -> int:
    """Validate every ZIP entry header for path traversal, symlinks, encryption, and total size."""
    if len(entries) > max_members:
        raise ResourceLimit("Archive member count")
    total = 0
    for member in entries:
        path = PurePosixPath(member.filename.replace("\\", "/"))
        if (
            path.is_absolute()
            or ".." in path.parts
            or ":" in member.filename
            or ((member.external_attr >> 16) & 0o170000) == 0o120000
        ):
            raise ValueError("Unsafe archive path/type")
        total += member.file_size
        if total > limit or member.flag_bits & 1:
            raise ResourceLimit("Archive expansion/encryption limit")
    return total


def zip_file_members(source: Path | IO[bytes], limit: int, max_members: int = 10000) -> Iterator[tuple[str, bytes]]:
    """Stream validated members from a disk-backed or seekable ZIP without reading the archive into RAM."""
    with zipfile.ZipFile(source) as archive:
        entries = archive.infolist()
        validate_zip_entries(entries, limit=limit, max_members=max_members)
        for member in entries:
            if not member.is_dir():
                with archive.open(member) as stream:
                    content = stream.read(min(limit, member.file_size) + 1)
                    if len(content) != member.file_size:
                        raise ValueError("Archive member size mismatch")
                    yield member.filename, content


def zip_members(data: bytes, limit: int, max_members: int = 10000) -> Iterator[tuple[str, bytes]]:
    """Never extract to a filesystem; reject every member before yielding any."""
    yield from zip_file_members(io.BytesIO(data), limit=limit, max_members=max_members)


class VerifiedGzipStream:
    """Bounded streaming gzip reader verifying uncompressed byte budget, size, and SHA-256."""

    def __init__(
        self,
        path: Path,
        *,
        limit: int,
        expected_size: int | None = None,
        expected_sha256: str | None = None,
    ) -> None:
        if expected_size is not None and int(expected_size) > limit:
            raise ResourceLimit("Declared uncompressed size exceeds configured archive budget")
        self._limit = limit
        self._expected_size = int(expected_size) if expected_size is not None else None
        self._expected_sha256 = expected_sha256.lower() if expected_sha256 else None
        self._gz = gzip.open(path, "rb")
        self._hasher = hashlib.sha256()
        self._count = 0
        self._verified = False

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size < 0:
            raise ResourceLimit("Unbounded gzip read is forbidden; use bounded streaming")
        size = min(size, 65536, self._limit - self._count + 1)
        chunk = self._gz.read(size)
        if chunk:
            self._count += len(chunk)
            if self._count > self._limit:
                raise ResourceLimit("Gzip expansion exceeds configured budget")
            self._hasher.update(chunk)
            return chunk
        self.verify_eof()
        return b""

    def verify_eof(self) -> None:
        if self._verified:
            return
        while tail := self._gz.read(65536):
            self._count += len(tail)
            if self._count > self._limit:
                raise ResourceLimit("Gzip expansion exceeds configured budget")
            self._hasher.update(tail)
        actual = self._hasher.hexdigest().lower()
        if self._expected_size is not None and self._count != self._expected_size:
            raise ValueError("Uncompressed upstream size mismatch")
        if self._expected_sha256 is not None and actual != self._expected_sha256:
            raise ValueError("Uncompressed upstream SHA-256 mismatch")
        self._verified = True

    def close(self) -> None:
        self._gz.close()

    def __enter__(self) -> VerifiedGzipStream:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class _HashedTarMemberStream:
    """Bounded readable stream over one sequential tar member."""

    def __init__(self, stream: IO[bytes], account_fn: Any) -> None:
        self._stream = stream
        self._account = account_fn
        self._eof = False

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        chunk = self._stream.read(size)
        if chunk:
            self._account(chunk)
            return chunk
        self._eof = True
        return b""

    def drain(self) -> None:
        if self._eof:
            return
        while tail := self._stream.read(65536):
            self._account(tail)
        self._eof = True

    def verify_eof(self) -> None:
        self.drain()

    def close(self) -> None:
        self.drain()

    def __enter__(self) -> _HashedTarMemberStream:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def tar_gz_json_streams(
    path: Path,
    *,
    limit: int,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    max_members: int = 10000,
) -> Iterator[_HashedTarMemberStream]:
    """Stream validated .json payloads from a .tar.gz while verifying concatenated size and SHA-256."""
    if expected_size is not None and int(expected_size) > limit:
        raise ResourceLimit("Declared uncompressed size exceeds configured archive budget")
    exp_size = int(expected_size) if expected_size is not None else None
    exp_sha = expected_sha256.lower() if expected_sha256 else None
    hasher = hashlib.sha256()
    header_total = 0
    actual_total = 0
    members_seen = 0

    def account(chunk: bytes) -> None:
        nonlocal actual_total
        actual_total += len(chunk)
        if actual_total > limit:
            raise ResourceLimit("Tar archive expansion exceeds configured budget")
        hasher.update(chunk)

    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            members_seen += 1
            if members_seen > max_members:
                raise ResourceLimit("Tar archive member count limit")
            pure = PurePosixPath(member.name.replace("\\", "/"))
            if (
                pure.is_absolute()
                or ".." in pure.parts
                or ":" in member.name
                or member.issym()
                or member.islnk()
                or (not member.isfile() and not member.isdir())
            ):
                raise ValueError("Unsafe archive path/type")
            if member.isdir():
                continue
            header_total += member.size
            if header_total > limit:
                raise ResourceLimit("Tar archive expansion limit")
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            stream = _HashedTarMemberStream(extracted, account)
            if member.name.lower().endswith(".json"):
                yield stream
                stream.drain()
            else:
                stream.drain()

    actual_sha = hasher.hexdigest().lower()
    if exp_size is not None and actual_total != exp_size:
        raise ValueError("Uncompressed upstream size mismatch")
    if exp_sha is not None and actual_sha != exp_sha:
        raise ValueError("Uncompressed upstream SHA-256 mismatch")

def nvd_uncompress(data: bytes, meta: str, limit: int) -> bytes:
    fields = dict(line.split(":", 1) for line in meta.splitlines() if ":" in line)
    if int(fields["size"].strip()) > limit:
        raise ResourceLimit("NVD expansion limit")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or len(raw) != int(fields["size"].strip()) or digest(raw).lower() != fields["sha256"].strip().lower():
        raise ValueError("NVD uncompressed metadata integrity failure")
    return raw
