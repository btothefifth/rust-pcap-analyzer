"""Immutable evidence copies. Always authenticate all bytes before exposing a range."""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections import Counter
from pathlib import Path
from typing import Protocol

from ..investigation.common import MAX_BYTES, Problem, checked, confined, digest, need, sync

MAX_FILES = 4096
# One versioning check plus the worst bounded operation (a duplicate-only
# upload followed by complete re-verification). Activation uses three GETs.
MAX_REQUESTS = 1 + 4 * MAX_FILES


class EvidenceStore(Protocol):
    provider: str
    workspace: str

    def preflight(self, requests: int) -> None: ...
    def create(self, raw: bytes) -> dict: ...
    def read(self, locator: dict) -> bytes: ...
    def ranges(self, locator: dict, spans: list[tuple[int, int]]) -> list[bytes]: ...


def verify(ok):
    if not ok:
        raise Problem("source_quarantine", "evidence", "restore_dependency")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Objects:
    def __init__(self, workspace):
        self.workspace = checked(workspace)
        self.metrics = Counter()

    def preflight(self, requests):
        if self.metrics["requests"] + requests > MAX_REQUESTS:
            raise Problem("service_work", "requests", "reduce_input")

    def key(self, checksum):
        return digest([self.workspace, checked(checksum)])

    def create(self, raw):
        need(isinstance(raw, bytes) and len(raw) <= MAX_BYTES, "object_bytes")
        checksum = sha(raw)
        key = self.key(checksum)
        version, etag = self._put(key, raw)
        ref = dict(key=key, version=version, etag=etag, bytes=len(raw), sha256=checksum)
        self.read(ref)
        return ref

    def read(self, locator):
        verify(locator["key"] == self.key(locator["sha256"]))
        verify(type(locator["bytes"]) is int and 0 <= locator["bytes"] <= MAX_BYTES)
        verify(
            all(
                isinstance(locator[k], str) and 0 < len(locator[k]) <= 2048
                for k in ("version", "etag")
            )
        )
        verify(locator["version"] != "null")
        raw = self._get(locator)
        self.metrics["read_bytes"] += len(raw)
        verify(len(raw) == locator["bytes"] and sha(raw) == locator["sha256"])
        return raw

    def ranges(self, locator, spans):
        need(1 <= len(spans) <= 256, "ranges")
        total = 0
        for offset, length in spans:
            need(
                type(offset) is int
                and type(length) is int
                and offset >= 0
                and 0 < length <= locator["bytes"] - offset,
                "range",
            )
            total += length
        need(total <= MAX_BYTES, "range_bytes")
        # No independently signed sub-block manifest. Fetch once, then slice locally.
        raw = self.read(locator)
        self.metrics["range_returned_bytes"] += total
        self.metrics["range_fetched_bytes"] += len(raw)
        return [raw[start : start + size] for start, size in spans]


class Files(Objects):
    provider = "filesystem"

    def __init__(self, workspace, directory):
        super().__init__(workspace)
        self.directory = Path(directory).resolve(strict=True)

    def _put(self, key, raw):
        with tempfile.NamedTemporaryFile(dir=self.directory) as tmp:
            tmp.write(raw)
            tmp.flush()
            os.fsync(tmp.fileno())
            try:
                os.link(tmp.name, confined(self.directory, key))
                sync(self.directory)
                self.metrics["created_bytes"] += len(raw)
            except FileExistsError:
                self.metrics["duplicates"] += 1
        return key, sha(raw)

    def _get(self, ref):
        verify(ref["version"] == ref["key"] and ref["etag"] == ref["sha256"])
        path = confined(self.directory, ref["key"])
        verify(path.is_file())
        with path.open("rb") as stream:
            return stream.read(ref["bytes"] + 1)


def client(endpoint=None, *, loopback=False):
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config

    if loopback:
        import re

        need(
            isinstance(endpoint, str) and re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", endpoint),
            "loopback",
        )
    else:
        need(endpoint is None or endpoint.startswith("https://"), "tls")
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        config=Config(
            region_name="us-east-1" if loopback else None,
            signature_version=UNSIGNED if loopback else "s3v4",
            proxies={} if loopback else None,
            retries={"total_max_attempts": 1},
            connect_timeout=3,
            read_timeout=30 if loopback else 10,
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
            s3={"addressing_style": "path"},
        ),
    )


class VersionedS3(Objects):
    provider = "s3"

    def __init__(self, workspace, api, bucket):
        super().__init__(workspace)
        self.api = api
        self.bucket = bucket
        result = self._request("get_bucket_versioning")
        if result.get("Status") != "Enabled":
            raise Problem("unsupported_versioning", "bucket", "enable_versioning")

    def _request(self, method, **kwargs):
        from botocore.exceptions import BotoCoreError, ClientError

        self.preflight(1)
        self.metrics["requests"] += 1
        self.metrics[method] += 1
        try:
            return getattr(self.api, method)(Bucket=self.bucket, **kwargs)
        except ClientError as exc:
            if method == "put_object" and exc.response["ResponseMetadata"]["HTTPStatusCode"] == 412:
                self.metrics["duplicates"] += 1
                # Ambiguous acknowledgement. Discover the immutable version then reverify bytes.
                return self._request("head_object", Key=kwargs["Key"])
            raise Problem(
                "object_unavailable",
                "s3",
                "check_version",
                status=exc.response["ResponseMetadata"]["HTTPStatusCode"],
            ) from exc
        except BotoCoreError as exc:
            raise Problem("object_unavailable", "s3", "check_provider") from exc

    def _put(self, key, raw):
        self.metrics["submitted_bytes"] += len(raw)
        result = self._request("put_object", Key=key, Body=raw, IfNoneMatch="*")
        return result.get("VersionId"), result.get("ETag")

    def _get(self, ref):
        result = self._request(
            "get_object", Key=ref["key"], VersionId=ref["version"], IfMatch=ref["etag"]
        )
        stream = result["Body"]
        try:
            verify(
                result.get("VersionId") == ref["version"]
                and result.get("ETag") == ref["etag"]
                and result.get("ContentLength") == ref["bytes"]
            )
            return stream.read(ref["bytes"] + 1)
        finally:
            stream.close()
