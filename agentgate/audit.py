"""Tamper-evident audit log.

Append-only JSONL where every record carries the SHA-256 of the previous record.
Editing or deleting any line breaks the chain from that point on, and
`verify_chain` reports the first broken line. Argument values are never written:
only their keys and a digest, so the log itself is not a PII/secret sink.

Ship the file (or each record) to WORM storage (S3 Object Lock, immutable blob)
and anchor the latest hash periodically; the chain proves order and integrity,
the storage proves the file was not replaced wholesale.
"""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, default=str).encode()


def digest_args(args: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(args)).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._records: list[dict[str, Any]] = []
        self._last_hash = GENESIS
        if self.path and self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self._records.append(rec)
                    self._last_hash = rec["hash"]

    @property
    def records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            body = dict(event)
            body["prev_hash"] = self._last_hash
            body["hash"] = hashlib.sha256(_canonical(body)).hexdigest()
            self._records.append(body)
            self._last_hash = body["hash"]
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(body, sort_keys=True, default=str) + "\n")
            return body


def verify_chain(records: list[dict[str, Any]]) -> tuple[bool, int | None]:
    """Returns (ok, index_of_first_bad_record)."""
    prev = GENESIS
    for i, rec in enumerate(records):
        body = {k: v for k, v in rec.items() if k != "hash"}
        if body.get("prev_hash") != prev:
            return False, i
        if hashlib.sha256(_canonical(body)).hexdigest() != rec.get("hash"):
            return False, i
        prev = rec["hash"]
    return True, None


def verify_file(path: str | Path) -> tuple[bool, int | None]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return verify_chain([json.loads(line) for line in lines if line.strip()])
