#!/usr/bin/env python3
"""Redacted, bounded, append-only audit journal for core operations.

Raw tokens, flags, passwords, cookies and request bodies are never written.
Values whose key looks secret are reduced to a reference, a length and a
SHA-256 digest; all string values are truncated to a fixed bound so a hostile
target response cannot bloat the audit trail.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Iterator, Mapping

JOURNAL_NAME = "runtime-journal.jsonl"
MAX_EVENT_BYTES = 16 * 1024
MAX_STRING = 512
MAX_DEPTH = 4
MAX_ITEMS = 64
_SECRET_KEY_PARTS = ("token", "password", "passwd", "secret", "cookie", "authorization",
                     "credential", "api_key", "apikey", "private", "signature")
_SECRET_KEY_SUFFIXES = ("_ref", "_id", "_name", "_digest", "_sha256", "_bytes")


def _looks_secret(key: str) -> bool:
    lowered = key.lower()
    if lowered.endswith(_SECRET_KEY_SUFFIXES):
        return False
    return any(part in lowered for part in _SECRET_KEY_PARTS)


def redact(value: Any, *, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        return "<depth-limit>"
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_ITEMS:
                result["<truncated>"] = True
                break
            text_key = str(key)[:MAX_STRING]
            if _looks_secret(text_key) and isinstance(item, str):
                result[text_key] = {"redacted": True, "bytes": len(item.encode("utf-8")),
                                    "sha256": hashlib.sha256(item.encode("utf-8")).hexdigest()}
            else:
                result[text_key] = redact(item, depth=depth + 1)
        return result
    if isinstance(value, (tuple, list)):
        items = list(value)
        out = [redact(item, depth=depth + 1) for item in items[:MAX_ITEMS]]
        if len(items) > MAX_ITEMS:
            out.append("<truncated>")
        return out
    if isinstance(value, str):
        return value[:MAX_STRING]
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return str(value)[:MAX_STRING]


class Journal:
    """Append-only redacted journal under an operator-protected directory."""

    def __init__(self, root: Path | str):
        self.root = Path(root)
        self.path = self.root / JOURNAL_NAME

    def _prepare(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def record(self, event: str, payload: Mapping[str, Any] | None = None, *,
               now: float | None = None) -> dict[str, Any]:
        if not isinstance(event, str) or not event:
            raise ValueError("journal event must be a non-empty string")
        entry = {"at": time.time() if now is None else float(now), "event": event,
                 "payload": redact(payload or {})}
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False, allow_nan=False, default=str)
        if len(line.encode("utf-8")) > MAX_EVENT_BYTES:
            entry["payload"] = {"<truncated>": True, "bytes": len(line.encode("utf-8"))}
            line = json.dumps(entry, sort_keys=True, ensure_ascii=False, allow_nan=False)
        self._prepare()
        with self.path.open("a", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
                handle.write(line + "\n")
                handle.flush()
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return entry

    def events(self) -> Iterator[dict[str, Any]]:
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                for raw in handle:
                    try:
                        yield json.loads(raw)
                    except json.JSONDecodeError:
                        continue
        except FileNotFoundError:
            return
