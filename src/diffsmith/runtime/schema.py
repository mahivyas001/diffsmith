"""Trace schema (diffsmith-trace-v1) and gzipped JSONL reader/writer."""

from __future__ import annotations

import gzip
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

SCHEMA_VERSION = "diffsmith-trace-v1"

EVENT_TYPES = ("call", "return", "line", "exception", "io_obs")

# Explicit status markers
TRACE_TRUNCATED = "TRACE_TRUNCATED"
UNSUPPORTED_CONCURRENCY = "UNSUPPORTED_CONCURRENCY"


@dataclass
class TraceEvent:
    """Single runtime trace event."""

    step: int
    event_type: str
    func: str
    file: str
    line: int
    call_depth: int
    invocation_idx: int
    locals_snapshot: dict[str, Any] = field(default_factory=dict)
    return_val: Any = None
    io_detail: Optional[dict[str, Any]] = None

    def __post_init__(self) -> None:
        if self.event_type not in EVENT_TYPES:
            raise ValueError(
                f"Invalid event_type {self.event_type!r}; expected one of {EVENT_TYPES}"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TraceEvent:
        return cls(
            step=int(data["step"]),
            event_type=str(data["event_type"]),
            func=str(data["func"]),
            file=str(data["file"]),
            line=int(data["line"]),
            call_depth=int(data["call_depth"]),
            invocation_idx=int(data["invocation_idx"]),
            locals_snapshot=dict(data.get("locals_snapshot") or {}),
            return_val=data.get("return_val"),
            io_detail=data.get("io_detail"),
        )


@dataclass
class TraceDocument:
    """Container for a parsed diffsmith-trace-v1 gzipped JSONL file."""

    schema_version: str = SCHEMA_VERSION
    status: Optional[str] = None
    status_detail: Optional[str] = None
    events: list[TraceEvent] = field(default_factory=list)


def write_trace_jsonl(
    path: str | Path,
    events: Iterable[TraceEvent],
    *,
    schema_version: str = SCHEMA_VERSION,
    status: Optional[str] = None,
    status_detail: Optional[str] = None,
) -> None:
    """Write a trace header and events to a gzipped JSONL file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    header = {
        "schema_version": schema_version,
        "status": status,
        "status_detail": status_detail,
    }
    with gzip.open(target, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps(header, ensure_ascii=False) + "\n")
        for event in events:
            fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")


def read_trace_jsonl(path: str | Path) -> TraceDocument:
    """Read and validate a diffsmith-trace-v1 gzipped JSONL file."""
    target = Path(path)
    with gzip.open(target, "rt", encoding="utf-8") as fh:
        header_line = fh.readline()
        if not header_line:
            raise ValueError(f"Empty trace file: {target}")
        header = json.loads(header_line)
        version = header.get("schema_version")
        if version != SCHEMA_VERSION:
            raise ValueError(
                f"Unsupported schema_version {version!r}; expected {SCHEMA_VERSION!r}"
            )
        events: list[TraceEvent] = []
        for raw_line in fh:
            line = raw_line.strip()
            if not line:
                continue
            events.append(TraceEvent.from_dict(json.loads(line)))

    return TraceDocument(
        schema_version=version,
        status=header.get("status"),
        status_detail=header.get("status_detail"),
        events=events,
    )
