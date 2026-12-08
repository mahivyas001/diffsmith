"""Diff-aware trace alignment, divergence classification, and provenance analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from diffsmith.runtime.schema import (
    TRACE_TRUNCATED,
    UNSUPPORTED_CONCURRENCY,
    TraceDocument,
    TraceEvent,
)

EQUIVALENT = "EQUIVALENT"
DIVERGENT = "DIVERGENT"
UNCERTAIN = "UNCERTAIN"

INTENDED_SURFACE = "INTENDED_SURFACE"
COLLATERAL_DIVERGENCE = "COLLATERAL_DIVERGENCE"

DYN001_NEW_EXTERNAL_IO = "DYN001_NEW_EXTERNAL_IO"
DYN002_VALUE_DIVERGENCE = "DYN002_VALUE_DIVERGENCE"
DYN003_CONTROL_FLOW_SHIFT = "DYN003_CONTROL_FLOW_SHIFT"

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class DiffHunkMap:
    """Maps base line numbers to head line numbers and tracks non-whitespace changed ranges."""

    line_map: dict[str, dict[int, int]] = field(default_factory=dict)
    changed_ranges: dict[str, list[tuple[int, int]]] = field(default_factory=dict)

    @classmethod
    def from_diff(cls, diff_text: str) -> DiffHunkMap:
        result = cls()
        current_file: Optional[str] = None
        lines = diff_text.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.startswith("+++ b/"):
                current_file = line[6:].replace("\\", "/").lstrip("/")
                result.line_map.setdefault(current_file, {})
                result.changed_ranges.setdefault(current_file, [])
                i += 1
                continue

            match = _HUNK_RE.match(line)
            if match and current_file is not None:
                old_ln = int(match.group(1))
                new_ln = int(match.group(3))
                i += 1
                hunk_lines: list[str] = []
                while i < len(lines) and not lines[i].startswith(("@@ ", "diff --git ", "+++ ", "--- ")):
                    hunk_lines.append(lines[i])
                    i += 1

                removed = [hl[1:] for hl in hunk_lines if hl.startswith("-")]
                added = [hl[1:] for hl in hunk_lines if hl.startswith("+")]
                is_whitespace_only = (
                    len(removed) == len(added)
                    and all("".join(r.split()) == "".join(a.split()) for r, a in zip(removed, added))
                )

                hunk_new_start = new_ln
                for hl in hunk_lines:
                    if hl.startswith("-"):
                        old_ln += 1
                    elif hl.startswith("+"):
                        new_ln += 1
                    else:
                        result.line_map[current_file][old_ln] = new_ln
                        old_ln += 1
                        new_ln += 1

                if not is_whitespace_only and (removed or added):
                    hunk_new_end = max(hunk_new_start, new_ln - 1)
                    result.changed_ranges[current_file].append((hunk_new_start, hunk_new_end))
                continue

            i += 1

        return result

    def _resolve_key(self, mapping: dict[str, Any], file: str) -> Optional[str]:
        norm = file.replace("\\", "/").lstrip("/")
        if norm in mapping:
            return norm
        for key in mapping:
            if norm.endswith("/" + key) or norm == key:
                return key
        return None

    def map_base_line(self, file: str, base_line: int) -> int:
        key = self._resolve_key(self.line_map, file)
        if key is None:
            return base_line
        return self.line_map[key].get(base_line, base_line)

    def is_in_changed_hunk(self, file: str, head_line: int) -> bool:
        key = self._resolve_key(self.changed_ranges, file)
        if key is None:
            return False
        for start, end in self.changed_ranges[key]:
            if start <= head_line <= end:
                return True
        return False


@dataclass
class Finding:
    """Structured runtime divergence finding with provenance."""

    rule_id: str
    severity: str
    provenance: str
    func: str
    file: str
    line: int
    message: str
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class InvocationRecord:
    """Events belonging to a single (func, call_stack_context, invocation_idx)."""

    key: tuple[str, tuple[str, ...], int]
    events: list[TraceEvent] = field(default_factory=list)


@dataclass
class AlignmentResult:
    """Overall result of aligning base and head traces."""

    classifications: dict[tuple[str, tuple[str, ...], int], str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


def _group_invocations(doc: TraceDocument) -> dict[tuple[str, tuple[str, ...], int], InvocationRecord]:
    groups: dict[tuple[str, tuple[str, ...], int], InvocationRecord] = {}
    stack: list[str] = []
    for ev in doc.events:
        if ev.event_type == "io_obs":
            continue
        if ev.event_type == "call":
            ctx = tuple(stack)
            stack.append(ev.func)
            key = (ev.func, ctx, ev.invocation_idx)
            groups.setdefault(key, InvocationRecord(key=key)).events.append(ev)
        elif ev.event_type == "return":
            if stack and stack[-1] == ev.func:
                stack.pop()
            ctx = tuple(stack)
            key = (ev.func, ctx, ev.invocation_idx)
            groups.setdefault(key, InvocationRecord(key=key)).events.append(ev)
        else:
            ctx = tuple(stack[:-1]) if stack else ()
            key = (ev.func, ctx, ev.invocation_idx)
            groups.setdefault(key, InvocationRecord(key=key)).events.append(ev)
    return groups


def _has_unhandled_exception(events: list[TraceEvent]) -> bool:
    last_exc_idx = -1
    for idx, ev in enumerate(events):
        if ev.event_type == "exception":
            last_exc_idx = idx
    if last_exc_idx == -1:
        return False
    return not any(ev.event_type == "line" for ev in events[last_exc_idx + 1 :])


def _provenance_for(diff_map: DiffHunkMap, file: str, line: int) -> tuple[str, str]:
    if diff_map.is_in_changed_hunk(file, line):
        return INTENDED_SURFACE, "INFO"
    return COLLATERAL_DIVERGENCE, "WARNING"


def align_traces(
    base: TraceDocument,
    head: TraceDocument,
    diff_text: str,
) -> AlignmentResult:
    """Align base and head traces, classify invocations, and emit findings."""
    diff_map = DiffHunkMap.from_diff(diff_text)
    result = AlignmentResult()
    truncated = (
        base.status in (TRACE_TRUNCATED, UNSUPPORTED_CONCURRENCY)
        or head.status in (TRACE_TRUNCATED, UNSUPPORTED_CONCURRENCY)
    )

    # DYN001: Compare external I/O observations
    base_io = {(e.io_detail or {}).get("op"): (e.io_detail or {}) for e in base.events if e.event_type == "io_obs"}
    for ev in head.events:
        if ev.event_type != "io_obs" or not ev.io_detail:
            continue
        op = ev.io_detail.get("op")
        if op not in base_io:
            prov, sev = _provenance_for(diff_map, ev.file, ev.line)
            result.findings.append(
                Finding(
                    rule_id=DYN001_NEW_EXTERNAL_IO,
                    severity=sev,
                    provenance=prov,
                    func=ev.func,
                    file=ev.file,
                    line=ev.line,
                    message=f"Observed new external I/O ({op}) in head (observation, not proof of malice).",
                    detail=dict(ev.io_detail),
                )
            )

    base_groups = _group_invocations(base)
    head_groups = _group_invocations(head)
    all_keys = list(dict.fromkeys([*base_groups.keys(), *head_groups.keys()]))

    for key in all_keys:
        b_rec = base_groups.get(key)
        h_rec = head_groups.get(key)
        if b_rec is None or h_rec is None:
            result.classifications[key] = UNCERTAIN
            continue

        diverged = False
        # Check unhandled exceptions (DYN003)
        b_rets = [e for e in b_rec.events if e.event_type == "return"]
        h_rets = [e for e in h_rec.events if e.event_type == "return"]
        if _has_unhandled_exception(h_rec.events) and not _has_unhandled_exception(b_rec.events):
            h_excs = [e for e in h_rec.events if e.event_type == "exception"]
            diverged = True
            exc_ev = h_excs[0]
            prov, sev = _provenance_for(diff_map, exc_ev.file, exc_ev.line)
            result.findings.append(
                Finding(
                    rule_id=DYN003_CONTROL_FLOW_SHIFT,
                    severity=sev,
                    provenance=prov,
                    func=exc_ev.func,
                    file=exc_ev.file,
                    line=exc_ev.line,
                    message=f"New exception observed in {exc_ev.func}.",
                    detail={"exception": exc_ev.locals_snapshot.get("exception")},
                )
            )

        # Check control-flow line sequence (DYN003)
        b_lines = [diff_map.map_base_line(e.file, e.line) for e in b_rec.events if e.event_type == "line"]
        h_lines = [e.line for e in h_rec.events if e.event_type == "line"]
        if b_lines != h_lines:
            diverged = True
            ref_ev = h_rec.events[-1]
            prov, sev = _provenance_for(diff_map, ref_ev.file, ref_ev.line)
            result.findings.append(
                Finding(
                    rule_id=DYN003_CONTROL_FLOW_SHIFT,
                    severity=sev,
                    provenance=prov,
                    func=ref_ev.func,
                    file=ref_ev.file,
                    line=ref_ev.line,
                    message=f"Control-flow branch shift in {ref_ev.func}.",
                    detail={"base_lines": b_lines, "head_lines": h_lines},
                )
            )

        # Check return value & shared locals_snapshot (DYN002)
        if b_rets and h_rets:
            b_ret, h_ret = b_rets[-1], h_rets[-1]
            shared_keys = set(b_ret.locals_snapshot) & set(h_ret.locals_snapshot)
            locals_differ = any(
                b_ret.locals_snapshot[k] != h_ret.locals_snapshot[k] for k in shared_keys
            )
            if b_ret.return_val != h_ret.return_val or locals_differ:
                diverged = True
                prov, sev = _provenance_for(diff_map, h_ret.file, h_ret.line)
                result.findings.append(
                    Finding(
                        rule_id=DYN002_VALUE_DIVERGENCE,
                        severity=sev,
                        provenance=prov,
                        func=h_ret.func,
                        file=h_ret.file,
                        line=h_ret.line,
                        message=f"Value divergence in {h_ret.func}.",
                        detail={
                            "base_return": b_ret.return_val,
                            "head_return": h_ret.return_val,
                        },
                    )
                )

        if truncated and not diverged:
            result.classifications[key] = UNCERTAIN
        else:
            result.classifications[key] = DIVERGENT if diverged else EQUIVALENT

    return result
