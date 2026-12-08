"""Two-pass diff-scoped Python tracer (sys.monitoring on 3.12+, sys.settrace fallback)."""

from __future__ import annotations

import asyncio
import sys
import threading
from pathlib import Path
from types import FrameType
from typing import Any, Optional, Sequence

from diffsmith.runtime.io_observer import IOObserver
from diffsmith.runtime.schema import (
    TRACE_TRUNCATED,
    UNSUPPORTED_CONCURRENCY,
    TraceEvent,
)


class TracerError(RuntimeError):
    """Raised when the tracer cannot attach safely."""


class UnsupportedConcurrencyError(TracerError):
    """Raised when threads or asyncio are detected."""


def sanitize_value(
    val: Any,
    *,
    depth: int = 0,
    max_depth: int = 2,
    max_items: int = 10,
    seen: Optional[set[int]] = None,
) -> Any:
    """Convert a runtime value into a bounded JSON-safe snapshot."""
    if val is None or isinstance(val, bool | int | float):
        return val
    if isinstance(val, str):
        return val if len(val) <= 200 else val[:197] + "..."

    if seen is None:
        seen = set()

    obj_id = id(val)
    if obj_id in seen or depth >= max_depth:
        return f"<{type(val).__name__}>"

    seen.add(obj_id)
    try:
        if isinstance(val, list | tuple):
            items = [
                sanitize_value(
                    item,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_items=max_items,
                    seen=seen,
                )
                for item in val[:max_items]
            ]
            return items
        if isinstance(val, dict):
            out: dict[str, Any] = {}
            for idx, (k, v) in enumerate(val.items()):
                if idx >= max_items:
                    break
                out[str(k)] = sanitize_value(
                    v,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_items=max_items,
                    seen=seen,
                )
            return out
    finally:
        seen.discard(obj_id)

    return f"<{type(val).__name__}>"


class DiffScopedTracer:
    """Two-pass Python tracer scoped strictly to target repo files."""

    def __init__(
        self,
        *,
        repo_root: str | Path,
        target_files: Sequence[str | Path] = (),
        include_caller_hop: bool = False,
        max_events: int = 5000,
        deep_window: Optional[tuple[int, int]] = None,
        io_observer: Optional[IOObserver] = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.target_files = {
            (self.repo_root / f).resolve() if not Path(f).is_absolute() else Path(f).resolve()
            for f in target_files
        }
        self.include_caller_hop = include_caller_hop
        self.max_events = max_events
        self.deep_window = deep_window
        self.io_observer = io_observer

        self.events: list[TraceEvent] = []
        self.status: Optional[str] = None
        self.status_detail: Optional[str] = None
        self._call_depth = 0
        self._invocation_idx = 0
        self._step = 0
        self._active = False
        self._using_monitoring = False
        self._tool_id = 1

    def _is_ignored_path(self, path_str: str) -> bool:
        if not path_str or path_str.startswith("<"):
            return True
        norm = path_str.replace("\\", "/")
        if "site-packages" in norm or "dist-packages" in norm:
            return True
        try:
            resolved = Path(path_str).resolve()
        except OSError:
            return True
        return self.repo_root not in resolved.parents and resolved != self.repo_root

    def _in_scope(self, path_str: str, caller_file: Optional[str] = None) -> bool:
        if self._is_ignored_path(path_str):
            return False
        if not self.target_files:
            return True
        resolved = Path(path_str).resolve()
        if resolved in self.target_files:
            return True
        if self.include_caller_hop and caller_file and not self._is_ignored_path(caller_file):
            return Path(caller_file).resolve() in self.target_files
        return False

    def _record(
        self,
        *,
        event_type: str,
        func: str,
        file: str,
        line: int,
        locals_snapshot: Optional[dict[str, Any]] = None,
        return_val: Any = None,
        io_detail: Optional[dict[str, Any]] = None,
    ) -> bool:
        if sum(1 for t in threading.enumerate() if not t.daemon) > 1:
            self.status = UNSUPPORTED_CONCURRENCY
            self.status_detail = "Multithreaded execution detected during trace"
            self.stop()
            return False
        if len(self.events) >= self.max_events:
            self.status = TRACE_TRUNCATED
            self.status_detail = f"max_events={self.max_events}"
            self.stop()
            return False

        self.events.append(
            TraceEvent(
                step=self._step,
                event_type=event_type,
                func=func,
                file=file,
                line=line,
                call_depth=self._call_depth,
                invocation_idx=self._invocation_idx,
                locals_snapshot=locals_snapshot or {},
                return_val=return_val,
                io_detail=io_detail,
            )
        )
        self._step += 1
        return True

    def _in_deep_window(self, step: int) -> bool:
        if self.deep_window is None:
            return False
        return self.deep_window[0] <= step <= self.deep_window[1]

    def _settrace_callback(self, frame: FrameType, event: str, arg: Any) -> Any:
        if not self._active:
            return None
        filename = frame.f_code.co_filename
        caller_file = frame.f_back.f_code.co_filename if frame.f_back else None
        if not self._in_scope(filename, caller_file):
            return None

        func_name = frame.f_code.co_name
        lineno = frame.f_lineno
        locals_snap: dict[str, Any] = {}
        if self._in_deep_window(self._step):
            locals_snap = {
                str(k): sanitize_value(v)
                for k, v in list(frame.f_locals.items())[:20]
            }

        if event == "call":
            self._call_depth += 1
            self._invocation_idx += 1
            self._record(
                event_type="call",
                func=func_name,
                file=filename,
                line=lineno,
                locals_snapshot=locals_snap,
            )
        elif event == "line":
            self._record(
                event_type="line",
                func=func_name,
                file=filename,
                line=lineno,
                locals_snapshot=locals_snap,
            )
        elif event == "return":
            ret = sanitize_value(arg) if self._in_deep_window(self._step) else None
            self._record(
                event_type="return",
                func=func_name,
                file=filename,
                line=lineno,
                locals_snapshot=locals_snap,
                return_val=ret,
            )
            self._call_depth = max(0, self._call_depth - 1)
        elif event == "exception":
            exc_type = arg[0].__name__ if arg and arg[0] else "Exception"
            self._record(
                event_type="exception",
                func=func_name,
                file=filename,
                line=lineno,
                locals_snapshot={"exception": exc_type},
            )
        return self._settrace_callback

    def _on_io_event(self, detail: dict[str, Any]) -> None:
        if not self._active:
            return
        self._record(
            event_type="io_obs",
            func="<io>",
            file="<io>",
            line=0,
            io_detail=detail,
        )

    def start(self) -> None:
        if sys.gettrace() is not None:
            raise TracerError("Active sys.gettrace() detected; refusing to attach tracer.")
        if sum(1 for t in threading.enumerate() if not t.daemon) > 1:
            raise UnsupportedConcurrencyError(
                "Multiple threads detected; multithreaded tracing is unsupported."
            )
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is not None:
            raise UnsupportedConcurrencyError(
                "Active asyncio event loop detected; async tracing is unsupported."
            )

        if self.io_observer is not None:
            self.io_observer.on_event = self._on_io_event

        self._active = True
        # Use sys.settrace when deep_window is requested or on Python < 3.12
        if self.deep_window is None and hasattr(sys, "monitoring"):
            try:
                mon = sys.monitoring
                mon.use_tool_id(self._tool_id, "diffsmith")
                events = (
                    mon.events.PY_START
                    | mon.events.PY_RETURN
                    | mon.events.LINE
                    | mon.events.RAISE
                )
                mon.set_events(self._tool_id, events)

                def _on_start(code: Any, offset: int) -> Any:
                    if not self._active or not self._in_scope(code.co_filename):
                        return mon.DISABLE
                    self._call_depth += 1
                    self._invocation_idx += 1
                    self._record(
                        event_type="call",
                        func=code.co_name,
                        file=code.co_filename,
                        line=code.co_firstlineno,
                    )

                def _on_return(code: Any, offset: int, retval: Any) -> Any:
                    if not self._active or not self._in_scope(code.co_filename):
                        return mon.DISABLE
                    self._record(
                        event_type="return",
                        func=code.co_name,
                        file=code.co_filename,
                        line=code.co_firstlineno,
                    )
                    self._call_depth = max(0, self._call_depth - 1)

                def _on_line(code: Any, line_number: int) -> Any:
                    if not self._active or not self._in_scope(code.co_filename):
                        return mon.DISABLE
                    self._record(
                        event_type="line",
                        func=code.co_name,
                        file=code.co_filename,
                        line=line_number,
                    )

                def _on_raise(code: Any, offset: int, exc: BaseException) -> Any:
                    if not self._active or not self._in_scope(code.co_filename):
                        return None
                    self._record(
                        event_type="exception",
                        func=code.co_name,
                        file=code.co_filename,
                        line=code.co_firstlineno,
                        locals_snapshot={"exception": type(exc).__name__},
                    )

                mon.register_callback(self._tool_id, mon.events.PY_START, _on_start)
                mon.register_callback(self._tool_id, mon.events.PY_RETURN, _on_return)
                mon.register_callback(self._tool_id, mon.events.LINE, _on_line)
                mon.register_callback(self._tool_id, mon.events.RAISE, _on_raise)
                self._using_monitoring = True
                return
            except ValueError:
                pass

        sys.settrace(self._settrace_callback)

    def stop(self) -> None:
        if not self._active:
            return
        self._active = False
        if self._using_monitoring and hasattr(sys, "monitoring"):
            mon = sys.monitoring
            mon.set_events(self._tool_id, 0)
            mon.free_tool_id(self._tool_id)
            self._using_monitoring = False
        else:
            sys.settrace(None)

    def __enter__(self) -> DiffScopedTracer:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.stop()
