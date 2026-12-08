"""Observation-only I/O and determinism hooks for DiffSmith runtime tracing."""

from __future__ import annotations

import builtins
import http.client
import random
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Optional


class NetworkBlockedError(PermissionError):
    """Raised when deny_network=True and code attempts an HTTP/URL request."""


class IOObserver:
    """Context manager that seeds RNG, freezes time, and observes I/O calls."""

    def __init__(
        self,
        *,
        repo_root: Optional[str | Path] = None,
        seed: int = 0,
        freeze_time: bool = True,
        time_start: float = 1_700_000_000.0,
        time_step: float = 0.001,
        deny_network: bool = False,
        on_event: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve() if repo_root else None
        self.seed = seed
        self.freeze_time = freeze_time
        self._time_counter = time_start
        self.time_step = time_step
        self.deny_network = deny_network
        self.on_event = on_event
        self.observed_events: list[dict[str, Any]] = []

        self._orig_time: Any = None
        self._orig_monotonic: Any = None
        self._orig_http_request: Any = None
        self._orig_urlopen: Any = None
        self._orig_popen_init: Any = None
        self._orig_open: Any = None
        self._installed = False

    def _emit(self, detail: dict[str, Any]) -> None:
        self.observed_events.append(detail)
        if self.on_event is not None:
            self.on_event(detail)

    def _next_time(self) -> float:
        val = self._time_counter
        self._time_counter += self.time_step
        return val

    def install(self) -> None:
        if self._installed:
            return
        random.seed(self.seed)

        if self.freeze_time:
            self._orig_time = time.time
            self._orig_monotonic = time.monotonic
            time.time = self._next_time
            time.monotonic = self._next_time

        observer = self

        # HTTPConnection.request
        self._orig_http_request = http.client.HTTPConnection.request

        def _hooked_http_request(
            conn: http.client.HTTPConnection,
            method: str,
            url: str,
            body: Any = None,
            headers: Any = None,
            **kwargs: Any,
        ) -> Any:
            observer._emit(
                {
                    "op": "http_client",
                    "host": getattr(conn, "host", ""),
                    "method": method,
                    "url": url,
                    "blocked": observer.deny_network,
                }
            )
            if observer.deny_network:
                raise NetworkBlockedError(f"Network access denied: {method} {url}")
            return observer._orig_http_request(
                conn, method, url, body=body, headers=headers or {}, **kwargs
            )

        http.client.HTTPConnection.request = _hooked_http_request  # type: ignore[method-assign]

        # urllib.request.urlopen
        self._orig_urlopen = urllib.request.urlopen

        def _hooked_urlopen(url: Any, *args: Any, **kwargs: Any) -> Any:
            observer._emit(
                {
                    "op": "urllib_urlopen",
                    "url": str(getattr(url, "full_url", url)),
                    "blocked": observer.deny_network,
                }
            )
            if observer.deny_network:
                raise NetworkBlockedError(f"Network access denied: {url}")
            return observer._orig_urlopen(url, *args, **kwargs)

        urllib.request.urlopen = _hooked_urlopen

        # subprocess.Popen.__init__
        self._orig_popen_init = subprocess.Popen.__init__

        def _hooked_popen_init(proc_self: subprocess.Popen[Any], args: Any, **kwargs: Any) -> None:
            observer._emit({"op": "subprocess", "cmd": args})
            observer._orig_popen_init(proc_self, args, **kwargs)

        subprocess.Popen.__init__ = _hooked_popen_init  # type: ignore[method-assign]

        # builtins.open (observe writes inside target repo)
        self._orig_open = builtins.open

        def _hooked_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            if any(flag in mode for flag in ("w", "a", "x", "+")):
                try:
                    resolved = Path(file).resolve()
                    in_repo = (
                        observer.repo_root is None
                        or resolved == observer.repo_root
                        or observer.repo_root in resolved.parents
                    )
                except OSError:
                    in_repo = False
                    resolved = Path(str(file))
                if in_repo:
                    observer._emit(
                        {
                            "op": "file_write",
                            "path": str(resolved),
                            "mode": mode,
                        }
                    )
            return observer._orig_open(file, mode, *args, **kwargs)

        builtins.open = _hooked_open  # type: ignore[assignment]
        self._installed = True

    def uninstall(self) -> None:
        if not self._installed:
            return
        if self._orig_time is not None:
            time.time = self._orig_time
        if self._orig_monotonic is not None:
            time.monotonic = self._orig_monotonic
        if self._orig_http_request is not None:
            http.client.HTTPConnection.request = self._orig_http_request  # type: ignore[method-assign]
        if self._orig_urlopen is not None:
            urllib.request.urlopen = self._orig_urlopen
        if self._orig_popen_init is not None:
            subprocess.Popen.__init__ = self._orig_popen_init  # type: ignore[method-assign]
        if self._orig_open is not None:
            builtins.open = self._orig_open  # type: ignore[assignment]
        self._installed = False

    def __enter__(self) -> IOObserver:
        self.install()
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.uninstall()
