"""Ephemeral Git worktree management, test-diff policy, and sandboxed subprocess runner."""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional, Sequence

try:
    import resource
except ImportError:  # Windows
    resource = None  # type: ignore[assignment]

TESTS_MODIFIED = "TESTS_MODIFIED"

_DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")


class WorktreeError(RuntimeError):
    """Raised when Git worktree setup or cleanup fails."""


class PatchApplyError(WorktreeError):
    """Raised when applying a diff patch to the head worktree fails."""


@dataclass
class TestPolicyResult:
    """Result of evaluating a diff against candidate test files."""

    status: str
    modified_test_files: list[str] = field(default_factory=list)
    unchanged_tests: list[str] = field(default_factory=list)


@dataclass
class SubprocessResult:
    """Result of a sandboxed subprocess execution."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


_GIT_ENV_STRIP = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


def _clean_git_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in _GIT_ENV_STRIP:
        env.pop(key, None)
    return env


def _run_git(args: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=_clean_git_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


class WorktreeContext:
    """Manages ephemeral base and head Git worktrees for differential execution."""

    def __init__(
        self,
        repo_root: str | Path,
        base_ref: str = "HEAD",
        diff_text: Optional[str] = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.base_ref = base_ref
        self.diff_text = diff_text
        self._temp_dir: Optional[Path] = None
        self.base_dir: Optional[Path] = None
        self.head_dir: Optional[Path] = None

    def create(self) -> tuple[Path, Path]:
        """Create base and head worktrees and optionally apply diff_text to head."""
        if self._temp_dir is not None:
            assert self.base_dir is not None and self.head_dir is not None
            return self.base_dir, self.head_dir

        temp_dir = Path(tempfile.mkdtemp(prefix="diffsmith-wt-"))
        base_dir = temp_dir / "base"
        head_dir = temp_dir / "head"

        try:
            res_base = _run_git(
                ["worktree", "add", "--detach", str(base_dir), self.base_ref],
                cwd=self.repo_root,
            )
            if res_base.returncode != 0:
                raise WorktreeError(f"Failed to create base worktree: {res_base.stderr.strip()}")

            res_head = _run_git(
                ["worktree", "add", "--detach", str(head_dir), self.base_ref],
                cwd=self.repo_root,
            )
            if res_head.returncode != 0:
                raise WorktreeError(f"Failed to create head worktree: {res_head.stderr.strip()}")

            if self.diff_text and self.diff_text.strip():
                normalized_diff = self.diff_text.replace("\r\n", "\n")
                apply_proc = subprocess.run(
                    ["git", "apply", "--whitespace=nowarn", "--ignore-space-change", "-"],
                    cwd=str(head_dir),
                    env=_clean_git_env(),
                    input=normalized_diff,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                if apply_proc.returncode != 0:
                    raise PatchApplyError(
                        f"git apply failed on head worktree: {apply_proc.stderr.strip()}"
                    )
        except Exception:
            self._temp_dir = temp_dir
            self.base_dir = base_dir
            self.head_dir = head_dir
            self.cleanup()
            raise

        self._temp_dir = temp_dir
        self.base_dir = base_dir
        self.head_dir = head_dir
        return base_dir, head_dir

    def cleanup(self) -> None:
        """Remove ephemeral worktrees and temporary directory."""
        for wt in (self.base_dir, self.head_dir):
            if wt is not None and wt.exists():
                _run_git(["worktree", "remove", "--force", str(wt)], cwd=self.repo_root)
        _run_git(["worktree", "prune"], cwd=self.repo_root)
        if self._temp_dir is not None and self._temp_dir.exists():
            shutil.rmtree(self._temp_dir, ignore_errors=True)
        self._temp_dir = None
        self.base_dir = None
        self.head_dir = None

    def __enter__(self) -> WorktreeContext:
        self.create()
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.cleanup()


def extract_modified_files(diff_text: str) -> list[str]:
    """Extract normalized POSIX-style file paths touched by a unified diff."""
    files: list[str] = []
    seen: set[str] = set()
    for line in diff_text.splitlines():
        match = _DIFF_GIT_RE.match(line)
        if match:
            for candidate in (match.group(1), match.group(2)):
                norm = candidate.replace("\\", "/").lstrip("/")
                if norm not in seen:
                    seen.add(norm)
                    files.append(norm)
    return files


def is_test_file(path: str) -> bool:
    """Return True if a relative path looks like a Python test file."""
    norm = path.replace("\\", "/").lstrip("/")
    parts = norm.split("/")
    filename = parts[-1] if parts else ""
    if any(part in ("tests", "test") for part in parts[:-1]):
        return True
    return filename.startswith("test_") or filename.endswith("_test.py")


def evaluate_test_diff_policy(
    diff_text: str,
    candidate_tests: Sequence[str],
    *,
    allow_modified_tests: bool = False,
) -> TestPolicyResult:
    """Check whether diff_text modifies test files and filter candidate_tests."""
    modified = extract_modified_files(diff_text)
    modified_tests = [p for p in modified if is_test_file(p)]
    modified_set = {p.replace("\\", "/").lstrip("/") for p in modified_tests}

    unchanged = [
        t for t in candidate_tests if t.replace("\\", "/").lstrip("/") not in modified_set
    ]
    if modified_tests and not allow_modified_tests:
        return TestPolicyResult(
            status=TESTS_MODIFIED,
            modified_test_files=modified_tests,
            unchanged_tests=unchanged,
        )
    return TestPolicyResult(
        status="OK",
        modified_test_files=modified_tests,
        unchanged_tests=list(candidate_tests) if allow_modified_tests else unchanged,
    )


def _make_preexec_fn(cpu_limit_s: Optional[int], mem_limit_mb: Optional[int]):
    if resource is None or (cpu_limit_s is None and mem_limit_mb is None):
        return None

    def _apply_limits() -> None:
        if cpu_limit_s is not None and hasattr(resource, "RLIMIT_CPU"):
            try:
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit_s, cpu_limit_s))
            except (ValueError, OSError):
                pass
        if mem_limit_mb is not None and hasattr(resource, "RLIMIT_AS"):
            limit_bytes = mem_limit_mb * 1024 * 1024
            try:
                resource.setrlimit(resource.RLIMIT_AS, (limit_bytes, limit_bytes))
            except (ValueError, OSError):
                pass

    return _apply_limits


def run_sandboxed(
    cmd: Sequence[str],
    *,
    cwd: str | Path,
    timeout_s: float = 30.0,
    cpu_limit_s: Optional[int] = None,
    mem_limit_mb: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> SubprocessResult:
    """Run a command in a new session with pinned env, resource limits, and hard timeout."""
    pinned_env = dict(os.environ)
    pinned_env.update(
        {
            "PYTHONHASHSEED": "0",
            "TZ": "UTC",
            "LC_ALL": "C",
        }
    )
    if env:
        pinned_env.update(env)

    popen_kwargs: dict[str, object] = {
        "cwd": str(cwd),
        "env": pinned_env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "start_new_session": True,
    }
    preexec_fn = _make_preexec_fn(cpu_limit_s, mem_limit_mb)
    if preexec_fn is not None and sys.platform != "win32":
        popen_kwargs["preexec_fn"] = preexec_fn

    proc = subprocess.Popen(list(cmd), **popen_kwargs)  # type: ignore[arg-type]
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        return SubprocessResult(
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=False,
        )
    except subprocess.TimeoutExpired:
        if sys.platform != "win32":
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            proc.kill()
        stdout, stderr = proc.communicate()
        return SubprocessResult(
            returncode=-1,
            stdout=stdout,
            stderr=stderr,
            timed_out=True,
        )
