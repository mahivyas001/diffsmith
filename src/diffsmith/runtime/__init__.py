"""DiffSmith v2.0 runtime tracing, schema, and worktree isolation utilities."""

from diffsmith.runtime.schema import (
    EVENT_TYPES,
    SCHEMA_VERSION,
    TRACE_TRUNCATED,
    UNSUPPORTED_CONCURRENCY,
    TraceDocument,
    TraceEvent,
    read_trace_jsonl,
    write_trace_jsonl,
)
from diffsmith.runtime.worktree import (
    TESTS_MODIFIED,
    PatchApplyError,
    SubprocessResult,
    TestPolicyResult,
    WorktreeContext,
    WorktreeError,
    evaluate_test_diff_policy,
    extract_modified_files,
    is_test_file,
    run_sandboxed,
)

__all__ = [
    "EVENT_TYPES",
    "PatchApplyError",
    "SCHEMA_VERSION",
    "SubprocessResult",
    "TESTS_MODIFIED",
    "TRACE_TRUNCATED",
    "TestPolicyResult",
    "TraceDocument",
    "TraceEvent",
    "UNSUPPORTED_CONCURRENCY",
    "WorktreeContext",
    "WorktreeError",
    "evaluate_test_diff_policy",
    "extract_modified_files",
    "is_test_file",
    "read_trace_jsonl",
    "run_sandboxed",
    "write_trace_jsonl",
]
