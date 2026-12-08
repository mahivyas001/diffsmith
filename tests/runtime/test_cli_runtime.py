"""CLI integration tests for DiffSmith v2.0 runtime verification."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from diffsmith.cli import run_audit


def _init_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_dir, check=True, capture_output=True)
    (repo_dir / "app.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, check=True, capture_output=True)


def test_cli_backward_compatible_without_trace(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    diff_file = tmp_path / "p.diff"
    issue_file = tmp_path / "issue.txt"
    diff_file.write_text("diff --git a/a.py b/a.py\n", encoding="utf-8")
    issue_file.write_text("Fix bug\n", encoding="utf-8")

    code = run_audit(str(diff_file), str(issue_file), json_mode=True)
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert "runtime" not in payload


def test_cli_trace_export_ui_and_fail_on_divergence(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    _init_repo(repo_dir)

    diff_file = tmp_path / "p.diff"
    issue_file = tmp_path / "issue.txt"
    ui_file = tmp_path / "trace.html"
    diff_file.write_text(
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " import sys\n"
        "-sys.exit(0)\n"
        "+sys.exit(1)\n",
        encoding="utf-8",
    )
    issue_file.write_text("Update exit\n", encoding="utf-8")

    code = run_audit(
        str(diff_file),
        str(issue_file),
        json_mode=True,
        trace=True,
        repo_path=str(repo_dir),
        test_cmd=f'"{sys.executable}" app.py',
        export_ui=str(ui_file),
        fail_on_divergence=True,
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert "runtime" in payload
    assert payload["runtime"]["status"] == "DIVERGENT"
    assert ui_file.exists()
    html_text = ui_file.read_text(encoding="utf-8")
    assert "Jump to First Divergence" in html_text
    assert "trace-data" in html_text
