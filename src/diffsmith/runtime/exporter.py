"""Standalone zero-backend HTML exporter for aligned DiffSmith runtime traces."""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from diffsmith.runtime.aligner import AlignmentResult, DIVERGENT
from diffsmith.runtime.schema import TraceDocument


def _clean_path(file_path: str) -> str:
    norm = file_path.replace("\\", "/")
    if norm.startswith("<"):
        return norm
    # Strip Windows drive or deep temp/repo prefixes to a clean relative path
    if ":/" in norm or norm.startswith("/"):
        return norm.rsplit("/", 1)[-1]
    return norm


def _serialize_event(ev: Any) -> dict[str, Any]:
    d = ev.to_dict()
    d["file"] = _clean_path(str(d.get("file", "")))
    return d


def _build_payload(
    *,
    diff_text: str,
    base_doc: TraceDocument,
    head_doc: TraceDocument,
    alignment: AlignmentResult,
) -> dict[str, Any]:
    divergent_funcs = {
        key[0] for key, cls in alignment.classifications.items() if cls == DIVERGENT
    }
    first_div_idx = 0
    for idx, ev in enumerate(head_doc.events):
        if ev.func in divergent_funcs:
            first_div_idx = idx
            break

    return {
        "diff_text": diff_text,
        "base_status": base_doc.status,
        "head_status": head_doc.status,
        "base_events": [_serialize_event(e) for e in base_doc.events],
        "head_events": [_serialize_event(e) for e in head_doc.events],
        "findings": [asdict(f) for f in alignment.findings],
        "first_divergence_idx": first_div_idx,
    }


def _render_diff_html(diff_text: str) -> str:
    if not diff_text.strip():
        return '<div class="diff-line">(no diff)</div>'
    rows: list[str] = []
    for idx, raw in enumerate(diff_text.splitlines(), start=1):
        esc = html.escape(raw)
        cls = "diff-ctx"
        if raw.startswith("+") and not raw.startswith("+++"):
            cls = "diff-add"
        elif raw.startswith("-") and not raw.startswith("---"):
            cls = "diff-del"
        elif raw.startswith("@@"):
            cls = "diff-hunk"
        rows.append(f'<div class="diff-line {cls}"><span class="ln">{idx}</span>{esc}</div>')
    return "\n".join(rows)


def export_trace_html(
    output_path: str | Path,
    *,
    diff_text: str,
    base_doc: TraceDocument,
    head_doc: TraceDocument,
    alignment: AlignmentResult,
) -> Path:
    """Write a standalone zero-backend trace.html file."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = _build_payload(
        diff_text=diff_text,
        base_doc=base_doc,
        head_doc=head_doc,
        alignment=alignment,
    )
    embedded_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    diff_html = _render_diff_html(diff_text)

    doc_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DiffSmith Runtime Trace</title>
<style>
  :root {{ --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #e5e7eb; --muted: #9ca3af; --accent: #3b82f6; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 16px; background: var(--bg); color: var(--text); }}
  h1 {{ margin: 0 0 12px 0; font-size: 18px; display: flex; align-items: center; gap: 10px; }}
  h2 {{ margin: 0 0 8px 0; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  .row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 12px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px; }}
  .controls {{ display: flex; align-items: center; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }}
  button {{ background: var(--accent); color: #fff; border: none; border-radius: 6px; padding: 7px 14px; cursor: pointer; font-weight: 600; }}
  button:hover {{ filter: brightness(1.1); }}
  input[type="range"] {{ flex: 1; min-width: 180px; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; background: #1f2937; }}
  .badge-warn {{ background: #78350f; color: #fde68a; }}
  .badge-info {{ background: #1e3a8a; color: #bfdbfe; }}
  .diff-box {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; line-height: 1.45; overflow-x: auto; }}
  .diff-line {{ white-space: pre; padding: 1px 6px; }}
  .ln {{ display: inline-block; width: 32px; color: var(--muted); user-select: none; }}
  .diff-add {{ background: rgba(16, 185, 129, 0.16); color: #a7f3d0; }}
  .diff-del {{ background: rgba(239, 68, 68, 0.16); color: #fecaca; }}
  .diff-hunk {{ color: #93c5fd; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; font-family: ui-monospace, monospace; }}
  th, td {{ border-bottom: 1px solid var(--border); padding: 6px; text-align: left; }}
  tr.changed {{ background: rgba(245, 158, 11, 0.14); }}
</style>
</head>
<body>
  <h1>DiffSmith v2.0 Runtime Trace <span id="findingsBadges"></span></h1>
  <div class="controls card">
    <button id="jumpBtn" type="button">Jump to First Divergence</button>
    <input id="scrubber" type="range" min="0" max="0" value="0">
    <span id="stepLabel" class="badge">Step 0 / 0</span>
    <span class="badge">Keys: &larr; / &rarr;</span>
  </div>
  <div class="row">
    <div class="card">
      <h2>Before / After Diff</h2>
      <div class="diff-box">{diff_html}</div>
    </div>
    <div class="card">
      <h2>Call Stack &amp; Event</h2>
      <div id="stackView"></div>
    </div>
  </div>
  <div class="card">
    <h2>Base vs. Head Primitive Variables</h2>
    <table>
      <thead><tr><th>Variable</th><th>Base</th><th>Head</th></tr></thead>
      <tbody id="varTableBody"></tbody>
    </table>
  </div>
  <script id="trace-data" type="application/json">{embedded_json}</script>
  <script>
    const data = JSON.parse(document.getElementById("trace-data").textContent);
    const scrubber = document.getElementById("scrubber");
    const stepLabel = document.getElementById("stepLabel");
    const stackView = document.getElementById("stackView");
    const varTableBody = document.getElementById("varTableBody");
    const badgesEl = document.getElementById("findingsBadges");
    const maxLen = Math.max(data.base_events.length, data.head_events.length, 1);
    scrubber.max = String(maxLen - 1);
    scrubber.value = "0";

    badgesEl.innerHTML = (data.findings || []).map(f => {{
      const cls = f.provenance === "COLLATERAL_DIVERGENCE" ? "badge badge-warn" : "badge badge-info";
      const fnPart = f.func ? ` &middot; ${{f.func}}` : "";
      return `<span class="${{cls}}">${{f.rule_id}}${{fnPart}} (${{f.provenance}})</span>`;
    }}).join(" ");

    function fmtVal(obj, hasEvent) {{
      if (!hasEvent) return '<span style="color:var(--muted)">&mdash; (finished)</span>';
      if (obj === undefined) return '<span style="color:var(--muted)">&mdash;</span>';
      return `<code>${{JSON.stringify(obj)}}</code>`;
    }}

    function render(idx) {{
      const b = data.base_events[idx] || null;
      const h = data.head_events[idx] || null;
      stepLabel.textContent = "Step " + idx + " / " + (maxLen - 1);
      const ev = h || b;
      stackView.innerHTML = ev
        ? `<p><b>${{ev.event_type}}</b> <code>${{ev.func}}</code> (${{ev.file}}:${{ev.line}}) depth=${{ev.call_depth}}</p>`
        : "<p>No event</p>";

      const bLoc = (b && b.locals_snapshot) ? {{ ...b.locals_snapshot }} : {{}};
      const hLoc = (h && h.locals_snapshot) ? {{ ...h.locals_snapshot }} : {{}};
      if (b && b.return_val !== null && b.return_val !== undefined) bLoc["return"] = b.return_val;
      if (h && h.return_val !== null && h.return_val !== undefined) hLoc["return"] = h.return_val;
      const keys = Array.from(new Set([...Object.keys(bLoc), ...Object.keys(hLoc)]));
      varTableBody.innerHTML = keys.map(k => {{
        const bv = JSON.stringify(bLoc[k]);
        const hv = JSON.stringify(hLoc[k]);
        const cls = bv !== hv ? "changed" : "";
        return `<tr class="${{cls}}"><td><code>${{k}}</code></td><td>${{fmtVal(bLoc[k], !!b)}}</td><td>${{fmtVal(hLoc[k], !!h)}}</td></tr>`;
      }}).join("") || "<tr><td colspan='3'>No locals captured</td></tr>";
    }}

    scrubber.addEventListener("input", () => render(Number(scrubber.value)));
    document.getElementById("jumpBtn").addEventListener("click", () => {{
      scrubber.value = String(data.first_divergence_idx || 0);
      render(Number(scrubber.value));
    }});
    document.addEventListener("keydown", (e) => {{
      const cur = Number(scrubber.value);
      if (e.key === "ArrowRight" && cur < maxLen - 1) {{ scrubber.value = String(cur + 1); render(cur + 1); }}
      if (e.key === "ArrowLeft" && cur > 0) {{ scrubber.value = String(cur - 1); render(cur - 1); }}
    }});
    render(0);
  </script>
</body>
</html>
"""
    target.write_text(doc_html, encoding="utf-8")
    return target
