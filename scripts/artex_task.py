"""Show what ARTEX did on a BlueDesk pentest. Read-only: it never starts, resumes or approves anything.

  set -a; . ./.env; set +a
  PYTHONPATH=. .venv/bin/python scripts/artex_task.py          # newest task
  PYTHONPATH=. .venv/bin/python scripts/artex_task.py 5        # one task
"""

from __future__ import annotations

import json
import os
import sys
import textwrap

from bluedesk import logic


def _get(path: str, **query: str):
    return logic._artex_request("GET", path, query=query or None)


def _newest() -> str:
    payload = _get("/api/tasks")
    items = payload if isinstance(payload, list) else next(
        (value for value in payload.values() if isinstance(value, list)), []
    )
    ids = [int(item["id"]) for item in items if str(item.get("id", "")).isdigit()]
    if not ids:
        raise SystemExit("ARTEX has no tasks yet.")
    return str(max(ids))


def _wrap(text: str, limit: int = 330) -> str:
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + " ..."
    return textwrap.fill(text, width=96, initial_indent="      ", subsequent_indent="      ")


def main() -> None:
    os.environ.setdefault("ARTEX_URL", "http://127.0.0.1:8787")
    task_id = sys.argv[1] if len(sys.argv) > 1 else _newest()
    task = _get(f"/api/tasks/{int(task_id)}")
    print(f"🎯 ARTEX task {task_id}: {task.get('name')}   status: {task.get('status')}")
    print(f"   target gate on: {task.get('target_gate')}")

    print("\n🔒 Scope")
    for item in _get(f"/api/tasks/{task_id}/scope").get("scope", []):
        how = "approved by operator" if item.get("approved_by_operator") else "added by ARTEX"
        print(f"      {item.get('kind')}: {item.get('domain')}  ({how})")

    print("\n🧠 What the agents wrote in the shared graph")
    for node in _get("/api/exploration/graph", task=task_id).get("nodes", []):
        try:
            summary = json.loads(node.get("payload") or "{}").get("summary", "")
        except (ValueError, AttributeError):
            summary = str(node.get("payload") or "")
        if summary:
            print(f"   [{node.get('type')} · {node.get('state')}]")
            print(_wrap(summary))

    planning = task.get("planning") or {}
    if planning.get("reason"):
        print(f"\n🤔 Planner state: {planning.get('state')}")
        print(_wrap(planning["reason"], 420))

    counts = task.get("findings") or {}
    tokens = task.get("tokens") or {}
    print("\n📊 Findings: " + ", ".join(f"{k} {counts.get(k, 0)}" for k in ("critical", "high", "medium", "low")))
    print(f"   LLM tokens: {tokens.get('input_tokens', 0):,} in, {tokens.get('output_tokens', 0):,} out")


if __name__ == "__main__":
    try:
        main()
    except logic.ArtexError as exc:
        raise SystemExit(f"ARTEX: {exc}")
