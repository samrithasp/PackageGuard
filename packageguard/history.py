"""Privacy-preserving local scan history storage (metadata only, no source code)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .config import MAX_HISTORY_ENTRIES


DEFAULT_HISTORY_PATH = Path(__file__).resolve().parent.parent / ".packageguard_history.json"


def load_history(path: Path = DEFAULT_HISTORY_PATH) -> list[dict[str, Any]]:
    """Read recent scan summaries from local JSON file safely."""
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
    except (OSError, ValueError):
        return []
    return []


def append_history(summary: dict[str, Any], path: Path = DEFAULT_HISTORY_PATH) -> list[dict[str, Any]]:
    """Prepend a new privacy-safe scan summary and keep only the latest entries."""
    existing = load_history(path)
    updated = [summary, *existing][:MAX_HISTORY_ENTRIES]
    try:
        path.write_text(json.dumps(updated, indent=2), encoding="utf-8")
    except OSError:
        pass
    return updated


def clear_history(path: Path = DEFAULT_HISTORY_PATH) -> None:
    """Clear stored scan history."""
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass
