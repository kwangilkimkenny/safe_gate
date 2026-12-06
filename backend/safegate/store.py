"""Event log in SQLite.

Privacy by design: only the *masked* text (truncated) and detection metadata are stored.
Raw student messages and raw AI answers are never written to disk.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .policy import DATA_DIR

DB_PATH = DATA_DIR / "events.db"
PREVIEW_LEN = 120

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    session_id TEXT,
    direction TEXT NOT NULL,
    action TEXT NOT NULL,
    level TEXT NOT NULL,
    risk_score REAL NOT NULL,
    components TEXT NOT NULL,
    pii_types TEXT NOT NULL,
    rule_categories TEXT NOT NULL,
    content_categories TEXT NOT NULL,
    preview TEXT NOT NULL,
    model TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
"""


class EventStore:
    def __init__(self, path: Path = DB_PATH):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def log(self, *, session_id: str | None, analysis: dict, model: str | None = None) -> None:
        preview = analysis["masked_text"].replace("\n", " ")
        if len(preview) > PREVIEW_LEN:
            preview = preview[:PREVIEW_LEN] + "…"
        row = (
            datetime.now(timezone.utc).isoformat(timespec="seconds"), session_id, analysis["direction"], analysis["action"],
            analysis["level"], analysis["risk_score"], json.dumps(analysis["components"]),
            json.dumps(sorted({p["type"] for p in analysis["pii"]})),
            json.dumps(sorted({m["category"] for m in analysis["injection"]["matched_rules"]})),
            json.dumps(sorted({f["category"] for f in analysis["response_flags"]})),
            preview, model,
        )
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (ts, session_id, direction, action, level, risk_score, components, pii_types, "
                "rule_categories, content_categories, preview, model) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", row)
            self._conn.commit()

    def stats(self, recent: int = 20) -> dict:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM events ORDER BY id").fetchall()
        by_action = Counter({a: 0 for a in ("ALLOW", "WARN", "MASK", "BLOCK")})
        by_direction = Counter({"input": 0, "output": 0})
        by_pii, by_rule, by_content = Counter(), Counter(), Counter()
        timeline: dict[str, Counter] = defaultdict(Counter)
        for r in rows:
            by_action[r["action"]] += 1
            by_direction[r["direction"]] += 1
            by_pii.update(json.loads(r["pii_types"]))
            by_rule.update(json.loads(r["rule_categories"]))
            by_content.update(json.loads(r["content_categories"]))
            timeline[r["ts"][:10]][r["action"]] += 1
        return {
            "total": len(rows),
            "by_action": dict(by_action),
            "by_direction": dict(by_direction),
            "by_pii_type": dict(by_pii.most_common()),
            "by_rule_category": dict(by_rule.most_common()),
            "by_content_category": dict(by_content.most_common()),
            "timeline": [{"date": d, **{a: c.get(a, 0) for a in ("ALLOW", "WARN", "MASK", "BLOCK")}} for d, c in sorted(timeline.items())],
            "recent": [
                {"id": r["id"], "ts": r["ts"], "direction": r["direction"], "action": r["action"], "level": r["level"],
                 "risk_score": r["risk_score"], "preview": r["preview"], "model": r["model"]}
                for r in reversed(rows[-recent:])
            ],
        }

    def clear(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM events")
            self._conn.commit()


TEXT_KEYS = ("preview", "masked_text")


def _drop_text(obj):
    if isinstance(obj, dict):
        return {k: _drop_text(v) for k, v in obj.items() if k not in TEXT_KEYS}
    if isinstance(obj, list):
        return [_drop_text(v) for v in obj]
    return obj


def aggregate_only(stats: dict) -> dict:
    """Teacher view: counts only. Removes the per-event 'recent' list and any text previews."""
    return _drop_text({k: v for k, v in stats.items() if k != "recent"})
