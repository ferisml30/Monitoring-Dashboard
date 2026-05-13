from __future__ import annotations

from datetime import datetime, timezone


def parse_dt(value: str | None):
    if not value:
        return None
    try:
        value = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def clamp_int(value: str | None, default: int, min_v: int, max_v: int) -> int:
    try:
        v = int(value) if value is not None else default
    except Exception:
        v = default
    return max(min_v, min(max_v, v))

