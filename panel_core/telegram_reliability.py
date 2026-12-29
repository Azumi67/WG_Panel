"""Bounded polling backoff and health timestamp helpers for bot workers."""
from datetime import datetime, timezone
import time


def poll_health_due(last_poll, now, *, interval=30):
    """An invalid, future or absent observation must be replaced, not wedge polling."""
    if not last_poll:
        return True
    try:
        previous = datetime.fromisoformat(last_poll) if isinstance(last_poll, str) else last_poll
        if not isinstance(previous, datetime):
            return True
        def utc(value):
            return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
        age = (utc(now) - utc(previous)).total_seconds()
        return age < 0 or age >= interval
    except (ValueError, TypeError, OverflowError):
        return True


def wait_with_progress(stop, seconds, pulse, *, changed=None, clock=time.monotonic, step=3):
    """Respect the retry deadline while servicing the *worker* heartbeat.

    A successful Telegram poll heartbeat is deliberately not written here.
    Only a changed credential may interrupt the delay (or shutdown).
    """
    deadline = clock() + max(0, seconds)
    while not stop.is_set():
        remaining = deadline - clock()
        if remaining <= 0:
            break
        if stop.wait(min(step, remaining)):
            break
        pulse()
        if changed is not None and changed():
            return True
    return False


def retain_revision_state(values, previous, current):
    """A replaced or removed workspace configuration cannot inherit an old poll delay."""
    return {aid: value for aid, value in values.items()
            if aid in current and previous.get(aid) == current[aid]}
