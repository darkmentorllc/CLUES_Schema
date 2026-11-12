#!/usr/bin/env python3
"""Cooperative, persistent rate gate for top-level GitHub browser actions.

The gate does not intercept browser/network traffic. Every participant must
acquire a lease before navigating and release it immediately afterward.
"""

import argparse
import fcntl
import json
import math
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time
import uuid as uuid_module


STATE_DIR = Path.home() / ".codex" / "state" / "github-browser-gate"
INITIAL_COOLDOWN = 1800
MIN_ACTION_GAP = 15
MIN_SEARCH_GAP = 60
ACTION_WINDOWS = ((600, 20), (3600, 90))
SEARCH_WINDOWS = ((600, 5), (3600, 24))
LEASE_SECONDS = 120


def canonical_uuid(value):
    value = value.strip().lower()
    if re.fullmatch(r"[0-9a-f]{4}", value):
        return "0000" + value + "-0000-1000-8000-00805f9b34fb"
    if re.fullmatch(r"[0-9a-f]{8}", value):
        return value + "-0000-1000-8000-00805f9b34fb"
    return str(uuid_module.UUID(value))


class Gate:
    def __init__(self, directory=STATE_DIR, clock=time.time):
        self.directory = Path(directory)
        self.clock = clock

    def _locked(self, fn, lock_timeout=5):
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_path = self.directory / "gate.lock"
        deadline = time.monotonic() + lock_timeout
        with lock_path.open("a+") as lock:
            while True:
                try:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Timed out acquiring the state lock")
                    time.sleep(0.1)
            try:
                path = self.directory / "state.json"
                now = self.clock()
                if path.exists():
                    # An unreadable or malformed state must fail closed.
                    state = json.loads(path.read_text(encoding="utf-8"))
                    if state.get("version") != 1:
                        raise ValueError("Unrecognized gate state version")
                else:
                    state = {"version": 1, "initialized_at": now,
                             "cooldown_until": now + INITIAL_COOLDOWN,
                             "limit_count": 0, "holder": None, "events": []}
                state["events"] = [e for e in state["events"] if e["time"] > now - 86400]
                holder = state.get("holder")
                if holder and holder["expires_at"] <= now:
                    # An abandoned browser action may still be in flight.
                    state["holder"] = None
                    state["cooldown_until"] = max(state["cooldown_until"], now + INITIAL_COOLDOWN)
                    state["events"].append({"time": now, "kind": "expired_lease",
                                            "owner": holder["owner"]})
                result = fn(state, now)
                fd, tmp = tempfile.mkstemp(prefix=".github-gate-", dir=self.directory)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        json.dump(state, stream, indent=2)
                        stream.write("\n")
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.chmod(tmp, 0o600)
                    os.replace(tmp, path)
                finally:
                    if os.path.exists(tmp):
                        os.unlink(tmp)
                return result
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def _ready(state, now, kind):
        blockers = [(state.get("cooldown_until", 0), "cooldown")]
        holder = state.get("holder")
        if holder:
            blockers.append((holder["expires_at"], "active lease"))
        actions = [e for e in state["events"] if e.get("kind") in ("search", "page")]
        searches = [e for e in actions if e["kind"] == "search"]
        if actions:
            blockers.append((max(e["time"] for e in actions) + MIN_ACTION_GAP, "action spacing"))
        if kind == "search" and searches:
            blockers.append((max(e["time"] for e in searches) + MIN_SEARCH_GAP, "search spacing"))
        for values, windows, reason in ((actions, ACTION_WINDOWS, "action budget"),
                                        (searches if kind == "search" else [], SEARCH_WINDOWS, "search budget")):
            for window, cap in windows:
                recent = sorted(e["time"] for e in values if e["time"] > now - window)
                if len(recent) >= cap:
                    blockers.append((recent[-cap] + window, reason))
        return max(blockers, key=lambda item: item[0])

    def acquire_once(self, owner, kind, uuid_value=None, form=None):
        if kind == "search":
            uuid_value = canonical_uuid(uuid_value)
        def update(state, now):
            ready, reason = self._ready(state, now, kind)
            if ready > now:
                return {"status": "wait", "reason": reason,
                        "retry_at": ready, "wait_seconds": round(ready - now, 2)}
            token = secrets.token_urlsafe(24)
            event = {"time": now, "kind": kind, "owner": owner}
            if kind == "search":
                event.update(uuid=uuid_value, form=form)
            state["events"].append(event)
            state["holder"] = {"token": token, "owner": owner,
                               "kind": kind, "expires_at": now + LEASE_SECONDS}
            return {"status": "acquired", "token": token, "kind": kind,
                    "expires_at": now + LEASE_SECONDS}
        return self._locked(update)

    def release(self, token, outcome, retry_after=0):
        def update(state, now):
            holder = state.get("holder")
            if not holder or not secrets.compare_digest(holder["token"], token):
                return {"status": "error", "error": "Lease token is invalid or expired; no navigation is allowed"}
            state["holder"] = None
            state["events"].append({"time": now, "kind": "release", "owner": holder["owner"],
                                    "outcome": outcome})
            if outcome == "limited":
                self._apply_limit(state, now, holder["owner"], retry_after)
            elif outcome == "ok" and now - state.get("last_limited_at", now) >= 86400:
                state["limit_count"] = 0
            return {"status": "released", "outcome": outcome,
                    "cooldown_until": state["cooldown_until"]}
        return self._locked(update)

    @staticmethod
    def _apply_limit(state, now, owner, retry_after):
        state["limit_count"] += 1
        state["last_limited_at"] = now
        backoff = min(INITIAL_COOLDOWN * (2 ** min(state["limit_count"] - 1, 5)), 86400)
        state["cooldown_until"] = max(state["cooldown_until"], now + max(backoff, retry_after))
        state["events"].append({"time": now, "kind": "rate_limit", "owner": owner})

    def block(self, owner, retry_after=0):
        """Extend the shared cooldown even if a report has no active lease."""
        def update(state, now):
            self._apply_limit(state, now, owner, retry_after)
            return {"status": "blocked", "cooldown_until": state["cooldown_until"]}
        return self._locked(update)

    def status(self):
        def inspect(state, now):
            searches = [e for e in state["events"] if e.get("kind") == "search"]
            actions = [e for e in state["events"] if e.get("kind") in ("search", "page")]
            result = {"status": "ok", "now": now, "cooldown_until": state["cooldown_until"],
                      "holder": None if not state.get("holder") else {
                          k: state["holder"][k] for k in ("owner", "kind", "expires_at")},
                      "consecutive_rate_limits": state["limit_count"]}
            for window in (60, 600, 3600):
                recent = [e for e in searches if e["time"] > now - window]
                result[f"searches_last_{window}s"] = len(recent)
                result[f"distinct_uuids_last_{window}s"] = len({e.get("uuid") for e in recent})
                result[f"all_actions_last_{window}s"] = sum(e["time"] > now - window for e in actions)
            return result
        return self._locked(inspect)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    acquire = sub.add_parser("acquire")
    acquire.add_argument("--owner", required=True)
    acquire.add_argument("--kind", required=True, choices=("search", "page"))
    acquire.add_argument("--uuid", help="UUID being searched; required for searches")
    acquire.add_argument("--form", help="Search form; required for searches")
    acquire.add_argument("--timeout", type=float, default=0)
    release = sub.add_parser("release")
    release.add_argument("--token", required=True)
    release.add_argument("--outcome", required=True, choices=("ok", "limited", "error"))
    release.add_argument("--retry-after", type=float, default=0)
    block = sub.add_parser("block")
    block.add_argument("--owner", required=True)
    block.add_argument("--retry-after", type=float, default=0)
    sub.add_parser("status")
    args = parser.parse_args()
    if args.command == "acquire" and (not 0 <= args.timeout <= 60 or
            (args.kind == "search" and (not args.uuid or not args.form))):
        parser.error("timeout must be 0..60; searches require --uuid and --form")
    if args.command in ("release", "block") and (not math.isfinite(args.retry_after) or args.retry_after < 0):
        parser.error("retry-after must be nonnegative")
    gate = Gate()
    try:
        if args.command == "status":
            result = gate.status()
        elif args.command == "block":
            result = gate.block(args.owner, args.retry_after)
        elif args.command == "release":
            result = gate.release(args.token, args.outcome, args.retry_after)
        else:
            deadline = time.monotonic() + args.timeout
            while True:
                result = gate.acquire_once(args.owner, args.kind, args.uuid, args.form)
                remaining = deadline - time.monotonic()
                if result["status"] == "acquired" or remaining <= 0:
                    break
                time.sleep(min(1, remaining, max(0.1, result["wait_seconds"])))
        print(json.dumps(result))
        return {"wait": 2, "error": 1}.get(result.get("status"), 0)
    except (OSError, ValueError, KeyError, json.JSONDecodeError, TimeoutError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
