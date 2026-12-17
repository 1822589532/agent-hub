#!/usr/bin/env python3
"""Agent Hub controller (hubctl) — multi-agent task hub.

Single-file, Python standard library only. SQLite (WAL) is the source of truth.
Member-facing commands authenticate via the HUB_MEMBER environment variable,
which is set by the SSH forced-command gateway from the login identity.
Local root may pass --member explicitly for administration and testing.
All output is a single line of JSON.
"""
import hashlib
import json
import os
import random
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone

DB_PATH = os.environ.get("HUB_DB", "/var/lib/agent-hub/hub.db")
CONFIG_PATH = os.environ.get("HUB_CONFIG", "/etc/agent-hub/config.json")
BACKUP_DIR = os.environ.get("HUB_BACKUP_DIR", "/var/backups/hub")

DEFAULT_CONFIG = {
    "protocol_version": 1,
    "default_lease_seconds": 900,
    "degraded_lease_seconds": 2700,
    "heartbeat_seconds": 300,
    "max_attempts_normal": 3,
    "max_attempts_redline": 2,
    "breaker_fail_streak": 3,
    "deadman_seconds": 1800,
    "approval_ttl_seconds": 7200,
    "global_quota_day": 1500,
    "backup_retention_days": 14,
    "external_send_enabled": False,
}
READONLY_TYPES = {"server-health"}
SPACE_TASK_TYPES = {"server-health"}
SUMMARY_LIMIT = 2048


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    except Exception as exc:  # malformed config is fatal, surface it
        raise SystemExit(f"config error: {exc}")
    return cfg


CFG = load_config()


def now():
    return int(time.time())


def iso(ts):
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def out(obj, code=0):
    print(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))
    sys.exit(code)


def err(msg, code=1, **extra):
    payload = {"ok": False, "error": msg}
    payload.update(extra)
    out(payload, code)


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS members (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('operator','worker')),
  state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','paused','revoked')),
  transport TEXT NOT NULL DEFAULT 'S' CHECK (transport IN ('S','H','G','R')),
  key_fingerprint TEXT,
  quota_day INTEGER NOT NULL DEFAULT 300,
  lease_seconds INTEGER,
  fail_streak INTEGER NOT NULL DEFAULT 0,
  pause_reason TEXT,
  last_seen_at INTEGER,
  last_heartbeat_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  idem_key TEXT NOT NULL UNIQUE,
  assignee TEXT,
  state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN
    ('queued','offered','leased','awaiting_approval','approval_expired',
     'held','done','failed','failed_timeout','dead','cancelled')),
  risk TEXT NOT NULL DEFAULT 'normal' CHECK (risk IN ('normal','redline','outbound')),
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  fence INTEGER NOT NULL DEFAULT 0,
  lease_owner TEXT,
  lease_expires_at INTEGER,
  offered_to TEXT,
  offered_at INTEGER,
  not_before INTEGER NOT NULL DEFAULT 0,
  task_hash TEXT,
  approval_expires_at INTEGER,
  created_by TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_pick ON tasks(state, assignee, not_before);
CREATE TABLE IF NOT EXISTS task_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  task_id TEXT,
  member TEXT,
  kind TEXT NOT NULL,
  detail TEXT
);
CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL,
  attempt INTEGER NOT NULL,
  member TEXT NOT NULL,
  fence INTEGER NOT NULL,
  status TEXT NOT NULL,
  summary TEXT,
  truncated INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
  task_id TEXT PRIMARY KEY,
  task_hash TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approved','rejected')),
  decided_by TEXT NOT NULL,
  decided_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS once_registry (
  once_key TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  member TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS schedules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  task_type TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  assignee TEXT,
  risk TEXT NOT NULL DEFAULT 'normal',
  interval_seconds INTEGER NOT NULL,
  jitter_seconds INTEGER NOT NULL DEFAULT 0,
  next_run_at INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mem_proposals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  member TEXT NOT NULL,
  level TEXT NOT NULL DEFAULT 'L1',
  content TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','merged','rejected')),
  created_at INTEGER NOT NULL,
  decided_at INTEGER
);
CREATE TABLE IF NOT EXISTS command_inbox (
  command_id TEXT PRIMARY KEY,
  payload_hash TEXT NOT NULL,
  type TEXT NOT NULL,
  status TEXT NOT NULL,
  result_json TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS daily_usage (
  member TEXT NOT NULL,
  day TEXT NOT NULL,
  work_events INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (member, day)
);
CREATE TABLE IF NOT EXISTS control_counts (
  member TEXT NOT NULL,
  day TEXT NOT NULL,
  kind TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (member, day, kind)
);
"""


def event(conn, kind, task_id=None, member=None, detail=None):
    conn.execute(
        "INSERT INTO task_events(ts, task_id, member, kind, detail) VALUES (?,?,?,?,?)",
        (now(), task_id, member, kind, detail),
    )


def bump_control(conn, member, kind):
    conn.execute(
        "INSERT INTO control_counts(member, day, kind, n) VALUES (?,?,?,1) "
        "ON CONFLICT(member, day, kind) DO UPDATE SET n = n + 1",
        (member, today(), kind),
    )


def usage_today(conn, member=None):
    if member:
        row = conn.execute(
            "SELECT work_events FROM daily_usage WHERE member=? AND day=?",
            (member, today()),
        ).fetchone()
        return row["work_events"] if row else 0
    row = conn.execute(
        "SELECT COALESCE(SUM(row_events),0) AS s FROM ("
        "  SELECT work_events AS row_events FROM daily_usage WHERE day=?)",
        (today(),),
    ).fetchone()
    return row["s"]


def bump_usage(conn, member):
    conn.execute(
        "INSERT INTO daily_usage(member, day, work_events) VALUES (?,?,1) "
        "ON CONFLICT(member, day) DO UPDATE SET work_events = work_events + 1",
        (member, today()),
    )


def get_member(conn, member_id):
    return conn.execute("SELECT * FROM members WHERE id=?", (member_id,)).fetchone()


def require_member():
    """Identity for member-facing commands: gateway env, or root + --member."""
    member = os.environ.get("HUB_MEMBER")
    if member:
        return member
    if os.geteuid() == 0 and "--member" in sys.argv:
        idx = sys.argv.index("--member")
        if idx + 1 < len(sys.argv):
            return sys.argv[idx + 1]
    err("no_member_identity")


def task_hash(task_type, payload_text, assignee, risk):
    canon = json.dumps(
        {"type": task_type, "payload": json.loads(payload_text or "{}"),
         "assignee": assignee, "risk": risk},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    )
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def new_task_id(conn):
    while True:
        tid = "t-" + hashlib.sha256(os.urandom(16)).hexdigest()[:10]
        if not conn.execute("SELECT 1 FROM tasks WHERE id=?", (tid,)).fetchone():
            return tid


def cmd_init():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = connect()
    conn.executescript(SCHEMA)
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version','1')")
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('hub_paused','0')")
    conn.commit()
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
    conn.close()
    out({"ok": True, "db": DB_PATH, "journal_mode": mode, "integrity": integ})


def cmd_doctor():
    checks = {}
    try:
        conn = connect()
        checks["integrity"] = conn.execute("PRAGMA integrity_check").fetchone()[0]
        checks["journal_mode"] = conn.execute("PRAGMA journal_mode").fetchone()[0]
        checks["foreign_keys"] = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        need = {"meta", "members", "tasks", "task_events", "results", "approvals",
                "once_registry", "schedules", "mem_proposals", "command_inbox",
                "daily_usage", "control_counts"}
        checks["missing_tables"] = sorted(need - tables)
        checks["members"] = conn.execute("SELECT COUNT(*) FROM members").fetchone()[0]
        checks["tasks"] = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        conn.close()
        checks["db_exists"] = os.path.exists(DB_PATH)
    except Exception as exc:
        checks["error"] = str(exc)
    ok = (checks.get("integrity") == "ok" and checks.get("journal_mode") == "wal"
          and not checks.get("missing_tables") and "error" not in checks)
    out({"ok": ok, "checks": checks}, 0 if ok else 1)


# ---------------------------------------------------------------- members admin

def cmd_member_add(args):
    member_id = args["--id"]
    role = args.get("--role", "worker")
    quota = int(args.get("--quota", 600 if role == "operator" else 300))
    conn = connect()
    if get_member(conn, member_id):
        err("member_exists")
    conn.execute(
        "INSERT INTO members(id, role, quota_day, created_at) VALUES (?,?,?,?)",
        (member_id, role, quota, now()))
    event(conn, "member_add", member=member_id, detail=role)
    conn.commit()
    out({"ok": True, "member": member_id})


def member_row_public(r):
    return {
        "id": r["id"], "role": r["role"], "state": r["state"],
        "transport": r["transport"], "quota_day": r["quota_day"],
        "fail_streak": r["fail_streak"], "pause_reason": r["pause_reason"],
        "key_fingerprint": r["key_fingerprint"],
        "last_seen_at": iso(r["last_seen_at"]),
        "last_heartbeat_at": iso(r["last_heartbeat_at"]),
    }


def cmd_member_list():
    conn = connect()
    rows = conn.execute("SELECT * FROM members ORDER BY id").fetchall()
    out({"ok": True, "members": [member_row_public(r) for r in rows]})


def _member_set_state(member_id, state, reason=None):
    conn = connect()
    m = get_member(conn, member_id)
    if not m:
        err("no_such_member")
    conn.execute("UPDATE members SET state=?, pause_reason=? WHERE id=?",
                 (state, reason, member_id))
    event(conn, "member_" + state, member=member_id, detail=reason)
    conn.commit()
    out({"ok": True, "member": member_id, "state": state})


def cmd_member_key(args):
    conn = connect()
    m = get_member(conn, args["member"])
    if not m:
        err("no_such_member")
    conn.execute("UPDATE members SET key_fingerprint=? WHERE id=?",
                 (args.get("--fp"), args["member"]))
    conn.commit()
    out({"ok": True, "member": args["member"]})


def cmd_member_transport(args):
    conn = connect()
    m = get_member(conn, args["member"])
    if not m:
        err("no_such_member")
    conn.execute("UPDATE members SET transport=? WHERE id=?",
                 (args["--set"], args["member"]))
    event(conn, "member_transport", member=args["member"], detail=args["--set"])
    conn.commit()
    out({"ok": True, "member": args["member"], "transport": args["--set"]})


# ---------------------------------------------------------------- tasks admin

def insert_task(conn, task_type, payload_text, assignee, risk, idem_key,
                created_by, max_attempts=None):
    if max_attempts is None:
        max_attempts = (CFG["max_attempts_redline"] if risk == "redline"
                        else CFG["max_attempts_normal"])
    tid = new_task_id(conn)
    th = task_hash(task_type, payload_text, assignee, risk)
    state = "awaiting_approval" if risk == "outbound" else "queued"
    approval_exp = now() + CFG["approval_ttl_seconds"] if risk == "outbound" else None
    conn.execute(
        "INSERT INTO tasks(id, type, payload, idem_key, assignee, state, risk,"
        " max_attempts, task_hash, approval_expires_at, created_by, created_at,"
        " updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (tid, task_type, payload_text, idem_key, assignee, state, risk,
         max_attempts, th, approval_exp, created_by, now(), now()))
    event(conn, "task_create", task_id=tid, member=created_by,
          detail=f"{task_type}/{risk}")
    return tid


def cmd_task_add(args, stdin_text):
    payload_text = stdin_text.strip() if stdin_text else (args.get("--payload") or "{}")
    try:
        json.loads(payload_text)
    except Exception:
        err("payload_not_json")
    idem = args.get("--idem")
    conn = connect()
    if idem:
        row = conn.execute("SELECT id FROM tasks WHERE idem_key=?", (idem,)).fetchone()
        if row:
            out({"ok": True, "task_id": row["id"], "duplicate": True})
    tid = insert_task(conn, args["--type"], payload_text, args.get("--assignee"),
                      args.get("--risk", "normal"), idem or ("auto-" + os.urandom(8).hex()),
                      args.get("--by", "admin"))
    conn.commit()
    out({"ok": True, "task_id": tid})


def task_public(r):
    return {
        "id": r["id"], "type": r["type"], "state": r["state"], "risk": r["risk"],
        "assignee": r["assignee"], "attempts": r["attempts"],
        "max_attempts": r["max_attempts"], "fence": r["fence"],
        "lease_owner": r["lease_owner"],
        "lease_expires_at": iso(r["lease_expires_at"]),
        "task_hash": r["task_hash"],
        "approval_expires_at": iso(r["approval_expires_at"]),
        "created_at": iso(r["created_at"]), "updated_at": iso(r["updated_at"]),
    }


def cmd_task_list(args):
    conn = connect()
    state = args.get("--state")
    if state:
        rows = conn.execute(
            "SELECT * FROM tasks WHERE state=? ORDER BY created_at DESC LIMIT 200",
            (state,)).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM tasks ORDER BY created_at DESC LIMIT 200").fetchall()
    out({"ok": True, "tasks": [task_public(r) for r in rows]})


def cmd_task_show(args):
    conn = connect()
    r = conn.execute("SELECT * FROM tasks WHERE id=?", (args["task"],)).fetchone()
    if not r:
        err("no_such_task")
    data = task_public(r)
    data["payload"] = json.loads(r["payload"] or "{}")
    data["idem_key"] = r["idem_key"]
    evs = conn.execute(
        "SELECT ts, member, kind, detail FROM task_events WHERE task_id=?"
        " ORDER BY id", (args["task"],)).fetchall()
    data["events"] = [{"ts": iso(e["ts"]), "member": e["member"],
                       "kind": e["kind"], "detail": e["detail"]} for e in evs]
    out({"ok": True, "task": data})


def _task_transition(task_id, allowed, new_state, kind, member="admin"):
    conn = connect()
    r = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not r:
        err("no_such_task")
    if r["state"] not in allowed:
        err("bad_state", state=r["state"])
    conn.execute("UPDATE tasks SET state=?, updated_at=? WHERE id=?",
                 (new_state, now(), task_id))
    event(conn, kind, task_id=task_id, member=member)
    conn.commit()
    out({"ok": True, "task_id": task_id, "state": new_state})


def cmd_approve(args):
    actor = os.environ.get("HUB_MEMBER") or "admin"
    conn = connect()
    r = conn.execute("SELECT * FROM tasks WHERE id=?", (args["task"],)).fetchone()
    if not r:
        err("no_such_task")
    if r["state"] != "awaiting_approval":
        err("bad_state", state=r["state"])
    if r["approval_expires_at"] and r["approval_expires_at"] < now():
        conn.execute("UPDATE tasks SET state='approval_expired', updated_at=?"
                     " WHERE id=?", (now(), args["task"]))
        event(conn, "approval_expired", task_id=args["task"], member=actor)
        conn.commit()
        err("approval_expired")
    conn.execute(
        "INSERT OR REPLACE INTO approvals(task_id, task_hash, decision,"
        " decided_by, decided_at) VALUES (?,?,?,?,?)",
        (args["task"], r["task_hash"], "approved", actor, now()))
    conn.execute("UPDATE tasks SET state='queued', updated_at=? WHERE id=?",
                 (now(), args["task"]))
    event(conn, "approved", task_id=args["task"], member=actor)
    conn.commit()
    out({"ok": True, "task_id": args["task"], "state": "queued"})


def cmd_reject(args):
    actor = os.environ.get("HUB_MEMBER") or "admin"
    conn = connect()
    r = conn.execute("SELECT * FROM tasks WHERE id=?", (args["task"],)).fetchone()
    if not r:
        err("no_such_task")
    if r["state"] != "awaiting_approval":
        err("bad_state", state=r["state"])
    conn.execute(
        "INSERT OR REPLACE INTO approvals(task_id, task_hash, decision,"
        " decided_by, decided_at) VALUES (?,?,?,?,?)",
        (args["task"], r["task_hash"], "rejected", actor, now()))
    conn.execute("UPDATE tasks SET state='cancelled', updated_at=? WHERE id=?",
                 (now(), args["task"]))
    event(conn, "rejected", task_id=args["task"], member=actor)
    conn.commit()
    out({"ok": True, "task_id": args["task"], "state": "cancelled"})


# ---------------------------------------------------------------- member face

def deadman_active(conn):
    m = get_member(conn, "main")
    if not m or not m["last_heartbeat_at"]:
        return True
    return (now() - m["last_heartbeat_at"]) > CFG["deadman_seconds"]


def hub_paused(conn):
    row = conn.execute("SELECT value FROM meta WHERE key='hub_paused'").fetchone()
    return bool(row and row["value"] == "1")


def lease_seconds_for(member_row):
    if member_row["lease_seconds"]:
        return member_row["lease_seconds"]
    if member_row["transport"] in ("G", "R"):
        return CFG["degraded_lease_seconds"]
    return CFG["default_lease_seconds"]


def cmd_ping():
    member = require_member()
    conn = connect()
    m = get_member(conn, member)
    if not m:
        err("unknown_member")
    conn.execute("UPDATE members SET last_seen_at=? WHERE id=?", (now(), member))
    bump_control(conn, member, "ping")
    conn.commit()
    out({"ok": True, "member": member, "protocol_version": CFG["protocol_version"],
         "server_time": iso(now()), "state": m["state"],
         "hub_paused": hub_paused(conn), "deadman": deadman_active(conn)})


def cmd_pull(args):
    member = require_member()
    conn = connect()
    conn.execute("BEGIN IMMEDIATE")
    try:
        m = get_member(conn, member)
        if not m:
            err("unknown_member")
        conn.execute("UPDATE members SET last_seen_at=? WHERE id=?", (now(), member))
        if m["state"] != "active":
            bump_control(conn, member, "pull_denied_state")
            conn.commit()
            out({"ok": True, "task": None, "reason": "member_" + m["state"]})
        if hub_paused(conn):
            bump_control(conn, member, "pull_denied_hub_paused")
            conn.commit()
            out({"ok": True, "task": None, "reason": "hub_paused"})
        if usage_today(conn, member) >= m["quota_day"]:
            bump_control(conn, member, "pull_denied_quota")
            conn.commit()
            out({"ok": True, "task": None, "reason": "quota_exceeded"})
        if usage_today(conn) >= CFG["global_quota_day"]:
            bump_control(conn, member, "pull_denied_global_quota")
            conn.commit()
            out({"ok": True, "task": None, "reason": "global_quota_exceeded"})
        restrict_readonly = deadman_active(conn) and member != "main"
        degraded = m["transport"] in ("G", "R")
        rows = conn.execute(
            "SELECT * FROM tasks WHERE state='queued' AND not_before<=?"
            " AND (assignee IS NULL OR assignee=?) ORDER BY created_at LIMIT 20",
            (now(), member)).fetchall()
        task = None
        for r in rows:
            if restrict_readonly and r["type"] not in READONLY_TYPES:
                continue
            if degraded and r["assignee"] is None:
                # degraded members only take tasks assigned to them by name
                continue
            task = r
            break
        if task is None:
            bump_control(conn, member, "empty_pull")
            conn.commit()
            out({"ok": True, "task": None, "message": "no_task",
                 "deadman": restrict_readonly})
        if degraded:
            conn.execute(
                "UPDATE tasks SET state='offered', offered_to=?, offered_at=?,"
                " updated_at=? WHERE id=?",
                (member, now(), now(), task["id"]))
            event(conn, "offer", task_id=task["id"], member=member)
            conn.commit()
            out({"ok": True, "task": {
                "id": task["id"], "type": task["type"],
                "payload": json.loads(task["payload"] or "{}"),
                "risk": task["risk"], "state": "offered",
                "note": "lease starts when ack is received by the hub"}})
        new_fence = task["fence"] + 1
        lease_exp = now() + lease_seconds_for(m)
        conn.execute(
            "UPDATE tasks SET state='leased', lease_owner=?, lease_expires_at=?,"
            " fence=?, attempts=attempts+1, updated_at=? WHERE id=?",
            (member, lease_exp, new_fence, now(), task["id"]))
        bump_usage(conn, member)
        event(conn, "claim", task_id=task["id"], member=member,
              detail=f"fence={new_fence}")
        conn.commit()
        out({"ok": True, "task": {
            "id": task["id"], "type": task["type"],
            "payload": json.loads(task["payload"] or "{}"),
            "risk": task["risk"], "fence": new_fence,
            "attempt": task["attempts"] + 1,
            "lease_expires_at": iso(lease_exp)}})
    except SystemExit:
        raise
    except Exception:
        conn.rollback()
        raise


def _load_owned_task(conn, member, task_id, fence):
    r = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not r:
        err("no_such_task")
    owner = r["lease_owner"] or r["offered_to"]
    if owner != member:
        err("not_your_task")
    if int(fence) != r["fence"]:
        event(conn, "stale_fence_reject", task_id=task_id, member=member,
              detail=f"got {fence}, current {r['fence']}")
        conn.commit()
        err("stale_fence", current_fence=r["fence"])
    return r


def cmd_ack(args):
    member = require_member()
    conn = connect()
    conn.execute("BEGIN IMMEDIATE")
    try:
        m = get_member(conn, member)
        r = conn.execute("SELECT * FROM tasks WHERE id=?",
                         (args["task"],)).fetchone()
        if not r:
            err("no_such_task")
        if r["state"] == "offered" and r["offered_to"] == member:
            # degraded claim-ack: the lease starts now, on hub receipt
            new_fence = r["fence"] + 1
            lease_exp = now() + lease_seconds_for(m)
            conn.execute(
                "UPDATE tasks SET state='leased', lease_owner=?,"
                " lease_expires_at=?, fence=?, attempts=attempts+1, updated_at=?"
                " WHERE id=?",
                (member, lease_exp, new_fence, now(), r["id"]))
            bump_usage(conn, member)
            event(conn, "claim_ack", task_id=r["id"], member=member,
                  detail=f"fence={new_fence}")
            conn.commit()
            out({"ok": True, "task_id": r["id"], "fence": new_fence,
                 "lease_expires_at": iso(lease_exp)})
        if r["state"] == "leased" and r["lease_owner"] == member:
            event(conn, "ack", task_id=r["id"], member=member)
            conn.commit()
            out({"ok": True, "task_id": r["id"], "fence": r["fence"]})
        err("not_your_task_or_state")
    except SystemExit:
        raise
    except Exception:
        conn.rollback()
        raise


def cmd_heartbeat(args):
    member = require_member()
    conn = connect()
    conn.execute(
        "UPDATE members SET last_seen_at=?, last_heartbeat_at=? WHERE id=?",
        (now(), now(), member))
    if args.get("task"):
        r = _load_owned_task(conn, member, args["task"], args["fence"])
        m = get_member(conn, member)
        lease_exp = now() + lease_seconds_for(m)
        conn.execute("UPDATE tasks SET lease_expires_at=?, updated_at=? WHERE id=?",
                     (lease_exp, now(), r["id"]))
        event(conn, "heartbeat", task_id=r["id"], member=member)
        conn.commit()
        out({"ok": True, "task_id": r["id"], "lease_expires_at": iso(lease_exp)})
    bump_control(conn, member, "heartbeat")
    conn.commit()
    out({"ok": True, "member": member, "server_time": iso(now())})


def cmd_result(stdin_text):
    member = require_member()
    try:
        body = json.loads(stdin_text or "{}")
    except Exception:
        err("result_not_json")
    task_id = body.get("task_id")
    fence = body.get("fence")
    status = body.get("status")
    summary = body.get("summary") or ""
    once_key = body.get("once_key")
    if not task_id or fence is None or status not in ("ok", "fail", "timeout"):
        err("result_fields_missing")
    raw = summary.encode("utf-8")
    truncated = 0
    if len(raw) > SUMMARY_LIMIT:
        summary = raw[:SUMMARY_LIMIT].decode("utf-8", "ignore")
        truncated = 1
    conn = connect()
    conn.execute("BEGIN IMMEDIATE")
    try:
        m = get_member(conn, member)
        r = _load_owned_task(conn, member, task_id, fence)
        if r["state"] != "leased":
            err("task_not_leased", state=r["state"])
        if once_key:
            prev = conn.execute("SELECT * FROM once_registry WHERE once_key=?",
                                (once_key,)).fetchone()
            if prev:
                conn.execute(
                    "UPDATE tasks SET state='done', lease_owner=NULL,"
                    " updated_at=? WHERE id=?", (now(), task_id))
                event(conn, "once_duplicate_suppressed", task_id=task_id,
                      member=member, detail=once_key)
                conn.commit()
                out({"ok": True, "task_id": task_id, "duplicate_once": True})
            conn.execute(
                "INSERT INTO once_registry(once_key, task_id, member, created_at)"
                " VALUES (?,?,?,?)", (once_key, task_id, member, now()))
        conn.execute(
            "INSERT INTO results(task_id, attempt, member, fence, status,"
            " summary, truncated, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (task_id, r["attempts"], member, int(fence), status, summary,
             truncated, now()))
        if status == "ok":
            conn.execute(
                "UPDATE tasks SET state='done', lease_owner=NULL, updated_at=?"
                " WHERE id=?", (now(), task_id))
            conn.execute("UPDATE members SET fail_streak=0 WHERE id=?", (member,))
            event(conn, "result_ok", task_id=task_id, member=member)
        elif status == "timeout":
            conn.execute(
                "UPDATE tasks SET state='failed_timeout', lease_owner=NULL,"
                " updated_at=? WHERE id=?", (now(), task_id))
            _register_failure(conn, m, task_id, "timeout")
        else:  # fail
            if r["attempts"] < r["max_attempts"]:
                conn.execute(
                    "UPDATE tasks SET state='queued', lease_owner=NULL,"
                    " lease_expires_at=NULL, updated_at=? WHERE id=?",
                    (now(), task_id))
                event(conn, "result_fail_requeue", task_id=task_id, member=member)
            else:
                conn.execute(
                    "UPDATE tasks SET state='dead', lease_owner=NULL,"
                    " updated_at=? WHERE id=?", (now(), task_id))
                event(conn, "result_fail_dead", task_id=task_id, member=member)
            _register_failure(conn, m, task_id, "fail")
        conn.commit()
        out({"ok": True, "task_id": task_id, "status": status})
    except SystemExit:
        raise
    except Exception:
        conn.rollback()
        raise


def _register_failure(conn, member_row, task_id, kind):
    streak = member_row["fail_streak"] + 1
    conn.execute("UPDATE members SET fail_streak=? WHERE id=?",
                 (streak, member_row["id"]))
    event(conn, "failure", task_id=task_id, member=member_row["id"],
          detail=f"{kind} streak={streak}")
    if streak >= CFG["breaker_fail_streak"]:
        conn.execute(
            "UPDATE members SET state='paused', pause_reason='breaker' WHERE id=?",
            (member_row["id"],))
        event(conn, "breaker_trip", member=member_row["id"],
              detail=f"fail_streak={streak}")


def cmd_mem_propose(stdin_text):
    member = require_member()
    try:
        body = json.loads(stdin_text or "{}")
    except Exception:
        err("proposal_not_json")
    content = (body.get("content") or "").strip()
    if not content:
        err("empty_proposal")
    conn = connect()
    cur = conn.execute(
        "INSERT INTO mem_proposals(member, level, content, created_at)"
        " VALUES (?,?,?,?)",
        (member, body.get("level", "L1"), content, now()))
    event(conn, "mem_propose", member=member, detail=f"id={cur.lastrowid}")
    conn.commit()
    out({"ok": True, "proposal_id": cur.lastrowid})


# ---------------------------------------------------------------- reaper/schedules

def reaper_run(conn):
    counts = {"requeued": 0, "dead": 0, "offers_returned": 0,
              "approvals_expired": 0, "scheduled_created": 0}
    t = now()
    rows = conn.execute(
        "SELECT * FROM tasks WHERE state='leased' AND lease_expires_at<?",
        (t,)).fetchall()
    for r in rows:
        if r["attempts"] < r["max_attempts"]:
            conn.execute(
                "UPDATE tasks SET state='queued', lease_owner=NULL,"
                " lease_expires_at=NULL, updated_at=? WHERE id=?", (t, r["id"]))
            event(conn, "lease_expired_requeue", task_id=r["id"],
                  member=r["lease_owner"])
            counts["requeued"] += 1
        else:
            conn.execute(
                "UPDATE tasks SET state='dead', lease_owner=NULL, updated_at=?"
                " WHERE id=?", (t, r["id"]))
            event(conn, "lease_expired_dead", task_id=r["id"],
                  member=r["lease_owner"])
            counts["dead"] += 1
    rows = conn.execute("SELECT * FROM tasks WHERE state='offered'").fetchall()
    for r in rows:
        m = get_member(conn, r["offered_to"]) if r["offered_to"] else None
        ttl = lease_seconds_for(m) * 2 if m else CFG["degraded_lease_seconds"] * 2
        if r["offered_at"] and r["offered_at"] + ttl < t:
            conn.execute(
                "UPDATE tasks SET state='queued', offered_to=NULL, updated_at=?"
                " WHERE id=?", (t, r["id"]))
            event(conn, "offer_expired", task_id=r["id"], member=r["offered_to"])
            counts["offers_returned"] += 1
    rows = conn.execute(
        "SELECT * FROM tasks WHERE state='awaiting_approval'"
        " AND approval_expires_at<?", (t,)).fetchall()
    for r in rows:
        conn.execute("UPDATE tasks SET state='approval_expired', updated_at=?"
                     " WHERE id=?", (t, r["id"]))
        event(conn, "approval_expired", task_id=r["id"])
        counts["approvals_expired"] += 1
    # schedules tick (folded into the reaper cadence)
    srows = conn.execute(
        "SELECT * FROM schedules WHERE enabled=1 AND next_run_at<=?",
        (t,)).fetchall()
    for s in srows:
        slot = s["next_run_at"]
        idem = f"sched:{s['id']}:{slot}"
        exists = conn.execute("SELECT 1 FROM tasks WHERE idem_key=?",
                              (idem,)).fetchone()
        if not exists:
            tid = insert_task(conn, s["task_type"], s["payload"], s["assignee"],
                              s["risk"], idem, "schedule")
            jitter = random.randint(0, s["jitter_seconds"]) if s["jitter_seconds"] else 0
            conn.execute("UPDATE tasks SET not_before=? WHERE id=?",
                         (slot + jitter, tid))
            counts["scheduled_created"] += 1
        nxt = slot
        while nxt <= t:
            nxt += s["interval_seconds"]
        conn.execute("UPDATE schedules SET next_run_at=? WHERE id=?", (nxt, s["id"]))
    return counts


def cmd_reaper():
    conn = connect()
    conn.execute("BEGIN IMMEDIATE")
    try:
        counts = reaper_run(conn)
        event(conn, "reaper_run", detail=json.dumps(counts))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    out({"ok": True, "reaper": counts, "deadman": deadman_active(conn),
         "hub_paused": hub_paused(conn)})


def cmd_backup():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    dest_path = os.path.join(BACKUP_DIR, f"hub-{stamp}.db")
    src = connect()
    dst = sqlite3.connect(dest_path)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    chk = sqlite3.connect(dest_path)
    integ = chk.execute("PRAGMA integrity_check").fetchone()[0]
    chk.close()
    os.chmod(dest_path, 0o600)
    cutoff = now() - CFG["backup_retention_days"] * 86400
    pruned = 0
    for name in os.listdir(BACKUP_DIR):
        p = os.path.join(BACKUP_DIR, name)
        if name.startswith("hub-") and os.path.getmtime(p) < cutoff:
            os.unlink(p)
            pruned += 1
    conn = connect()
    event(conn, "backup", detail=f"{os.path.basename(dest_path)} integ={integ}")
    conn.commit()
    conn.close()
    out({"ok": integ == "ok", "backup": dest_path, "integrity": integ,
         "pruned": pruned})


# ---------------------------------------------------------------- snapshot / sync

def snapshot(conn, if_seq=None):
    seq_row = conn.execute("SELECT COALESCE(MAX(id),0) AS s FROM task_events").fetchone()
    seq = seq_row["s"]
    if if_seq is not None and int(if_seq) == seq:
        return {"ok": True, "unchanged": True, "seq": seq}
    members = [member_row_public(r) for r in
               conn.execute("SELECT * FROM members ORDER BY id")]
    for m in members:
        m["usage_today"] = usage_today(conn, m["id"])
    open_states = ("queued", "offered", "leased", "awaiting_approval", "held")
    open_tasks = [task_public(r) for r in conn.execute(
        "SELECT * FROM tasks WHERE state IN (%s) ORDER BY created_at"
        % ",".join("?" * len(open_states)), open_states)]
    recent = [task_public(r) for r in conn.execute(
        "SELECT * FROM tasks WHERE state NOT IN (%s) ORDER BY updated_at DESC"
        " LIMIT 200" % ",".join("?" * len(open_states)), open_states)]
    evs = conn.execute(
        "SELECT id, ts, task_id, member, kind, detail FROM task_events"
        " ORDER BY id DESC LIMIT 500").fetchall()
    events = [{"id": e["id"], "ts": iso(e["ts"]), "task_id": e["task_id"],
               "member": e["member"], "kind": e["kind"],
               "detail": e["detail"]} for e in reversed(evs)]
    pending_appr = []
    for r in conn.execute(
            "SELECT * FROM tasks WHERE state='awaiting_approval'"
            " ORDER BY created_at"):
        d = task_public(r)
        d["payload"] = json.loads(r["payload"] or "{}")
        pending_appr.append(d)
    proposals = [{"id": p["id"], "member": p["member"], "level": p["level"],
                  "content": p["content"], "created_at": iso(p["created_at"])}
                 for p in conn.execute(
                     "SELECT * FROM mem_proposals WHERE status='pending'"
                     " ORDER BY id")]
    scheds = [{"id": s["id"], "name": s["name"], "task_type": s["task_type"],
               "assignee": s["assignee"], "interval_seconds": s["interval_seconds"],
               "next_run_at": iso(s["next_run_at"]), "enabled": bool(s["enabled"])}
              for s in conn.execute("SELECT * FROM schedules ORDER BY id")]
    return {
        "ok": True, "seq": seq, "generated_at": iso(now()),
        "hub": {"paused": hub_paused(conn), "deadman": deadman_active(conn),
                "usage_global_today": usage_today(conn),
                "quota_global": CFG["global_quota_day"],
                "protocol_version": CFG["protocol_version"]},
        "members": members, "tasks_open": open_tasks, "tasks_recent": recent,
        "events": events, "pending_approvals": pending_appr,
        "mem_proposals": proposals, "schedules": scheds,
    }


def cmd_snapshot(args):
    conn = connect()
    out(snapshot(conn, args.get("--if-seq")))


# ---------------------------------------------------------------- space intents

def cmd_command_apply(stdin_text):
    try:
        body = json.loads(stdin_text or "{}")
    except Exception:
        err("command_not_json")
    cid = body.get("command_id")
    ctype = body.get("type")
    payload = body.get("payload") or {}
    if not cid or not ctype:
        err("command_fields_missing")
    phash = hashlib.sha256(json.dumps(
        {"type": ctype, "payload": payload}, sort_keys=True,
        ensure_ascii=False).encode("utf-8")).hexdigest()
    conn = connect()
    prev = conn.execute("SELECT * FROM command_inbox WHERE command_id=?",
                        (cid,)).fetchone()
    if prev:
        if prev["payload_hash"] != phash:
            err("command_id_conflict")
        out(json.loads(prev["result_json"]))
    result = _apply_intent(conn, ctype, payload)
    conn.execute(
        "INSERT INTO command_inbox(command_id, payload_hash, type, status,"
        " result_json, created_at) VALUES (?,?,?,?,?,?)",
        (cid, phash, ctype, "applied" if result.get("ok") else "rejected",
         json.dumps(result, ensure_ascii=False), now()))
    event(conn, "intent_apply", member="space",
          detail=f"{ctype} -> {result.get('ok')}")
    conn.commit()
    out(result)


def _apply_intent(conn, ctype, payload):
    actor = os.environ.get("HUB_MEMBER", "main")
    if ctype == "task.create":
        ttype = payload.get("type")
        risk = payload.get("risk", "normal")
        if ttype not in SPACE_TASK_TYPES:
            return {"ok": False, "error": "type_not_allowed_in_phase1"}
        if risk != "normal":
            return {"ok": False, "error": "risk_not_allowed_from_space"}
        ptext = json.dumps(payload.get("payload") or {}, ensure_ascii=False)
        idem = payload.get("idem") or ("space-" + os.urandom(8).hex())
        if conn.execute("SELECT 1 FROM tasks WHERE idem_key=?", (idem,)).fetchone():
            return {"ok": True, "duplicate": True}
        tid = insert_task(conn, ttype, ptext, payload.get("assignee"), risk,
                          idem, actor)
        return {"ok": True, "task_id": tid}
    if ctype == "task.cancel":
        r = conn.execute("SELECT * FROM tasks WHERE id=?",
                         (payload.get("task_id"),)).fetchone()
        if not r:
            return {"ok": False, "error": "no_such_task"}
        if r["state"] not in ("queued", "offered", "held"):
            return {"ok": False, "error": "bad_state", "state": r["state"]}
        conn.execute("UPDATE tasks SET state='cancelled', updated_at=? WHERE id=?",
                     (now(), r["id"]))
        event(conn, "task_cancel", task_id=r["id"], member="space")
        return {"ok": True, "task_id": r["id"]}
    if ctype == "task.hold":
        r = conn.execute("SELECT * FROM tasks WHERE id=?",
                         (payload.get("task_id"),)).fetchone()
        if not r:
            return {"ok": False, "error": "no_such_task"}
        if r["state"] != "queued":
            return {"ok": False, "error": "bad_state", "state": r["state"]}
        conn.execute("UPDATE tasks SET state='held', updated_at=? WHERE id=?",
                     (now(), r["id"]))
        event(conn, "task_hold", task_id=r["id"], member="space")
        return {"ok": True, "task_id": r["id"]}
    if ctype == "member.pause":
        m = get_member(conn, payload.get("member"))
        if not m:
            return {"ok": False, "error": "no_such_member"}
        conn.execute("UPDATE members SET state='paused', pause_reason='space'"
                     " WHERE id=?", (m["id"],))
        event(conn, "member_paused", member=m["id"], detail="via space")
        return {"ok": True, "member": m["id"]}
    if ctype == "hub.pause":
        conn.execute("INSERT OR REPLACE INTO meta(key, value)"
                     " VALUES ('hub_paused','1')")
        event(conn, "hub_paused", member="space")
        return {"ok": True}
    return {"ok": False, "error": "unknown_intent_type"}


# ---------------------------------------------------------------- misc admin

def cmd_hub_pause():
    conn = connect()
    conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('hub_paused','1')")
    event(conn, "hub_paused", member=os.environ.get("HUB_MEMBER") or "admin")
    conn.commit()
    out({"ok": True, "hub_paused": True})


def cmd_hub_resume():
    conn = connect()
    conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('hub_paused','0')")
    event(conn, "hub_resumed", member=os.environ.get("HUB_MEMBER") or "admin")
    conn.commit()
    out({"ok": True, "hub_paused": False})


def cmd_breaker_status():
    conn = connect()
    rows = [{"member": r["id"], "state": r["state"],
             "fail_streak": r["fail_streak"], "pause_reason": r["pause_reason"]}
            for r in conn.execute("SELECT * FROM members ORDER BY id")]
    out({"ok": True, "hub_paused": hub_paused(conn),
         "deadman": deadman_active(conn),
         "usage_global_today": usage_today(conn),
         "quota_global": CFG["global_quota_day"], "members": rows})


def cmd_breaker_reset(args):
    conn = connect()
    m = get_member(conn, args["member"])
    if not m:
        err("no_such_member")
    conn.execute("UPDATE members SET fail_streak=0 WHERE id=?", (m["id"],))
    if m["state"] == "paused" and m["pause_reason"] == "breaker":
        conn.execute("UPDATE members SET state='active', pause_reason=NULL"
                     " WHERE id=?", (m["id"],))
    event(conn, "breaker_reset", member=m["id"],
          detail=os.environ.get("HUB_MEMBER") or "admin")
    conn.commit()
    out({"ok": True, "member": m["id"]})


def cmd_schedule_add(args):
    conn = connect()
    sid = args.get("--id") or ("s-" + os.urandom(4).hex())
    start = int(args.get("--start", now() + int(args["--interval"])))
    conn.execute(
        "INSERT INTO schedules(id, name, task_type, payload, assignee, risk,"
        " interval_seconds, jitter_seconds, next_run_at, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (sid, args.get("--name", args["--type"]), args["--type"],
         args.get("--payload", "{}"), args.get("--assignee"),
         args.get("--risk", "normal"), int(args["--interval"]),
         int(args.get("--jitter", 0)), start, now()))
    event(conn, "schedule_add", detail=sid)
    conn.commit()
    out({"ok": True, "schedule_id": sid, "next_run_at": iso(start)})


def cmd_schedule_list():
    conn = connect()
    rows = [{"id": s["id"], "name": s["name"], "task_type": s["task_type"],
             "assignee": s["assignee"], "interval_seconds": s["interval_seconds"],
             "next_run_at": iso(s["next_run_at"]), "enabled": bool(s["enabled"])}
            for s in conn.execute("SELECT * FROM schedules ORDER BY id")]
    out({"ok": True, "schedules": rows})


def cmd_schedule_toggle(args, enabled):
    conn = connect()
    conn.execute("UPDATE schedules SET enabled=? WHERE id=?",
                 (1 if enabled else 0, args["schedule"]))
    conn.commit()
    out({"ok": True, "schedule": args["schedule"], "enabled": enabled})


def cmd_mem_list():
    conn = connect()
    rows = [{"id": p["id"], "member": p["member"], "level": p["level"],
             "content": p["content"], "status": p["status"],
             "created_at": iso(p["created_at"])}
            for p in conn.execute("SELECT * FROM mem_proposals ORDER BY id DESC"
                                  " LIMIT 100")]
    out({"ok": True, "proposals": rows})


def cmd_mem_decide(args):
    conn = connect()
    status = "merged" if args["--decision"] == "merge" else "rejected"
    conn.execute("UPDATE mem_proposals SET status=?, decided_at=? WHERE id=?",
                 (status, now(), int(args["id"])))
    event(conn, "mem_" + status, detail=args["id"])
    conn.commit()
    out({"ok": True, "proposal": int(args["id"]), "status": status})


def cmd_denied(args):
    conn = connect()
    event(conn, "denied", member=args.get("--member"),
          detail=args.get("--cmd", "")[:200])
    conn.commit()
    out({"ok": True})


# ---------------------------------------------------------------- selftest

def _run_hub(args, env_extra=None, stdin_text=None):
    env = dict(os.environ)
    env.update(env_extra or {})
    p = subprocess.run([sys.executable, os.path.abspath(__file__)] + args,
                       input=stdin_text, capture_output=True, text=True, env=env)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {}
    except Exception:
        return {"ok": False, "error": "bad_output", "stdout": p.stdout,
                "stderr": p.stderr}


def cmd_selftest():
    import tempfile
    tmp = tempfile.mkdtemp(prefix="hub-selftest-")
    env = {"HUB_DB": os.path.join(tmp, "test.db"),
           "HUB_BACKUP_DIR": os.path.join(tmp, "backups"),
           "HUB_CONFIG": os.path.join(tmp, "no-config.json")}
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))
        print(f"{'PASS' if cond else 'FAIL'} {name}", flush=True)

    r = _run_hub(["init"], env)
    check("init", r.get("ok") and r.get("integrity") == "ok")
    for mid, role in (("main", "operator"), ("A", "worker"), ("B", "worker")):
        _run_hub(["member-add", "--id", mid, "--role", role], env)
    env_main = dict(env, HUB_MEMBER="main")
    env_a = dict(env, HUB_MEMBER="A")
    env_b = dict(env, HUB_MEMBER="B")
    _run_hub(["heartbeat"], env_main)

    # 1. concurrent claims: exactly one winner
    tid = _run_hub(["task-add", "--type", "server-health", "--idem", "st-race"],
                   env, stdin_text='{"probe":"race"}').get("task_id")
    procs = []
    for i in range(20):
        e = dict(env_a)
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "pull"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, env=e)
        procs.append(p)
    wins = 0
    for p in procs:
        o, _ = p.communicate()
        try:
            d = json.loads(o.strip().splitlines()[-1])
            if d.get("task"):
                wins += 1
        except Exception:
            pass
    check("concurrent_pull_single_winner", wins == 1)

    # 2. duplicate idem_key stays one row
    _run_hub(["task-add", "--type", "server-health", "--idem", "st-race"],
             env, stdin_text='{"probe":"race"}')
    lst = _run_hub(["task-list"], env)
    check("idem_unique", sum(1 for t in lst["tasks"] if t["id"] == tid) == 1)

    # 3. once registry: duplicate suppressed
    t2 = _run_hub(["task-add", "--type", "server-health", "--idem", "st-once1", "--assignee", "A"],
                  env, stdin_text='{}').get("task_id")
    got = _run_hub(["pull"], env_a).get("task") or {}
    _run_hub(["result"], env_a, stdin_text=json.dumps(
        {"task_id": t2, "fence": got.get("fence"), "status": "ok",
         "summary": "did it", "once_key": "k-once"}))
    t3 = _run_hub(["task-add", "--type", "server-health", "--idem", "st-once2", "--assignee", "A"],
                  env, stdin_text='{}').get("task_id")
    got3 = _run_hub(["pull"], env_a).get("task") or {}
    r3 = _run_hub(["result"], env_a, stdin_text=json.dumps(
        {"task_id": t3, "fence": got3.get("fence"), "status": "ok",
         "summary": "did it again", "once_key": "k-once"}))
    check("once_duplicate_suppressed", r3.get("duplicate_once") is True)

    # 4. breaker: 3 consecutive failures pause the member
    for i in range(3):
        _run_hub(["task-add", "--type", "server-health", "--idem", f"st-fail{i}", "--assignee", "B"],
                 env, stdin_text='{}')
        g = _run_hub(["pull"], env_b).get("task") or {}
        _run_hub(["result"], env_b, stdin_text=json.dumps(
            {"task_id": g.get("id"), "fence": g.get("fence"), "status": "fail",
             "summary": "boom"}))
    bs = _run_hub(["breaker-status"], env)
    bstate = {m["member"]: m for m in bs["members"]}
    check("breaker_trips_at_3", bstate["B"]["state"] == "paused")

    # 5. lease expiry + fencing: stale ack/result rejected after reclaim
    t5 = _run_hub(["task-add", "--type", "server-health", "--idem", "st-fence", "--assignee", "A"],
                  env, stdin_text='{}').get("task_id")
    g1 = _run_hub(["pull"], env_a).get("task") or {}
    conn = connect()  # HUB_DB of *this* process is the real one; use CLI instead
    conn.close()
    # force-expire via a tiny python -c against the temp db
    code = ("import sqlite3,time; c=sqlite3.connect(%r);"
            " c.execute(\"UPDATE tasks SET lease_expires_at=1 WHERE id=?\", (%r,));"
            " c.commit()") % (env["HUB_DB"], t5)
    subprocess.run([sys.executable, "-c", code], check=True)
    _run_hub(["reaper-run"], env)
    g2 = _run_hub(["pull"], env_a).get("task") or {}
    stale = _run_hub(["result"], env_a, stdin_text=json.dumps(
        {"task_id": t5, "fence": g1.get("fence"), "status": "ok",
         "summary": "late"}))
    check("fencing_reclaim_new_fence", g2.get("fence", 0) > g1.get("fence", 0))
    check("stale_fence_rejected", stale.get("error") == "stale_fence")

    # 6. command-apply idempotency
    cmd_body = json.dumps({"command_id": "cmd-st-1", "type": "task.create",
                           "payload": {"type": "server-health", "payload": {}}})
    c1 = _run_hub(["command-apply"], env_main, stdin_text=cmd_body)
    c2 = _run_hub(["command-apply"], env_main, stdin_text=cmd_body)
    check("intent_idempotent", c1.get("task_id") == c2.get("task_id"))
    conflict = _run_hub(["command-apply"], env_main, stdin_text=json.dumps(
        {"command_id": "cmd-st-1", "type": "task.cancel",
         "payload": {"task_id": "x"}}))
    check("intent_conflict_rejected", conflict.get("error") == "command_id_conflict")

    failed = [n for n, okk in checks if not okk]
    out({"ok": not failed, "passed": len(checks) - len(failed),
         "failed": failed, "tmp": tmp}, 0 if not failed else 1)


# ---------------------------------------------------------------- main

def parse_args(argv):
    """Split argv into positional list + --key value dict."""
    pos, opts = [], {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--") and i + 1 < len(argv) and not argv[i + 1].startswith("--"):
            opts[a] = argv[i + 1]
            i += 2
        elif a.startswith("--"):
            opts[a] = True
            i += 1
        else:
            pos.append(a)
            i += 1
    return pos, opts


def main():
    pos, opts = parse_args(sys.argv[1:])
    if not pos:
        err("no_command")
    cmd = pos[0]
    stdin_text = ""
    if cmd in ("task-add", "result", "mem-propose", "command-apply"):
        stdin_text = sys.stdin.read() if not sys.stdin.isatty() else ""
    if cmd == "init":
        cmd_init()
    elif cmd == "doctor":
        cmd_doctor()
    elif cmd == "member-add":
        cmd_member_add(opts)
    elif cmd == "member-list":
        cmd_member_list()
    elif cmd == "member-pause":
        _member_set_state(opts["member"] if "member" in opts else pos[1],
                          "paused", opts.get("--reason", "manual"))
    elif cmd == "member-resume":
        _member_set_state(opts["member"] if "member" in opts else pos[1], "active")
    elif cmd == "member-revoke":
        _member_set_state(opts["member"] if "member" in opts else pos[1],
                          "revoked", "revoked")
    elif cmd == "member-key":
        opts["member"] = pos[1]
        cmd_member_key(opts)
    elif cmd == "member-transport":
        opts["member"] = pos[1]
        cmd_member_transport(opts)
    elif cmd == "task-add":
        cmd_task_add(opts, stdin_text)
    elif cmd == "task-list":
        cmd_task_list(opts)
    elif cmd == "task-show":
        cmd_task_show({"task": pos[1]})
    elif cmd == "task-cancel":
        _task_transition(pos[1], ("queued", "offered", "held", "awaiting_approval"),
                         "cancelled", "task_cancel")
    elif cmd == "task-hold":
        _task_transition(pos[1], ("queued",), "held", "task_hold")
    elif cmd == "task-release":
        _task_transition(pos[1], ("held",), "queued", "task_release")
    elif cmd == "ping":
        cmd_ping()
    elif cmd == "pull":
        cmd_pull(opts)
    elif cmd == "ack":
        cmd_ack({"task": pos[1]})
    elif cmd == "heartbeat":
        args = {}
        if len(pos) > 2:
            args = {"task": pos[1], "fence": pos[2]}
        cmd_heartbeat(args)
    elif cmd == "result":
        cmd_result(stdin_text)
    elif cmd == "mem-propose":
        cmd_mem_propose(stdin_text)
    elif cmd == "mem-list":
        cmd_mem_list()
    elif cmd == "mem-decide":
        opts["id"] = pos[1]
        cmd_mem_decide(opts)
    elif cmd == "approve":
        cmd_approve({"task": pos[1]})
    elif cmd == "reject":
        cmd_reject({"task": pos[1]})
    elif cmd == "reaper-run":
        cmd_reaper()
    elif cmd == "backup":
        cmd_backup()
    elif cmd == "snapshot" or cmd == "sync-export":
        cmd_snapshot(opts)
    elif cmd == "command-apply":
        cmd_command_apply(stdin_text)
    elif cmd == "hub-pause":
        cmd_hub_pause()
    elif cmd == "hub-resume":
        cmd_hub_resume()
    elif cmd == "breaker-status":
        cmd_breaker_status()
    elif cmd == "breaker-trip":
        _member_set_state(pos[1], "paused", "breaker-manual")
    elif cmd == "breaker-reset":
        cmd_breaker_reset({"member": pos[1]})
    elif cmd == "schedule-add":
        cmd_schedule_add(opts)
    elif cmd == "schedule-list":
        cmd_schedule_list()
    elif cmd == "schedule-enable":
        cmd_schedule_toggle({"schedule": pos[1]}, True)
    elif cmd == "schedule-disable":
        cmd_schedule_toggle({"schedule": pos[1]}, False)
    elif cmd == "_denied":
        cmd_denied(opts)
    elif cmd == "selftest":
        cmd_selftest()
    else:
        err("unknown_command", command=cmd)


if __name__ == "__main__":
    main()
