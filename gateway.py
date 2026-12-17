#!/usr/bin/env python3
"""Agent Hub SSH forced-command gateway.

Runs under sudo from the dedicated sshd instance's ForceCommand. The member
identity comes from the --member argument baked into the sudoers rule for the
login user -- never from anything the caller sends. The caller's requested
command (SSH_ORIGINAL_COMMAND) is matched against a per-role verb whitelist
with strict argument patterns; anything else is logged as denied and refused.
The request body (for result / mem-propose / command-apply) is read from
stdin with a size cap and passed through to hubctl untouched.
"""
import json
import os
import re
import shlex
import subprocess
import sys

HUBCTL = "/opt/agent-hub/hubctl"

WHITELIST = {
    "main": {"ping", "pull", "ack", "heartbeat", "result", "mem-propose",
             "sync-export", "command-apply"},
    "A": {"ping", "pull", "ack", "heartbeat", "result", "mem-propose"},
    "B": {"ping", "pull", "ack", "heartbeat", "result", "mem-propose"},
    "approver": {"approve", "reject", "resume", "breaker-reset"},
}
BODY_VERBS = {"result": 65536, "mem-propose": 8192, "command-apply": 8192}
TASK_ID = re.compile(r"^t-[0-9a-f]{10}$")
MEMBER_ID = re.compile(r"^(main|A|B)$")
DIGITS = re.compile(r"^\d{1,6}$")
# hubctl command name for verbs whose public name differs
MAP = {"resume": "member-resume"}


def deny(member, raw, why):
    try:
        subprocess.run(
            ["/usr/bin/python3", HUBCTL, "_denied", "--member", member,
             "--cmd", (raw or "")[:120]],
            capture_output=True, timeout=5,
            env={**os.environ, "HUB_MEMBER": ""})
    except Exception:
        pass
    print(json.dumps({"ok": False, "error": "denied", "detail": why}))
    sys.exit(1)


def main():
    if len(sys.argv) != 3 or sys.argv[1] != "--member":
        print(json.dumps({"ok": False, "error": "gateway_misconfigured"}))
        return 1
    member = sys.argv[2]
    raw = os.environ.get("SSH_ORIGINAL_COMMAND", "") or ""
    try:
        tokens = shlex.split(raw)
    except ValueError:
        deny(member, raw, "unparseable")
    if not tokens:
        deny(member, raw, "empty_command")
    verb, args = tokens[0], tokens[1:]
    if verb not in WHITELIST.get(member, set()):
        deny(member, raw, "verb_not_allowed")
    # argument shape per verb
    if verb in ("ping", "pull", "sync-export") and args:
        deny(member, raw, "unexpected_args")
    if verb in BODY_VERBS and args:
        deny(member, raw, "unexpected_args")
    if verb == "ack" and not (len(args) == 1 and TASK_ID.match(args[0])):
        deny(member, raw, "bad_args")
    if verb in ("approve", "reject") and not (
            len(args) == 1 and TASK_ID.match(args[0])):
        deny(member, raw, "bad_args")
    if verb in ("resume", "breaker-reset") and not (
            len(args) == 1 and MEMBER_ID.match(args[0])):
        deny(member, raw, "bad_args")
    if verb == "heartbeat" and args and not (
            len(args) == 2 and TASK_ID.match(args[0]) and DIGITS.match(args[1])):
        deny(member, raw, "bad_args")
    body = b""
    if verb in BODY_VERBS:
        cap = BODY_VERBS[verb]
        body = sys.stdin.buffer.read(cap + 1)
        if len(body) > cap:
            deny(member, raw, "body_too_large")
    env = dict(os.environ)
    env["HUB_MEMBER"] = member
    cmd = ["/usr/bin/python3", HUBCTL, MAP.get(verb, verb)] + args
    p = subprocess.run(cmd, input=body, env=env)
    return p.returncode


if __name__ == "__main__":
    sys.exit(main())
