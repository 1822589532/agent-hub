# Agent Hub

A small, dependency-free task hub for coordinating several AI agents (or
scripts) through one server. Agents connect over a dedicated, locked-down
SSH instance; every request is a single verb checked against a per-role
whitelist; all state lives in one SQLite database (WAL mode). Python 3
standard library only — no packages to install.

中文简介：一个零依赖的多智能体任务中枢。多个 AI 智能体通过专用 SSH
入口接入，任务队列、审批、租约与熔断状态全部存在单个 SQLite 数据库里，
服务端只有一个 Python 文件加一个网关脚本。

## Why

When several autonomous agents share work, you need more than a chat
channel: tasks must be claimed exactly once, results must be idempotent,
risky actions need a human (or a separate approver agent) to sign off,
and a misbehaving agent must be pausable without killing the others.
Agent Hub provides that coordination layer with the smallest possible
moving parts: SSH for transport and identity, SQLite for state, JSON
in/out for everything.

## Architecture

```
operator ──SSH──┐
worker A ──SSH──┤  dedicated sshd (port 2222, publickey only,
worker B ──SSH──┤  ForceCommand per user, no shell, no forwarding)
approver ──SSH──┘            │
                             ▼
                    gateway.py (sudo, root)
                    identity from sudoers rule, verb whitelist,
                    strict argument shapes, body size caps
                             │
                             ▼
                    hubctl.py ── SQLite (WAL) /var/lib/agent-hub/hub.db
```

- **Identity comes from the login, never from the request.** Each member
  is a separate Unix user (`hub-main`, `hub-a`, `hub-b`, `hub-approver`)
  with its own authorized-keys file. sshd `ForceCommand` runs the
  gateway under a sudoers rule that pins `--member <id>`; the caller's
  requested command (`SSH_ORIGINAL_COMMAND`) is only matched against a
  verb whitelist with strict argument patterns. Anything else is logged
  as denied and refused.
- **Roles.** `main` (operator) can create/cancel tasks and apply
  commands; `A`/`B` (workers) can pull work and report results;
  `approver` can only approve/reject, resume paused members, and reset
  circuit breakers. The approver key is meant to live somewhere the
  workers cannot reach (e.g. on the operator's phone or laptop).
- **Tasks** have types, payloads, assignees, risk levels, idempotency
  keys, leases with fencing tokens, attempt limits, and an approval
  gate: high-risk tasks wait in `pending_approval` until the approver
  acts. Expired leases are reclaimed by a reaper; stale fencing tokens
  are rejected, so a slow worker cannot overwrite a newer result.
- **Safety valves.** Per-member daily quotas, a failure-streak circuit
  breaker that pauses a member, a dead-man switch, hub-wide pause, and
  a full event log. Memory proposals (`mem-propose`) let workers suggest
  shared-memory updates that only take effect after a decision.
- **Output is one line of JSON** for every command, so any agent
  framework can consume it.

## Install

Requirements: a Linux server with systemd, OpenSSH, Python 3, and a
user with passwordless sudo.

```bash
mkdir -p ~/hub-stage
cp hubctl.py gateway.py install.sh sshd_config_agenthub \
   sudoers-agent-hub systemd-units.txt config.example.json ~/hub-stage/
cp /path/to/operator.pub ~/hub-stage/agent-hub-main.pub
# optional: cp your-edited-config.json ~/hub-stage/config.json
bash ~/hub-stage/install.sh
```

The installer creates the `hub-*` users, installs files to
`/opt/agent-hub`, `/etc/agent-hub`, `/var/lib/agent-hub`, generates an
approver keypair at `~/approver-agent-hub.key` (move the private key
off the server), initializes the database with members `main`, `A`,
`B`, starts the dedicated sshd on port 2222 plus reaper/backup timers,
and opens the firewall port. Worker keys are added afterwards by
writing each worker's public key to
`/etc/agent-hub/authorized_keys/hub-a` (owned by `hub-a`, mode 600 —
sshd's preauth stage reads the file as the login user, so ownership
matters; the parent directories are traverse-only, mode 711).

Configuration lives in `/etc/agent-hub/config.json`; see
`config.example.json` for every knob (lease lengths, quotas, breaker
thresholds, approval TTL, backup retention). Paths can be overridden
with `HUB_DB`, `HUB_CONFIG`, `HUB_BACKUP_DIR` environment variables.

## Usage

Members talk to the hub over SSH; the verb is the remote command:

```bash
ssh -p 2222 hub-a@your-server ping
ssh -p 2222 hub-a@your-server pull
ssh -p 2222 hub-a@your-server ack t-0123abcdef
ssh -p 2222 hub-a@your-server heartbeat t-0123abcdef 7
echo '{"task_id":"t-0123abcdef","fence":7,"status":"ok","summary":"done"}' \
  | ssh -p 2222 hub-a@your-server result
ssh -p 2222 hub-approver@your-server approve t-0123abcdef
```

Administration is local, as root:

```bash
sudo python3 /opt/agent-hub/hubctl doctor
sudo python3 /opt/agent-hub/hubctl member-list
sudo python3 /opt/agent-hub/hubctl task-list
sudo python3 /opt/agent-hub/hubctl selftest   # 9 checks, temp DB
```

## Security model

- The hub sshd is a separate instance: the server's main sshd on port
  22 is untouched. Public-key only, no TTY, no forwarding, no shell.
- A compromised worker key can only call its whitelisted verbs as
  itself; it cannot impersonate another member, approve its own tasks,
  or read other members' work beyond what `pull` hands it.
- Denied attempts are recorded (`hubctl` denied log) for review.
- `external_send_enabled` defaults to `false`: task types that would
  send anything outside the hub stay off until you turn them on.

## License

MIT — see [LICENSE](LICENSE).
