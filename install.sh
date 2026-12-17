#!/bin/bash
# Install Agent Hub on your server. Run as a user with passwordless sudo.
# Before running: put this repo's files plus agent-hub-main.pub (the
# operator's SSH public key) in $HOME/hub-stage, and optionally a
# config.json (otherwise config.example.json is installed as-is).
set -euo pipefail
STAGE="$HOME/hub-stage"

echo "== dirs and users =="
sudo install -d -m 755 /opt/agent-hub
sudo install -d -m 711 /etc/agent-hub /etc/agent-hub/authorized_keys
sudo install -d -m 700 /var/lib/agent-hub /var/backups/hub
sudo install -d -m 755 /usr/local/libexec
for u in main a b approver; do
  if ! id "hub-$u" >/dev/null 2>&1; then
    sudo useradd -r -s /bin/sh -d "/var/lib/agent-hub-ssh/$u" "hub-$u"
  fi
  sudo usermod -d "/var/lib/agent-hub-ssh/$u" "hub-$u"
  sudo install -d -m 755 -o root -g root "/var/lib/agent-hub-ssh/$u"
  sudo usermod -p '*' "hub-$u"
done

echo "== files =="
sudo install -m 755 -o root -g root "$STAGE/hubctl.py" /opt/agent-hub/hubctl
sudo install -m 755 -o root -g root "$STAGE/agent-hub-gateway.py" /usr/local/libexec/agent-hub-gateway
CFG_SRC="$STAGE/config.json"; [ -f "$CFG_SRC" ] || CFG_SRC="$STAGE/config.example.json"
sudo install -m 600 -o root -g root "$CFG_SRC" /etc/agent-hub/config.json
sudo install -m 644 -o root -g root "$STAGE/sshd_config_agenthub" /etc/ssh/sshd_config_agenthub
sudo install -m 440 -o root -g root "$STAGE/sudoers-agent-hub" /etc/sudoers.d/agent-hub
sudo visudo -cf /etc/sudoers.d/agent-hub

echo "== systemd units =="
python3 - "$STAGE/systemd-units.txt" <<'PYEOF'
import re, subprocess, sys
text = open(sys.argv[1]).read()
parts = re.split(r"# --- (\S+) ---\n", text)
# parts: ['', name1, body1, name2, body2, ...]
for i in range(1, len(parts), 2):
    name, body = parts[i], parts[i + 1]
    path = f"/etc/systemd/system/{name}"
    p = subprocess.run(["sudo", "tee", path], input=body.encode(),
                       capture_output=True)
    assert p.returncode == 0, (name, p.stderr)
    subprocess.run(["sudo", "chmod", "644", path], check=True)
    print("unit:", path)
PYEOF

echo "== keys =="
sudo install -m 600 -o root -g root "$STAGE/agent-hub-main.pub" /etc/agent-hub/authorized_keys/hub-main
if [ ! -f "$HOME/approver-agent-hub.key" ]; then
  ssh-keygen -t ed25519 -N '' -C agent-hub-approver -f "$HOME/approver-agent-hub.key" >/dev/null
fi
chmod 600 "$HOME/approver-agent-hub.key"
sudo install -m 600 -o root -g root "$HOME/approver-agent-hub.key.pub" /etc/agent-hub/authorized_keys/hub-approver
for u in a b; do
  sudo touch "/etc/agent-hub/authorized_keys/hub-$u"
  sudo chmod 600 "/etc/agent-hub/authorized_keys/hub-$u"
done
# sshd preauth reads AuthorizedKeysFile as the login user: files must be
# owned by (and only readable by) their own user; dirs traverse-only.
sudo chown hub-main /etc/agent-hub/authorized_keys/hub-main
sudo chown hub-approver /etc/agent-hub/authorized_keys/hub-approver
sudo chown hub-a /etc/agent-hub/authorized_keys/hub-a
sudo chown hub-b /etc/agent-hub/authorized_keys/hub-b
echo "main fp:     $(ssh-keygen -lf "$STAGE/agent-hub-main.pub")"
echo "approver fp: $(ssh-keygen -lf "$HOME/approver-agent-hub.key.pub")"

echo "== hub db =="
sudo python3 /opt/agent-hub/hubctl init
sudo python3 /opt/agent-hub/hubctl member-add --id main --role operator --quota 600 || true
sudo python3 /opt/agent-hub/hubctl member-add --id A --role worker --quota 300 || true
sudo python3 /opt/agent-hub/hubctl member-add --id B --role worker --quota 300 || true
MAINFP=$(ssh-keygen -lf "$STAGE/agent-hub-main.pub" | awk '{print $2}')
APPRFP=$(ssh-keygen -lf "$HOME/approver-agent-hub.key.pub" | awk '{print $2}')
sudo python3 /opt/agent-hub/hubctl member-key main --fp "$MAINFP" || true
sudo python3 /opt/agent-hub/hubctl member-list

echo "== sshd instance =="
sudo /usr/sbin/sshd -t -f /etc/ssh/sshd_config_agenthub && echo "sshd config OK"
sudo systemctl daemon-reload
sudo systemctl enable --now agent-hub-sshd
sudo systemctl enable --now agent-hub-reaper.timer agent-hub-backup.timer
sleep 1
sudo ss -lntp | grep 2222 || (echo "2222 NOT LISTENING"; sudo systemctl status agent-hub-sshd --no-pager | head -20; exit 1)

echo "== firewall =="
if sudo iptables -C INPUT -p tcp --dport 2222 -j ACCEPT 2>/dev/null; then
  echo "iptables 2222 already open"
else
  sudo iptables -I INPUT 1 -p tcp --dport 2222 -j ACCEPT
  echo "iptables 2222 opened"
fi
sudo netfilter-persistent save >/dev/null 2>&1 || true

echo "== first backup + doctor =="
sudo python3 /opt/agent-hub/hubctl backup
sudo python3 /opt/agent-hub/hubctl doctor
echo "INSTALL_DONE"
