#!/usr/bin/env bash
# Installs the panel on its host, as root: its user, its unit and the tailnet
# port that reaches it.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
port=${OWNER_SIGN_PORT:-8444}

id owner-sign >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin owner-sign
chown root:root "$root/app.env"
chmod 600 "$root/app.env"
chmod 755 "$root/owner-sign"
install -m 644 "$root/server/owner-sign.service" /etc/systemd/system/owner-sign.service
systemctl daemon-reload
systemctl enable owner-sign.service
systemctl restart owner-sign.service
tailscale serve --bg --https="$port" unix:/run/owner-sign/sock
for _ in $(seq 20); do
  [ -S /run/owner-sign/sock ] && break
  sleep 0.5
done
systemctl is-active owner-sign.service
printf "Public key, for the allowed-signers file:\n"
cat /var/lib/owner-sign/ed25519.pub
