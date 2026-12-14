#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <SERVER_API_URL> <ENROLLMENT_KEY>"
  exit 1
fi

SERVER_URL="$1"
ENROLL_KEY="$2"
INSTALL_DIR="/opt/aegis-edr"

sudo mkdir -p "$INSTALL_DIR" /var/lib/aegis-edr
sudo cp -r . "$INSTALL_DIR/"
sudo python3 -m venv "$INSTALL_DIR/venv"
sudo "$INSTALL_DIR/venv/bin/pip" install --no-cache-dir -r "$INSTALL_DIR/requirements.txt"
sudo "$INSTALL_DIR/venv/bin/python" -m aegis_agent.cli enroll --server-url "$SERVER_URL" --enrollment-key "$ENROLL_KEY"
sudo cp "$INSTALL_DIR/deploy/aegis-agent.service" /etc/systemd/system/aegis-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-agent.service
echo "AegisEDR Linux agent enrolled and started."
