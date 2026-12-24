#!/usr/bin/env bash
# SYMPACT - set up a Kali / Debian test VM.
# Run from the repository root:  sudo bash scripts/kali_setup.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo." >&2
  exit 1
fi
USER_NAME="${SUDO_USER:-$USER}"

apt-get update -q
apt-get install -y -q python3-venv python3-dev libusb-1.0-0 usbutils \
  libegl1 libxkbcommon-x11-0 libxcb-cursor0 bpftrace

# Kali's system Python is "externally managed", so use a virtualenv.
python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt

# Approver group for the service socket; input group for the timing watcher.
groupadd -f sympact-approvers
usermod -aG sympact-approvers,input "$USER_NAME"
chown -R "$USER_NAME": .venv

echo
echo "Done. Log out and back in so the new groups apply, then:"
echo "  source .venv/bin/activate && python -m unittest"
