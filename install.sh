#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 not found. Install Python 3.8+ first."
  exit 1
fi
python3 --version
if [ ! -f config.json ]; then
  cp config.example.json config.json
  echo "[OK] config.json created."
fi
chmod +x start.sh
echo "[OK] Done. Run ./start.sh to configure your target."
