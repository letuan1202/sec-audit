#!/usr/bin/env bash
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"

echo "Dang chay Sec-Audit (100% chi doc, chay xong tu mo bao cao HTML)..."
echo "Thu muc: $DIR"
echo ""

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] Khong tim thay python3 tren may nay."
  echo "    Cai nhanh bang Homebrew: brew install python"
  echo "    Hoac cai Command Line Tools: xcode-select --install"
else
  python3 "$DIR/sec_audit.py" "$@"
fi

echo ""
if [ -t 0 ]; then
  read -r -p "Nhan Enter de dong cua so nay..." _
fi
