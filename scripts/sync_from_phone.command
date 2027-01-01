#!/bin/bash
ADB="$(command -v adb || echo /opt/homebrew/bin/adb)"
if ! "$ADB" get-state >/dev/null 2>&1; then
  echo "Phone is not connected via USB ADB (or screen is locked)."
  read -p "Press Enter..."
  exit 1
fi
LATEST=$("$ADB" shell 'ls -t /sdcard/Documents/markor/* /sdcard/Android/data/com.osinthub.app/files/reports/* 2>/dev/null | head -n1' | tr -d '\r')
if [ -z "$LATEST" ]; then
  echo "No notes found in Markor or OSINT Hub reports."
  read -p "Press Enter..."
  exit 1
fi
"$ADB" shell "cat \"$LATEST\"" | pbcopy
echo "Copied latest file to macOS clipboard:"
echo "  $LATEST"
echo "Press Cmd+V anywhere to paste."
sleep 2
