#!/bin/bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}"
if [ ! -d "$SDK" ] && [ -d "$HOME/Android/Sdk" ]; then SDK="$HOME/Android/Sdk"; fi

BT="$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -n1 || true)"
ANDROID_JAR="$(ls "$SDK"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n1 || true)"

if [ -z "$BT" ] || [ -z "$ANDROID_JAR" ]; then
  echo "ERROR: Android SDK (build-tools & platforms) not found. Set ANDROID_SDK_ROOT."
  exit 1
fi

BUILD="$APP_DIR/build"
rm -rf "$BUILD"
mkdir -p "$BUILD/gen" "$BUILD/classes" "$BUILD/dex"

"$BT/aapt2" compile --dir "$APP_DIR/res" -o "$BUILD/res.zip"
"$BT/aapt2" link -o "$BUILD/app-unaligned.apk" -I "$ANDROID_JAR" \
  --manifest "$APP_DIR/AndroidManifest.xml" -A "$APP_DIR/assets" \
  --java "$BUILD/gen" "$BUILD/res.zip"
javac -source 1.8 -target 1.8 -classpath "$ANDROID_JAR" \
  -d "$BUILD/classes" $(find "$APP_DIR/src" "$BUILD/gen" -name "*.java")
"$BT/d8" --min-api 26 --lib "$ANDROID_JAR" --output "$BUILD/dex" $(find "$BUILD/classes" -name "*.class")
(cd "$BUILD/dex" && zip -q -u "$BUILD/app-unaligned.apk" classes.dex)
"$BT/zipalign" -f -p 4 "$BUILD/app-unaligned.apk" "$BUILD/app-aligned.apk"

KEYSTORE="$APP_DIR/debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -v -keystore "$KEYSTORE" -storepass android -alias glasshome \
    -keypass android -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=GlassHome,O=Local,C=US" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks "$KEYSTORE" --ks-pass pass:android --ks-key-alias glasshome \
  --key-pass pass:android --out "$APP_DIR/GlassHome.apk" "$BUILD/app-aligned.apk"
"$BT/apksigner" verify "$APP_DIR/GlassHome.apk"
ls -lh "$APP_DIR/GlassHome.apk"
echo "=== GLASSHOME BUILD SUCCESS ==="
