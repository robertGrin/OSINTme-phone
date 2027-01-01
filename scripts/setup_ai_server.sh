#!/data/data/com.termux/files/usr/bin/bash
set -e

echo "=== [1/3] Updating Termux & installing llama-server ==="
pkg update -y
yes | pkg upgrade -y -o Dpkg::Options::="--force-confold" || true

if pkg install -y llama-cpp 2>/dev/null && llama-server --version >/dev/null 2>&1; then
  echo "Installed llama-cpp package!"
else
  echo "Building static llama-server from official llama.cpp source (ARM64 NEON)..."
  pkg install -y git cmake clang make
  rm -rf ~/llama.cpp
  git clone --depth 1 https://github.com/ggml-org/llama.cpp.git ~/llama.cpp
  cd ~/llama.cpp
  cmake -B build -DBUILD_SHARED_LIBS=OFF -DLLAMA_CURL=OFF -DGGML_OPENMP=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF
  cmake --build build --target llama-server -j4
  cp build/bin/llama-server "$PREFIX/bin/llama-server"
  chmod +x "$PREFIX/bin/llama-server"
  rm -rf ~/llama.cpp
fi

echo "=== [2/3] Creating 1-tap Termux:Widget shortcuts ==="
mkdir -p ~/.shortcuts "$PREFIX/bin"

cat > ~/.shortcuts/AI-Server-START.sh <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
MODEL="/sdcard/Download/qwen2.5-1.5b-instruct-q4_k_m.gguf"
if [ ! -f "$MODEL" ]; then
  echo "Model not found: $MODEL"
  echo "Download Qwen2.5-1.5B-Instruct Q4_K_M GGUF into /sdcard/Download/"
  read -p "Press Enter..."
  exit 1
fi
pkill -f llama-server 2>/dev/null || true
termux-wake-lock 2>/dev/null || true
echo "Starting Qwen2.5-1.5B Local AI Server on http://127.0.0.1:8080 ..."
echo "Minimize Termux and tap 'AI-анализ' in OSINT Hub!"
exec llama-server -m "$MODEL" --host 127.0.0.1 --port 8080 -c 2048 -t 4
EOF
chmod +x ~/.shortcuts/AI-Server-START.sh

cat > ~/.shortcuts/AI-Server-STOP.sh <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
pkill -f llama-server 2>/dev/null && echo "AI Server stopped! RAM freed." || echo "AI Server was not running."
termux-wake-unlock 2>/dev/null || true
sleep 1
EOF
chmod +x ~/.shortcuts/AI-Server-STOP.sh

cp ~/.shortcuts/AI-Server-START.sh "$PREFIX/bin/ai-start"
cp ~/.shortcuts/AI-Server-STOP.sh "$PREFIX/bin/ai-stop"
chmod +x "$PREFIX/bin/ai-start" "$PREFIX/bin/ai-stop"

echo "=== [3/3] DONE! ==="
echo "Run 'ai-start' in Termux or tap 'AI-Server-START' in Termux:Widget!"
