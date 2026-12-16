#!/data/data/com.termux/files/usr/bin/bash
# Установка коннектора phone_mcp в Termux одной командой:
#   curl -fsSL https://raw.githubusercontent.com/therealperofan/phone-connector/main/install.sh | bash
set -e
REPO="https://raw.githubusercontent.com/therealperofan/phone-connector/main"

echo "== 1/4 Пакеты Termux"
yes | pkg upgrade -y || true
pkg install -y python android-tools termux-api proot curl
pkg install -y python-pillow || echo "(Pillow не установился — скриншоты будут крупнее, это не страшно)"

echo "== 2/4 Коннектор"
curl -fsSL "$REPO/phone_mcp.py" -o ~/phone_mcp.py.new
python -c "import sys; compile(open(sys.argv[1]).read(), 'phone_mcp.py', 'exec')" ~/phone_mcp.py.new
mv ~/phone_mcp.py.new ~/phone_mcp.py

echo "== 3/4 ngrok"
if ! command -v ngrok >/dev/null 2>&1; then
  curl -fsSL https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-arm64.tgz -o "$TMPDIR/ngrok.tgz"
  tar -xzf "$TMPDIR/ngrok.tgz" -C "$PREFIX/bin" ngrok
  chmod 755 "$PREFIX/bin/ngrok"
  rm -f "$TMPDIR/ngrok.tgz"
fi

echo "== 4/4 Кнопки и автозапуск"
python ~/phone_mcp.py setup

echo
echo "Готово. Версия: $(python ~/phone_mcp.py version)"
echo "Если это первая установка: python ~/phone_mcp.py ngrok ВАШ_ТОКЕН ВАШ_ДОМЕН, потом pair, потом phone."
