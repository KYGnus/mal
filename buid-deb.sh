#!/usr/bin/env bash
# build-deb.sh — one-step .deb builder for KYGnusAV (mal-web.py)
# Usage: ./build-deb.sh [version]
set -euo pipefail

APP_NAME="kygnusav"
DISPLAY_NAME="KYGnusAV"
VERSION="${1:-1.0.0}"
ARCH="all"
MAINTAINER="KYGnusAV <kygnus@localhost>"
DESCRIPTION="KYGnusAV - A Different Perspective on Antivirus and Freedom"
HOMEPAGE="https://github.com/KYGnus/kygnusav"

# Resolve project root (dir containing this script)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# ---------- sanity checks ----------
[[ -f mal-web.py ]]        || { echo "ERROR: mal-web.py not found in $ROOT"; exit 1; }
[[ -f mal.py ]]            || { echo "ERROR: mal.py not found in $ROOT"; exit 1; }
[[ -d modules ]]           || { echo "ERROR: modules/ not found in $ROOT"; exit 1; }
[[ -f requirements.txt ]]  || { echo "ERROR: requirements.txt not found in $ROOT"; exit 1; }

command -v dpkg-deb >/dev/null || { echo "ERROR: dpkg-deb not installed (apt install dpkg-dev)"; exit 1; }

# ---------- staging ----------
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/${APP_NAME}_${VERSION}_${ARCH}"

install -d "$PKG/DEBIAN"
install -d "$PKG/opt/${APP_NAME}"
install -d "$PKG/usr/bin"
install -d "$PKG/usr/share/applications"
install -d "$PKG/usr/share/doc/${APP_NAME}"
install -d "$PKG/etc/${APP_NAME}"
install -d "$PKG/lib/systemd/system"
install -d "$PKG/var/lib/${APP_NAME}"

# ---------- copy application files ----------
echo "[*] Copying application files…"
# Core python files
cp -a mal-web.py mal.py analyzer.py uploader.py watcher.py \
      check-tools.py download_models.py malware_scanner.py \
      malware_yara_rules.py pepper.py "$PKG/opt/${APP_NAME}/"

# Modules, rules, signatures, resources
for d in modules rules signatures capa-rules models floss ssdeep-3.4 screenshots; do
  [[ -d "$d" ]] && cp -a "$d" "$PKG/opt/${APP_NAME}/"
done
[[ -f malware_rules.yar ]] && cp -a malware_rules.yar "$PKG/opt/${APP_NAME}/"
[[ -f requirements.txt ]]  && cp -a requirements.txt  "$PKG/opt/${APP_NAME}/"
[[ -f README.md ]]         && cp -a README.md         "$PKG/opt/${APP_NAME}/"

# Virtualenv is NOT bundled; we create it at postinst time from requirements.txt
# (keeps the .deb small and portable across Python minor versions).
rm -rf "$PKG/opt/${APP_NAME}/venv" "$PKG/opt/${APP_NAME}/__pycache__" 2>/dev/null || true
find "$PKG/opt/${APP_NAME}" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true

# Default config
cat > "$PKG/etc/${APP_NAME}/mal-web.env" <<'EOF'
# KYGnusAV web GUI environment
WEB_HOST=127.0.0.1
WEB_PORT=8080
WEB_MAX_MB=200
WEB_WORKERS=1
WEB_RETENTION_HOURS=24
WEB_DATA_DIR=/var/lib/kygnusav/scan_web_data
WEB_ALLOW_DIR_PATHS=0
# WEB_DIR_ROOTS=/home,/tmp
# WEB_USER=admin
# WEB_PASS=changeme
# VT_API_KEY=
# ABUSECH_API_KEY=
# OTX_API_KEY=
EOF

# Launcher script
cat > "$PKG/usr/bin/${APP_NAME}" <<'EOF'
#!/usr/bin/env bash
# KYGnusAV launcher — runs mal-web.py with the package virtualenv
set -euo pipefail
APP_DIR="/opt/kygnusav"
VENV="$APP_DIR/venv"
ENV_FILE="/etc/kygnusav/mal-web.env"

# Load env file if present
if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

export WEB_DATA_DIR="${WEB_DATA_DIR:-/var/lib/kygnusav/scan_web_data}"
mkdir -p "$WEB_DATA_DIR"

cd "$APP_DIR"
exec "$VENV/bin/python" "$APP_DIR/mal-web.py" "$@"
EOF
chmod 0755 "$PKG/usr/bin/${APP_NAME}"

# Desktop entry
cat > "$PKG/usr/share/applications/${APP_NAME}.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=${DISPLAY_NAME}
Comment=${DESCRIPTION}
Exec=${APP_NAME}
Terminal=true
Categories=Security;Utility;
EOF

# systemd unit (optional, disabled by default)
cat > "$PKG/lib/systemd/system/${APP_NAME}.service" <<EOF
[Unit]
Description=${DISPLAY_NAME} Web GUI
After=network.target

[Service]
Type=simple
User=kygnusav
Group=kygnusav
EnvironmentFile=-/etc/${APP_NAME}/mal-web.env
ExecStart=/usr/bin/${APP_NAME}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# ---------- DEBIAN control files ----------
SIZE_KB="$(du -sk "$PKG/opt/${APP_NAME}" | cut -f1)"

cat > "$PKG/DEBIAN/control" <<EOF
Package: ${APP_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: ${MAINTAINER}
Depends: python3 (>= 3.9), python3-venv, python3-pip, python3-dev, build-essential
Recommends: clamav, yara, binwalk, p7zip-full
Homepage: ${HOMEPAGE}
Description: ${DESCRIPTION}
 Malware analyzer with a Flask web GUI, YARA, ClamAV, ssdeep, TLSH, MITRE ATT&CK
 mapping, AI/LLM heuristics, and directory scanning.
EOF

# postinst: create venv, install deps, create user & dirs
cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
APP_USER="kygnusav"
APP_DIR="/opt/kygnusav"
DATA_DIR="/var/lib/kygnusav"

# Create system user
if ! id -u "$APP_USER" >/dev/null 2>&1; then
  adduser --system --group --home "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin "$APP_USER" >/dev/null 2>&1 || true
fi

mkdir -p "$DATA_DIR/scan_web_data"
chown -R "$APP_USER:$APP_USER" "$DATA_DIR" || true
chmod 0750 "$DATA_DIR" || true

# Build the virtualenv (idempotent)
if [ ! -x "$APP_DIR/venv/bin/python" ]; then
  echo "KYGnusAV: creating virtualenv (this may take a minute)…"
  python3 -m venv "$APP_DIR/venv"
fi
"$APP_DIR/venv/bin/pip" install --upgrade pip >/dev/null 2>&1 || true
if [ -f "$APP_DIR/requirements.txt" ]; then
  "$APP_DIR/venv/bin/pip" install -r "$APP_DIR/requirements.txt" || \
    echo "KYGnusAV: WARNING — some requirements failed to install; see /opt/kygnusav/requirements.txt"
fi

# Smoke test
"$APP_DIR/venv/bin/python" -c "import flask" >/dev/null 2>&1 || \
  echo "KYGnusAV: WARNING — flask not importable; run '$APP_DIR/venv/bin/pip install flask'"

systemctl daemon-reload >/dev/null 2>&1 || true

echo "KYGnusAV installed. Start the web GUI with:  kygnusav"
echo "Then open:  http://127.0.0.1:8080"
EOF
chmod 0755 "$PKG/DEBIAN/postinst"

cat > "$PKG/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl stop kygnusav.service >/dev/null 2>&1 || true
  systemctl disable kygnusav.service >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$PKG/DEBIAN/prerm"

cat > "$PKG/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
  rm -rf /opt/kygnusav /var/lib/kygnusav /etc/kygnusav
  deluser --system kygnusav >/dev/null 2>&1 || true
  delgroup --system kygnusav >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$PKG/DEBIAN/postrm"

# md5sums
( cd "$PKG" && find . -path ./DEBIAN -prune -o -type f -print0 | xargs -0 md5sum > DEBIAN/md5sums ) 2>/dev/null || true

# ---------- build ----------
OUT="${ROOT}/${APP_NAME}_${VERSION}_${ARCH}.deb"
echo "[*] Building ${OUT}…"
dpkg-deb --build --root-owner-group "$PKG" "$OUT" >/dev/null

echo
echo "✅ Built: $OUT"
echo "   Size: $(du -h "$OUT" | cut -f1)"
echo
echo "Install with:   sudo apt install ./$(basename "$OUT")"
echo "                 # or: sudo dpkg -i $(basename "$OUT") && sudo apt-get -f install"
echo "Run with:       kygnusav"
echo "Open:           http://127.0.0.1:8080"
echo "Uninstall:      sudo apt remove ${APP_NAME}    (purge: --purge)"
