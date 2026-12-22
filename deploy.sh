#!/usr/bin/env bash
# Instalador rápido de Cerdos App v2.0 para VPS Linux (Ubuntu / Debian)
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_NAME="cerdos-app"
DEFAULT_KEYPAIR="/root/.config/solana/house-wallet.json"
DEFAULT_PORT="8989"

echo "=== Instalación de Cerdos App v2.0 ==="
echo "Carpeta: $APP_DIR"

# 1. Dependencias del sistema (solo si faltan)
if ! command -v python3 >/dev/null 2>&1 || ! python3 -m venv --help >/dev/null 2>&1; then
  echo "→ Instalando python3 y python3-venv..."
  if [ "$(id -u)" -eq 0 ]; then
    apt-get update -y && apt-get install -y python3 python3-venv curl
  else
    sudo apt-get update -y && sudo apt-get install -y python3 python3-venv curl
  fi
fi

# 2. Entorno virtual y paquetes Python
echo "→ Preparando entorno virtual..."
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/.venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"

# 3. Configuración (.env)
if [ ! -f "$APP_DIR/.env" ]; then
  echo ""
  echo "→ Creando archivo .env (los datos secretos no se muestran en pantalla)"
  read -r -s -p "Pegá tu NUEVA SOLANA_RPC_URL (ej. Helius): " RPC_URL
  echo ""
  if [ -z "$RPC_URL" ]; then
    echo "Error: SOLANA_RPC_URL no puede estar vacía." >&2
    exit 1
  fi

  read -r -p "Ruta de tu house-wallet.json [$DEFAULT_KEYPAIR]: " KEYPAIR_PATH
  KEYPAIR_PATH="${KEYPAIR_PATH:-$DEFAULT_KEYPAIR}"
  if [ ! -f "$KEYPAIR_PATH" ]; then
    echo "Aviso: no se encontró $KEYPAIR_PATH todavía. Asegurate de crear/ubicar ese archivo antes de iniciar." >&2
  fi

  read -r -p "Puerto local [$DEFAULT_PORT]: " APP_PORT
  APP_PORT="${APP_PORT:-$DEFAULT_PORT}"

  cat > "$APP_DIR/.env" <<EOF
SOLANA_RPC_URL=$RPC_URL
HOUSE_KEYPAIR_PATH=$KEYPAIR_PATH
CERDOS_MINT=CqJ5xawaraBqH5VPSQaCk7Dfei3aju3ry2UxfWkoGdKm
CERDOS_DECIMALS=2
BET_RAW=100
ADMIN_TOKEN=
ALLOWED_ORIGINS=
HOST=127.0.0.1
PORT=$APP_PORT
TRUST_PROXY=true
RATE_LIMIT_PER_MIN=30
SPIN_TTL_SECONDS=180
CONFIRM_TIMEOUT_SECONDS=45
SPIN_DB_PATH=$APP_DIR/cerdos_spins.db
FRONTEND_DIR=$APP_DIR
EOF
  chmod 600 "$APP_DIR/.env"
  echo "✓ Archivo .env creado con permisos privados (600)."
else
  echo "→ Ya existe $APP_DIR/.env, se conserva."
  chmod 600 "$APP_DIR/.env"
fi

# Leer PORT del .env sin exponer otras variables en pantalla
APP_PORT="$(grep -E '^PORT=' "$APP_DIR/.env" | tail -n1 | cut -d= -f2- || true)"
APP_PORT="${APP_PORT:-$DEFAULT_PORT}"

# 4. Servicio systemd para mantenerlo encendido 24/7
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
RUN_USER="$(whoami)"
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi

echo "→ Configurando servicio systemd ($SERVICE_NAME)..."
$SUDO tee "$SERVICE_FILE" >/dev/null <<EOF
[Unit]
Description=Cerdos App v2.0 (Solana CERDOS Slot Machine)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$RUN_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
ExecStart=$APP_DIR/.venv/bin/gunicorn -w 1 --threads 8 -b 127.0.0.1:$APP_PORT "backend:create_app()"
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

$SUDO systemctl daemon-reload
$SUDO systemctl enable "$SERVICE_NAME"
$SUDO systemctl restart "$SERVICE_NAME"

sleep 2
if curl -sf "http://127.0.0.1:${APP_PORT}/health" >/dev/null; then
  echo ""
  echo "✅ ¡Cerdos App está corriendo localmente en http://127.0.0.1:${APP_PORT}!"
  curl -s "http://127.0.0.1:${APP_PORT}/health"
  echo ""
  echo ""
  echo "Próximo paso: exponer http://127.0.0.1:${APP_PORT} por HTTPS con tu túnel de Cloudflare (cloudflared) o Caddy/Nginx."
  echo "Para ver logs:   $SUDO journalctl -u $SERVICE_NAME -f"
  echo "Para reiniciar:  $SUDO systemctl restart $SERVICE_NAME"
else
  echo ""
  echo "⚠️ El servicio arrancó pero /health todavía no respondió. Revisá los logs con:" >&2
  echo "   $SUDO journalctl -u $SERVICE_NAME -n 40 --no-pager" >&2
  exit 1
fi
