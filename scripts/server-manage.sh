#!/usr/bin/env bash
set -Eeuo pipefail

APP_NAME="jizhun"
APP_DIR="${APP_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BRANCH="${BRANCH:-main}"
SERVICE_NAME="jizhun"
ENV_FILE="/etc/jizhun.env"
DATA_DIR="/var/lib/jizhun"

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
info() { printf '%s\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || die "Required command is missing: $1"; }

usage() {
  cat <<'EOF'
Usage: scripts/server-manage.sh <command> [arguments]

Commands:
  first-deploy <domain>  Build, install the systemd/Nginx configuration, and start Jizhun.
  update [branch]        Pull the selected branch, rebuild, back up data, and restart the API.
  restart                Restart the API service.
  status                 Show API, Nginx, and health status.
  logs [lines]           Follow the API journal (default: 150 lines).
  backup                 Create a timestamped backup of server-only application data.
  help                   Show this help.

Environment:
  APP_DIR=/srv/jizhun    Repository checkout directory (defaults to this script's parent).
  BRANCH=main            Branch used by update (can also be passed as an argument).

Run first-deploy on an Ubuntu/Debian server as the deployment user with sudo access.
It creates /etc/jizhun.env with a new encryption key. That file is server-only and is never committed.
EOF
}

backup_data() {
  sudo install -d -o "$USER" -g "$USER" -m 750 "$DATA_DIR"
  if sudo test -f "$DATA_DIR/app.json"; then
    local backup_dir="$DATA_DIR/backups"
    sudo install -d -o "$USER" -g "$USER" -m 750 "$backup_dir"
    local target="$backup_dir/app-$(date -u +%Y%m%dT%H%M%SZ).json"
    sudo cp "$DATA_DIR/app.json" "$target"
    sudo chown "$USER":"$USER" "$target"
    sudo chmod 600 "$target"
    info "Backup created: $target"
  else
    info "No application data exists yet; backup skipped."
  fi
}

write_env_file() {
  if sudo test -f "$ENV_FILE"; then
    info "$ENV_FILE already exists; leaving its configuration unchanged."
    return
  fi

  need openssl
  local key
  key="$(openssl rand -hex 32)"
  sudo tee "$ENV_FILE" >/dev/null <<EOF
APP_ENCRYPTION_KEY=$key
APP_DATA_DIR=$DATA_DIR
API_HOST=127.0.0.1
API_PORT=8787
APP_ORIGIN=https://$1
NODE_ENV=production
# Configure these two paths after installing the Clawby/AkShare runtime on this server.
AK_PYTHON=/opt/clawby/akvenv/bin/python
AK_SCRIPT=/opt/clawby/akdata/ak.py
EOF
  sudo chmod 600 "$ENV_FILE"
  info "Created server-only configuration: $ENV_FILE"
}

install_units() {
  local domain="$1"
  local node_bin
  node_bin="$(command -v node)"
  sudo sed \
    -e "s|__DEPLOY_USER__|$USER|g" \
    -e "s|__APP_DIR__|$APP_DIR|g" \
    -e "s|__NODE_BIN__|$node_bin|g" \
    "$APP_DIR/deploy/jizhun.service" | sudo tee "/etc/systemd/system/$SERVICE_NAME.service" >/dev/null
  sudo sed \
    -e "s|__DOMAIN__|$domain|g" \
    -e "s|__APP_DIR__|$APP_DIR|g" \
    "$APP_DIR/deploy/nginx.jizhun.conf" | sudo tee "/etc/nginx/sites-available/$APP_NAME" >/dev/null
  sudo ln -sfn "/etc/nginx/sites-available/$APP_NAME" "/etc/nginx/sites-enabled/$APP_NAME"
  sudo nginx -t
  sudo systemctl daemon-reload
  sudo systemctl enable "$SERVICE_NAME"
  sudo systemctl restart "$SERVICE_NAME"
  sudo systemctl reload nginx
}

first_deploy() {
  local domain="${1:-}"
  [[ -n "$domain" ]] || die "Usage: $0 first-deploy <domain>"
  need node
  need npm
  need git
  need sudo
  need nginx
  [[ -f "$APP_DIR/package.json" ]] || die "APP_DIR is not a Jizhun checkout: $APP_DIR"
  npm ci
  npm run build
  write_env_file "$domain"
  install_units "$domain"
  info "Deployment complete. Visit https://$domain and create the first administrator from the login dialog."
  info "Before running market synchronization, set AK_PYTHON and AK_SCRIPT in $ENV_FILE to valid server paths, then run: sudo systemctl restart $SERVICE_NAME"
}

update_app() {
  local branch="${1:-$BRANCH}"
  need git
  need npm
  backup_data
  git -C "$APP_DIR" fetch origin "$branch"
  git -C "$APP_DIR" checkout "$branch"
  git -C "$APP_DIR" pull --ff-only origin "$branch"
  npm --prefix "$APP_DIR" ci
  npm --prefix "$APP_DIR" run build
  sudo systemctl restart "$SERVICE_NAME"
  info "Updated $APP_NAME from origin/$branch."
}

status_app() {
  sudo systemctl --no-pager status "$SERVICE_NAME" || true
  sudo systemctl --no-pager status nginx || true
  curl --fail --silent --show-error http://127.0.0.1:8787/api/health || true
  printf '\n'
}

case "${1:-help}" in
  first-deploy) shift; first_deploy "${1:-}" ;;
  update) shift; update_app "${1:-$BRANCH}" ;;
  restart) sudo systemctl restart "$SERVICE_NAME" ;;
  status) status_app ;;
  logs) sudo journalctl -u "$SERVICE_NAME" -n "${2:-150}" -f ;;
  backup) backup_data ;;
  help|-h|--help) usage ;;
  *) die "Unknown command: $1. Run '$0 help' for usage." ;;
esac
