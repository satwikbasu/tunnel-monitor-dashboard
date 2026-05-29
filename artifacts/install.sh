#!/bin/bash
# IPsec Tunnel Monitoring + Dashboard — full deployment installer (v2 stack).
#
# Deploys the complete live stack:
#   - liveness collector daemon        (tunnel-collector.service)
#   - FastAPI/uvicorn API on :8000     (tunnel-api.service -> tunnel_api_v2:app)
#   - periodic monitor + remediation   (tunnel-monitor.timer -> .service)
#   - robocall recovery alert          (tunnel-recovery-alert.service)
#   - nginx-served React dashboard     (:5173, /api proxy)
#
# Idempotent: safe to re-run. NEVER clobbers existing secret files
# (/usr/local/bin/.env, /etc/tunnel-monitor/config.yaml, /etc/ipsec.secrets,
#  /etc/ipsec.conf) — those are installed from templates only when missing.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BIN_SRC="$SCRIPT_DIR/bin"
UNIT_SRC="$SCRIPT_DIR/systemd"
CFG_SRC="$SCRIPT_DIR/config"
NGINX_SRC="$SCRIPT_DIR/nginx"

VENV="/usr/local/bin/venv"
WEB_ROOT="/var/www/ipsec-dashboard"

log()  { echo -e "\n\033[1;36m==>\033[0m $*"; }
warn() { echo -e "\033[1;33mWARN:\033[0m $*"; }
ok()   { echo -e "\033[1;32m  ✓\033[0m $*"; }

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: must run as root" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
log "Installing OS packages"
apt-get update -qq
apt-get install -y python3-venv python3-pip nginx >/dev/null
ok "python3-venv, python3-pip, nginx"

# ---------------------------------------------------------------------------
log "Creating Python virtualenv + dependencies ($VENV)"
if [[ ! -x "$VENV/bin/python3" ]]; then
    python3 -m venv "$VENV"
    ok "venv created"
fi
# flask = v1 API (kept as backup); fastapi/uvicorn = v2 API; requests+dotenv =
# recovery alert; pyyaml = monitor/collector/api config.
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet \
    flask pyyaml requests python-dotenv \
    fastapi "uvicorn[standard]"
ok "flask, pyyaml, requests, python-dotenv, fastapi, uvicorn[standard]"

# ---------------------------------------------------------------------------
log "Creating directories"
install -d -m 755 /etc/tunnel-monitor
install -d -m 755 /var/log/tunnel-monitor
install -d -m 755 /var/lib/tunnel-collector          # collector SQLite WAL store
install -d -m 755 "$WEB_ROOT"
ok "config, log, collector-db, and web-root dirs"

# ---------------------------------------------------------------------------
log "Installing scripts -> /usr/local/bin"
for f in tunnel-collector.py tunnel-api-v2.py tunnel-api.py tunnel-monitor.py \
         tunnel-recovery-alert.py sanitize-logs.py; do
    install -m 755 "$BIN_SRC/$f" /usr/local/bin/"$f"
    ok "$f"
done
for f in capture_incident.sh capture_logs.sh; do
    install -m 755 "$BIN_SRC/$f" /usr/local/bin/"$f"
    ok "$f"
done
# uvicorn imports the module as `tunnel_api_v2` (underscores); the file is
# hyphenated, so a symlink bridges the two.
ln -sf /usr/local/bin/tunnel-api-v2.py /usr/local/bin/tunnel_api_v2.py
ok "tunnel_api_v2.py -> tunnel-api-v2.py symlink"

# ---------------------------------------------------------------------------
log "Installing config + secrets (templates only when missing)"
if [[ ! -e /etc/ipsec.conf ]]; then
    install -m 644 "$CFG_SRC/ipsec.conf" /etc/ipsec.conf
    ok "/etc/ipsec.conf (from template)"
else
    ok "/etc/ipsec.conf exists — left untouched"
fi

if [[ ! -e /etc/tunnel-monitor/config.yaml ]]; then
    install -m 644 "$CFG_SRC/config.yaml" /etc/tunnel-monitor/config.yaml
    warn "/etc/tunnel-monitor/config.yaml installed from REDACTED template — set the real 'psk:' value."
else
    ok "/etc/tunnel-monitor/config.yaml exists — left untouched"
fi

if [[ ! -e /etc/ipsec.secrets ]]; then
    install -m 600 "$CFG_SRC/ipsec.secrets.example" /etc/ipsec.secrets
    warn "/etc/ipsec.secrets installed from REDACTED template — set the real PSK."
else
    chmod 600 /etc/ipsec.secrets
    ok "/etc/ipsec.secrets exists — left untouched (perms forced to 600)"
fi

if [[ ! -e /usr/local/bin/.env ]]; then
    install -m 600 "$BIN_SRC/.env.example" /usr/local/bin/.env
    warn "/usr/local/bin/.env installed from template — set ROBO_CALL_* values for recovery alerts."
else
    chmod 600 /usr/local/bin/.env
    ok "/usr/local/bin/.env exists — left untouched (perms forced to 600)"
fi

# ---------------------------------------------------------------------------
log "Installing systemd units"
for u in tunnel-collector.service tunnel-api.service tunnel-monitor.service \
         tunnel-monitor.timer tunnel-recovery-alert.service; do
    install -m 644 "$UNIT_SRC/$u" /etc/systemd/system/"$u"
    ok "$u"
done
systemctl daemon-reload

# ---------------------------------------------------------------------------
log "Installing nginx site (dashboard :5173 + /api proxy)"
install -m 644 "$NGINX_SRC/ipsec-dashboard.conf" /etc/nginx/sites-available/ipsec-dashboard.conf
ln -sf /etc/nginx/sites-available/ipsec-dashboard.conf /etc/nginx/sites-enabled/ipsec-dashboard.conf
if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx
    ok "nginx config valid, reloaded"
else
    warn "nginx -t failed — fix the config, then 'systemctl reload nginx'"
    nginx -t || true
fi

# ---------------------------------------------------------------------------
log "Building + deploying dashboard frontend"
if command -v npm >/dev/null 2>&1 && [[ -f "$REPO_ROOT/package.json" ]]; then
    ( cd "$REPO_ROOT"
      npm ci 2>/dev/null || npm install
      npx vite build )
    cp -r "$REPO_ROOT/dist/." "$WEB_ROOT/"
    chown -R www-data:www-data "$WEB_ROOT"
    ok "built and deployed to $WEB_ROOT"
else
    warn "npm or package.json not found — skipping frontend build. Build elsewhere and copy dist/ to $WEB_ROOT."
fi

# ---------------------------------------------------------------------------
log "Enabling + starting services"
# Collector must be up before the API (API reads the collector DB).
systemctl enable --now tunnel-collector.service
systemctl enable --now tunnel-api.service
systemctl enable --now tunnel-monitor.timer          # timer fires the oneshot monitor
systemctl enable --now tunnel-recovery-alert.service
ok "services enabled + started"

# ---------------------------------------------------------------------------
log "Deployment status"
for u in tunnel-collector.service tunnel-api.service tunnel-monitor.timer \
         tunnel-recovery-alert.service nginx; do
    printf "  %-34s %s\n" "$u" "$(systemctl is-active "$u" 2>&1)"
done

echo ""
log "Quick checks"
echo "  API health : curl -s http://127.0.0.1:8000/healthcheck"
echo "  Live status: curl -s http://127.0.0.1:8000/status/parsed | head"
echo "  Dashboard  : http://<host>:5173  (gated by the nginx allowlist)"
echo "  Collector  : journalctl -u tunnel-collector -f"
echo ""
ok "Install complete."
