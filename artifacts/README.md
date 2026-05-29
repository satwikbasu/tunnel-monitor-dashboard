# Deployment artifacts

Operational scripts, systemd units, and config for the IPsec tunnel monitoring
stack, captured from the live host so the whole deployment is tracked alongside
the dashboard. These are **copies** — the running system uses the paths in the
"Deployed to" column. After editing here, copy back to the host and
`systemctl daemon-reload` / restart the relevant unit.

## Secrets

Real credentials are **never** committed. Tracked files are redacted; deploy the
real values out-of-band:

| Tracked (redacted)             | Real file on host (gitignored)        | Holds                          |
|--------------------------------|---------------------------------------|--------------------------------|
| `bin/.env.example`             | `/usr/local/bin/.env`                 | robocall token + cookie        |
| `config/config.yaml`           | `/etc/tunnel-monitor/config.yaml`     | tunnel PSK                     |
| `config/ipsec.secrets.example` | `/etc/ipsec.secrets`                  | tunnel PSK                     |

Note: `bin/tunnel-recovery-alert.py` contains the on-call alert phone number in
plaintext (`ALERT_PHONE_NUMBER`). It is committed verbatim as the real artifact —
move it to config/env if this repo ever gains a shared remote.

## Install

`sudo ./install.sh` (run from `artifacts/`) deploys the whole v2 stack:
venv + deps, scripts → `/usr/local/bin`, the `tunnel_api_v2.py` import symlink,
log/db/web directories, systemd units, the nginx site, and a frontend build →
`/var/www/ipsec-dashboard`. It is idempotent and **never clobbers** existing
secret files (`.env`, `config.yaml`, `ipsec.secrets`, `ipsec.conf`) — those are
installed from templates only when missing, then you fill in the real values.

## Inventory

### `bin/` → `/usr/local/bin/`
| File                       | Purpose                                                                 |
|----------------------------|-------------------------------------------------------------------------|
| `tunnel-collector.py`      | **(v2)** asyncio liveness collector — 1.5s TCP probe + `ipsec statusall`, writes derived_state + samples to SQLite WAL. Single source of truth. |
| `tunnel-api-v2.py`         | **(v2, live)** FastAPI/uvicorn API on :8000. Reads collector DB, serves derived_state, 24h uptime/downtime, event-driven SSE. Imported by uvicorn as `tunnel_api_v2` via a host symlink. |
| `tunnel-api.py`            | **(v1, backup)** original Flask API. No longer the running service; kept as fallback. |
| `tunnel-monitor.py`        | Periodic monitor + remediation (runs the `config.yaml` action ladder). Triggered by the timer. |
| `tunnel-recovery-alert.py` | Places a robocall on tunnel down/recovery (ConVox API; creds from `.env`). |
| `sanitize-logs.py`         | Scrubs strongSwan / secrets from logs before they leave the box.        |
| `capture_incident.sh`      | Snapshots full diagnostic state into an incident dir on a detected problem. |
| `capture_logs.sh`          | On-demand log/diagnostic bundle (PSK redacted).                         |

### `systemd/` → `/etc/systemd/system/`
| Unit                            | Runs                                                              |
|---------------------------------|------------------------------------------------------------------|
| `tunnel-collector.service`      | `uvicorn`-free daemon `tunnel-collector.py` (Restart=always).    |
| `tunnel-api.service`            | `uvicorn tunnel_api_v2:app --host 127.0.0.1 --port 8000`.        |
| `tunnel-monitor.service`        | One-shot monitor run, fired by the timer.                        |
| `tunnel-monitor.timer`          | OnBootSec=1min, OnUnitActiveSec=20min.                           |
| `tunnel-recovery-alert.service` | Recovery/down robocall alert.                                    |

### `config/`
| File                     | Deployed to                       |
|--------------------------|-----------------------------------|
| `config.yaml` (redacted) | `/etc/tunnel-monitor/config.yaml` |
| `ipsec.conf`             | `/etc/ipsec.conf`                 |
| `ipsec.secrets.example`  | `/etc/ipsec.secrets`              |

### `nginx/`
| File                    | Deployed to                                          |
|-------------------------|------------------------------------------------------|
| `ipsec-dashboard.conf`  | `/etc/nginx/sites-available/ipsec-dashboard.conf` (symlinked into sites-enabled). Serves the built dashboard on :5173, reverse-proxies `/api/` → `127.0.0.1:8000`, SSE buffering disabled. |

## Original v1 source

The initial v1 bundle (install script + originals) lives outside this repo at
`~/simple-ipsec-monitor` (`install.sh` maps each file to its deployed path).
