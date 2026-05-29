#!/usr/bin/env python3
"""
Tunnel Monitor REST API — v2 (FastAPI + uvicorn).

Replaces the Flask/Werkzeug dev server. The authoritative tunnel state is the
data-plane reachability probe produced by tunnel-collector.py and stored in
/var/lib/tunnel-collector/liveness.db. This API merges that derived_state into
the status payload and serves the timeline from the collector's fine-grained
samples, so Header / Status panel / timeline can never disagree.

SSE (/stream) pushes on STATE CHANGE (polls the collector's current row every
0.5s) plus a periodic refresh, giving sub-2s latency without timer polling.

The collector owns fast liveness + timeline; tunnel-monitor still owns
remediation (unchanged). strongSwan is never revealed client-facing
(sanitize_display preserved).
"""

import asyncio
import json
import os
import re
import socket
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone

import yaml
from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse

LOG_FILE = '/var/log/tunnel-monitor/monitor.log'
CONFIG_FILE = '/etc/tunnel-monitor/config.yaml'
IPSEC_CONF = '/etc/ipsec.conf'
IPSEC_SECRETS = '/etc/ipsec.secrets'
DB_PATH = '/var/lib/tunnel-collector/liveness.db'

MONITOR_PYTHON = '/usr/local/bin/venv/bin/python3'
MONITOR_SCRIPT = '/usr/local/bin/tunnel-monitor.py'
MONITOR_LOCK = '/var/run/tunnel-monitor.lock'
START_MARKER = '=== Tunnel Monitor Starting ==='
DONE_MARKER = '=== Tunnel Monitor Completed ==='

OPERATIONAL = 'OPERATIONAL'
HISTORY_HOURS = 24

app = FastAPI(title='Tunnel Monitor API', version='2.0')


def now_iso():
    return datetime.now().isoformat()


def json_pretty(payload, status_code=200):
    return JSONResponse(content=payload, status_code=status_code)


def sanitize_display(text):
    """Conceal the underlying IPsec implementation in dashboard-facing output."""
    if not text:
        return text
    text = re.sub(r'strongswan-starter', 'azure-vpn-gateway', text, flags=re.IGNORECASE)
    text = re.sub(r'strong[Ss]wan\s+[\d.]+', 'IPsec', text)
    text = re.sub(r'strong[Ss]wan', 'IPsec', text)
    return text


def run_command(cmd, timeout=30):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True,
                                text=True, timeout=timeout)
        return result.returncode == 0, result.stdout, result.stderr
    except Exception as e:
        return False, "", str(e)


def get_health_check_config():
    try:
        with open(CONFIG_FILE) as f:
            tunnel = (yaml.safe_load(f) or {}).get('tunnel', {})
        return {'host': tunnel.get('health_check_host'),
                'port': tunnel.get('health_check_port', 443)}
    except Exception:
        return {'host': None, 'port': 443}


def check_tcp_port(host, port, timeout=5):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        start = datetime.now()
        result = sock.connect_ex((host, port))
        elapsed = (datetime.now() - start).total_seconds() * 1000
        sock.close()
        return result == 0, elapsed
    except Exception:
        return False, None


# --- collector DB access (read-only) ---

def db_connect():
    # read-only; collector is the sole writer
    conn = sqlite3.connect(f'file:{DB_PATH}?mode=ro', uri=True, timeout=2)
    conn.row_factory = sqlite3.Row
    return conn


def read_current():
    """Latest collector snapshot, or None if unavailable."""
    try:
        conn = db_connect()
        try:
            row = conn.execute(
                'SELECT ts, reachable, rtt_ms, sa_up, sa_connecting, ike_state, '
                'ctrl_ok, derived_state FROM current WHERE id = 1').fetchone()
        finally:
            conn.close()
        return dict(row) if row else None
    except Exception:
        return None


def compute_availability(hours=HISTORY_HOURS):
    """Integrate sample dwell-time to get uptime/downtime over the window.

    'up' = OPERATIONAL (data-plane reachable). Each sample owns the interval until
    the next sample (capped so a collector outage gap doesn't count as either)."""
    result = {
        'window_hours': hours,
        'uptime_seconds': 0,
        'downtime_seconds': 0,
        'measured_seconds': 0,
        'uptime_pct': None,
        'sample_count': 0,
    }
    try:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp()
        conn = db_connect()
        try:
            rows = conn.execute(
                'SELECT epoch, derived_state FROM samples WHERE epoch >= ? ORDER BY epoch',
                (cutoff,)).fetchall()
        finally:
            conn.close()
    except Exception:
        return result

    if not rows:
        return result

    # Cap per-sample interval so gaps (collector restart) aren't miscounted.
    # Collector probes every ~1.5s; allow some slack.
    MAX_GAP = 10.0
    up = down = 0.0
    for i, row in enumerate(rows):
        if i < len(rows) - 1:
            dt = rows[i + 1]['epoch'] - row['epoch']
        else:
            # last sample extends to now, capped
            dt = datetime.now(timezone.utc).timestamp() - row['epoch']
        dt = max(0.0, min(dt, MAX_GAP))
        if row['derived_state'] == OPERATIONAL:
            up += dt
        else:
            down += dt

    measured = up + down
    result.update({
        'uptime_seconds': round(up, 1),
        'downtime_seconds': round(down, 1),
        'measured_seconds': round(measured, 1),
        'uptime_pct': round(up / measured * 100, 3) if measured > 0 else None,
        'sample_count': len(rows),
    })
    return result


# --- control-plane detail (ipsec statusall) ---

def build_status_parsed():
    """Rich control-plane detail from ipsec statusall, merged with the collector's
    authoritative derived_state / reachability."""
    ok, stdout, stderr = run_command('ipsec statusall')
    if not ok:
        parsed = {'success': False, 'error': stderr, 'timestamp': now_iso()}
    else:
        text = sanitize_display(stdout or '')
        parsed = {
            'success': True,
            'connection_name': None, 'local_ip': None, 'peer_ip': None,
            'ike_state': None, 'child_state': None,
            'sa_up': 0, 'sa_connecting': 0,
            'established_at': None, 'uptime_seconds': None,
            'bytes_in': None, 'bytes_out': None,
            'raw': text, 'timestamp': now_iso(),
        }
        m = re.search(r'^([\w\-]+):\s+(\d+\.\d+\.\d+\.\d+)\.\.\.(\d+\.\d+\.\d+\.\d+)',
                      text, re.MULTILINE)
        if m:
            parsed['connection_name'] = m.group(1)
            parsed['local_ip'] = m.group(2)
            parsed['peer_ip'] = m.group(3)
        m = re.search(r'Security Associations \((\d+) up,\s*(\d+) connecting\)', text)
        if m:
            parsed['sa_up'] = int(m.group(1))
            parsed['sa_connecting'] = int(m.group(2))
        m = re.search(r'^[\w\-]+\[\d+\]:\s+(\w+)', text, re.MULTILINE)
        if m:
            parsed['ike_state'] = m.group(1)
        m = re.search(r'ESTABLISHED\s+(\d+)\s+(second|minute|hour|day)s?\s+ago', text)
        if m:
            n = int(m.group(1))
            mult = {'second': 1, 'minute': 60, 'hour': 3600, 'day': 86400}[m.group(2)]
            parsed['uptime_seconds'] = n * mult
            parsed['established_at'] = (datetime.now() - timedelta(seconds=n * mult)).isoformat()
        m = re.search(r'^[\w\-]+\{\d+\}:\s+(\w+)', text, re.MULTILINE)
        if m:
            parsed['child_state'] = m.group(1)
        m = re.search(r'(\d+)\s+bytes_i.*?(\d+)\s+bytes_o', text)
        if m:
            parsed['bytes_in'] = int(m.group(1))
            parsed['bytes_out'] = int(m.group(2))

    # Merge collector truth — this is the single source of truth for up/down.
    cur = read_current()
    if cur:
        parsed['derived_state'] = cur['derived_state']
        parsed['reachable'] = bool(cur['reachable'])
        parsed['rtt_ms'] = round(cur['rtt_ms'], 2) if cur['rtt_ms'] is not None else None
        parsed['collector_ts'] = cur['ts']
    else:
        # Collector unavailable: fall back to control-plane, flag it.
        parsed['derived_state'] = None
        parsed['reachable'] = None
        parsed['rtt_ms'] = None
        parsed['collector_ts'] = None
        parsed['collector_available'] = False

    parsed['availability_24h'] = compute_availability()
    return parsed


# --- timeline from collector samples (run-length compressed) ---

def build_history():
    """24h timeline from collector samples, compressed to state-change segments.

    Returns the same envelope the frontend expects (executions[]), but each entry
    is a derived_state run rather than a 20-min monitor poll."""
    try:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=HISTORY_HOURS)).timestamp()
        conn = db_connect()
        try:
            rows = conn.execute(
                'SELECT epoch, ts, reachable, rtt_ms, sa_up, sa_connecting, derived_state '
                'FROM samples WHERE epoch >= ? ORDER BY epoch', (cutoff,)).fetchall()
        finally:
            conn.close()
    except Exception as e:
        return {'error': f'collector db unavailable: {e}'}, 503

    segments = []
    cur = None
    for r in rows:
        st = r['derived_state']
        if cur is None or st != cur['derived_state']:
            if cur:
                segments.append(cur)
            cur = {
                'timestamp': r['ts'],
                'epoch_start': r['epoch'],
                'derived_state': st,
                'reachable': bool(r['reachable']),
                'sa_up': r['sa_up'],
                'sa_connecting': r['sa_connecting'],
                'rtt_samples': [],
                'sample_count': 0,
            }
        if r['rtt_ms'] is not None:
            cur['rtt_samples'].append(r['rtt_ms'])
        cur['sample_count'] += 1
        cur['_last_epoch'] = r['epoch']
    if cur:
        segments.append(cur)

    now_epoch = datetime.now(timezone.utc).timestamp()
    executions = []
    for i, s in enumerate(segments):
        end = segments[i + 1]['epoch_start'] if i + 1 < len(segments) else now_epoch
        duration = max(0.0, end - s['epoch_start'])
        rtts = s['rtt_samples']
        executions.append({
            'timestamp': s['timestamp'],
            'derived_state': s['derived_state'],
            'reachable': s['reachable'],
            'ike_state': 'ESTABLISHED' if s['sa_up'] else (
                'CONNECTING' if s['sa_connecting'] else 'DOWN'),
            'child_state': 'INSTALLED' if s['derived_state'] == OPERATIONAL else 'NONE',
            'duration_seconds': round(duration, 1),
            'avg_rtt_ms': round(sum(rtts) / len(rtts), 2) if rtts else None,
            'sample_count': s['sample_count'],
            'traffic': None,
            'problems': [] if s['derived_state'] == OPERATIONAL
                        else [_state_label(s['derived_state'])],
        })

    payload = {
        'success': True,
        'total_executions': len(executions),
        'time_range': f'{HISTORY_HOURS} hours',
        'source': 'collector',
        'availability_24h': compute_availability(),
        'executions': executions,
    }
    return payload, 200


def _state_label(state):
    return {
        'PEER_UNREACHABLE': 'Tunnel established but peer unreachable',
        'CONNECTING': 'Tunnel renegotiating',
        'DOWN': 'Tunnel down',
    }.get(state, state or 'unknown')


# --- remediation helpers (monitor — unchanged behavior) ---

def read_latest_script_block():
    if not os.path.exists(LOG_FILE):
        return None, None, False
    with open(LOG_FILE) as f:
        content = f.read()
    parts = content.split(START_MARKER)
    if len(parts) < 2:
        return None, None, False
    latest = parts[-1]
    output = sanitize_display(START_MARKER + latest.rstrip())
    m = re.search(r'EXEC_ID:\s*([0-9\-]+)', latest)
    exec_id = m.group(1) if m else None
    running = DONE_MARKER not in latest
    return output, exec_id, running


# --- endpoints ---

@app.get('/healthcheck')
async def healthcheck():
    return {'status': 'healthy', 'api_version': '2.0', 'timestamp': now_iso()}


@app.get('/status')
async def get_ipsec_status():
    ok, stdout, stderr = run_command('ipsec statusall')
    return {
        'success': ok,
        'output': sanitize_display(stdout),
        'error': stderr if not ok else None,
        'timestamp': now_iso(),
    }


@app.get('/status/parsed')
async def get_ipsec_status_parsed():
    parsed = await asyncio.to_thread(build_status_parsed)
    if not parsed.get('success'):
        return json_pretty(parsed, 500)
    return json_pretty(parsed)


@app.get('/availability')
async def get_availability(hours: int = Query(HISTORY_HOURS, ge=1, le=168)):
    return await asyncio.to_thread(compute_availability, hours)


@app.get('/ping')
async def check_tunnel_connectivity():
    cfg = get_health_check_config()
    host, port = cfg['host'], cfg['port']
    if not host:
        return json_pretty({'error': 'health_check_host not found in config'}, 400)
    reachable, rt = await asyncio.to_thread(check_tcp_port, host, port, 5)
    return {
        'success': reachable,
        'reachable': reachable,
        'target': f'{host}:{port}',
        'response_time_ms': round(rt, 2) if rt else None,
        'method': 'TCP connection',
        'timestamp': now_iso(),
    }


@app.get('/history')
async def get_history():
    payload, code = await asyncio.to_thread(build_history)
    return json_pretty(payload, code)


@app.get('/config')
async def get_config():
    data = {}
    if os.path.exists(IPSEC_CONF):
        try:
            with open(IPSEC_CONF) as f:
                data['ipsec_conf'] = f.read()
        except Exception as e:
            data['ipsec_conf_error'] = str(e)
    else:
        data['ipsec_conf_error'] = 'File not found'

    if os.path.exists(IPSEC_SECRETS):
        try:
            with open(IPSEC_SECRETS) as f:
                content = f.read()
            data['ipsec_secrets'] = re.sub(
                r'(PSK\s+["\']?)([^"\']+)(["\']?)', r'\1***REDACTED***\3', content)
        except Exception as e:
            data['ipsec_secrets_error'] = str(e)
    else:
        data['ipsec_secrets_error'] = 'File not found'
    return json_pretty(data)


@app.get('/config/remediation')
async def get_remediation_config():
    try:
        with open(CONFIG_FILE) as f:
            config = yaml.safe_load(f)
        actions = (config.get('remediation', {}) or {}).get('actions', []) or []
        steps = [{
            'step': i + 1,
            'name': a.get('name'),
            'command': sanitize_display(a.get('command')),
            'wait_after': a.get('wait_after'),
        } for i, a in enumerate(actions)]
        return {'success': True, 'total_steps': len(steps), 'actions': steps}
    except Exception as e:
        return json_pretty({'success': False, 'error': str(e)}, 500)


@app.get('/logs/timer')
async def get_timer_logs(lines: int = 50):
    ok, stdout, stderr = run_command(
        f'journalctl -u tunnel-monitor.timer -n {int(lines)} --no-pager')
    return {'success': ok, 'logs': stdout.split('\n') if ok else [],
            'error': stderr if not ok else None}


@app.get('/logs/service')
async def get_service_logs(lines: int = 50):
    ok, stdout, stderr = run_command(
        f'journalctl -u tunnel-monitor.service -n {int(lines)} --no-pager')
    return {'success': ok, 'logs': stdout.split('\n') if ok else [],
            'error': stderr if not ok else None}


@app.get('/logs/script')
async def get_script_logs():
    if not os.path.exists(LOG_FILE):
        return json_pretty({'error': 'Log file not found'}, 404)
    try:
        with open(LOG_FILE) as f:
            content = f.read()
        executions = content.split(START_MARKER)
        if len(executions) > 1:
            latest = executions[-1]
            return {'success': True,
                    'output': sanitize_display(START_MARKER + '\n' + latest.strip()),
                    'line_count': len(latest.split('\n'))}
        return json_pretty({'error': 'No executions found'}, 404)
    except Exception as e:
        return json_pretty({'error': str(e)}, 500)


@app.post('/remediate/start')
async def remediate_start():
    _, prev_exec_id, prev_running = read_latest_script_block()
    locked = os.path.exists(MONITOR_LOCK)
    if locked or prev_running:
        return {'success': True, 'already_running': True,
                'track_exec_id': prev_exec_id if prev_running else None,
                'prev_exec_id': prev_exec_id, 'started_at': now_iso()}
    try:
        subprocess.Popen([MONITOR_PYTHON, MONITOR_SCRIPT],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except Exception as e:
        return json_pretty({'success': False, 'error': str(e)}, 500)
    return {'success': True, 'already_running': False, 'track_exec_id': None,
            'prev_exec_id': prev_exec_id, 'started_at': now_iso()}


@app.get('/remediate/status')
async def remediate_status():
    output, exec_id, running = read_latest_script_block()
    return {'success': True, 'exec_id': exec_id, 'running': running,
            'output': output, 'timestamp': now_iso()}


@app.post('/remediate')
async def force_remediation():
    ok, stdout, stderr = run_command(MONITOR_SCRIPT)
    return {'success': ok, 'message': 'Remediation triggered',
            'output': sanitize_display(stdout),
            'error': stderr if not ok else None, 'timestamp': now_iso()}


# --- SSE: push on state-change (sub-2s) + periodic refresh ---

def _sse(event, payload):
    return f'event: {event}\ndata: {json.dumps(payload)}\n\n'

POLL_SECONDS = 0.5


@app.get('/stream')
async def stream(request: Request, interval: int = Query(10, ge=2, le=300)):
    """Event-driven SSE. Polls the collector's current row every 0.5s and pushes a
    status+history frame whenever derived_state changes; otherwise refreshes every
    `interval` seconds. Healthcheck doubles as keepalive."""

    async def gen():
        yield 'retry: 5000\n\n'
        last_state = object()  # sentinel, force first push
        last_refresh = 0.0
        loop = asyncio.get_event_loop()
        while True:
            if await request.is_disconnected():
                break
            try:
                cur = await asyncio.to_thread(read_current)
                state = cur['derived_state'] if cur else None
                now = loop.time()
                state_changed = state != last_state
                refresh_due = (now - last_refresh) >= interval

                if state_changed or refresh_due:
                    yield _sse('healthcheck', {
                        'status': 'healthy', 'api_version': '2.0', 'timestamp': now_iso()})
                    yield _sse('status', await asyncio.to_thread(build_status_parsed))
                    hist, _ = await asyncio.to_thread(build_history)
                    yield _sse('history', hist)
                    last_state = state
                    last_refresh = now
            except asyncio.CancelledError:
                break
            except Exception as e:
                yield _sse('error', {'error': str(e)})
            await asyncio.sleep(POLL_SECONDS)

    headers = {
        'Cache-Control': 'no-cache',
        'X-Accel-Buffering': 'no',
        'Connection': 'keep-alive',
    }
    return StreamingResponse(gen(), media_type='text/event-stream', headers=headers)
