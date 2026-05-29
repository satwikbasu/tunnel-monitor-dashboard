#!/usr/bin/env python3
"""
Tunnel liveness collector.

Authoritative reachability truth for the dashboard. Every PROBE_INTERVAL seconds
it TCP-probes the health host through the tunnel (data-plane); on a slower cadence
it parses `ipsec statusall` for control-plane SA state. It combines the two into a
single derived_state so the Header, Status panel and timeline can never disagree:

    reachable                      -> OPERATIONAL
    !reachable && sa_up            -> PEER_UNREACHABLE  (passive-DPD blackhole:
                                      SA still ESTABLISHED but peer is dead)
    connecting (and !reachable)    -> CONNECTING
    !reachable && !sa_up           -> DOWN

State + fine-grained history are written to SQLite (WAL). This daemon is read-only
w.r.t. IPsec; it never remediates. tunnel-monitor owns remediation.
"""

import asyncio
import os
import re
import sqlite3
import subprocess
import time
from datetime import datetime, timezone

import yaml

CONFIG_FILE = '/etc/tunnel-monitor/config.yaml'
DB_DIR = '/var/lib/tunnel-collector'
DB_PATH = os.path.join(DB_DIR, 'liveness.db')

PROBE_INTERVAL = 1.5          # seconds, data-plane TCP probe
PROBE_TIMEOUT = 4.0           # seconds, per-probe connect timeout
STATUS_INTERVAL = 5.0         # seconds, control-plane ipsec statusall parse
PRUNE_INTERVAL = 600.0        # seconds, retention sweep cadence
RETENTION_HOURS = 48          # keep this many hours of samples

# derived_state values
OPERATIONAL = 'OPERATIONAL'
PEER_UNREACHABLE = 'PEER_UNREACHABLE'
CONNECTING = 'CONNECTING'
DOWN = 'DOWN'


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_health_target():
    try:
        with open(CONFIG_FILE) as f:
            tunnel = (yaml.safe_load(f) or {}).get('tunnel', {})
        return tunnel.get('health_check_host'), int(tunnel.get('health_check_port', 443))
    except Exception:
        return None, 443


# --- control-plane parse (mirrors tunnel-api.build_status_parsed, minimal subset) ---

def parse_statusall():
    """Return dict with sa_up, sa_connecting, ike_state, established (bool).

    success=False if the ipsec CLI itself failed (don't treat as DOWN)."""
    try:
        proc = subprocess.run(['ipsec', 'statusall'], capture_output=True,
                              text=True, timeout=10)
    except Exception as e:
        return {'success': False, 'error': str(e)}
    if proc.returncode != 0:
        return {'success': False, 'error': proc.stderr.strip()}

    text = proc.stdout or ''
    out = {'success': True, 'sa_up': 0, 'sa_connecting': 0, 'ike_state': None}

    m = re.search(r'Security Associations \((\d+) up,\s*(\d+) connecting\)', text)
    if m:
        out['sa_up'] = int(m.group(1))
        out['sa_connecting'] = int(m.group(2))
    m = re.search(r'^[\w\-]+\[\d+\]:\s+(\w+)', text, re.MULTILINE)
    if m:
        out['ike_state'] = m.group(1)
    return out


def derive_state(reachable, ctrl):
    """Single source of truth. Data-plane reachability wins."""
    if reachable:
        return OPERATIONAL
    sa_up = ctrl.get('sa_up', 0) if ctrl.get('success') else 0
    sa_connecting = ctrl.get('sa_connecting', 0) if ctrl.get('success') else 0
    if sa_up > 0:
        return PEER_UNREACHABLE
    if sa_connecting > 0:
        return CONNECTING
    return DOWN


# --- SQLite (WAL) ---

def init_db():
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA synchronous=NORMAL')
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS current (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            ts TEXT NOT NULL,
            reachable INTEGER NOT NULL,
            rtt_ms REAL,
            sa_up INTEGER,
            sa_connecting INTEGER,
            ike_state TEXT,
            ctrl_ok INTEGER,
            derived_state TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS samples (
            ts TEXT NOT NULL,
            epoch REAL NOT NULL,
            reachable INTEGER NOT NULL,
            rtt_ms REAL,
            sa_up INTEGER,
            sa_connecting INTEGER,
            derived_state TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_samples_epoch ON samples(epoch);
    ''')
    conn.commit()
    return conn


def write_state(conn, snap):
    conn.execute(
        '''INSERT INTO current (id, ts, reachable, rtt_ms, sa_up, sa_connecting,
               ike_state, ctrl_ok, derived_state)
           VALUES (1, :ts, :reachable, :rtt_ms, :sa_up, :sa_connecting,
               :ike_state, :ctrl_ok, :derived_state)
           ON CONFLICT(id) DO UPDATE SET
               ts=excluded.ts, reachable=excluded.reachable, rtt_ms=excluded.rtt_ms,
               sa_up=excluded.sa_up, sa_connecting=excluded.sa_connecting,
               ike_state=excluded.ike_state, ctrl_ok=excluded.ctrl_ok,
               derived_state=excluded.derived_state''', snap)
    conn.execute(
        '''INSERT INTO samples (ts, epoch, reachable, rtt_ms, sa_up, sa_connecting, derived_state)
           VALUES (:ts, :epoch, :reachable, :rtt_ms, :sa_up, :sa_connecting, :derived_state)''',
        snap)
    conn.commit()


def prune(conn):
    cutoff = time.time() - RETENTION_HOURS * 3600
    conn.execute('DELETE FROM samples WHERE epoch < ?', (cutoff,))
    conn.commit()


# --- probes ---

async def tcp_probe(host, port):
    """Return (reachable: bool, rtt_ms: float|None)."""
    if not host:
        return False, None
    start = time.monotonic()
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=PROBE_TIMEOUT)
        rtt = (time.monotonic() - start) * 1000.0
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True, rtt
    except Exception:
        return False, None


async def main():
    host, port = load_health_target()
    conn = init_db()
    print(f'[collector] start: probing {host}:{port} every {PROBE_INTERVAL}s '
          f'-> {DB_PATH}', flush=True)

    ctrl = {'success': False}
    last_status = 0.0
    last_prune = 0.0
    last_derived = None

    while True:
        loop_start = time.monotonic()

        if loop_start - last_status >= STATUS_INTERVAL:
            ctrl = await asyncio.to_thread(parse_statusall)
            last_status = loop_start

        reachable, rtt = await tcp_probe(host, port)
        derived = derive_state(reachable, ctrl)

        snap = {
            'ts': now_iso(),
            'epoch': time.time(),
            'reachable': 1 if reachable else 0,
            'rtt_ms': rtt,
            'sa_up': ctrl.get('sa_up', 0) if ctrl.get('success') else None,
            'sa_connecting': ctrl.get('sa_connecting', 0) if ctrl.get('success') else None,
            'ike_state': ctrl.get('ike_state'),
            'ctrl_ok': 1 if ctrl.get('success') else 0,
            'derived_state': derived,
        }
        try:
            write_state(conn, snap)
        except Exception as e:
            print(f'[collector] db write error: {e}', flush=True)

        if derived != last_derived:
            print(f'[collector] state -> {derived} '
                  f'(reachable={reachable} rtt={rtt} sa_up={snap["sa_up"]})', flush=True)
            last_derived = derived

        if loop_start - last_prune >= PRUNE_INTERVAL:
            try:
                prune(conn)
            except Exception as e:
                print(f'[collector] prune error: {e}', flush=True)
            last_prune = loop_start

        elapsed = time.monotonic() - loop_start
        await asyncio.sleep(max(0.0, PROBE_INTERVAL - elapsed))


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
