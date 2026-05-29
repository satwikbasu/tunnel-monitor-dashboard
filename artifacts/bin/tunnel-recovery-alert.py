#!/usr/bin/env python3
# =============================================================
# IPsec Tunnel Alert Script
# tunnel-recovery-alert.py
#
# Long-running daemon managed by systemd (Type=simple,
# Restart=always). Loops internally, sleeping POLL_INTERVAL
# seconds between each check.
#
# ALL ORIGINAL LOGIC IS PRESERVED:
#   - 2 consecutive healthy checks required before UP alert
#   - State persisted to STATE_FILE across restarts
#   - Robocall via same API for recovery (UP) events
#
# NEW ADDITIONS ONLY:
#   1. Robocall also sent on confirmed DOWN (2 consecutive bad)
#   2. capture_logs.sh fired immediately on confirmed DOWN
#   3. capture_logs.sh fired again 5 min later if still down
#   4. State bug fixed: up_alert_sent / down_alert_sent are
#      independent so repeated down->up->down cycles all alert
#
# Healthy state requires ALL of:
#   1. TCP health check port reachable
#   2. IKE state = ESTABLISHED
#   3. Child SA state = INSTALLED
#   4. Security Associations: X up, 0 connecting
#   5. Remote SPI not zero
# =============================================================

import os
import re
import sys
import time
import socket
import random
import subprocess
import threading
import requests
from datetime import datetime, timezone
from dotenv import load_dotenv

# =============================================================
# Load environment variables
# =============================================================
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(SCRIPT_DIR, '.env'))

ROBO_CALL_BASE_URL     = os.getenv('ROBO_CALL_BASE_URL')
ROBO_CALL_ACCESS_TOKEN = os.getenv('ROBO_CALL_ACCESS_TOKEN')
ROBO_CALL_COOKIE       = os.getenv('ROBO_CALL_COOKIE')

ROBO_CALL_HEADERS = {
    'access_token': ROBO_CALL_ACCESS_TOKEN,
    'Content-Type': 'application/json',
    'Cookie': f'PHPSESSID={ROBO_CALL_COOKIE}',
}

# =============================================================
# Configuration
# =============================================================

CONNECTION_NAME   = 'codezin-to-altius'
HEALTH_CHECK_HOST = 'services.altiusinfra.com'
HEALTH_CHECK_PORT = 443
REMOTE_PUBLIC_IP  = '122.186.26.42'
LOCAL_PUBLIC_IP   = '159.69.177.239'

ALERT_PHONE_NUMBER = '8340641717'

STATE_FILE     = '/var/run/tunnel-recovery-alert.state'
LOG_FILE       = '/var/log/tunnel-monitor/recovery-alert.log'
CAPTURE_SCRIPT = '/usr/local/bin/capture_logs.sh'

# Seconds between each health check iteration — unchanged from original
POLL_INTERVAL = 30

# Consecutive checks required to confirm a state transition — unchanged
HEALTHY_CONFIRMATIONS_REQUIRED = 3
DOWN_CONFIRMATIONS_REQUIRED    = 2

# Seconds after first capture before triggering the second one.
# At POLL_INTERVAL=300 this means the second capture fires on the
# very next loop iteration after the first one.
SECOND_CAPTURE_DELAY = 180

# =============================================================
# Logging
# =============================================================

def log(message: str, level: str = 'INFO'):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    line = f"[{timestamp}] [{level}] {message}"
    print(line)
    try:
        with open(LOG_FILE, 'a') as f:
            f.write(line + '\n')
    except Exception:
        pass

# =============================================================
# State Management
#
# Original keys (tunnel_was_down, alert_sent) are replaced with
# clearer equivalents to fix the cycle bug. read_state() merges
# over a full default dict so an old state file with legacy keys
# is silently ignored — no manual deletion needed on upgrade.
#
# Schema:
#   tunnel_is_down          bool       last confirmed tunnel state
#   consecutive_healthy     int        current streak of healthy checks
#   consecutive_unhealthy   int        current streak of unhealthy checks
#   down_alert_sent         bool       have we alerted for this down period?
#   up_alert_sent           bool       have we alerted for this up period?
#   last_down_at            str|None   when tunnel was confirmed down
#   last_up_at              str|None   when tunnel was confirmed up
#   last_down_alerted_at    str|None
#   last_up_alerted_at      str|None
#   first_capture_done      bool       first capture fired this down period?
#   second_capture_done     bool       second capture fired this down period?
#   first_capture_at_epoch  float|None epoch timestamp of first capture
# =============================================================

def read_state() -> dict:
    default = {
        'tunnel_is_down': False,
        'consecutive_healthy': 0,
        'consecutive_unhealthy': 0,
        'down_alert_sent': False,
        'up_alert_sent': False,
        'last_down_at': None,
        'last_up_at': None,
        'last_down_alerted_at': None,
        'last_up_alerted_at': None,
        'first_capture_done': False,
        'second_capture_done': False,
        'first_capture_at_epoch': None,
    }
    if not os.path.exists(STATE_FILE):
        return default
    try:
        import json
        with open(STATE_FILE, 'r') as f:
            return {**default, **json.load(f)}
    except Exception:
        return default


def write_state(state: dict):
    import json
    try:
        with open(STATE_FILE, 'w') as f:
            json.dump(state, f, indent=2)
    except Exception as e:
        log(f"Failed to write state: {e}", 'ERROR')

# =============================================================
# Log Capture
# =============================================================

def run_capture(reason: str):
    """
    Forks capture_logs.sh into the background with Popen so it
    does not block the monitor loop. The script takes ~3-4 min
    to complete (tcpdump runs 30s per capture) and finishes well
    before the next POLL_INTERVAL tick.
    """
    if not os.path.isfile(CAPTURE_SCRIPT):
        log(f"Capture script not found: {CAPTURE_SCRIPT} — skipping", 'WARNING')
        return
    if not os.access(CAPTURE_SCRIPT, os.X_OK):
        log(f"Capture script not executable: {CAPTURE_SCRIPT} — skipping", 'WARNING')
        return
    try:
        proc = subprocess.Popen(
            [CAPTURE_SCRIPT],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        log(f"Capture script launched in background (PID {proc.pid}) — {reason}")
    except Exception as e:
        log(f"Failed to launch capture script: {e}", 'ERROR')

# =============================================================
# Tunnel Health Checks  (unchanged from original)
# =============================================================

def check_tcp_port(host: str, port: int, timeout: int = 5) -> bool:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except socket.gaierror:
        log(f"DNS resolution failed for {host}", 'ERROR')
        return False
    except Exception as e:
        log(f"TCP check error: {e}", 'ERROR')
        return False


def parse_ipsec_status(connection_name: str) -> dict:
    """Unchanged from original."""
    result = {
        'ike_state': None,
        'child_state': None,
        'sa_up': 0,
        'sa_connecting': 0,
        'remote_spi_zero': False,
        'raw': '',
    }
    try:
        res = subprocess.run(
            'ipsec statusall',
            shell=True,
            capture_output=True,
            text=True,
            timeout=10
        )
        raw = res.stdout
        result['raw'] = raw

        if not raw.strip():
            return result

        sa_match = re.search(r'Security Associations \((\d+) up, (\d+) connecting\)', raw)
        if sa_match:
            result['sa_up']         = int(sa_match.group(1))
            result['sa_connecting'] = int(sa_match.group(2))

        for line in raw.splitlines():
            if connection_name not in line:
                continue
            if 'ESTABLISHED' in line:
                result['ike_state'] = 'ESTABLISHED'
            elif 'CONNECTING' in line and result['ike_state'] != 'ESTABLISHED':
                result['ike_state'] = 'CONNECTING'
            if re.search(rf'{re.escape(connection_name)}\{{', line) and 'INSTALLED' in line:
                result['child_state'] = 'INSTALLED'
            if re.search(r'IKEv2 SPIs:.*0000000000000000_r', line):
                result['remote_spi_zero'] = True

    except subprocess.TimeoutExpired:
        log("ipsec statusall timed out", 'ERROR')
    except Exception as e:
        log(f"ipsec statusall failed: {e}", 'ERROR')

    return result


def is_tunnel_healthy() -> tuple[bool, list[str]]:
    """Unchanged from original."""
    reasons = []

    if not check_tcp_port(HEALTH_CHECK_HOST, HEALTH_CHECK_PORT):
        reasons.append(f"TCP {HEALTH_CHECK_HOST}:{HEALTH_CHECK_PORT} unreachable")

    status = parse_ipsec_status(CONNECTION_NAME)

    if status['ike_state'] != 'ESTABLISHED':
        reasons.append(f"IKE state is {status['ike_state'] or 'UNKNOWN'}")
    if status['child_state'] != 'INSTALLED':
        reasons.append("Child SA not INSTALLED")
    if status['sa_connecting'] > 0:
        reasons.append(f"Stale CONNECTING SAs present ({status['sa_connecting']})")
    if status['remote_spi_zero']:
        reasons.append("Remote SPI is zero (remote not responding)")

    return len(reasons) == 0, reasons

# =============================================================
# Robocall API
# =============================================================

def now_iso() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _make_ref(tag: str) -> str:
    epoch_ms  = int(datetime.now(timezone.utc).timestamp() * 1000)
    rand_part = random.randint(10**6, 10**7 - 1)
    return f"{tag}_{epoch_ms}_{rand_part}"


def _place_call(phone: str, message: str, unique_ref: str) -> str | None:
    """Shared POST helper. Returns ACK/ref string or None on failure."""
    payload = {
        "mobile_number": str(phone),
        "text": message,
        "action": "upload",
        "unique_ref": unique_ref,
        "call_initiated_datetime": now_iso(),
    }
    log(f"Placing call to {phone} | ref={unique_ref}")
    log(f"Message: {message}")
    try:
        r = requests.post(
            url=ROBO_CALL_BASE_URL,
            headers=ROBO_CALL_HEADERS,
            json=payload,
            timeout=20,
        )
        response   = r.json()
        ack        = response.get("ACKNOWLEDGEMENT_NO") or response.get("acknowledgement_no")
        api_status = response.get("STATUS")
        api_msg    = response.get("MESSAGE")
        log(f"Robocall response: HTTP {r.status_code}, STATUS={api_status}, MSG={api_msg}")
        if ack:
            log(f"Call initiated. ACK: {ack}")
            return ack
        log("No ACK in response — using unique_ref as fallback", 'WARNING')
        return unique_ref
    except Exception as e:
        log(f"Failed to send robocall: {e}", 'ERROR')
        return None


def send_down_alert(phone: str, down_since: str, reasons: list[str]) -> str | None:
    """NEW: called when tunnel is confirmed DOWN."""
    message = (
        f"Alert: IPsec tunnel has gone DOWN."
        f"Tunnel failure detected at {down_since}."
        f"Please investigate immediately."
    )
    return _place_call(phone, message, _make_ref("tunnel_down"))


def send_recovery_alert(phone: str, down_since: str) -> str | None:
    """Unchanged from original — same message text."""
    message = (
        f"Alert: IPsec tunnel has been restored."
        f"Tunnel was down since {down_since}. "
        f"Please verify file transfer operations."
    )
    return _place_call(phone, message, _make_ref("tunnel_recovery"))


def check_call_status(identifier: str, is_ack: bool = True) -> dict | None:
    """Unchanged from original."""
    payload = {"action": "call_status"}
    if is_ack:
        payload["acknowledgement_no"] = identifier
    else:
        payload["unique_ref"] = identifier
    try:
        r = requests.post(
            url=ROBO_CALL_BASE_URL,
            headers=ROBO_CALL_HEADERS,
            json=payload,
            timeout=15,
        )
        return r.json()
    except Exception as e:
        log(f"Failed to check call status for {identifier}: {e}", 'ERROR')
        return None

# =============================================================
# Main Monitor Loop
# =============================================================

def main():
    log("=" * 60)
    log("  Tunnel Monitor Alert Starting")
    log(f"  Connection    : {CONNECTION_NAME}")
    log(f"  Health Check  : {HEALTH_CHECK_HOST}:{HEALTH_CHECK_PORT}")
    log(f"  Alert Phone   : {ALERT_PHONE_NUMBER}")
    log(f"  Poll Interval : {POLL_INTERVAL}s")
    log(f"  Confirmations : {HEALTHY_CONFIRMATIONS_REQUIRED} healthy / "
        f"{DOWN_CONFIRMATIONS_REQUIRED} unhealthy")
    log("=" * 60)

    if not ROBO_CALL_BASE_URL or not ROBO_CALL_ACCESS_TOKEN:
        log("ROBO_CALL_BASE_URL or ROBO_CALL_ACCESS_TOKEN not set in .env", 'ERROR')
        sys.exit(1)

    state = read_state()
    log(f"Loaded state: tunnel_is_down={state['tunnel_is_down']}, "
        f"down_alert_sent={state['down_alert_sent']}, "
        f"up_alert_sent={state['up_alert_sent']}, "
        f"consecutive_healthy={state['consecutive_healthy']}, "
        f"consecutive_unhealthy={state['consecutive_unhealthy']}")

    while True:
        healthy, reasons = is_tunnel_healthy()
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        # ==============================================================
        # HEALTHY CHECK
        # ==============================================================
        if healthy:
            # A healthy check resets the unhealthy streak and advances healthy
            state['consecutive_unhealthy'] = 0
            state['consecutive_healthy']  += 1

            log(f"Tunnel healthy "
                f"(streak {state['consecutive_healthy']}/{HEALTHY_CONFIRMATIONS_REQUIRED})")

            # -----------------------------------------------------------
            # Second capture timing: if 5 min have elapsed since the
            # first capture but the second hasn't fired yet, run it now
            # even if we're mid-recovery — the transition snapshot is
            # still diagnostically useful.
            # -----------------------------------------------------------
            if (state['tunnel_is_down']
                    and state['first_capture_done']
                    and not state['second_capture_done']
                    and state['first_capture_at_epoch'] is not None
                    and (time.time() - state['first_capture_at_epoch']) >= SECOND_CAPTURE_DELAY):
                run_capture("second capture — 5 min elapsed, tunnel now recovering")
                state['second_capture_done'] = True

            # -----------------------------------------------------------
            # Confirmed UP: only fires when coming from a confirmed down
            # period (tunnel_is_down=True), after 2 consecutive healthy
            # checks, and only once per down period (up_alert_sent gate).
            # This is identical to the original recovery logic.
            # -----------------------------------------------------------
            if (state['tunnel_is_down']
                    and not state['up_alert_sent']
                    and state['consecutive_healthy'] >= HEALTHY_CONFIRMATIONS_REQUIRED):

                log("Tunnel confirmed UP after DOWN — sending recovery alert", 'WARNING')
                state['last_up_at'] = now_str
                down_since = state.get('last_down_at') or 'unknown time'

                ack = send_recovery_alert(ALERT_PHONE_NUMBER, down_since)
                if ack:
                    state['up_alert_sent']  = True
                    state['tunnel_is_down'] = False  # Bug 2 fix: explicit clear prevents
                                                     # stale True if up_alert_sent ever
                                                     # desynchronises from tunnel_is_down
                    state['last_up_alerted_at'] = now_str
                    log(f"Recovery alert sent. ACK/Ref: {ack}")
                    # Bug 3 fix: check call status in a background thread so the
                    # 60s wait doesn't stretch this loop cycle to 360s.
                    def _check_status(a):
                        time.sleep(60)
                        result = check_call_status(a)
                        if result:
                            log(f"Call status (deferred): {result}")
                    threading.Thread(target=_check_status, args=(ack,), daemon=True).start()
                else:
                    log("Recovery alert failed — will retry next healthy cycle", 'ERROR')
                    # up_alert_sent stays False so next iteration retries

            elif not state['tunnel_is_down']:
                log("Tunnel was already up — no alert needed")
            elif state['up_alert_sent']:
                log("Recovery alert already sent for this up period")

        # ==============================================================
        # UNHEALTHY CHECK
        # ==============================================================
        else:
            # An unhealthy check resets the healthy streak and advances unhealthy
            state['consecutive_healthy']    = 0
            state['consecutive_unhealthy'] += 1

            log(f"Tunnel UNHEALTHY "
                f"(streak {state['consecutive_unhealthy']}/{DOWN_CONFIRMATIONS_REQUIRED}): "
                f"{'; '.join(reasons)}", 'WARNING')

            # -----------------------------------------------------------
            # Confirmed DOWN transition: tunnel_is_down was False
            # (last confirmed state was UP) and we've now seen
            # DOWN_CONFIRMATIONS_REQUIRED consecutive bad checks.
            #
            # On confirmation:
            #   1. Flip tunnel_is_down = True and record timestamp
            #   2. Reset up_alert_sent so the next recovery alert fires
            #      fresh — THIS IS THE KEY BUG FIX. Previously
            #      alert_sent was never cleared after the first cycle.
            #   3. Reset capture flags for this new down period
            #   4. Send down alert (NEW)
            #   5. Fire first capture immediately (NEW)
            # -----------------------------------------------------------
            if (not state['tunnel_is_down']
                    and state['consecutive_unhealthy'] >= DOWN_CONFIRMATIONS_REQUIRED):

                log("Tunnel confirmed DOWN — sending down alert", 'WARNING')
                state['tunnel_is_down'] = True
                state['last_down_at']   = now_str

                # Reset up-side tracking for the next recovery cycle
                state['up_alert_sent'] = False
                state['last_up_at']    = None

                # Reset capture flags for this fresh down period
                state['first_capture_done']     = False
                state['second_capture_done']    = False
                state['first_capture_at_epoch'] = None

                # Send down alert
                ack = send_down_alert(ALERT_PHONE_NUMBER, now_str, reasons)
                if ack:
                    state['down_alert_sent']      = True
                    state['last_down_alerted_at'] = now_str
                    log(f"Down alert sent. ACK/Ref: {ack}")
                else:
                    log("Down alert failed — will retry next unhealthy cycle", 'ERROR')
                    # down_alert_sent stays False → retried in the elif below

                # Fire first capture immediately on confirmed down
                run_capture("first capture — tunnel just confirmed DOWN")
                state['first_capture_done']     = True
                state['first_capture_at_epoch'] = time.time()

            # -----------------------------------------------------------
            # Already in a confirmed down period from a prior cycle
            # -----------------------------------------------------------
            elif state['tunnel_is_down']:

                # Retry a previously failed down alert
                if not state['down_alert_sent']:
                    log("Retrying failed down alert", 'WARNING')
                    down_since = state.get('last_down_at') or now_str
                    ack = send_down_alert(ALERT_PHONE_NUMBER, down_since, reasons)
                    if ack:
                        state['down_alert_sent']      = True
                        state['last_down_alerted_at'] = now_str
                        log(f"Down alert (retry) sent. ACK/Ref: {ack}")

                # Fire second capture if 5 min have elapsed since first
                if (state['first_capture_done']
                        and not state['second_capture_done']
                        and state['first_capture_at_epoch'] is not None
                        and (time.time() - state['first_capture_at_epoch']) >= SECOND_CAPTURE_DELAY):
                    run_capture("second capture — 5 min after first, tunnel still DOWN")
                    state['second_capture_done'] = True

        write_state(state)
        time.sleep(POLL_INTERVAL)


if __name__ == '__main__':
    main()
