#!/usr/bin/env python3
"""
Simple IPsec Tunnel Monitor with Selective Auto-Remediation

Behavior:
- Load config from /etc/tunnel-monitor/config.yaml
- Validate required config tokens in /etc/ipsec.conf and /etc/ipsec.secrets
- Check TCP port connectivity to verify tunnel functionality
- Parse `ipsec statusall` and extract detailed statistics

Automatic remediation triggers when:
  1. strongSwan daemon is completely dead (ipsec status returns nothing)
  2. TCP health check port is unreachable (tunnel not passing traffic)

Other issues (stale traffic, parsing failures, etc.) are logged only.
Manual remediation available via API: curl -X POST http://localhost:8000/remediate
"""

import subprocess
import sys
import os
import time
import re
import socket
import atexit
import signal
from datetime import datetime

try:
    import yaml
except ImportError:
    print("ERROR: Install PyYAML: apt-get install python3-yaml")
    sys.exit(1)

CONFIG_FILE = '/etc/tunnel-monitor/config.yaml'
IPSEC_CONF = '/etc/ipsec.conf'
IPSEC_SECRETS = '/etc/ipsec.secrets'
LOCK_FILE = '/var/run/tunnel-monitor.lock'
LOG_FILE = '/var/log/tunnel-monitor/monitor.log'

# Signal handlers for proper lock cleanup
def signal_handler(signum, frame):
    cleanup_lock()
    sys.exit(0)

signal.signal(signal.SIGTERM, signal_handler)
signal.signal(signal.SIGINT, signal_handler)

def cleanup_lock():
    if os.path.exists(LOCK_FILE):
        os.remove(LOCK_FILE)

# -------------------------------------------------------------------
# Logging / helper
# -------------------------------------------------------------------
def log(message, level='INFO'):
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    line = f"{timestamp} [{level}] {message}"
    print(line)  # To journald/console
    
    # Also write to file
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(LOG_FILE, 'a') as f:
            f.write(line + '\n')
    except:
        pass  # Don't fail if log write fails

def run_command(cmd, timeout=30):
    """Run shell command, return (success_bool, stdout, stderr)"""
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.returncode == 0, res.stdout, res.stderr
    except Exception as e:
        return False, "", str(e)

def check_file_exists(path):
    if not os.path.exists(path):
        log(f"ERROR: Required file missing: {path}", 'ERROR')
        return False
    return True

def is_starter_running():
    """Check if strongSwan is operational by checking ipsec status output"""
    ok, out, err = run_command("ipsec status", timeout=5)
    
    # DEBUG: Log what we got
    log(f"DEBUG: is_starter_running check - ok={ok}, out_length={len(out)}, err={err[:100] if err else 'none'}", 'INFO')
    
    # If command succeeds and has any output, IPsec is running
    result = ok and out.strip() != ""
    log(f"DEBUG: is_starter_running result = {result}", 'INFO')
    return result

# -------------------------------------------------------------------
# Config loading
# -------------------------------------------------------------------
def load_config():
    if not check_file_exists(CONFIG_FILE):
        log(f"Config file not found: {CONFIG_FILE}", 'ERROR')
        sys.exit(1)
    try:
        with open(CONFIG_FILE, 'r') as fh:
            cfg = yaml.safe_load(fh)
            if not cfg:
                log("ERROR: config.yaml is empty or invalid", 'ERROR')
                sys.exit(1)
            return cfg
    except Exception as e:
        log(f"Error loading config: {e}", 'ERROR')
        sys.exit(1)

# -------------------------------------------------------------------
# Config validation against ipsec.conf / ipsec.secrets
# - Uses config['validation']['file_checks'] if present (same format used before)
# - Otherwise builds minimal checks based on tunnel config (connection name, remote_ip, left/local_ip)
# -------------------------------------------------------------------
def validate_configs_match(cfg):
    """
    Return True if all required tokens are found in the files.
    If validation fails, logs warnings and returns False.
    """
    checks = []

    # If user provided explicit checks in config.yaml (backwards-compatible)
    validation = cfg.get('validation', {})
    if validation.get('file_checks'):
        for check in validation['file_checks']:
            # expected format: {'file': '/etc/ipsec.conf', 'contains': ['left=1.2.3.4', 'right=...']}
            filepath = check.get('file')
            contains = check.get('contains', [])
            if filepath and contains:
                checks.append((filepath, contains))

    # If no explicit checks, synthesize minimal ones from tunnel config
    if not checks:
        t = cfg.get('tunnel', {})
        conn = t.get('connection_name')
        remote_ip = t.get('peer_ip') or t.get('remote_ip')
        local_ip = t.get('local_ip') or t.get('left') or t.get('local')  # permissive
        # check ipsec.conf for connection name, local and remote
        if conn:
            checks.append((IPSEC_CONF, [conn]))
        if local_ip:
            # check for left= or leftid= or local
            checks.append((IPSEC_CONF, [f'left={local_ip}', f'leftid={local_ip}']))
        if remote_ip:
            checks.append((IPSEC_CONF, [f'right={remote_ip}', f'remote: [{remote_ip}]', remote_ip]))
        # check ipsec.secrets for remote ip or psk marker
        if remote_ip:
            checks.append((IPSEC_SECRETS, [remote_ip]))
        # If config includes a psk field, try to match a token
        if 'psk' in t:
            checks.append((IPSEC_SECRETS, [str(t['psk'])]))

    all_ok = True
    for filepath, tokens in checks:
        if not check_file_exists(filepath):
            all_ok = False
            log(f"WARNING: Required file missing for validation: {filepath}", 'WARNING')
            continue

        try:
            with open(filepath, 'r') as fh:
                content = fh.read()
        except Exception as e:
            log(f"ERROR reading {filepath}: {e}", 'ERROR')
            all_ok = False
            continue

        found = False
        for token in tokens:
            if token is None:
                continue
            if str(token) in content:
                # At least one token found - this check passes
                found = True
                break
        
        if not found:
            log(f"WARNING: None of {tokens} found in {filepath}", 'WARNING')
            all_ok = False

    if not all_ok:
        log("Environment validation FAILED - please update /etc/ipsec.conf or /etc/ipsec.secrets to match config.yaml", 'WARNING')
    else:
        log("Environment validation PASSED")

    return all_ok

# -------------------------------------------------------------------
# Ping check
# -------------------------------------------------------------------
def check_tcp_port(host, port, timeout=5):
    """
    Check if TCP port is open on remote host.
    Returns True if connection succeeds, False otherwise.
    """
    
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except socket.gaierror:
        log(f"ERROR: DNS resolution failed for {host}", 'ERROR')
        return False
    except socket.timeout:
        log(f"ERROR: Connection timeout to {host}:{port}", 'ERROR')
        return False
    except Exception as e:
        log(f"ERROR: TCP check failed: {e}", 'ERROR')
        return False

# -------------------------------------------------------------------
# Comprehensive tunnel health check
# -------------------------------------------------------------------
def is_tunnel_healthy(config):
    """
    Check if tunnel is fully operational:
    1. TCP health check port is reachable
    2. IPsec status shows ESTABLISHED + INSTALLED
    Returns: (healthy: bool, reason: str)
    """
    tunnel = config.get('tunnel', {})
    connection_name = tunnel.get('connection_name')
    health_check_host = tunnel.get('health_check_host')
    health_check_port = tunnel.get('health_check_port', 443)
    
    # Check 1: TCP port connectivity
    port_ok = check_tcp_port(health_check_host, health_check_port)
    if not port_ok:
        return False, f"TCP port {health_check_host}:{health_check_port} unreachable"
    
    # Check 2: IPsec status
    stats, raw = parse_ipsec_status(connection_name)
    if stats is None:
        return False, "Cannot parse ipsec status"
    
    if stats.get('ike_state') != 'ESTABLISHED':
        return False, f"IKE state is {stats.get('ike_state')}"
    
    if stats.get('child_state') != 'INSTALLED':
        return False, "Child SA not installed"
    
    # Both checks passed
    return True, "Tunnel fully operational"

# -------------------------------------------------------------------
# Parse ipsec statusall for detailed stats
# Returns: stats dict and raw stdout for additional checks
# -------------------------------------------------------------------
def parse_ipsec_status(connection_name):
    ok, out, err = run_command('ipsec statusall')
    if not ok or not out.strip():
        log("ERROR: failed to run 'ipsec statusall'", 'ERROR')
        return None, ""

    lines = out.splitlines()

    # Initialize stats
    stats = {
        'connection_name': connection_name,
        'ike_state': None,
        'child_state': None,
        'sa_up': 0,
        'sa_connecting': 0,
        'bytes_in': None,
        'bytes_out': None,
        'last_packet_seconds': None,
        'child_reqid': None,
        'matched_lines': []
    }

    # Regexes
    sa_summary_re = re.compile(r'Security Associations \((\d+) up, (\d+) connecting\)')
    bytes_i_re = re.compile(r'(\d+)\s+bytes_i')
    bytes_o_re = re.compile(r'(\d+)\s+bytes_o')
    # pattern like "(2 pkts, 947s ago)"
    age_re = re.compile(r'\((\d+)\s+pkts,\s+(\d+)s\s+ago\)')
    child_line_re = re.compile(rf'^{re.escape(connection_name)}\{{(\d+)\}}:')  # e.g. codezin-to-client{472}:
    generic_child_re = re.compile(r'^\S+\{\d+\}:')

    current_child_id = None
    within_child_block = False

    for line in lines:
        stripped = line.strip()
        if not stripped:
            # blank line ends a child block
            within_child_block = False
            current_child_id = None
            continue

        # collect any line that mentions the connection name for later visibility
        if connection_name in stripped:
            stats['matched_lines'].append(stripped)

        # SA summary
        msum = sa_summary_re.search(stripped)
        if msum:
            stats['sa_up'] = int(msum.group(1))
            stats['sa_connecting'] = int(msum.group(2))

        # Detect connection IKE/CONNECTING status lines
        if connection_name in stripped:
            if 'ESTABLISHED' in stripped:
                stats['ike_state'] = 'ESTABLISHED'
            if 'CONNECTING' in stripped:
                stats['ike_state'] = 'CONNECTING'
            if 'FAILED' in stripped or 'AUTH_FAILED' in stripped:
                # capture explicit failure keywords
                stats['matched_lines'].append(stripped)

        # Detect child installed lines and capture its reqid or child id
        cm = child_line_re.search(stripped)
        if cm and 'INSTALLED' in stripped:
            current_child_id = cm.group(1)
            within_child_block = True
            stats['child_state'] = 'INSTALLED'
            stats['matched_lines'].append(stripped)
            # try to find reqid
            rid = re.search(r'reqid\s+(\d+)', stripped)
            if rid:
                stats['child_reqid'] = rid.group(1)
            continue

        # If a generic child block starts (some child lines do not repeat connection name),
        # allow parsing bytes within that child block until blank line.
        if generic_child_re.search(stripped) and 'INSTALLED' in stripped and connection_name in stripped:
            within_child_block = True

        # Only parse traffic counters when inside a child block (safe binding)
        if within_child_block:
            bi = bytes_i_re.search(stripped)
            bo = bytes_o_re.search(stripped)
            if bi:
                try:
                    stats['bytes_in'] = int(bi.group(1))
                except:
                    pass
            if bo:
                try:
                    stats['bytes_out'] = int(bo.group(1))
                except:
                    pass
            age = age_re.search(stripped)
            if age:
                try:
                    stats['last_packet_seconds'] = int(age.group(2))
                except:
                    pass
            # keep raw matched lines inside child block
            stats['matched_lines'].append(stripped)

    return stats, out

# -------------------------------------------------------------------
# Detect abrupt/problematic indicators from stats and raw status
# Returns list of problem strings (empty if none)
# -------------------------------------------------------------------
def detect_problems(stats, raw_status, config):
    problems = []

    # If parsing failed earlier, add problem
    if stats is None:
        problems.append('ipsec_status_unavailable')
        return problems

    # Quick checks
    if stats.get('sa_connecting', 0) > 0:
        problems.append('sa_connecting')

    # Check ike state
    ike = stats.get('ike_state')
    if ike is None:
        problems.append('ike_unknown')
    elif ike == 'CONNECTING':
        problems.append('ike_connecting')

    # Critical: IKE ESTABLISHED but no Child SA (data plane down)
    if stats.get('ike_state') == 'ESTABLISHED' and stats.get('child_state') != 'INSTALLED':
        problems.append('ike_up_but_no_child')

    # Traffic: zero or not present
    # If both bytes_in and bytes_out are None -> no child block parsed; consider as problem above
    bi = stats.get('bytes_in')
    bo = stats.get('bytes_out')
    # If both present and both zero -> problem
    if bi is not None and bo is not None and bi == 0 and bo == 0:
        problems.append('no_recent_traffic')

    # If last_packet_seconds exists and is large (stale)
    last_secs = stats.get('last_packet_seconds')
    # threshold for "stale" traffic (seconds). Make this configurable in config (default 300s)
    stale_thresh = config.get('detection', {}).get('stale_traffic_seconds', 300)
    if last_secs is not None and last_secs > stale_thresh:
        problems.append('stale_traffic')

    # Search raw_status for explicit strongSwan error keywords
    keywords = [
        'NO_PROPOSAL_CHOSEN',
        'AUTH_FAILED',
        'INVALID_ID_INFORMATION',
        'CHILD_SA_EXPIRED',
        'TS_UNACCEPTABLE'
    ]
    raw_lower = raw_status.lower()
    for kw in keywords:
        if kw.lower() in raw_lower:
            problems.append(f'keyword:{kw}')

    # Optional: verify expected child subnets from config if provided
    t = config.get('tunnel', {})
    expected_child = t.get('child_subnet') or t.get('left_subnet') or t.get('local_subnet') or t.get('child')
    if expected_child:
        # look for exact substring match in raw_status
        if expected_child not in raw_status:
            problems.append('child_subnet_mismatch')

    # Remove duplicates
    problems = list(dict.fromkeys(problems))
    return problems

# -------------------------------------------------------------------
# Remediation (reuses your config-driven remediation actions)
# -------------------------------------------------------------------
def remediate_tunnel(config):
    connection_name = config['tunnel']['connection_name']
    remediation = config.get('remediation', {})
    actions = remediation.get('actions', [])

    # ensure ipsec binary present
    ok, _, _ = run_command('which ipsec')
    if not ok:
        log("CRITICAL: 'ipsec' binary not found in PATH - cannot remediate", 'ERROR')
        return False

    log(f"Starting remediation for '{connection_name}'", 'WARNING')

    for idx, action in enumerate(actions, 1):
        name = action.get('name', 'unnamed')
        cmd = action.get('command')
        wait_after = action.get('wait_after', 10)

        if not cmd:
            log(f"Skipping remediation action '{name}' - no command provided", 'WARNING')
            continue

        log(f"INFO Step {idx}/{len(actions)}: Executing '{name}'")
        ok, out, err = run_command(cmd)

        if ok:
            log(f"INFO Command succeeded: {name}")
        else:
            log(f"ERROR Command failed: {name} - {err}", 'ERROR')
        
        # Wait for tunnel to stabilize
        log(f"INFO Waiting {wait_after}s for tunnel to stabilize...")
        time.sleep(wait_after)
        
        # Check if tunnel is now healthy
        log("INFO Verifying tunnel health...")
        healthy, reason = is_tunnel_healthy(config)
        
        if healthy:
            log(f"SUCCESS: Tunnel recovered after '{name}' - stopping remediation", 'INFO')
            stats, raw = parse_ipsec_status(connection_name)
            if stats:
                display_statistics(stats)
            return True
        else:
            log(f"WARNING: Tunnel still unhealthy after '{name}': {reason}", 'WARNING')
            if idx < len(actions):
                log(f"INFO Proceeding to next remediation step...", 'INFO')

    # All steps completed but tunnel still down
    log("ERROR: All remediation steps completed but tunnel is still down", "ERROR")
    stats, raw = parse_ipsec_status(connection_name)
    if stats:
        display_statistics(stats)
    else:
        log("WARNING: Could not verify tunnel state after remediation", "WARNING")
    
    return False

# -------------------------------------------------------------------
# Display statistics (in the logging format you use)
# -------------------------------------------------------------------
def display_statistics(stats):
    # Use same style as earlier logs (INFO/WARNING lines)
    cn = stats.get('connection_name', '<unknown>')
    if 'slot' in stats:
        pass

    # Print the key lines similar to your earlier output
    if 'ike_state' in stats:
        ike = stats['ike_state'] or 'UNKNOWN'
        log(f"IKE state for '{cn}': {ike}", 'INFO')

    child = stats.get('child_state') or 'NONE'
    log(f"Child SA state for '{cn}': {child}", 'INFO')

    sa_up = stats.get('sa_up', 0)
    sa_conn = stats.get('sa_connecting', 0)
    log(f"Security Associations: {sa_up} up, {sa_conn} connecting", 'INFO')

    bi = stats.get('bytes_in')
    bo = stats.get('bytes_out')
    if bi is not None or bo is not None:
        bi_s = str(bi) if bi is not None else "N/A"
        bo_s = str(bo) if bo is not None else "N/A"
        log(f"Traffic: bytes_i={bi_s}, bytes_o={bo_s}", 'INFO')

    last = stats.get('last_packet_seconds')
    if last is not None:
        log(f"Last packet seen: {last}s ago", 'INFO')

    # Show matched lines for visibility (avoid huge dumps)
    matched = stats.get('matched_lines', [])
    for ml in matched:
        log(f"status: {ml}", 'INFO')

# -------------------------------------------------------------------
# Main control flow: implements the exact behavior you requested
# -------------------------------------------------------------------
def main():

    if os.path.exists(LOCK_FILE):
        log("Another tunnel-monitor instance is running — exiting", "WARNING")
        return

    open(LOCK_FILE, "w").close()
    atexit.register(cleanup_lock)

    log("=== Tunnel Monitor Starting ===")
    log(f"EXEC_ID: {datetime.now().strftime('%Y%m%d-%H%M%S')}")

    config = load_config()

    if not is_starter_running():
        log("Starter not running — triggering remediation path", "ERROR")
        remediate_tunnel(config)
        log("=== Tunnel Monitor Completed ===")
        return

    # Basic sanity

    tunnel = config.get('tunnel', {})
    if not tunnel:
        log("ERROR: config.yaml missing 'tunnel' section", 'ERROR')
        sys.exit(1)
    connection_name = tunnel.get('connection_name')
    health_check_host = tunnel.get('health_check_host')
    health_check_port = tunnel.get('health_check_port', 443)
    peer_ip = tunnel.get('peer_ip')

    if not connection_name or not health_check_host:
        log("ERROR: config 'tunnel' must include connection_name and health_check_host", 'ERROR')
        sys.exit(1)


    # 1) Validate config tokens exist in ipsec.conf / ipsec.secrets
    valid = validate_configs_match(config)
    if not valid:
        # Per your requirement: declare immediately that configs need update, no further checks
        log("Configuration mismatch detected. Update ipsec.conf / ipsec.secrets to match config.yaml. Aborting further checks.", 'WARNING')
        log("=== Tunnel Monitor Completed ===")
        return

    # 2) Check TCP port connectivity to verify tunnel is working
    log(f"Checking TCP connectivity to {health_check_host}:{health_check_port}")
    port_ok = check_tcp_port(health_check_host, health_check_port)

    if not port_ok:
        log(f"WARNING: Cannot reach {health_check_host}:{health_check_port} -> declaring tunnel DOWN", 'WARNING')
        # start remediation immediately
        remediate_tunnel(config)
        log("=== Tunnel Monitor Completed ===")
        return
    
    log(f"SUCCESS: {health_check_host}:{health_check_port} is reachable")

    # 3) Parse ipsec status for detailed stats and do deeper checks
    stats, raw = parse_ipsec_status(connection_name)
    if stats is None:
        log(f"WARNING: Could not parse ipsec status output", 'WARNING')
        log("INFO: Automatic remediation disabled - manual intervention required", 'INFO')
        log("=== Tunnel Monitor Completed ===")
        return

    # 4) Compare status against config & detect abrupt issues
    problems = detect_problems(stats, raw, config)

    if problems:
        # Categorize problems by severity
        critical_problems = ['sa_connecting', 'ike_connecting', 'no_child_installed', 'ike_unknown', 'ike_up_but_no_child']
        has_critical = any(p in critical_problems for p in problems)
        
        if has_critical:
            log(f"CRITICAL: Detected critical tunnel problems: {problems}", 'ERROR')
            log("Triggering automatic remediation...", 'WARNING')
            remediate_tunnel(config)
            log("=== Tunnel Monitor Completed ===")
            return
        else:
            # Non-critical issues - log only
            for p in problems:
                log(f"WARNING: Detected non-critical problem: {p}", 'WARNING')
            log(f"INFO: Tunnel has non-critical issues - monitoring only", 'INFO')
            log("=== Tunnel Monitor Completed ===")
            return

    # 5) No abrupt issues found -> DO NOT declare healthy.
    # Instead, display detailed statistics in the same logging format.
    display_statistics(stats)

    log("=== Tunnel Monitor Completed ===")

if __name__ == '__main__':
    main()
