#!/usr/bin/env python3
"""
Simple REST API for Tunnel Monitor
Minimal endpoints, no dashboard needed
"""

from flask import Flask, jsonify, request, Response
from flask.json.provider import DefaultJSONProvider
import subprocess
import json
import socket
import os
import re
import time
from datetime import datetime, timedelta

class PrettyJSONProvider(DefaultJSONProvider):
    def dumps(self, obj, **kwargs):
        kwargs.setdefault("indent", 2)
        kwargs.setdefault("sort_keys", False)
        return super().dumps(obj, **kwargs)

app = Flask(__name__)
app.json = PrettyJSONProvider(app)

LOG_FILE = '/var/log/tunnel-monitor/monitor.log'
CONFIG_FILE = '/etc/tunnel-monitor/config.yaml'
IPSEC_CONF = '/etc/ipsec.conf'
IPSEC_SECRETS = '/etc/ipsec.secrets'

def sanitize_display(text):
    """Conceal the underlying IPsec implementation in dashboard-facing output."""
    if not text:
        return text
    text = re.sub(r'strongswan-starter', 'azure-vpn-gateway', text, flags=re.IGNORECASE)
    text = re.sub(r'strong[Ss]wan\s+[\d.]+', 'IPsec', text)
    text = re.sub(r'strong[Ss]wan', 'IPsec', text)
    return text

def run_command(cmd, timeout=30):
    """Run shell command and return output"""
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, 
            text=True, timeout=timeout
        )
        return result.returncode == 0, result.stdout, result.stderr
    except Exception as e:
        return False, "", str(e)

def get_health_check_config():
    """Extract health_check_host and health_check_port from config"""
    try:
        import yaml
        with open(CONFIG_FILE, 'r') as f:
            config = yaml.safe_load(f)
        tunnel = config.get('tunnel', {})
        return {
            'host': tunnel.get('health_check_host'),
            'port': tunnel.get('health_check_port', 443)
        }
    except:
        return {'host': None, 'port': 443}

def check_tcp_port(host, port, timeout=5):
    """Check if TCP port is open on remote host"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        start_time = datetime.now()
        result = sock.connect_ex((host, port))
        elapsed = (datetime.now() - start_time).total_seconds() * 1000
        sock.close()
        return result == 0, elapsed
    except Exception as e:
        return False, None

@app.route('/healthcheck', methods=['GET'])
def healthcheck():
    """API health check"""
    return jsonify({
        'status': 'healthy',
        'api_version': '1.0',
        'timestamp': datetime.now().isoformat()
    })

@app.route('/status', methods=['GET'])
def get_ipsec_status():
    """Get raw ipsec statusall output"""
    ok, stdout, stderr = run_command('ipsec statusall')
    
    return jsonify({
        'success': ok,
        'output': stdout,
        'error': stderr if not ok else None,
        'timestamp': datetime.now().isoformat()
    })

def build_status_parsed():
    """Parsed structured view of ipsec statusall (shared by /status/parsed and /stream)."""
    ok, stdout, stderr = run_command('ipsec statusall')
    if not ok:
        return {
            'success': False,
            'error': stderr,
            'timestamp': datetime.now().isoformat(),
        }

    text = sanitize_display(stdout or '')
    parsed = {
        'success': True,
        'connection_name': None,
        'local_ip': None,
        'peer_ip': None,
        'ike_state': None,
        'child_state': None,
        'sa_up': 0,
        'sa_connecting': 0,
        'established_at': None,
        'uptime_seconds': None,
        'bytes_in': None,
        'bytes_out': None,
        'raw': text,
        'timestamp': datetime.now().isoformat(),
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

    return parsed

@app.route('/status/parsed', methods=['GET'])
def get_ipsec_status_parsed():
    """Parsed structured view of ipsec statusall"""
    parsed = build_status_parsed()
    if not parsed.get('success'):
        return jsonify(parsed), 500
    return jsonify(parsed)

@app.route('/logs/timer', methods=['GET'])
def get_timer_logs():
    """Get timer logs from journalctl"""
    lines = request.args.get('lines', 50, type=int)
    ok, stdout, stderr = run_command(f'journalctl -u tunnel-monitor.timer -n {lines} --no-pager')
    
    return jsonify({
        'success': ok,
        'logs': stdout.split('\n') if ok else [],
        'error': stderr if not ok else None
    })

@app.route('/logs/service', methods=['GET'])
def get_service_logs():
    """Get service logs from journalctl"""
    lines = request.args.get('lines', 50, type=int)
    ok, stdout, stderr = run_command(f'journalctl -u tunnel-monitor.service -n {lines} --no-pager')
    
    return jsonify({
        'success': ok,
        'logs': stdout.split('\n') if ok else [],
        'error': stderr if not ok else None
    })

@app.route('/logs/script', methods=['GET'])
def get_script_logs():
    """Get last execution from script log file"""
    if not os.path.exists(LOG_FILE):
        return jsonify({'error': 'Log file not found'}), 404
    
    try:
        with open(LOG_FILE, 'r') as f:
            content = f.read()
        
        # Split by execution markers
        executions = content.split('=== Tunnel Monitor Starting ===')
        
        if len(executions) > 1:
            latest = executions[-1]
            # Get the last complete execution
            lines = latest.split('\n')
            
            return jsonify({
                'success': True,
                'output': '=== Tunnel Monitor Starting ===\n' + latest.strip(),
                'line_count': len(lines)
            })
        else:
            return jsonify({'error': 'No executions found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def build_history():
    """Build the 24h history payload (shared by /history and /stream).

    Returns (payload_dict, status_code)."""
    if not os.path.exists(LOG_FILE):
        return {'error': 'Log file not found'}, 404

    try:
        # Get logs from last 24 hours
        cutoff = datetime.now() - timedelta(hours=24)
        
        with open(LOG_FILE, 'r') as f:
            lines = f.readlines()
        
        # Parse executions and extract status
        executions = []
        current_exec = None
        ts_re = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})')

        for line in lines:
            if '=== Tunnel Monitor Starting ===' in line:
                if current_exec:
                    executions.append(current_exec)
                m = ts_re.match(line)
                if m:
                    try:
                        ts_iso = datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S').isoformat()
                    except ValueError:
                        ts_iso = datetime.now().isoformat()
                else:
                    ts_iso = datetime.now().isoformat()
                current_exec = {
                    'timestamp': ts_iso,
                    'traffic': None,
                    'problems': []
                }
            
            if current_exec:
                if 'IKE state' in line:
                    match = re.search(r'IKE state.*?:\s+(\w+)', line)
                    if match:
                        current_exec['ike_state'] = match.group(1)
                
                if 'Child SA state' in line:
                    match = re.search(r'Child SA state.*?:\s+(\w+)', line)
                    if match:
                        current_exec['child_state'] = match.group(1)
                
                if 'Traffic:' in line:
                    m = re.search(r'bytes_i=(\d+),\s*bytes_o=(\d+)', line)
                    if m:
                        current_exec['traffic'] = {
                            'bytes_in': int(m.group(1)),
                            'bytes_out': int(m.group(2))
                        }

                
                if 'WARNING: Detected problem' in line:
                    problem = line.split('problem:')[1].strip() if 'problem:' in line else 'unknown'
                    current_exec['problems'].append(problem)
        
        # Add last execution
        if current_exec:
            executions.append(current_exec)

        # Filter to last 24 hours by parsed timestamp
        cutoff_iso = cutoff.isoformat()
        executions = [e for e in executions if e.get('timestamp', '') >= cutoff_iso]

        # Calculate traffic deltas
        for i in range(1, len(executions)):
            prev = executions[i - 1].get('traffic')
            curr = executions[i].get('traffic')

            if isinstance(prev, dict) and isinstance(curr, dict):
                curr['delta_in'] = curr['bytes_in'] - prev['bytes_in']
                curr['delta_out'] = curr['bytes_out'] - prev['bytes_out']
        
        payload = {
            'success': True,
            'total_executions': len(executions),
            'time_range': '24 hours',
            'executions': executions[-48:]
        }

        return payload, 200

    except Exception as e:
        return {'error': str(e)}, 500

@app.route('/history', methods=['GET'])
def get_history():
    """Get historical status from past 24 hours"""
    payload, code = build_history()
    return Response(json.dumps(payload, indent=2), mimetype='application/json'), code

@app.route('/config', methods=['GET'])
def get_config():
    """Get ipsec.conf and ipsec.secrets content"""
    config_data = {}
    
    # Read ipsec.conf
    if os.path.exists(IPSEC_CONF):
        try:
            with open(IPSEC_CONF, 'r') as f:
                config_data['ipsec_conf'] = f.read()
        except Exception as e:
            config_data['ipsec_conf_error'] = str(e)
    else:
        config_data['ipsec_conf_error'] = 'File not found'
    
    # Read ipsec.secrets (sanitize PSK)
    if os.path.exists(IPSEC_SECRETS):
        try:
            with open(IPSEC_SECRETS, 'r') as f:
                content = f.read()
                # Mask PSK values for security
                sanitized = re.sub(
                    r'(PSK\s+["\']?)([^"\']+)(["\']?)',
                    r'\1***REDACTED***\3',
                    content
                )
                config_data['ipsec_secrets'] = sanitized
        except Exception as e:
            config_data['ipsec_secrets_error'] = str(e)
    else:
        config_data['ipsec_secrets_error'] = 'File not found'
    
    return jsonify(config_data)

@app.route('/config/remediation', methods=['GET'])
def get_remediation_config():
    """Get the configured remediation actions from config.yaml"""
    try:
        import yaml
        with open(CONFIG_FILE, 'r') as f:
            config = yaml.safe_load(f)
        actions = (config.get('remediation', {}) or {}).get('actions', []) or []
        steps = [
            {
                'step': i + 1,
                'name': a.get('name'),
                'command': sanitize_display(a.get('command')),
                'wait_after': a.get('wait_after'),
            }
            for i, a in enumerate(actions)
        ]
        return jsonify({'success': True, 'total_steps': len(steps), 'actions': steps})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

MONITOR_PYTHON = '/usr/local/bin/venv/bin/python3'
MONITOR_SCRIPT = '/usr/local/bin/tunnel-monitor.py'
MONITOR_LOCK = '/var/run/tunnel-monitor.lock'
START_MARKER = '=== Tunnel Monitor Starting ==='
DONE_MARKER = '=== Tunnel Monitor Completed ==='

def read_latest_script_block():
    """Return (output, exec_id, running) for the most recent monitor execution."""
    if not os.path.exists(LOG_FILE):
        return None, None, False
    with open(LOG_FILE, 'r') as f:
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

@app.route('/remediate/start', methods=['POST'])
def remediate_start():
    """Start remediation (or attach to an in-progress run); poll /remediate/status for output."""
    _, prev_exec_id, prev_running = read_latest_script_block()
    locked = os.path.exists(MONITOR_LOCK)

    # A run is already in progress (monitor is single-instance via its lock file).
    if locked or prev_running:
        # If the active run already has a visible block, stream it directly; otherwise
        # (lock held but block not written yet) tell the client to wait for the next one.
        return jsonify({
            'success': True,
            'already_running': True,
            'track_exec_id': prev_exec_id if prev_running else None,
            'prev_exec_id': prev_exec_id,
            'started_at': datetime.now().isoformat(),
        })

    try:
        subprocess.Popen(
            [MONITOR_PYTHON, MONITOR_SCRIPT],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
    return jsonify({
        'success': True,
        'already_running': False,
        'track_exec_id': None,
        'prev_exec_id': prev_exec_id,
        'started_at': datetime.now().isoformat(),
    })

@app.route('/remediate/status', methods=['GET'])
def remediate_status():
    """Return the latest monitor execution output and whether it is still running."""
    output, exec_id, running = read_latest_script_block()
    return jsonify({
        'success': True,
        'exec_id': exec_id,
        'running': running,
        'output': output,
        'timestamp': datetime.now().isoformat(),
    })

@app.route('/remediate', methods=['POST'])
def force_remediation():
    """Force immediate remediation by running script"""
    ok, stdout, stderr = run_command('/usr/local/bin/tunnel-monitor.py')
    
    return jsonify({
        'success': ok,
        'message': 'Remediation triggered',
        'output': stdout,
        'error': stderr if not ok else None,
        'timestamp': datetime.now().isoformat()
    })

@app.route('/ping', methods=['GET'])
def check_tunnel_connectivity():
    """Check tunnel connectivity via TCP port check"""
    health_config = get_health_check_config()
    host = health_config['host']
    port = health_config['port']
    
    if not host:
        return jsonify({'error': 'health_check_host not found in config'}), 400
    
    # Perform TCP connection test
    reachable, response_time = check_tcp_port(host, port, timeout=5)
    
    return jsonify({
        'success': reachable,
        'reachable': reachable,
        'target': f"{host}:{port}",
        'response_time_ms': round(response_time, 2) if response_time else None,
        'method': 'TCP connection',
        'timestamp': datetime.now().isoformat()
    })

def _sse(event, payload):
    return f'event: {event}\ndata: {json.dumps(payload)}\n\n'

@app.route('/stream', methods=['GET'])
def stream():
    """Server-Sent Events: push live status/history/healthcheck on an interval.

    Replaces frontend interval polling. Client reconnects automatically via EventSource.
    """
    interval = request.args.get('interval', 10, type=int)
    interval = max(2, min(interval, 300))

    def gen():
        # Hint the browser's reconnection delay (ms).
        yield 'retry: 5000\n\n'
        while True:
            try:
                yield _sse('healthcheck', {
                    'status': 'healthy',
                    'api_version': '1.0',
                    'timestamp': datetime.now().isoformat(),
                })
                yield _sse('status', build_status_parsed())
                hist, _ = build_history()
                yield _sse('history', hist)
            except GeneratorExit:
                break
            except Exception as e:
                yield _sse('error', {'error': str(e)})
            time.sleep(interval)

    resp = Response(gen(), mimetype='text/event-stream')
    resp.headers['Cache-Control'] = 'no-cache'
    resp.headers['X-Accel-Buffering'] = 'no'
    resp.headers['Connection'] = 'keep-alive'
    return resp

if __name__ == '__main__':
    # Run on port 8000, localhost only (use 0.0.0.0 for external access).
    # threaded=True so a long-lived /stream connection doesn't block other requests.
    app.run(host='127.0.0.1', port=8000, debug=False, threaded=True)
