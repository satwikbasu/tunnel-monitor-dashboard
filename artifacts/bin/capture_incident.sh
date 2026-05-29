#!/bin/bash
# =============================================================
# IPsec Tunnel Incident Capture Script
# Run manually when tunnel failure is detected
# Output: /var/log/tunnel-monitor/incident-<timestamp>/
# =============================================================

TIMESTAMP=$(date +%Y%m%d-%H%M%S)
INCIDENT_DIR="/var/log/tunnel-monitor/incident-${TIMESTAMP}"
REMOTE_IP="122.186.26.42"
LOCAL_IP="159.69.177.239"
CONNECTION_NAME="codezin-to-altius"
HEALTH_CHECK_HOST="services.altiusinfra.com"
HEALTH_CHECK_PORT="443"
PRIVATE_IP="10.16.18.3"
TCPDUMP_DURATION=30

mkdir -p "$INCIDENT_DIR"

# Helper: log with timestamp
log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$INCIDENT_DIR/capture.log"
}

# Helper: run command, save output with timestamp header
capture() {
    local label="$1"
    local file="$2"
    shift 2
    local cmd="$@"

    log "CAPTURING: $label"
    {
        echo "=============================================="
        echo "CAPTURE: $label"
        echo "COMMAND: $cmd"
        echo "TIMESTAMP: $(date '+%Y-%m-%d %H:%M:%S %Z')"
        echo "=============================================="
        eval "$cmd" 2>&1
        echo ""
        echo "[exit code: $?]"
        echo ""
    } > "$INCIDENT_DIR/$file"
}

# Helper: run command with timeout, save output
capture_timeout() {
    local label="$1"
    local file="$2"
    local timeout_secs="$3"
    shift 3
    local cmd="$@"

    log "CAPTURING (timeout ${timeout_secs}s): $label"
    {
        echo "=============================================="
        echo "CAPTURE: $label"
        echo "COMMAND: $cmd (timeout: ${timeout_secs}s)"
        echo "TIMESTAMP: $(date '+%Y-%m-%d %H:%M:%S %Z')"
        echo "=============================================="
        timeout "$timeout_secs" bash -c "$cmd" 2>&1
        echo ""
        echo "[exit code: $?]"
        echo ""
    } > "$INCIDENT_DIR/$file"
}

# =============================================================
log "======================================================"
log "  IPsec Tunnel Incident Capture Started"
log "  Incident ID: ${TIMESTAMP}"
log "  Output Dir:  ${INCIDENT_DIR}"
log "======================================================"

# =============================================================
# SECTION 1: SYSTEM SNAPSHOT
# =============================================================
log "--- SECTION 1: System Snapshot ---"

capture "System Date and Uptime" "01_system_snapshot.txt" "
    echo '--- date ---' && date &&
    echo '' &&
    echo '--- uptime ---' && uptime &&
    echo '' &&
    echo '--- uname ---' && uname -a &&
    echo '' &&
    echo '--- hostname ---' && hostname -f &&
    echo '' &&
    echo '--- network interfaces ---' && ip addr show &&
    echo '' &&
    echo '--- routing table ---' && ip route show &&
    echo '' &&
    echo '--- arp table ---' && arp -n
"

# =============================================================
# SECTION 2: IPSEC STATE
# =============================================================
log "--- SECTION 2: IPsec State ---"

capture "ipsec status" "02_ipsec_status.txt" "ipsec status"
capture "ipsec statusall" "03_ipsec_statusall.txt" "ipsec statusall"
capture "ipsec statusall --raw" "04_ipsec_statusall_raw.txt" "ipsec statusall --raw 2>/dev/null || echo 'raw flag not supported'"

capture "XFRM State (Kernel IPsec SAs)" "05_xfrm_state.txt" "ip xfrm state"
capture "XFRM Policy (Kernel IPsec Policies)" "06_xfrm_policy.txt" "ip xfrm policy"
capture "XFRM Statistics" "07_xfrm_stats.txt" "ip -s xfrm state 2>/dev/null && cat /proc/net/xfrm_stat 2>/dev/null"

# =============================================================
# SECTION 3: CONNECTIVITY CHECKS
# =============================================================
log "--- SECTION 3: Connectivity Checks ---"

capture "Ping Remote Public IP" "08_ping_remote_public.txt" \
    "ping -c 10 -W 3 $REMOTE_IP"

capture "Ping Health Check Host" "09_ping_healthcheck_host.txt" \
    "ping -c 5 -W 3 $HEALTH_CHECK_HOST"

capture "Ping Private IP (via tunnel)" "10_ping_private_ip.txt" \
    "ping -c 5 -W 3 $PRIVATE_IP"

capture_timeout "TCP Port 443 - Health Check Host (bash)" "11_tcp_443_healthcheck.txt" 10 \
    "cat < /dev/null > /dev/tcp/$HEALTH_CHECK_HOST/$HEALTH_CHECK_PORT && echo 'Port $HEALTH_CHECK_PORT OPEN on $HEALTH_CHECK_HOST' || echo 'Port $HEALTH_CHECK_PORT CLOSED on $HEALTH_CHECK_HOST'"

capture_timeout "TCP Port 443 - Private IP (bash)" "12_tcp_443_private.txt" 10 \
    "cat < /dev/null > /dev/tcp/$PRIVATE_IP/$HEALTH_CHECK_PORT && echo 'Port $HEALTH_CHECK_PORT OPEN on $PRIVATE_IP' || echo 'Port $HEALTH_CHECK_PORT CLOSED on $PRIVATE_IP'"

capture_timeout "NC - UDP 500 Remote (IKE port)" "13_nc_udp500_remote.txt" 10 \
    "nc -vzu $REMOTE_IP 500"

capture_timeout "NC - UDP 4500 Remote (NAT-T port)" "14_nc_udp4500_remote.txt" 10 \
    "nc -vzu $REMOTE_IP 4500"

capture_timeout "NC - TCP 443 Health Check Host" "15_nc_tcp443_healthcheck.txt" 10 \
    "nc -vz $HEALTH_CHECK_HOST $HEALTH_CHECK_PORT"

capture_timeout "NC - TCP 443 Private IP" "16_nc_tcp443_private.txt" 10 \
    "nc -vz $PRIVATE_IP $HEALTH_CHECK_PORT"

# =============================================================
# SECTION 4: TRACEROUTE
# =============================================================
log "--- SECTION 4: Traceroute ---"

capture "Traceroute to Remote Public IP" "17_traceroute_remote.txt" \
    "traceroute -n -w 2 -q 2 $REMOTE_IP"

capture "Traceroute to Health Check Host" "18_traceroute_healthcheck.txt" \
    "traceroute -n -w 2 -q 2 $HEALTH_CHECK_HOST"

capture "Traceroute UDP to Remote Port 500" "19_traceroute_udp500.txt" \
    "traceroute -n -w 2 -q 2 -U -p 500 $REMOTE_IP"

capture "MTR to Remote (if available)" "20_mtr_remote.txt" \
    "mtr --report --report-cycles 5 -n $REMOTE_IP 2>/dev/null || echo 'mtr not installed'"

# =============================================================
# SECTION 5: FIREWALL STATE
# =============================================================
log "--- SECTION 5: Firewall State ---"

capture "iptables - All Rules" "21_iptables_all.txt" \
    "iptables -L -n -v --line-numbers"

capture "iptables - NAT Rules" "22_iptables_nat.txt" \
    "iptables -t nat -L -n -v --line-numbers"

capture "iptables - Mangle Rules" "23_iptables_mangle.txt" \
    "iptables -t mangle -L -n -v --line-numbers"

capture "iptables - Filter Rules Specific to Remote" "24_iptables_remote_specific.txt" \
    "iptables -L -n -v | grep -E '$REMOTE_IP|$LOCAL_IP|esp|500|4500' || echo 'No specific rules found'"

capture "ip6tables - All Rules" "25_ip6tables_all.txt" \
    "ip6tables -L -n -v 2>/dev/null || echo 'ip6tables not available'"

# =============================================================
# SECTION 6: TCPDUMP CAPTURES
# =============================================================
log "--- SECTION 6: TCPDump Captures (${TCPDUMP_DURATION}s each) ---"
log "NOTE: Running tcpdump for ${TCPDUMP_DURATION}s - please wait..."

# IKE traffic
log "Capturing IKE traffic (UDP 500)..."
{
    echo "=============================================="
    echo "CAPTURE: TCPDump IKE UDP 500"
    echo "DURATION: ${TCPDUMP_DURATION}s"
    echo "TIMESTAMP: $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "=============================================="
    timeout "$TCPDUMP_DURATION" tcpdump -i any -n -v \
        "host $REMOTE_IP and udp port 500" 2>&1
    echo "[Capture ended: $(date '+%Y-%m-%d %H:%M:%S')]"
} > "$INCIDENT_DIR/26_tcpdump_ike_udp500.txt"

# NAT-T traffic
log "Capturing NAT-T traffic (UDP 4500)..."
{
    echo "=============================================="
    echo "CAPTURE: TCPDump NAT-T UDP 4500"
    echo "DURATION: ${TCPDUMP_DURATION}s"
    echo "TIMESTAMP: $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "=============================================="
    timeout "$TCPDUMP_DURATION" tcpdump -i any -n -v \
        "host $REMOTE_IP and udp port 4500" 2>&1
    echo "[Capture ended: $(date '+%Y-%m-%d %H:%M:%S')]"
} > "$INCIDENT_DIR/27_tcpdump_natt_udp4500.txt"

# ESP traffic (data plane)
log "Capturing ESP traffic..."
{
    echo "=============================================="
    echo "CAPTURE: TCPDump ESP (IPsec Data Plane)"
    echo "DURATION: ${TCPDUMP_DURATION}s"
    echo "TIMESTAMP: $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "=============================================="
    timeout "$TCPDUMP_DURATION" tcpdump -i any -n -v \
        "host $REMOTE_IP and esp" 2>&1
    echo "[Capture ended: $(date '+%Y-%m-%d %H:%M:%S')]"
} > "$INCIDENT_DIR/28_tcpdump_esp.txt"

# All traffic to/from remote
log "Capturing all traffic to/from remote IP..."
{
    echo "=============================================="
    echo "CAPTURE: TCPDump All Traffic to/from Remote"
    echo "DURATION: ${TCPDUMP_DURATION}s"
    echo "TIMESTAMP: $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "=============================================="
    timeout "$TCPDUMP_DURATION" tcpdump -i any -n -v \
        "host $REMOTE_IP" 2>&1
    echo "[Capture ended: $(date '+%Y-%m-%d %H:%M:%S')]"
} > "$INCIDENT_DIR/29_tcpdump_all_remote.txt"

# =============================================================
# SECTION 7: SYSTEM AND SERVICE LOGS
# =============================================================
log "--- SECTION 7: System and Service Logs ---"

capture "Tunnel Monitor Log (last 500 lines)" "30_tunnel_monitor_log.txt" \
    "tail -500 /var/log/tunnel-monitor/monitor.log 2>/dev/null || echo 'Log file not found'"

capture "strongSwan systemd journal (last 200 lines)" "31_strongswan_journal.txt" \
    "journalctl -u strongswan-starter -n 200 --no-pager"

capture "Tunnel Monitor systemd journal (last 200 lines)" "32_tunnel_monitor_journal.txt" \
    "journalctl -u tunnel-monitor.service -n 200 --no-pager"

capture "Tunnel API systemd journal (last 100 lines)" "33_tunnel_api_journal.txt" \
    "journalctl -u tunnel-api.service -n 100 --no-pager 2>/dev/null || echo 'API service journal not found'"

capture "syslog - IPsec entries (last 500)" "34_syslog_ipsec.txt" \
    "grep -i -E 'ipsec|charon|strongswan|$REMOTE_IP|$CONNECTION_NAME' /var/log/syslog 2>/dev/null | tail -500 || journalctl --no-pager -n 500 | grep -i -E 'ipsec|charon|strongswan'"

capture "kern.log (last 200)" "35_kern_log.txt" \
    "tail -200 /var/log/kern.log 2>/dev/null || journalctl -k -n 200 --no-pager"

capture "auth.log (last 100)" "36_auth_log.txt" \
    "tail -100 /var/log/auth.log 2>/dev/null || journalctl -u ssh -n 100 --no-pager"

capture "System journal - last 30 minutes" "37_journal_recent.txt" \
    "journalctl --no-pager --since '30 minutes ago'"

# =============================================================
# SECTION 8: IPSEC CONFIG FILES
# =============================================================
log "--- SECTION 8: IPsec Configuration Files ---"

capture "ipsec.conf" "38_ipsec_conf.txt" \
    "cat /etc/ipsec.conf"

capture "ipsec.secrets (PSK redacted)" "39_ipsec_secrets_redacted.txt" \
    "cat /etc/ipsec.secrets | sed 's/PSK .*/PSK \"[REDACTED]\"/g' | sed 's/: .*/: [REDACTED]/g'"

capture "tunnel-monitor config.yaml" "40_tunnel_monitor_config.txt" \
    "cat /etc/tunnel-monitor/config.yaml | sed 's/psk:.*/psk: [REDACTED]/g'"

capture "strongSwan charon.conf" "41_charon_conf.txt" \
    "cat /etc/strongswan.d/charon.conf 2>/dev/null || cat /etc/strongswan.conf 2>/dev/null || echo 'charon.conf not found'"

# =============================================================
# SECTION 9: PROCESS AND RESOURCE STATE
# =============================================================
log "--- SECTION 9: Process and Resource State ---"

capture "IPsec Related Processes" "42_ipsec_processes.txt" \
    "ps aux | grep -E 'ipsec|charon|starter|pluto' | grep -v grep"

capture "systemctl status - strongswan" "43_systemctl_strongswan.txt" \
    "systemctl status strongswan-starter -l"

capture "systemctl status - tunnel-monitor" "44_systemctl_monitor.txt" \
    "systemctl status tunnel-monitor.service -l &&
     echo '--- Timer ---' &&
     systemctl status tunnel-monitor.timer -l"

capture "systemctl status - tunnel-api" "45_systemctl_api.txt" \
    "systemctl status tunnel-api.service -l 2>/dev/null || echo 'API service not found'"

capture "Open sockets (IPsec ports)" "46_open_sockets.txt" \
    "ss -tulpn | grep -E '500|4500|8000' &&
     echo '' &&
     echo '--- All established connections ---' &&
     ss -tupn"

capture "System Resources" "47_system_resources.txt" \
    "echo '--- Memory ---' && free -h &&
     echo '' &&
     echo '--- CPU/Load ---' && top -bn1 | head -20 &&
     echo '' &&
     echo '--- Disk ---' && df -h"

# =============================================================
# SECTION 10: TUNNEL MONITOR SCRIPT STATE
# =============================================================
log "--- SECTION 10: Tunnel Monitor Script State ---"

capture "Current tunnel-monitor.py script" "48_tunnel_monitor_script.txt" \
    "cat /usr/local/bin/tunnel-monitor.py"

capture "Last 20 tunnel-monitor incidents" "49_all_incidents.txt" \
    "ls -lht /var/log/tunnel-monitor/ 2>/dev/null"

capture "Full tunnel monitor log" "50_full_monitor_log.txt" \
    "cat /var/log/tunnel-monitor/monitor.log 2>/dev/null | tail -2000 || echo 'Log not found'"

# =============================================================
# SECTION 11: FINAL IPSEC STATE (after all captures)
# =============================================================
log "--- SECTION 11: Final IPsec State (post-capture) ---"

capture "Final ipsec statusall" "51_final_ipsec_statusall.txt" \
    "ipsec statusall"

capture "Final TCP port check" "52_final_tcp_check.txt" \
    "timeout 6 bash -c 'cat < /dev/null > /dev/tcp/$HEALTH_CHECK_HOST/$HEALTH_CHECK_PORT' &&
     echo 'Port $HEALTH_CHECK_PORT OPEN on $HEALTH_CHECK_HOST' ||
     echo 'Port $HEALTH_CHECK_PORT CLOSED on $HEALTH_CHECK_HOST'"

# =============================================================
# GENERATE SUMMARY REPORT
# =============================================================
log "--- Generating Summary Report ---"

{
    echo "=============================================="
    echo "  INCIDENT CAPTURE SUMMARY"
    echo "  Incident ID: ${TIMESTAMP}"
    echo "  Captured at: $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "=============================================="
    echo ""

    echo "--- TUNNEL STATE ---"
    ipsec status 2>/dev/null || echo "ipsec status failed"
    echo ""

    echo "--- TCP PORT CHECK ($HEALTH_CHECK_HOST:$HEALTH_CHECK_PORT) ---"
    timeout 6 bash -c "cat < /dev/null > /dev/tcp/$HEALTH_CHECK_HOST/$HEALTH_CHECK_PORT" 2>/dev/null \
        && echo "OPEN" || echo "CLOSED"
    echo ""

    echo "--- PING REMOTE PUBLIC IP ($REMOTE_IP) ---"
    ping -c 3 -W 2 "$REMOTE_IP" 2>&1 | tail -3
    echo ""

    echo "--- XFRM STATE ---"
    ip xfrm state 2>/dev/null | head -20 || echo "No XFRM state"
    echo ""

    echo "--- IPTABLES (IPsec relevant) ---"
    iptables -L -n -v 2>/dev/null | grep -E "esp|500|4500|$REMOTE_IP" || echo "No relevant iptables rules"
    echo ""

    echo "--- LAST 20 MONITOR LOG LINES ---"
    tail -20 /var/log/tunnel-monitor/monitor.log 2>/dev/null
    echo ""

    echo "--- FILES CAPTURED ---"
    ls -lh "$INCIDENT_DIR/"
    echo ""

    echo "=============================================="
    echo "  END OF SUMMARY"
    echo "=============================================="
} > "$INCIDENT_DIR/00_SUMMARY.txt"

# =============================================================
# PACKAGE EVERYTHING
# =============================================================
log "--- Packaging incident files ---"

ARCHIVE="/var/log/tunnel-monitor/incident-${TIMESTAMP}.tar.gz"
tar -czf "$ARCHIVE" -C "/var/log/tunnel-monitor" "incident-${TIMESTAMP}/" 2>/dev/null

log "======================================================"
log "  CAPTURE COMPLETE"
log "  Incident Dir : $INCIDENT_DIR"
log "  Archive      : $ARCHIVE"
log "  Files        : $(ls $INCIDENT_DIR | wc -l) files captured"
log "======================================================"

echo ""
echo "====================================================="
echo "  Done! Incident captured."
echo "  View summary : cat $INCIDENT_DIR/00_SUMMARY.txt"
echo "  Full archive : $ARCHIVE"
echo "====================================================="
