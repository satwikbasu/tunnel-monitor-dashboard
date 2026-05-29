#!/bin/bash
# =============================================================
# IPsec Tunnel Incident Capture Script
# Client: Altius Infra
# Tunnel: codezin-to-altius (Primary)
# Run manually when tunnel failure is detected
# Output: /var/log/tunnel-monitor/incident-<timestamp>/
# =============================================================

TIMESTAMP=$(date +%Y%m%d-%H%M%S)
INCIDENT_DIR="/var/log/tunnel-monitor/incident-${TIMESTAMP}"

# --- Tunnel Configuration ---
CONNECTION_NAME="codezin-to-altius"

# Our side
LOCAL_PUBLIC_IP="159.69.177.239"
LOCAL_PRIVATE_IP="192.168.1.4"
LOCAL_SUBNET="192.168.1.0/24"

# Client side (Altius)
REMOTE_PUBLIC_IP="122.186.26.42"
REMOTE_SUBNET="10.16.0.0/16"
REMOTE_SERVICE_IP="10.16.18.3"    # Whitelisted destination per client spec
REMOTE_SERVICE_PORT="443"

# Health check
HEALTH_CHECK_HOST="services.altiusinfra.com"
HEALTH_CHECK_PORT="443"

# Capture duration for tcpdump (seconds)
TCPDUMP_DURATION=30

mkdir -p "$INCIDENT_DIR"

# =============================================================
# Helpers
# =============================================================
log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$INCIDENT_DIR/capture.log"
}

# capture LABEL OUTPUT_FILE CMD [args...]
#
# Runs CMD in a bash -x subshell so that every expanded command and its output
# are written exactly as they would appear in a terminal session.  The real
# exit code of CMD (not of any surrounding echo) is recorded at the bottom.
capture() {
    local label="$1"
    local file="$2"
    shift 2
    # "$@" is the raw command string(s) passed by the caller
    local cmd="$*"

    log "CAPTURING: $label"
    {
        echo "=============================================="
        echo "CAPTURE   : $label"
        echo "TIMESTAMP : $(date '+%Y-%m-%d %H:%M:%S %Z')"
        echo "=============================================="
        echo ""

        # Run inside a login-less bash with xtrace so every expanded statement
        # and its output appear verbatim, mirroring interactive terminal output.
        bash -x -c "$cmd"
        local exit_code=$?

        echo ""
        echo "----------------------------------------------"
        echo "[exit code: ${exit_code}]"
    } > "$INCIDENT_DIR/$file" 2>&1
}

# capture_timeout LABEL OUTPUT_FILE TIMEOUT_SECS CMD [args...]
capture_timeout() {
    local label="$1"
    local file="$2"
    local secs="$3"
    shift 3
    local cmd="$*"

    log "CAPTURING (timeout ${secs}s): $label"
    {
        echo "=============================================="
        echo "CAPTURE   : $label"
        echo "TIMEOUT   : ${secs}s"
        echo "TIMESTAMP : $(date '+%Y-%m-%d %H:%M:%S %Z')"
        echo "=============================================="
        echo ""

        timeout "$secs" bash -x -c "$cmd"
        local exit_code=$?

        echo ""
        echo "----------------------------------------------"
        if [ "$exit_code" -eq 124 ]; then
            echo "[exit code: ${exit_code}] (timed out after ${secs}s)"
        else
            echo "[exit code: ${exit_code}]"
        fi
    } > "$INCIDENT_DIR/$file" 2>&1
}

# capture_tcpdump LABEL OUTPUT_FILE FILTER
capture_tcpdump() {
    local label="$1"
    local file="$2"
    local filter="$3"

    log "CAPTURING tcpdump (${TCPDUMP_DURATION}s): $label"
    {
        echo "=============================================="
        echo "CAPTURE   : $label"
        echo "FILTER    : $filter"
        echo "DURATION  : ${TCPDUMP_DURATION}s"
        echo "TIMESTAMP : $(date '+%Y-%m-%d %H:%M:%S %Z')"
        echo "=============================================="
        echo ""

        # Show the exact command that will run, then run it
        set -x
        timeout "$TCPDUMP_DURATION" tcpdump -i any -n -v "$filter"
        local exit_code=$?
        { set +x; } 2>/dev/null

        echo ""
        echo "----------------------------------------------"
        echo "[Capture ended: $(date '+%Y-%m-%d %H:%M:%S')]"
        if [ "$exit_code" -eq 124 ]; then
            echo "[exit code: ${exit_code}] (duration limit reached — normal)"
        else
            echo "[exit code: ${exit_code}]"
        fi
    } > "$INCIDENT_DIR/$file" 2>&1
}

# =============================================================
log "======================================================"
log "  IPsec Tunnel Incident Capture Started"
log "  Incident ID : ${TIMESTAMP}"
log "  Output Dir  : ${INCIDENT_DIR}"
log "======================================================"

# =============================================================
# SECTION 1: SYSTEM SNAPSHOT
# =============================================================
log "--- SECTION 1: System Snapshot ---"

capture "System Info" "01_system_info.txt" "
    echo '=== DATE ===' && date &&
    echo '' &&
    echo '=== UPTIME ===' && uptime &&
    echo '' &&
    echo '=== KERNEL ===' && uname -a &&
    echo '' &&
    echo '=== HOSTNAME ===' && hostname -f
"

capture "Network Interfaces" "02_network_interfaces.txt" "
    echo '=== IP ADDRESSES ===' && ip addr show &&
    echo '' &&
    echo '=== ROUTING TABLE ===' && ip route show &&
    echo '' &&
    echo '=== ARP TABLE ===' && arp -n
"

# =============================================================
# SECTION 2: IPSEC STATE
# =============================================================
log "--- SECTION 2: IPsec Tunnel State ---"

capture "ipsec status" \
    "03_ipsec_status.txt" \
    "ipsec status"

capture "ipsec statusall" \
    "04_ipsec_statusall.txt" \
    "ipsec statusall"

capture "Kernel XFRM State (Active SAs)" \
    "05_xfrm_state.txt" \
    "ip xfrm state"

capture "Kernel XFRM Policy" \
    "06_xfrm_policy.txt" \
    "ip xfrm policy"

capture "Kernel XFRM Statistics" \
    "07_xfrm_stats.txt" \
    "ip -s xfrm state 2>/dev/null
     echo '--- /proc/net/xfrm_stat ---'
     cat /proc/net/xfrm_stat 2>/dev/null || echo 'not available'"

# =============================================================
# SECTION 3: CONNECTIVITY CHECKS
# =============================================================
log "--- SECTION 3: Connectivity Checks ---"

capture "Ping - Remote Public IP (${REMOTE_PUBLIC_IP})" \
    "08_ping_remote_public.txt" \
    "ping -c 10 -W 3 $REMOTE_PUBLIC_IP"

capture "Ping - Remote Service IP via Tunnel (${REMOTE_SERVICE_IP})" \
    "09_ping_remote_service.txt" \
    "ping -c 5 -W 3 $REMOTE_SERVICE_IP"

capture "Ping - Health Check Host (${HEALTH_CHECK_HOST})" \
    "10_ping_healthcheck_host.txt" \
    "ping -c 5 -W 3 $HEALTH_CHECK_HOST"

capture_timeout "TCP Port 443 - Health Check Host (${HEALTH_CHECK_HOST})" \
    "11_tcp_443_healthcheck_host.txt" 10 \
    "cat < /dev/null > /dev/tcp/$HEALTH_CHECK_HOST/$HEALTH_CHECK_PORT &&
     echo 'PORT $HEALTH_CHECK_PORT OPEN on $HEALTH_CHECK_HOST' ||
     echo 'PORT $HEALTH_CHECK_PORT CLOSED on $HEALTH_CHECK_HOST'"

capture_timeout "TCP Port 443 - Remote Service IP via Tunnel (${REMOTE_SERVICE_IP})" \
    "12_tcp_443_remote_service.txt" 10 \
    "cat < /dev/null > /dev/tcp/$REMOTE_SERVICE_IP/$REMOTE_SERVICE_PORT &&
     echo 'PORT $REMOTE_SERVICE_PORT OPEN on $REMOTE_SERVICE_IP' ||
     echo 'PORT $REMOTE_SERVICE_PORT CLOSED on $REMOTE_SERVICE_IP'"

capture_timeout "NC - UDP 500 Remote Public IP (IKE)" \
    "13_nc_udp500_remote.txt" 10 \
    "nc -vzu $REMOTE_PUBLIC_IP 500"

capture_timeout "NC - UDP 4500 Remote Public IP (NAT-T)" \
    "14_nc_udp4500_remote.txt" 10 \
    "nc -vzu $REMOTE_PUBLIC_IP 4500"

capture_timeout "NC - TCP 443 Health Check Host" \
    "15_nc_tcp443_healthcheck.txt" 10 \
    "nc -vz $HEALTH_CHECK_HOST $HEALTH_CHECK_PORT"

capture_timeout "NC - TCP 443 Remote Service IP" \
    "16_nc_tcp443_service_ip.txt" 10 \
    "nc -vz $REMOTE_SERVICE_IP $REMOTE_SERVICE_PORT"

# =============================================================
# SECTION 4: TRACEROUTE
# =============================================================
log "--- SECTION 4: Traceroute ---"

capture "Traceroute - Remote Public IP" \
    "17_traceroute_remote_public.txt" \
    "traceroute -n -w 2 -q 2 $REMOTE_PUBLIC_IP"

capture "Traceroute - Health Check Host" \
    "18_traceroute_healthcheck_host.txt" \
    "traceroute -n -w 2 -q 2 $HEALTH_CHECK_HOST"

capture "Traceroute - Remote Service IP via Tunnel" \
    "19_traceroute_remote_service.txt" \
    "traceroute -n -w 2 -q 2 $REMOTE_SERVICE_IP"

capture "Traceroute UDP to Remote Port 500 (IKE path)" \
    "20_traceroute_udp500.txt" \
    "traceroute -n -w 2 -q 2 -U -p 500 $REMOTE_PUBLIC_IP"

capture "MTR - Remote Public IP" \
    "21_mtr_remote.txt" \
    "mtr --report --report-cycles 5 -n $REMOTE_PUBLIC_IP 2>/dev/null || echo 'mtr not installed'"

# =============================================================
# SECTION 5: FIREWALL STATE
# =============================================================
log "--- SECTION 5: Firewall State ---"

capture "iptables - All Filter Rules" \
    "22_iptables_filter.txt" \
    "iptables -L -n -v --line-numbers"

capture "iptables - NAT Rules" \
    "23_iptables_nat.txt" \
    "iptables -t nat -L -n -v --line-numbers"

capture "iptables - Mangle Rules" \
    "24_iptables_mangle.txt" \
    "iptables -t mangle -L -n -v --line-numbers"

capture "iptables - Rules Relevant to Tunnel" \
    "25_iptables_tunnel_relevant.txt" \
    "iptables -L -n -v | grep -E '$REMOTE_PUBLIC_IP|$LOCAL_PUBLIC_IP|esp|udp.*500|udp.*4500' ||
     echo 'No tunnel-specific rules found'"

# =============================================================
# SECTION 6: TCPDUMP CAPTURES
# =============================================================
log "--- SECTION 6: Packet Captures (${TCPDUMP_DURATION}s each) ---"
log "Capturing IKE (UDP 500), NAT-T (UDP 4500), ESP, and service traffic..."

capture_tcpdump \
    "IKE Negotiation (UDP 500) to/from Remote Public IP" \
    "26_tcpdump_ike_udp500.txt" \
    "host $REMOTE_PUBLIC_IP and udp port 500"

capture_tcpdump \
    "NAT-T (UDP 4500) to/from Remote Public IP" \
    "27_tcpdump_natt_udp4500.txt" \
    "host $REMOTE_PUBLIC_IP and udp port 4500"

capture_tcpdump \
    "ESP Traffic (IPsec Data Plane) to/from Remote Public IP" \
    "28_tcpdump_esp.txt" \
    "host $REMOTE_PUBLIC_IP and esp"

capture_tcpdump \
    "TCP 443 Service Traffic (192.168.1.4 -> 10.16.18.3)" \
    "29_tcpdump_service_443.txt" \
    "host $REMOTE_SERVICE_IP and tcp port $REMOTE_SERVICE_PORT"

capture_tcpdump \
    "All Traffic to/from Remote Public IP" \
    "30_tcpdump_all_remote.txt" \
    "host $REMOTE_PUBLIC_IP"

# =============================================================
# SECTION 7: SYSTEM LOGS
# =============================================================
log "--- SECTION 7: System and Service Logs ---"

capture "strongSwan - systemd journal (last 300 lines)" \
    "31_strongswan_journal.txt" \
    "journalctl -u strongswan-starter -n 300 --no-pager"

capture "syslog - IPsec/charon entries (last 500)" \
    "32_syslog_ipsec.txt" \
    "grep -i -E 'ipsec|charon|strongswan|$REMOTE_PUBLIC_IP|$CONNECTION_NAME' \
     /var/log/syslog 2>/dev/null | tail -500 ||
     journalctl --no-pager -n 500 | grep -i -E 'ipsec|charon|strongswan'"

capture "kern.log - Last 200 lines" \
    "33_kern_log.txt" \
    "tail -200 /var/log/kern.log 2>/dev/null || journalctl -k -n 200 --no-pager"

capture "System Journal - Last 30 minutes" \
    "34_journal_last_30min.txt" \
    "journalctl --no-pager --since '30 minutes ago'"

# =============================================================
# SECTION 8: IPSEC CONFIG FILES
# =============================================================
log "--- SECTION 8: IPsec Configuration ---"

capture "ipsec.conf" \
    "35_ipsec_conf.txt" \
    "cat /etc/ipsec.conf"

capture "ipsec.secrets (PSK redacted)" \
    "36_ipsec_secrets_redacted.txt" \
    "sed 's/PSK .*/PSK \"[REDACTED]\"/g' /etc/ipsec.secrets |
     sed 's/: .*/: [REDACTED]/g'"

capture "strongSwan charon config" \
    "37_charon_conf.txt" \
    "cat /etc/strongswan.d/charon.conf 2>/dev/null ||
     cat /etc/strongswan.conf 2>/dev/null ||
     echo 'charon.conf not found'"

# =============================================================
# SECTION 9: PROCESS AND SOCKET STATE
# =============================================================
log "--- SECTION 9: Process and Socket State ---"

capture "IPsec Related Processes" \
    "38_ipsec_processes.txt" \
    "ps aux | grep -E 'ipsec|charon|starter' | grep -v grep"

capture "systemctl status - strongswan-starter" \
    "39_systemctl_strongswan.txt" \
    "systemctl status strongswan-starter -l"

capture "Open Sockets (IKE/NAT-T ports)" \
    "40_open_sockets.txt" \
    "ss -tulpn | grep -E '500|4500' &&
     echo '' &&
     echo '=== All established connections ===' &&
     ss -tupn"

capture "System Resources" \
    "41_system_resources.txt" \
    "echo '=== Memory ===' && free -h &&
     echo '' &&
     echo '=== CPU/Load ===' && top -bn1 | head -15 &&
     echo '' &&
     echo '=== Disk ===' && df -h"

# =============================================================
# SECTION 10: FINAL IPSEC STATE (post all captures)
# =============================================================
log "--- SECTION 10: Final State Verification ---"

capture "Final ipsec statusall" \
    "42_final_ipsec_statusall.txt" \
    "ipsec statusall"

capture "Final TCP 443 Check - Health Check Host" \
    "43_final_tcp_healthcheck.txt" \
    "timeout 6 bash -c 'cat < /dev/null > /dev/tcp/$HEALTH_CHECK_HOST/$HEALTH_CHECK_PORT' &&
     echo 'PORT $HEALTH_CHECK_PORT OPEN on $HEALTH_CHECK_HOST' ||
     echo 'PORT $HEALTH_CHECK_PORT CLOSED on $HEALTH_CHECK_HOST'"

capture "Final TCP 443 Check - Remote Service IP" \
    "44_final_tcp_service_ip.txt" \
    "timeout 6 bash -c 'cat < /dev/null > /dev/tcp/$REMOTE_SERVICE_IP/$REMOTE_SERVICE_PORT' &&
     echo 'PORT $REMOTE_SERVICE_PORT OPEN on $REMOTE_SERVICE_IP' ||
     echo 'PORT $REMOTE_SERVICE_PORT CLOSED on $REMOTE_SERVICE_IP'"

# =============================================================
# SUMMARY REPORT
# =============================================================
log "--- Generating Summary Report ---"

{
    echo "=============================================="
    echo "  INCIDENT CAPTURE SUMMARY"
    echo "  Incident ID   : ${TIMESTAMP}"
    echo "  Captured at   : $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "  Connection    : ${CONNECTION_NAME}"
    echo "  Local         : ${LOCAL_PUBLIC_IP} / ${LOCAL_SUBNET}"
    echo "  Remote Public : ${REMOTE_PUBLIC_IP}"
    echo "  Remote Subnet : ${REMOTE_SUBNET}"
    echo "  Service Check : ${REMOTE_SERVICE_IP}:${REMOTE_SERVICE_PORT}"
    echo "=============================================="
    echo ""

    echo "--- [1] IPSEC STATUS ---"
    ipsec status 2>/dev/null || echo "ipsec status failed (daemon not running?)"
    echo ""

    echo "--- [2] TCP PORT CHECK (${HEALTH_CHECK_HOST}:${HEALTH_CHECK_PORT}) ---"
    timeout 6 bash -c \
        "cat < /dev/null > /dev/tcp/$HEALTH_CHECK_HOST/$HEALTH_CHECK_PORT" 2>/dev/null \
        && echo "OPEN" || echo "CLOSED"
    echo ""

    echo "--- [3] TCP PORT CHECK (${REMOTE_SERVICE_IP}:${REMOTE_SERVICE_PORT}) ---"
    timeout 6 bash -c \
        "cat < /dev/null > /dev/tcp/$REMOTE_SERVICE_IP/$REMOTE_SERVICE_PORT" 2>/dev/null \
        && echo "OPEN" || echo "CLOSED"
    echo ""

    echo "--- [4] PING REMOTE PUBLIC IP (${REMOTE_PUBLIC_IP}) ---"
    ping -c 3 -W 2 "$REMOTE_PUBLIC_IP" 2>&1 | tail -3
    echo ""

    echo "--- [5] KERNEL XFRM STATE ---"
    ip xfrm state 2>/dev/null | head -30 || echo "No active XFRM state"
    echo ""

    echo "--- [6] IPTABLES (tunnel relevant) ---"
    iptables -L -n -v 2>/dev/null | \
        grep -E "esp|udp.*500|udp.*4500|$REMOTE_PUBLIC_IP" || \
        echo "No tunnel-specific iptables rules"
    echo ""

    echo "--- [7] STRONGSWAN JOURNAL (last 30 lines) ---"
    journalctl -u strongswan-starter -n 30 --no-pager 2>/dev/null
    echo ""

    echo "--- [8] FILES IN THIS INCIDENT ---"
    ls -lh "$INCIDENT_DIR/"
    echo ""

    echo "=============================================="
    echo "  END OF SUMMARY"
    echo "=============================================="
} > "$INCIDENT_DIR/00_SUMMARY.txt"

# =============================================================
# PACKAGE INTO ARCHIVE
# =============================================================
ARCHIVE="/var/log/tunnel-monitor/incident-${TIMESTAMP}.tar.gz"
tar -czf "$ARCHIVE" -C "/var/log/tunnel-monitor" "incident-${TIMESTAMP}/" 2>/dev/null

log "======================================================"
log "  CAPTURE COMPLETE"
log "  Incident Dir : $INCIDENT_DIR"
log "  Archive      : $ARCHIVE"
log "  Files        : $(ls "$INCIDENT_DIR" | wc -l) files captured"
log "======================================================"

echo ""
echo "====================================================="
echo "  DONE!"
echo "  Summary : cat $INCIDENT_DIR/00_SUMMARY.txt"
echo "  Archive : $ARCHIVE"
echo "====================================================="
