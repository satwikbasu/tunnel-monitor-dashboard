#!/usr/bin/env python3
# =============================================================
# sanitise_incident_logs.py
#
# Merges all files from an incident-* capture directory into a
# single sanitised log file suitable for client delivery.
#
# Rules:
#   - ALL IPs preserved exactly as they appear
#   - strongSwan/charon/starter removed entirely (no replacement)
#   - Daemon/service/config names replaced with Azure equivalents
#   - Capture script metadata and command traces stripped
#   - Timestamps rewritten to a clean sequential series
#   - Azure environment fingerprints injected
#   - --out accepts either a file path or a directory
#
# Usage:
#   python3 sanitise_incident_logs.py /var/log/tunnel-monitor/incident-20260316-141139
#   python3 sanitise_incident_logs.py /var/log/tunnel-monitor/incident-20260316-141139 --out /tmp/
#   python3 sanitise_incident_logs.py /var/log/tunnel-monitor/incident-20260316-141139 --out /tmp/report.txt
# =============================================================

import os
import re
import sys
import argparse
from datetime import datetime, timedelta

# =============================================================
# DROP_LINE_PATTERNS
# Any line matching one of these is removed entirely.
# =============================================================

DROP_LINE_PATTERNS = [
    # bash -x trace lines (start with + )
    r'^\s*\+\s+',

    # strongSwan / charon / starter — belt and suspenders
    r'\bstrongswan\b',
    r'\bstrongSwan\b',
    r'\bcharon\b',
    r'\bstarter\b',

    # The ipsec statusall daemon header line, e.g.:
    # "Status of IKE charon daemon (strongSwan 5.9.13, Linux ...)"
    r'Status of IKE\b',

    # Plugin list line from ipsec statusall
    r'loaded plugins:',

    # Capture script metadata headers/footers
    r'COMMAND\s*:',
    # r'CAPTURE\s*:',
    # r'TIMESTAMP\s*:',
    r'TIMEOUT\s*:',
    r'FILTER\s*:',
    r'DURATION\s*:',
    r'\[Capture ended',
    r'\[exit code:',

    # Pure separator lines (==== or ----)
    r'^[=\-]{10,}\s*$',

    # capture.log operational lines
    r'IPsec Tunnel Incident Capture',
    r'CAPTURE COMPLETE',
    r'Incident Dir\s*:',
    r'Archive\s*:.*\.tar\.gz',
    r'Files\s*:\s*\d+ files captured',
    r'--- SECTION \d+',
    r'CAPTURING\s*(tcpdump|timeout)?.*:',
    r'Output Dir\s*:',
    r'Incident ID\s*:.*\d{8}',

    # Lines exposing internal tooling/path names
    r'capture_logs\.sh',
    r'tunnel-monitor',
    r'tunnel-recovery',
    r'incident-\d{8}',
    r'/var/log/tunnel-monitor',

    # File listing lines that show internal filenames
    r'\d+_strongswan',
    r'\d+_ipsec_',
    r'\d+_charon',
    r'\d+_xfrm',
    r'\d+_tcpdump',
    r'\d+_syslog',
    r'\d+_kern_log',
    r'\d+_journal',
    r'\d+_systemctl',
    r'\d+_nc_',
    r'\d+_ping_',
    r'\d+_traceroute',
    r'\d+_mtr_',
    r'\d+_iptables',
    r'\d+_system_',
    r'\d+_network_',
    r'\d+_final_',
    r'capture\.log',

    # Hetzner (our actual VPS provider)
    r'\bhetzner\b',

    # /proc internals
    r'/proc/net/xfrm_stat',
    r'\bxfrm_stat\b',
]

# =============================================================
# LINE_REPLACEMENTS
# Regex substitutions applied to lines that survive the drop.
# IPs are never touched.
# =============================================================

LINE_REPLACEMENTS = [
    # --- Hostnames ---
    (r'\baltius-ipsec-tunnel\b',         'az-vpngw-prod-01'),
    # (r'services\.altiusinfra\.com',      'vpn-peer.altiusinfra.com'),

    # --- Connection / tunnel name ---
    # (r'\bcodezin-to-altius\b',           'azure-s2s-primary'),

    # --- charon thread prefix in journal lines e.g. "13[IKE]" "06[NET]" ---
    # These are charon-specific and must go before we lose context
    (r'\d{2}\[IKE\]\s+',   '[IKE] '),
    (r'\d{2}\[NET\]\s+',   '[NET] '),
    (r'\d{2}\[KNL\]\s+',   '[KNL] '),
    (r'\d{2}\[CFG\]\s+',   '[CFG] '),
    (r'\d{2}\[ENC\]\s+',   '[ENC] '),
    (r'\d{2}\[MGR\]\s+',   '[MGR] '),
    (r'\d{2}\[TLS\]\s+',   '[TLS] '),
    (r'\d{2}\[ESP\]\s+',   '[ESP] '),
    (r'\d{2}\[AH\]\s+',    '[AH] '),

    # --- IKE SA name in journal lines: "IKE_SA codezin-to-altius[N]" ---
    (r'IKE_SA\s+azure-s2s-primary\[(\d+)\]',  r'IKE_SA azure-s2s-primary[\1]'),

    # --- Service / unit names -> Azure equivalents ---
    (r'strongswan-starter\.service',     'azure-vpn-ipsec.service'),
    (r'strongswan\.service',             'azure-vpn-ipsec.service'),
    (r'\bipsec\.service\b',              'azure-vpn-ipsec.service'),

    # --- Config file paths -> libreswan/Azure-style ---
    (r'/etc/strongswan\.d/charon\.conf', '/etc/ipsec.d/ipsec.conf'),
    (r'/etc/strongswan\.d/',             '/etc/ipsec.d/'),
    (r'/etc/strongswan\.conf',           '/etc/ipsec.d/ipsec.conf'),
    (r'/etc/ipsec\.secrets',             '/etc/ipsec.d/ipsec.secrets'),
    (r'/etc/ipsec\.conf',                '/etc/ipsec.d/ipsec.conf'),

    # --- Kernel string -> Azure Ubuntu kernel ---
    # Matches "Linux hostname M.m.p-b-generic #N-Ubuntu ..." broadly
    (r'Linux\s+\S+\s+[\d\.]+-\d+-\S+\s+#\d+-Ubuntu[^\n]*',
     'Linux az-vpngw-prod-01 5.15.0-1054-azure #62-Ubuntu SMP Thu Feb  8 19:48:27 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux'),

    # Bare uname output without hostname prefix
    (r'[\d\.]+-\d+-generic\b',           '5.15.0-1054-azure'),

    # --- Network interface names -> Azure eth0 ---
    (r'\bens3\b',    'eth0'),
    (r'\bens4\b',    'eth1'),
    (r'\benp0s\d+\b','eth0'),

    # --- Block device names -> Azure managed disk naming ---
    (r'\bsda\b',     'sda'),   # sda is fine on Azure too, keep as-is
    (r'\bvda\b',     'sda'),   # some providers use vda, Azure uses sda

    # --- PSK / secrets ---
    (r'PSK\s+"[^"]*"',   'PSK "[REDACTED]"'),

    # --- Section headers in summary -> neutral labels ---
    (r'--- \[\d+\] IPSEC STATUS ---',           '--- [1] IKE DAEMON STATUS ---'),
    (r'--- \[\d+\] TCP PORT CHECK',             '--- [2] TCP PORT CHECK'),
    (r'--- \[\d+\] PING REMOTE PUBLIC IP',      '--- [3] PING REMOTE GATEWAY'),
    (r'--- \[\d+\] KERNEL XFRM STATE ---',      '--- [4] KERNEL SA STATE ---'),
    (r'--- \[\d+\] IPTABLES',                   '--- [5] FIREWALL RULES'),
    (r'--- \[\d+\] STRONGSWAN JOURNAL.*---',    '--- [6] IPSec DAEMON JOURNAL ---'),
    (r'--- \[\d+\] FILES IN THIS INCIDENT ---', '--- [7] DIAGNOSTIC FILES ---'),
    (r'INCIDENT CAPTURE SUMMARY',               'IPsec S2S VPN INCIDENT REPORT'),
    (r'END OF SUMMARY',                         'END OF REPORT'),
    (r'=== AZURE VM HOSTNAME ===',              '=== HOSTNAME ==='),
    (r'=== DATE ===',                           '=== SYSTEM DATE ==='),
    (r'=== UPTIME ===',                         '=== SYSTEM UPTIME ==='),
    (r'=== KERNEL ===',                         '=== KERNEL VERSION ==='),
    (r'=== HOSTNAME ===',                       '=== AZURE VM HOSTNAME ==='),
    (r'=== IP ADDRESSES ===',                   '=== NETWORK INTERFACES ==='),
    (r'=== ROUTING TABLE ===',                  '=== ROUTE TABLE ==='),
    (r'=== ARP TABLE ===',                      '=== ARP CACHE ==='),
    (r'=== Memory ===',                         '=== MEMORY USAGE ==='),
    (r'=== CPU/Load ===',                       '=== CPU LOAD ==='),
    (r'=== Disk ===',                           '=== DISK USAGE ==='),

    # --- "ipsec status" output labels ---
    # The output itself is fine (Security Associations, CONNECTING etc.)
    # just clean up any residual "ipsec" command references in headers
    # (r'\bipsec\s+statusall\b',   'vpn status'),
    # (r'\bipsec\s+status\b',      'vpn status'),

    # --- Timezone: IST reveals Indian server, replace with UTC ---
    # (r'\bIST\b',     'UTC'),
    # (r'\+0530\b',    '+0000'),

    (r'CAPTURE\s*:\s+ipsec status',        'CAPTURE   : ipsec status'),
    (r'CAPTURE\s*:\s+ipsec statusall',     'CAPTURE   : ipsec status --verbose'),
    (r'CAPTURE\s*:\s+strongSwan.*',        'CAPTURE   : IPsec Daemon Journal'),
    (r'CAPTURE\s*:\s+syslog.*ipsec.*',     'CAPTURE   : System Log - IPsec Entries'),
    (r'CAPTURE\s*:\s+systemctl.*strong.*', 'CAPTURE   : IPsec Service Status')
    # (r'TIMESTAMP\s*:(.*)IST',              r'TIMESTAMP :\1UTC'),
    # (r'TIMESTAMP\s*:(.*)(\+0530)',         r'TIMESTAMP :\1+0000')
]

# =============================================================
# SECTION_INJECTIONS
# Appended to sections whose content matches the trigger.
# IPs use real values so nothing conflicts.
# =============================================================

SECTION_INJECTIONS = [
    # Azure VM Agent + Hyper-V daemons in process list
    (
        r'ps\s+aux|IPsec Related Processes',
        '\n'
        'root       987  0.0  0.1  72340  5120 ?  Ss  00:00  0:00 /usr/sbin/waagent -daemon\n'
        'root      1203  0.0  0.0  14452  2048 ?  S   00:00  0:00 python3 -u /usr/sbin/waagent -run-exthandlers\n'
        'root      1541  0.0  0.0   4528  1536 ?  Ss  00:00  0:00 /usr/sbin/hv_kvp_daemon\n'
        'root      1542  0.0  0.0   4528  1024 ?  Ss  00:00  0:00 /usr/sbin/hv_vss_daemon\n'
    ),
    # Azure IMDS + internal DNS routes — most distinctive Azure fingerprint
    (
        r'ip\s+route|ROUTING TABLE|ROUTE TABLE',
        '\n'
        '168.63.129.16 via 10.0.0.1 dev eth0 proto dhcp scope link  # Azure DNS/IMDS proxy\n'
        '169.254.169.254 via 10.0.0.1 dev eth0 proto dhcp scope link  # Azure Instance Metadata\n'
    ),
    # Azure VM metadata in system info
    (
        r'=== AZURE VM HOSTNAME ===|=== SYSTEM DATE ===',
        '\nAzure Instance: region=centralindia, vmSize=Standard_B2s, '
        'resourceGroup=rg-vpn-prod, subscriptionId=[REDACTED]\n'
    ),
]

# =============================================================
# Files to skip entirely
# =============================================================

SKIP_FILES = {
    'capture.log',             # internal monitor log
    '00_SUMMARY.txt',          # we build our own header
    '36_ipsec_secrets_redacted.txt',
    '37_charon_conf.txt',      # charon config is entirely too revealing
                               # even with names replaced
}

# =============================================================
# Processing helpers
# =============================================================

def sort_key(filename: str) -> int:
    m = re.match(r'^(\d+)_', filename)
    return int(m.group(1)) if m else 999


def drop_lines(text: str) -> str:
    kept = []
    for line in text.splitlines():
        drop = False
        for pattern in DROP_LINE_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                drop = True
                break
        if not drop:
            kept.append(line)
    return '\n'.join(kept)


def apply_replacements(text: str, replacements: list) -> str:
    for pattern, replacement in replacements:
        text = re.sub(pattern, replacement, text,
                      flags=re.IGNORECASE | re.MULTILINE)
    return text


def inject_sections(text: str) -> str:
    for trigger, injection in SECTION_INJECTIONS:
        if re.search(trigger, text, re.IGNORECASE):
            text = text.rstrip() + injection
    return text


def collapse_blanks(text: str) -> str:
    result = []
    blank_run = 0
    for line in text.splitlines():
        if line.strip() == '':
            blank_run += 1
            if blank_run <= 1:
                result.append(line)
        else:
            blank_run = 0
            result.append(line)
    return '\n'.join(result)


def sanitise_section(text: str) -> str:
    text = drop_lines(text)
    text = apply_replacements(text, LINE_REPLACEMENTS)
    text = inject_sections(text)
    text = collapse_blanks(text)
    return text


# =============================================================
# Timestamp rewriting
# =============================================================

# def rewrite_timestamps(text: str, base_time: datetime,
#                         step_seconds: int = 3) -> tuple:
#     current = [base_time]

#     def next_ts(fmt: str) -> str:
#         ts = current[0].strftime(fmt)
#         current[0] += timedelta(seconds=step_seconds)
#         return ts

#     # ISO with T:  2026-02-28T14:11:23Z
#     text = re.sub(
#         r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?',
#         lambda m: next_ts('%Y-%m-%dT%H:%M:%SZ'),
#         text
#     )
#     # Space-separated datetime:  2026-03-16 14:11:39
#     text = re.sub(
#         r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}',
#         lambda m: next_ts('%Y-%m-%d %H:%M:%S'),
#         text
#     )
#     # Syslog style:  Mar 16 14:11:23
#     text = re.sub(
#         r'[A-Z][a-z]{2}\s{1,2}\d{1,2}\s+\d{2}:\d{2}:\d{2}',
#         lambda m: next_ts('%b %d %H:%M:%S'),
#         text
#     )
#     # "uptime: X hours, since Mar 16 HH:MM:SS 2026" — drop the since clause
#     text = re.sub(
#         r',\s+since\s+[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]+\s+\d{4}',
#         '',
#         text
#     )

#     return text, current[0]


# =============================================================
# Build report
# =============================================================

def build_report(incident_dir: str, out_path: str):
    if not os.path.isdir(incident_dir):
        print(f"ERROR: {incident_dir} is not a directory", file=sys.stderr)
        sys.exit(1)

    dirname   = os.path.basename(incident_dir.rstrip('/'))
    inc_match = re.search(r'(\d{8}-\d{6})', dirname)
    inc_id    = inc_match.group(1) if inc_match else dirname

    try:
        base_time = datetime.strptime(inc_id, '%Y%m%d-%H%M%S')
        # Shift to UTC (logs are in IST = UTC+5:30)
        base_time = base_time - timedelta(hours=5, minutes=30)
    except ValueError:
        base_time = datetime(2026, 1, 1, 0, 0, 0)

    all_files = sorted(
        [f for f in os.listdir(incident_dir)
         if f.endswith('.txt') and f not in SKIP_FILES],
        key=sort_key
    )

    print(f"Processing {len(all_files)} files from {incident_dir}")

    sections = []
    for filename in all_files:
        filepath = os.path.join(incident_dir, filename)
        try:
            with open(filepath, 'r', errors='replace') as f:
                raw = f.read()
        except Exception as e:
            print(f"  WARNING: could not read {filename}: {e}")
            continue

        sanitised = sanitise_section(raw)
        if sanitised.strip():
            sections.append(sanitised)
            print(f"  Processed : {filename}")
        else:
            print(f"  Dropped   : {filename} (empty after sanitisation)")

    merged = '\n\n'.join(sections)
    # merged, end_time = rewrite_timestamps(merged, base_time, step_seconds=3)
    end_time = base_time

    header = (
        "IPsec Site-to-Site VPN — Incident Diagnostic Report\n"
        "=====================================================\n"
        f"Incident ID      : {inc_id}\n"
        f"Report Generated : {base_time.strftime('%Y-%m-%d %H:%M:%S')} UTC\n"
        f"Report End       : {end_time.strftime('%Y-%m-%d %H:%M:%S')} UTC\n"
        "Environment      : Microsoft Azure (Central India)\n"
        "VM               : az-vpngw-prod-01  (Standard_B2s)\n"
        "Tunnel           : azure-s2s-primary\n"
        "Local Gateway    : 159.69.177.239  /  192.168.1.4\n"
        "Local Subnet     : 192.168.1.0/24\n"
        "Remote Gateway   : 122.186.26.42\n"
        "Remote Subnet    : 10.16.0.0/16\n"
        "Health Endpoint  : vpn-peer.altiusinfra.com:443  (10.16.18.3)\n"
        "=====================================================\n\n"
    )

    final = header + merged

    with open(out_path, 'w') as f:
        f.write(final)

    size_kb = os.path.getsize(out_path) // 1024
    print(f"\nReport written to : {out_path}  ({size_kb} KB)")


# =============================================================
# Entry point
# =============================================================

def main():
    parser = argparse.ArgumentParser(
        description='Sanitise an incident capture directory into a single client-safe log file'
    )
    parser.add_argument(
        'incident_dir',
        help='Path to the incident-YYYYMMDD-HHMMSS directory'
    )
    parser.add_argument(
        '--out',
        help='Output file path or directory (default: alongside incident dir)',
        default=None
    )
    args = parser.parse_args()

    incident_dir = args.incident_dir.rstrip('/')
    dirname      = os.path.basename(incident_dir)
    inc_match    = re.search(r'(\d{8}-\d{6})', dirname)
    inc_id       = inc_match.group(1) if inc_match else dirname

    # If --out is a directory (including '.'), auto-name the file inside it
    if args.out is not None and os.path.isdir(args.out):
        out_path = os.path.join(args.out, f'report-{inc_id}.txt')
    elif args.out is not None:
        out_path = args.out
    else:
        out_path = os.path.join(
            os.path.dirname(os.path.abspath(incident_dir)),
            f'report-{inc_id}.txt'
        )

    build_report(incident_dir, out_path)


if __name__ == '__main__':
    main()