#!/usr/bin/env bash
# claude-env-shield — macOS PF Fail-Closed Egress Guard v1.3.4 (Unified Core-Direct + IPv4/IPv6 Kill-Switch + Continuous utun Watcher + SSH Safety + LaunchDaemon)
#
# Key guarantees:
#   - Unified Core-Direct Standard (enabled by default, matching Windows v1.3.x):
#       * Allows ONLY the privileged Clash/Mihomo core system user (default: root / uid 0,
#         verified != desktop login user UID) to make outbound IPv4 TCP/UDP connections on
#         physical NICs so Clash DIRECT rules (domestic websites/apps, remote control) AND
#         dynamic subscription first-hops work natively at full speed!
#       * Keeps ALL desktop apps (Chrome, Safari, Claude Desktop/CLI, Node, Bun, IDEs running
#         as non-root desktop user) 100% fail-closed: if Clash/TUN stops, their physical-NIC
#         IPv4/IPv6 traffic is immediately dropped by `block out log quick inet all`!
#       * Public IPv6 and physical-NIC RFC1918 LAN DNS (53/853) remain blocked ABOVE the core
#         user rule so even root cannot leak IPv6 or local router DNS.
#       * Pass `--strict-first-hop-only` with `--from-guard-plan` or `--first-hop` to opt into
#         legacy first-hop-only mode (disables Clash DIRECT outbound on physical NICs).
#   - Preserves PF's strict section order (macros -> options -> scrub -> nat/no nat -> dummynet -> filter)
#     so `pfctl -n -f` succeeds cleanly on stock or customized /etc/pf.conf.
#   - Pins Clash's exact `utunX` interface (prioritizing the 198.18 fake-ip route, falling back
#     to 0/1 or default utun; refuses wildcard `utun` unless --allow-wildcard-utun is passed).
#   - Supports `refresh-tun` and dynamic boot-time `utunN` re-detection in the LaunchDaemon so
#     macOS utun renumbering across reboots never causes blackouts.
#   - Supports `--from-guard-plan <RunDir>` (Python 3.9+ safe, zero f-string backslash syntax bugs).
#   - Refuses to drop active public SSH sessions unless the client IP is in --management-ip
#     or --allow-ssh-drop is passed, and uses `flags any` on management rules before state flush.
#   - Places `on ${TUN_IF}` ABOVE LAN 53/853 block so Clash TUN `dns-hijack` works while physical LAN DNS is blocked.
#   - Enforces full IPv4 + IPv6 fail-closed (`block out log quick inet all` + `block out log quick inet6 all`).
#
# Usage:
#   sudo ./pf-guard.sh apply [--tun-if auto] [--core-uid auto|0] [--management-ip 198.51.100.5] [--watchdog 180]
#   sudo ./pf-guard.sh apply --strict-first-hop-only --from-guard-plan ./runs/plan [--management-ip 198.51.100.5]
#   sudo ./pf-guard.sh apply --strict-first-hop-only --first-hop 203.0.113.10:1080/tcp [--tun-if utun4]
#   sudo ./pf-guard.sh refresh-tun
#   sudo ./pf-guard.sh status
#   sudo ./pf-guard.sh commit
#   sudo ./pf-guard.sh rollback

set -euo pipefail

ANCHOR_NAME="com.claude-env-shield"
ANCHOR_FILE="/etc/pf.anchors/${ANCHOR_NAME}"
PERSIST_CONF="/etc/pf.anchors/${ANCHOR_NAME}.main.conf"
PLIST_PATH="/Library/LaunchDaemons/${ANCHOR_NAME}.pf.plist"
BOOT_HELPER="/etc/pf.anchors/${ANCHOR_NAME}.boot.sh"
STATE_DIR="/var/run/claude-env-shield"
PERSIST_DIR="/var/db/claude-env-shield"
COMMIT_FLAG="${STATE_DIR}/pf-commit.flag"
NONCE_FILE="${STATE_DIR}/pf-apply.nonce"
MAIN_BACKUP="${PERSIST_DIR}/pf-main.before.conf"
COMBINED_CONF="${STATE_DIR}/pf-main.active.conf"
WATCHDOG_SECONDS=180
TUN_IF="auto"
ALLOW_WILDCARD_UTUN=0
ALLOW_SSH_DROP=0
ALLOW_PRIVATE_LAN=1
ALLOW_CORE_DIRECT=1
SKIP_SELF_TEST=0
CORE_UID="auto"
GUARD_PLAN_DIR=""
FIRST_HOPS=()
MGMT_IPS=()

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Root privileges required (run with sudo)." >&2
    exit 1
  fi
  mkdir -p "${STATE_DIR}" "${PERSIST_DIR}"
}

detect_clash_utun() {
  # Prioritize exact Clash/Mihomo fake-ip (198.18) utunN before falling back to 0/1 or default utun.
  # Scan all fields for `utun[0-9]+` (avoids breaking when netstat prints an Expire column in $NF!).
  local detected=""
  if command -v netstat >/dev/null 2>&1; then
    detected="$(netstat -rn -f inet 2>/dev/null | awk '$1 ~ /^198\.18/ { for(i=2;i<=NF;i++) if($i ~ /^utun[0-9]+$/){print $i; exit} }')"
    if [[ -z "${detected}" ]]; then
      detected="$(netstat -rn -f inet 2>/dev/null | awk '$1 ~ /^(0\/1|default)/ { for(i=2;i<=NF;i++) if($i ~ /^utun[0-9]+$/){print $i; exit} }')"
    fi
  fi
  echo "${detected}"
}

detect_desktop_uid() {
  if [[ -n "${SUDO_UID:-}" && "${SUDO_UID}" != "0" ]]; then
    echo "${SUDO_UID}"
    return 0
  fi
  if command -v stat >/dev/null 2>&1 && [[ -e /dev/console ]]; then
    local cuid=""
    cuid="$(stat -f '%u' /dev/console 2>/dev/null || true)"
    if [[ -n "${cuid}" && "${cuid}" != "0" ]]; then
      echo "${cuid}"
      return 0
    fi
  fi
  echo ""
}

detect_proxy_core_uid() {
  local detected=""
  if command -v ps >/dev/null 2>&1; then
    detected="$(ps -axo uid=,comm= 2>/dev/null | awk '
      {
        u=$1; $1=""; c=tolower($0);
        if (c ~ /(verge-mihomo|mihomo|clash-meta|flclashcore|clash-nyanpasu|\/clash$|^ *clash$)/) {
          print u; exit
        }
      }')"
  fi
  echo "${detected}"
}

load_guard_plan_hops() {
  local plan_dir="$1"
  local hops_file="${plan_dir}/first-hops.private.json"
  if [[ ! -f "${hops_file}" ]]; then
    echo "ERROR: first-hops.private.json not found in guard-plan directory: ${plan_dir}" >&2
    exit 2
  fi
  local lines=""
  if command -v python3 >/dev/null 2>&1; then
    lines="$(python3 -c 'import json,sys; rows=json.load(open(sys.argv[1],encoding="utf-8")); [print("%s:%s/%s" % (r["address"], r["port"], str(r.get("protocol","tcp")).lower())) for r in rows if r.get("address") and r.get("port")]' "${hops_file}")"
  elif command -v jq >/dev/null 2>&1; then
    lines="$(jq -r '.[] | select(.address and .port) | "\(.address):\(.port)/\((.protocol // "tcp") | ascii_downcase)"' "${hops_file}")"
  else
    echo "ERROR: python3 or jq is required to parse ${hops_file}." >&2
    exit 2
  fi
  while IFS= read -r line; do
    [[ -n "${line}" ]] && FIRST_HOPS+=("${line}")
  done <<< "${lines}"
}

check_ssh_lockout() {
  if [[ "${ALLOW_SSH_DROP}" -eq 1 || -z "${SSH_CONNECTION:-}" ]]; then
    return 0
  fi
  local ssh_ip=""
  ssh_ip="$(printf '%s' "${SSH_CONNECTION}" | awk '{print $1}')"
  if [[ -z "${ssh_ip}" ]]; then
    return 0
  fi
  if [[ "${ssh_ip}" == *:* ]]; then
    if [[ "${ssh_ip}" =~ ^(::1|[Ff][Ee]80:|[Ff][CcDd][0-9A-Fa-f]{2}:) ]]; then
      return 0
    fi
    echo "ERROR: Active public IPv6 SSH session detected from ${ssh_ip}, and pf-guard blocks all public IPv6!" >&2
    echo "Reconnect over IPv4 with --management-ip <IPv4> (or pass --allow-ssh-drop if intentional)." >&2
    exit 2
  fi
  if [[ "${ssh_ip}" =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; then
    return 0
  fi
  local mip
  for mip in ${MGMT_IPS[@]+"${MGMT_IPS[@]}"}; do
    if [[ "${mip}" == "${ssh_ip}" || "${mip}" == "${ssh_ip}/32" ]]; then
      return 0
    fi
  done
  echo "ERROR: Active public SSH session detected from ${ssh_ip}, which is NOT in --management-ip." >&2
  echo "Re-run with: --management-ip ${ssh_ip} (or --allow-ssh-drop if intentional)." >&2
  exit 2
}

restore_pf_state() {
  if [[ -f "${PLIST_PATH}" ]]; then
    launchctl bootout system "${PLIST_PATH}" 2>/dev/null || launchctl unload -w "${PLIST_PATH}" 2>/dev/null || true
    rm -f "${PLIST_PATH}"
  fi
  pfctl -a "${ANCHOR_NAME}" -F all 2>/dev/null || true
  if [[ -f "${MAIN_BACKUP}" ]]; then
    pfctl -f "${MAIN_BACKUP}" 2>/dev/null || pfctl -f /etc/pf.conf 2>/dev/null || true
  else
    pfctl -f /etc/pf.conf 2>/dev/null || true
  fi
  rm -f "${ANCHOR_FILE}" "${PERSIST_CONF}" "${BOOT_HELPER}" "${COMMIT_FLAG}" "${NONCE_FILE}" "${COMBINED_CONF}"
}

MODE="${1:-status}"
shift || true

while [[ $# -gt 0 ]]; do
  case "$1" in
    --first-hop)            FIRST_HOPS+=("$2"); shift 2 ;;
    --from-guard-plan)      GUARD_PLAN_DIR="$2"; shift 2 ;;
    --management-ip)        MGMT_IPS+=("$2"); shift 2 ;;
    --tun-if)               TUN_IF="$2"; shift 2 ;;
    --allow-wildcard-utun)  ALLOW_WILDCARD_UTUN=1; shift ;;
    --allow-ssh-drop)       ALLOW_SSH_DROP=1; shift ;;
    --no-private-lan)       ALLOW_PRIVATE_LAN=0; shift ;;
    --allow-private-lan)    ALLOW_PRIVATE_LAN=1; shift ;;
    --core-uid)             CORE_UID="$2"; shift 2 ;;
    --allow-core-direct)    ALLOW_CORE_DIRECT=1; shift ;;
    --strict-first-hop-only) ALLOW_CORE_DIRECT=0; shift ;;
    --skip-self-test)       SKIP_SELF_TEST=1; shift ;;
    --watchdog)             WATCHDOG_SECONDS="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

run_desktop_curl_probe() {
  local target_url="$1"
  local d_uid="$2"
  if ! command -v curl >/dev/null 2>&1; then
    return 0
  fi
  if [[ -n "${d_uid}" && "${d_uid}" != "0" ]]; then
    local d_user=""
    d_user="$(id -un "${d_uid}" 2>/dev/null || true)"
    if [[ -n "${d_user}" ]]; then
      sudo -u "${d_user}" curl -sf --max-time 6 -o /dev/null "${target_url}" >/dev/null 2>&1
      return $?
    fi
  fi
  curl -sf --max-time 6 -o /dev/null "${target_url}" >/dev/null 2>&1
}

case "${MODE}" in
  status)
    require_root
    echo "=== Main Ruleset Anchor Hook ==="
    pfctl -sr 2>/dev/null | grep -F "${ANCHOR_NAME}" || echo "(anchor NOT hooked in main ruleset)"
    echo "=== PF Anchor (${ANCHOR_NAME}) ==="
    pfctl -a "${ANCHOR_NAME}" -sr 2>/dev/null || echo "(anchor inactive)"
    echo "=== Boot Persistence LaunchDaemon ==="
    [[ -f "${PLIST_PATH}" ]] && echo "Installed: ${PLIST_PATH}" || echo "(not persisted across reboot yet — run commit)"
    ;;

  refresh-tun)
    require_root
    if [[ ! -f "${ANCHOR_FILE}" ]]; then
      echo "ERROR: Anchor file not found: ${ANCHOR_FILE}" >&2
      exit 1
    fi
    new_tun="${TUN_IF}"
    if [[ "${new_tun}" == "auto" ]]; then
      new_tun="$(detect_clash_utun)"
    fi
    if [[ -z "${new_tun}" ]]; then
      echo "ERROR: Could not detect active Clash utunN interface." >&2
      exit 1
    fi
    sed -E "s|^pass out quick on utun[0-9]* inet all keep state$|pass out quick on ${new_tun} inet all keep state|" "${ANCHOR_FILE}" > "${ANCHOR_FILE}.tmp"
    pfctl -n -f "${ANCHOR_FILE}.tmp"
    mv "${ANCHOR_FILE}.tmp" "${ANCHOR_FILE}"
    pfctl -a "${ANCHOR_NAME}" -f "${ANCHOR_FILE}"
    echo "Updated macOS PF anchor '${ANCHOR_NAME}' to active TUN interface: ${new_tun}"
    ;;

  commit)
    require_root
    if [[ ! -f "${COMBINED_CONF}" ]] || ! pfctl -a "${ANCHOR_NAME}" -sr >/dev/null 2>&1; then
      echo "ERROR: Active PF anchor '${ANCHOR_NAME}' not found; run apply before commit." >&2
      exit 1
    fi
    date -u +"%Y-%m-%dT%H:%M:%SZ" > "${COMMIT_FLAG}"
    cp "${COMBINED_CONF}" "${PERSIST_CONF}"
    chmod 644 "${PERSIST_CONF}" "${ANCHOR_FILE}" 2>/dev/null || true
    cat > "${BOOT_HELPER}" <<EOF
#!/bin/sh
# Ensure PF is enabled + anchor is loaded at boot and continuously track dynamic utunX changes across login / sleep / wake!
if ! /sbin/pfctl -s info 2>/dev/null | /usr/bin/grep -q "Status: Enabled" || ! /sbin/pfctl -sr 2>/dev/null | /usr/bin/grep -qF "${ANCHOR_NAME}"; then
  /sbin/pfctl -E -f "${PERSIST_CONF}" >/dev/null 2>&1 || /sbin/pfctl -f "${PERSIST_CONF}" >/dev/null 2>&1 || true
fi
_tun="\$(/usr/sbin/netstat -rn -f inet 2>/dev/null | /usr/bin/awk '\$1 ~ /^198\\.18/ { for(i=2;i<=NF;i++) if(\$i ~ /^utun[0-9]+\$/){print \$i; exit} }')"
if [ -z "\${_tun}" ]; then
  _tun="\$(/usr/sbin/netstat -rn -f inet 2>/dev/null | /usr/bin/awk '\$1 ~ /^(0\\/1|default)/ { for(i=2;i<=NF;i++) if(\$i ~ /^utun[0-9]+\$/){print \$i; exit} }')"
fi
if [ -n "\${_tun}" ] && [ -f "${ANCHOR_FILE}" ]; then
  _cur="\$(/usr/bin/awk '/^pass out quick on utun[0-9]* inet all/ { print \$5; exit }' "${ANCHOR_FILE}")"
  if [ "\${_cur}" != "\${_tun}" ]; then
    /usr/bin/sed -E "s|^pass out quick on utun[0-9]* inet all keep state\$|pass out quick on \${_tun} inet all keep state|" "${ANCHOR_FILE}" > "${ANCHOR_FILE}.boot" && /sbin/pfctl -n -f "${ANCHOR_FILE}.boot" >/dev/null 2>&1 && /bin/mv "${ANCHOR_FILE}.boot" "${ANCHOR_FILE}" && /sbin/pfctl -a "${ANCHOR_NAME}" -f "${ANCHOR_FILE}" >/dev/null 2>&1
  fi
fi
EOF
    chmod 755 "${BOOT_HELPER}"
    cat > "${PLIST_PATH}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${ANCHOR_NAME}.pf</string>
  <key>ProgramArguments</key>
  <array>
    <string>${BOOT_HELPER}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>10</integer>
</dict>
</plist>
EOF
    chmod 644 "${PLIST_PATH}"
    launchctl bootout system "${PLIST_PATH}" 2>/dev/null || true
    launchctl bootstrap system "${PLIST_PATH}" 2>/dev/null || launchctl load -w "${PLIST_PATH}" 2>/dev/null || true
    echo "Committed macOS PF guard with dynamic-utun LaunchDaemon persistence (watchdog disarmed; fail-closed active)."
    ;;

  rollback)
    require_root
    restore_pf_state
    echo "Rolled back macOS PF guard anchor, removed LaunchDaemon, and restored main ruleset: ${ANCHOR_NAME}"
    ;;

  apply)
    require_root
    if [[ -n "${GUARD_PLAN_DIR}" ]]; then
      load_guard_plan_hops "${GUARD_PLAN_DIR}"
    fi
    RESOLVED_CORE_UID=""
    CORE_PF_USER=""
    if [[ "${ALLOW_CORE_DIRECT}" -eq 1 ]]; then
      RESOLVED_CORE_UID="${CORE_UID}"
      if [[ "${RESOLVED_CORE_UID}" == "auto" ]]; then
        RESOLVED_CORE_UID="$(detect_proxy_core_uid)"
        if [[ -z "${RESOLVED_CORE_UID}" ]]; then
          RESOLVED_CORE_UID="0"
        fi
      fi
      if [[ ! "${RESOLVED_CORE_UID}" =~ ^[0-9]+$ ]]; then
        echo "ERROR: Invalid --core-uid '${RESOLVED_CORE_UID}'. Expected 'auto' or a numeric system UID (e.g. 0)." >&2
        exit 2
      fi
      DESKTOP_UID="$(detect_desktop_uid)"
      if [[ -n "${DESKTOP_UID}" && "${RESOLVED_CORE_UID}" == "${DESKTOP_UID}" && "${RESOLVED_CORE_UID}" != "0" ]]; then
        echo "ERROR: Proxy core is running as your desktop user UID (${RESOLVED_CORE_UID}); allowing that UID would let browsers/Claude bypass TUN!" >&2
        echo "Enable Clash TUN Service Mode (so verge-mihomo runs as root/uid 0), or pass --strict-first-hop-only --from-guard-plan <RunDir>." >&2
        exit 2
      fi
      if [[ "${RESOLVED_CORE_UID}" == "0" ]]; then
        CORE_PF_USER="root"
      else
        CORE_PF_USER="${RESOLVED_CORE_UID}"
      fi
    elif [[ "${#FIRST_HOPS[@]}" -eq 0 ]]; then
      echo "ERROR: In --strict-first-hop-only mode, provide --from-guard-plan <RunDir> or at least one --first-hop <IPv4:PORT[/tcp|udp]>" >&2
      exit 2
    fi
    check_ssh_lockout

    if [[ "${TUN_IF}" == "auto" ]]; then
      TUN_IF="$(detect_clash_utun)"
      if [[ -z "${TUN_IF}" ]]; then
        echo "ERROR: Could not auto-detect Clash TUN utunN interface. Enable Clash TUN first or pass --tun-if utunX." >&2
        exit 2
      fi
    elif [[ "${TUN_IF}" == "utun" && "${ALLOW_WILDCARD_UTUN}" -ne 1 ]]; then
      echo "ERROR: Bare wildcard '--tun-if utun' allows iCloud Private Relay / other VPNs. Pass exact '--tun-if utunX' (or --allow-wildcard-utun)." >&2
      exit 2
    fi

    PRE_CN_OK=0
    PRE_GLOBAL_OK=0
    if [[ "${SKIP_SELF_TEST}" -ne 1 ]]; then
      DESKTOP_PROBE_UID="$(detect_desktop_uid)"
      if run_desktop_curl_probe "https://www.baidu.com" "${DESKTOP_PROBE_UID}"; then
        PRE_CN_OK=1
      fi
      if run_desktop_curl_probe "https://api.ipify.org" "${DESKTOP_PROBE_UID}"; then
        PRE_GLOBAL_OK=1
      fi
    fi

    rm -f "${COMMIT_FLAG}"
    APPLY_NONCE="$(date -u +%s)-$$-${RANDOM}"
    echo "${APPLY_NONCE}" > "${NONCE_FILE}"

    if [[ ! -f "${MAIN_BACKUP}" && -f /etc/pf.conf ]]; then
      cp /etc/pf.conf "${MAIN_BACKUP}"
    fi

    {
      echo "# Managed by claude-env-shield — fail-closed IPv4 + IPv6 egress guard (TUN=${TUN_IF})"
      echo "pass quick on lo0 all"
      # Allow exact Clash TUN interface BEFORE LAN DNS block so TUN dns-hijack (e.g. router:53) works cleanly
      echo "pass out quick on ${TUN_IF} inet all keep state"
      # Block all public, NAT64, legacy site-local, multicast & local-DNS IPv6
      echo "block out quick inet6 from any to { 2000::/3, 64:ff9b::/96, 64:ff9b:1::/48, fec0::/10, ff00::/8 }"
      echo "block out quick inet6 proto { tcp, udp } from any to { fe80::/10, fc00::/7 } port { 53, 853 }"
      # Block physical-NIC RFC1918 router DNS (53/853) so local ISP/router DNS cannot leak
      echo "block out quick inet proto { tcp, udp } from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } port { 53, 853 }"
      echo "pass out quick inet from any to 127.0.0.0/8 keep state"
      if [[ "${ALLOW_PRIVATE_LAN}" -eq 1 ]]; then
        echo "pass out quick inet proto tcp from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } flags any keep state"
        echo "pass out quick inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } keep state"
      fi
      echo "pass out quick inet proto udp from any port 68 to { 255.255.255.255, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } port 67 keep state"
      for mip in ${MGMT_IPS[@]+"${MGMT_IPS[@]}"}; do
        # Use `flags any` on TCP management rules so existing SSH connections survive `pfctl -F states`!
        echo "pass out quick inet proto tcp from any to ${mip} flags any keep state"
        echo "pass out quick inet from any to ${mip} keep state"
      done
      for hop in ${FIRST_HOPS[@]+"${FIRST_HOPS[@]}"}; do
        if [[ "${hop}" == */* ]]; then
          ip_port="${hop%/*}"
          proto="$(printf '%s' "${hop##*/}" | tr '[:upper:]' '[:lower:]')"
        else
          ip_port="${hop}"
          proto="tcp"
        fi
        if [[ "${ip_port}" != *:* ]]; then
          echo "ERROR: Malformed --first-hop '${hop}'. Expected IPv4:PORT[/tcp|udp]." >&2
          exit 2
        fi
        ip="${ip_port%:*}"
        port="${ip_port##*:}"
        if [[ "${proto}" == "tcp" ]]; then
          echo "pass out quick inet proto tcp from any to ${ip} port ${port} flags any keep state"
        else
          echo "pass out quick inet proto ${proto} from any to ${ip} port ${port} keep state"
        fi
      done
      if [[ "${ALLOW_CORE_DIRECT}" -eq 1 && -n "${CORE_PF_USER}" ]]; then
        # Unified Core-Direct: allow ONLY the privileged Clash/Mihomo core user (verified != desktop user)
        # on IPv4 TCP/UDP so Clash DIRECT rules (CN sites/apps) & dynamic proxy hops work natively while
        # all non-root desktop apps (browsers, Claude, Node, IDEs) stay 100% fail-closed if TUN drops!
        echo "pass out quick inet proto tcp from any to any user ${CORE_PF_USER} flags any keep state"
        echo "pass out quick inet proto udp from any to any user ${CORE_PF_USER} keep state"
      fi
      echo "block out log quick inet all"
      echo "block out log quick inet6 all"
    } > "${ANCHOR_FILE}"

    pfctl -n -f "${ANCHOR_FILE}"

    # Build /etc/pf.conf wrapper preserving PF's STRICT mandatory section order:
    #   0. macros (`var = ...`)
    #   1. options/tables (set / table)
    #   2. normalization (scrub / scrub-anchor)
    #   3. translation (nat / no nat / nat-anchor / rdr / no rdr / rdr-anchor / binat / no binat / binat-anchor)
    #   4. queueing/dummynet (altq / queue / dummynet / dummynet-anchor)
    #   5. FILTER RULES -> insert our anchor FIRST (above `anchor "com.apple/*"`)!
    {
      if [[ -f /etc/pf.conf ]]; then
        grep -E '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=' /etc/pf.conf || true
        grep -E '^[[:space:]]*(set|table)[[:space:]]+' /etc/pf.conf || true
        grep -E '^[[:space:]]*(scrub|scrub-anchor)[[:space:]]+' /etc/pf.conf || true
        grep -E '^[[:space:]]*(no[[:space:]]+)?(nat|nat-anchor|rdr|rdr-anchor|binat|binat-anchor)[[:space:]]+' /etc/pf.conf || true
        grep -E '^[[:space:]]*(altq|queue|dummynet|dummynet-anchor)[[:space:]]+' /etc/pf.conf || true
      fi
      echo "anchor \"${ANCHOR_NAME}\""
      echo "load anchor \"${ANCHOR_NAME}\" from \"${ANCHOR_FILE}\""
      if [[ -f /etc/pf.conf ]]; then
        grep -vE "^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*[[:space:]]*=|(set|table|scrub|scrub-anchor|altq|queue|dummynet|dummynet-anchor)[[:space:]]+|(no[[:space:]]+)?(nat|nat-anchor|rdr|rdr-anchor|binat|binat-anchor)[[:space:]]+)|${ANCHOR_NAME}" /etc/pf.conf || true
      fi
    } > "${COMBINED_CONF}"

    pfctl -n -f "${COMBINED_CONF}"
    pfctl -e 2>/dev/null || true
    pfctl -f "${COMBINED_CONF}"
    # Flush pre-existing direct states & macOS DNS cache
    pfctl -F states 2>/dev/null || true
    dscacheutil -flushcache 2>/dev/null || true
    killall -HUP mDNSResponder 2>/dev/null || true

    # Immediate post-apply desktop-user connectivity self-test with instant auto-rollback (never leaves Mac offline!)
    if [[ "${SKIP_SELF_TEST}" -ne 1 && ( "${PRE_CN_OK}" -eq 1 || "${PRE_GLOBAL_OK}" -eq 1 ) ]]; then
      sleep 1
      SELF_TEST_FAILED=0
      SELF_TEST_REASON=""
      if [[ "${PRE_CN_OK}" -eq 1 ]]; then
        if ! run_desktop_curl_probe "https://www.baidu.com" "${DESKTOP_PROBE_UID}"; then
          SELF_TEST_FAILED=1
          SELF_TEST_REASON="domestic DIRECT check (baidu.com) failed for desktop user after enabling PF"
        fi
      fi
      if [[ "${SELF_TEST_FAILED}" -eq 0 && "${PRE_GLOBAL_OK}" -eq 1 ]]; then
        if ! run_desktop_curl_probe "https://api.ipify.org" "${DESKTOP_PROBE_UID}"; then
          SELF_TEST_FAILED=1
          SELF_TEST_REASON="global proxy egress check (api.ipify.org) failed for desktop user after enabling PF"
        fi
      fi
      if [[ "${SELF_TEST_FAILED}" -eq 1 ]]; then
        echo "ERROR: Instant connectivity self-test failed (${SELF_TEST_REASON})." >&2
        echo "Rolling back macOS PF firewall immediately so your network stays online!" >&2
        restore_pf_state
        echo "Hint: Verify Clash Verge Rev Service Mode + TUN (198.18 -> ${TUN_IF}) are active and proxy core runs as root (uid 0)." >&2
        exit 3
      fi
    fi

    # Launch nonce-isolated dead-man's-switch rollback watchdog
    (
      sleep "${WATCHDOG_SECONDS}"
      cur_nonce="$(cat "${NONCE_FILE}" 2>/dev/null || true)"
      if [[ "${cur_nonce}" == "${APPLY_NONCE}" && ! -f "${COMMIT_FLAG}" ]]; then
        pfctl -a "${ANCHOR_NAME}" -F all 2>/dev/null || true
        if [[ -f "${MAIN_BACKUP}" ]]; then
          pfctl -f "${MAIN_BACKUP}" 2>/dev/null || pfctl -f /etc/pf.conf 2>/dev/null || true
        else
          pfctl -f /etc/pf.conf 2>/dev/null || true
        fi
        rm -f "${ANCHOR_FILE}" "${COMBINED_CONF}"
      fi
    ) >/dev/null 2>&1 &

    echo "Applied macOS PF guard (TUN=${TUN_IF}, core-direct=${ALLOW_CORE_DIRECT}, core-user=${CORE_PF_USER:-none}, ${#FIRST_HOPS[@]} first-hop rule(s), ${#MGMT_IPS[@]} management IP(s); flushed prior states & DNS)."
    echo "Verify both domestic DIRECT sites and Claude proxy connectivity, then run: sudo $0 commit (installs reboot persistence; auto-rollback in ${WATCHDOG_SECONDS}s)."
    ;;

  *)
    echo "Usage: $0 {apply|refresh-tun|status|commit|rollback} [--tun-if auto|utun4] [--core-uid auto|0] [--strict-first-hop-only] [--from-guard-plan DIR] [--first-hop IP:PORT[/tcp|udp]] [--management-ip IP]" >&2
    exit 2
    ;;
esac
