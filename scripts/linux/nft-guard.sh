#!/usr/bin/env bash
# claude-env-shield — Linux nftables Fail-Closed Egress Guard v1.3.4 (Unified Core-Direct + IPv4/IPv6 Kill-Switch + Auto-TUN + refresh-tun + SSH Safety + Container-Safe Forward + systemd)
#
# Creates a dedicated `inet ces_guard` nftables table with:
#   - Unified Core-Direct Standard (enabled by default, matching Windows v1.3.x & macOS pf-guard):
#       * Allows ONLY the privileged Clash/Mihomo core system UID (auto-detected, default 0/root,
#         verified != desktop login user UID) — or an explicit `--routing-mark <mark>` — to send
#         IPv4 TCP/UDP outbound on physical NICs so Clash DIRECT rules (domestic websites/apps,
#         remote control) and dynamic first-hops work natively at full speed!
#       * Keeps ALL desktop user apps (browsers, Claude CLI/Desktop, Node, Bun, IDEs) 100%
#         fail-closed (`policy drop`): if Clash/TUN stops, their physical-NIC traffic is dropped!
#       * Pass `--strict-first-hop-only` with `--from-guard-plan` or `--first-hop` to opt into
#         legacy first-hop-only mode (disables Clash DIRECT outbound on physical NICs).
#   - `output` policy drop (loopback, auto-detected Clash TUN placed ABOVE LAN DNS block, non-DNS LAN, scoped DHCP, mgmt IPs, pinned IPv4 hops)
#   - explicit drop of public/NAT64/multicast IPv6 & RFC1918 DNS 53/853 (ABOVE core-direct so even root cannot leak IPv6 or router DNS!)
#   - restricts fe80::/10 & fc00::/7 to ICMPv6 NDP (closes ULA DoH 443 bypass!)
#   - `forward` policy drop WITH `ct state established,related accept` + local RFC1918 bridge traffic (stops Docker/Podman/KVM public escape WITHOUT breaking local container networking!)
#   - `--from-guard-plan <RunDir>` (Python 3.9+ safe, zero f-string backslash syntax bugs) + SSH lockout safety check + systemd-resolved cache flush
#   - dynamic `nft` binary path & systemd `After=network-pre.target nftables.service ufw.service firewalld.service` so distro firewalls never flush us at boot
#
# Usage:
#   sudo ./nft-guard.sh apply [--tun-if auto] [--core-uid auto|0] [--routing-mark 6666] [--management-ip 198.51.100.5]
#   sudo ./nft-guard.sh apply --strict-first-hop-only --from-guard-plan ./runs/plan [--management-ip 198.51.100.5]
#   sudo ./nft-guard.sh apply --strict-first-hop-only --first-hop 203.0.113.10:1080/tcp [--tun-if Meta] [--watchdog 180]
#   sudo ./nft-guard.sh status
#   sudo ./nft-guard.sh commit
#   sudo ./nft-guard.sh rollback

set -euo pipefail

TABLE_NAME="ces_guard"
STATE_DIR="/run/claude-env-shield"
COMMIT_FLAG="${STATE_DIR}/nft-commit.flag"
NONCE_FILE="${STATE_DIR}/nft-apply.nonce"
PERSIST_NFT="/etc/ces-nft-guard.nft"
SYSTEMD_UNIT="/etc/systemd/system/ces-nft-guard.service"
WATCHDOG_SECONDS=180
TUN_IF="auto"
SKIP_IF_CHECK=0
ALLOW_SSH_DROP=0
ALLOW_PRIVATE_LAN=1
ALLOW_CORE_DIRECT=1
SKIP_SELF_TEST=0
CORE_UID="auto"
ROUTING_MARK=""
GUARD_PLAN_DIR=""
FIRST_HOPS=()
MGMT_IPS=()

require_root_and_nft() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Root privileges required (run with sudo)." >&2
    exit 1
  fi
  NFT_BIN="$(command -v nft || true)"
  if [[ -z "${NFT_BIN}" ]]; then
    echo "ERROR: 'nft' (nftables) command not found in PATH." >&2
    exit 1
  fi
  mkdir -p "${STATE_DIR}"
}

detect_clash_tun() {
  local detected=""
  if command -v ip >/dev/null 2>&1; then
    # Prioritize interface carrying Clash/Mihomo fake-ip 198.18.0.0/15 route, then explicit Clash names (never generic WireGuard/OpenVPN tun0!)
    detected="$(ip -4 route show 198.18.0.0/15 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [[ -z "${detected}" ]]; then
      local cand
      for cand in Meta Mihomo FlClash clash0; do
        if ip link show "${cand}" >/dev/null 2>&1; then
          detected="${cand}"
          break
        fi
      done
    fi
    if [[ -z "${detected}" ]]; then
      detected="$(ip -o link show 2>/dev/null | awk -F': ' '$2 ~ /^(Meta|Mihomo|FlClash|clash[0-9]*)$/ { print $2; exit }')"
    fi
  fi
  echo "${detected}"
}

detect_desktop_uid() {
  if [[ -n "${SUDO_UID:-}" && "${SUDO_UID}" != "0" ]]; then
    echo "${SUDO_UID}"
    return 0
  fi
  echo ""
}

detect_proxy_core_uid() {
  local detected=""
  if command -v ps >/dev/null 2>&1; then
    detected="$(ps -eo uid=,comm= 2>/dev/null | awk '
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
    echo "ERROR: Active public IPv6 SSH session detected from ${ssh_ip}, and nft-guard blocks all public IPv6!" >&2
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

MODE="${1:-status}"
shift || true

while [[ $# -gt 0 ]]; do
  case "$1" in
    --first-hop)        FIRST_HOPS+=("$2"); shift 2 ;;
    --from-guard-plan)  GUARD_PLAN_DIR="$2"; shift 2 ;;
    --management-ip)    MGMT_IPS+=("$2"); shift 2 ;;
    --tun-if)           TUN_IF="$2"; shift 2 ;;
    --skip-if-check)    SKIP_IF_CHECK=1; shift ;;
    --allow-ssh-drop)   ALLOW_SSH_DROP=1; shift ;;
    --no-private-lan)   ALLOW_PRIVATE_LAN=0; shift ;;
    --allow-private-lan) ALLOW_PRIVATE_LAN=1; shift ;;
    --core-uid)         CORE_UID="$2"; shift 2 ;;
    --routing-mark)     ROUTING_MARK="$2"; shift 2 ;;
    --allow-core-direct) ALLOW_CORE_DIRECT=1; shift ;;
    --strict-first-hop-only) ALLOW_CORE_DIRECT=0; shift ;;
    --skip-self-test)   SKIP_SELF_TEST=1; shift ;;
    --watchdog)         WATCHDOG_SECONDS="$2"; shift 2 ;;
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
    require_root_and_nft
    "${NFT_BIN}" list table inet "${TABLE_NAME}" 2>/dev/null || echo "(table inet ${TABLE_NAME} inactive)"
    echo "=== Boot Persistence systemd Unit ==="
    [[ -f "${SYSTEMD_UNIT}" ]] && echo "Installed: ${SYSTEMD_UNIT}" || echo "(not persisted across reboot yet — run commit)"
    ;;

  refresh-tun)
    require_root_and_nft
    new_tun="${TUN_IF}"
    if [[ "${new_tun}" == "auto" ]]; then
      new_tun="$(detect_clash_tun)"
    fi
    if [[ -z "${new_tun}" ]]; then
      echo "ERROR: Could not detect active Clash/Mihomo TUN interface." >&2
      exit 1
    fi
    if [[ ! -f "${PERSIST_NFT}" ]]; then
      echo "ERROR: Persisted ruleset ${PERSIST_NFT} not found; run apply && commit first." >&2
      exit 1
    fi
    sed -E "s|oifname \"[^\"]+\" (meta nfproto ipv4|ip daddr 0\.0\.0\.0/0) accept|oifname \"${new_tun}\" meta nfproto ipv4 accept|g; s|oifname != \"[^\"]+\"|oifname != \"${new_tun}\"|g" "${PERSIST_NFT}" > "${PERSIST_NFT}.tmp"
    if ! grep -qF "oifname \"${new_tun}\" meta nfproto ipv4 accept" "${PERSIST_NFT}.tmp"; then
      rm -f "${PERSIST_NFT}.tmp"
      echo "ERROR: refresh-tun did not find any matching TUN accept rule in ${PERSIST_NFT}." >&2
      exit 1
    fi
    "${NFT_BIN}" -c -f "${PERSIST_NFT}.tmp"
    mv "${PERSIST_NFT}.tmp" "${PERSIST_NFT}"
    chmod 600 "${PERSIST_NFT}"
    "${NFT_BIN}" -f "${PERSIST_NFT}"
    echo "Updated Linux nftables guard '${TABLE_NAME}' to active TUN interface: ${new_tun}"
    ;;

  commit)
    require_root_and_nft
    if ! "${NFT_BIN}" list table inet "${TABLE_NAME}" >/dev/null 2>&1; then
      echo "ERROR: Table inet ${TABLE_NAME} is not active (may have been rolled back). Run apply first." >&2
      exit 1
    fi
    date -u +"%Y-%m-%dT%H:%M:%SZ" > "${COMMIT_FLAG}"
    {
      echo "table inet ${TABLE_NAME}"
      echo "delete table inet ${TABLE_NAME}"
      "${NFT_BIN}" list table inet "${TABLE_NAME}"
    } > "${PERSIST_NFT}"
    chmod 600 "${PERSIST_NFT}"
    if command -v systemctl >/dev/null 2>&1; then
      cat > "${SYSTEMD_UNIT}" <<EOF
[Unit]
Description=claude-env-shield fail-closed nftables egress guard
After=network-pre.target nftables.service ufw.service firewalld.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${NFT_BIN} -f ${PERSIST_NFT}
ExecStop=${NFT_BIN} delete table inet ${TABLE_NAME}

[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload 2>/dev/null || true
      systemctl enable ces-nft-guard.service 2>/dev/null || true
    fi
    echo "Committed Linux nftables guard with boot persistence (watchdog disarmed; fail-closed active)."
    ;;

  rollback)
    require_root_and_nft
    if command -v systemctl >/dev/null 2>&1 && [[ -f "${SYSTEMD_UNIT}" ]]; then
      systemctl disable ces-nft-guard.service 2>/dev/null || true
      rm -f "${SYSTEMD_UNIT}"
      systemctl daemon-reload 2>/dev/null || true
    fi
    "${NFT_BIN}" delete table inet "${TABLE_NAME}" 2>/dev/null || true
    rm -f "${COMMIT_FLAG}" "${NONCE_FILE}" "${PERSIST_NFT}"
    echo "Rolled back Linux nftables guard table and removed boot persistence: inet ${TABLE_NAME}"
    ;;

  apply)
    require_root_and_nft
    if [[ -n "${GUARD_PLAN_DIR}" ]]; then
      load_guard_plan_hops "${GUARD_PLAN_DIR}"
    fi
    RESOLVED_CORE_UID=""
    if [[ "${ALLOW_CORE_DIRECT}" -eq 1 ]]; then
      if [[ -n "${ROUTING_MARK}" ]]; then
        if [[ ! "${ROUTING_MARK}" =~ ^(0x[0-9A-Fa-f]+|[0-9]+)$ ]]; then
          echo "ERROR: Invalid --routing-mark '${ROUTING_MARK}'. Expected decimal or 0x-hex fwmark." >&2
          exit 2
        fi
      else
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
          echo "Run Clash/Mihomo as root/service user (or set Mihomo routing-mark + pass --routing-mark <mark>), or use --strict-first-hop-only --from-guard-plan <RunDir>." >&2
          exit 2
        fi
      fi
    elif [[ "${#FIRST_HOPS[@]}" -eq 0 ]]; then
      echo "ERROR: In --strict-first-hop-only mode, provide --from-guard-plan <RunDir> or at least one --first-hop <IPv4:PORT[/tcp|udp]>" >&2
      exit 2
    fi
    check_ssh_lockout

    if [[ "${TUN_IF}" == "auto" ]]; then
      TUN_IF="$(detect_clash_tun)"
      if [[ -z "${TUN_IF}" ]]; then
        echo "ERROR: Could not auto-detect Clash/Mihomo TUN interface. Enable TUN first or pass exact --tun-if <name>." >&2
        exit 2
      fi
    elif [[ "${SKIP_IF_CHECK}" -ne 1 ]] && command -v ip >/dev/null 2>&1; then
      if ! ip link show "${TUN_IF}" >/dev/null 2>&1; then
        echo "ERROR: TUN interface '${TUN_IF}' not found. Enable Clash TUN first or pass exact --tun-if <name> (or --skip-if-check)." >&2
        exit 2
      fi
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

    RULES_TMP="$(mktemp)"
    trap 'rm -f "${RULES_TMP}"' EXIT
    {
      echo "table inet ${TABLE_NAME}"
      echo "delete table inet ${TABLE_NAME}"
      echo "table inet ${TABLE_NAME} {"
      echo "  chain output {"
      echo "    type filter hook output priority 0; policy drop;"
      echo "    oifname \"lo\" accept"
      # Allow Clash TUN BEFORE LAN DNS block so TUN dns-hijack works cleanly (use canonical `meta nfproto ipv4` form!)
      echo "    oifname \"${TUN_IF}\" meta nfproto ipv4 accept"
      echo "    ip6 daddr { 2000::/3, 64:ff9b::/96, 64:ff9b:1::/48, fec0::/10, ff00::/8 } counter drop"
      echo "    ip6 daddr { fe80::/10, fc00::/7 } meta l4proto { tcp, udp } th dport { 53, 853 } counter drop"
      echo "    ip6 daddr ::1/128 accept"
      echo "    ip6 daddr { fe80::/10, fc00::/7 } meta l4proto icmpv6 accept"
      echo "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto { tcp, udp } th dport { 53, 853 } counter drop"
      if [[ "${ALLOW_PRIVATE_LAN}" -eq 1 ]]; then
        echo "    ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept"
      else
        echo "    ip daddr 127.0.0.0/8 accept"
      fi
      # Scoped DHCP only (prevents UDP/67 exfiltration to public IPs!)
      echo "    oifname != \"${TUN_IF}\" ip daddr { 255.255.255.255, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } udp sport 68 udp dport 67 accept"
      for mip in ${MGMT_IPS[@]+"${MGMT_IPS[@]}"}; do
        echo "    ip daddr ${mip} accept"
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
        echo "    ip daddr ${ip} ${proto} dport ${port} accept"
      done
      if [[ "${ALLOW_CORE_DIRECT}" -eq 1 ]]; then
        # Unified Core-Direct: allow ONLY the privileged Clash/Mihomo core UID (or explicit fwmark)
        # on IPv4 TCP/UDP so Clash DIRECT rules (CN sites/apps) & dynamic proxy hops work natively
        # while all desktop user apps (browsers, Claude, Node, IDEs) remain 100% fail-closed!
        if [[ -n "${ROUTING_MARK}" ]]; then
          echo "    meta mark ${ROUTING_MARK} meta nfproto ipv4 meta l4proto { tcp, udp } accept"
        elif [[ -n "${RESOLVED_CORE_UID}" ]]; then
          echo "    meta skuid ${RESOLVED_CORE_UID} meta nfproto ipv4 meta l4proto { tcp, udp } accept"
        fi
      fi
      echo "    counter drop"
      echo "  }"
      echo "  chain forward {"
      echo "    type filter hook forward priority 0; policy drop;"
      # Preserve return packets; block forwarded container/VM LAN DNS (53/853) BEFORE allowing container RFC1918 traffic!
      echo "    ct state established,related accept"
      echo "    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } meta l4proto { tcp, udp } th dport { 53, 853 } counter drop"
      echo "    ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept"
      echo "    oifname \"${TUN_IF}\" meta nfproto ipv4 accept"
      echo "    counter drop"
      echo "  }"
      echo "}"
    } > "${RULES_TMP}"

    "${NFT_BIN}" -f "${RULES_TMP}"
    # Avoid global `conntrack -F`, which wipes established admin SSH state under ufw/firewalld!
    if command -v resolvectl >/dev/null 2>&1; then
      resolvectl flush-caches 2>/dev/null || true
    fi

    # Immediate post-apply desktop-user connectivity self-test with instant auto-rollback
    if [[ "${SKIP_SELF_TEST}" -ne 1 && ( "${PRE_CN_OK}" -eq 1 || "${PRE_GLOBAL_OK}" -eq 1 ) ]]; then
      sleep 1
      SELF_TEST_FAILED=0
      SELF_TEST_REASON=""
      if [[ "${PRE_CN_OK}" -eq 1 ]]; then
        if ! run_desktop_curl_probe "https://www.baidu.com" "${DESKTOP_PROBE_UID}"; then
          SELF_TEST_FAILED=1
          SELF_TEST_REASON="domestic DIRECT check (baidu.com) failed for desktop user after enabling nftables"
        fi
      fi
      if [[ "${SELF_TEST_FAILED}" -eq 0 && "${PRE_GLOBAL_OK}" -eq 1 ]]; then
        if ! run_desktop_curl_probe "https://api.ipify.org" "${DESKTOP_PROBE_UID}"; then
          SELF_TEST_FAILED=1
          SELF_TEST_REASON="global proxy egress check (api.ipify.org) failed for desktop user after enabling nftables"
        fi
      fi
      if [[ "${SELF_TEST_FAILED}" -eq 1 ]]; then
        echo "ERROR: Instant connectivity self-test failed (${SELF_TEST_REASON})." >&2
        echo "Rolling back Linux nftables guard immediately so your network stays online!" >&2
        "${NFT_BIN}" delete table inet "${TABLE_NAME}" 2>/dev/null || true
        rm -f "${COMMIT_FLAG}" "${NONCE_FILE}"
        exit 3
      fi
    fi

    (
      sleep "${WATCHDOG_SECONDS}"
      cur_nonce="$(cat "${NONCE_FILE}" 2>/dev/null || true)"
      if [[ "${cur_nonce}" == "${APPLY_NONCE}" && ! -f "${COMMIT_FLAG}" ]]; then
        "${NFT_BIN}" delete table inet "${TABLE_NAME}" 2>/dev/null || true
      fi
    ) >/dev/null 2>&1 &

    echo "Applied Linux nftables guard (TUN=${TUN_IF}, core-direct=${ALLOW_CORE_DIRECT}, core-uid=${RESOLVED_CORE_UID:-none}, routing-mark=${ROUTING_MARK:-none}, container-safe forward chain locked, DNS cache flushed)."
    echo "Verify both domestic DIRECT sites and Claude proxy connectivity, then run: sudo $0 commit (installs reboot persistence; auto-rollback in ${WATCHDOG_SECONDS}s)."
    ;;

  *)
    echo "Usage: $0 {apply|refresh-tun|status|commit|rollback} [--tun-if auto|Meta] [--core-uid auto|0] [--routing-mark MARK] [--strict-first-hop-only] [--from-guard-plan DIR] [--first-hop IP:PORT[/tcp|udp]] [--management-ip IP]" >&2
    exit 2
    ;;
esac
