#!/usr/bin/env bash
# ==========================================================================
# Smart Server Healthcheck v10.2 — Ferhat
# ==========================================================================
# CHANGES in v10.2:
#   - Every WARN/CRIT message now says WHAT was found (processes, files,
#     ports, packages, IPs...), so Slack/JSON/quiet output is actionable.
#     Lists are capped at DETAIL_MAX items, each cut to DETAIL_WIDTH chars.
#   - Directory baselines now report which files were added/changed/removed.
#   - File baselines show the changed lines (/etc/shadow: user names only).
#   - Root-process check: kernel threads and the script's own commands are
#     skipped, allowlist is matched exactly (was a substring match, so any
#     name containing "sh", "su", "wg"... was silently allowed).
#   - Security-update count was case-sensitive and missed "Debian-Security".
#   - New "Vulnerabilities" section: CPU flaws, newer kernel not running,
#     fixable CVEs (debsecan, FULL mode), latest Lynis report.
#
# CHANGES in v10.1:
#   - Removed Traefik from service detection (replaced by host Nginx)
#   - Added Certbot systemd timer check (auto-renewal verification)
#   - Added Nginx config test check (nginx -t) in Services section
#   - K8s NodePort warning now excludes thanos-sort-svc (expected)
#   - EXPECTED_PUBLIC_PORTS updated (added 54321 for linux04 SSH)
#   - certbot added to PROC_ALLOW (no false malware alerts on renewal)
#   - letsencrypt live dir added to File Integrity baselines
#
# Output modes (OUTPUT_MODE): COMPACT (default) | VERBOSE | JSON
# Quiet mode (QUIET / --quiet): silent unless WARN/CRIT (cron-friendly)
#
# Exit codes: 0=OK  1=WARNINGs  2=CRITICALs
# ==========================================================================
set -u -o pipefail
IFS=$' \t\n'
export LANG=C LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin

SCRIPT_START="$(date +%s)"

# ══════════════════════════════════════════════════════════════
# ── ARG PARSING
# ══════════════════════════════════════════════════════════════
QUIET="${QUIET:-false}"
for _arg in "$@"; do
  case "$_arg" in
    --quiet|-q)   QUIET=true ;;
    --json)       OUTPUT_MODE=JSON ;;
    --verbose|-v) OUTPUT_MODE=VERBOSE ;;
    --help|-h)
      cat <<'EOF'
Usage: healthcheck.sh [--quiet] [--json] [--verbose]
  --quiet     Suppress output unless warnings/criticals are found (cron mode)
  --json      Emit a single JSON object instead of human-readable text
  --verbose   List every OK check, not just problems
Environment overrides: OUTPUT_MODE, QUIET, EXTERNAL_SCAN, EXPECTED_PUBLIC_PORTS,
  DOMAINS, EXTRA_SERVICES, HOST_ALIAS, BASELINE_DIR, EXPECTED_DNS, etc.
EOF
      exit 0 ;;
  esac
done

# ══════════════════════════════════════════════════════════════
# ── SETTINGS
# ══════════════════════════════════════════════════════════════
HOST_ALIAS="${HOST_ALIAS:-$(hostname -s 2>/dev/null || echo unknown)}"
PUBLIC_IP_HINT="${PUBLIC_IP_HINT:-}"
DATE="$(date +"%Y-%m-%d %H:%M:%S")"

CHECK_MODE="${CHECK_MODE:-AUTO}"
SLOW_MODE="${SLOW_MODE:-true}"
SECTION_DELAY="${SECTION_DELAY:-0.3}"
NETWORK_DELAY="${NETWORK_DELAY:-0.5}"

DOMAINS="${DOMAINS:-}"
EXTRA_SERVICES="${EXTRA_SERVICES:-}"

BASELINE_DIR="${BASELINE_DIR:-/var/lib/healthcheck/baselines}"
KNOWN_PORTS="${KNOWN_PORTS:-}"
KNOWN_PORTS_FILE="${BASELINE_DIR}/known_ports.txt"

OUTPUT_MODE="${OUTPUT_MODE:-COMPACT}"
EXTERNAL_SCAN="${EXTERNAL_SCAN:-true}"

# Ports 80 and 443 served by host Nginx; 54321 is custom SSH port on linux04
EXPECTED_PUBLIC_PORTS="${EXPECTED_PUBLIC_PORTS:-22 54321 80 443}"

EXPECTED_DNS="${EXPECTED_DNS:-}"
STARTTLS_TARGETS="${STARTTLS_TARGETS:-}"

DETAIL_MAX="${DETAIL_MAX:-5}"        # max items listed inside one WARN/CRIT message
DETAIL_WIDTH="${DETAIL_WIDTH:-100}"  # max chars per listed item
PROC_ALLOW_EXTRA="${PROC_ALLOW_EXTRA:-}"  # extra root process names, "|" separated
LYNIS_REPORT="${LYNIS_REPORT:-/var/log/lynis-report.dat}"
LYNIS_MAX_AGE_DAYS="${LYNIS_MAX_AGE_DAYS:-8}"

# ══════════════════════════════════════════════════════════════
# ── HARDENING / RUNTIME
# ══════════════════════════════════════════════════════════════
umask 077
mkdir -p "$BASELINE_DIR" 2>/dev/null || true

LOCKFILE="${LOCKFILE:-/run/healthcheck_${HOST_ALIAS}.lock}"
exec 9>"$LOCKFILE" 2>/dev/null || exec 9>"/tmp/healthcheck_${HOST_ALIAS}.lock" 2>/dev/null || true
if command -v flock >/dev/null 2>&1; then
  flock -n 9 || { echo "Another healthcheck running. Exiting."; exit 0; }
fi

# ══════════════════════════════════════════════════════════════
# ── OUTPUT BUFFERING
# ══════════════════════════════════════════════════════════════
BUFFER=""
buffer_on=false
[[ "$QUIET" == "true" || "$OUTPUT_MODE" == "JSON" ]] && buffer_on=true

emit() {
  if $buffer_on; then
    BUFFER="${BUFFER}$1"$'\n'
  else
    printf "%b\n" "$1"
  fi
}

# ══════════════════════════════════════════════════════════════
# ── HELPERS
# ══════════════════════════════════════════════════════════════
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'
if [[ ! -t 1 || "$OUTPUT_MODE" == "JSON" ]]; then
  RED=''; YELLOW=''; GREEN=''; CYAN=''; BOLD=''; DIM=''; NC=''
fi

WARN_COUNT=0; CRIT_COUNT=0; SKIP_COUNT=0; OK_COUNT=0
WARNINGS=(); CRITICALS=()

ok()      { OK_COUNT=$((OK_COUNT+1)); [[ "$OUTPUT_MODE" == "VERBOSE" ]] && emit "  ${GREEN}✅${NC} $1"; return 0; }
warn()    { WARN_COUNT=$((WARN_COUNT+1)); WARNINGS+=("$1"); emit "  ${YELLOW}⚠️${NC}  $1"; }
crit()    { CRIT_COUNT=$((CRIT_COUNT+1)); CRITICALS+=("$1"); emit "  ${RED}🔴${NC} $1"; }
info()    { emit "  ${CYAN}ℹ${NC}  $1"; }
skipped() { SKIP_COUNT=$((SKIP_COUNT+1)); [[ -n "${1:-}" && "$OUTPUT_MODE" == "VERBOSE" ]] && emit "  ${DIM}⊘ ${1}${NC}"; return 0; }
detail()  { emit "  ${DIM}   $1${NC}"; }
section() { emit "\n${BOLD}━━ $1 ━━${NC}"; }

cmd_exists()    { command -v "$1" >/dev/null 2>&1; }
cmp_float()     { awk "BEGIN{exit !($1 $2 $3)}"; }
sleep_s()       { [[ "$SLOW_MODE" == "true" ]] && sleep "$SECTION_DELAY" 2>/dev/null || true; }
sleep_net()     { [[ "$SLOW_MODE" == "true" ]] && sleep "$NETWORK_DELAY"  2>/dev/null || true; }
is_root()       { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
maybe_sudo()    { if is_root; then "$@"; else sudo "$@" 2>/dev/null; fi; }
is_interactive(){ [[ -t 1 ]]; }

# join_list "<newline-separated items>" → "a, b, c (+4 more)"
# Empty lines are ignored; each item is cut to DETAIL_WIDTH chars.
join_list() {
  printf '%s\n' "$1" | awk -v max="$DETAIL_MAX" -v w="$DETAIL_WIDTH" '
    { gsub(/^[ \t]+|[ \t]+$/, "") }
    NF { n++; if (n <= max) { s = (length($0) > w) ? substr($0, 1, w-1) "…" : $0
                              out = out (n > 1 ? ", " : "") s } }
    END { printf "%s", out; if (n > max) printf " (+%d more)", n - max }'
}
count_lines() { printf '%s\n' "$1" | grep -c . || true; }

# Process name for a listening port, from `ss -tulpn` output in $PORTS_OUT
port_proc() {
  printf '%s\n' "${PORTS_OUT:-}" | awk -v p="$1" '{n=split($5,a,":"); if (a[n]==p) print $0}' \
    | grep -oP 'users:\(\("\K[^"]+' | sort -u | paste -sd'/' -
}

cleanup_files=()
cleanup() { for f in "${cleanup_files[@]:-}"; do rm -f "$f" 2>/dev/null; done; }
trap cleanup EXIT

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"; s="${s//$'\t'/\\t}"; s="${s//$'\r'/}"
  s="$(printf '%s' "$s" | sed 's/\x1b\[[0-9;]*m//g')"
  printf '%s' "$s"
}

unit_exists() {
  local svc="$1"
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl list-unit-files "${svc}.service" --no-legend 2>/dev/null | grep -q "^${svc}[[:space:]]"
}

add_service_if_unit_exists() {
  local svc="$1"
  unit_exists "$svc" && _AUTO_SERVICES+=("$svc")
}

if [[ "$CHECK_MODE" == "AUTO" ]]; then
  is_interactive && CHECK_MODE="FULL" || CHECK_MODE="FAST"
fi

# ══════════════════════════════════════════════════════════════
# ── CAPABILITY DETECTION
# ══════════════════════════════════════════════════════════════
HAS_NGINX=false;    cmd_exists nginx   && HAS_NGINX=true
HAS_APACHE=false;   (cmd_exists apache2 || cmd_exists httpd) && HAS_APACHE=true
HAS_MYSQL=false;    (cmd_exists mysql || cmd_exists mysqladmin) && HAS_MYSQL=true
HAS_POSTGRES=false; (cmd_exists psql || cmd_exists pg_isready) && HAS_POSTGRES=true
HAS_REDIS=false;    cmd_exists redis-cli && HAS_REDIS=true
HAS_MEMCACHED=false; cmd_exists memcached && HAS_MEMCACHED=true
HAS_MONGO=false;    cmd_exists mongosh && HAS_MONGO=true

HAS_PHP=false; PHP_BIN=""
for _php in php php8.3 php8.2 php8.1 php8.0 php7.4; do
  cmd_exists "$_php" && { HAS_PHP=true; PHP_BIN="$_php"; break; }
done

HAS_NODE=false;    cmd_exists node    && HAS_NODE=true
HAS_PYTHON=false;  (cmd_exists python3 || cmd_exists python) && HAS_PYTHON=true
HAS_DOCKER=false;  cmd_exists docker  && HAS_DOCKER=true
HAS_COMPOSE=false; ($HAS_DOCKER && docker compose version >/dev/null 2>&1) && HAS_COMPOSE=true
HAS_PODMAN=false;  cmd_exists podman  && HAS_PODMAN=true
HAS_K8S=false;     (cmd_exists kubectl || cmd_exists k3s) && HAS_K8S=true
HAS_K3S=false;     cmd_exists k3s && HAS_K3S=true

HAS_UFW=false;      cmd_exists ufw             && HAS_UFW=true
HAS_NFTABLES=false; cmd_exists nft             && HAS_NFTABLES=true
HAS_IPTABLES=false; cmd_exists iptables        && HAS_IPTABLES=true
HAS_FAIL2BAN=false; cmd_exists fail2ban-client && HAS_FAIL2BAN=true
HAS_WG=false;       cmd_exists wg              && HAS_WG=true

HAS_JOURNALCTL=false; cmd_exists journalctl && HAS_JOURNALCTL=true
HAS_SYSTEMCTL=false;  cmd_exists systemctl  && HAS_SYSTEMCTL=true
HAS_SS=false;         cmd_exists ss         && HAS_SS=true
HAS_NETSTAT=false;    cmd_exists netstat    && HAS_NETSTAT=true
HAS_OPENSSL=false;    cmd_exists openssl    && HAS_OPENSSL=true
HAS_CURL=false;       cmd_exists curl       && HAS_CURL=true
HAS_NMAP=false;       cmd_exists nmap       && HAS_NMAP=true
HAS_DIG=false;        cmd_exists dig        && HAS_DIG=true
HAS_SMARTCTL=false;   cmd_exists smartctl   && HAS_SMARTCTL=true

# v10.1: Certbot detection (binary + systemd timer)
HAS_CERTBOT=false;       cmd_exists certbot   && HAS_CERTBOT=true
HAS_CERTBOT_TIMER=false; unit_exists certbot  && HAS_CERTBOT_TIMER=true

HAS_LE=false
[[ -d /etc/letsencrypt/live ]] && ls /etc/letsencrypt/live/*/fullchain.pem \
  >/dev/null 2>&1 && HAS_LE=true

# Domain auto-discovery (conf.d is the correct path now — no sites-enabled)
if [[ -z "$DOMAINS" ]]; then
  _found_domains=""
  if $HAS_NGINX && [[ -d /etc/nginx ]]; then
    _found_domains="$(grep -rh 'server_name' /etc/nginx/conf.d/ \
      /etc/nginx/sites-enabled/ 2>/dev/null \
      | grep -v '#' | awk '{for(i=2;i<=NF;i++) print $i}' \
      | tr -d ';' | grep '\.' | grep -v '_' | sort -u | tr '\n' ' ' || true)"
  fi
  if [[ -z "$_found_domains" ]] && $HAS_APACHE && [[ -d /etc/apache2 ]]; then
    _found_domains="$(grep -rh 'ServerName\|ServerAlias' \
      /etc/apache2/sites-enabled/ 2>/dev/null \
      | awk '{print $2}' | grep '\.' | sort -u | tr '\n' ' ' || true)"
  fi
  DOMAINS="${_found_domains:-}"
fi
# shellcheck disable=SC2206
DOMAINS_ARR=($DOMAINS)
HAS_DOMAINS=false; [[ ${#DOMAINS_ARR[@]} -gt 0 ]] && HAS_DOMAINS=true

# Service auto-detection
# NOTE: Traefik intentionally excluded — removed from k3s, replaced by host Nginx + Certbot (v10.1)
_AUTO_SERVICES=()
if $HAS_SYSTEMCTL; then
  $HAS_NGINX    && add_service_if_unit_exists nginx
  $HAS_APACHE   && { unit_exists apache2 && _AUTO_SERVICES+=(apache2); unit_exists httpd && _AUTO_SERVICES+=(httpd); }
  $HAS_MYSQL    && { unit_exists mysql && _AUTO_SERVICES+=(mysql); unit_exists mariadb && _AUTO_SERVICES+=(mariadb); }
  $HAS_POSTGRES && add_service_if_unit_exists postgresql
  $HAS_REDIS    && { unit_exists redis-server && _AUTO_SERVICES+=(redis-server); unit_exists redis && _AUTO_SERVICES+=(redis); }
  $HAS_DOCKER   && add_service_if_unit_exists docker
  $HAS_WG       && add_service_if_unit_exists wg-quick@wg0
  $HAS_FAIL2BAN && add_service_if_unit_exists fail2ban
  for _pfpm in php8.3-fpm php8.2-fpm php8.1-fpm php8.0-fpm php7.4-fpm php-fpm; do
    unit_exists "$_pfpm" && _AUTO_SERVICES+=("$_pfpm")
  done
fi
# shellcheck disable=SC2206
[[ -n "$EXTRA_SERVICES" ]] && _AUTO_SERVICES+=($EXTRA_SERVICES)
if [[ ${#_AUTO_SERVICES[@]} -gt 0 ]]; then
  mapfile -t _AUTO_SERVICES < <(printf '%s\n' "${_AUTO_SERVICES[@]}" | awk '!seen[$0]++')
fi

# ══════════════════════════════════════════════════════════════
# ── BASELINE HELPERS
# ══════════════════════════════════════════════════════════════
# check_file_baseline <label> <file> [users]
# Keeps a copy of the file next to the hash so a change can be shown as +/- lines.
# With "users" only the first field (user name) + a hash of each line is kept,
# so /etc/shadow password hashes never land in the baseline dir or in Slack.
check_file_baseline() {
  local label="$1" file="$2" mode="${3:-}"
  [[ -f "$file" ]] || { skipped "$label (no file)"; return; }
  local base; base="${BASELINE_DIR}/$(echo "$label" | tr ' /' '__')"
  local store="${base}.sha256" copy="${base}.copy"
  local cur; cur="$(sha256sum "$file" 2>/dev/null | awk '{print $1}')" || return
  local snap
  if [[ "$mode" == "users" ]]; then
    snap="$(while IFS= read -r l; do
              printf '%s:%s\n' "${l%%:*}" "$(printf '%s' "$l" | sha256sum | cut -c1-12)"
            done < "$file")"
  else
    snap="$(grep -v '^[[:space:]]*\(#\|$\)' "$file" 2>/dev/null || true)"
  fi
  if [[ ! -f "$store" ]]; then
    echo "$cur" > "$store"; printf '%s\n' "$snap" > "$copy"; info "$label: baseline stored"
  elif [[ "$cur" != "$(cat "$store")" ]]; then
    local changes=""
    if [[ -f "$copy" ]]; then
      changes="$(diff <(cat "$copy") <(printf '%s\n' "$snap") 2>/dev/null \
        | awk '/^[<>] /{print ($1=="<" ? "-" : "+") substr($0,3)}' || true)"
      # users mode: "+name" only new = added, only old = removed, both = password/fields changed
      [[ "$mode" == "users" ]] && changes="$(printf '%s\n' "$changes" | awk -F: 'NF{
          s=substr($1,1,1); u=substr($1,2); seen[u]=seen[u] s }
          END{ for (u in seen) print u " (" (seen[u] ~ /[+]/ && seen[u] ~ /-/ ? "changed" : (seen[u] ~ /[+]/ ? "added" : "removed")) ")" }' | sort)"
    fi
    if [[ -n "$changes" ]]; then
      crit "$label CHANGED ($file): $(join_list "$changes")"
    else
      crit "$label CHANGED ($file) - only comments/whitespace, or no copy from older version"
    fi
    echo "$cur" > "$store"; printf '%s\n' "$snap" > "$copy"
  else
    ok "$label unchanged"
    [[ -f "$copy" ]] || printf '%s\n' "$snap" > "$copy"
  fi
}

# check_dir_baseline <label> <paths...>
# Keeps the per-file hash list so a change reports +added ~modified -removed files.
check_dir_baseline() {
  local label="$1"; shift
  local base; base="${BASELINE_DIR}/$(echo "$label" | tr ' /' '__')"
  local store="${base}.sha256" list="${base}.list"
  local tmp; tmp="$(mktemp)"; cleanup_files+=("$tmp")
  for d in "$@"; do
    [[ -e "$d" ]] && find "$d" -type f -exec sha256sum {} \; 2>/dev/null >> "$tmp" || true
  done
  [[ -s "$tmp" ]] || { skipped "$label (empty)"; return; }
  local cur; cur="$(sha256sum "$tmp" 2>/dev/null | awk '{print $1}')"
  if [[ ! -f "$store" ]]; then
    echo "$cur" > "$store"; cp "$tmp" "$list"; info "$label: baseline stored"
  elif [[ "$cur" != "$(cat "$store")" ]]; then
    local changes=""
    if [[ -f "$list" ]]; then
      # sha256sum line = 64-char hash, 2 spaces, path (path may contain spaces)
      changes="$(awk 'NR==FNR { old[substr($0,67)] = substr($0,1,64); next }
                      { p = substr($0,67); new[p] = substr($0,1,64) }
                      END { for (p in new) if (!(p in old)) print "+" p; else if (old[p] != new[p]) print "~" p
                            for (p in old) if (!(p in new)) print "-" p }' "$list" "$tmp" | sort -k1.2)"
    fi
    if [[ -n "$changes" ]]; then
      crit "$label CHANGED: $(join_list "$changes")"
    else
      crit "$label CHANGED (file list not stored by older version - shown from next change on)"
    fi
    echo "$cur" > "$store"; cp "$tmp" "$list"
  else
    ok "$label unchanged"
    [[ -f "$list" ]] || cp "$tmp" "$list"
  fi
}

# ══════════════════════════════════════════════════════════════
# ── SSL HELPERS
# ══════════════════════════════════════════════════════════════
check_https() {
  local host="$1" code
  $HAS_CURL || { skipped "HTTPS $host (no curl)"; return; }
  code="$(curl -sSL -o /dev/null -I --max-time 8 \
    -w '%{http_code}' "https://$host" 2>/dev/null || echo 000)"
  if [[ "$code" =~ ^(200|204|301|302|307|308|401|403)$ ]]; then
    ok "$host → $code"
  else warn "$host HTTPS failed ($code)"; fi
}

_eval_cert_days() {
  local label="$1" enddate="$2" expiry_epoch now_epoch days_left
  [[ -z "$enddate" ]] && { warn "SSL $label: no enddate"; return; }
  expiry_epoch="$(date -d "$enddate" +%s 2>/dev/null || true)"
  now_epoch="$(date +%s)"
  [[ -z "$expiry_epoch" ]] && { warn "SSL $label: parse error"; return; }
  days_left=$(( (expiry_epoch - now_epoch) / 86400 ))
  if   (( days_left <  0  )); then crit "SSL $label EXPIRED $((-days_left))d ago"
  elif (( days_left < 15  )); then warn "SSL $label expires in ${days_left}d"
  elif (( days_left < 30  )); then warn "SSL $label expires soon: ${days_left}d"
  else ok "SSL $label valid (${days_left}d)"; fi
}

check_live_ssl() {
  local host="$1" out enddate
  $HAS_OPENSSL || { skipped "SSL $host (no openssl)"; return; }
  out="$(timeout 8 openssl s_client -servername "$host" \
    -connect "$host:443" </dev/null 2>&1 || true)"
  grep -q "BEGIN CERTIFICATE" <<<"$out" || { warn "SSL $host: no cert"; return; }
  enddate="$(openssl x509 -noout -enddate 2>/dev/null <<<"$out" | cut -d= -f2 || true)"
  _eval_cert_days "$host" "$enddate"
}

check_starttls() {
  local target="$1"
  $HAS_OPENSSL || { skipped "STARTTLS (no openssl)"; return; }
  local host port proto
  host="$(echo "$target" | cut -d: -f1)"
  port="$(echo "$target" | cut -d: -f2)"
  proto="$(echo "$target" | cut -d: -f3)"
  [[ -z "$host" || -z "$port" ]] && { warn "STARTTLS bad target '$target'"; return; }
  local sclient_args=(-servername "$host" -connect "${host}:${port}")
  [[ -n "$proto" ]] && sclient_args+=(-starttls "$proto")
  local out enddate
  out="$(timeout 10 openssl s_client "${sclient_args[@]}" </dev/null 2>&1 || true)"
  grep -q "BEGIN CERTIFICATE" <<<"$out" || { warn "SSL ${host}:${port}: no cert / handshake failed"; return; }
  enddate="$(openssl x509 -noout -enddate 2>/dev/null <<<"$out" | cut -d= -f2 || true)"
  _eval_cert_days "${host}:${port}${proto:+ ($proto)}" "$enddate"
}

# ══════════════════════════════════════════════════════════════
# ── GET PUBLIC IP
# ══════════════════════════════════════════════════════════════
get_public_ip() {
  local ip=""
  if $HAS_CURL; then
    ip="$(curl -s --max-time 5 https://ifconfig.me 2>/dev/null || true)"
    [[ -z "$ip" ]] && ip="$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null || true)"
    [[ -z "$ip" ]] && ip="$(curl -s --max-time 5 https://icanhazip.com 2>/dev/null || true)"
  fi
  echo "$ip" | tr -d '[:space:]'
}

# ══════════════════════════════════════════════════════════════
# HEADER
# ══════════════════════════════════════════════════════════════
emit "${BOLD}══ ${HOST_ALIAS}${PUBLIC_IP_HINT:+ @ ${PUBLIC_IP_HINT}} ══${NC}"
emit "${DIM}Healthcheck v10.2 | ${DATE} | Mode: ${CHECK_MODE}${NC}"
sleep_s

# ══════════════════════════════════════════════════════════════
# 1) SYSTEM INFO
# ══════════════════════════════════════════════════════════════
section "System"
{
  _os="$( ( . /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" ) || uname -s )"
  _up="$(uptime -p 2>/dev/null || uptime)"
  _kern="$(uname -r)"
  detail "$_os | $_kern | $_up"
}
sleep_s

# ══════════════════════════════════════════════════════════════
# 2) CPU + MEMORY + DISK
# ══════════════════════════════════════════════════════════════
section "Resources"

if [[ -r /proc/loadavg ]]; then
  LOAD1="$(awk '{print $1}' /proc/loadavg)"
  LOAD5="$(awk '{print $2}' /proc/loadavg)"
  LOAD15="$(awk '{print $3}' /proc/loadavg)"
  CORES="$(nproc 2>/dev/null || echo 1)"
  OK_T="$(awk "BEGIN{printf \"%.2f\",$CORES*0.70}")"
  WARN_T="$(awk "BEGIN{printf \"%.2f\",$CORES*1.20}")"
  detail "Load: ${LOAD1} / ${LOAD5} / ${LOAD15} (${CORES} cores)"
  if   cmp_float "$LOAD5" "<" "$OK_T"; then
    if cmp_float "$LOAD1" ">" "$WARN_T"; then
      info "CPU OK (5m: ${LOAD5}) but 1m spike: ${LOAD1}"
    else
      ok "CPU ${LOAD5}/${CORES}cores (5m avg)"
    fi
  elif cmp_float "$LOAD5" "<" "$WARN_T"; then warn "CPU HIGH 5m:${LOAD5} 1m:${LOAD1} (${CORES}cores)"
  else crit "CPU CRITICAL 5m:${LOAD5} 1m:${LOAD1} (${CORES}cores)"; fi
fi

if [[ -r /proc/meminfo ]]; then
  MEM_TOTAL="$(awk '/MemTotal/{print $2}' /proc/meminfo)"
  MEM_AVAIL="$(awk '/MemAvailable/{print $2}' /proc/meminfo)"
  MEM_PCT="$(awk "BEGIN{printf(\"%.0f\",(1-$MEM_AVAIL/$MEM_TOTAL)*100)}")"
  if   (( MEM_PCT < 70 )); then ok "Memory ${MEM_PCT}%"
  elif (( MEM_PCT < 90 )); then warn "Memory HIGH: ${MEM_PCT}%"
  else crit "Memory CRITICAL: ${MEM_PCT}%"; fi

  SWAP_TOTAL="$(awk '/SwapTotal/{print $2}' /proc/meminfo)"
  SWAP_FREE="$(awk '/SwapFree/{print $2}' /proc/meminfo)"
  if [[ "$SWAP_TOTAL" -gt 0 ]]; then
    SWAP_PCT="$(awk "BEGIN{printf(\"%.0f\",(($SWAP_TOTAL-$SWAP_FREE)/$SWAP_TOTAL)*100)}")"
    if   (( SWAP_PCT >= 20 )); then crit "Swap HIGH: ${SWAP_PCT}%"
    elif (( SWAP_PCT >  0  )); then warn "Swap in use: ${SWAP_PCT}%"
    else ok "Swap 0%"; fi
  fi
fi

if cmd_exists df; then
  while IFS=' ' read -r pct mnt; do
    [[ -z "$pct" || -z "$mnt" ]] && continue
    u="${pct%\%}"; [[ "$u" =~ ^[0-9]+$ ]] || continue
    if   (( u < 70 )); then ok "Disk $mnt ${u}%"
    elif (( u < 90 )); then warn "Disk $mnt HIGH: ${u}%"
    else crit "Disk $mnt CRITICAL: ${u}%"; fi
  done < <(df -Ph --output=pcent,target -x tmpfs -x devtmpfs 2>/dev/null | tail -n +2)

  while IFS=' ' read -r pct mnt; do
    [[ -z "$pct" || -z "$mnt" ]] && continue
    u="${pct%\%}"; [[ "$u" =~ ^[0-9]+$ ]] || continue
    if   (( u >= 90 )); then crit "Inodes $mnt CRITICAL: ${u}%"
    elif (( u >= 70 )); then warn "Inodes $mnt HIGH: ${u}%"
    else ok "Inodes $mnt ${u}%"; fi
  done < <(df -Pi --output=ipcent,target -x tmpfs -x devtmpfs 2>/dev/null | tail -n +2)
fi

if [[ -r /proc/mounts ]]; then
  _ro_mounts=""
  while read -r _dev _mnt _fstype _opts _rest; do
    case "$_fstype" in
      ext2|ext3|ext4|xfs|btrfs|zfs|f2fs|jfs|reiserfs) ;;
      *) continue ;;
    esac
    if [[ ",${_opts}," == *",ro,"* ]]; then
      _ro_mounts="${_ro_mounts} ${_mnt}(${_fstype})"
    fi
  done < /proc/mounts
  if [[ -n "$_ro_mounts" ]]; then
    crit "Read-only mount(s) detected (possible disk error):${_ro_mounts}"
  else
    ok "No unexpected read-only mounts"
  fi
fi

if $HAS_SMARTCTL && is_root && [[ "$CHECK_MODE" == "FULL" ]]; then
  _smart_bad=""
  while read -r _disk; do
    [[ -z "$_disk" ]] && continue
    _h="$(smartctl -H "$_disk" 2>/dev/null | grep -iE 'overall-health|SMART Health' | grep -ivc 'PASSED' || true)"
    [[ "$_h" =~ ^[0-9]+$ ]] || _h=0
    (( _h > 0 )) && _smart_bad="${_smart_bad} ${_disk}"
  done < <(lsblk -dno NAME,TYPE 2>/dev/null | awk '$2=="disk"{print "/dev/"$1}')
  [[ -n "$_smart_bad" ]] && crit "SMART health NOT OK:${_smart_bad}" || ok "SMART health OK"
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 3) SERVICES
# ══════════════════════════════════════════════════════════════
section "Services"
if $HAS_SYSTEMCTL && [[ ${#_AUTO_SERVICES[@]} -gt 0 ]]; then
  _svc_ok=0; _svc_fail=()
  for svc in "${_AUTO_SERVICES[@]}"; do
    unit_exists "$svc" || continue
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
      _svc_ok=$((_svc_ok+1))
      _nrestarts="$(systemctl show -p NRestarts --value "$svc" 2>/dev/null || echo 0)"
      [[ "$_nrestarts" =~ ^[0-9]+$ ]] || _nrestarts=0
      if   (( _nrestarts >= 5 )); then crit "$svc flapping: ${_nrestarts} restarts (NRestarts)"
      elif (( _nrestarts >= 2 )); then warn "$svc restarted ${_nrestarts}x (possible instability)"
      fi
    else
      _svc_fail+=("$svc")
    fi
  done
  (( _svc_ok > 0 )) && ok "${_svc_ok} service(s) running"
  for svc in "${_svc_fail[@]:-}"; do
    [[ -n "$svc" ]] && crit "$svc is NOT active"
  done

  _failed_units="$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | grep '\.service$' || true)"
  if [[ -n "$_failed_units" ]]; then
    warn "$(count_lines "$_failed_units") failed systemd unit(s): $(join_list "$_failed_units")"
  else
    ok "No failed systemd units"
  fi
fi

# v10.1: Nginx config sanity test — catches broken configs before a reload fails
if $HAS_NGINX; then
  _nginx_test="$(nginx -t 2>&1 || true)"
  if echo "$_nginx_test" | grep -q "test is successful"; then
    ok "Nginx config test passed"
  else
    crit "Nginx config test FAILED — reload will break SSL proxy! $(join_list "$(echo "$_nginx_test" | grep -iE 'emerg|error' )")"
  fi
fi

# v10.1: Certbot auto-renewal timer check (replaces cert-manager)
if $HAS_CERTBOT; then
  if $HAS_CERTBOT_TIMER; then
    if systemctl is-active --quiet certbot.timer 2>/dev/null; then
      ok "Certbot renewal timer active"
    else
      crit "Certbot timer NOT active — certs will NOT auto-renew!"
    fi
  else
    # Some installs use a cron job instead of systemd timer
    _certbot_cron="$(grep -r 'certbot' /etc/cron* /var/spool/cron 2>/dev/null | grep -v '#' || true)"
    if [[ -n "$_certbot_cron" ]]; then
      ok "Certbot renewal via cron"
    else
      warn "Certbot installed but no renewal timer or cron found — renewal may be manual!"
    fi
  fi
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 4) SSH + AUTH SECURITY
# ══════════════════════════════════════════════════════════════
section "SSH & Auth"
if $HAS_JOURNALCTL; then
  _ssh_log="$(journalctl --since '24 hours ago' -u ssh -u sshd --no-pager 2>/dev/null || true)"
  FAILED="$(echo "$_ssh_log" | grep -c 'Failed password' || true)"
  INVALID="$(echo "$_ssh_log" | grep -c 'Invalid user' || true)"
  [[ "$FAILED" =~ ^[0-9]+$ ]] || FAILED=0
  [[ "$INVALID" =~ ^[0-9]+$ ]] || INVALID=0

  # "1.2.3.4 (37x)" — top source IPs of failed passwords
  _top_ips="$(echo "$_ssh_log" | grep -E 'Failed password|Invalid user' \
    | grep -oP 'from \K[0-9a-fA-F:.]+' | sort | uniq -c | sort -nr | awk '{print $2" ("$1"x)"}')"
  _top_users="$(echo "$_ssh_log" | grep -oP 'Invalid user \K\S+' | sort | uniq -c | sort -nr | awk '{print $2" ("$1"x)"}')"
  if   (( FAILED == 0 )); then ok "SSH: 0 failed logins (24h)"
  elif (( FAILED <  5 )); then warn "SSH failed logins: $FAILED (invalid users: $INVALID) — from: $(join_list "$_top_ips")"
  else
    crit "SSH HIGH failed logins: $FAILED (invalid: $INVALID) — top IPs: $(join_list "$_top_ips")${_top_users:+ — tried users: $(join_list "$_top_users")}"
  fi

  # Who ran what: "ferhat: /usr/bin/apt (3x)"
  _sudo_cmds="$(journalctl --since '24 hours ago' _COMM=sudo --no-pager -o cat 2>/dev/null \
    | grep 'COMMAND=' | sed -E 's/^[[:space:]]*([^ ]+) : .*COMMAND=(.*)$/\1: \2/' \
    | sort | uniq -c | sort -nr | awk '{c=$1; $1=""; sub(/^ /,""); print $0" ("c"x)"}' || true)"
  SUDO_COUNT="$(journalctl --since '24 hours ago' _COMM=sudo --no-pager 2>/dev/null \
    | grep -c 'COMMAND=' || true)"
  [[ "$SUDO_COUNT" =~ ^[0-9]+$ ]] || SUDO_COUNT=0
  (( SUDO_COUNT == 0 )) && ok "Sudo: 0 commands (24h)" || warn "Sudo commands: $SUDO_COUNT (24h): $(join_list "$_sudo_cmds")"
fi

if cmd_exists who; then
  _who="$(who 2>/dev/null || true)"
  COUNT="$(count_lines "$_who")"
  [[ "$COUNT" =~ ^[0-9]+$ ]] || COUNT=0
  # "ferhat pts/0 (1.2.3.4)"
  _who_list="$(echo "$_who" | awk 'NF{src=($NF ~ /^\(/) ? " "$NF : ""; print $1" "$2 src}')"
  (( COUNT <= 2 )) && ok "Logged-in users: $COUNT" || warn "Unusual logged-in users: $COUNT — $(join_list "$_who_list")"
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 5) FIREWALL + FAIL2BAN
# ══════════════════════════════════════════════════════════════
section "Firewall"
FIREWALL_FOUND=false
if $HAS_UFW; then
  FIREWALL_FOUND=true
  _ufw_active=false
  STATUS="$(maybe_sudo ufw status 2>/dev/null || ufw status 2>/dev/null || true)"
  if echo "$STATUS" | grep -qi "Status: active"; then
    _ufw_active=true
  elif maybe_sudo ufw status verbose 2>/dev/null | grep -qi "Status: active"; then
    _ufw_active=true
  elif systemctl is-active --quiet ufw 2>/dev/null; then
    _ufw_active=true
  fi
  $_ufw_active && ok "UFW active" || warn "UFW NOT active"
fi
if $HAS_NFTABLES && ! $FIREWALL_FOUND; then
  FIREWALL_FOUND=true
  maybe_sudo nft list ruleset >/dev/null 2>&1 && ok "nftables active" || warn "nftables: cannot read"
fi
if $HAS_IPTABLES && ! $FIREWALL_FOUND; then
  FIREWALL_FOUND=true
  RULES="$(maybe_sudo iptables -L INPUT --line-numbers 2>/dev/null | wc -l || echo 0)"
  [[ "$RULES" =~ ^[0-9]+$ ]] || RULES=0
  (( RULES > 3 )) && ok "iptables active ($RULES rules)" || warn "iptables: no meaningful rules"
fi
$FIREWALL_FOUND || warn "No firewall detected!"

if $HAS_FAIL2BAN; then
  JAILS="$(maybe_sudo fail2ban-client status 2>/dev/null \
    | awk -F',' '/Jail list/{print $0}' | sed 's/.*Jail list://;s/^[[:space:]]*//' || true)"
  if [[ -n "$JAILS" ]]; then
    TOTAL_BANNED=0
    for j in $(echo "$JAILS" | tr ',' ' '); do
      j="$(echo "$j" | tr -d ' ')"; [[ -z "$j" ]] && continue
      B="$(maybe_sudo fail2ban-client status "$j" 2>/dev/null | awk '/Currently banned/{print $4}' || true)"
      [[ "$B" =~ ^[0-9]+$ ]] || B=0
      TOTAL_BANNED=$((TOTAL_BANNED + B))
      (( B > 0 )) && info "Fail2Ban '$j': $B banned"
    done
    (( TOTAL_BANNED == 0 )) && ok "Fail2Ban: all clear, 0 bans" \
      || info "Fail2Ban: $TOTAL_BANNED IP(s) currently banned"
  fi
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 6) OPEN PORTS + PORT BASELINE
# ══════════════════════════════════════════════════════════════
section "Open Ports"
if $HAS_SS; then
  PORTS_OUT="$(ss -tulpn 2>/dev/null | tail -n +2)"
  CURRENT_PORTS="$(echo "$PORTS_OUT" | awk '{print $5}' \
    | awk -F: '{print $NF}' | sort -un | tr '\n' ' ' | sed 's/ $//')"
  detail "Listening: $CURRENT_PORTS"

  if [[ -n "$KNOWN_PORTS" ]]; then
    _unexpected=""
    for p in $CURRENT_PORTS; do
      echo " $KNOWN_PORTS " | grep -q " $p " || _unexpected="${_unexpected}"$'\n'"$p ($(port_proc "$p"))"
    done
    [[ -n "$_unexpected" ]] && warn "Unexpected port(s): $(join_list "$_unexpected")" || ok "Port baseline OK"
  elif [[ ! -f "$KNOWN_PORTS_FILE" ]]; then
    echo "$CURRENT_PORTS" > "$KNOWN_PORTS_FILE"
    info "Port baseline stored: $CURRENT_PORTS"
  else
    PREV_PORTS="$(cat "$KNOWN_PORTS_FILE")"
    NEW_PORTS=""
    for p in $CURRENT_PORTS; do
      echo " $PREV_PORTS " | grep -q " $p " || NEW_PORTS="${NEW_PORTS}"$'\n'"$p ($(port_proc "$p"))"
    done
    _gone=""
    for p in $PREV_PORTS; do echo " $CURRENT_PORTS " | grep -q " $p " || _gone="${_gone} $p"; done
    [[ -n "$NEW_PORTS" ]] && warn "NEW port(s) since baseline: $(join_list "$NEW_PORTS")" || ok "No new ports"
    [[ -n "$_gone" ]] && info "Port(s) no longer listening:${_gone}"
    echo "$CURRENT_PORTS" > "$KNOWN_PORTS_FILE"
  fi
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 7) DNS RESOLVER CHECK
# ══════════════════════════════════════════════════════════════
section "DNS"
if [[ -r /etc/resolv.conf ]]; then
  _resolvers=""
  if cmd_exists resolvectl; then
    _resolvers="$(resolvectl status 2>/dev/null \
      | awk '/Current DNS Server|DNS Servers/{for(i=1;i<=NF;i++) if($i ~ /^[0-9a-fA-F:.]+$/ && $i ~ /[.:]/) print $i}' \
      | sort -u | tr '\n' ' ' || true)"
  fi
  _rc_ns="$(awk '/^nameserver/{print $2}' /etc/resolv.conf 2>/dev/null | sort -u | tr '\n' ' ' || true)"
  [[ -z "$_resolvers" ]] && _resolvers="$_rc_ns"
  detail "Resolvers: ${_resolvers:-none} ${_rc_ns:+(resolv.conf: $_rc_ns)}"

  if [[ -z "$_resolvers" && -z "$_rc_ns" ]]; then
    warn "No DNS resolvers configured!"
  elif [[ -n "$EXPECTED_DNS" ]]; then
    _bad_dns=""
    for r in $_resolvers $_rc_ns; do
      [[ "$r" == "127.0.0.53" ]] && continue
      echo " $EXPECTED_DNS " | grep -q " $r " || _bad_dns="${_bad_dns} $r"
    done
    _bad_dns="$(echo "$_bad_dns" | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/^ *//;s/ *$//')"
    [[ -n "$_bad_dns" ]] && crit "Unexpected DNS resolver(s) — possible hijack:${_bad_dns:+ $_bad_dns}" \
      || ok "DNS resolvers all approved"
  else
    _dns_store="${BASELINE_DIR}/dns_resolvers.txt"
    _dns_now="$(echo "$_resolvers $_rc_ns" | tr ' ' '\n' | grep -v '^127.0.0.53$' | grep . | sort -u | tr '\n' ' ' | sed 's/ *$//')"
    if [[ ! -f "$_dns_store" ]]; then
      echo "$_dns_now" > "$_dns_store"; info "DNS resolver baseline stored: $_dns_now"
    else
      _dns_prev="$(cat "$_dns_store")"
      if [[ "$_dns_now" != "$_dns_prev" ]]; then
        crit "DNS resolvers CHANGED since baseline! was:[$_dns_prev] now:[$_dns_now]"
        echo "$_dns_now" > "$_dns_store"
      else
        ok "DNS resolvers unchanged"
      fi
    fi
  fi

  if $HAS_DIG; then
    if dig +short +time=3 +tries=1 cloudflare.com >/dev/null 2>&1 \
       && [[ -n "$(dig +short +time=3 +tries=1 cloudflare.com 2>/dev/null)" ]]; then
      ok "DNS resolution working"
    else
      crit "DNS resolution FAILED"
    fi
  elif cmd_exists getent; then
    getent hosts cloudflare.com >/dev/null 2>&1 && ok "DNS resolution working" || crit "DNS resolution FAILED"
  fi
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 8) EXTERNAL EXPOSURE SCAN
# ══════════════════════════════════════════════════════════════
section "🌐 External Exposure"
if [[ "$EXTERNAL_SCAN" == "true" ]]; then
  PUB_IP="$(get_public_ip)"
  if [[ -n "$PUB_IP" ]]; then
    detail "Public IP: $PUB_IP"
    if $HAS_NMAP; then
      OPEN_EXT="$(timeout 30 nmap -Pn -sT --top-ports 100 -T4 "$PUB_IP" 2>/dev/null \
        | awk '/^[0-9]+\/tcp.*open/{print $1}' | sed 's|/tcp||' || true)"
    elif $HAS_CURL; then
      OPEN_EXT=""
      for _p in 21 22 23 25 53 80 110 143 443 445 993 995 \
                3306 3389 5432 5900 6379 8080 8443 9090 9200 27017; do
        timeout 2 bash -c "echo >/dev/tcp/${PUB_IP}/${_p}" 2>/dev/null && OPEN_EXT="${OPEN_EXT} $_p"
      done
      OPEN_EXT="$(echo "$OPEN_EXT" | xargs || true)"
    else
      OPEN_EXT=""
      skipped "External scan (no nmap/curl)"
    fi

    if [[ -n "$OPEN_EXT" ]]; then
      detail "Externally open: $OPEN_EXT"
      _unexpected_ext=false
      for ep in $OPEN_EXT; do
        if ! echo " $EXPECTED_PUBLIC_PORTS " | grep -q " $ep "; then
          crit "Port $ep open externally but NOT in expected list!"
          _unexpected_ext=true
        fi
      done
      $_unexpected_ext || ok "All external ports expected"
    else
      ok "No unexpected externally open ports detected"
    fi
  else
    skipped "External scan (cannot determine public IP)"
  fi
else
  skipped "External scan (disabled)"
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 9) DOCKER / K8S PORT EXPOSURE AUDIT
# ══════════════════════════════════════════════════════════════
if $HAS_DOCKER || $HAS_K8S; then
  section "🐳 Container Exposure Audit"

  if $HAS_DOCKER; then
    _wildcard_binds=""
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      _cname="$(echo "$line" | awk '{print $NF}')"
      _ports="$(echo "$line" | awk '{print $(NF-1)}')"
      if echo "$_ports" | grep -qE '0\.0\.0\.0:[0-9]+->'; then
        _exposed="$(echo "$_ports" | grep -oE '0\.0\.0\.0:[0-9]+' | sed 's/0.0.0.0://' | tr '\n' ',' | sed 's/,$//')"
        _wildcard_binds="yes"
        warn "Container '${_cname}' exposes port(s) ${_exposed} on 0.0.0.0 (world-accessible)"
      fi
    done < <(docker ps --format 'table {{.Ports}}\t{{.Names}}' 2>/dev/null | tail -n +2 || true)
    [[ -z "$_wildcard_binds" ]] && ok "No containers bound to 0.0.0.0"

    _host_net=""
    while IFS= read -r cname; do
      [[ -z "$cname" ]] && continue
      _netmode="$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$cname" 2>/dev/null || true)"
      if [[ "$_netmode" == "host" ]]; then
        crit "Container '${cname}' runs in HOST network mode (shares all host ports!)"
        _host_net="yes"
      fi
    done < <(docker ps --format '{{.Names}}' 2>/dev/null || true)
    [[ -z "$_host_net" ]] && ok "No containers in host network mode"

    while IFS= read -r cname; do
      [[ -z "$cname" ]] && continue
      _priv="$(docker inspect -f '{{.HostConfig.Privileged}}' "$cname" 2>/dev/null || true)"
      [[ "$_priv" == "true" ]] && crit "Container '${cname}' is PRIVILEGED (full host access!)"
    done < <(docker ps --format '{{.Names}}' 2>/dev/null || true)

    if ss -tlpn 2>/dev/null | grep -qE ':2375\s|:2376\s'; then
      crit "Docker daemon listening on TCP (possible remote exploitation!)"
    else
      ok "Docker daemon not exposed on TCP"
    fi

    RUNNING="$(docker ps -q  2>/dev/null | wc -l | tr -d ' ')"
    EXITED="$(docker ps -aq -f status=exited 2>/dev/null | wc -l | tr -d ' ')"
    RESTART="$(docker ps -aq -f status=restarting 2>/dev/null | wc -l | tr -d ' ')"
    [[ "$RUNNING" =~ ^[0-9]+$ ]] || RUNNING=0
    [[ "$EXITED" =~ ^[0-9]+$ ]] || EXITED=0
    [[ "$RESTART" =~ ^[0-9]+$ ]] || RESTART=0
    ok "Containers: ${RUNNING} running"
    (( EXITED  > 0 )) && warn "Exited containers: $EXITED — $(join_list "$(docker ps -a -f status=exited --format '{{.Names}} ({{.Status}})' 2>/dev/null)")"
    (( RESTART > 0 )) && crit "Restarting containers: $RESTART — $(join_list "$(docker ps -a -f status=restarting --format '{{.Names}} ({{.Image}})' 2>/dev/null)")"

    while IFS= read -r cname; do
      [[ -z "$cname" ]] && continue
      h="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' "$cname" 2>/dev/null || echo n/a)"
      [[ "$h" == "unhealthy" ]] && crit "Container $cname UNHEALTHY"
    done < <(docker ps --format '{{.Names}}' 2>/dev/null || true)

    _cerr=0
    while IFS= read -r cname; do
      [[ -z "$cname" ]] && continue
      CERR="$(docker logs --since 30m "$cname" 2>&1 \
        | grep -iE '\b(error|fatal|panic|exception|oom)\b' \
        | grep -iv 'healthcheck\|debug\|loglevel' | tail -2 || true)"
      if [[ -n "$CERR" ]]; then
        _cerr=1; warn "Log errors: $cname — last: $(join_list "$(echo "$CERR" | tail -1)")"
      fi
    done < <(docker ps --format '{{.Names}}' 2>/dev/null || true)
    (( _cerr == 0 )) && ok "No container log errors (30min)"
  fi

  if $HAS_K8S; then
    KUBECTL="kubectl"
    ! cmd_exists kubectl && cmd_exists k3s && KUBECTL="k3s kubectl"

    # v10.1: thanos-sort-svc NodePort on 30080 is expected — only warn on unknown services
    _k8s_exposed="$($KUBECTL get svc --all-namespaces -o wide 2>/dev/null \
      | awk '$3=="NodePort" || $3=="LoadBalancer" {print $1"/"$2, $3, $5}' || true)"
    if [[ -n "$_k8s_exposed" ]]; then
      _unexpected_svc="$(echo "$_k8s_exposed" | grep -v 'thanos-sort-svc' || true)"
      if [[ -n "$_unexpected_svc" ]]; then
        warn "Unexpected K8s externally exposed services: $(join_list "$_unexpected_svc")"
      else
        ok "K8s NodePort services are all expected (thanos-sort-svc)"
      fi
    else
      ok "No K8s NodePort/LoadBalancer services"
    fi

    _k8s_hostnet="$($KUBECTL get pods --all-namespaces -o json 2>/dev/null \
      | python3 -c "
import json,sys
data=json.load(sys.stdin)
for p in data.get('items',[]):
  if p.get('spec',{}).get('hostNetwork'):
    print(p['metadata']['namespace']+'/'+p['metadata']['name'])
" 2>/dev/null || true)"
    [[ -n "$_k8s_hostnet" ]] && warn "K8s pods with hostNetwork=true: $(join_list "$_k8s_hostnet")" || ok "No K8s pods in host network"
  fi
  sleep_s
fi

# ══════════════════════════════════════════════════════════════
# 10) INTRUSION / HACK DETECTION
# ══════════════════════════════════════════════════════════════
section "🔍 Intrusion Detection"

if $HAS_SS; then
  _sus_outbound=""
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    # With a "state" filter ss drops the State column: Recv-Q Send-Q Local Peer Process
    _dst="$(echo "$line" | awk '{print $4}')"
    _proc="$(echo "$line" | grep -oP 'users:\(\("\K[^"]+' || true)"
    _port="$(echo "$_dst" | awk -F: '{print $NF}')"
    if [[ "$_port" =~ ^(4444|4445|5555|6666|6667|6668|6669|1337|31337|9001|9002)$ ]]; then
      _sus_outbound="${_sus_outbound}"$'\n'"${_dst} [${_proc}]"
    fi
  done < <(ss -tnp state established 2>/dev/null | tail -n +2 || true)
  if [[ -n "$_sus_outbound" ]]; then
    crit "Suspicious outbound connections (possible C2/reverse shell): $(join_list "$_sus_outbound")"
  else
    ok "No suspicious outbound connections"
  fi

  _est_count="$(ss -tn state established 2>/dev/null | tail -n +2 | wc -l | tr -d ' ')"
  [[ "$_est_count" =~ ^[0-9]+$ ]] || _est_count=0
  (( _est_count > 100 )) && warn "High number of ESTABLISHED connections: $_est_count" \
                          || ok "ESTABLISHED connections: $_est_count"
fi

# One process snapshot for the checks below: "pid user args" (own PID excluded)
_PS_ALL="$(ps -eo pid=,user=,args= 2>/dev/null | awk -v me="$$" '$1 != me' || true)"

_miner_procs="$(echo "$_PS_ALL" \
  | grep -iE 'xmrig|minerd|cpuminer|stratum|cryptonight|ethminer|nbminer|t-rex|phoenixminer|lolminer' \
  | grep -v grep | awk '{a=$0; sub(/^ *[^ ]+ +[^ ]+ +/, "", a); print "pid "$1" ("$2"): " a}' || true)"
[[ -n "$_miner_procs" ]] && crit "Possible crypto miner process: $(join_list "$_miner_procs")" || ok "No crypto miners detected"

_revshell="$(echo "$_PS_ALL" | grep -v 'grep -' \
  | grep -iE 'bash -i.*>&.*/dev/tcp|nc -e|ncat -e|socat.*EXEC|python.*socket.*connect|perl.*socket.*INET|ruby.*TCPSocket|php.*fsockopen.*sh' \
  | awk '{a=$0; sub(/^ *[^ ]+ +[^ ]+ +/, "", a); print "pid "$1" ("$2"): " a}' || true)"
[[ -n "$_revshell" ]] && crit "Possible REVERSE SHELL in process list: $(join_list "$_revshell")" || ok "No reverse shell indicators"

_sus_crons=""
for crondir in /var/spool/cron/crontabs /etc/cron.d; do
  [[ -d "$crondir" ]] || continue
  for cronfile in "$crondir"/*; do
    [[ -f "$cronfile" ]] || continue
    while IFS= read -r cronline; do
      if echo "$cronline" | grep -qiE 'curl.*\|.*sh|wget.*\|.*sh|base64|/dev/tcp|python.*-c|perl.*-e'; then
        _sus_crons="${_sus_crons}"$'\n'"${cronfile}: ${cronline}"
      fi
    done < <(grep -v '^#\|^$\|^[[:space:]]*$' "$cronfile" 2>/dev/null || true)
  done
done
[[ -n "$_sus_crons" ]] && crit "Suspicious cron entries (download+execute / encoded): $(join_list "$_sus_crons")" || ok "No suspicious cron entries"

if [[ "$CHECK_MODE" == "FULL" ]]; then
  # dpkg -S tells whether a package owns the file (= normal update) or not (= suspicious)
  _recent_mods="$(find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin \
    -type f -mtime -1 2>/dev/null | while read -r f; do
      if cmd_exists dpkg && _pkg="$(dpkg -S "$f" 2>/dev/null | cut -d: -f1 | head -1)" && [[ -n "$_pkg" ]]; then
        echo "$f [pkg $_pkg]"
      else echo "$f [NO PACKAGE]"; fi
    done || true)"
  [[ -n "$_recent_mods" ]] && warn "Recently modified system binaries (24h): $(join_list "$_recent_mods")" \
    || ok "No recently modified system binaries"
fi

if $HAS_SS; then
  _all_iface_listen=""
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    _addr="$(echo "$line" | awk '{print $5}')"
    _port="$(echo "$_addr" | awk -F: '{print $NF}')"
    if echo "$_addr" | grep -qE '^(\*|0\.0\.0\.0|\[::\]|:::)' ; then
      if ! echo " 22 80 443 53 25 $EXPECTED_PUBLIC_PORTS " | grep -q " $_port "; then
        _p="$(echo "$line" | grep -oP 'users:\(\("\K[^"]+' || true)"
        _all_iface_listen="${_all_iface_listen}"$'\n'"$(echo "$line" | awk '{print $1}')/${_port} (${_p:-?})"
      fi
    fi
  done < <(ss -tulpn 2>/dev/null | tail -n +2 || true)
  _all_iface_listen="$(echo "$_all_iface_listen" | sort -u)"
  [[ -n "$_all_iface_listen" ]] && warn "Services bound to all interfaces on non-standard ports: $(join_list "$_all_iface_listen")" \
    || ok "No unexpected wildcard listeners"
fi

if $HAS_JOURNALCTL; then
  _brute_ips="$(journalctl --since '24 hours ago' -u ssh -u sshd --no-pager 2>/dev/null \
    | grep 'Failed password' \
    | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' \
    | sort | uniq -c | sort -nr | awk '$1>=10{print $2}' || true)"
  if [[ -n "$_brute_ips" ]]; then
    for _bip in $_brute_ips; do
      _accepted="$(journalctl --since '24 hours ago' -u ssh -u sshd --no-pager 2>/dev/null \
        | grep 'Accepted' | grep "$_bip" || true)"
      [[ -n "$_accepted" ]] && crit "POSSIBLE BREACH: IP $_bip had 10+ failed attempts AND successful login!"
    done
  fi
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 11) CONNECTIVITY + SSL
# ══════════════════════════════════════════════════════════════
section "Connectivity & SSL"
if cmd_exists ping && ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1; then
  ok "Internet OK"
else crit "No internet!"; fi

if $HAS_DOMAINS; then
  for site in "${DOMAINS_ARR[@]}"; do
    check_https "$site"; sleep_net
    check_live_ssl "$site"; sleep_net
  done
fi

if [[ -n "$STARTTLS_TARGETS" ]]; then
  for _t in $STARTTLS_TARGETS; do
    check_starttls "$_t"; sleep_net
  done
fi

# Local LE certs — check days remaining on disk
if $HAS_LE && $HAS_OPENSSL; then
  shopt -s nullglob
  for crt in /etc/letsencrypt/live/*/fullchain.pem; do
    domain="$(basename "$(dirname "$crt")")"
    enddate="$(openssl x509 -enddate -noout -in "$crt" 2>/dev/null | cut -d= -f2 || true)"
    [[ -z "$enddate" ]] && continue
    expiry_epoch="$(date -d "$enddate" +%s 2>/dev/null || true)"
    [[ -z "$expiry_epoch" ]] && continue
    days_left=$(( (expiry_epoch - $(date +%s)) / 86400 ))
    if   (( days_left < 0  )); then crit "LE cert $domain EXPIRED"
    elif (( days_left < 15 )); then warn "LE cert $domain: ${days_left}d left"
    else ok "LE cert $domain: ${days_left}d"; fi
  done
  shopt -u nullglob
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 12) UPDATES
# ══════════════════════════════════════════════════════════════
section "Updates"
[[ -f /var/run/reboot-required ]] && crit "Reboot required" || ok "No reboot needed"
if cmd_exists apt-get; then
  # dist-upgrade simulation also shows held-back packages; tolower() catches "Debian-Security"
  _apt_sim="$(apt-get -s dist-upgrade 2>/dev/null | grep '^Inst ' || true)"
  _sec_pkgs="$(echo "$_apt_sim" | awk 'tolower($0) ~ /security/ {print $2}')"
  _all_pkgs="$(echo "$_apt_sim" | awk 'NF{print $2}')"
  SEC_UPDATES="$(count_lines "$_sec_pkgs")"; UPDATES="$(count_lines "$_all_pkgs")"
  [[ "$SEC_UPDATES" =~ ^[0-9]+$ ]] || SEC_UPDATES=0
  [[ "$UPDATES" =~ ^[0-9]+$ ]] || UPDATES=0
  if   (( SEC_UPDATES > 0 )); then crit "$SEC_UPDATES security updates pending: $(join_list "$_sec_pkgs")"
  elif (( UPDATES > 0 ));     then warn "$UPDATES packages upgradable: $(join_list "$_all_pkgs")"
  else ok "Packages up-to-date"; fi
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 12b) VULNERABILITIES (read-only; heavy scans stay in the maintenance script)
# ══════════════════════════════════════════════════════════════
section "Vulnerabilities"
# CPU flaws (Spectre, MDS, ...) that the kernel reports as unmitigated
_cpu_vuln="$(grep -H '^Vulnerable' /sys/devices/system/cpu/vulnerabilities/* 2>/dev/null \
  | sed 's|.*/||' || true)"
[[ -n "$_cpu_vuln" ]] && warn "CPU vulnerabilities without mitigation: $(join_list "$_cpu_vuln")" \
  || ok "CPU vulnerabilities mitigated/not affected"

# Newer kernel installed but not running (Debian does not always create reboot-required)
if cmd_exists needrestart && is_root; then
  _nr="$(needrestart -b -k 2>/dev/null || true)"
  _ksta="$(echo "$_nr" | awk '/NEEDRESTART-KSTA/{print $2}')"
  if [[ "${_ksta:-1}" =~ ^[0-9]+$ ]] && (( ${_ksta:-1} > 1 )); then
    warn "Kernel security fixes not active: running $(echo "$_nr" | awk '/NEEDRESTART-KCUR/{print $2}'), installed $(echo "$_nr" | awk '/NEEDRESTART-KEXP/{print $2}') — reboot"
  else
    ok "Running the newest installed kernel"
  fi
fi

# Fixable CVEs in installed packages (Debian only; debsecan gives wrong results on Ubuntu)
_os_id="$( . /etc/os-release 2>/dev/null && echo "${ID:-}" )"
_os_code="$( . /etc/os-release 2>/dev/null && echo "${VERSION_CODENAME:-}" )"
if [[ "$CHECK_MODE" == "FULL" && "$_os_id" == "debian" ]] && cmd_exists debsecan; then
  _cves="$(timeout 60 debsecan --suite "$_os_code" --only-fixed 2>/dev/null \
    | awk '{print $1" "$2}' || true)"   # "CVE-2026-1234 openssl"
  [[ -n "$_cves" ]] && crit "$(count_lines "$_cves") fixable CVE(s) installed: $(join_list "$_cves")" \
    || ok "debsecan: no fixable CVEs"
fi

# Latest Lynis audit (written by the maintenance script; not re-run here)
if [[ -r "$LYNIS_REPORT" ]]; then
  _ly_age=$(( ( $(date +%s) - $(stat -c %Y "$LYNIS_REPORT") ) / 86400 ))
  _ly_idx="$(awk -F= '/^hardening_index=/{print $2}' "$LYNIS_REPORT")"
  _ly_warn="$(grep '^warning\[\]=' "$LYNIS_REPORT" | sed 's/^warning\[\]=//' | cut -d'|' -f1,2 | tr '|' ' ')"
  if [[ -n "$_ly_warn" ]]; then
    warn "Lynis (${_ly_age}d old, index ${_ly_idx:-?}): $(join_list "$_ly_warn")"
  else
    ok "Lynis: no warnings (index ${_ly_idx:-?}, ${_ly_age}d old)"
  fi
  (( _ly_age > LYNIS_MAX_AGE_DAYS )) && info "Lynis report is ${_ly_age}d old - run the maintenance script"
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 13) FILE INTEGRITY
# ══════════════════════════════════════════════════════════════
section "File Integrity"
check_file_baseline "etc_passwd"   /etc/passwd
check_file_baseline "etc_shadow"   /etc/shadow users   # report user names only, never hashes
check_file_baseline "etc_group"    /etc/group
check_file_baseline "etc_hosts"    /etc/hosts
check_file_baseline "sshd_config"  /etc/ssh/sshd_config
check_file_baseline "etc_sudoers"  /etc/sudoers
check_file_baseline "resolv_conf"  /etc/resolv.conf
check_dir_baseline  "sudoers_d"    /etc/sudoers.d
check_dir_baseline  "crontabs"     /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.weekly \
  /etc/cron.monthly /var/spool/cron /var/spool/cron/crontabs
$HAS_NGINX  && check_dir_baseline "nginx_conf"    /etc/nginx
$HAS_APACHE && check_dir_baseline "apache_conf"   /etc/apache2
# v10.1: track letsencrypt live dir — unexpected cert changes are suspicious
$HAS_LE     && check_dir_baseline "letsencrypt"   /etc/letsencrypt/live
sleep_s

# ══════════════════════════════════════════════════════════════
# 14) ACCOUNT SECURITY
# ══════════════════════════════════════════════════════════════
section "Account Security"
ROOT_EXTRA="$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd 2>/dev/null || true)"
[[ -n "$ROOT_EXTRA" ]] && crit "Non-root UID-0: $ROOT_EXTRA" || ok "No extra UID-0"
# /etc/shadow has no shell field ($7 there is "inactive days"), so the shell is read from /etc/passwd
NO_PASS="$(awk -F: 'NR==FNR{shell[$1]=$7; next}
  $2=="" && shell[$1]!~/(nologin|false)$/ {print $1}' /etc/passwd /etc/shadow 2>/dev/null || true)"
[[ -n "$NO_PASS" ]] && crit "Empty password accounts: $(join_list "$NO_PASS")" || ok "No empty passwords"
sleep_s

# ══════════════════════════════════════════════════════════════
# 15) ROOTKIT / MALWARE
# ══════════════════════════════════════════════════════════════
section "Malware Scan"
TMP_EXE="$(find /tmp /var/tmp /dev/shm -type f -executable -printf '%p (owner %u, %TY-%Tm-%Td %TH:%TM)\n' 2>/dev/null || true)"
[[ -z "$TMP_EXE" ]] && ok "No executables in /tmp" || crit "Executables in temp dirs (possible malware): $(join_list "$TMP_EXE")"

BAD_BINS="w0rm xpl0it r00tkit h4x r57shell c99shell backdoor"
BAD_FOUND=""
for b in $BAD_BINS; do cmd_exists "$b" && BAD_FOUND="${BAD_FOUND} $b"; done
[[ -n "$BAD_FOUND" ]] && crit "Suspicious binaries:$BAD_FOUND" || ok "No rootkit binaries"

DEV_FILES="$(find /dev -maxdepth 1 -type f 2>/dev/null | grep -v '\.d$' || true)"
[[ -n "$DEV_FILES" ]] && warn "Files in /dev: $(join_list "$DEV_FILES")" || ok "Clean /dev"

# v10.1: added certbot to allowed processes (runs during auto-renewal)
# v10.2: names are matched EXACTLY (ps "comm" is cut to 15 chars). Prefix families
#        (systemd-*, php-fpm*, containerd-shim*) are handled with ".*" below.
PROC_ALLOW="systemd|init|sshd|bash|sh|dash|nginx|apache2|httpd|ufw|cron|crond|dockerd|containerd|runc|mysqld|mariadbd|php-fpm.*|journald|rsyslogd|auditd|rpcbind|dbus-daemon|polkitd|NetworkManager|chronyd|ntpd|fail2ban-server|wireguard|redis-server|postgres|memcached|node|python3|python3\..*|ruby|java|perl|atd|acpid|irqbalance|snapd|multipathd|systemd-.*|agetty|login|su|sudo|containerd-shim.*|docker-proxy|lsmd|packagekitd|tuned|accounts-daemon|udisksd|ModemManager|go.d.plugin|apps.plugin|local-path-prov|flanneld|coredns|netdata|Xorg|xrdp|xrdp-sesman|fwupd|avahi-daemon|dnsmasq|certbot|k3s|k3s-server|k3s-agent|unattended-upgr|thermald|upowerd|cupsd|wpa_supplicant|qemu-ga|cloud-init|sleep|[(]sd-pam[)]|healthcheck.*"
[[ -n "$PROC_ALLOW_EXTRA" ]] && PROC_ALLOW="${PROC_ALLOW}|${PROC_ALLOW_EXTRA}"
# Skip kernel threads (PID 2 = kthreadd and its children) and this script's own
# helper commands (ps/awk run inside this check), then list "comm(pid): args".
SUSPICIOUS="$(ps -eo pid=,ppid=,user=,comm=,args= 2>/dev/null \
  | awk -v allow="^(${PROC_ALLOW})$" -v me="$$" '
      $1==2 || $2==2 || $1==me || $2==me { next }
      $3!="root" { next }
      $4=="ps" || $4=="awk" { next }
      $4 !~ allow { a=$0; sub(/^ *[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +/, "", a); print $4"("$1"): "a }' || true)"
[[ -z "$SUSPICIOUS" ]] && ok "No unexpected root processes" \
  || warn "Unexpected root processes ($(count_lines "$SUSPICIOUS")): $(join_list "$SUSPICIOUS") — allow with PROC_ALLOW_EXTRA"

if cmd_exists dmesg && is_root; then
  _dmesg="$(dmesg --time-format reltime 2>/dev/null || true)"
  OOM="$(echo "$_dmesg" | grep -ciE 'oom.killer|out of memory' || true)"
  [[ "$OOM" =~ ^[0-9]+$ ]] || OOM=0
  # "Killed process 1234 (java)" → which processes the OOM killer took
  _oom_victims="$(echo "$_dmesg" | grep -oP 'Killed process \d+ \(\K[^)]+' | sort | uniq -c | sort -nr \
    | awk '{print $2" ("$1"x)"}' || true)"
  (( OOM > 0 )) && crit "OOM killer events: $OOM${_oom_victims:+ — killed: $(join_list "$_oom_victims")}" || ok "No OOM events"
  _ioerr_lines="$(echo "$_dmesg" | grep -iE 'I/O error|EXT4-fs error|remount.*read-only|critical medium error' || true)"
  IOERR="$(count_lines "$_ioerr_lines")"
  [[ "$IOERR" =~ ^[0-9]+$ ]] || IOERR=0
  (( IOERR > 0 )) && crit "Disk/filesystem errors in dmesg: $IOERR — last: $(join_list "$(echo "$_ioerr_lines" | tail -2 | sed 's/^\[[^]]*\] *//')")" || ok "No disk errors in dmesg"
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 16) NTP
# ══════════════════════════════════════════════════════════════
section "Time"
if cmd_exists timedatectl; then
  SYNC="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo no)"
  [[ "$SYNC" == "yes" ]] && ok "NTP synced" || warn "NTP NOT synced"
fi
sleep_s

# ══════════════════════════════════════════════════════════════
# 17) SUID + WORLD-WRITABLE (FULL mode only)
# ══════════════════════════════════════════════════════════════
if [[ "$CHECK_MODE" == "FULL" ]]; then
  section "Deep Scan"
  SUID_TMP="$(mktemp)"; cleanup_files+=("$SUID_TMP")
  find / \( -path /proc -o -path /sys -o -path /run -o -path /dev -o -path /snap \
    -o -path /var/lib/docker \) -prune -o -perm -4000 -type f -print 2>/dev/null | sort > "$SUID_TMP"
  SUID_STORE="${BASELINE_DIR}/suid_baseline.txt"
  if [[ ! -f "$SUID_STORE" ]]; then
    cp "$SUID_TMP" "$SUID_STORE"; info "SUID baseline stored"
  else
    _sdiff="$(comm -3 "$SUID_STORE" "$SUID_TMP" || true)"
    # comm -3: column 1 = only in old baseline (removed), column 2 = only now (added)
    _sdiff="$(printf '%s\n' "$_sdiff" | awk -F'\t' 'NF{print ($1!="" ? "-"$1 : "+"$2)}')"
    [[ -n "$_sdiff" ]] && warn "SUID changes: $(join_list "$_sdiff")" || ok "SUID unchanged"
    cp "$SUID_TMP" "$SUID_STORE"
  fi

  # Sticky-bit dirs (like /var/tmp) are world-writable by design, so they are skipped.
  _ww_list="$(find / \( -path /proc -o -path /sys -o -path /dev -o -path /run \
    -o -path /var/lib/docker -o -path /tmp -o -path /snap \) -prune -o -perm -0002 -not -type l \
    -not \( -type d -perm -1000 \) -print 2>/dev/null || true)"
  WW_COUNT="$(count_lines "$_ww_list")"
  [[ "$WW_COUNT" =~ ^[0-9]+$ ]] || WW_COUNT=0
  (( WW_COUNT == 0 )) && ok "No world-writable files" || warn "World-writable files: $WW_COUNT — $(join_list "$_ww_list")"

  if is_root; then
    _ldp=""
    for env in /proc/[0-9]*/environ; do
      _val="$(tr '\0' '\n' < "$env" 2>/dev/null | grep -m1 '^LD_PRELOAD=' || true)"
      [[ -z "$_val" ]] && continue
      _pid="${env#/proc/}"; _pid="${_pid%/environ}"
      _ldp="${_ldp}"$'\n'"$(cat "/proc/$_pid/comm" 2>/dev/null)($_pid): ${_val}"
    done
    # Also a global preload file is a classic rootkit trick
    [[ -s /etc/ld.so.preload ]] && _ldp="${_ldp}"$'\n'"/etc/ld.so.preload: $(tr '\n' ' ' < /etc/ld.so.preload)"
    [[ -n "$_ldp" ]] && crit "LD_PRELOAD in use: $(join_list "$_ldp")" || ok "No LD_PRELOAD injection"
  fi

  KMOD_STORE="${BASELINE_DIR}/kmodules.txt"
  KMOD_CURRENT="$(lsmod 2>/dev/null | awk 'NR>1{print $1}' | sort || true)"
  if [[ ! -f "$KMOD_STORE" ]]; then
    echo "$KMOD_CURRENT" > "$KMOD_STORE"; info "Kernel module baseline stored"
  else
    KMOD_NEW="$(comm -13 "$KMOD_STORE" <(echo "$KMOD_CURRENT") || true)"
    [[ -n "$KMOD_NEW" ]] && warn "New kernel modules: $(echo "$KMOD_NEW" | tr '\n' ' ')" \
      || ok "Kernel modules unchanged"
    echo "$KMOD_CURRENT" > "$KMOD_STORE"
  fi
fi

# ══════════════════════════════════════════════════════════════
# FOOTER / OUTPUT
# ══════════════════════════════════════════════════════════════
SCRIPT_END="$(date +%s)"
RUNTIME=$(( SCRIPT_END - SCRIPT_START ))

if [[ "$OUTPUT_MODE" == "JSON" ]]; then
  _status="OK"
  (( WARN_COUNT > 0 )) && _status="WARNING"
  (( CRIT_COUNT > 0 )) && _status="CRITICAL"

  printf '{'
  printf '"host":"%s",' "$(json_escape "$HOST_ALIAS")"
  printf '"timestamp":"%s",' "$(json_escape "$DATE")"
  printf '"mode":"%s",' "$(json_escape "$CHECK_MODE")"
  printf '"runtime_seconds":%s,' "$RUNTIME"
  printf '"status":"%s",' "$_status"
  printf '"counts":{"ok":%s,"warning":%s,"critical":%s,"skipped":%s},' \
    "$OK_COUNT" "$WARN_COUNT" "$CRIT_COUNT" "$SKIP_COUNT"

  printf '"criticals":['
  _first=true
  for m in "${CRITICALS[@]:-}"; do
    [[ -z "$m" ]] && continue
    $_first || printf ','; _first=false
    printf '"%s"' "$(json_escape "$m")"
  done
  printf '],'

  printf '"warnings":['
  _first=true
  for m in "${WARNINGS[@]:-}"; do
    [[ -z "$m" ]] && continue
    $_first || printf ','; _first=false
    printf '"%s"' "$(json_escape "$m")"
  done
  printf ']'
  printf '}\n'

elif [[ "$QUIET" == "true" ]]; then
  if (( CRIT_COUNT > 0 || WARN_COUNT > 0 )); then
    printf '%b' "$BUFFER"
    printf "\n%b\n" "${BOLD}════════════════════════════════════════${NC}"
    printf "%b\n" "${BOLD}📊 ${HOST_ALIAS} | $(date +%H:%M) | ${RUNTIME}s | ${CHECK_MODE}${NC}"
    if (( CRIT_COUNT > 0 )); then
      printf "%b\n" "${RED}🔴 CRITICAL: ${CRIT_COUNT}${NC}"
      for m in "${CRITICALS[@]}"; do printf "%b\n" "${RED}  • $m${NC}"; done
    fi
    if (( WARN_COUNT > 0 )); then
      printf "%b\n" "${YELLOW}⚠️  WARNING: ${WARN_COUNT}${NC}"
      for m in "${WARNINGS[@]}"; do printf "%b\n" "${YELLOW}  • $m${NC}"; done
    fi
    printf "%b\n" "${DIM}✅ ${OK_COUNT} passed | ⊘ ${SKIP_COUNT} skipped${NC}"
    printf "%b\n" "${BOLD}════════════════════════════════════════${NC}"
  fi

else
  printf "\n%b\n" "${BOLD}════════════════════════════════════════${NC}"
  printf "%b\n" "${BOLD}📊 ${HOST_ALIAS} | $(date +%H:%M) | ${RUNTIME}s | ${CHECK_MODE}${NC}"
  if (( CRIT_COUNT == 0 && WARN_COUNT == 0 )); then
    printf "%b\n" "${GREEN}✅ ALL OK — ${OK_COUNT} checks passed${NC}"
  else
    if (( CRIT_COUNT > 0 )); then
      printf "%b\n" "${RED}🔴 CRITICAL: ${CRIT_COUNT}${NC}"
      for m in "${CRITICALS[@]}"; do printf "%b\n" "${RED}  • $m${NC}"; done
    fi
    if (( WARN_COUNT > 0 )); then
      printf "%b\n" "${YELLOW}⚠️  WARNING: ${WARN_COUNT}${NC}"
      for m in "${WARNINGS[@]}"; do printf "%b\n" "${YELLOW}  • $m${NC}"; done
    fi
    printf "%b\n" "${DIM}✅ ${OK_COUNT} checks passed | ⊘ ${SKIP_COUNT} skipped${NC}"
  fi
  printf "%b\n" "${BOLD}════════════════════════════════════════${NC}"
fi

if   (( CRIT_COUNT > 0 )); then exit 2
elif (( WARN_COUNT > 0 )); then exit 1
else exit 0
fi
