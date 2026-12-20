#!/usr/bin/env bash
# core.sh - shared helpers for HardeningTux
# shellcheck shell=bash

HT_VERSION="2.0.0"
HT_NAME="HardeningTux"

# ---------- colors ----------
C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_CYAN=""; C_MAGENTA=""; C_WHITE=""
setup_colors() {
  if [[ -n "${NO_COLOR:-}" || "${HT_COLOR:-1}" == "0" || ! -t 1 ]]; then
    C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_CYAN=""; C_MAGENTA=""; C_WHITE=""
    return 0
  fi
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_BLUE=$'\033[34m'
  C_CYAN=$'\033[36m'; C_MAGENTA=$'\033[35m'; C_WHITE=$'\033[37m'
}

# ---------- logging (stderr) ----------
info()  { printf '%s[INFO]%s %s\n'  "$C_CYAN"   "$C_RESET" "$*" >&2; }
okmsg() { printf '%s[ OK ]%s %s\n'   "$C_GREEN"  "$C_RESET" "$*" >&2; }
warn()  { printf '%s[WARN]%s %s\n'   "$C_YELLOW" "$C_RESET" "$*" >&2; }
err()   { printf '%s[ERROR]%s %s\n'  "$C_RED"    "$C_RESET" "$*" >&2; }
debug() {
  if [[ "${VERBOSE:-0}" == "1" ]]; then
    printf '%s[DEBUG]%s %s\n' "$C_DIM" "$C_RESET" "$*" >&2
  fi
  return 0
}

# ---------- generic helpers ----------
have() { command -v "$1" >/dev/null 2>&1; }

list_contains() {
  local needle="$1"; shift
  local item
  for item in "$@"; do
    [[ "$item" == "$needle" ]] && return 0
  done
  return 1
}

human_users() {
  awk -F: '$3 >= 1000 && $3 < 60000 && $1 != "nobody" { print $1 }' /etc/passwd 2>/dev/null
}

trim() {
  local s="${1:-}"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

normalize_detail() {
  local s="${1:-}"
  s="${s//$'\r'/}"
  s="${s//$'\n'/; }"
  while [[ "$s" == *"; ; "* ]]; do s="${s//; ; /; }"; done
  s="${s#; }"
  s="${s%; }"
  printf '%s' "$s"
}

is_root() { [[ "$(id -u)" == "0" ]]; }

detect_distro() {
  DISTRO_ID="unknown"; DISTRO_NAME="unknown"; DISTRO_LIKE=""; DISTRO_VERSION=""; DISTRO_SUPPORTED=0
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_NAME="${PRETTY_NAME:-${NAME:-$DISTRO_ID}}"
    DISTRO_LIKE="${ID_LIKE:-}"
    DISTRO_VERSION="${VERSION_ID:-}"
  fi
  local probe=" ${DISTRO_ID,,} ${DISTRO_LIKE,,} "
  if [[ "$probe" == *" debian "* || "$probe" == *" ubuntu "* || "$probe" == *" linuxmint "* ]]; then
    DISTRO_SUPPORTED=1
  fi
  KERNEL_VERSION="$(uname -r 2>/dev/null || echo unknown)"
  HOST_NAME="$(hostname 2>/dev/null || echo unknown)"
}

# ---------- file metadata ----------
file_mode()  { stat -c '%04a' -- "$1" 2>/dev/null; }
file_owner() { stat -c '%U:%G' -- "$1" 2>/dev/null; }

# mode_within ACTUAL MAX : true when ACTUAL has no permission bits outside MAX
mode_within() {
  local a="${1:-}" m="${2:-}"
  [[ "$a" =~ ^[0-7]{3,4}$ && "$m" =~ ^[0-7]{3,4}$ ]] || return 1
  (( (8#$a & ~8#$m) == 0 ))
}

# owner_matches ACTUAL EXPECTED : '*' matches any user or group
owner_matches() {
  local actual="${1:-}" expected="${2:-}"
  local au="${actual%%:*}" ag="${actual#*:}" eu="${expected%%:*}" eg="${expected#*:}"
  [[ "$expected" == *:* ]] || eg="*"
  [[ "$eu" == "*" || "$au" == "$eu" ]] || return 1
  [[ "$eg" == "*" || "$ag" == "$eg" ]] || return 1
  return 0
}

set_owner() {
  local path="$1" owner="${2:--}" u g
  [[ -n "$owner" && "$owner" != "-" ]] || return 0
  u="${owner%%:*}"; g="${owner#*:}"
  [[ "$owner" == *:* ]] || g="*"
  if [[ "$u" == "*" && "$g" == "*" ]]; then return 0; fi
  if [[ "$u" == "*" ]]; then
    chgrp -- "$g" "$path" || return 1
  elif [[ "$g" == "*" ]]; then
    chown -- "$u" "$path" || return 1
  else
    chown -- "$u:$g" "$path" || return 1
  fi
  return 0
}

# ---------- backup / rollback ----------
declare -A BACKED_UP=()
BACKUP_READY=0
SNAPSHOT_SAVED=0
BACKUP_SNAPSHOT_DIR=""
MANIFEST_FILE=""

backup_init() {
  BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/hardeningtux}"
  BACKUP_SNAPSHOT_DIR="$BACKUP_ROOT/$SNAPSHOT_ID"
  MANIFEST_FILE="$BACKUP_SNAPSHOT_DIR/manifest.tsv"
  BACKUP_READY=0
  SNAPSHOT_SAVED=0
  BACKED_UP=()
}

backup_ensure() {
  [[ -n "${BACKUP_SNAPSHOT_DIR:-}" ]] || return 0
  if [[ "$BACKUP_READY" == "1" ]]; then return 0; fi
  if ! mkdir -p -- "$BACKUP_SNAPSHOT_DIR/files"; then
    err "cannot create backup directory: $BACKUP_SNAPSHOT_DIR"
    return 1
  fi
  if [[ ! -f "$MANIFEST_FILE" ]]; then
    if ! : > "$MANIFEST_FILE"; then
      err "cannot write backup manifest: $MANIFEST_FILE"
      return 1
    fi
  fi
  BACKUP_READY=1
  return 0
}

manifest_add() {
  local action="$1" detail="${2:-}"
  [[ -n "${MANIFEST_FILE:-}" ]] || return 0
  backup_ensure || return 1
  printf '%s\t%s\n' "$action" "$detail" >> "$MANIFEST_FILE"
}

backup_file() {
  local path="$1"
  [[ -n "${BACKUP_SNAPSHOT_DIR:-}" ]] || return 0
  backup_ensure || return 1
  if [[ -n "${BACKED_UP[$path]:-}" ]]; then return 0; fi
  BACKED_UP[$path]=1
  if [[ -d "$path" && ! -L "$path" ]]; then
    local dm do_
    dm="$(file_mode "$path")"
    do_="$(file_owner "$path")"
    printf 'MODIFIED_DIR\t%s\t%s\t%s\n' "$path" "$dm" "$do_" >> "$MANIFEST_FILE"
    return 0
  fi
  if [[ -e "$path" || -L "$path" ]]; then
    local dest="$BACKUP_SNAPSHOT_DIR/files$path"
    if ! mkdir -p -- "$(dirname -- "$dest")"; then return 1; fi
    if ! cp -a -- "$path" "$dest"; then
      err "cannot back up $path"
      return 1
    fi
    printf 'MODIFIED\t%s\n' "$path" >> "$MANIFEST_FILE"
  else
    printf 'CREATED\t%s\n' "$path" >> "$MANIFEST_FILE"
  fi
  return 0
}

restore_backup_file() {
  local path="$1"
  local src="$BACKUP_SNAPSHOT_DIR/files$path"
  if [[ -e "$src" || -L "$src" ]]; then
    mkdir -p -- "$(dirname -- "$path")" || return 1
    rm -f -- "$path"
    cp -a -- "$src" "$path" || return 1
  else
    rm -f -- "$path"
  fi
  return 0
}

backup_cleanup_if_empty() {
  if [[ "$BACKUP_READY" == "1" && -n "${MANIFEST_FILE:-}" ]]; then
    if [[ -s "$MANIFEST_FILE" ]]; then
      SNAPSHOT_SAVED=1
    else
      rm -rf -- "$BACKUP_SNAPSHOT_DIR" 2>/dev/null || true
      BACKUP_READY=0
      SNAPSHOT_SAVED=0
    fi
  fi
}

# write_managed_file PATH MODE OWNER  (content on stdin)
write_managed_file() {
  local path="$1" mode="$2" owner="${3:--}"
  local tmp
  tmp="$(mktemp)" || return 1
  if ! cat > "$tmp"; then rm -f -- "$tmp"; return 1; fi
  backup_ensure || { rm -f -- "$tmp"; return 1; }
  backup_file "$path" || { rm -f -- "$tmp"; return 1; }
  if ! mkdir -p -- "$(dirname -- "$path")"; then rm -f -- "$tmp"; return 1; fi
  if ! install -m "$mode" -- "$tmp" "$path"; then
    rm -f -- "$tmp"
    echo "cannot write $path"
    return 1
  fi
  rm -f -- "$tmp"
  if ! set_owner "$path" "$owner"; then
    echo "cannot set owner $owner on $path"
    return 1
  fi
  return 0
}

# ---------- packages (Debian family) ----------
pkg_installed() {
  local p="$1" st
  have dpkg-query || return 1
  st="$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null)" || return 1
  [[ "$st" == *"install ok installed"* ]]
}

pkg_install() {
  local pkgs=("$@") out
  ((${#pkgs[@]})) || return 0
  if ! have apt-get; then echo "apt-get is not available"; return 1; fi
  out="$(DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}" 2>&1)" || {
    echo "apt-get install failed for: ${pkgs[*]}"
    printf '%s\n' "$out" | tail -n 3
    return 1
  }
  manifest_add INSTALLED_PKG "${pkgs[*]}"
  return 0
}

pkg_purge() {
  local pkg="$1" out
  if ! have apt-get; then echo "apt-get is not available"; return 1; fi
  out="$(DEBIAN_FRONTEND=noninteractive apt-get purge -y "$pkg" 2>&1)" || {
    echo "apt-get purge failed for: $pkg"
    printf '%s\n' "$out" | tail -n 3
    return 1
  }
  manifest_add REMOVED_PKG "$pkg"
  return 0
}

# ---------- systemd ----------
systemd_available() { have systemctl && [[ -d /run/systemd/system ]]; }

unit_exists() {
  systemd_available || return 1
  systemctl cat -- "$1" >/dev/null 2>&1
}

svc_active() {
  systemd_available || return 1
  systemctl is-active --quiet -- "$1" 2>/dev/null
}

svc_enabled_state() {
  systemd_available || return 1
  systemctl is-enabled -- "$1" 2>/dev/null || true
}

# ---------- key/value config files ----------
# Reads the last active "key = value" or "key value" line. Returns 1 when absent.
kv_read() {
  local file="$1" key="$2"
  [[ -r "$file" ]] || return 1
  awk -v key="$key" '
    function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    {
      line = $0
      eq = index(line, "=")
      if (eq > 0) {
        name = trim(substr(line, 1, eq - 1))
        val = trim(substr(line, eq + 1))
      } else {
        n = split(trim(line), parts, /[[:space:]]+/)
        if (n < 2) next
        name = parts[1]
        val = parts[2]
      }
      if (name == key) { found = 1; last = val }
    }
    END { if (found) print last; else exit 1 }
  ' "$file"
}

kv_sep() {
  case "${1:-eq}" in
    eq)   printf ' = ' ;;
    bare) printf '=' ;;
    ws)   printf ' ' ;;
    tab)  printf '\t' ;;
    *)    printf '%s' "$1" ;;
  esac
}

# kv_write FILE KEY VALUE SEP_TOKEN : replace all active occurrences, or append.
kv_write() {
  local file="$1" key="$2" value="$3" sep_tok="${4:-eq}"
  local sep tmp
  sep="$(kv_sep "$sep_tok")"
  backup_ensure || return 1
  backup_file "$file" || return 1
  if ! mkdir -p -- "$(dirname -- "$file")"; then return 1; fi
  tmp="$(mktemp)" || return 1
  if [[ -f "$file" ]]; then
    awk -v key="$key" -v value="$value" -v sep="$sep" '
      function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
      {
        line = $0
        if (line ~ /^[[:space:]]*#/ || line ~ /^[[:space:]]*$/) { print line; next }
        eq = index(line, "=")
        if (eq > 0) {
          name = trim(substr(line, 1, eq - 1))
        } else {
          n = split(trim(line), parts, /[[:space:]]+/)
          name = parts[1]
        }
        if (name == key) {
          if (!done) { print key sep value; done = 1 }
          next
        }
        print line
      }
      END { if (!done) print key sep value }
    ' "$file" > "$tmp" || { rm -f -- "$tmp"; return 1; }
  else
    printf '%s%s%s\n' "$key" "$sep" "$value" > "$tmp" || { rm -f -- "$tmp"; return 1; }
  fi
  if ! cat -- "$tmp" > "$file"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  return 0
}

# Apply login.defs / useradd aging values to existing accounts with chage.
sync_shadow_aging() {
  have chage || return 0
  local max min warn inact args=() user uid _rest shell
  max="$(kv_read /etc/login.defs PASS_MAX_DAYS 2>/dev/null || true)"
  min="$(kv_read /etc/login.defs PASS_MIN_DAYS 2>/dev/null || true)"
  warn="$(kv_read /etc/login.defs PASS_WARN_AGE 2>/dev/null || true)"
  inact="$(kv_read /etc/default/useradd INACTIVE 2>/dev/null || true)"
  [[ "$max"  =~ ^[0-9]+$ ]] && args+=(-M "$max")
  [[ "$min"  =~ ^[0-9]+$ ]] && args+=(-m "$min")
  [[ "$warn" =~ ^[0-9]+$ ]] && args+=(-W "$warn")
  [[ "$inact" =~ ^[0-9]+$ ]] && args+=(-I "$inact")
  ((${#args[@]})) || return 0
  while IFS=: read -r user _rest uid _rest _rest _rest shell; do
    if [[ "$user" != "root" ]]; then
      (( uid >= 1000 && uid < 60000 )) || continue
      [[ "$shell" == *nologin || "$shell" == *false ]] && continue
    fi
    chage "${args[@]}" "$user" >/dev/null 2>&1 || true
  done < /etc/passwd
  return 0
}
