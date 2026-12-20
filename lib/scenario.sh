#!/usr/bin/env bash
# scenario.sh - CyberPatriot scenario requirements (users, groups, packages, files, services)
# shellcheck shell=bash

SCENARIO_FILE=""
SCENARIO_LOADED=0
declare -A SCENARIO_SEEN=()
AUTHORIZED_USERS=()
AUTHORIZED_ADMINS=()
REQUIRED_GROUPS=()
REQUIRED_PACKAGES=()
REQUIRED_SERVICES=()
REQUIRED_FILES=()
PROHIBITED_PACKAGES=()
PROHIBITED_SERVICES=()
PROHIBITED_FILES=()
PROTECTED_PATHS=()
MEDIA_EXTENSIONS=()
SCENARIO_FTP_MODE=""
SCENARIO_FTP_ANON_ROOT="/var/ftp"
SCENARIO_PASSWORD_MAX_DAYS=90

scenario_reset() {
  SCENARIO_FILE=""
  SCENARIO_LOADED=0
  SCENARIO_SEEN=()
  AUTHORIZED_USERS=()
  AUTHORIZED_ADMINS=()
  REQUIRED_GROUPS=()
  REQUIRED_PACKAGES=()
  REQUIRED_SERVICES=()
  REQUIRED_FILES=()
  PROHIBITED_PACKAGES=()
  PROHIBITED_SERVICES=()
  PROHIBITED_FILES=()
  PROTECTED_PATHS=()
  MEDIA_EXTENSIONS=()
  SCENARIO_FTP_MODE=""
  SCENARIO_FTP_ANON_ROOT="/var/ftp"
  SCENARIO_PASSWORD_MAX_DAYS=90
}

unquote_value() {
  local v="${1:-}"
  if [[ ${#v} -ge 2 ]]; then
    if [[ "${v:0:1}" == '"' && "${v: -1}" == '"' ]]; then
      v="${v:1:${#v}-2}"
    elif [[ "${v:0:1}" == "'" && "${v: -1}" == "'" ]]; then
      v="${v:1:${#v}-2}"
    fi
  fi
  printf '%s' "$v"
}

append_csv_array() {
  local -n _dst="$1"
  local value="${2//,/ }" item
  for item in $value; do
    [[ -n "$item" ]] && _dst+=("$item")
  done
  return 0
}

append_path_array() {
  local -n _dst="$1"
  local value="$2" item
  local -a parts=()
  IFS=',' read -r -a parts <<< "$value"
  for item in "${parts[@]}"; do
    item="$(trim "$item")"
    [[ -n "$item" ]] && _dst+=("$item")
  done
  return 0
}

append_ext_array() {
  local -n _dst="$1"
  local value="${2//,/ }" item
  for item in $value; do
    item="${item,,}"
    item="${item#.}"
    [[ -n "$item" ]] && _dst+=("$item")
  done
  return 0
}

load_scenario_file() {
  local file="$1" line key value
  if [[ ! -r "$file" ]]; then
    err "Cannot read scenario file: $file"
    return 1
  fi
  scenario_reset
  SCENARIO_FILE="$file"
  SCENARIO_LOADED=1
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" =~ ^[[:space:]]*$ ]] && continue
    [[ "$line" == *"="* ]] || continue
    key="$(trim "${line%%=*}")"
    key="${key^^}"
    value="$(trim "$(unquote_value "$(trim "${line#*=}")")")"
    case "$key" in
      AUTHORIZED_USERS)
        SCENARIO_SEEN[$key]=1
        append_csv_array AUTHORIZED_USERS "$value" ;;
      AUTHORIZED_ADMINS)
        SCENARIO_SEEN[$key]=1
        append_csv_array AUTHORIZED_ADMINS "$value" ;;
      REQUIRED_GROUPS)
        SCENARIO_SEEN[$key]=1
        [[ -n "$value" ]] && REQUIRED_GROUPS+=("$value") ;;
      REQUIRED_PACKAGES)
        SCENARIO_SEEN[$key]=1
        append_csv_array REQUIRED_PACKAGES "$value" ;;
      REQUIRED_SERVICES)
        SCENARIO_SEEN[$key]=1
        append_csv_array REQUIRED_SERVICES "$value" ;;
      REQUIRED_FILES)
        SCENARIO_SEEN[$key]=1
        append_path_array REQUIRED_FILES "$value" ;;
      PROHIBITED_PACKAGES)
        SCENARIO_SEEN[$key]=1
        append_csv_array PROHIBITED_PACKAGES "$value" ;;
      PROHIBITED_SERVICES)
        SCENARIO_SEEN[$key]=1
        append_csv_array PROHIBITED_SERVICES "$value" ;;
      PROHIBITED_FILES)
        SCENARIO_SEEN[$key]=1
        append_path_array PROHIBITED_FILES "$value" ;;
      PROTECTED_PATHS)
        SCENARIO_SEEN[$key]=1
        append_path_array PROTECTED_PATHS "$value" ;;
      MEDIA_EXTENSIONS)
        SCENARIO_SEEN[$key]=1
        append_ext_array MEDIA_EXTENSIONS "$value" ;;
      FTP_MODE)
        SCENARIO_SEEN[$key]=1
        value="${value,,}"
        case "$value" in
          anonymous|local|disabled) SCENARIO_FTP_MODE="$value" ;;
          *) warn "Scenario FTP_MODE must be anonymous, local or disabled (got: $value)" ;;
        esac ;;
      FTP_ANON_ROOT)
        SCENARIO_SEEN[$key]=1
        SCENARIO_FTP_ANON_ROOT="$value" ;;
      PASSWORD_MAX_DAYS)
        SCENARIO_SEEN[$key]=1
        if [[ "$value" =~ ^[0-9]+$ ]] && (( 10#$value > 0 )); then
          SCENARIO_PASSWORD_MAX_DAYS=$((10#$value))
        else
          warn "Scenario PASSWORD_MAX_DAYS must be a positive number (got: $value)"
        fi ;;
      "")
        ;;
      *)
        warn "Unknown scenario key: $key" ;;
    esac
  done < "$file"
  info "Loaded scenario: $file"
  return 0
}

load_scenario_auto() {
  local candidate
  if [[ -n "${SCENARIO_PATH:-}" ]]; then
    load_scenario_file "$SCENARIO_PATH"
    return $?
  fi
  for candidate in ./scenario.conf ./hardeningtux-scenario.conf /etc/hardeningtux/scenario.conf; do
    if [[ -f "$candidate" ]]; then
      load_scenario_file "$candidate"
      return $?
    fi
  done
  return 0
}

scenario_has() { [[ "${SCENARIO_SEEN[$1]:-0}" == "1" ]]; }

pkg_is_required() {
  local p="$1" x
  for x in "${REQUIRED_PACKAGES[@]}"; do
    [[ "$x" == "$p" ]] && return 0
  done
  if [[ "$p" == "vsftpd" && -n "$SCENARIO_FTP_MODE" && "$SCENARIO_FTP_MODE" != "disabled" ]]; then
    return 0
  fi
  return 1
}

service_is_required() {
  local unit="${1%.service}" x
  for x in "${REQUIRED_SERVICES[@]}"; do
    [[ "${x%.service}" == "$unit" ]] && return 0
  done
  return 1
}

path_is_protected() {
  local p="$1" x base
  for x in /srv/ftp /var/ftp "${PROTECTED_PATHS[@]}"; do
    [[ -n "$x" ]] || continue
    base="${x%/}"
    [[ "$p" == "$base" || "$p" == "$base"/* ]] && return 0
  done
  return 1
}
