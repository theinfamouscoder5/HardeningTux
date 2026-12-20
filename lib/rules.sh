#!/usr/bin/env bash
# rules.sh - rule registry and generic check/fix implementations
# shellcheck shell=bash

declare -a RULE_ORDER=()
declare -A R_CAT=() R_SEV=() R_RISK=() R_TITLE=() R_CHECK=() R_FIX=() R_DESC=() R_PARAM=() R_METHOD=()

# register_rule ID CATEGORY SEVERITY RISK TITLE CHECK_FN [FIX_FN|-] [DESCRIPTION]
register_rule() {
  local id="$1" cat="$2" sev="$3" risk="$4" title="$5" check="$6" fix="${7:--}" desc="${8:-}"
  if [[ -n "${R_CAT[$id]:-}" ]]; then
    err "duplicate rule id: $id"
    return 1
  fi
  RULE_ORDER+=("$id")
  R_CAT[$id]="$cat"
  R_SEV[$id]="$sev"
  R_RISK[$id]="$risk"
  R_TITLE[$id]="$title"
  R_CHECK[$id]="$check"
  R_METHOD[$id]="$check"
  R_FIX[$id]="$fix"
  R_DESC[$id]="$desc"
  return 0
}

set_param() { R_PARAM[$1]="$2"; }

# =====================================================================
# sysctl
# =====================================================================
chk_sysctl() {
  local id="$1" key op val cur
  IFS='|' read -r key op val <<< "${R_PARAM[$id]:-}"
  if ! have sysctl; then echo "sysctl is not available"; return 2; fi
  if ! cur="$(sysctl -n "$key" 2>/dev/null)"; then
    echo "sysctl key not available: $key"
    return 2
  fi
  cur="$(trim "$cur")"
  case "$op" in
    eq)
      [[ "$cur" == "$val" ]] && return 0
      ;;
    le)
      if [[ "$cur" =~ ^[0-9]+$ && "$val" =~ ^[0-9]+$ ]] && (( 10#$cur <= 10#$val )); then return 0; fi
      ;;
    ge)
      if [[ "$cur" =~ ^[0-9]+$ && "$val" =~ ^[0-9]+$ ]] && (( 10#$cur >= 10#$val )); then return 0; fi
      ;;
    in)
      [[ ",$val," == *",$cur,"* ]] && return 0
      ;;
  esac
  echo "$key is '$cur' (expected $op $val)"
  return 1
}

fix_sysctl() {
  local id="$1" key op val desired file=/etc/sysctl.d/99-hardeningtux.conf
  IFS='|' read -r key op val <<< "${R_PARAM[$id]:-}"
  case "$op" in
    in) desired="${val%%,*}" ;;
    *)  desired="$val" ;;
  esac
  if ! kv_write "$file" "$key" "$desired" eq; then
    echo "cannot write $file"
    return 1
  fi
  if have sysctl; then
    if ! sysctl -q -w "$key=$desired" >/dev/null 2>&1; then
      echo "wrote $file but could not apply $key=$desired now"
      return 1
    fi
  fi
  manifest_add SYSCTL "$key=$desired"
  return 0
}

# =====================================================================
# key/value config files (login.defs, pwquality.conf, faillock.conf, ...)
# =====================================================================
chk_kv() {
  local id="$1" file key op val sep missing_ok cur
  IFS='|' read -r file key op val sep missing_ok <<< "${R_PARAM[$id]:-}"
  missing_ok="${missing_ok:-0}"
  if [[ ! -f "$file" ]]; then
    if [[ "$missing_ok" == "1" ]]; then echo "$file is not present"; return 2; fi
    echo "missing file: $file"
    return 1
  fi
  if ! cur="$(kv_read "$file" "$key")"; then
    echo "$key is not set in $file (expected $op $val)"
    return 1
  fi
  case "$op" in
    eq)
      [[ "$cur" == "$val" ]] && return 0
      ;;
    in)
      [[ ",$val," == *",$cur,"* ]] && return 0
      ;;
    le|ge)
      if [[ "$cur" =~ ^-?[0-9]+$ && "$val" =~ ^-?[0-9]+$ ]]; then
        if [[ "$op" == "le" ]] && (( 10#$cur <= 10#$val )); then return 0; fi
        if [[ "$op" == "ge" ]] && (( 10#$cur >= 10#$val )); then return 0; fi
      fi
      ;;
    between)
      local lo="${val%%,*}" hi="${val#*,}"
      if [[ "$cur" =~ ^-?[0-9]+$ && "$lo" =~ ^-?[0-9]+$ && "$hi" =~ ^-?[0-9]+$ ]]; then
        if (( 10#$cur >= 10#$lo && 10#$cur <= 10#$hi )); then return 0; fi
      fi
      ;;
    mask)
      if [[ "$cur" =~ ^[0-7]{1,4}$ && "$val" =~ ^[0-7]{1,4}$ ]] && (( (8#$cur & 8#$val) == 8#$val )); then return 0; fi
      ;;
  esac
  echo "$key is '$cur' in $file (expected $op $val)"
  return 1
}

fix_kv() {
  local id="$1" file key op val sep missing_ok desired
  IFS='|' read -r file key op val sep missing_ok <<< "${R_PARAM[$id]:-}"
  sep="${sep:-eq}"
  case "$op" in
    eq|in)   desired="${val%%,*}" ;;
    le|ge)   desired="$val" ;;
    between) desired="${val#*,}" ;;
    mask)    desired="$val" ;;
    *)       desired="$val" ;;
  esac
  if ! kv_write "$file" "$key" "$desired" "$sep"; then
    echo "cannot update $key in $file"
    return 1
  fi
  if [[ "$file" == "/etc/login.defs" && "$key" == PASS_MAX_DAYS || "$file" == "/etc/login.defs" && "$key" == PASS_MIN_DAYS || "$file" == "/etc/login.defs" && "$key" == PASS_WARN_AGE ]]; then
    sync_shadow_aging
  elif [[ "$file" == "/etc/default/useradd" && "$key" == "INACTIVE" ]]; then
    sync_shadow_aging
  fi
  manifest_add CONFIG "$file: $key $op $val -> $desired"
  return 0
}

# =====================================================================
# file permissions / ownership
# =====================================================================
chk_file_perm() {
  local id="$1" path mode owner required am ao
  IFS='|' read -r path mode owner required <<< "${R_PARAM[$id]:-}"
  required="${required:-1}"
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    if [[ "$required" == "0" ]]; then echo "$path is not present"; return 2; fi
    echo "missing: $path"
    return 1
  fi
  am="$(file_mode "$path")"
  ao="$(file_owner "$path")"
  if mode_within "$am" "$mode" && owner_matches "$ao" "$owner"; then return 0; fi
  echo "$path is $am $ao (expected max $mode $owner)"
  return 1
}

fix_file_perm() {
  local id="$1" path mode owner required am
  IFS='|' read -r path mode owner required <<< "${R_PARAM[$id]:-}"
  if [[ ! -e "$path" && ! -L "$path" ]]; then echo "missing: $path"; return 1; fi
  backup_ensure || return 1
  backup_file "$path" || return 1
  am="$(file_mode "$path")"
  if ! mode_within "$am" "$mode"; then
    if ! chmod -- "$mode" "$path"; then echo "chmod failed on $path"; return 1; fi
  fi
  if ! set_owner "$path" "$owner"; then echo "chown failed on $path"; return 1; fi
  manifest_add PERMISSIONS "$path -> $mode $owner"
  return 0
}

# =====================================================================
# packages
# =====================================================================
chk_pkg_installed() {
  local id="$1" pkgs=() p missing=()
  read -r -a pkgs <<< "${R_PARAM[$id]:-}"
  for p in "${pkgs[@]}"; do
    pkg_installed "$p" || missing+=("$p")
  done
  if ((${#missing[@]} == 0)); then return 0; fi
  echo "missing packages: ${missing[*]}"
  return 1
}

fix_pkg_install() {
  local id="$1" pkgs=() p missing=()
  read -r -a pkgs <<< "${R_PARAM[$id]:-}"
  ((${#pkgs[@]})) || return 0
  for p in "${pkgs[@]}"; do
    pkg_installed "$p" || missing+=("$p")
  done
  ((${#missing[@]})) || return 0
  if ! pkg_install "${missing[@]}"; then return 1; fi
  missing=()
  for p in "${pkgs[@]}"; do pkg_installed "$p" || missing+=("$p"); done
  if ((${#missing[@]})); then echo "still missing: ${missing[*]}"; return 1; fi
  return 0
}

chk_pkg_absent() {
  local id="$1" pkgs=() p present=()
  read -r -a pkgs <<< "${R_PARAM[$id]:-}"
  for p in "${pkgs[@]}"; do
    pkg_is_required "$p" && continue
    pkg_installed "$p" && present+=("$p")
  done
  if ((${#present[@]} == 0)); then return 0; fi
  echo "installed unwanted packages: ${present[*]}"
  return 1
}

fix_pkg_absent() {
  local id="$1" pkgs=() p present=()
  read -r -a pkgs <<< "${R_PARAM[$id]:-}"
  for p in "${pkgs[@]}"; do
    pkg_is_required "$p" && continue
    pkg_installed "$p" && present+=("$p")
  done
  ((${#present[@]})) || return 0
  for p in "${present[@]}"; do
    if ! pkg_purge "$p"; then return 1; fi
  done
  present=()
  for p in "${pkgs[@]}"; do
    pkg_is_required "$p" && continue
    pkg_installed "$p" && present+=("$p")
  done
  if ((${#present[@]})); then echo "still installed: ${present[*]}"; return 1; fi
  return 0
}

# =====================================================================
# systemd services
# =====================================================================
chk_service() {
  local id="$1" unit mode optional active="no" state
  IFS='|' read -r unit mode optional <<< "${R_PARAM[$id]:-}"
  optional="${optional:-0}"
  if ! systemd_available; then echo "systemd is not running"; return 2; fi
  if ! unit_exists "$unit"; then
    if [[ "$optional" == "1" ]]; then echo "$unit is not installed"; return 2; fi
    if [[ "$mode" == "inactive" || "$mode" == "masked" ]]; then return 0; fi
    echo "$unit is not installed"
    return 1
  fi
  svc_active "$unit" && active="yes"
  state="$(svc_enabled_state "$unit")"
  case "$mode" in
    active)
      [[ "$active" == "yes" ]] && return 0
      echo "$unit is not running"
      return 1
      ;;
    enabled_active)
      if [[ "$active" == "yes" && "$state" == "enabled" ]]; then return 0; fi
      echo "$unit is active=$active enabled=$state (expected active and enabled)"
      return 1
      ;;
    inactive)
      if [[ "$active" == "no" && "$state" != "enabled" && "$state" != "enabled-runtime" ]]; then return 0; fi
      echo "$unit is active=$active enabled=$state (expected stopped and disabled)"
      return 1
      ;;
    masked)
      [[ "$state" == "masked" ]] && return 0
      echo "$unit is $state (expected masked)"
      return 1
      ;;
    *)
      echo "unknown service mode: $mode"
      return 3
      ;;
  esac
}

fix_service() {
  local id="$1" unit mode optional
  IFS='|' read -r unit mode optional <<< "${R_PARAM[$id]:-}"
  if ! systemd_available; then echo "systemd is not running"; return 1; fi
  case "$mode" in
    active)
      systemctl start "$unit" >/dev/null 2>&1 || { echo "could not start $unit"; return 1; }
      ;;
    enabled_active)
      systemctl enable --now "$unit" >/dev/null 2>&1 || { echo "could not enable and start $unit"; return 1; }
      ;;
    inactive)
      systemctl stop "$unit" >/dev/null 2>&1 || true
      systemctl disable "$unit" >/dev/null 2>&1 || true
      if svc_active "$unit"; then echo "could not stop $unit"; return 1; fi
      ;;
    masked)
      systemctl stop "$unit" >/dev/null 2>&1 || true
      systemctl disable "$unit" >/dev/null 2>&1 || true
      systemctl mask "$unit" >/dev/null 2>&1 || { echo "could not mask $unit"; return 1; }
      ;;
    *)
      echo "unknown service mode: $mode"
      return 1
      ;;
  esac
  manifest_add SERVICE "$unit -> $mode"
  return 0
}

chk_services_disabled() {
  local id="$1" units=() unit offending=() active state
  read -r -a units <<< "${R_PARAM[$id]:-}"
  if ! systemd_available; then echo "systemd is not running"; return 2; fi
  for unit in "${units[@]}"; do
    service_is_required "$unit" && continue
    unit_exists "$unit" || continue
    active="no"
    svc_active "$unit" && active="yes"
    state="$(svc_enabled_state "$unit")"
    if [[ "$active" == "yes" || "$state" == "enabled" || "$state" == "enabled-runtime" ]]; then
      offending+=("$unit(active=$active,enabled=$state)")
    fi
  done
  if ((${#offending[@]} == 0)); then return 0; fi
  echo "services active or enabled: ${offending[*]}"
  return 1
}

fix_services_disabled() {
  local id="$1" units=() unit failed=0
  read -r -a units <<< "${R_PARAM[$id]:-}"
  if ! systemd_available; then echo "systemd is not running"; return 1; fi
  for unit in "${units[@]}"; do
    service_is_required "$unit" && continue
    unit_exists "$unit" || continue
    systemctl stop "$unit" >/dev/null 2>&1 || true
    systemctl disable "$unit" >/dev/null 2>&1 || true
    if svc_active "$unit"; then echo "could not stop $unit"; failed=1; fi
  done
  manifest_add SERVICE "disabled: ${units[*]}"
  return "$failed"
}

# =====================================================================
# SSH server configuration
# =====================================================================
sshd_binary() {
  local b
  for b in /usr/sbin/sshd /usr/local/sbin/sshd; do
    if [[ -x "$b" ]]; then printf '%s' "$b"; return 0; fi
  done
  return 1
}

chk_sshd() {
  local id="$1" opt op val bin dump cur
  IFS='|' read -r opt op val <<< "${R_PARAM[$id]:-}"
  if ! bin="$(sshd_binary)"; then
    echo "openssh-server is not installed"
    return 2
  fi
  if ! dump="$("$bin" -T 2>/dev/null)"; then
    echo "sshd -T failed (invalid configuration?)"
    return 1
  fi
  cur="$(awk -v o="$opt" 'tolower($1) == tolower(o) { $1 = ""; sub(/^[[:space:]]+/, ""); print; exit }' <<< "$dump")"
  cur="$(trim "$cur")"
  if [[ -z "$cur" ]]; then
    echo "option $opt is not reported by sshd -T"
    return 2
  fi
  local lowcur="${cur,,}" lowval="${val,,}"
  case "$op" in
    eq)
      [[ "$lowcur" == "$lowval" ]] && return 0
      ;;
    in)
      [[ ",$lowval," == *",$lowcur,"* ]] && return 0
      ;;
    le)
      if [[ "$lowcur" =~ ^[0-9]+$ && "$val" =~ ^[0-9]+$ ]] && (( 10#$lowcur <= 10#$val )); then return 0; fi
      ;;
    ge)
      if [[ "$lowcur" =~ ^[0-9]+$ && "$val" =~ ^[0-9]+$ ]] && (( 10#$lowcur >= 10#$val )); then return 0; fi
      ;;
    between)
      local lo="${val%%,*}" hi="${val#*,}"
      if [[ "$lowcur" =~ ^[0-9]+$ && "$lo" =~ ^[0-9]+$ && "$hi" =~ ^[0-9]+$ ]] && (( 10#$lowcur >= 10#$lo && 10#$lowcur <= 10#$hi )); then return 0; fi
      ;;
    subset)
      local allowed="${val,,}" item bad=()
      local -a items=()
      IFS=',' read -r -a items <<< "$lowcur"
      for item in "${items[@]}"; do
        item="$(trim "$item")"
        [[ -z "$item" ]] && continue
        [[ ",$allowed," == *",$item,"* ]] || bad+=("$item")
      done
      if ((${#bad[@]} == 0)); then return 0; fi
      echo "sshd $opt has weak or unexpected values: ${bad[*]}"
      return 1
      ;;
  esac
  echo "sshd $opt is '$cur' (expected $op $val)"
  return 1
}

fix_sshd() {
  local id="$1" opt op val desired main=/etc/ssh/sshd_config dropin_dir=/etc/ssh/sshd_config.d dropin
  dropin="$dropin_dir/00-hardeningtux.conf"
  IFS='|' read -r opt op val <<< "${R_PARAM[$id]:-}"
  case "$op" in
    in)      desired="${val%%,*}" ;;
    between) desired="${val#*,}" ;;
    subset)  desired="$val" ;;
    *)       desired="$val" ;;
  esac
  if [[ ! -f "$main" ]]; then echo "$main not found"; return 1; fi
  backup_ensure || return 1
  local use_dropin=0 target tmp bin
  if grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$main"; then use_dropin=1; fi
  tmp="$(mktemp)" || return 1
  if (( use_dropin )); then
    target="$dropin"
    mkdir -p -- "$dropin_dir" || { rm -f -- "$tmp"; return 1; }
    backup_file "$target" || { rm -f -- "$tmp"; return 1; }
    if [[ -f "$target" ]]; then
      awk -v key="$opt" -v val="$desired" '
        function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
        BEGIN { done = 0 }
        {
          line = $0
          t = trim(line)
          if (t != "" && t !~ /^#/) {
            n = split(t, parts, /[[:space:]]+/)
            if (tolower(parts[1]) == tolower(key)) {
              if (!done) { print key " " val; done = 1 }
              next
            }
          }
          print line
        }
        END { if (!done) print key " " val }
      ' "$target" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    else
      printf '%s %s\n' "$opt" "$desired" > "$tmp"
    fi
    chmod 600 -- "$tmp" 2>/dev/null || true
    if ! cat -- "$tmp" > "$target"; then rm -f -- "$tmp"; return 1; fi
    rm -f -- "$tmp"
    chmod 600 -- "$target" 2>/dev/null || true
  else
    target="$main"
    backup_file "$target" || { rm -f -- "$tmp"; return 1; }
    awk -v key="$opt" -v val="$desired" '
      function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
      BEGIN { done = 0; inmatch = 0 }
      {
        line = $0
        t = trim(line)
        if (t == "" || t ~ /^#/) { print line; next }
        n = split(t, parts, /[[:space:]]+/)
        low = tolower(parts[1])
        if (!inmatch && low == "match") {
          if (!done) { print key " " val; done = 1 }
          inmatch = 1
          print line
          next
        }
        if (!inmatch && low == tolower(key)) {
          if (!done) { print key " " val; done = 1 }
          next
        }
        print line
      }
      END { if (!done) print key " " val }
    ' "$target" > "$tmp" || { rm -f -- "$tmp"; return 1; }
    if ! cat -- "$tmp" > "$target"; then rm -f -- "$tmp"; return 1; fi
    rm -f -- "$tmp"
  fi
  if bin="$(sshd_binary)"; then
    if ! "$bin" -t >/dev/null 2>&1; then
      restore_backup_file "$target"
      echo "sshd -t rejected the new configuration; change reverted"
      return 1
    fi
  fi
  manifest_add SSHD "$opt $desired"
  if systemd_available; then
    local svc
    for svc in ssh sshd; do
      if systemctl is-active --quiet "$svc" 2>/dev/null; then
        if ! systemctl reload "$svc" >/dev/null 2>&1 && ! systemctl restart "$svc" >/dev/null 2>&1; then
          echo "configuration is valid but reloading $svc failed"
          return 1
        fi
        break
      fi
    done
  fi
  return 0
}

# =====================================================================
# PAM
# =====================================================================
pam_active_line() {
  local file="$1" regex="$2"
  [[ -r "$file" ]] || return 1
  grep -Ev '^[[:space:]]*#' -- "$file" 2>/dev/null | grep -E -- "$regex"
}

pam_has_active() {
  pam_active_line "$1" "$2" >/dev/null 2>&1
}

chk_pam_pwquality() {
  local file=/etc/pam.d/common-password
  [[ -r "$file" ]] || { echo "$file not found"; return 1; }
  if pam_has_active "$file" 'pam_(pwquality|cracklib)\.so'; then return 0; fi
  echo "no active pam_pwquality or pam_cracklib line in $file"
  return 1
}

fix_pam_pwquality() {
  local file=/etc/pam.d/common-password
  [[ -f "$file" ]] || { echo "$file not found"; return 1; }
  backup_ensure || return 1
  if ! pkg_installed libpam-pwquality; then
    pkg_install libpam-pwquality || return 1
  fi
  if [[ -f /usr/share/pam-configs/pwquality ]] && have pam-auth-update; then
    DEBIAN_FRONTEND=noninteractive pam-auth-update --enable pwquality >/dev/null 2>&1 || true
  fi
  if pam_has_active "$file" 'pam_(pwquality|cracklib)\.so'; then
    manifest_add PAM "pwquality enabled via pam-auth-update"
    return 0
  fi
  backup_file "$file" || return 1
  local tmp
  tmp="$(mktemp)" || return 1
  awk '
    BEGIN { done = 0 }
    {
      line = $0
      t = line
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", t)
      if (!done && t != "" && t !~ /^#/ && t ~ /^password[[:space:]]/) {
        print "password\trequisite\t\t\tpam_pwquality.so retry=3"
        if (line ~ /pam_unix\.so/ && line !~ /use_authtok/) { line = line " use_authtok" }
        print line
        done = 1
        next
      }
      if (line !~ /^[[:space:]]*#/ && line ~ /pam_unix\.so/ && line !~ /use_authtok/) {
        line = line " use_authtok"
      }
      print line
    }
  ' "$file" > "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! cat -- "$tmp" > "$file"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  manifest_add PAM "inserted pam_pwquality into $file"
  if pam_has_active "$file" 'pam_pwquality\.so'; then return 0; fi
  echo "could not enable pam_pwquality"
  return 1
}

chk_pam_remember() {
  local file=/etc/pam.d/common-password line n
  [[ -r "$file" ]] || { echo "$file not found"; return 1; }
  line="$(pam_active_line "$file" '^[[:space:]]*password.*pam_unix\.so' | head -n 1)"
  if [[ -z "$line" ]]; then echo "no active pam_unix password line in $file"; return 1; fi
  if [[ "$line" =~ remember=([0-9]+) ]]; then
    n="${BASH_REMATCH[1]}"
    (( n >= 5 )) && return 0
    echo "pam_unix remember=$n (expected 5 or more)"
    return 1
  fi
  echo "pam_unix password line has no remember= option (expected 5 or more)"
  return 1
}

fix_pam_remember() {
  local file=/etc/pam.d/common-password tmp
  [[ -f "$file" ]] || { echo "$file not found"; return 1; }
  backup_ensure || return 1
  backup_file "$file" || return 1
  tmp="$(mktemp)" || return 1
  awk '
    {
      line = $0
      if (line !~ /^[[:space:]]*#/ && line ~ /^[[:space:]]*password/ && line ~ /pam_unix\.so/) {
        if (line ~ /remember=[0-9]+/) { sub(/remember=[0-9]+/, "remember=5", line) }
        else { line = line " remember=5" }
      }
      print line
    }
  ' "$file" > "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! cat -- "$tmp" > "$file"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  manifest_add PAM "pam_unix remember=5 in $file"
  return 0
}

chk_pam_hash() {
  local file=/etc/pam.d/common-password line
  [[ -r "$file" ]] || { echo "$file not found"; return 1; }
  line="$(pam_active_line "$file" '^[[:space:]]*password.*pam_unix\.so' | head -n 1)"
  if [[ -z "$line" ]]; then echo "no active pam_unix password line in $file"; return 1; fi
  if [[ "$line" == *sha512* || "$line" == *yescrypt* ]]; then return 0; fi
  echo "pam_unix password line does not use sha512 or yescrypt"
  return 1
}

fix_pam_hash() {
  local file=/etc/pam.d/common-password tmp
  [[ -f "$file" ]] || { echo "$file not found"; return 1; }
  backup_ensure || return 1
  backup_file "$file" || return 1
  tmp="$(mktemp)" || return 1
  awk '
    {
      line = $0
      if (line !~ /^[[:space:]]*#/ && line ~ /^[[:space:]]*password/ && line ~ /pam_unix\.so/ && line !~ /sha512/ && line !~ /yescrypt/) {
        line = line " sha512"
      }
      print line
    }
  ' "$file" > "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! cat -- "$tmp" > "$file"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  manifest_add PAM "pam_unix hash option added in $file"
  return 0
}

chk_faillock_enabled() {
  local file=/etc/pam.d/common-auth
  [[ -r "$file" ]] || { echo "$file not found"; return 1; }
  if pam_has_active "$file" 'pam_(faillock|tally2)\.so'; then return 0; fi
  echo "no active pam_faillock or pam_tally2 line in $file"
  return 1
}

fix_faillock_enabled() {
  local file=/etc/pam.d/common-auth line tmp
  [[ -f "$file" ]] || { echo "$file not found"; return 1; }
  backup_ensure || return 1
  if [[ -f /usr/share/pam-configs/faillock ]] && have pam-auth-update; then
    DEBIAN_FRONTEND=noninteractive pam-auth-update --enable faillock >/dev/null 2>&1 || true
    if pam_has_active "$file" 'pam_(faillock|tally2)\.so'; then
      manifest_add PAM "faillock enabled via pam-auth-update"
      return 0
    fi
  fi
  if ! find /lib /usr/lib -name 'pam_faillock.so' -print -quit 2>/dev/null | grep -q .; then
    echo "pam_faillock.so is not installed"
    return 1
  fi
  line="$(pam_active_line "$file" '^[[:space:]]*auth.*pam_unix\.so' | head -n 1)"
  if [[ "$line" != *"[success=1"* ]]; then
    echo "cannot safely edit $file automatically (pam_unix line is not in the expected form)"
    return 1
  fi
  backup_file "$file" || return 1
  tmp="$(mktemp)" || return 1
  awk '
    BEGIN { done = 0 }
    {
      line = $0
      t = line
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", t)
      if (!done && t !~ /^#/ && line ~ /^[[:space:]]*auth/ && line ~ /\[success=1/ && line ~ /pam_unix\.so/) {
        print "auth\trequired\t\t\tpam_faillock.so preauth silent audit deny=5 unlock_time=900"
        print line
        print "auth\t[default=die]\t\tpam_faillock.so authfail audit deny=5 unlock_time=900"
        print "auth\tsufficient\t\tpam_faillock.so authsucc audit deny=5 unlock_time=900"
        done = 1
        next
      }
      print line
    }
  ' "$file" > "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! cat -- "$tmp" > "$file"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  manifest_add PAM "inserted pam_faillock into $file"
  if pam_has_active "$file" 'pam_faillock\.so'; then return 0; fi
  echo "could not enable pam_faillock"
  return 1
}

chk_pam_nullok() {
  local file=/etc/pam.d/common-auth
  [[ -r "$file" ]] || { echo "$file not found"; return 1; }
  if pam_active_line "$file" 'pam_unix\.so' | grep -Eq '(^|[[:space:]])nullok([[:space:]]|$)'; then
    echo "nullok is present on the pam_unix line in $file"
    return 1
  fi
  return 0
}

fix_pam_nullok() {
  local file=/etc/pam.d/common-auth tmp
  [[ -f "$file" ]] || { echo "$file not found"; return 1; }
  backup_ensure || return 1
  backup_file "$file" || return 1
  tmp="$(mktemp)" || return 1
  sed -E '/^[[:space:]]*#/!{/pam_unix\.so/{s/[[:space:]]+nullok([[:space:]]|$)/\1/g}}' "$file" > "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! cat -- "$tmp" > "$file"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  manifest_add PAM "removed nullok from $file"
  return 0
}

# =====================================================================
# sudoers
# =====================================================================
sudoers_files() {
  local f
  [[ -f /etc/sudoers ]] && printf '%s\n' /etc/sudoers
  for f in /etc/sudoers.d/*; do
    [[ -f "$f" && "$f" != *~ ]] && printf '%s\n' "$f"
  done
  return 0
}

chk_sudo_nopasswd() {
  local files=() f out=""
  mapfile -t files < <(sudoers_files)
  for f in "${files[@]}"; do
    while IFS= read -r line; do
      out+="$f: $line"$'\n'
    done < <(grep -nE '^[[:space:]]*[^#].*(NOPASSWD|!authenticate)' -- "$f" 2>/dev/null)
  done
  if [[ -n "$out" ]]; then
    echo "passwordless sudo entries:"
    printf '%s' "$out" | head -n 10
    return 1
  fi
  return 0
}

fix_sudo_nopasswd() {
  local files=() f tmp failed=0 any=0
  mapfile -t files < <(sudoers_files)
  backup_ensure || return 1
  for f in "${files[@]}"; do
    if ! grep -Eq '^[[:space:]]*[^#].*(NOPASSWD|!authenticate)' -- "$f" 2>/dev/null; then continue; fi
    any=1
    backup_file "$f" || { failed=1; continue; }
    tmp="$(mktemp)" || { failed=1; continue; }
    awk '/^[[:space:]]*[^#].*(NOPASSWD|!authenticate)/ { print "# [hardeningtux] " $0; next } { print }' "$f" > "$tmp" || { rm -f -- "$tmp"; failed=1; continue; }
    if have visudo && ! visudo -cf "$tmp" >/dev/null 2>&1; then
      echo "visudo rejected the edited $f; change reverted"
      rm -f -- "$tmp"
      restore_backup_file "$f"
      failed=1
      continue
    fi
    if ! cat -- "$tmp" > "$f"; then rm -f -- "$tmp"; failed=1; continue; fi
    rm -f -- "$tmp"
    manifest_add SUDOERS "removed passwordless entries from $f"
  done
  if (( failed )); then return 1; fi
  if (( any )) && have visudo && ! visudo -cf /etc/sudoers >/dev/null 2>&1; then
    echo "visudo rejects /etc/sudoers after the change"
    return 1
  fi
  return 0
}

chk_sudo_use_pty() {
  local files=() f
  mapfile -t files < <(sudoers_files)
  if ((${#files[@]} == 0)); then echo "/etc/sudoers is missing"; return 1; fi
  if grep -hEq '^[[:space:]]*Defaults[^#]*use_pty' "${files[@]}" 2>/dev/null; then return 0; fi
  echo "no active 'Defaults use_pty' in sudoers"
  return 1
}

fix_sudo_use_pty() {
  local target tmp
  [[ -f /etc/sudoers ]] || { echo "/etc/sudoers is missing"; return 1; }
  backup_ensure || return 1
  if grep -Eq '^[[:space:]]*[@#]includedir[[:space:]]+/etc/sudoers\.d' /etc/sudoers; then
    target=/etc/sudoers.d/99-hardeningtux
    tmp="$(mktemp)" || return 1
    printf 'Defaults use_pty\n' > "$tmp"
    if have visudo && ! visudo -cf "$tmp" >/dev/null 2>&1; then
      rm -f -- "$tmp"
      echo "visudo rejected the sudoers snippet"
      return 1
    fi
    if ! write_managed_file "$target" 0440 root:root < "$tmp"; then rm -f -- "$tmp"; return 1; fi
    rm -f -- "$tmp"
    manifest_add SUDOERS "Defaults use_pty in $target"
    return 0
  fi
  target=/etc/sudoers
  backup_file "$target" || return 1
  tmp="$(mktemp)" || return 1
  { cat -- "$target"; printf '\nDefaults use_pty\n'; } > "$tmp"
  if have visudo && ! visudo -cf "$tmp" >/dev/null 2>&1; then
    rm -f -- "$tmp"
    restore_backup_file "$target"
    echo "visudo rejected the edited /etc/sudoers"
    return 1
  fi
  if ! cat -- "$tmp" > "$target"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  manifest_add SUDOERS "Defaults use_pty appended to $target"
  return 0
}

# =====================================================================
# accounts
# =====================================================================
chk_uid0() {
  local user uid bad=()
  while IFS=: read -r user _ uid _; do
    if [[ "$uid" == "0" && "$user" != "root" ]]; then bad+=("$user"); fi
  done < /etc/passwd
  if ((${#bad[@]})); then echo "non-root accounts with UID 0: ${bad[*]}"; return 1; fi
  return 0
}

chk_empty_passwords() {
  local user pw bad=()
  if [[ ! -r /etc/shadow ]]; then echo "cannot read /etc/shadow (need root)"; return 2; fi
  while IFS=: read -r user pw _; do
    [[ -z "$pw" ]] && bad+=("$user")
  done < /etc/shadow
  if ((${#bad[@]})); then echo "accounts with empty password: ${bad[*]}"; return 1; fi
  return 0
}

fix_empty_passwords() {
  local user pw bad=() failed=0
  [[ -r /etc/shadow ]] || { echo "cannot read /etc/shadow"; return 1; }
  while IFS=: read -r user pw _; do
    [[ -z "$pw" ]] && bad+=("$user")
  done < /etc/shadow
  ((${#bad[@]})) || return 0
  backup_ensure || return 1
  for user in "${bad[@]}"; do
    if passwd -l "$user" >/dev/null 2>&1; then
      manifest_add LOCKED_USER "$user"
    else
      echo "failed to lock account $user"
      failed=1
    fi
  done
  return "$failed"
}

chk_root_locked() {
  local user pw
  if [[ ! -r /etc/shadow ]]; then echo "cannot read /etc/shadow (need root)"; return 2; fi
  while IFS=: read -r user pw _; do
    if [[ "$user" == "root" ]]; then
      if [[ "$pw" == '!'* || "$pw" == '*'* ]]; then return 0; fi
      echo "root has an active password hash (expected locked with ! or *)"
      return 1
    fi
  done < /etc/shadow
  echo "root entry not found in /etc/shadow"
  return 1
}

fix_root_locked() {
  backup_ensure || return 1
  if ! passwd -l root >/dev/null 2>&1; then echo "failed to lock root"; return 1; fi
  manifest_add LOCKED_USER "root"
  return 0
}

nologin_path() {
  if [[ -x /usr/sbin/nologin ]]; then printf '%s' /usr/sbin/nologin
  elif [[ -x /sbin/nologin ]]; then printf '%s' /sbin/nologin
  else printf '%s' /bin/false; fi
}

chk_system_shells() {
  local user uid shell bad=()
  while IFS=: read -r user _ uid _ _ _ shell; do
    (( uid < 1000 )) || continue
    case "$user" in root|sync|shutdown|halt) continue ;; esac
    case "$shell" in
      /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false|/bin/sync|/usr/bin/false) ;;
      *) bad+=("$user($shell)") ;;
    esac
  done < /etc/passwd
  if ((${#bad[@]})); then echo "system accounts with a login shell: ${bad[*]}"; return 1; fi
  return 0
}

fix_system_shells() {
  local user uid shell bad=() nologin failed=0
  nologin="$(nologin_path)"
  while IFS=: read -r user _ uid _ _ _ shell; do
    (( uid < 1000 )) || continue
    case "$user" in root|sync|shutdown|halt) continue ;; esac
    case "$shell" in
      /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false|/bin/sync) ;;
      *) bad+=("$user") ;;
    esac
  done < /etc/passwd
  ((${#bad[@]})) || return 0
  backup_ensure || return 1
  for user in "${bad[@]}"; do
    if usermod -s "$nologin" "$user" >/dev/null 2>&1; then
      manifest_add USER_SHELL "$user -> $nologin"
    else
      echo "failed to change shell for $user"
      failed=1
    fi
  done
  return "$failed"
}

chk_home_dirs() {
  local user _ uid _ _ home shell am ao bad=()
  while IFS=: read -r user _ uid _ _ home shell; do
    (( uid >= 1000 && uid < 60000 )) || continue
    [[ -d "$home" && ! -L "$home" ]] || continue
    am="$(file_mode "$home")"
    ao="$(file_owner "$home")"
    if ! mode_within "$am" 0750 || ! owner_matches "$ao" "$user:*"; then
      bad+=("$home($am,$ao)")
    fi
  done < /etc/passwd
  if ((${#bad[@]})); then echo "insecure home directories: ${bad[*]}"; return 1; fi
  return 0
}

fix_home_dirs() {
  local user _ uid gid _ home shell am ao failed=0
  backup_ensure || return 1
  while IFS=: read -r user _ uid gid _ home shell; do
    (( uid >= 1000 && uid < 60000 )) || continue
    [[ -d "$home" && ! -L "$home" ]] || continue
    am="$(file_mode "$home")"
    ao="$(file_owner "$home")"
    if mode_within "$am" 0750 && owner_matches "$ao" "$user:*"; then continue; fi
    backup_file "$home" || { failed=1; continue; }
    if [[ "${ao%%:*}" != "$user" ]]; then
      chown -- "$user:$gid" "$home" 2>/dev/null || chown -- "$user" "$home" 2>/dev/null || { echo "chown failed on $home"; failed=1; }
    fi
    chmod -- 0750 "$home" 2>/dev/null || { echo "chmod failed on $home"; failed=1; }
    manifest_add HOME_DIR "$home -> 0750 $user:$gid"
  done < /etc/passwd
  return "$failed"
}

chk_profile_umask() {
  local u
  if ! have bash; then echo "bash is not available"; return 2; fi
  u="$(bash -lc 'umask' 2>/dev/null | tail -n 1)"
  u="$(trim "$u")"
  if [[ ! "$u" =~ ^[0-7]{3,4}$ ]]; then echo "cannot read the login shell umask"; return 2; fi
  if (( (8#$u & 8#027) == 8#027 )); then return 0; fi
  echo "login shell umask is $u (expected 027 or stricter)"
  return 1
}

fix_profile_umask() {
  local file=/etc/profile.d/99-hardeningtux-umask.sh
  backup_ensure || return 1
  if ! write_managed_file "$file" 0644 root:root <<'EOF'
# hardeningtux: restrictive default umask
umask 027
EOF
  then
    return 1
  fi
  manifest_add UMASK "umask 027 in $file"
  return 0
}

# =====================================================================
# filesystem / cron restrictions
# =====================================================================
chk_tmp() {
  local am ao
  if [[ ! -d /tmp ]]; then echo "/tmp is missing"; return 1; fi
  am="$(file_mode /tmp)"
  ao="$(file_owner /tmp)"
  if [[ "$ao" == "root:root" ]] && [[ "$am" =~ ^[0-7]{3,4}$ ]] && (( (8#$am & 8#1000) != 0 && (8#$am & 8#0002) != 0 )); then
    return 0
  fi
  echo "/tmp is $am $ao (expected 1777 root:root)"
  return 1
}

fix_tmp() {
  backup_ensure || return 1
  backup_file /tmp || return 1
  chmod -- 1777 /tmp || { echo "chmod failed on /tmp"; return 1; }
  chown -- root:root /tmp || { echo "chown failed on /tmp"; return 1; }
  manifest_add PERMISSIONS "/tmp -> 1777 root:root"
  return 0
}

chk_mount_opts() {
  local target opts need opt bad=() details=()
  if ! have findmnt; then echo "findmnt is not available"; return 2; fi
  for target in /tmp /var/tmp; do
    [[ -d "$target" ]] || continue
    opts="$(findmnt -no OPTIONS --target "$target" 2>/dev/null)"
    [[ -n "$opts" ]] || continue
    bad=()
    for opt in nodev nosuid noexec; do
      [[ ",$opts," == *",$opt,"* ]] || bad+=("$opt")
    done
    if ((${#bad[@]})); then details+=("$target on '$(findmnt -no TARGET --target "$target" 2>/dev/null)' lacks ${bad[*]}"); fi
  done
  if ((${#details[@]})); then echo "mount options: ${details[*]}"; return 1; fi
  return 0
}

chk_world_writable() {
  local dirs=(/etc /home /opt /srv /usr/local /var/www /var/spool)
  local d f found=()
  for d in "${dirs[@]}"; do
    [[ -d "$d" ]] || continue
    while IFS= read -r f; do
      [[ -n "$f" ]] && found+=("$f")
    done < <(timeout 15 find "$d" -xdev -type f -perm -0002 -print 2>/dev/null)
  done
  if ((${#found[@]} == 0)); then return 0; fi
  echo "world-writable files (${#found[@]}): ${found[*]:0:12}"
  return 1
}

chk_orphans() {
  local f found=()
  while IFS= read -r f; do
    [[ -n "$f" ]] && found+=("$f")
  done < <(timeout 25 find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /workspace \) -prune -o \( -nouser -o -nogroup \) -print 2>/dev/null)
  if ((${#found[@]} == 0)); then return 0; fi
  echo "orphaned files (no valid owner or group): ${found[*]:0:12}"
  return 1
}

chk_legacy_trust() {
  local user _ uid _ _ home shell found=() f
  [[ -e /etc/hosts.equiv ]] && found+=(/etc/hosts.equiv)
  while IFS=: read -r user _ uid _ _ home shell; do
    (( uid >= 1000 && uid < 60000 )) || continue
    [[ -d "$home" ]] || continue
    for f in .rhosts .shosts .netrc; do
      [[ -e "$home/$f" || -L "$home/$f" ]] && found+=("$home/$f")
    done
  done < /etc/passwd
  if ((${#found[@]})); then echo "legacy trust files present: ${found[*]}"; return 1; fi
  return 0
}

fix_legacy_trust() {
  local user _ uid _ _ home shell found=() f failed=0
  [[ -e /etc/hosts.equiv ]] && found+=(/etc/hosts.equiv)
  while IFS=: read -r user _ uid _ _ home shell; do
    (( uid >= 1000 && uid < 60000 )) || continue
    [[ -d "$home" ]] || continue
    for f in .rhosts .shosts .netrc; do
      [[ -e "$home/$f" || -L "$home/$f" ]] && found+=("$home/$f")
    done
  done < /etc/passwd
  ((${#found[@]})) || return 0
  backup_ensure || return 1
  for f in "${found[@]}"; do
    backup_file "$f" || { failed=1; continue; }
    if rm -f -- "$f"; then
      manifest_add REMOVED_FILE "$f"
    else
      echo "failed to remove $f"
      failed=1
    fi
  done
  return "$failed"
}

# param: path|mode|owner
chk_allow_file() {
  local id="$1" path mode owner am ao
  IFS='|' read -r path mode owner <<< "${R_PARAM[$id]:-}"
  if [[ ! -e "$path" ]]; then echo "missing: $path"; return 1; fi
  am="$(file_mode "$path")"
  ao="$(file_owner "$path")"
  if mode_within "$am" "$mode" && owner_matches "$ao" "$owner"; then return 0; fi
  echo "$path is $am $ao (expected max $mode $owner)"
  return 1
}

fix_allow_file() {
  local id="$1" path mode owner am
  IFS='|' read -r path mode owner <<< "${R_PARAM[$id]:-}"
  backup_ensure || return 1
  if [[ ! -e "$path" ]]; then
    if ! write_managed_file "$path" "$mode" "$owner" <<< "root"; then return 1; fi
    manifest_add ALLOWFILE "created $path (root only, $mode $owner)"
    return 0
  fi
  backup_file "$path" || return 1
  am="$(file_mode "$path")"
  if ! mode_within "$am" "$mode"; then
    chmod -- "$mode" "$path" || { echo "chmod failed on $path"; return 1; }
  fi
  set_owner "$path" "$owner" || { echo "chown failed on $path"; return 1; }
  manifest_add ALLOWFILE "restricted $path ($mode $owner)"
  return 0
}

# =====================================================================
# UFW firewall
# =====================================================================
chk_ufw_active() {
  local out
  if ! have ufw; then echo "ufw is not installed"; return 2; fi
  if ! out="$(ufw status 2>&1)"; then echo "cannot read ufw status: $out"; return 2; fi
  if grep -q '^Status: active' <<< "$out"; then return 0; fi
  if grep -q '^Status: inactive' <<< "$out"; then echo "ufw is inactive"; return 1; fi
  echo "cannot read ufw status (need root?)"; return 2
}

fix_ufw_active() {
  local ports=() p out
  backup_ensure || return 1
  if ! have ufw; then
    pkg_install ufw || return 1
  fi
  if [[ -x /usr/sbin/sshd ]]; then
    while IFS= read -r p; do
      [[ "$p" =~ ^[0-9]+$ ]] && ports+=("$p")
    done < <(/usr/sbin/sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }')
  fi
  ((${#ports[@]})) || ports=(22)
  for p in "${ports[@]}"; do ufw allow "${p}/tcp" >/dev/null 2>&1 || true; done
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  ufw default deny routed >/dev/null 2>&1 || true
  if ! out="$(ufw --force enable 2>&1)"; then
    echo "ufw enable failed: $out"
    return 1
  fi
  manifest_add FIREWALL "ufw enabled; SSH allowed on port(s): ${ports[*]}"
  return 0
}

chk_ufw_defaults() {
  local out line
  if ! have ufw; then echo "ufw is not installed"; return 2; fi
  if ! out="$(ufw status verbose 2>&1)"; then echo "cannot read ufw status: $out"; return 2; fi
  line="$(grep -E '^Default:' <<< "$out" | head -n 1)"
  if [[ -z "$line" ]]; then echo "cannot read ufw default policy (need root?)"; return 2; fi
  if [[ "$line" == *"deny (incoming)"* && "$line" == *"allow (outgoing)"* && "$line" == *"deny (routed)"* ]]; then
    return 0
  fi
  echo "ufw policy is: $line (expected deny incoming, allow outgoing, deny routed)"
  return 1
}

fix_ufw_defaults() {
  local out line
  if ! have ufw; then echo "ufw is not installed"; return 1; fi
  if ! ufw default deny incoming >/dev/null 2>&1; then echo "could not set default deny incoming"; return 1; fi
  if ! ufw default allow outgoing >/dev/null 2>&1; then echo "could not set default allow outgoing"; return 1; fi
  if ! ufw default deny routed >/dev/null 2>&1; then echo "could not set default deny routed"; return 1; fi
  out="$(ufw status verbose 2>&1)"
  line="$(grep -E '^Default:' <<< "$out" | head -n 1)"
  if [[ "$line" == *"deny (incoming)"* && "$line" == *"allow (outgoing)"* && "$line" == *"deny (routed)"* ]]; then
    manifest_add FIREWALL "ufw defaults: deny incoming, allow outgoing, deny routed"
    return 0
  fi
  echo "ufw default policy not applied as expected: $line"
  return 1
}

# =====================================================================
# logging and audit
# =====================================================================
chk_journald_dir() {
  if [[ -d /var/log/journal ]]; then return 0; fi
  echo "/var/log/journal does not exist"
  return 1
}

fix_journald_dir() {
  backup_ensure || return 1
  if ! mkdir -p -- /var/log/journal; then echo "cannot create /var/log/journal"; return 1; fi
  chmod -- 2755 /var/log/journal 2>/dev/null || true
  if getent group systemd-journal >/dev/null 2>&1; then
    chgrp -- systemd-journal /var/log/journal 2>/dev/null || true
  fi
  if systemd_available && svc_active systemd-journald; then
    systemctl restart systemd-journald >/dev/null 2>&1 || true
  fi
  manifest_add JOURNAL_DIR "/var/log/journal"
  return 0
}

audit_rules_baseline() {
  local arch
  arch="$(uname -m 2>/dev/null || echo unknown)"
  printf '%s\n' "# hardeningtux-linux audit baseline"
  local f
  for f in /etc/passwd /etc/passwd- /etc/group /etc/group- /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k identity"
  done
  for f in /etc/sudoers /etc/sudoers.d; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k scope"
  done
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k sshd"
  done
  for f in /etc/crontab /etc/cron.d /var/spool/cron /etc/anacrontab; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k cron"
  done
  for f in /etc/pam.d /etc/security /etc/security/faillock.conf; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k pam"
  done
  for f in /etc/modprobe.d /etc/ld.so.conf /etc/ld.so.conf.d; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k modules"
  done
  for f in /var/log/auth.log /var/log/sudo.log /var/log/faillock; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k auth"
  done
  for f in /var/log/wtmp /var/log/btmp /var/log/lastlog /var/run/utmp; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k session"
  done
  for f in /var/log/tallylog /var/log/faillock; do
    [[ -e "$f" ]] && printf '%s\n' "-w $f -p wa -k logins"
  done
  if [[ "$arch" == "x86_64" ]]; then
    printf '%s\n' "-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change"
    printf '%s\n' "-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale"
    printf '%s\n' "-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access"
    printf '%s\n' "-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access"
    printf '%s\n' "-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=4294967295 -k perm_mod"
    printf '%s\n' "-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=4294967295 -k perm_mod"
    printf '%s\n' "-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete"
    printf '%s\n' "-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k exec"
    printf '%s\n' "-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time-change"
    printf '%s\n' "-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale"
    printf '%s\n' "-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete"
  elif [[ "$arch" == "aarch64" || "$arch" == "arm64" ]]; then
    printf '%s\n' "-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change"
    printf '%s\n' "-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale"
    printf '%s\n' "-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access"
    printf '%s\n' "-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access"
    printf '%s\n' "-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=4294967295 -k perm_mod"
    printf '%s\n' "-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=4294967295 -k perm_mod"
    printf '%s\n' "-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete"
    printf '%s\n' "-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k exec"
  fi
  return 0
}

chk_audit_rules() {
  local file=/etc/audit/rules.d/99-hardeningtux.rules k missing=()
  if [[ ! -f "$file" ]]; then echo "missing audit rules file: $file"; return 1; fi
  for k in identity scope sshd cron pam modules session logins time-change system-locale access perm_mod delete exec; do
    grep -q -- "-k $k" "$file" || missing+=("$k")
  done
  if ((${#missing[@]})); then echo "audit rules file lacks keys: ${missing[*]}"; return 1; fi
  return 0
}

fix_audit_rules() {
  local file=/etc/audit/rules.d/99-hardeningtux.rules tmp
  backup_ensure || return 1
  tmp="$(mktemp)" || return 1
  audit_rules_baseline > "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! write_managed_file "$file" 0640 root:root < "$tmp"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  if have augenrules; then
    if ! augenrules --load >/dev/null 2>&1; then
      restore_backup_file "$file"
      echo "augenrules --load failed; audit rules file reverted"
      return 1
    fi
  elif have auditctl; then
    if ! auditctl -R "$file" >/dev/null 2>&1; then
      restore_backup_file "$file"
      echo "auditctl -R failed; audit rules file reverted"
      return 1
    fi
  else
    restore_backup_file "$file"
    echo "augenrules and auditctl are not available"
    return 1
  fi
  manifest_add AUDIT "baseline rules loaded from $file"
  return 0
}

# =====================================================================
# automatic updates
# =====================================================================
chk_apt_periodic() {
  local file=/etc/apt/apt.conf.d/20auto-upgrades
  if [[ ! -r "$file" ]]; then echo "missing file: $file"; return 1; fi
  if ! grep -Eq '^[[:space:]]*APT::Periodic::Update-Package-Lists[[:space:]]+"1";' "$file"; then
    echo "Update-Package-Lists is not set to \"1\" in $file"
    return 1
  fi
  if ! grep -Eq '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"1";' "$file"; then
    echo "Unattended-Upgrade is not set to \"1\" in $file"
    return 1
  fi
  return 0
}

fix_apt_periodic() {
  local file=/etc/apt/apt.conf.d/20auto-upgrades
  backup_ensure || return 1
  if ! write_managed_file "$file" 0644 root:root <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Unattended-Upgrade "1";
EOF
  then
    return 1
  fi
  manifest_add APT_PERIODIC "$file"
  return 0
}

# =====================================================================
# banners
# =====================================================================
chk_banner() {
  local id="$1" path
  IFS='|' read -r path _ <<< "${R_PARAM[$id]:-}"
  if [[ ! -f "$path" ]]; then echo "missing banner file: $path"; return 1; fi
  if grep -Eiq 'authori[sz]ed use|authorized to use|monitored|prohibited' -- "$path" 2>/dev/null; then return 0; fi
  echo "$path has no authorized-use warning banner"
  return 1
}

fix_banner() {
  local id="$1" path
  IFS='|' read -r path _ <<< "${R_PARAM[$id]:-}"
  backup_ensure || return 1
  if ! write_managed_file "$path" 0644 root:root <<'EOF'
*******************************************************************************
                       AUTHORIZED USE ONLY
This system is monitored. Unauthorized access is prohibited and will be
prosecuted. Disconnect now if you are not an authorized user.
*******************************************************************************
EOF
  then
    return 1
  fi
  manifest_add BANNER "$path"
  return 0
}

# =====================================================================
# kernel modules / limits / AppArmor
# =====================================================================
HT_MODULES=(cramfs freevxfs jffs2 hfs hfsplus udf dccp sctp rds tipc)

chk_modules() {
  local file=/etc/modprobe.d/99-hardeningtux.conf m missing=() loaded=()
  for m in "${HT_MODULES[@]}"; do
    if [[ ! -f "$file" ]] \
      || ! grep -Eq "^[[:space:]]*install[[:space:]]+$m[[:space:]]+/bin/true" "$file" \
      || ! grep -Eq "^[[:space:]]*blacklist[[:space:]]+$m([[:space:]]|$)" "$file"; then
      missing+=("$m")
    fi
    [[ -d "/sys/module/$m" ]] && loaded+=("$m")
  done
  if ((${#missing[@]} == 0 && ${#loaded[@]} == 0)); then return 0; fi
  local mstr="none" lstr="none"
  ((${#missing[@]})) && mstr="${missing[*]}"
  ((${#loaded[@]})) && lstr="${loaded[*]}"
  echo "not disabled in $file: $mstr; still loaded: $lstr"
  return 1
}

fix_modules() {
  local file=/etc/modprobe.d/99-hardeningtux.conf m tmp
  backup_ensure || return 1
  tmp="$(mktemp)" || return 1
  {
    printf '%s\n' "# hardeningtux: disable unused filesystem and protocol modules"
    for m in "${HT_MODULES[@]}"; do
      printf 'install %s /bin/true\n' "$m"
      printf 'blacklist %s\n' "$m"
    done
  } > "$tmp" || { rm -f -- "$tmp"; return 1; }
  if ! write_managed_file "$file" 0644 root:root < "$tmp"; then
    rm -f -- "$tmp"
    return 1
  fi
  rm -f -- "$tmp"
  for m in "${HT_MODULES[@]}"; do
    if [[ -d "/sys/module/$m" ]]; then
      modprobe -r "$m" >/dev/null 2>&1 || true
    fi
  done
  manifest_add MODPROBE "disabled modules: ${HT_MODULES[*]}"
  return 0
}

chk_core_limits() {
  local file=/etc/security/limits.d/99-hardeningtux.conf
  if [[ ! -r "$file" ]]; then echo "missing file: $file"; return 1; fi
  if ! grep -Eq '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0([[:space:]]|$)' "$file"; then
    echo "$file does not set '* hard core 0'"
    return 1
  fi
  if ! grep -Eq '^[[:space:]]*\*[[:space:]]+soft[[:space:]]+core[[:space:]]+0([[:space:]]|$)' "$file"; then
    echo "$file does not set '* soft core 0'"
    return 1
  fi
  return 0
}

fix_core_limits() {
  local file=/etc/security/limits.d/99-hardeningtux.conf
  backup_ensure || return 1
  if ! write_managed_file "$file" 0644 root:root <<'EOF'
# hardeningtux: disable core dumps for all users
* hard core 0
* soft core 0
EOF
  then
    return 1
  fi
  manifest_add COREDUMP "$file"
  return 0
}

chk_apparmor() {
  local param=/sys/module/apparmor/parameters/enabled val
  if [[ ! -r "$param" ]]; then echo "AppArmor is not available in the kernel"; return 1; fi
  val="$(trim "$(cat -- "$param" 2>/dev/null)")"
  if [[ "$val" == "Y" ]]; then return 0; fi
  echo "AppArmor kernel support is disabled (enabled=$val)"
  return 1
}

fix_apparmor() {
  backup_ensure || return 1
  if ! pkg_installed apparmor; then
    pkg_install apparmor || true
  fi
  if systemd_available && unit_exists apparmor.service; then
    systemctl enable --now apparmor.service >/dev/null 2>&1 || true
  fi
  manifest_add APPARMOR "apparmor package/service enabled"
  local val
  val="$(trim "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)")"
  if [[ "$val" == "Y" ]]; then return 0; fi
  echo "AppArmor is still not enabled (kernel or boot parameter)"
  return 1
}

# =====================================================================
# service review
# =====================================================================
HT_REVIEW_PKGS=(apache2 nginx lighttpd samba snmpd dovecot-core squid rpcbind nfs-kernel-server bind9 isc-dhcp-server)

chk_review_services() {
  local p installed=()
  for p in "${HT_REVIEW_PKGS[@]}"; do
    pkg_installed "$p" && installed+=("$p")
  done
  if ((${#installed[@]})); then
    echo "server packages installed: ${installed[*]} (remove or secure them if the scenario does not need them)"
    return 1
  fi
  return 0
}

# =====================================================================
# misc: ctrl-alt-del, time sync
# =====================================================================
chk_ctrlaltdel() {
  local state
  if ! systemd_available; then echo "systemd is not running"; return 2; fi
  state="$(svc_enabled_state ctrl-alt-del.target)"
  if [[ "$state" == "masked" ]]; then return 0; fi
  echo "ctrl-alt-del.target is $state (expected masked)"
  return 1
}

fix_ctrlaltdel() {
  if ! systemd_available; then echo "systemd is not running"; return 1; fi
  systemctl mask ctrl-alt-del.target >/dev/null 2>&1 || { echo "could not mask ctrl-alt-del.target"; return 1; }
  manifest_add MISC "ctrl-alt-del.target masked"
  return 0
}

chk_timesync() {
  local u
  if ! systemd_available; then echo "systemd is not running"; return 2; fi
  for u in chrony.service chronyd.service systemd-timesyncd.service ntpsec.service ntp.service; do
    if unit_exists "$u" && svc_active "$u"; then return 0; fi
  done
  echo "no time synchronization service is active"
  return 1
}

fix_timesync() {
  local u
  if ! systemd_available; then echo "systemd is not running"; return 1; fi
  for u in systemd-timesyncd.service chrony.service chronyd.service ntpsec.service; do
    if unit_exists "$u"; then
      if systemctl enable --now "$u" >/dev/null 2>&1; then
        manifest_add TIMESYNC "$u enabled"
        return 0
      fi
    fi
  done
  echo "could not start a time synchronization service"
  return 1
}
