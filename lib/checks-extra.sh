#!/usr/bin/env bash
# checks-extra.sh - additional checks and fixes for CyberPatriot scenarios
# shellcheck shell=bash

# =====================================================================
# PAM options
# =====================================================================
chk_pam_opt() {
  local id="$1" file regex opt op val line cur
  IFS='|' read -r file regex opt op val <<< "${R_PARAM[$id]:-}"
  [[ -r "$file" ]] || { echo "$file not found"; return 1; }
  line="$(pam_active_line "$file" "$regex" | head -n 1)"
  [[ -n "$line" ]] || { echo "no active line matching '$regex' in $file"; return 1; }
  if [[ "$line" =~ (^|[[:space:]])${opt}=([^[:space:]]+) ]]; then
    cur="${BASH_REMATCH[2]}"
  else
    echo "$opt is not set on the matching line in $file (expected $op $val)"
    return 1
  fi
  if [[ "$cur" == "$val" ]]; then return 0; fi
  if [[ "$cur" =~ ^[0-9]+$ && "$val" =~ ^[0-9]+$ ]]; then
    if [[ "$op" == "ge" ]] && (( 10#$cur >= 10#$val )); then return 0; fi
    if [[ "$op" == "le" ]] && (( 10#$cur <= 10#$val )); then return 0; fi
  fi
  echo "$opt is '$cur' in $file (expected $op $val)"
  return 1
}

fix_pam_opt() {
  local id="$1" file regex opt op val desired tmp rc
  IFS='|' read -r file regex opt op val <<< "${R_PARAM[$id]:-}"
  [[ -f "$file" ]] || { echo "$file not found"; return 1; }
  case "$op" in
    le|between) desired="$val" ;;
    *) desired="${val%%,*}" ;;
  esac
  backup_ensure || return 1
  backup_file "$file" || return 1
  tmp="$(mktemp)" || return 1
  awk -v re="$regex" -v opt="$opt" -v val="$desired" '
    BEGIN { matched = 0 }
    {
      line = $0
      if (line !~ /^[[:space:]]*#/ && line ~ re) {
        matched = 1
        n = split(line, parts, /[[:space:]]+/)
        out = ""
        for (i = 1; i <= n; i++) {
          if (parts[i] == "") continue
          if (parts[i] ~ ("^" opt "=")) continue
          out = out (out == "" ? "" : " ") parts[i]
        }
        line = out " " opt "=" val
      }
      print line
    }
    END { if (!matched) exit 3 }
  ' "$file" > "$tmp"
  rc=$?
  if (( rc != 0 )); then
    rm -f -- "$tmp"
    if (( rc == 3 )); then echo "no active line matching '$regex' in $file"; return 1; fi
    return 1
  fi
  if ! cat -- "$tmp" > "$file"; then rm -f -- "$tmp"; return 1; fi
  rm -f -- "$tmp"
  manifest_add PAM "$file: $opt=$desired"
  return 0
}

# =====================================================================
# Accounts (per-user aging, scenario users/admins/groups, bad entries)
# =====================================================================
chk_human_password_aging() {
  local limit="${SCENARIO_PASSWORD_MAX_DAYS:-90}" limit_display
  local user pw _ _ max _rest bad=()
  local -A humans=()
  limit_display="$limit"
  [[ -r /etc/shadow ]] || { echo "cannot read /etc/shadow (need root)"; return 2; }
  while IFS= read -r user; do humans["$user"]=1; done < <(human_users)
  while IFS=: read -r user pw _ _ max _rest; do
    [[ -n "${humans[$user]:-}" ]] || continue
    [[ "$pw" == '!'* || "$pw" == '*'* ]] && continue
    if [[ ! "$max" =~ ^[0-9]+$ ]] || (( 10#$max == 0 || 10#$max > limit )); then
      bad+=("$user(max=$max)")
    fi
  done < /etc/shadow
  if ((${#bad[@]})); then
    echo "accounts with maximum password age above ${limit_display} days: ${bad[*]}"
    return 1
  fi
  return 0
}

fix_human_password_aging() {
  local limit="${SCENARIO_PASSWORD_MAX_DAYS:-90}"
  local user pw _ _ max _rest failed=0 bad=()
  local -A humans=()
  [[ -r /etc/shadow ]] || { echo "cannot read /etc/shadow"; return 1; }
  while IFS= read -r user; do humans["$user"]=1; done < <(human_users)
  while IFS=: read -r user pw _ _ max _rest; do
    [[ -n "${humans[$user]:-}" ]] || continue
    [[ "$pw" == '!'* || "$pw" == '*'* ]] && continue
    if [[ ! "$max" =~ ^[0-9]+$ ]] || (( 10#$max == 0 || 10#$max > limit )); then
      bad+=("$user")
    fi
  done < /etc/shadow
  ((${#bad[@]})) || return 0
  backup_ensure || return 1
  for user in "${bad[@]}"; do
    if chage -M "$limit" "$user" >/dev/null 2>&1; then
      manifest_add CHAGE "$user PASS_MAX_DAYS=$limit"
    else
      echo "failed to set maximum password age for $user"
      failed=1
    fi
  done
  return "$failed"
}

scenario_unauthorized_users() {
  local user
  local -A humans=()
  while IFS= read -r user; do humans["$user"]=1; done < <(human_users)
  for user in "${!humans[@]}"; do
    list_contains "$user" "${AUTHORIZED_USERS[@]}" || printf '%s\n' "$user"
  done | sort
}

chk_scenario_users() {
  local bad=()
  if [[ "${SCENARIO_SEEN[AUTHORIZED_USERS]:-0}" != "1" ]]; then
    echo "no AUTHORIZED_USERS list in the scenario"
    return 2
  fi
  mapfile -t bad < <(scenario_unauthorized_users)
  if ((${#bad[@]})); then
    echo "unauthorized user accounts: ${bad[*]}"
    return 1
  fi
  return 0
}

fix_scenario_users() {
  local bad=() user failed=0
  [[ "${SCENARIO_SEEN[AUTHORIZED_USERS]:-0}" == "1" ]] || { echo "no AUTHORIZED_USERS list in the scenario"; return 1; }
  mapfile -t bad < <(scenario_unauthorized_users)
  ((${#bad[@]})) || return 0
  backup_ensure || return 1
  for user in "${bad[@]}"; do
    if have deluser; then
      deluser --remove-home "$user" >/dev/null 2>&1 || deluser "$user" >/dev/null 2>&1 || failed=1
    else
      userdel -r "$user" >/dev/null 2>&1 || userdel "$user" >/dev/null 2>&1 || failed=1
    fi
    if getent passwd "$user" >/dev/null 2>&1; then
      echo "failed to remove user $user"
      failed=1
    else
      manifest_add REMOVED_USER "$user"
    fi
  done
  return "$failed"
}

chk_scenario_admins() {
  local grp members member bad=()
  local -a arr=()
  if [[ "${SCENARIO_SEEN[AUTHORIZED_ADMINS]:-0}" != "1" ]]; then
    echo "no AUTHORIZED_ADMINS list in the scenario"
    return 2
  fi
  for grp in sudo admin wheel; do
    getent group "$grp" >/dev/null 2>&1 || continue
    members="$(getent group "$grp" | cut -d: -f4)"
    IFS=',' read -r -a arr <<< "$members"
    for member in "${arr[@]}"; do
      [[ -n "$member" ]] || continue
      list_contains "$member" "${AUTHORIZED_ADMINS[@]}" || bad+=("$member:$grp")
    done
  done
  if ((${#bad[@]})); then
    echo "unauthorized administrator group members: ${bad[*]}"
    return 1
  fi
  return 0
}

fix_scenario_admins() {
  local grp members member bad=() failed=0 entry
  local -a arr=()
  [[ "${SCENARIO_SEEN[AUTHORIZED_ADMINS]:-0}" == "1" ]] || { echo "no AUTHORIZED_ADMINS list in the scenario"; return 1; }
  for grp in sudo admin wheel; do
    getent group "$grp" >/dev/null 2>&1 || continue
    members="$(getent group "$grp" | cut -d: -f4)"
    IFS=',' read -r -a arr <<< "$members"
    for member in "${arr[@]}"; do
      [[ -n "$member" ]] || continue
      list_contains "$member" "${AUTHORIZED_ADMINS[@]}" && continue
      if have gpasswd; then
        gpasswd -d "$member" "$grp" >/dev/null 2>&1 || failed=1
      else
        deluser "$member" "$grp" >/dev/null 2>&1 || failed=1
      fi
      entry="$member:$grp"
      if ! id -nG "$member" 2>/dev/null | tr ' ' '\n' | grep -qx "$grp"; then
        manifest_add GROUP_REMOVE "$entry"
      else
        echo "failed to remove $member from group $grp"
      fi
    done
  done
  return "$failed"
}

chk_scenario_groups() {
  local spec group members current member
  local -a want=() have_members=() bad=()
  ((${#REQUIRED_GROUPS[@]})) || { echo "no REQUIRED_GROUPS in the scenario"; return 2; }
  for spec in "${REQUIRED_GROUPS[@]}"; do
    group="${spec%%:*}"
    members=""
    [[ "$spec" == *:* ]] && members="${spec#*:}"
    group="$(trim "$group")"
    [[ -n "$group" ]] || continue
    if ! getent group "$group" >/dev/null 2>&1; then
      bad+=("$group(missing group)")
      continue
    fi
    current="$(getent group "$group" | cut -d: -f4)"
    IFS=',' read -r -a have_members <<< "$current"
    IFS=',' read -r -a want <<< "$members"
    for member in "${want[@]}"; do
      member="$(trim "$member")"
      [[ -n "$member" ]] || continue
      if ! id "$member" >/dev/null 2>&1; then
        bad+=("$group:$member(missing user)")
      elif ! list_contains "$member" "${have_members[@]}"; then
        bad+=("$group:$member")
      fi
    done
  done
  if ((${#bad[@]})); then
    echo "required groups or members missing: ${bad[*]}"
    return 1
  fi
  return 0
}

fix_scenario_groups() {
  local spec group members member failed=0
  local -a want=()
  ((${#REQUIRED_GROUPS[@]})) || { echo "no REQUIRED_GROUPS in the scenario"; return 1; }
  backup_ensure || return 1
  for spec in "${REQUIRED_GROUPS[@]}"; do
    group="${spec%%:*}"
    members=""
    [[ "$spec" == *:* ]] && members="${spec#*:}"
    group="$(trim "$group")"
    [[ -n "$group" ]] || continue
    if ! getent group "$group" >/dev/null 2>&1; then
      if have groupadd && groupadd "$group" >/dev/null 2>&1; then
        manifest_add GROUP_ADD "$group"
      else
        echo "failed to create group $group"
        failed=1
        continue
      fi
    fi
    IFS=',' read -r -a want <<< "$members"
    for member in "${want[@]}"; do
      member="$(trim "$member")"
      [[ -n "$member" ]] || continue
      if ! id "$member" >/dev/null 2>&1; then
        echo "cannot add missing user $member to group $group"
        failed=1
        continue
      fi
      if id -nG "$member" 2>/dev/null | tr ' ' '\n' | grep -qx "$group"; then continue; fi
      if have gpasswd; then
        gpasswd -a "$member" "$group" >/dev/null 2>&1 || { echo "failed to add $member to $group"; failed=1; continue; }
      else
        usermod -aG "$group" "$member" >/dev/null 2>&1 || { echo "failed to add $member to $group"; failed=1; continue; }
      fi
      manifest_add GROUP_ADD "$member:$group"
    done
  done
  return "$failed"
}

# =====================================================================
# Scenario packages and services
# =====================================================================
chk_scenario_required_pkgs() {
  local p missing=()
  ((${#REQUIRED_PACKAGES[@]})) || { echo "no REQUIRED_PACKAGES in the scenario"; return 2; }
  for p in "${REQUIRED_PACKAGES[@]}"; do
    pkg_installed "$p" || missing+=("$p")
  done
  if ((${#missing[@]})); then
    echo "required packages are missing: ${missing[*]}"
    return 1
  fi
  return 0
}

fix_scenario_required_pkgs() {
  local p missing=()
  ((${#REQUIRED_PACKAGES[@]})) || { echo "no REQUIRED_PACKAGES in the scenario"; return 1; }
  for p in "${REQUIRED_PACKAGES[@]}"; do
    pkg_installed "$p" || missing+=("$p")
  done
  ((${#missing[@]})) || return 0
  pkg_install "${missing[@]}" || return 1
  missing=()
  for p in "${REQUIRED_PACKAGES[@]}"; do pkg_installed "$p" || missing+=("$p"); done
  if ((${#missing[@]})); then echo "still missing: ${missing[*]}"; return 1; fi
  return 0
}

chk_scenario_prohibited_pkgs() {
  local p present=()
  ((${#PROHIBITED_PACKAGES[@]})) || { echo "no PROHIBITED_PACKAGES in the scenario"; return 2; }
  for p in "${PROHIBITED_PACKAGES[@]}"; do
    pkg_is_required "$p" && continue
    pkg_installed "$p" && present+=("$p")
  done
  if ((${#present[@]})); then
    echo "prohibited packages are installed: ${present[*]}"
    return 1
  fi
  return 0
}

fix_scenario_prohibited_pkgs() {
  local p present=() failed=0
  ((${#PROHIBITED_PACKAGES[@]})) || { echo "no PROHIBITED_PACKAGES in the scenario"; return 1; }
  for p in "${PROHIBITED_PACKAGES[@]}"; do
    pkg_is_required "$p" && continue
    pkg_installed "$p" && present+=("$p")
  done
  ((${#present[@]})) || return 0
  for p in "${present[@]}"; do
    pkg_purge "$p" || failed=1
  done
  return "$failed"
}

chk_scenario_required_services() {
  local svc unit active state bad=()
  ((${#REQUIRED_SERVICES[@]})) || { echo "no REQUIRED_SERVICES in the scenario"; return 2; }
  if ! systemd_available; then echo "systemd is not running"; return 2; fi
  for svc in "${REQUIRED_SERVICES[@]}"; do
    unit="${svc%.service}.service"
    if ! unit_exists "$unit"; then bad+=("$unit(missing)"); continue; fi
    active="no"; svc_active "$unit" && active="yes"
    state="$(svc_enabled_state "$unit")"
    if [[ "$active" != "yes" || "$state" != "enabled" ]]; then
      bad+=("$unit(active=$active,enabled=$state)")
    fi
  done
  if ((${#bad[@]})); then echo "required services not running or not enabled: ${bad[*]}"; return 1; fi
  return 0
}

fix_scenario_required_services() {
  local svc unit failed=0
  ((${#REQUIRED_SERVICES[@]})) || { echo "no REQUIRED_SERVICES in the scenario"; return 1; }
  if ! systemd_available; then echo "systemd is not running"; return 1; fi
  for svc in "${REQUIRED_SERVICES[@]}"; do
    unit="${svc%.service}.service"
    if ! unit_exists "$unit"; then echo "required service unit is missing: $unit"; failed=1; continue; fi
    if systemctl enable --now "$unit" >/dev/null 2>&1; then
      manifest_add SERVICE "$unit -> enabled_active"
    else
      echo "could not enable and start $unit"; failed=1
    fi
  done
  return "$failed"
}

chk_scenario_prohibited_services() {
  local svc unit active state bad=()
  ((${#PROHIBITED_SERVICES[@]})) || { echo "no PROHIBITED_SERVICES in the scenario"; return 2; }
  if ! systemd_available; then echo "systemd is not running"; return 2; fi
  for svc in "${PROHIBITED_SERVICES[@]}"; do
    service_is_required "$svc" && continue
    unit="${svc%.service}.service"
    unit_exists "$unit" || continue
    active="no"; svc_active "$unit" && active="yes"
    state="$(svc_enabled_state "$unit")"
    if [[ "$active" == "yes" || "$state" == "enabled" || "$state" == "enabled-runtime" ]]; then
      bad+=("$unit(active=$active,enabled=$state)")
    fi
  done
  if ((${#bad[@]})); then echo "prohibited services are active or enabled: ${bad[*]}"; return 1; fi
  return 0
}

fix_scenario_prohibited_services() {
  local svc unit failed=0
  ((${#PROHIBITED_SERVICES[@]})) || { echo "no PROHIBITED_SERVICES in the scenario"; return 1; }
  if ! systemd_available; then echo "systemd is not running"; return 1; fi
  for svc in "${PROHIBITED_SERVICES[@]}"; do
    service_is_required "$svc" && continue
    unit="${svc%.service}.service"
    unit_exists "$unit" || continue
    systemctl stop "$unit" >/dev/null 2>&1 || true
    systemctl disable "$unit" >/dev/null 2>&1 || true
    if svc_active "$unit"; then echo "could not stop $unit"; failed=1; fi
    manifest_add SERVICE "$unit -> inactive"
  done
  return "$failed"
}

chk_scenario_required_files() {
  local f bad=()
  ((${#REQUIRED_FILES[@]})) || { echo "no REQUIRED_FILES in the scenario"; return 2; }
  for f in "${REQUIRED_FILES[@]}"; do
    if [[ ! -e "$f" ]]; then bad+=("$f(missing)")
    elif [[ -f "$f" && ! -s "$f" ]]; then bad+=("$f(empty)")
    fi
  done
  if ((${#bad[@]})); then echo "required files missing or empty: ${bad[*]}"; return 1; fi
  return 0
}

# =====================================================================
# Account database integrity
# =====================================================================
chk_no_plus_entries() {
  local f line bad=()
  for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do
    [[ -r "$f" ]] || continue
    while IFS= read -r line; do
      [[ -n "$line" ]] && bad+=("$f: $line")
    done < <(grep '^+' -- "$f" 2>/dev/null || true)
  done
  if ((${#bad[@]})); then
    echo "legacy '+' entries in account databases (${#bad[@]}): ${bad[*]:0:8}"
    return 1
  fi
  return 0
}

fix_no_plus_entries() {
  local f tmp failed=0 any=0
  backup_ensure || return 1
  for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do
    [[ -f "$f" ]] || continue
    grep -q '^+' -- "$f" 2>/dev/null || continue
    any=1
    backup_file "$f" || { failed=1; continue; }
    tmp="$(mktemp)" || { failed=1; continue; }
    if ! awk '!/^\+/ { print }' "$f" > "$tmp" || ! cat -- "$tmp" > "$f"; then
      failed=1
    else
      manifest_add ACCOUNT_DB "removed '+' entries from $f"
    fi
    rm -f -- "$tmp"
  done
  (( any )) || return 0
  return "$failed"
}

chk_duplicate_uids() {
  local dups
  dups="$(awk -F: '$3 >= 1000 && $3 < 60000 { count[$3]++; names[$3] = names[$3] " " $1 } END { for (u in count) if (count[u] > 1) print u ":" names[u] }' /etc/passwd 2>/dev/null)"
  if [[ -n "$dups" ]]; then
    echo "duplicate human UIDs: $(printf '%s' "$dups" | tr '\n' ';')"
    return 1
  fi
  return 0
}

chk_weak_hashes() {
  local user hash _rest bad=()
  [[ -r /etc/shadow ]] || { echo "cannot read /etc/shadow (need root)"; return 2; }
  while IFS=: read -r user hash _rest; do
    [[ -z "$hash" || "$hash" == '!'* || "$hash" == '*'* ]] && continue
    if [[ "$hash" == '$1$'* ]]; then
      bad+=("$user(MD5)")
    elif [[ "$hash" != '$'* && ${#hash} -le 13 ]]; then
      bad+=("$user(DES)")
    fi
  done < /etc/shadow
  if ((${#bad[@]})); then
    echo "accounts using weak password hashes (change their passwords): ${bad[*]}"
    return 1
  fi
  return 0
}

# =====================================================================
# Home directories, sudoers.d and SSH host keys
# =====================================================================
chk_home_dotfiles() {
  local user home f am ao bad=()
  while IFS= read -r user; do
    home="$(getent passwd "$user" | cut -d: -f6)"
    [[ -d "$home" && ! -L "$home" ]] || continue
    for f in .bashrc .profile .bash_logout .bash_history .zshrc; do
      [[ -f "$home/$f" && ! -L "$home/$f" ]] || continue
      am="$(file_mode "$home/$f")"
      ao="$(file_owner "$home/$f")"
      [[ "$am" =~ ^[0-7]{3,4}$ ]] || continue
      if [[ "${ao%%:*}" != "$user" ]] || (( (8#$am & 8#022) != 0 )); then
        bad+=("$home/$f($am,$ao)")
      fi
    done
  done < <(human_users)
  if ((${#bad[@]})); then echo "insecure home dotfiles: ${bad[*]:0:12}"; return 1; fi
  return 0
}

fix_home_dotfiles() {
  local user home f am ao failed=0
  backup_ensure || return 1
  while IFS= read -r user; do
    home="$(getent passwd "$user" | cut -d: -f6)"
    [[ -d "$home" && ! -L "$home" ]] || continue
    for f in .bashrc .profile .bash_logout .bash_history .zshrc; do
      [[ -f "$home/$f" && ! -L "$home/$f" ]] || continue
      am="$(file_mode "$home/$f")"; ao="$(file_owner "$home/$f")"
      [[ "$am" =~ ^[0-7]{3,4}$ ]] || continue
      if [[ "${ao%%:*}" == "$user" ]] && (( (8#$am & 8#022) == 0 )); then continue; fi
      backup_file "$home/$f" || { failed=1; continue; }
      chmod go-w -- "$home/$f" 2>/dev/null || { failed=1; continue; }
      set_owner "$home/$f" "$user:*" || { failed=1; continue; }
      manifest_add PERMISSIONS "$home/$f owned by $user, not group/world writable"
    done
  done < <(human_users)
  return "$failed"
}

chk_sudoers_dir() {
  local f am ao found=0 bad=()
  [[ -d /etc/sudoers.d ]] || { echo "/etc/sudoers.d is not present"; return 2; }
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    found=1
    am="$(file_mode "$f")"; ao="$(file_owner "$f")"
    if ! mode_within "$am" 0440 || ! owner_matches "$ao" root:root; then bad+=("$f($am,$ao)"); fi
  done < <(find /etc/sudoers.d -maxdepth 1 -type f ! -name '*~' -print 2>/dev/null)
  (( found )) || return 0
  if ((${#bad[@]})); then echo "sudoers.d files not 0440 root:root: ${bad[*]:0:12}"; return 1; fi
  return 0
}

fix_sudoers_dir() {
  local f am ao failed=0
  [[ -d /etc/sudoers.d ]] || { echo "/etc/sudoers.d is not present"; return 1; }
  backup_ensure || return 1
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    am="$(file_mode "$f")"; ao="$(file_owner "$f")"
    if mode_within "$am" 0440 && owner_matches "$ao" root:root; then continue; fi
    backup_file "$f" || { failed=1; continue; }
    chmod 0440 -- "$f" || { failed=1; continue; }
    set_owner "$f" root:root || { failed=1; continue; }
    manifest_add PERMISSIONS "$f -> 0440 root:root"
  done < <(find /etc/sudoers.d -maxdepth 1 -type f ! -name '*~' -print 2>/dev/null)
  return "$failed"
}

chk_ssh_hostkeys() {
  local f am ao found=0 bad=()
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    found=1
    am="$(file_mode "$f")"; ao="$(file_owner "$f")"
    if ! mode_within "$am" 0600 || ! owner_matches "$ao" root:root; then bad+=("$f($am,$ao)"); fi
  done < <(find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*_key' -print 2>/dev/null)
  (( found )) || { echo "no SSH host private keys found"; return 2; }
  if ((${#bad[@]})); then echo "SSH host keys not 0600 root:root: ${bad[*]:0:12}"; return 1; fi
  return 0
}

fix_ssh_hostkeys() {
  local f am ao failed=0
  backup_ensure || return 1
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    am="$(file_mode "$f")"; ao="$(file_owner "$f")"
    if mode_within "$am" 0600 && owner_matches "$ao" root:root; then continue; fi
    backup_file "$f" || { failed=1; continue; }
    chmod 0600 -- "$f" || { failed=1; continue; }
    set_owner "$f" root:root || { failed=1; continue; }
    manifest_add PERMISSIONS "$f -> 0600 root:root"
  done < <(find /etc/ssh -maxdepth 1 -type f -name 'ssh_host_*_key' -print 2>/dev/null)
  return "$failed"
}

# =====================================================================
# Filesystem extras and prohibited content
# =====================================================================
expand_glob() {
  local pat="$1"
  local nullglob_state globstar_state
  local -a matches=()
  if [[ "$pat" != *[*?[]* ]]; then
    [[ -e "$pat" || -L "$pat" ]] && printf '%s\n' "$pat"
    return 0
  fi
  nullglob_state="$(shopt -p nullglob)"
  globstar_state="$(shopt -p globstar)"
  shopt -s nullglob globstar
  # shellcheck disable=SC2206
  matches=( $pat )
  eval "$nullglob_state"
  eval "$globstar_state"
  ((${#matches[@]})) && printf '%s\n' "${matches[@]}"
  return 0
}

remove_file_paths() {
  local p failed=0
  (($#)) || return 0
  backup_ensure || return 1
  for p in "$@"; do
    if [[ -d "$p" && ! -L "$p" ]]; then
      echo "refusing to remove directory: $p"
      failed=1
      continue
    fi
    [[ -e "$p" || -L "$p" ]] || continue
    backup_file "$p" || { failed=1; continue; }
    if rm -f -- "$p"; then
      manifest_add REMOVED_FILE "$p"
    else
      echo "failed to remove $p"
      failed=1
    fi
  done
  return "$failed"
}

chk_scenario_prohibited_files() {
  local pat line found=()
  local -A seen=()
  ((${#PROHIBITED_FILES[@]})) || { echo "no PROHIBITED_FILES in the scenario"; return 2; }
  for pat in "${PROHIBITED_FILES[@]}"; do
    while IFS= read -r line; do
      [[ -n "$line" && -z "${seen[$line]:-}" ]] || continue
      seen["$line"]=1
      found+=("$line")
    done < <(expand_glob "$pat")
  done
  if ((${#found[@]})); then
    echo "prohibited files present (${#found[@]}): ${found[*]:0:12}"
    return 1
  fi
  return 0
}

fix_scenario_prohibited_files() {
  local pat line found=()
  local -A seen=()
  ((${#PROHIBITED_FILES[@]})) || { echo "no PROHIBITED_FILES in the scenario"; return 1; }
  for pat in "${PROHIBITED_FILES[@]}"; do
    while IFS= read -r line; do
      [[ -n "$line" && -z "${seen[$line]:-}" ]] || continue
      seen["$line"]=1
      found+=("$line")
    done < <(expand_glob "$pat")
  done
  ((${#found[@]})) || return 0
  remove_file_paths "${found[@]}"
}

media_extension_list() {
  if ((${#MEDIA_EXTENSIONS[@]})); then
    printf '%s\n' "${MEDIA_EXTENSIONS[@]}"
  else
    printf '%s\n' ogg opus mp3 flac wav m4a aac wma mp4 mkv avi mov wmv webm mpg mpeg 3gp
  fi
}

collect_media_files() {
  local r e f
  local -a roots=() exts=() expr=() fexpr=()
  mapfile -t exts < <(media_extension_list)
  for r in /home /root /srv /opt /var/ftp /media /mnt; do
    [[ -d "$r" ]] && roots+=("$r")
  done
  ((${#roots[@]} && ${#exts[@]})) || return 0
  for e in "${exts[@]}"; do expr+=(-o -iname "*.$e"); done
  fexpr=("${expr[@]:1}")
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    path_is_protected "$f" && continue
    printf '%s\n' "$f"
  done < <(timeout 25 find "${roots[@]}" -xdev -type f \( "${fexpr[@]}" \) -print 2>/dev/null)
  return 0
}

chk_prohibited_media() {
  local found=()
  mapfile -t found < <(collect_media_files)
  if ((${#found[@]})); then
    echo "prohibited media files (${#found[@]}): ${found[*]:0:10}"
    return 1
  fi
  return 0
}

fix_prohibited_media() {
  local found=()
  mapfile -t found < <(collect_media_files)
  ((${#found[@]})) || return 0
  remove_file_paths "${found[@]}"
}

collect_prohibited_archives() {
  local r f
  local -a roots=()
  for r in /usr/games /tmp /var/tmp /opt /srv; do
    [[ -d "$r" ]] && roots+=("$r")
  done
  ((${#roots[@]})) || return 0
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    path_is_protected "$f" && continue
    printf '%s\n' "$f"
  done < <(timeout 25 find "${roots[@]}" -xdev -type f \
    \( -iname '*.zip' -o -iname '*.tar' -o -iname '*.tar.gz' -o -iname '*.tgz' \
       -o -iname '*.tar.bz2' -o -iname '*.tbz2' -o -iname '*.tar.xz' -o -iname '*.txz' \
       -o -iname '*.7z' -o -iname '*.rar' \) -print 2>/dev/null)
  return 0
}

chk_prohibited_archives() {
  local found=()
  mapfile -t found < <(collect_prohibited_archives)
  if ((${#found[@]})); then
    echo "prohibited software archives (${#found[@]}): ${found[*]:0:10}"
    return 1
  fi
  return 0
}

fix_prohibited_archives() {
  local found=()
  mapfile -t found < <(collect_prohibited_archives)
  ((${#found[@]})) || return 0
  remove_file_paths "${found[@]}"
}

chk_world_writable_dirs() {
  local d f found=()
  for d in /etc /home /opt /srv /usr/local /var/www /var/spool; do
    [[ -d "$d" ]] || continue
    while IFS= read -r f; do
      [[ -n "$f" ]] && found+=("$f")
    done < <(timeout 15 find "$d" -xdev -type d -perm -0002 ! -perm -1000 -print 2>/dev/null)
  done
  if ((${#found[@]})); then
    echo "world-writable directories without sticky bit (${#found[@]}): ${found[*]:0:10}"
    return 1
  fi
  return 0
}

chk_shm_mount() {
  local opts opt bad=()
  if ! have findmnt; then echo "findmnt is not available"; return 2; fi
  [[ -d /dev/shm ]] || { echo "/dev/shm is missing"; return 2; }
  opts="$(findmnt -no OPTIONS --target /dev/shm 2>/dev/null || true)"
  [[ -n "$opts" ]] || { echo "cannot read /dev/shm mount options"; return 2; }
  for opt in nodev nosuid noexec; do
    [[ ",$opts," == *",$opt,"* ]] || bad+=("$opt")
  done
  if ((${#bad[@]})); then echo "/dev/shm mount lacks: ${bad[*]}"; return 1; fi
  return 0
}

chk_ld_preload() {
  local file=/etc/ld.so.preload active
  [[ -e "$file" ]] || return 0
  active="$(grep -Ev '^[[:space:]]*(#|$)' -- "$file" 2>/dev/null || true)"
  if [[ -n "$active" ]]; then
    echo "$file has active preload entries: $(printf '%s' "$active" | tr '\n' ';')"
    return 1
  fi
  return 0
}

fix_ld_preload() {
  local file=/etc/ld.so.preload
  if [[ ! -e "$file" ]]; then return 0; fi
  backup_ensure || return 1
  backup_file "$file" || return 1
  if rm -f -- "$file"; then
    manifest_add REMOVED_FILE "$file"
    return 0
  fi
  echo "failed to remove $file"
  return 1
}

chk_tmp_executables() {
  local d f found=()
  for d in /tmp /var/tmp /dev/shm; do
    [[ -d "$d" ]] || continue
    while IFS= read -r f; do
      [[ -n "$f" ]] && found+=("$f")
    done < <(timeout 15 find "$d" -xdev -type f -perm /111 -print 2>/dev/null)
  done
  if ((${#found[@]})); then
    echo "executable files in temporary directories (${#found[@]}): ${found[*]:0:12}"
    return 1
  fi
  return 0
}

# =====================================================================
# Suspicious network listeners (backdoors)
# =====================================================================
is_suspicious_runtime_path() {
  case "$1" in
    /tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*|/home|/home/*|/usr/share|/usr/share/*|/usr/games|/usr/games/*|/opt|/opt/*|/srv|/srv/*) return 0 ;;
  esac
  return 1
}

# Prints: pid<TAB>file<TAB>port<TAB>command
collect_suspicious_listeners() {
  have ss || return 0
  local line local_addr port pids pid exe cmd arg cand cwd candpath
  local -A seen=()
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    local_addr="$(awk '{print $5}' <<< "$line")"
    port="${local_addr##*:}"
    pids="$(grep -o 'pid=[0-9]*' <<< "$line" 2>/dev/null | cut -d= -f2 | sort -u)"
    [[ -n "$pids" ]] || continue
    for pid in $pids; do
      [[ "$pid" =~ ^[0-9]+$ ]] || continue
      [[ -z "${seen[$pid]:-}" ]] || continue
      seen[$pid]=1
      exe="$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)"
      cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | sed 's/[[:space:]]*$//' || true)"
      cand=""
      if [[ -n "$exe" ]] && is_suspicious_runtime_path "$exe"; then cand="$exe"; fi
      cwd="$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)"
      if [[ -n "$cwd" ]] && is_suspicious_runtime_path "$cwd"; then
        case "${exe##*/}" in
          python*|perl|ruby|node|php|sh|bash|dash) cand="${cand:-$cwd}" ;;
        esac
      fi
      for arg in $cmd; do
        candpath="$arg"
        [[ "$candpath" == */* || "$candpath" == *.py || "$candpath" == *.sh || "$candpath" == *.pl || "$candpath" == *.rb || "$candpath" == *.js ]] || continue
        if [[ "$candpath" != /* ]]; then
          [[ -n "$cwd" ]] || continue
          candpath="$cwd/$candpath"
        fi
        candpath="$(readlink -f "$candpath" 2>/dev/null || true)"
        if [[ -n "$candpath" ]] && is_suspicious_runtime_path "$candpath"; then
          cand="$candpath"
          break
        fi
      done
      [[ -n "$cand" ]] || continue
      printf '%s\t%s\t%s\t%s\n' "$pid" "$cand" "$port" "$cmd"
    done
  done < <(ss -tulpnH 2>/dev/null)
  return 0
}

chk_suspicious_listeners() {
  local pid file port cmd bad=()
  if ! have ss; then echo "ss is not available"; return 2; fi
  while IFS=$'\t' read -r pid file port cmd; do
    [[ -n "$pid" ]] || continue
    bad+=("port $port pid $pid $file")
  done < <(collect_suspicious_listeners)
  if ((${#bad[@]})); then
    echo "suspicious network listeners: ${bad[*]:0:8}"
    return 1
  fi
  return 0
}

fix_suspicious_listeners() {
  local pid file port cmd failed=0
  local -A seen=()
  backup_ensure || return 1
  while IFS=$'\t' read -r pid file port cmd; do
    [[ -n "$pid" ]] || continue
    [[ -z "${seen[$pid]:-}" ]] || continue
    seen[$pid]=1
    if kill -TERM "$pid" >/dev/null 2>&1; then
      sleep 0.3
      if kill -0 "$pid" >/dev/null 2>&1; then kill -KILL "$pid" >/dev/null 2>&1 || true; fi
    fi
    if kill -0 "$pid" >/dev/null 2>&1; then
      echo "could not stop suspicious process $pid ($cmd)"
      failed=1
    else
      manifest_add KILLED_PROCESS "pid=$pid port=$port cmd=$cmd"
    fi
    if [[ -f "$file" && ! -L "$file" ]]; then
      case "$file" in
        /tmp/*|/var/tmp/*|/dev/shm/*|*.py|*.sh|*.pl|*.rb|*.js|*.php)
          backup_file "$file" || { failed=1; continue; }
          if rm -f -- "$file"; then
            manifest_add REMOVED_FILE "$file"
          else
            echo "failed to remove $file"; failed=1
          fi
          ;;
      esac
    fi
  done < <(collect_suspicious_listeners)
  return "$failed"
}

# =====================================================================
# FTP server policy from the scenario
# =====================================================================
chk_ftp_policy() {
  local mode="$SCENARIO_FTP_MODE" file=/etc/vsftpd.conf root="$SCENARIO_FTP_ANON_ROOT"
  local anon local_en anon_root
  [[ -n "$mode" ]] || { echo "no FTP_MODE in the scenario"; return 2; }
  if [[ "$mode" == "disabled" ]]; then
    if systemd_available && unit_exists vsftpd.service; then
      if svc_active vsftpd.service || [[ "$(svc_enabled_state vsftpd.service)" == enabled* ]]; then
        echo "vsftpd is active or enabled (expected disabled)"
        return 1
      fi
    fi
    return 0
  fi
  if [[ ! -f "$file" ]]; then
    echo "$file is missing (vsftpd is not configured)"
    return 1
  fi
  anon="$(kv_read "$file" anonymous_enable 2>/dev/null || true)"
  local_en="$(kv_read "$file" local_enable 2>/dev/null || true)"
  anon_root="$(kv_read "$file" anon_root 2>/dev/null || true)"
  if [[ "$mode" == "anonymous" ]]; then
    if [[ "${anon^^}" != "YES" || "${local_en^^}" != "NO" || "$anon_root" != "$root" ]]; then
      echo "vsftpd policy is anonymous_enable='$anon' local_enable='$local_en' anon_root='$anon_root' (expected YES/NO/$root)"
      return 1
    fi
  elif [[ "$mode" == "local" ]]; then
    if [[ "${local_en^^}" != "YES" || "${anon^^}" != "NO" ]]; then
      echo "vsftpd policy is anonymous_enable='$anon' local_enable='$local_en' (expected NO/YES)"
      return 1
    fi
  fi
  return 0
}

fix_ftp_policy() {
  local mode="$SCENARIO_FTP_MODE" file=/etc/vsftpd.conf root="$SCENARIO_FTP_ANON_ROOT"
  [[ -n "$mode" ]] || { echo "no FTP_MODE in the scenario"; return 1; }
  backup_ensure || return 1
  if [[ "$mode" == "disabled" ]]; then
    if systemd_available && unit_exists vsftpd.service; then
      systemctl stop vsftpd.service >/dev/null 2>&1 || true
      systemctl disable vsftpd.service >/dev/null 2>&1 || true
      manifest_add SERVICE "vsftpd.service -> inactive"
    fi
    return 0
  fi
  if [[ ! -f "$file" ]]; then
    pkg_install vsftpd || return 1
  fi
  if [[ "$mode" == "anonymous" ]]; then
    kv_write "$file" anonymous_enable YES bare || return 1
    kv_write "$file" local_enable NO bare || return 1
    kv_write "$file" anon_root "$root" bare || return 1
  else
    kv_write "$file" anonymous_enable NO bare || return 1
    kv_write "$file" local_enable YES bare || return 1
  fi
  if systemd_available && unit_exists vsftpd.service; then
    if svc_active vsftpd.service || [[ "$(svc_enabled_state vsftpd.service)" == enabled* ]]; then
      if ! systemctl restart vsftpd.service >/dev/null 2>&1; then
        echo "vsftpd configuration written but restart failed"
        return 1
      fi
    fi
  fi
  manifest_add FTP "vsftpd policy set to $mode"
  return 0
}

# =====================================================================
# UFW logging and pending package updates
# =====================================================================
chk_ufw_logging() {
  local out
  if ! have ufw; then echo "ufw is not installed"; return 2; fi
  if ! out="$(ufw status verbose 2>&1)"; then echo "cannot read ufw status: $out"; return 2; fi
  if grep -Eq '^Logging: on' <<< "$out"; then return 0; fi
  if grep -Eq '^Logging: off' <<< "$out"; then echo "ufw logging is off"; return 1; fi
  echo "cannot read ufw logging status (need root?)"; return 2
}

fix_ufw_logging() {
  local out
  if ! have ufw; then echo "ufw is not installed"; return 1; fi
  if ! out="$(ufw logging on 2>&1)"; then echo "ufw logging on failed: $out"; return 1; fi
  manifest_add FIREWALL "ufw logging on"
  return 0
}

chk_pending_updates() {
  local out count pkgs
  if ! have apt-get; then echo "apt-get is not available"; return 2; fi
  if ! out="$(timeout 45 apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null)"; then
    echo "cannot simulate apt upgrade (package lists unavailable?)"
    return 2
  fi
  count="$(grep -c '^Inst ' <<< "$out" || true)"
  if (( count == 0 )); then return 0; fi
  pkgs="$(awk '/^Inst / { printf "%s ", $2 }' <<< "$out" | cut -c1-300)"
  echo "$count package update(s) pending: $pkgs"
  return 1
}

fix_pending_updates() {
  local out
  if ! have apt-get; then echo "apt-get is not available"; return 1; fi
  if ! out="$(DEBIAN_FRONTEND=noninteractive timeout 240 apt-get update -qq 2>&1)"; then
    echo "apt-get update failed: $(printf '%s' "$out" | tail -n 2)"
    return 1
  fi
  if ! out="$(DEBIAN_FRONTEND=noninteractive timeout 240 apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade 2>&1)"; then
    echo "apt-get full-upgrade failed: $(printf '%s' "$out" | tail -n 2)"
    return 1
  fi
  manifest_add APT_UPGRADE "apt-get full-upgrade applied"
  return 0
}
