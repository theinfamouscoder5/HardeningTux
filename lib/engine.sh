#!/usr/bin/env bash
# engine.sh - rule selection, execution loop, backup listing and rollback
# shellcheck shell=bash

rule_matches() {
  local id="$1" pat="$2"
  pat="${pat%\*}"
  [[ "$id" == "$pat"* ]]
}

rule_in_scope() {
  local id="$1" cat="${R_CAT[$1]}" p found
  if ((${#SELECTED_CATEGORIES[@]})); then
    found=0
    for p in "${SELECTED_CATEGORIES[@]}"; do
      [[ "$cat" == "$p" ]] && found=1
    done
    (( found )) || return 1
  fi
  for p in "${EXCLUDED_CATEGORIES[@]}"; do
    [[ "$cat" == "$p" ]] && return 1
  done
  if ((${#SELECTED_RULES[@]})); then
    found=0
    for p in "${SELECTED_RULES[@]}"; do
      rule_matches "$id" "$p" && found=1
    done
    (( found )) || return 1
  fi
  for p in "${EXCLUDED_RULES[@]}"; do
    rule_matches "$id" "$p" && return 1
  done
  local sev="${R_SEV[$id]}" title="${R_TITLE[$id],,}" pat
  if ((${#SELECTED_SEVERITIES[@]})); then
    found=0
    for p in "${SELECTED_SEVERITIES[@]}"; do
      [[ "$sev" == "${p,,}" ]] && found=1
    done
    (( found )) || return 1
  fi
  for p in "${EXCLUDED_SEVERITIES[@]}"; do
    [[ "$sev" == "${p,,}" ]] && return 1
  done
  if ((${#SELECTED_NAMES[@]})); then
    found=0
    for p in "${SELECTED_NAMES[@]}"; do
      [[ "$title" == *"${p,,}"* ]] && found=1
    done
    (( found )) || return 1
  fi
  for p in "${EXCLUDED_NAMES[@]}"; do
    [[ "$title" == *"${p,,}"* ]] && return 1
  done
  return 0
}

record_result() {
  local id="$1" status="$2" detail="${3:-}"
  RESULT_IDS+=("$id")
  RESULT_CAT+=("${R_CAT[$id]}")
  RESULT_SEV+=("${R_SEV[$id]}")
  RESULT_TITLE+=("${R_TITLE[$id]}")
  RESULT_STATUS+=("$status")
  RESULT_DETAIL+=("$detail")
  RESULT_RISK+=("${R_RISK[$id]}")
  RESULT_FIXDESC+=("${R_DESC[$id]}")
  if declare -F log_result >/dev/null 2>&1; then
    log_result "$id" "$status" "$detail"
  fi
}

print_result() {
  local i=$(( ${#RESULT_IDS[@]} - 1 ))
  local id="${RESULT_IDS[$i]}" status="${RESULT_STATUS[$i]}" sev="${RESULT_SEV[$i]}"
  local title="${RESULT_TITLE[$i]}" detail="${RESULT_DETAIL[$i]}" color
  color="$(status_color "$status")"
  if [[ "${RESULT_RISK[$i]}" == "risky" && "$status" != "PASS" ]]; then
    title="$title [risky]"
  fi
  printf '%s[%-7s]%s %s %-6s %s\n' "$color" "$status" "$C_RESET" "$id" "$sev" "$title"
  if [[ -n "$detail" && "$status" != "PASS" ]]; then
    printf '          %s%s%s\n' "$C_DIM" "$detail" "$C_RESET"
  fi
  if [[ "${RESULT_FIXDESC[$i]:-}" != "" && "$status" =~ ^(FAIL|PLAN|SKIPPED|ERROR)$ ]]; then
    printf '          %sFix: %s%s\n' "$C_DIM" "${RESULT_FIXDESC[$i]}" "$C_RESET"
  fi
}

# Runs one rule. Returns 1 only when the user asked to quit.
run_one_rule() {
  local id="$1"
  local cat="${R_CAT[$id]}" sev="${R_SEV[$id]}" risk="${R_RISK[$id]}" title="${R_TITLE[$id]}"
  local check="${R_CHECK[$id]}" fix="${R_FIX[$id]}" desc="${R_DESC[$id]:-}"
  local out rc status detail fixout fixrc vout vrc ans

  out="$("$check" "$id" 2>&1)"
  rc=$?
  out="$(normalize_detail "$out")"

  case "$rc" in
    0)
      record_result "$id" PASS ""
      print_result
      return 0
      ;;
    2)
      record_result "$id" SKIP "$out"
      print_result
      return 0
      ;;
    1)
      ;;
    *)
      record_result "$id" ERROR "check function failed (rc=$rc): $out"
      print_result
      return 0
      ;;
  esac

  # Failing rule
  if [[ -z "$fix" || "$fix" == "-" ]]; then
    record_result "$id" MANUAL "${out} | manual action: ${desc:-review this finding}"
    print_result
    return 0
  fi
  if [[ "$risk" == "risky" && "$INCLUDE_RISKY" != "1" ]]; then
    record_result "$id" SKIPPED "${out} | risky fix not applied (use --include-risky or --profile cp)"
    print_result
    return 0
  fi
  if [[ "$MODE" != "harden" ]]; then
    record_result "$id" FAIL "$out"
    print_result
    return 0
  fi
  if [[ "$DRY_RUN" == "1" ]]; then
    record_result "$id" PLAN "${out} | would run: ${desc:-fix}"
    print_result
    return 0
  fi

  if [[ "$ASSUME_YES" != "1" ]]; then
    if [[ ! -t 0 ]]; then
      record_result "$id" SKIPPED "${out} | not applied (no terminal; use --yes)"
      print_result
      return 0
    fi
    printf '\n%s[FIX?]%s %s %s\n' "$C_YELLOW" "$C_RESET" "$id" "$title"
    printf '  Finding: %s\n' "$out"
    printf '  Fix:     %s\n' "${desc:-fix}"
    printf 'Apply this fix? [y]es / [N]o / [a]ll / [q]uit: '
    ans=""
    read -r ans || ans="n"
    case "$ans" in
      y|Y) ;;
      a|A) ASSUME_YES=1 ;;
      q|Q)
        record_result "$id" SKIPPED "${out} | skipped (user quit)"
        print_result
        return 1
        ;;
      *)
        record_result "$id" SKIPPED "${out} | not applied (user declined)"
        print_result
        return 0
        ;;
    esac
  fi

  # Run the fix in the current shell so backup state (manifest, backfilled flags)
  # survives. Capture output through a temp file instead of a subshell.
  local fixtmp
  fixtmp="$(mktemp)" || { record_result "$id" ERROR "cannot create temp file for fix output"; print_result; return 0; }
  "$fix" "$id" > "$fixtmp" 2>&1
  fixrc=$?
  fixout="$(cat -- "$fixtmp")"
  rm -f -- "$fixtmp"
  fixout="$(normalize_detail "$fixout")"
  if (( fixrc != 0 )); then
    record_result "$id" ERROR "fix failed: ${fixout:-unknown error}"
    print_result
    return 0
  fi

  vout="$("$check" "$id" 2>&1)"
  vrc=$?
  vout="$(normalize_detail "$vout")"
  if (( vrc == 0 )); then
    record_result "$id" FIXED ""
  else
    record_result "$id" ERROR "fix ran but the check still fails: ${vout:-unknown}"
  fi
  print_result
  return 0
}

run_engine() {
  local -a selected=()
  local id
  for id in "${RULE_ORDER[@]}"; do
    rule_in_scope "$id" && selected+=("$id")
  done
  if ((${#selected[@]} == 0)); then
    err "No rules match the selection."
    return 2
  fi

  printf '%s%s v%s%s\n' "$C_BOLD" "$HT_NAME" "$HT_VERSION" "$C_RESET"
  printf 'Host: %s | Distro: %s | Kernel: %s\n' "${HOST_NAME:-unknown}" "${DISTRO_NAME:-unknown}" "${KERNEL_VERSION:-unknown}"
  printf 'Mode: %s | Profile: %s | Dry-run: %s | Rules selected: %d\n' \
    "$MODE" "$PROFILE" "$([[ "$DRY_RUN" == "1" ]] && echo yes || echo no)" "${#selected[@]}"
  if [[ "$MODE" == "harden" ]]; then
    if [[ "$INCLUDE_RISKY" == "1" ]]; then info "Risky fixes are enabled for this run."; fi
    if [[ "$DRY_RUN" == "1" ]]; then info "Dry-run: no changes will be made."; fi
  fi
  printf '\n'
  if declare -F log_line >/dev/null 2>&1; then
    log_line "INFO" "$HT_NAME v$HT_VERSION mode=$MODE profile=$PROFILE dry_run=$DRY_RUN selected=${#selected[@]} host=${HOST_NAME:-unknown} distro=${DISTRO_NAME:-unknown} scenario=${SCENARIO_FILE:--}"
  fi

  for id in "${selected[@]}"; do
    if ! run_one_rule "$id"; then break; fi
  done

  if [[ "$MODE" == "harden" && "$DRY_RUN" != "1" ]]; then
    backup_cleanup_if_empty
  fi
  compute_summary
  report_console_summary
  write_reports

  if declare -F log_line >/dev/null 2>&1; then
    log_line "INFO" "Summary earned=$TOTAL_EARNED possible=$TOTAL_POSSIBLE percent=$TOTAL_PERCENT grade=$TOTAL_GRADE pass=$TOTAL_PASS fixed=$TOTAL_FIXED fail=$TOTAL_FAIL manual=$TOTAL_MANUAL skip=$TOTAL_SKIP error=$TOTAL_ERROR"
  fi
  if (( TOTAL_POSSIBLE == 0 || TOTAL_EARNED == TOTAL_POSSIBLE )); then return 0; fi
  return 1
}

run_config_mode() {
  printf '%s%s v%s - configuration inventory%s\n' "$C_BOLD" "$HT_NAME" "$HT_VERSION" "$C_RESET"
  printf 'Host: %s | Distro: %s | Kernel: %s\n' "${HOST_NAME:-unknown}" "${DISTRO_NAME:-unknown}" "${KERNEL_VERSION:-unknown}"
  log_line "INFO" "$HT_NAME v$HT_VERSION mode=config host=${HOST_NAME:-unknown} distro=${DISTRO_NAME:-unknown} scenario=${SCENARIO_FILE:--}"
  collect_inventory
  print_inventory
  write_config_report
  log_line "INFO" "Configuration inventory finished"
  return 0
}

list_rules() {
  local id n=0
  printf '%-22s %-7s %-6s %-11s %s\n' "ID" "SEVERITY" "RISK" "CATEGORY" "TITLE"
  for id in "${RULE_ORDER[@]}"; do
    rule_in_scope "$id" || continue
    printf '%-22s %-7s %-6s %-11s %s\n' "$id" "${R_SEV[$id]}" "${R_RISK[$id]}" "${R_CAT[$id]}" "${R_TITLE[$id]}"
    n=$((n + 1))
  done
  printf '\n%d rules\n' "$n"
}

list_categories() {
  local cat id rule n
  printf '%-12s %-14s %5s %5s\n' "CATEGORY" "LABEL" "RULES" "RISKY"
  for cat in "${ALL_CATEGORIES[@]}"; do
    n=0; rule=0
    for id in "${RULE_ORDER[@]}"; do
      if [[ "${R_CAT[$id]}" == "$cat" ]]; then
        n=$((n + 1))
        [[ "${R_RISK[$id]}" == "risky" ]] && rule=$((rule + 1))
      fi
    done
    printf '%-12s %-14s %5d %5d\n' "$cat" "$(category_label "$cat")" "$n" "$rule"
  done
}

list_backups() {
  local root="${BACKUP_ROOT:-/var/backups/hardeningtux}" d name count
  if [[ ! -d "$root" ]]; then
    printf 'No backup directory at %s\n' "$root"
    return 0
  fi
  printf 'Backups in %s:\n' "$root"
  local found=0
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    found=1
    d="$root/$name"
    if [[ -f "$d/manifest.tsv" ]]; then count="$(wc -l < "$d/manifest.tsv" | tr -d ' ')"; else count=0; fi
    printf '  %s  (%s manifest entries)\n' "$name" "$count"
  done < <(find "$root" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | sort)
  (( found )) || printf '  (none)\n'
  return 0
}

do_rollback() {
  local want="${1:-latest}" root="${BACKUP_ROOT:-/var/backups/hardeningtux}" dir="" name
  if [[ ! -d "$root" ]]; then err "No backup directory: $root"; return 2; fi
  if [[ "$want" == "latest" ]]; then
    name="$(find "$root" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | sort | tail -n 1)"
    if [[ -z "$name" ]]; then err "No backup snapshots in $root"; return 2; fi
    dir="$root/$name"
  else
    dir="$root/$want"
    if [[ ! -d "$dir" ]]; then err "Backup snapshot not found: $want"; return 2; fi
  fi
  local manifest="$dir/manifest.tsv"
  if [[ ! -f "$manifest" ]]; then err "Snapshot has no manifest: $dir"; return 2; fi
  if [[ "$ASSUME_YES" != "1" ]]; then
    if [[ ! -t 0 ]]; then err "Rollback needs --yes when no terminal is attached."; return 2; fi
    printf 'Rollback snapshot %s? This restores files and may reinstall packages. [y/N]: ' "$(basename "$dir")"
    local ans=""
    read -r ans || ans="n"
    if [[ "$ans" != "y" && "$ans" != "Y" ]]; then info "Rollback cancelled."; return 0; fi
  fi
  printf 'Rolling back snapshot %s\n' "$(basename "$dir")"
  local restored=0 removed=0 reinstalled=0 failed=0 action detail src dpath dmode downer
  while IFS=$'\t' read -r action detail; do
    [[ -n "$action" ]] || continue
    case "$action" in
      MODIFIED_DIR)
        IFS=$'\t' read -r dpath dmode downer <<< "$detail"
        if [[ -d "$dpath" ]]; then
          if { [[ -z "$downer" ]] || set_owner "$dpath" "$downer"; } && { [[ -z "$dmode" ]] || chmod -- "$dmode" "$dpath"; }; then
            restored=$((restored + 1)); printf '  restored  %s (%s %s)\n' "$dpath" "$dmode" "$downer"
          else
            failed=$((failed + 1)); printf '  %sFAILED%s    could not restore metadata on %s\n' "$C_RED" "$C_RESET" "$dpath"
          fi
        else
          failed=$((failed + 1)); printf '  %sFAILED%s    directory no longer exists: %s\n' "$C_RED" "$C_RESET" "$dpath"
        fi
        ;;
      MODIFIED)
        src="$dir/files$detail"
        if [[ -e "$src" || -L "$src" ]]; then
          if mkdir -p -- "$(dirname -- "$detail")" && rm -f -- "$detail" && cp -a -- "$src" "$detail"; then
            restored=$((restored + 1)); printf '  restored  %s\n' "$detail"
          else
            failed=$((failed + 1)); printf '  %sFAILED%s    %s\n' "$C_RED" "$C_RESET" "$detail"
          fi
        else
          failed=$((failed + 1)); printf '  %sFAILED%s    no backup copy for %s\n' "$C_RED" "$C_RESET" "$detail"
        fi
        ;;
      CREATED)
        if [[ -e "$detail" || -L "$detail" ]]; then
          if rm -f -- "$detail"; then
            removed=$((removed + 1)); printf '  removed   %s\n' "$detail"
          else
            failed=$((failed + 1)); printf '  %sFAILED%s    %s\n' "$C_RED" "$C_RESET" "$detail"
          fi
        fi
        ;;
      REMOVED_PKG)
        if pkg_installed "$detail"; then
          reinstalled=$((reinstalled + 1)); printf '  present   %s\n' "$detail"
        elif have apt-get && DEBIAN_FRONTEND=noninteractive apt-get install -y "$detail" >/dev/null 2>&1; then
          reinstalled=$((reinstalled + 1)); printf '  reinstall %s\n' "$detail"
        else
          failed=$((failed + 1)); printf '  %sFAILED%s    could not reinstall %s\n' "$C_RED" "$C_RESET" "$detail"
        fi
        ;;
      *)
        printf '  note      %s: %s\n' "$action" "$detail"
        ;;
    esac
  done < <(tac -- "$manifest" 2>/dev/null || cat -- "$manifest")
  printf '\nRollback done: %d file(s) restored, %d file(s) removed, %d package(s) reinstalled, %d failure(s).\n' \
    "$restored" "$removed" "$reinstalled" "$failed"
  printf 'Service, sysctl, PAM, sudoers and account changes are not fully reverted; review them manually.\n'
  if (( failed == 0 )); then return 0; fi
  return 1
}
