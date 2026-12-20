#!/usr/bin/env bash
# findinglist.sh - load HardeningKitty-style CSV finding lists
# shellcheck shell=bash

FINDING_LISTS=()
FINDING_LIST_COUNT=0

csv_to_tsv() {
  awk '
    function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
    function parse(line, out,    i, c, cur, q, len) {
      delete out
      i = 1; len = length(line); cur = ""; q = 0; n = 0
      while (i <= len) {
        c = substr(line, i, 1)
        if (q) {
          if (c == "\"") {
            if (substr(line, i + 1, 1) == "\"") { cur = cur "\""; i++ }
            else { q = 0 }
          } else {
            cur = cur c
          }
        } else {
          if (c == "\"") { q = 1 }
          else if (c == ",") { out[++n] = cur; cur = "" }
          else { cur = cur c }
        }
        i++
      }
      out[++n] = cur
      return n
    }
    BEGIN { n = 0; total = 0 }
    {
      sub(/\r$/, "", $0)
      if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^[[:space:]]*#/) next
      total++
      count = parse($0, f)
      if (total == 1) { max = count }
      line = ""
      for (i = 1; i <= max; i++) {
        v = (i <= count) ? f[i] : ""
        if (v == "") v = "@E@"
        line = line (i > 1 ? "\t" : "") v
      }
      print line
    }
  ' "$1"
}

normalize_fl_operator() {
  local op="${1,,}"
  op="$(trim "$op")"
  case "$op" in
    ""|"="|"=="|"eq") printf 'eq' ;;
    ">="|"ge")       printf 'ge' ;;
    "<="|"le")       printf 'le' ;;
    "in"|"oneof")    printf 'in' ;;
    "subset")        printf 'subset' ;;
    *) return 1 ;;
  esac
}

load_finding_list() {
  local file="$1" raw
  local -a fields=()
  local -A col=()
  local header=1
  local id category name method arg rec op severity risk desc
  local n=0 loaded=0
  if [[ ! -r "$file" ]]; then
    err "Cannot read finding list: $file"
    return 1
  fi
  info "Loading finding list: $file"
  while IFS= read -r raw; do
    [[ -n "$raw" ]] || continue
    IFS=$'\t' read -r -a fields <<< "$raw"
    local i
    for i in "${!fields[@]}"; do
      [[ "${fields[$i]}" == "@E@" ]] && fields[$i]=""
    done
    if (( header )); then
      header=0
      for i in "${!fields[@]}"; do
        col["${fields[$i],,}"]=$i
      done
      if [[ -z "${col[id]:-}" || -z "${col[method]:-}" ]]; then
        err "Finding list needs ID and Method columns: $file"
        return 1
      fi
      continue
    fi
    n=$((n + 1))
    id="${fields[${col[id]:-0}]:-}"
    category="${fields[${col[category]:-0}]:-}"
    name="${fields[${col[name]:-0}]:-}"
    method="${fields[${col[method]:-0}]:-}"
    arg="${fields[${col[methodargument]:-0}]:-}"
    rec="${fields[${col[recommendedvalue]:-0}]:-}"
    op="${fields[${col[operator]:-0}]:-}"
    severity="${fields[${col[severity]:-0}]:-}"
    risk="${fields[${col[risk]:-0}]:-}"
    desc="${fields[${col[fixdescription]:-0}]:-}"
    [[ -n "$id" ]] || continue
    if [[ -n "${R_CAT[$id]:-}" ]]; then
      warn "Finding list $file: duplicate rule ID skipped: $id"
      continue
    fi
    id="${id//[[:space:]]/-}"
    method="${method,,}"
    method="$(trim "$method")"
    category="${category,,}"
    category="$(trim "$category")"
    [[ -n "$category" ]] || category="misc"
    category="${category// /-}"
    name="$(trim "$name")"
    [[ -n "$name" ]] || name="$id"
    arg="$(trim "$arg")"
    rec="$(trim "$rec")"
    desc="$(trim "$desc")"
    [[ -n "$desc" ]] || desc="Apply the recommended value for $name."
    severity="${severity,,}"
    severity="$(trim "$severity")"
    case "$severity" in
      high|medium|low) ;;
      critical) severity="high" ;;
      moderate) severity="medium" ;;
      *) severity="medium" ;;
    esac
    risk="${risk,,}"
    risk="$(trim "$risk")"
    [[ "$risk" == "risky" ]] || risk="safe"
    if [[ -z "$desc" ]]; then desc="Apply the recommended value for $name."; fi

    local fl_fix="fix_findinglist" fl_param="" fl_op="" fl_req=""
    case "$method" in
      sysctl)
        fl_op="$(normalize_fl_operator "$op")" || { warn "Finding list $id: unsupported operator '$op'"; continue; }
        [[ -n "$arg" && -n "$rec" ]] || { warn "Finding list $id: sysctl needs MethodArgument and RecommendedValue"; continue; }
        fl_param="$arg|$fl_op|$rec"
        ;;
      kv)
        fl_op="$(normalize_fl_operator "$op")" || { warn "Finding list $id: unsupported operator '$op'"; continue; }
        local kv_file kv_key kv_sep="eq"
        IFS='|' read -r kv_file kv_key kv_sep <<< "$arg"
        [[ -n "$kv_file" && -n "$kv_key" ]] || { warn "Finding list $id: kv needs file|key in MethodArgument"; continue; }
        [[ -n "$kv_sep" ]] || kv_sep="eq"
        fl_param="$kv_file|$kv_key|$fl_op|$rec|$kv_sep|0"
        ;;
      file_perm|fileperm)
        method="file_perm"
        local fp_path fp_mode fp_owner
        IFS='|' read -r fp_path fp_mode fp_owner <<< "$arg"
        [[ -n "$fp_path" && -n "$fp_mode" ]] || { warn "Finding list $id: file_perm needs path|mode|owner in MethodArgument"; continue; }
        [[ -n "$fp_owner" ]] || fp_owner="root:root"
        fl_req="${rec:-1}"
        fl_param="$fp_path|$fp_mode|$fp_owner|$fl_req"
        ;;
      pkg_installed|pkg_absent)
        [[ -n "$arg" ]] || { warn "Finding list $id: $method needs package names in MethodArgument"; continue; }
        fl_param="$arg"
        ;;
      service)
        [[ -n "$arg" ]] || { warn "Finding list $id: service needs unit|mode in MethodArgument"; continue; }
        if [[ "$arg" != *"|"* ]]; then fl_param="$arg|active|0"; else fl_param="$arg"; fi
        ;;
      sshd)
        fl_op="$(normalize_fl_operator "$op")" || { warn "Finding list $id: unsupported operator '$op'"; continue; }
        [[ -n "$arg" && -n "$rec" ]] || { warn "Finding list $id: sshd needs option and RecommendedValue"; continue; }
        fl_param="$arg|$fl_op|$rec"
        ;;
      *)
        warn "Finding list $id: unsupported method '$method' skipped"
        continue
        ;;
    esac

    if ! list_contains "$category" "${ALL_CATEGORIES[@]}"; then
      ALL_CATEGORIES+=("$category")
    fi
    register_rule "$id" "$category" "$severity" "$risk" "$name" chk_findinglist "$fl_fix" "$desc" || continue
    set_param "$id" "$fl_param"
    R_METHOD[$id]="$method"
    loaded=$((loaded + 1))
  done < <(csv_to_tsv "$file")
  FINDING_LIST_COUNT=$((FINDING_LIST_COUNT + loaded))
  okmsg "Loaded $loaded finding(s) from $file"
  return 0
}

load_finding_lists() {
  local f
  for f in "${FINDING_LISTS[@]}"; do
    load_finding_list "$f" || return 1
  done
  return 0
}

chk_findinglist() {
  local id="$1"
  local method="${R_METHOD[$id]:-}"
  case "$method" in
    sysctl)        chk_sysctl "$id" ;;
    kv)            chk_kv "$id" ;;
    file_perm)     chk_file_perm "$id" ;;
    pkg_installed) chk_pkg_installed "$id" ;;
    pkg_absent)    chk_pkg_absent "$id" ;;
    service)       chk_service "$id" ;;
    sshd)          chk_sshd "$id" ;;
    *)
      echo "unsupported finding-list method: $method"
      return 2 ;;
  esac
}

fix_findinglist() {
  local id="$1"
  local method="${R_METHOD[$id]:-}"
  case "$method" in
    sysctl)        fix_sysctl "$id" ;;
    kv)            fix_kv "$id" ;;
    file_perm)     fix_file_perm "$id" ;;
    pkg_installed) fix_pkg_install "$id" ;;
    pkg_absent)    fix_pkg_absent "$id" ;;
    service)       fix_service "$id" ;;
    sshd)          fix_sshd "$id" ;;
    *)
      echo "unsupported finding-list method: $method"
      return 1 ;;
  esac
}
