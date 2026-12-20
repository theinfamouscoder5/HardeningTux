#!/usr/bin/env bash
# report.sh - scoring, console summary, JSON and HTML reports
# shellcheck shell=bash

ALL_CATEGORIES=(accounts pam ssh network kernel filesystem services firewall logging updates banners misc)
declare -A SEV_WEIGHT=([high]=5 [medium]=3 [low]=1)

# Result store (filled by engine.sh)
RESULT_IDS=(); RESULT_CAT=(); RESULT_SEV=(); RESULT_TITLE=()
RESULT_STATUS=(); RESULT_DETAIL=(); RESULT_RISK=(); RESULT_FIXDESC=()

# Summary store (filled by compute_summary)
CAT_ORDER=()
declare -A CAT_EARNED=() CAT_POSSIBLE=() CAT_PASS=() CAT_FAIL=() CAT_FIXED=()
declare -A CAT_PLAN=() CAT_MANUAL=() CAT_SKIP=() CAT_ERROR=() CAT_TOTAL=()
TOTAL_EARNED=0; TOTAL_POSSIBLE=0; TOTAL_PERCENT=""; TOTAL_GRADE="N/A"
TOTAL_PASS=0; TOTAL_FIXED=0; TOTAL_FAIL=0; TOTAL_PLAN=0; TOTAL_MANUAL=0; TOTAL_SKIP=0; TOTAL_ERROR=0

# Inventory store
INV_LISTENING=(); INV_SUDO=(); INV_SERVICES=(); INV_USERS=()
INV_SERVER_PKGS=(); INV_CRON=()

# Output files and logging
REPORT_CSV=""
HT_LOG_FILE=""

log_line() {
  local level="$1"; shift
  [[ -n "${HT_LOG_FILE:-}" ]] || return 0
  printf '%s [%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$level" "$*" >> "$HT_LOG_FILE" 2>/dev/null || true
  return 0
}

log_init() {
  local file
  HT_LOG_FILE=""
  [[ "${NO_LOG:-0}" == "1" ]] && return 0
  file="${LOG_FILE:-${REPORT_DIR:-./hardeningtux-reports}/hardeningtux-${MODE:-audit}-${SNAPSHOT_ID:-manual}.log}"
  if mkdir -p -- "$(dirname -- "$file")" 2>/dev/null && : >> "$file" 2>/dev/null; then
    HT_LOG_FILE="$file"
    log_line "INFO" "Log started"
  else
    warn "cannot create log file: $file"
  fi
  return 0
}

log_result() {
  local id="$1" status="$2" detail="${3:-}"
  log_line "RESULT" "$status $id [${R_SEV[$id]:-?}] ${R_CAT[$id]:-?}: ${R_TITLE[$id]:-}${detail:+ | $detail}"
}

category_label() {
  case "$1" in
    accounts)   echo "Accounts" ;;
    pam)        echo "PAM" ;;
    ssh)        echo "SSH" ;;
    network)    echo "Network" ;;
    kernel)     echo "Kernel" ;;
    filesystem) echo "Filesystem" ;;
    services)   echo "Services" ;;
    firewall)   echo "Firewall" ;;
    logging)    echo "Logging" ;;
    updates)    echo "Updates" ;;
    banners)    echo "Banners" ;;
    misc)       echo "Misc" ;;
    *)          echo "$1" ;;
  esac
}

pct_value() {
  local e="$1" p="$2"
  if (( p <= 0 )); then return 0; fi
  awk -v e="$e" -v p="$p" 'BEGIN { printf "%.1f", (e * 100) / p }'
}

grade_for() {
  local p="${1:-}"
  if [[ -z "$p" ]]; then echo "N/A"; return 0; fi
  awk -v p="$p" 'BEGIN {
    if (p >= 90) print "A";
    else if (p >= 80) print "B";
    else if (p >= 70) print "C";
    else if (p >= 60) print "D";
    else print "F";
  }'
}

status_color() {
  case "$1" in
    PASS)    printf '%s' "$C_GREEN" ;;
    FIXED)   printf '%s' "$C_GREEN" ;;
    FAIL)    printf '%s' "$C_RED" ;;
    PLAN)    printf '%s' "$C_CYAN" ;;
    MANUAL)  printf '%s' "$C_YELLOW" ;;
    SKIPPED) printf '%s' "$C_YELLOW" ;;
    ERROR)   printf '%s' "$C_MAGENTA" ;;
    *)       printf '%s' "$C_WHITE" ;;
  esac
}

compute_summary() {
  CAT_ORDER=()
  CAT_EARNED=(); CAT_POSSIBLE=(); CAT_PASS=(); CAT_FAIL=(); CAT_FIXED=()
  CAT_PLAN=(); CAT_MANUAL=(); CAT_SKIP=(); CAT_ERROR=(); CAT_TOTAL=()
  TOTAL_EARNED=0; TOTAL_POSSIBLE=0
  TOTAL_PASS=0; TOTAL_FIXED=0; TOTAL_FAIL=0; TOTAL_PLAN=0; TOTAL_MANUAL=0; TOTAL_SKIP=0; TOTAL_ERROR=0
  local i cat status sev w
  for i in "${!RESULT_IDS[@]}"; do
    cat="${RESULT_CAT[$i]}"
    status="${RESULT_STATUS[$i]}"
    sev="${RESULT_SEV[$i]}"
    w="${SEV_WEIGHT[$sev]:-1}"
    if [[ -z "${CAT_TOTAL[$cat]:-}" ]]; then
      CAT_ORDER+=("$cat")
      CAT_EARNED[$cat]=0; CAT_POSSIBLE[$cat]=0; CAT_PASS[$cat]=0; CAT_FAIL[$cat]=0
      CAT_FIXED[$cat]=0; CAT_PLAN[$cat]=0; CAT_MANUAL[$cat]=0; CAT_SKIP[$cat]=0
      CAT_ERROR[$cat]=0; CAT_TOTAL[$cat]=0
    fi
    CAT_TOTAL[$cat]=$(( ${CAT_TOTAL[$cat]} + 1 ))
    case "$status" in
      PASS)
        TOTAL_PASS=$(( TOTAL_PASS + 1 ))
        CAT_PASS[$cat]=$(( ${CAT_PASS[$cat]} + 1 ))
        CAT_EARNED[$cat]=$(( ${CAT_EARNED[$cat]} + w ))
        CAT_POSSIBLE[$cat]=$(( ${CAT_POSSIBLE[$cat]} + w ))
        TOTAL_EARNED=$(( TOTAL_EARNED + w )); TOTAL_POSSIBLE=$(( TOTAL_POSSIBLE + w ))
        ;;
      FIXED)
        TOTAL_FIXED=$(( TOTAL_FIXED + 1 ))
        CAT_FIXED[$cat]=$(( ${CAT_FIXED[$cat]} + 1 ))
        CAT_EARNED[$cat]=$(( ${CAT_EARNED[$cat]} + w ))
        CAT_POSSIBLE[$cat]=$(( ${CAT_POSSIBLE[$cat]} + w ))
        TOTAL_EARNED=$(( TOTAL_EARNED + w )); TOTAL_POSSIBLE=$(( TOTAL_POSSIBLE + w ))
        ;;
      SKIP)
        TOTAL_SKIP=$(( TOTAL_SKIP + 1 ))
        CAT_SKIP[$cat]=$(( ${CAT_SKIP[$cat]} + 1 ))
        ;;
      FAIL)
        TOTAL_FAIL=$(( TOTAL_FAIL + 1 ))
        CAT_FAIL[$cat]=$(( ${CAT_FAIL[$cat]} + 1 ))
        CAT_POSSIBLE[$cat]=$(( ${CAT_POSSIBLE[$cat]} + w ))
        TOTAL_POSSIBLE=$(( TOTAL_POSSIBLE + w ))
        ;;
      PLAN)
        TOTAL_PLAN=$(( TOTAL_PLAN + 1 ))
        CAT_PLAN[$cat]=$(( ${CAT_PLAN[$cat]} + 1 ))
        CAT_POSSIBLE[$cat]=$(( ${CAT_POSSIBLE[$cat]} + w ))
        TOTAL_POSSIBLE=$(( TOTAL_POSSIBLE + w ))
        ;;
      MANUAL)
        TOTAL_MANUAL=$(( TOTAL_MANUAL + 1 ))
        CAT_MANUAL[$cat]=$(( ${CAT_MANUAL[$cat]} + 1 ))
        CAT_POSSIBLE[$cat]=$(( ${CAT_POSSIBLE[$cat]} + w ))
        TOTAL_POSSIBLE=$(( TOTAL_POSSIBLE + w ))
        ;;
      ERROR)
        TOTAL_ERROR=$(( TOTAL_ERROR + 1 ))
        CAT_ERROR[$cat]=$(( ${CAT_ERROR[$cat]} + 1 ))
        CAT_POSSIBLE[$cat]=$(( ${CAT_POSSIBLE[$cat]} + w ))
        TOTAL_POSSIBLE=$(( TOTAL_POSSIBLE + w ))
        ;;
    esac
  done
  TOTAL_PERCENT="$(pct_value "$TOTAL_EARNED" "$TOTAL_POSSIBLE")"
  TOTAL_GRADE="$(grade_for "$TOTAL_PERCENT")"
}

report_console_summary() {
  local cat pct grade
  printf '\n%sSummary%s\n' "$C_BOLD" "$C_RESET"
  printf '%-12s %7s %5s %5s %5s %5s %6s %5s %5s\n' "Category" "Score" "Pass" "Fail" "Fixed" "Plan" "Manual" "Skip" "Error"
  printf '%-12s %7s %5s %5s %5s %5s %6s %5s %5s\n' "------------" "-------" "-----" "-----" "-----" "-----" "------" "-----" "-----"
  for cat in "${CAT_ORDER[@]}"; do
    pct="$(pct_value "${CAT_EARNED[$cat]}" "${CAT_POSSIBLE[$cat]}")"
    if [[ -n "$pct" ]]; then pct="${pct}%"; else pct="n/a"; fi
    printf '%-12s %7s %5d %5d %5d %5d %6d %5d %5d\n' \
      "$(category_label "$cat")" "$pct" "${CAT_PASS[$cat]}" "${CAT_FAIL[$cat]}" \
      "${CAT_FIXED[$cat]}" "${CAT_PLAN[$cat]}" "${CAT_MANUAL[$cat]}" "${CAT_SKIP[$cat]}" "${CAT_ERROR[$cat]}"
  done
  printf '\n'
  if [[ -n "$TOTAL_PERCENT" ]]; then
    printf '%sOverall score: %s%% (grade %s)%s  earned %d of %d weighted points\n' \
      "$C_BOLD" "$TOTAL_PERCENT" "$TOTAL_GRADE" "$C_RESET" "$TOTAL_EARNED" "$TOTAL_POSSIBLE"
  else
    printf '%sOverall score: n/a%s  (no applicable rules)\n' "$C_BOLD" "$C_RESET"
  fi
}

# ---------- escaping ----------
json_escape() {
  local s="${1:-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

json_str() {
  printf '"%s"' "$(json_escape "${1:-}")"
}

json_pct() {
  local p
  p="$(pct_value "$1" "$2")"
  if [[ -n "$p" ]]; then printf '%s' "$p"; else printf 'null'; fi
}

html_escape() {
  local s="${1:-}"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  s="${s//\"/&quot;}"
  s="${s//\'/&#39;}"
  printf '%s' "$s"
}

# ---------- inventory ----------
collect_inventory() {
  local line p f
  INV_LISTENING=(); INV_SUDO=(); INV_SERVICES=(); INV_USERS=()
  INV_SERVER_PKGS=(); INV_CRON=()
  if have ss; then
    while IFS= read -r line; do
      [[ -n "$line" ]] && INV_LISTENING+=("$line")
    done < <(ss -tulpnH 2>/dev/null | head -n 200)
  elif have netstat; then
    while IFS= read -r line; do
      [[ -n "$line" ]] && INV_LISTENING+=("$line")
    done < <(netstat -tulpn 2>/dev/null | head -n 200)
  fi
  while IFS= read -r line; do
    [[ -n "$line" ]] && INV_SUDO+=("$line")
  done < <(getent group sudo admin wheel 2>/dev/null | cut -d: -f1,4)
  if systemd_available; then
    while IFS= read -r line; do
      [[ -n "$line" ]] && INV_SERVICES+=("$line")
    done < <(systemctl list-unit-files --state=enabled --type=service --no-legend --no-pager 2>/dev/null | awk '{print $1}' | head -n 120)
  fi
  while IFS= read -r line; do
    [[ -n "$line" ]] && INV_USERS+=("$line")
  done < <(awk -F: '$3 >= 1000 && $3 < 60000 { print $1 " (uid " $3 ")" }' /etc/passwd 2>/dev/null)
  for p in "${HT_REVIEW_PKGS[@]:-}"; do
    [[ -n "$p" ]] || continue
    if pkg_installed "$p"; then INV_SERVER_PKGS+=("$p"); fi
  done
  while IFS= read -r line; do
    [[ -n "$line" ]] && INV_CRON+=("$line")
  done < <({
    [[ -r /etc/crontab ]] && grep -Ev '^[[:space:]]*(#|$)' /etc/crontab 2>/dev/null | head -n 20
    for f in /etc/cron.d/*; do
      [[ -f "$f" ]] || continue
      grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -n 10 | sed "s|^|$f: |"
    done
    for f in /var/spool/cron/crontabs/*; do
      [[ -f "$f" ]] || continue
      grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -n 10 | sed "s|^|$f: |"
    done
  } | head -n 80)
}

# ---------- JSON report ----------
report_write_json() {
  local file="$1" i cat cfirst first
  {
    printf '{\n'
    printf '  "tool": %s,\n' "$(json_str "$HT_NAME")"
    printf '  "version": %s,\n' "$(json_str "$HT_VERSION")"
    printf '  "generated_at": %s,\n' "$(json_str "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
    printf '  "hostname": %s,\n' "$(json_str "${HOST_NAME:-unknown}")"
    printf '  "distro": %s,\n' "$(json_str "${DISTRO_NAME:-unknown}")"
    printf '  "kernel": %s,\n' "$(json_str "${KERNEL_VERSION:-unknown}")"
    printf '  "mode": %s,\n' "$(json_str "$MODE")"
    printf '  "profile": %s,\n' "$(json_str "$PROFILE")"
    printf '  "dry_run": %s,\n' "$([[ "$DRY_RUN" == "1" ]] && echo true || echo false)"
    if [[ "${SNAPSHOT_SAVED:-0}" == "1" ]]; then
      printf '  "snapshot": %s,\n' "$(json_str "$SNAPSHOT_ID")"
    else
      printf '  "snapshot": null,\n'
    fi
    if [[ -n "${SCENARIO_FILE:-}" ]]; then
      printf '  "scenario": %s,\n' "$(json_str "$SCENARIO_FILE")"
    else
      printf '  "scenario": null,\n'
    fi
    if [[ -n "${HT_LOG_FILE:-}" ]]; then
      printf '  "log_file": %s,\n' "$(json_str "$HT_LOG_FILE")"
    else
      printf '  "log_file": null,\n'
    fi
    if [[ -n "${REPORT_CSV:-}" ]]; then
      printf '  "csv_file": %s,\n' "$(json_str "$REPORT_CSV")"
    else
      printf '  "csv_file": null,\n'
    fi
    printf '  "score": {"earned": %d, "possible": %d, "percent": %s, "grade": %s},\n' \
      "$TOTAL_EARNED" "$TOTAL_POSSIBLE" "$(json_pct "$TOTAL_EARNED" "$TOTAL_POSSIBLE")" "$(json_str "$TOTAL_GRADE")"

    printf '  "categories": [\n'
    cfirst=1
    for cat in "${CAT_ORDER[@]}"; do
      (( cfirst )) || printf ',\n'
      cfirst=0
      printf '    {"id": %s, "label": %s, "earned": %d, "possible": %d, "percent": %s, "pass": %d, "fail": %d, "fixed": %d, "plan": %d, "manual": %d, "skip": %d, "error": %d, "total": %d}' \
        "$(json_str "$cat")" "$(json_str "$(category_label "$cat")")" \
        "${CAT_EARNED[$cat]}" "${CAT_POSSIBLE[$cat]}" "$(json_pct "${CAT_EARNED[$cat]}" "${CAT_POSSIBLE[$cat]}")" \
        "${CAT_PASS[$cat]}" "${CAT_FAIL[$cat]}" "${CAT_FIXED[$cat]}" "${CAT_PLAN[$cat]}" \
        "${CAT_MANUAL[$cat]}" "${CAT_SKIP[$cat]}" "${CAT_ERROR[$cat]}" "${CAT_TOTAL[$cat]}"
    done
    printf '\n  ],\n'

    printf '  "results": [\n'
    first=1
    for i in "${!RESULT_IDS[@]}"; do
      (( first )) || printf ',\n'
      first=0
      printf '    {"id": %s, "category": %s, "severity": %s, "risk": %s, "title": %s, "status": %s, "detail": %s, "fix": %s}' \
        "$(json_str "${RESULT_IDS[$i]}")" "$(json_str "${RESULT_CAT[$i]}")" \
        "$(json_str "${RESULT_SEV[$i]}")" "$(json_str "${RESULT_RISK[$i]}")" \
        "$(json_str "${RESULT_TITLE[$i]}")" "$(json_str "${RESULT_STATUS[$i]}")" \
        "$(json_str "${RESULT_DETAIL[$i]}")" "$(json_str "${RESULT_FIXDESC[$i]}")"
    done
    printf '\n  ],\n'

    printf '  "inventory": {\n'
    printf '    "listening": ['
    first=1
    for line in "${INV_LISTENING[@]}"; do
      (( first )) || printf ', '
      first=0
      printf '%s' "$(json_str "$line")"
    done
    printf '],\n'
    printf '    "sudo_groups": ['
    first=1
    for line in "${INV_SUDO[@]}"; do
      (( first )) || printf ', '
      first=0
      printf '%s' "$(json_str "$line")"
    done
    printf '],\n'
    printf '    "enabled_services": ['
    first=1
    for line in "${INV_SERVICES[@]}"; do
      (( first )) || printf ', '
      first=0
      printf '%s' "$(json_str "$line")"
    done
    printf '],\n'
    printf '    "human_users": ['
    first=1
    for line in "${INV_USERS[@]}"; do
      (( first )) || printf ', '
      first=0
      printf '%s' "$(json_str "$line")"
    done
    printf '],\n'
    printf '    "server_packages": ['
    first=1
    for line in "${INV_SERVER_PKGS[@]}"; do
      (( first )) || printf ', '
      first=0
      printf '%s' "$(json_str "$line")"
    done
    printf '],\n'
    printf '    "cron_jobs": ['
    first=1
    for line in "${INV_CRON[@]}"; do
      (( first )) || printf ', '
      first=0
      printf '%s' "$(json_str "$line")"
    done
    printf ']\n'
    printf '  }\n'
    printf '}\n'
  } > "$file"
}

# ---------- HTML report ----------
report_write_html() {
  local file="$1" i cat pct pct_txt grade cat_rows="" result_rows="" inv_listening="" inv_sudo="" inv_services="" inv_users="" inv_server_pkgs="" inv_cron=""
  local badge_class line

  for cat in "${CAT_ORDER[@]}"; do
    pct="$(pct_value "${CAT_EARNED[$cat]}" "${CAT_POSSIBLE[$cat]}")"
    if [[ -n "$pct" ]]; then pct_txt="${pct}%"; else pct_txt="n/a"; fi
    cat_rows+="<tr><td>$(html_escape "$(category_label "$cat")")</td><td class=\"num\">${pct_txt}</td><td class=\"num\">${CAT_PASS[$cat]}</td><td class=\"num\">${CAT_FAIL[$cat]}</td><td class=\"num\">${CAT_FIXED[$cat]}</td><td class=\"num\">${CAT_PLAN[$cat]}</td><td class=\"num\">${CAT_MANUAL[$cat]}</td><td class=\"num\">${CAT_SKIP[$cat]}</td><td class=\"num\">${CAT_ERROR[$cat]}</td></tr>"$'\n'
  done

  for i in "${!RESULT_IDS[@]}"; do
    badge_class="status-${RESULT_STATUS[$i]}"
    result_rows+="<tr><td class=\"mono\">$(html_escape "${RESULT_IDS[$i]}")</td><td>$(html_escape "$(category_label "${RESULT_CAT[$i]}")")</td><td>$(html_escape "${RESULT_SEV[$i]}")</td><td>$(html_escape "${RESULT_TITLE[$i]}")</td><td><span class=\"badge ${badge_class}\">$(html_escape "${RESULT_STATUS[$i]}")</span></td><td>$(html_escape "${RESULT_FIXDESC[$i]}")</td><td>$(html_escape "${RESULT_DETAIL[$i]}")</td></tr>"$'\n'
  done

  for line in "${INV_LISTENING[@]}"; do inv_listening+="<li>$(html_escape "$line")</li>"$'\n'; done
  for line in "${INV_SUDO[@]}"; do inv_sudo+="<li>$(html_escape "$line")</li>"$'\n'; done
  for line in "${INV_SERVICES[@]}"; do inv_services+="<li>$(html_escape "$line")</li>"$'\n'; done
  for line in "${INV_USERS[@]}"; do inv_users+="<li>$(html_escape "$line")</li>"$'\n'; done
  for line in "${INV_SERVER_PKGS[@]}"; do inv_server_pkgs+="<li>$(html_escape "$line")</li>"$'\n'; done
  for line in "${INV_CRON[@]}"; do inv_cron+="<li>$(html_escape "$line")</li>"$'\n'; done

  if [[ -n "$TOTAL_PERCENT" ]]; then pct_txt="${TOTAL_PERCENT}%"; else pct_txt="n/a"; fi
  grade="$TOTAL_GRADE"

  {
    cat <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(html_escape "$HT_NAME") report - $(html_escape "${HOST_NAME:-unknown}")</title>
<style>
  :root { --bg:#f5f7fa; --card:#ffffff; --text:#1f2933; --muted:#5b6770; --line:#d9e2ec; --accent:#1f4e79; }
  * { box-sizing: border-box; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--text); font:14px/1.45 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  h1 { margin:0 0 4px; font-size:22px; }
  h2 { margin:28px 0 10px; font-size:17px; }
  .meta { color:var(--muted); margin-bottom:18px; }
  .cards { display:flex; flex-wrap:wrap; gap:12px; margin:16px 0 8px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 16px; min-width:130px; }
  .card .label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }
  .card .value { font-size:22px; font-weight:600; margin-top:2px; }
  .card.good .value { color:#1b7f3b; }
  .card.bad .value { color:#b42318; }
  .card.warn .value { color:#9a6700; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:8px; overflow:hidden; }
  th, td { padding:7px 9px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }
  th { background:#eef2f6; font-size:12px; text-transform:uppercase; letter-spacing:.03em; color:var(--muted); }
  tr:last-child td { border-bottom:none; }
  td.num, th.num { text-align:right; white-space:nowrap; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; white-space:nowrap; }
  .badge { display:inline-block; padding:1px 7px; border-radius:10px; font-size:11px; font-weight:600; white-space:nowrap; }
  .status-PASS, .status-FIXED { background:#d7f5df; color:#116329; }
  .status-FAIL { background:#fde2e1; color:#a40e26; }
  .status-PLAN { background:#d9f0fb; color:#0b5b7a; }
  .status-MANUAL, .status-SKIPPED, .status-SKIP { background:#fff1c2; color:#7a4d00; }
  .status-ERROR { background:#f3d9fa; color:#6b1f8a; }
  .inventory { display:grid; grid-template-columns:repeat(auto-fit, minmax(260px, 1fr)); gap:12px; }
  .inventory .box { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:10px 14px; }
  .inventory h3 { margin:0 0 6px; font-size:13px; color:var(--muted); text-transform:uppercase; letter-spacing:.03em; }
  .inventory ul { margin:0; padding-left:18px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; }
  .inventory li { margin:1px 0; word-break:break-all; }
  footer { margin-top:24px; color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<h1>$(html_escape "$HT_NAME") <span style="font-weight:400;color:var(--muted)">v$(html_escape "$HT_VERSION")</span></h1>
<div class="meta">
  Host <strong>$(html_escape "${HOST_NAME:-unknown}")</strong> &middot; $(html_escape "${DISTRO_NAME:-unknown}") &middot; kernel $(html_escape "${KERNEL_VERSION:-unknown}")<br>
  Mode <strong>$(html_escape "$MODE")</strong> &middot; profile <strong>$(html_escape "$PROFILE")</strong> &middot; dry-run <strong>$([[ "$DRY_RUN" == "1" ]] && echo yes || echo no)</strong> &middot; generated $(html_escape "$(date -u +%Y-%m-%dT%H:%M:%SZ)") UTC
</div>
<div class="cards">
  <div class="card"><div class="label">Overall score</div><div class="value">${pct_txt}</div></div>
  <div class="card"><div class="label">Grade</div><div class="value">${grade}</div></div>
  <div class="card good"><div class="label">Passed / fixed</div><div class="value">${TOTAL_PASS} / ${TOTAL_FIXED}</div></div>
  <div class="card bad"><div class="label">Failing / manual</div><div class="value">${TOTAL_FAIL} / ${TOTAL_MANUAL}</div></div>
  <div class="card"><div class="label">Skipped / errors</div><div class="value">${TOTAL_SKIP} / ${TOTAL_ERROR}</div></div>
  <div class="card"><div class="label">Weighted points</div><div class="value">${TOTAL_EARNED} / ${TOTAL_POSSIBLE}</div></div>
</div>
<h2>Categories</h2>
<table>
<thead><tr><th>Category</th><th class="num">Score</th><th class="num">Pass</th><th class="num">Fail</th><th class="num">Fixed</th><th class="num">Plan</th><th class="num">Manual</th><th class="num">Skip</th><th class="num">Error</th></tr></thead>
<tbody>
${cat_rows}</tbody>
</table>
<h2>Findings</h2>
<table>
<thead><tr><th>ID</th><th>Category</th><th>Severity</th><th>Title</th><th>Status</th><th>Fix</th><th>Detail</th></tr></thead>
<tbody>
${result_rows}</tbody>
</table>
<h2>Inventory</h2>
<div class="inventory">
  <div class="box"><h3>Listening sockets</h3><ul>${inv_listening:-<li>none reported</li>}</ul></div>
  <div class="box"><h3>sudo / admin groups</h3><ul>${inv_sudo:-<li>none reported</li>}</ul></div>
  <div class="box"><h3>Enabled services</h3><ul>${inv_services:-<li>none reported</li>}</ul></div>
  <div class="box"><h3>Human users</h3><ul>${inv_users:-<li>none reported</li>}</ul></div>
  <div class="box"><h3>Server packages</h3><ul>${inv_server_pkgs:-<li>none reported</li>}</ul></div>
  <div class="box"><h3>Cron jobs</h3><ul>${inv_cron:-<li>none reported</li>}</ul></div>
</div>
<footer>Generated by $(html_escape "$HT_NAME") v$(html_escape "$HT_VERSION"). Scores are weighted: high=5, medium=3, low=1. Skipped checks are not counted.</footer>
</body>
</html>
EOF
  } > "$file"
}

csv_escape() {
  local s="${1:-}"
  s="${s//\"/\"\"}"
  printf '"%s"' "$s"
}

report_write_csv() {
  local file="$1" i
  {
    printf 'ID,Category,Name,Severity,Risk,Status,Detail,Fix\n'
    for i in "${!RESULT_IDS[@]}"; do
      printf '%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$(csv_escape "${RESULT_IDS[$i]}")" \
        "$(csv_escape "${RESULT_CAT[$i]}")" \
        "$(csv_escape "${RESULT_TITLE[$i]}")" \
        "$(csv_escape "${RESULT_SEV[$i]}")" \
        "$(csv_escape "${RESULT_RISK[$i]}")" \
        "$(csv_escape "${RESULT_STATUS[$i]}")" \
        "$(csv_escape "${RESULT_DETAIL[$i]}")" \
        "$(csv_escape "${RESULT_FIXDESC[$i]}")"
    done
  } > "$file"
}

print_inventory() {
  local line
  printf '\n%sInventory%s\n' "$C_BOLD" "$C_RESET"
  printf '\nListening sockets:\n'
  if ((${#INV_LISTENING[@]})); then
    for line in "${INV_LISTENING[@]}"; do printf '  %s\n' "$line"; done
  else
    printf '  (none reported)\n'
  fi
  printf '\nsudo / admin / wheel groups:\n'
  if ((${#INV_SUDO[@]})); then
    for line in "${INV_SUDO[@]}"; do printf '  %s\n' "$line"; done
  else
    printf '  (none reported)\n'
  fi
  printf '\nEnabled services:\n'
  if ((${#INV_SERVICES[@]})); then
    for line in "${INV_SERVICES[@]}"; do printf '  %s\n' "$line"; done
  else
    printf '  (none reported)\n'
  fi
  printf '\nHuman users:\n'
  if ((${#INV_USERS[@]})); then
    for line in "${INV_USERS[@]}"; do printf '  %s\n' "$line"; done
  else
    printf '  (none reported)\n'
  fi
  printf '\nServer packages:\n'
  if ((${#INV_SERVER_PKGS[@]})); then
    for line in "${INV_SERVER_PKGS[@]}"; do printf '  %s\n' "$line"; done
  else
    printf '  (none reported)\n'
  fi
  printf '\nCron jobs:\n'
  if ((${#INV_CRON[@]})); then
    for line in "${INV_CRON[@]}"; do printf '  %s\n' "$line"; done
  else
    printf '  (none reported)\n'
  fi
  return 0
}

write_inventory_json() {
  local file="$1" first line
  {
    printf '{\n'
    printf '  "tool": %s,\n' "$(json_str "$HT_NAME")"
    printf '  "version": %s,\n' "$(json_str "$HT_VERSION")"
    printf '  "generated_at": %s,\n' "$(json_str "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
    printf '  "hostname": %s,\n' "$(json_str "${HOST_NAME:-unknown}")"
    printf '  "distro": %s,\n' "$(json_str "${DISTRO_NAME:-unknown}")"
    printf '  "kernel": %s,\n' "$(json_str "${KERNEL_VERSION:-unknown}")"
    printf '  "inventory": {\n'
    printf '    "listening": ['
    first=1
    for line in "${INV_LISTENING[@]}"; do (( first )) || printf ', '; first=0; printf '%s' "$(json_str "$line")"; done
    printf '],\n'
    printf '    "sudo_groups": ['
    first=1
    for line in "${INV_SUDO[@]}"; do (( first )) || printf ', '; first=0; printf '%s' "$(json_str "$line")"; done
    printf '],\n'
    printf '    "enabled_services": ['
    first=1
    for line in "${INV_SERVICES[@]}"; do (( first )) || printf ', '; first=0; printf '%s' "$(json_str "$line")"; done
    printf '],\n'
    printf '    "human_users": ['
    first=1
    for line in "${INV_USERS[@]}"; do (( first )) || printf ', '; first=0; printf '%s' "$(json_str "$line")"; done
    printf '],\n'
    printf '    "server_packages": ['
    first=1
    for line in "${INV_SERVER_PKGS[@]}"; do (( first )) || printf ', '; first=0; printf '%s' "$(json_str "$line")"; done
    printf '],\n'
    printf '    "cron_jobs": ['
    first=1
    for line in "${INV_CRON[@]}"; do (( first )) || printf ', '; first=0; printf '%s' "$(json_str "$line")"; done
    printf ']\n'
    printf '  }\n'
    printf '}\n'
  } > "$file"
}

write_config_report() {
  local dir="${REPORT_DIR:-./hardeningtux-reports}" file
  if ! mkdir -p -- "$dir"; then
    warn "cannot create report directory: $dir"
    return 1
  fi
  file="$dir/hardeningtux-config-${SNAPSHOT_ID}.json"
  if write_inventory_json "$file"; then
    printf '\nConfig report: %s\n' "$file"
  else
    warn "cannot write configuration report: $file"
  fi
  if [[ -n "${HT_LOG_FILE:-}" ]]; then printf 'Log: %s\n' "$HT_LOG_FILE"; fi
  return 0
}

write_reports() {
  collect_inventory
  local dir="${REPORT_DIR:-./hardeningtux-reports}"
  if ! mkdir -p -- "$dir"; then
    warn "cannot create report directory: $dir"
    return 1
  fi
  local base="hardeningtux-${MODE}-${SNAPSHOT_ID}"
  REPORT_JSON="$dir/$base.json"
  REPORT_HTML="$dir/$base.html"
  REPORT_CSV="$dir/$base.csv"
  if ! report_write_json "$REPORT_JSON"; then warn "cannot write JSON report: $REPORT_JSON"; fi
  if ! report_write_html "$REPORT_HTML"; then warn "cannot write HTML report: $REPORT_HTML"; fi
  if ! report_write_csv "$REPORT_CSV"; then warn "cannot write CSV report: $REPORT_CSV"; fi
  printf '\nReports: %s\n         %s\n         %s\n' "$REPORT_JSON" "$REPORT_HTML" "$REPORT_CSV"
  if [[ -n "${HT_LOG_FILE:-}" ]]; then printf 'Log: %s\n' "$HT_LOG_FILE"; fi
  if [[ "${SNAPSHOT_SAVED:-0}" == "1" ]]; then
    printf 'Backup snapshot: %s\nRollback with: %s --rollback %s --yes\n' \
      "$BACKUP_SNAPSHOT_DIR" "$0" "$SNAPSHOT_ID"
  fi
  return 0
}
