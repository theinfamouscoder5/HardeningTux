#!/usr/bin/env bash
# cli.sh - argument parsing and main entry point
# shellcheck shell=bash

usage() {
  cat <<'EOF'
HardeningTux - audit and harden Ubuntu, Linux Mint and Debian systems

Usage: hardeningtux.sh [MODE] [OPTIONS]

Modes:
  -m, --mode audit|harden|config
                              audit = check only (default); harden = check and fix;
                              config = collect and show system inventory only
      --audit                 same as --mode audit
      --harden                same as --mode harden
      --config, --inventory   same as --mode config
      --rollback [ID|latest]  restore files from a backup snapshot (default: latest)
      --list-backups          list backup snapshots
      --list-rules            list rules (filters below apply)
      --list-categories       list categories and rule counts

Selection:
  -c, --category LIST         only these categories, comma separated
      --exclude-category LIST skip these categories
  -r, --rule LIST             only these rule IDs or prefixes, comma separated
      --exclude-rule LIST     skip these rule IDs or prefixes
  -s, --severity LIST         only high, medium and/or low (comma separated)
      --exclude-severity LIST skip these severities
      --name TEXT             only rules whose title contains TEXT (case insensitive)
      --exclude-name TEXT     skip rules whose title contains TEXT

Scenario and finding lists (HardeningKitty-compatible):
      --scenario FILE         load a CyberPatriot scenario file (default: auto-detect
                              ./scenario.conf, ./hardeningtux-scenario.conf,
                              /etc/hardeningtux/scenario.conf)
      --finding-list FILE     load a CSV finding list (repeatable); methods: sysctl,
                              kv, file_perm, pkg_installed, pkg_absent, service, sshd

Behaviour:
      --profile standard|cp   cp = standard plus risky fixes (same as --include-risky)
      --include-risky         apply fixes marked risky (for example disable SSH password login)
  -n, --dry-run               harden mode: show planned changes, change nothing
  -y, --yes                   apply fixes without asking
      --no-color              disable colors (the NO_COLOR variable also disables them)
  -v, --verbose               print extra detail
      --force                 run on an unsupported (non-Debian) distribution

Output and backups:
      --output-dir DIR        report directory (default: ./hardeningtux-reports)
      --backup-dir DIR        backup directory (default: /var/backups/hardeningtux)
      --log-file FILE         write the run log to FILE (default: inside report directory)
      --no-log                do not write a log file

  -h, --help                  show this help

Categories: accounts pam ssh network kernel filesystem services firewall logging updates banners misc
             (finding lists can add more categories)

Exit codes: 0 = all applicable checks pass, 1 = checks still fail, 2 = usage or setup error.

Examples:
  sudo ./hardeningtux.sh --audit
  sudo ./hardeningtux.sh --harden --dry-run
  sudo ./hardeningtux.sh --harden --profile cp --yes
  sudo ./hardeningtux.sh --harden -c ssh,banners,firewall --yes
  sudo ./hardeningtux.sh --harden --scenario scenario.conf --profile cp --yes
  sudo ./hardeningtux.sh --audit -s high --name password
  sudo ./hardeningtux.sh --audit --finding-list my-list.csv
  sudo ./hardeningtux.sh --config
  sudo ./hardeningtux.sh --rollback latest --yes
EOF
}

add_csv() {
  local -n _arr="$1"
  local csv="$2" part
  local -a parts=()
  IFS=',' read -r -a parts <<< "$csv"
  for part in "${parts[@]}"; do
    part="$(trim "$part")"
    [[ -n "$part" ]] && _arr+=("$part")
  done
  return 0
}

need_value() {
  if [[ $# -lt 2 ]]; then
    err "Option $1 needs a value."
    exit 2
  fi
}

parse_args() {
  while (($#)); do
    case "$1" in
      -m|--mode)
        need_value "$@"; MODE="$2"; shift 2 ;;
      --mode=*)
        MODE="${1#*=}"; shift ;;
      --audit)
        MODE="audit"; shift ;;
      --harden)
        MODE="harden"; shift ;;
      -c|--category)
        need_value "$@"; add_csv SELECTED_CATEGORIES "$2"; shift 2 ;;
      --category=*)
        add_csv SELECTED_CATEGORIES "${1#*=}"; shift ;;
      --exclude-category)
        need_value "$@"; add_csv EXCLUDED_CATEGORIES "$2"; shift 2 ;;
      --exclude-category=*)
        add_csv EXCLUDED_CATEGORIES "${1#*=}"; shift ;;
      -r|--rule)
        need_value "$@"; add_csv SELECTED_RULES "$2"; shift 2 ;;
      --rule=*)
        add_csv SELECTED_RULES "${1#*=}"; shift ;;
      --exclude-rule)
        need_value "$@"; add_csv EXCLUDED_RULES "$2"; shift 2 ;;
      --exclude-rule=*)
        add_csv EXCLUDED_RULES "${1#*=}"; shift ;;
      -s|--severity)
        need_value "$@"; add_csv SELECTED_SEVERITIES "$2"; shift 2 ;;
      --severity=*)
        add_csv SELECTED_SEVERITIES "${1#*=}"; shift ;;
      --exclude-severity)
        need_value "$@"; add_csv EXCLUDED_SEVERITIES "$2"; shift 2 ;;
      --exclude-severity=*)
        add_csv EXCLUDED_SEVERITIES "${1#*=}"; shift ;;
      --name)
        need_value "$@"; add_csv SELECTED_NAMES "$2"; shift 2 ;;
      --name=*)
        add_csv SELECTED_NAMES "${1#*=}"; shift ;;
      --exclude-name)
        need_value "$@"; add_csv EXCLUDED_NAMES "$2"; shift 2 ;;
      --exclude-name=*)
        add_csv EXCLUDED_NAMES "${1#*=}"; shift ;;
      --scenario)
        need_value "$@"; SCENARIO_PATH="$2"; shift 2 ;;
      --scenario=*)
        SCENARIO_PATH="${1#*=}"; shift ;;
      --finding-list)
        need_value "$@"; FINDING_LISTS+=("$2"); shift 2 ;;
      --finding-list=*)
        FINDING_LISTS+=("${1#*=}"); shift ;;
      --log-file)
        need_value "$@"; LOG_FILE="$2"; shift 2 ;;
      --log-file=*)
        LOG_FILE="${1#*=}"; shift ;;
      --no-log)
        NO_LOG=1; shift ;;
      --config|--inventory)
        MODE="config"; shift ;;
      --profile)
        need_value "$@"; PROFILE="$2"; shift 2 ;;
      --profile=*)
        PROFILE="${1#*=}"; shift ;;
      --include-risky)
        INCLUDE_RISKY=1; shift ;;
      -n|--dry-run)
        DRY_RUN=1; shift ;;
      -y|--yes)
        ASSUME_YES=1; shift ;;
      --no-color)
        HT_COLOR=0; shift ;;
      -v|--verbose)
        VERBOSE=1; shift ;;
      --force)
        FORCE=1; shift ;;
      --output-dir)
        need_value "$@"; REPORT_DIR="$2"; shift 2 ;;
      --output-dir=*)
        REPORT_DIR="${1#*=}"; shift ;;
      --backup-dir)
        need_value "$@"; BACKUP_ROOT="$2"; shift 2 ;;
      --backup-dir=*)
        BACKUP_ROOT="${1#*=}"; shift ;;
      --rollback)
        MODE="rollback"; ROLLBACK_ID="latest"
        if [[ $# -ge 2 && "$2" != -* ]]; then ROLLBACK_ID="$2"; shift 2; else shift; fi ;;
      --rollback=*)
        MODE="rollback"; ROLLBACK_ID="${1#*=}"; shift ;;
      --list-backups)
        LIST_BACKUPS=1; shift ;;
      --list-rules)
        LIST_RULES=1; shift ;;
      --list-categories)
        LIST_CATEGORIES=1; shift ;;
      -h|--help)
        usage; exit 0 ;;
      --)
        shift; break ;;
      *)
        err "Unknown option: $1"
        printf 'Try --help for usage.\n' >&2
        exit 2
        ;;
    esac
  done
  if (($#)); then
    err "Unexpected argument: $1"
    exit 2
  fi
}

validate_selection() {
  local c k pat id cnt found title
  for c in "${SELECTED_CATEGORIES[@]}" "${EXCLUDED_CATEGORIES[@]}"; do
    found=0
    for k in "${ALL_CATEGORIES[@]}"; do
      [[ "$c" == "$k" ]] && found=1
    done
    if (( ! found )); then
      err "Unknown category: $c (valid: ${ALL_CATEGORIES[*]})"
      return 1
    fi
  done
  for c in "${SELECTED_SEVERITIES[@]}" "${EXCLUDED_SEVERITIES[@]}"; do
    case "${c,,}" in
      high|medium|low) ;;
      *) err "Unknown severity: $c (valid: high medium low)"; return 1 ;;
    esac
  done
  for pat in "${SELECTED_NAMES[@]}" "${EXCLUDED_NAMES[@]}"; do
    cnt=0
    for id in "${RULE_ORDER[@]}"; do
      title="${R_TITLE[$id],,}"
      [[ "$title" == *"${pat,,}"* ]] && cnt=$((cnt + 1))
    done
    if (( cnt == 0 )); then
      err "Name pattern matches no rules: $pat"
      return 1
    fi
  done
  for pat in "${SELECTED_RULES[@]}" "${EXCLUDED_RULES[@]}"; do
    cnt=0
    for id in "${RULE_ORDER[@]}"; do
      rule_matches "$id" "$pat" && cnt=$((cnt + 1))
    done
    if (( cnt == 0 )); then
      err "Rule pattern matches no rules: $pat"
      return 1
    fi
  done
  return 0
}

main() {
  setup_colors
  MODE="audit"
  PROFILE="standard"
  SNAPSHOT_ID="$(date +%Y%m%d-%H%M%S)-$$"
  DRY_RUN=0
  ASSUME_YES=0
  INCLUDE_RISKY=0
  VERBOSE=0
  FORCE=0
  HT_COLOR="${HT_COLOR:-1}"
  REPORT_DIR="./hardeningtux-reports"
  BACKUP_ROOT="/var/backups/hardeningtux"
  ROLLBACK_ID="latest"
  LIST_BACKUPS=0
  LIST_RULES=0
  LIST_CATEGORIES=0
  SELECTED_CATEGORIES=()
  EXCLUDED_CATEGORIES=()
  SELECTED_RULES=()
  EXCLUDED_RULES=()
  SELECTED_SEVERITIES=()
  EXCLUDED_SEVERITIES=()
  SELECTED_NAMES=()
  EXCLUDED_NAMES=()
  SCENARIO_PATH=""
  FINDING_LISTS=()
  LOG_FILE=""
  NO_LOG=0

  parse_args "$@"
  setup_colors

  load_finding_lists || exit 2
  load_scenario_auto || exit 2

  if [[ "$LIST_BACKUPS" == "1" ]]; then list_backups; exit 0; fi
  if [[ "$LIST_CATEGORIES" == "1" ]]; then list_categories; exit 0; fi
  if [[ "$LIST_RULES" == "1" ]]; then list_rules; exit 0; fi
  if [[ "$MODE" == "rollback" ]]; then do_rollback "$ROLLBACK_ID"; exit $?; fi

  if [[ "$MODE" != "audit" && "$MODE" != "harden" && "$MODE" != "config" ]]; then
    err "Unknown mode: $MODE (use audit, harden or config)"
    exit 2
  fi
  if [[ "$PROFILE" == "cp" ]]; then
    INCLUDE_RISKY=1
  elif [[ "$PROFILE" != "standard" ]]; then
    err "Unknown profile: $PROFILE (use standard or cp)"
    exit 2
  fi

  validate_selection || exit 2
  detect_distro
  if [[ "$DISTRO_SUPPORTED" != "1" && "$FORCE" != "1" ]]; then
    err "Unsupported distribution: ${DISTRO_NAME:-unknown}. This tool targets Ubuntu, Linux Mint and Debian."
    err "Use --force to run on another Debian-like system at your own risk."
    exit 2
  fi
  if [[ "$MODE" == "config" ]]; then
    log_init
    run_config_mode
    exit $?
  fi
  if [[ "$MODE" == "harden" && "$DRY_RUN" != "1" ]]; then
    if ! is_root; then
      err "harden mode must run as root (use sudo), or use --dry-run."
      exit 2
    fi
    backup_init
  fi

  log_init
  run_engine
  exit $?
}
