#!/usr/bin/env bash

set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=lib/core.sh
source "$SCRIPT_DIR/lib/core.sh"
# shellcheck source=lib/report.sh
source "$SCRIPT_DIR/lib/report.sh"
# shellcheck source=lib/rules.sh
source "$SCRIPT_DIR/lib/rules.sh"
# shellcheck source=lib/scenario.sh
source "$SCRIPT_DIR/lib/scenario.sh"
# shellcheck source=lib/checks-extra.sh
source "$SCRIPT_DIR/lib/checks-extra.sh"
# shellcheck source=lib/findinglist.sh
source "$SCRIPT_DIR/lib/findinglist.sh"
# shellcheck source=lib/engine.sh
source "$SCRIPT_DIR/lib/engine.sh"
# shellcheck source=lib/cli.sh
source "$SCRIPT_DIR/lib/cli.sh"

for _rulefile in "$SCRIPT_DIR"/rules/*.sh; do
  [[ -r "$_rulefile" ]] || continue
  # shellcheck disable=SC1090
  source "$_rulefile"
done
unset _rulefile

main "$@"
