#!/usr/bin/env bash
# rule pack: miscellaneous hardening
# shellcheck shell=bash

register_rule "HT-LNX-MISC-001" misc low safe \
  "Ctrl-Alt-Del is disabled (target masked)" \
  chk_ctrlaltdel fix_ctrlaltdel \
  "Mask ctrl-alt-del.target with systemctl."

register_rule "HT-LNX-MISC-002" misc low safe \
  "Time synchronization service is active" \
  chk_timesync fix_timesync \
  "Enable and start systemd-timesyncd, chrony or another time sync service."
