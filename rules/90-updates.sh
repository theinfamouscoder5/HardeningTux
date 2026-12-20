#!/usr/bin/env bash
# rule pack: automatic updates
# shellcheck shell=bash

register_rule "HT-LNX-UPD-001" updates medium safe \
  "unattended-upgrades is installed" \
  chk_pkg_installed fix_pkg_install \
  "Install the unattended-upgrades package."
set_param "HT-LNX-UPD-001" "unattended-upgrades"

register_rule "HT-LNX-UPD-002" updates medium safe \
  "Automatic security updates are enabled" \
  chk_apt_periodic fix_apt_periodic \
  "Write /etc/apt/apt.conf.d/20auto-upgrades with periodic update and unattended upgrade enabled."
