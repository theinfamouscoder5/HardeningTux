#!/usr/bin/env bash
# rule pack: UFW firewall
# shellcheck shell=bash

register_rule "HT-LNX-FW-001" firewall high safe \
  "UFW firewall is installed" \
  chk_pkg_installed fix_pkg_install \
  "Install the ufw package."
set_param "HT-LNX-FW-001" "ufw"

register_rule "HT-LNX-FW-002" firewall high safe \
  "UFW firewall is active" \
  chk_ufw_active fix_ufw_active \
  "Allow the SSH port, set default deny, and enable UFW."

register_rule "HT-LNX-FW-003" firewall high safe \
  "UFW default policy denies incoming and routed traffic" \
  chk_ufw_defaults fix_ufw_defaults \
  "Set ufw defaults: deny incoming, allow outgoing, deny routed."

register_rule "HT-LNX-FW-004" firewall medium safe \
  "UFW firewall logging is enabled" \
  chk_ufw_logging fix_ufw_logging \
  "Enable firewall logging with ufw logging on."
