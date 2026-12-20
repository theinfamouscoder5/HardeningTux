#!/usr/bin/env bash
# rule pack: login banners
# shellcheck shell=bash

register_rule "HT-LNX-BAN-001" banners low safe \
  "/etc/issue has an authorized-use warning banner" \
  chk_banner fix_banner \
  "Write the standard warning banner to /etc/issue."
set_param "HT-LNX-BAN-001" "/etc/issue"

register_rule "HT-LNX-BAN-002" banners low safe \
  "/etc/issue.net has an authorized-use warning banner" \
  chk_banner fix_banner \
  "Write the standard warning banner to /etc/issue.net."
set_param "HT-LNX-BAN-002" "/etc/issue.net"

register_rule "HT-LNX-BAN-003" banners low safe \
  "/etc/motd has an authorized-use warning banner" \
  chk_banner fix_banner \
  "Write the standard warning banner to /etc/motd."
set_param "HT-LNX-BAN-003" "/etc/motd"
