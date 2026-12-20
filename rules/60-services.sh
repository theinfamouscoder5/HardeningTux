#!/usr/bin/env bash
# rule pack: packages and services
# shellcheck shell=bash

register_rule "HT-LNX-SVC-001" services high safe \
  "Legacy remote-access packages are not installed" \
  chk_pkg_absent fix_pkg_absent \
  "Purge telnet, rsh, talk, finger, tftp, NIS and xinetd packages that are installed."
set_param "HT-LNX-SVC-001" "telnet telnetd inetutils-telnet inetutils-telnetd rsh-server rsh-client rlogin talk ntalk finger tftp tftpd nis yp-tools xinetd"

register_rule "HT-LNX-SVC-002" services medium risky \
  "FTP server packages are not installed" \
  chk_pkg_absent fix_pkg_absent \
  "Purge installed FTP server packages. Skip this rule if the scenario needs FTP."
set_param "HT-LNX-SVC-002" "vsftpd ftp proftpd-basic pure-ftpd"

register_rule "HT-LNX-SVC-003" services medium safe \
  "Installed server packages are reviewed" \
  chk_review_services - \
  "Remove or secure each listed server package if the scenario does not need it."

register_rule "HT-LNX-SVC-004" services medium risky \
  "Common unused desktop services are disabled" \
  chk_services_disabled fix_services_disabled \
  "Stop and disable avahi, cups, cups-browsed and bluetooth units when they exist."
set_param "HT-LNX-SVC-004" "avahi-daemon.service avahi-daemon.socket cups.service cups-browsed.service bluetooth.service"

register_rule "HT-LNX-SVC-005" services medium safe \
  "SSH service is enabled and running (when installed)" \
  chk_service fix_service \
  "Enable and start ssh.service."
set_param "HT-LNX-SVC-005" "ssh.service|enabled_active|1"

register_rule "HT-LNX-SVC-006" services medium safe \
  "cron service is enabled and running (when installed)" \
  chk_service fix_service \
  "Enable and start cron.service."
set_param "HT-LNX-SVC-006" "cron.service|enabled_active|1"
