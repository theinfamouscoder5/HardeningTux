#!/usr/bin/env bash
# rule pack: packages and services
# shellcheck shell=bash

register_rule "HT-LNX-SVC-001" services high safe \
  "Legacy remote-access packages are not installed" \
  chk_pkg_absent fix_pkg_absent \
  "Purge telnet, rsh, talk, finger, tftp, NIS and xinetd packages that are installed."
set_param "HT-LNX-SVC-001" "telnet telnetd inetutils-telnet inetutils-telnetd rsh-server rsh-client rlogin talk ntalk finger tftp tftpd nis yp-tools xinetd"

register_rule "HT-LNX-SVC-002" services low safe \
  "FTP server packages are reviewed" \
  chk_pkg_absent - \
  "Keep the package if the scenario needs FTP; otherwise purge it or list it in PROHIBITED_PACKAGES."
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

register_rule "HT-LNX-SVC-007" services high safe \
  "Known prohibited hacking tools are not installed" \
  chk_pkg_absent fix_pkg_absent \
  "Purge doona, xprobe and xprobe2 if they are installed."
set_param "HT-LNX-SVC-007" "doona xprobe xprobe2"

register_rule "HT-LNX-SVC-008" services high risky \
  "Common unnecessary network servers are disabled" \
  chk_services_disabled fix_services_disabled \
  "Stop and disable common web, proxy, mail, file-sharing and discovery servers unless the scenario requires them."
set_param "HT-LNX-SVC-008" "nginx.service squid.service dovecot.service apache2.service lighttpd.service smbd.service nmbd.service rpcbind.service snmpd.service bind9.service named.service isc-dhcp-server.service"

register_rule "HT-LNX-SVC-009" services high safe \
  "Packages prohibited by the scenario are not installed" \
  chk_scenario_prohibited_pkgs fix_scenario_prohibited_pkgs \
  "Purge each package listed in PROHIBITED_PACKAGES."

register_rule "HT-LNX-SVC-010" services medium safe \
  "Packages required by the scenario are installed" \
  chk_scenario_required_pkgs fix_scenario_required_pkgs \
  "Install each missing package listed in REQUIRED_PACKAGES."

register_rule "HT-LNX-SVC-011" services high safe \
  "Critical services required by the scenario are active and enabled" \
  chk_scenario_required_services fix_scenario_required_services \
  "Enable and start each service listed in REQUIRED_SERVICES."

register_rule "HT-LNX-SVC-012" services high safe \
  "Services prohibited by the scenario are stopped and disabled" \
  chk_scenario_prohibited_services fix_scenario_prohibited_services \
  "Stop and disable each service listed in PROHIBITED_SERVICES."

register_rule "HT-LNX-SVC-013" services high risky \
  "No suspicious backdoor listeners are running" \
  chk_suspicious_listeners fix_suspicious_listeners \
  "Stop each process that listens from a suspicious path and delete its script or binary."

register_rule "HT-LNX-SVC-014" services medium safe \
  "FTP server policy matches the scenario" \
  chk_ftp_policy fix_ftp_policy \
  "Set vsftpd anonymous/local login options from FTP_MODE and FTP_ANON_ROOT, then restart vsftpd."
