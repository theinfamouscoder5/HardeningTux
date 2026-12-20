#!/usr/bin/env bash
# rule pack: logging and auditing
# shellcheck shell=bash

register_rule "HT-LNX-LOG-001" logging medium safe \
  "rsyslog service is enabled and running (when installed)" \
  chk_service fix_service \
  "Enable and start rsyslog.service."
set_param "HT-LNX-LOG-001" "rsyslog.service|enabled_active|1"

register_rule "HT-LNX-LOG-002" logging medium safe \
  "journald stores logs persistently" \
  chk_kv fix_kv \
  "Set Storage = persistent in /etc/systemd/journald.conf."
set_param "HT-LNX-LOG-002" "/etc/systemd/journald.conf|Storage|eq|persistent|eq"

register_rule "HT-LNX-LOG-003" logging low safe \
  "Persistent journal directory exists" \
  chk_journald_dir fix_journald_dir \
  "Create /var/log/journal (root:systemd-journal, 2755)."

register_rule "HT-LNX-LOG-004" logging high safe \
  "auditd is installed" \
  chk_pkg_installed fix_pkg_install \
  "Install the auditd package."
set_param "HT-LNX-LOG-004" "auditd"

register_rule "HT-LNX-LOG-005" logging high safe \
  "auditd service is enabled and running (when installed)" \
  chk_service fix_service \
  "Enable and start auditd.service."
set_param "HT-LNX-LOG-005" "auditd.service|enabled_active|1"

register_rule "HT-LNX-LOG-006" logging high safe \
  "Audit rules baseline is installed and loaded" \
  chk_audit_rules fix_audit_rules \
  "Write /etc/audit/rules.d/99-hardeningtux.rules and load it with augenrules --load."

register_rule "HT-LNX-LOG-007" logging low safe \
  "auditd max_log_file is at least 8 MB" \
  chk_kv fix_kv \
  "Set max_log_file = 8 in /etc/audit/auditd.conf."
set_param "HT-LNX-LOG-007" "/etc/audit/auditd.conf|max_log_file|ge|8|eq|1"

register_rule "HT-LNX-LOG-008" logging medium safe \
  "auditd keeps logs (max_log_file_action = keep_logs)" \
  chk_kv fix_kv \
  "Set max_log_file_action = keep_logs in /etc/audit/auditd.conf."
set_param "HT-LNX-LOG-008" "/etc/audit/auditd.conf|max_log_file_action|eq|keep_logs|eq|1"

register_rule "HT-LNX-LOG-009" logging low safe \
  "auditd sends an alert when disk space is low" \
  chk_kv fix_kv \
  "Set space_left_action = syslog in /etc/audit/auditd.conf."
set_param "HT-LNX-LOG-009" "/etc/audit/auditd.conf|space_left_action|in|syslog,email,exec|eq|1"

register_rule "HT-LNX-LOG-010" logging medium safe \
  "/var/log/auth.log permissions are 640 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /var/log/auth.log group to adm and mode to 0640 or stricter."
set_param "HT-LNX-LOG-010" "/var/log/auth.log|640|*:adm|0"

register_rule "HT-LNX-LOG-011" logging medium safe \
  "/var/log/syslog permissions are 640 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /var/log/syslog group to adm and mode to 0640 or stricter."
set_param "HT-LNX-LOG-011" "/var/log/syslog|640|*:adm|0"

register_rule "HT-LNX-LOG-012" logging low safe \
  "/var/log/btmp permissions are 660 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /var/log/btmp to root:utmp mode 0660 or stricter."
set_param "HT-LNX-LOG-012" "/var/log/btmp|660|root:utmp|0"

register_rule "HT-LNX-LOG-013" logging low safe \
  "/var/log/wtmp permissions are 664 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /var/log/wtmp to root:utmp mode 0664 or stricter."
set_param "HT-LNX-LOG-013" "/var/log/wtmp|664|root:utmp|0"

register_rule "HT-LNX-LOG-014" logging low safe \
  "/var/log/lastlog permissions are 664 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /var/log/lastlog to root:utmp mode 0664 or stricter."
set_param "HT-LNX-LOG-014" "/var/log/lastlog|664|root:utmp|0"

register_rule "HT-LNX-LOG-015" logging medium safe \
  "/var/log/audit/audit.log permissions are 600" \
  chk_file_perm fix_file_perm \
  "Set /var/log/audit/audit.log to root:root mode 0600 or stricter."
set_param "HT-LNX-LOG-015" "/var/log/audit/audit.log|600|root:root|0"

register_rule "HT-LNX-LOG-016" logging low safe \
  "auditd keeps at least 5 rotated log files" \
  chk_kv fix_kv \
  "Set num_logs = 5 in /etc/audit/auditd.conf."
set_param "HT-LNX-LOG-016" "/etc/audit/auditd.conf|num_logs|ge|5|eq|1"

register_rule "HT-LNX-LOG-017" logging medium safe \
  "auditd takes action when disk space is critically low" \
  chk_kv fix_kv \
  "Set admin_space_left_action = halt in /etc/audit/auditd.conf."
set_param "HT-LNX-LOG-017" "/etc/audit/auditd.conf|admin_space_left_action|in|halt,single,exec|eq|1"

register_rule "HT-LNX-LOG-018" logging medium safe \
  "auditd takes action when the disk is full" \
  chk_kv fix_kv \
  "Set disk_full_action = halt in /etc/audit/auditd.conf."
set_param "HT-LNX-LOG-018" "/etc/audit/auditd.conf|disk_full_action|in|halt,single,exec|eq|1"

register_rule "HT-LNX-LOG-019" logging medium safe \
  "auditd takes action on disk errors" \
  chk_kv fix_kv \
  "Set disk_error_action = halt in /etc/audit/auditd.conf."
set_param "HT-LNX-LOG-019" "/etc/audit/auditd.conf|disk_error_action|in|halt,single,exec|eq|1"

register_rule "HT-LNX-LOG-020" logging medium safe \
  "AIDE file integrity monitoring is installed" \
  chk_pkg_installed fix_pkg_install \
  "Install the aide package and initialise its database if needed."
set_param "HT-LNX-LOG-020" "aide"

register_rule "HT-LNX-LOG-021" logging medium safe \
  "rsyslog is installed" \
  chk_pkg_installed fix_pkg_install \
  "Install the rsyslog package."
set_param "HT-LNX-LOG-021" "rsyslog"
