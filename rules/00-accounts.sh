#!/usr/bin/env bash
# rule pack: accounts and password policy
# shellcheck shell=bash

register_rule "HT-LNX-ACCT-001" accounts high safe \
  "No non-root accounts with UID 0" \
  chk_uid0 - \
  "Investigate the account, remove it or give it a normal UID, and lock it."

register_rule "HT-LNX-ACCT-002" accounts high safe \
  "No accounts with empty passwords" \
  chk_empty_passwords fix_empty_passwords \
  "Lock each account that has an empty password field with passwd -l."

register_rule "HT-LNX-ACCT-003" accounts medium safe \
  "Root account is locked" \
  chk_root_locked fix_root_locked \
  "Lock the root password with passwd -l root."

register_rule "HT-LNX-ACCT-004" accounts medium safe \
  "System accounts use a non-login shell" \
  chk_system_shells fix_system_shells \
  "Set the shell of system accounts to nologin."

register_rule "HT-LNX-ACCT-005" accounts medium safe \
  "Home directories are private and owned by their user" \
  chk_home_dirs fix_home_dirs \
  "Set home directories to 0750 or stricter and give ownership to the user."

register_rule "HT-LNX-ACCT-006" accounts high safe \
  "Password maximum age is 90 days or less" \
  chk_kv fix_kv \
  "Set PASS_MAX_DAYS 90 in /etc/login.defs and apply it to existing accounts with chage."
set_param "HT-LNX-ACCT-006" "/etc/login.defs|PASS_MAX_DAYS|le|90|ws"

register_rule "HT-LNX-ACCT-007" accounts medium safe \
  "Password minimum age is at least 7 days" \
  chk_kv fix_kv \
  "Set PASS_MIN_DAYS 7 in /etc/login.defs and apply it with chage."
set_param "HT-LNX-ACCT-007" "/etc/login.defs|PASS_MIN_DAYS|ge|7|ws"

register_rule "HT-LNX-ACCT-008" accounts medium safe \
  "Password expiry warning is at least 7 days" \
  chk_kv fix_kv \
  "Set PASS_WARN_AGE 7 in /etc/login.defs and apply it with chage."
set_param "HT-LNX-ACCT-008" "/etc/login.defs|PASS_WARN_AGE|ge|7|ws"

register_rule "HT-LNX-ACCT-009" accounts medium safe \
  "Password minimum length in login.defs is at least 12" \
  chk_kv fix_kv \
  "Set PASS_MIN_LEN 12 in /etc/login.defs."
set_param "HT-LNX-ACCT-009" "/etc/login.defs|PASS_MIN_LEN|ge|12|ws"

register_rule "HT-LNX-ACCT-010" accounts medium safe \
  "Password hashing uses SHA512 or yescrypt" \
  chk_kv fix_kv \
  "Set ENCRYPT_METHOD SHA512 in /etc/login.defs."
set_param "HT-LNX-ACCT-010" "/etc/login.defs|ENCRYPT_METHOD|in|SHA512,YESCRYPT,yescrypt,sha512|ws"

register_rule "HT-LNX-ACCT-011" accounts medium safe \
  "Default umask in login.defs is 027 or stricter" \
  chk_kv fix_kv \
  "Set UMASK 027 in /etc/login.defs."
set_param "HT-LNX-ACCT-011" "/etc/login.defs|UMASK|mask|027|ws"

register_rule "HT-LNX-ACCT-012" accounts low safe \
  "New accounts become inactive after 30 days or less" \
  chk_kv fix_kv \
  "Set INACTIVE=30 in /etc/default/useradd and apply it with chage."
set_param "HT-LNX-ACCT-012" "/etc/default/useradd|INACTIVE|between|1,30|bare"

register_rule "HT-LNX-ACCT-013" accounts low safe \
  "Login shells get umask 027" \
  chk_profile_umask fix_profile_umask \
  "Write /etc/profile.d/99-hardeningtux-umask.sh with 'umask 027'."

register_rule "HT-LNX-ACCT-014" accounts high safe \
  "No passwordless sudo entries" \
  chk_sudo_nopasswd fix_sudo_nopasswd \
  "Comment out active NOPASSWD and !authenticate lines in sudoers files."

register_rule "HT-LNX-ACCT-015" accounts medium safe \
  "sudo uses a pseudo-terminal (use_pty)" \
  chk_sudo_use_pty fix_sudo_use_pty \
  "Add 'Defaults use_pty' to sudoers."
