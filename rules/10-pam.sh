#!/usr/bin/env bash
# rule pack: PAM and password quality
# shellcheck shell=bash

register_rule "HT-LNX-PAM-001" pam high safe \
  "Password quality module is enabled in PAM" \
  chk_pam_pwquality fix_pam_pwquality \
  "Install libpam-pwquality and enable pam_pwquality in /etc/pam.d/common-password."

register_rule "HT-LNX-PAM-002" pam medium safe \
  "Password minimum length (pwquality) is at least 12" \
  chk_kv fix_kv \
  "Set minlen = 12 in /etc/security/pwquality.conf."
set_param "HT-LNX-PAM-002" "/etc/security/pwquality.conf|minlen|ge|12|eq"

register_rule "HT-LNX-PAM-003" pam medium safe \
  "Password character classes (pwquality) is at least 3" \
  chk_kv fix_kv \
  "Set minclass = 3 in /etc/security/pwquality.conf."
set_param "HT-LNX-PAM-003" "/etc/security/pwquality.conf|minclass|ge|3|eq"

register_rule "HT-LNX-PAM-004" pam low safe \
  "Repeated characters (pwquality) are limited to 3" \
  chk_kv fix_kv \
  "Set maxrepeat = 3 in /etc/security/pwquality.conf."
set_param "HT-LNX-PAM-004" "/etc/security/pwquality.conf|maxrepeat|le|3|eq"

register_rule "HT-LNX-PAM-005" pam low safe \
  "Repeated character classes (pwquality) are limited to 4" \
  chk_kv fix_kv \
  "Set maxclassrepeat = 4 in /etc/security/pwquality.conf."
set_param "HT-LNX-PAM-005" "/etc/security/pwquality.conf|maxclassrepeat|le|4|eq"

register_rule "HT-LNX-PAM-006" pam medium safe \
  "PAM password history remembers at least 5 passwords" \
  chk_pam_remember fix_pam_remember \
  "Add or raise remember=5 on the pam_unix password line in /etc/pam.d/common-password."

register_rule "HT-LNX-PAM-007" pam medium safe \
  "PAM password hashing uses sha512 or yescrypt" \
  chk_pam_hash fix_pam_hash \
  "Add sha512 to the pam_unix password line in /etc/pam.d/common-password."

register_rule "HT-LNX-PAM-008" pam high safe \
  "Account lockout (faillock) is enabled in PAM" \
  chk_faillock_enabled fix_faillock_enabled \
  "Enable pam_faillock in /etc/pam.d/common-auth (pam-auth-update or a safe stack edit)."

register_rule "HT-LNX-PAM-009" pam medium safe \
  "faillock denies 5 or fewer failed attempts" \
  chk_kv fix_kv \
  "Set deny = 5 in /etc/security/faillock.conf."
set_param "HT-LNX-PAM-009" "/etc/security/faillock.conf|deny|between|1,5|eq"

register_rule "HT-LNX-PAM-010" pam medium safe \
  "faillock unlock time is 900 seconds or less" \
  chk_kv fix_kv \
  "Set unlock_time = 900 in /etc/security/faillock.conf."
set_param "HT-LNX-PAM-010" "/etc/security/faillock.conf|unlock_time|between|1,900|eq"

register_rule "HT-LNX-PAM-011" pam low safe \
  "faillock failure interval is 900 seconds or less" \
  chk_kv fix_kv \
  "Set fail_interval = 900 in /etc/security/faillock.conf."
set_param "HT-LNX-PAM-011" "/etc/security/faillock.conf|fail_interval|between|1,900|eq"

register_rule "HT-LNX-PAM-012" pam high safe \
  "PAM does not allow null passwords" \
  chk_pam_nullok fix_pam_nullok \
  "Remove the nullok option from the pam_unix line in /etc/pam.d/common-auth."
