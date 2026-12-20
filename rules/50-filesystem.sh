#!/usr/bin/env bash
# rule pack: filesystem permissions, cron and legacy trust files
# shellcheck shell=bash

register_rule "HT-LNX-FS-001" filesystem high safe \
  "/etc/shadow permissions are 640 or stricter (root:shadow)" \
  chk_file_perm fix_file_perm \
  "Set /etc/shadow ownership to root:shadow and mode to 0640 or stricter."
set_param "HT-LNX-FS-001" "/etc/shadow|640|root:shadow|1"

register_rule "HT-LNX-FS-002" filesystem high safe \
  "/etc/gshadow permissions are 640 or stricter (root:shadow)" \
  chk_file_perm fix_file_perm \
  "Set /etc/gshadow ownership to root:shadow and mode to 0640 or stricter."
set_param "HT-LNX-FS-002" "/etc/gshadow|640|root:shadow|1"

register_rule "HT-LNX-FS-003" filesystem high safe \
  "/etc/passwd permissions are 644 or stricter (root:root)" \
  chk_file_perm fix_file_perm \
  "Set /etc/passwd ownership to root:root and mode to 0644 or stricter."
set_param "HT-LNX-FS-003" "/etc/passwd|644|root:root|1"

register_rule "HT-LNX-FS-004" filesystem high safe \
  "/etc/group permissions are 644 or stricter (root:root)" \
  chk_file_perm fix_file_perm \
  "Set /etc/group ownership to root:root and mode to 0644 or stricter."
set_param "HT-LNX-FS-004" "/etc/group|644|root:root|1"

register_rule "HT-LNX-FS-005" filesystem high safe \
  "/etc/sudoers permissions are 440 (root:root)" \
  chk_file_perm fix_file_perm \
  "Set /etc/sudoers ownership to root:root and mode to 0440."
set_param "HT-LNX-FS-005" "/etc/sudoers|440|root:root|1"

register_rule "HT-LNX-FS-006" filesystem medium safe \
  "/etc/ssh/sshd_config permissions are 600 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/ssh/sshd_config ownership to root:root and mode to 0600 or stricter."
set_param "HT-LNX-FS-006" "/etc/ssh/sshd_config|600|root:root|0"

register_rule "HT-LNX-FS-007" filesystem medium safe \
  "/etc/crontab permissions are 600 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/crontab ownership to root:root and mode to 0600 or stricter."
set_param "HT-LNX-FS-007" "/etc/crontab|600|root:root|0"

register_rule "HT-LNX-FS-008" filesystem medium safe \
  "/etc/cron.d permissions are 700 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/cron.d ownership to root:root and mode to 0700 or stricter."
set_param "HT-LNX-FS-008" "/etc/cron.d|700|root:root|0"

register_rule "HT-LNX-FS-009" filesystem medium safe \
  "/boot/grub/grub.cfg permissions are 600 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /boot/grub/grub.cfg ownership to root:root and mode to 0600 or stricter."
set_param "HT-LNX-FS-009" "/boot/grub/grub.cfg|600|root:root|0"

register_rule "HT-LNX-FS-010" filesystem high safe \
  "/tmp is world-writable with the sticky bit (1777 root:root)" \
  chk_tmp fix_tmp \
  "Set /tmp ownership to root:root and mode to 1777."

register_rule "HT-LNX-FS-011" filesystem medium safe \
  "/tmp and /var/tmp are mounted with nodev,nosuid,noexec" \
  chk_mount_opts - \
  "Put /tmp and /var/tmp on separate mounts with nodev,nosuid,noexec in /etc/fstab, then remount."

register_rule "HT-LNX-FS-012" filesystem medium safe \
  "No unexpected world-writable files" \
  chk_world_writable - \
  "Review each listed file and remove world-write permission (chmod o-w) or delete the file."

register_rule "HT-LNX-FS-013" filesystem low safe \
  "No orphaned files (owner or group missing)" \
  chk_orphans - \
  "Review each listed file and assign it to a valid user/group or remove it."

register_rule "HT-LNX-FS-014" filesystem high safe \
  "No legacy trust files (hosts.equiv, .rhosts, .shosts, .netrc)" \
  chk_legacy_trust fix_legacy_trust \
  "Back up and delete /etc/hosts.equiv and user .rhosts, .shosts and .netrc files."

register_rule "HT-LNX-FS-015" filesystem medium safe \
  "/etc/cron.allow exists and is restricted to root (0640 root:root)" \
  chk_allow_file fix_allow_file \
  "Create /etc/cron.allow containing only root, with mode 0640 and owner root:root."
set_param "HT-LNX-FS-015" "/etc/cron.allow|640|root:root"

register_rule "HT-LNX-FS-016" filesystem medium safe \
  "/etc/at.allow exists and is restricted to root (0640 root:root)" \
  chk_allow_file fix_allow_file \
  "Create /etc/at.allow containing only root, with mode 0640 and owner root:root."
set_param "HT-LNX-FS-016" "/etc/at.allow|640|root:root"
