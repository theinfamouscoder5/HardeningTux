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

register_rule "HT-LNX-FS-017" filesystem high safe \
  "/etc/sudoers.d files are 0440 or stricter (root:root)" \
  chk_sudoers_dir fix_sudoers_dir \
  "Set every file in /etc/sudoers.d to mode 0440 and owner root:root."

register_rule "HT-LNX-FS-018" filesystem high safe \
  "SSH host private keys are 0600 or stricter (root:root)" \
  chk_ssh_hostkeys fix_ssh_hostkeys \
  "Set each /etc/ssh/ssh_host_*_key file to mode 0600 and owner root:root."

register_rule "HT-LNX-FS-019" filesystem medium safe \
  "/etc/cron.hourly permissions are 700 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/cron.hourly ownership to root:root and mode to 0700 or stricter."
set_param "HT-LNX-FS-019" "/etc/cron.hourly|700|root:root|0"

register_rule "HT-LNX-FS-020" filesystem medium safe \
  "/etc/cron.daily permissions are 700 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/cron.daily ownership to root:root and mode to 0700 or stricter."
set_param "HT-LNX-FS-020" "/etc/cron.daily|700|root:root|0"

register_rule "HT-LNX-FS-021" filesystem medium safe \
  "/etc/cron.weekly permissions are 700 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/cron.weekly ownership to root:root and mode to 0700 or stricter."
set_param "HT-LNX-FS-021" "/etc/cron.weekly|700|root:root|0"

register_rule "HT-LNX-FS-022" filesystem medium safe \
  "/etc/cron.monthly permissions are 700 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/cron.monthly ownership to root:root and mode to 0700 or stricter."
set_param "HT-LNX-FS-022" "/etc/cron.monthly|700|root:root|0"

register_rule "HT-LNX-FS-023" filesystem medium safe \
  "/etc/anacrontab permissions are 600 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/anacrontab ownership to root:root and mode to 0600 or stricter."
set_param "HT-LNX-FS-023" "/etc/anacrontab|600|root:root|0"

register_rule "HT-LNX-FS-024" filesystem high safe \
  "/etc/passwd- backup permissions are 644 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/passwd- ownership to root:root and mode to 0644 or stricter."
set_param "HT-LNX-FS-024" "/etc/passwd-|644|root:root|0"

register_rule "HT-LNX-FS-025" filesystem high safe \
  "/etc/group- backup permissions are 644 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/group- ownership to root:root and mode to 0644 or stricter."
set_param "HT-LNX-FS-025" "/etc/group-|644|root:root|0"

register_rule "HT-LNX-FS-026" filesystem high safe \
  "/etc/shadow- backup permissions are 640 or stricter (root:shadow)" \
  chk_file_perm fix_file_perm \
  "Set /etc/shadow- ownership to root:shadow and mode to 0640 or stricter."
set_param "HT-LNX-FS-026" "/etc/shadow-|640|root:shadow|0"

register_rule "HT-LNX-FS-027" filesystem high safe \
  "/etc/gshadow- backup permissions are 640 or stricter (root:shadow)" \
  chk_file_perm fix_file_perm \
  "Set /etc/gshadow- ownership to root:shadow and mode to 0640 or stricter."
set_param "HT-LNX-FS-027" "/etc/gshadow-|640|root:shadow|0"

register_rule "HT-LNX-FS-028" filesystem high safe \
  "/etc/security/opasswd permissions are 600 or stricter" \
  chk_file_perm fix_file_perm \
  "Set /etc/security/opasswd ownership to root:root and mode to 0600 or stricter."
set_param "HT-LNX-FS-028" "/etc/security/opasswd|600|root:root|0"

register_rule "HT-LNX-FS-029" filesystem medium safe \
  "No world-writable directories without the sticky bit" \
  chk_world_writable_dirs - \
  "Review each listed directory and remove world-write permission or set the sticky bit."

register_rule "HT-LNX-FS-030" filesystem medium safe \
  "/dev/shm is mounted with nodev,nosuid,noexec" \
  chk_shm_mount - \
  "Add nodev,nosuid,noexec to the /dev/shm mount options in /etc/fstab and remount it."

register_rule "HT-LNX-FS-031" filesystem medium safe \
  "No executable files in /tmp, /var/tmp or /dev/shm" \
  chk_tmp_executables - \
  "Check each listed file. Remove it if it is not expected, or remove its execute permission."

register_rule "HT-LNX-FS-032" filesystem high safe \
  "Files prohibited by the scenario are absent" \
  chk_scenario_prohibited_files fix_scenario_prohibited_files \
  "Back up and delete each file that matches PROHIBITED_FILES."

register_rule "HT-LNX-FS-033" filesystem medium risky \
  "Prohibited media files are removed" \
  chk_prohibited_media fix_prohibited_media \
  "Back up and delete audio and video files that are not under PROTECTED_PATHS."

register_rule "HT-LNX-FS-034" filesystem medium risky \
  "Prohibited software archives are removed" \
  chk_prohibited_archives fix_prohibited_archives \
  "Back up and delete software archives from games, temporary and option directories."

register_rule "HT-LNX-FS-035" filesystem high safe \
  "Files required by the scenario exist and are not empty" \
  chk_scenario_required_files - \
  "Restore each missing required file from the original image or backup."
