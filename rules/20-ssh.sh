#!/usr/bin/env bash
# rule pack: OpenSSH server configuration
# shellcheck shell=bash

register_rule "HT-LNX-SSH-001" ssh high safe \
  "SSH root login is disabled" \
  chk_sshd fix_sshd \
  "Set PermitRootLogin no in sshd_config (drop-in when Include is present)."
set_param "HT-LNX-SSH-001" "PermitRootLogin|eq|no"

register_rule "HT-LNX-SSH-002" ssh high risky \
  "SSH password authentication is disabled" \
  chk_sshd fix_sshd \
  "Set PasswordAuthentication no. Make sure you have working SSH keys before you do this."
set_param "HT-LNX-SSH-002" "PasswordAuthentication|eq|no"

register_rule "HT-LNX-SSH-003" ssh high safe \
  "SSH does not permit empty passwords" \
  chk_sshd fix_sshd \
  "Set PermitEmptyPasswords no."
set_param "HT-LNX-SSH-003" "PermitEmptyPasswords|eq|no"

register_rule "HT-LNX-SSH-004" ssh medium safe \
  "SSH X11 forwarding is disabled" \
  chk_sshd fix_sshd \
  "Set X11Forwarding no."
set_param "HT-LNX-SSH-004" "X11Forwarding|eq|no"

register_rule "HT-LNX-SSH-005" ssh medium safe \
  "SSH allows at most 4 authentication tries" \
  chk_sshd fix_sshd \
  "Set MaxAuthTries 4."
set_param "HT-LNX-SSH-005" "MaxAuthTries|le|4"

register_rule "HT-LNX-SSH-006" ssh medium safe \
  "SSH ignores rhosts files" \
  chk_sshd fix_sshd \
  "Set IgnoreRhosts yes."
set_param "HT-LNX-SSH-006" "IgnoreRhosts|eq|yes"

register_rule "HT-LNX-SSH-007" ssh medium safe \
  "SSH host-based authentication is disabled" \
  chk_sshd fix_sshd \
  "Set HostbasedAuthentication no."
set_param "HT-LNX-SSH-007" "HostbasedAuthentication|eq|no"

register_rule "HT-LNX-SSH-008" ssh medium safe \
  "SSH does not accept user environment files" \
  chk_sshd fix_sshd \
  "Set PermitUserEnvironment no."
set_param "HT-LNX-SSH-008" "PermitUserEnvironment|eq|no"

register_rule "HT-LNX-SSH-009" ssh low safe \
  "SSH client alive interval is between 1 and 300 seconds" \
  chk_sshd fix_sshd \
  "Set ClientAliveInterval 300."
set_param "HT-LNX-SSH-009" "ClientAliveInterval|between|1,300"

register_rule "HT-LNX-SSH-010" ssh low safe \
  "SSH client alive count max is 3 or less" \
  chk_sshd fix_sshd \
  "Set ClientAliveCountMax 3."
set_param "HT-LNX-SSH-010" "ClientAliveCountMax|le|3"

register_rule "HT-LNX-SSH-011" ssh medium safe \
  "SSH login grace time is between 1 and 60 seconds" \
  chk_sshd fix_sshd \
  "Set LoginGraceTime 60."
set_param "HT-LNX-SSH-011" "LoginGraceTime|between|1,60"

register_rule "HT-LNX-SSH-012" ssh low safe \
  "SSH shows a warning banner" \
  chk_sshd fix_sshd \
  "Set Banner /etc/issue.net."
set_param "HT-LNX-SSH-012" "Banner|eq|/etc/issue.net"

register_rule "HT-LNX-SSH-013" ssh medium safe \
  "SSH TCP forwarding is disabled" \
  chk_sshd fix_sshd \
  "Set AllowTcpForwarding no."
set_param "HT-LNX-SSH-013" "AllowTcpForwarding|eq|no"

register_rule "HT-LNX-SSH-014" ssh medium safe \
  "SSH tun device forwarding is disabled" \
  chk_sshd fix_sshd \
  "Set PermitTunnel no."
set_param "HT-LNX-SSH-014" "PermitTunnel|eq|no"

register_rule "HT-LNX-SSH-015" ssh medium safe \
  "SSH uses PAM" \
  chk_sshd fix_sshd \
  "Set UsePAM yes."
set_param "HT-LNX-SSH-015" "UsePAM|eq|yes"

register_rule "HT-LNX-SSH-016" ssh medium safe \
  "SSH public key authentication is enabled" \
  chk_sshd fix_sshd \
  "Set PubkeyAuthentication yes."
set_param "HT-LNX-SSH-016" "PubkeyAuthentication|eq|yes"
