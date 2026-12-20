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

register_rule "HT-LNX-SSH-017" ssh medium safe \
  "SSH agent forwarding is disabled" \
  chk_sshd fix_sshd \
  "Set AllowAgentForwarding no."
set_param "HT-LNX-SSH-017" "AllowAgentForwarding|eq|no"

register_rule "HT-LNX-SSH-018" ssh medium safe \
  "SSH stream local forwarding is disabled" \
  chk_sshd fix_sshd \
  "Set AllowStreamLocalForwarding no."
set_param "HT-LNX-SSH-018" "AllowStreamLocalForwarding|eq|no"

register_rule "HT-LNX-SSH-019" ssh medium safe \
  "SSH does not forward remote ports (GatewayPorts)" \
  chk_sshd fix_sshd \
  "Set GatewayPorts no."
set_param "HT-LNX-SSH-019" "GatewayPorts|eq|no"

register_rule "HT-LNX-SSH-020" ssh low safe \
  "SSH allows at most 10 sessions per connection" \
  chk_sshd fix_sshd \
  "Set MaxSessions 10."
set_param "HT-LNX-SSH-020" "MaxSessions|le|10"

register_rule "HT-LNX-SSH-021" ssh low safe \
  "SSH logs at INFO level or more verbose" \
  chk_sshd fix_sshd \
  "Set LogLevel INFO."
set_param "HT-LNX-SSH-021" "LogLevel|in|INFO,VERBOSE"

register_rule "HT-LNX-SSH-022" ssh medium safe \
  "SSH checks ownership and permissions of user files (StrictModes)" \
  chk_sshd fix_sshd \
  "Set StrictModes yes."
set_param "HT-LNX-SSH-022" "StrictModes|eq|yes"

register_rule "HT-LNX-SSH-023" ssh low safe \
  "SSH does not resolve client host names (UseDNS)" \
  chk_sshd fix_sshd \
  "Set UseDNS no."
set_param "HT-LNX-SSH-023" "UseDNS|eq|no"

register_rule "HT-LNX-SSH-024" ssh low safe \
  "SSH prints the last login time" \
  chk_sshd fix_sshd \
  "Set PrintLastLog yes."
set_param "HT-LNX-SSH-024" "PrintLastLog|eq|yes"

register_rule "HT-LNX-SSH-025" ssh medium safe \
  "SSH compression is disabled" \
  chk_sshd fix_sshd \
  "Set Compression no."
set_param "HT-LNX-SSH-025" "Compression|eq|no"

register_rule "HT-LNX-SSH-026" ssh medium risky \
  "SSH keyboard-interactive authentication is disabled" \
  chk_sshd fix_sshd \
  "Set KbdInteractiveAuthentication no. Make sure no login method depends on it."
set_param "HT-LNX-SSH-026" "KbdInteractiveAuthentication|eq|no"

register_rule "HT-LNX-SSH-027" ssh high safe \
  "SSH uses only strong ciphers" \
  chk_sshd fix_sshd \
  "Set Ciphers to chacha20-poly1305 and AES-GCM/CTR algorithms."
set_param "HT-LNX-SSH-027" "Ciphers|subset|chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"

register_rule "HT-LNX-SSH-028" ssh high safe \
  "SSH uses only strong MAC algorithms" \
  chk_sshd fix_sshd \
  "Set MACs to encrypt-then-MAC and strong HMAC algorithms."
set_param "HT-LNX-SSH-028" "MACs|subset|hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256"

register_rule "HT-LNX-SSH-029" ssh high safe \
  "SSH uses only strong key exchange algorithms" \
  chk_sshd fix_sshd \
  "Set KexAlgorithms to Curve25519 and strong Diffie-Hellman groups."
set_param "HT-LNX-SSH-029" "KexAlgorithms|subset|curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"

register_rule "HT-LNX-SSH-030" ssh low safe \
  "SSH does not show the Debian/Ubuntu version banner" \
  chk_sshd fix_sshd \
  "Set DebianBanner no."
set_param "HT-LNX-SSH-030" "DebianBanner|eq|no"
