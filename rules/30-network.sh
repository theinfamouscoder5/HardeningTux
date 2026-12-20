#!/usr/bin/env bash
# rule pack: network hardening with sysctl
# shellcheck shell=bash

register_rule "HT-LNX-NET-001" network medium safe \
  "IPv4 packet forwarding is disabled" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.ip_forward = 0."
set_param "HT-LNX-NET-001" "net.ipv4.ip_forward|eq|0"

register_rule "HT-LNX-NET-002" network medium safe \
  "IPv4 reverse path filtering is enabled for all interfaces" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.rp_filter = 1."
set_param "HT-LNX-NET-002" "net.ipv4.conf.all.rp_filter|eq|1"

register_rule "HT-LNX-NET-003" network medium safe \
  "IPv4 reverse path filtering is enabled for new interfaces" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.default.rp_filter = 1."
set_param "HT-LNX-NET-003" "net.ipv4.conf.default.rp_filter|eq|1"

register_rule "HT-LNX-NET-004" network medium safe \
  "IPv4 ICMP redirects are not accepted (all)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.accept_redirects = 0."
set_param "HT-LNX-NET-004" "net.ipv4.conf.all.accept_redirects|eq|0"

register_rule "HT-LNX-NET-005" network medium safe \
  "IPv4 ICMP redirects are not accepted (default)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.default.accept_redirects = 0."
set_param "HT-LNX-NET-005" "net.ipv4.conf.default.accept_redirects|eq|0"

register_rule "HT-LNX-NET-006" network medium safe \
  "IPv4 secure ICMP redirects are not accepted (all)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.secure_redirects = 0."
set_param "HT-LNX-NET-006" "net.ipv4.conf.all.secure_redirects|eq|0"

register_rule "HT-LNX-NET-007" network medium safe \
  "IPv4 secure ICMP redirects are not accepted (default)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.default.secure_redirects = 0."
set_param "HT-LNX-NET-007" "net.ipv4.conf.default.secure_redirects|eq|0"

register_rule "HT-LNX-NET-008" network medium safe \
  "IPv4 ICMP redirects are not sent (all)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.send_redirects = 0."
set_param "HT-LNX-NET-008" "net.ipv4.conf.all.send_redirects|eq|0"

register_rule "HT-LNX-NET-009" network medium safe \
  "IPv4 ICMP redirects are not sent (default)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.default.send_redirects = 0."
set_param "HT-LNX-NET-009" "net.ipv4.conf.default.send_redirects|eq|0"

register_rule "HT-LNX-NET-010" network medium safe \
  "IPv4 source-routed packets are not accepted (all)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.accept_source_route = 0."
set_param "HT-LNX-NET-010" "net.ipv4.conf.all.accept_source_route|eq|0"

register_rule "HT-LNX-NET-011" network medium safe \
  "IPv4 source-routed packets are not accepted (default)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.default.accept_source_route = 0."
set_param "HT-LNX-NET-011" "net.ipv4.conf.default.accept_source_route|eq|0"

register_rule "HT-LNX-NET-012" network medium safe \
  "Martian packets are logged" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.log_martians = 1."
set_param "HT-LNX-NET-012" "net.ipv4.conf.all.log_martians|eq|1"

register_rule "HT-LNX-NET-013" network low safe \
  "ICMP broadcast echo requests are ignored" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.icmp_echo_ignore_broadcasts = 1."
set_param "HT-LNX-NET-013" "net.ipv4.icmp_echo_ignore_broadcasts|eq|1"

register_rule "HT-LNX-NET-014" network low safe \
  "Bogus ICMP error responses are ignored" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.icmp_ignore_bogus_error_responses = 1."
set_param "HT-LNX-NET-014" "net.ipv4.icmp_ignore_bogus_error_responses|eq|1"

register_rule "HT-LNX-NET-015" network high safe \
  "TCP SYN cookies are enabled" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.tcp_syncookies = 1."
set_param "HT-LNX-NET-015" "net.ipv4.tcp_syncookies|eq|1"

register_rule "HT-LNX-NET-016" network low safe \
  "TCP TIME-WAIT assassination protection is enabled" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.tcp_rfc1337 = 1."
set_param "HT-LNX-NET-016" "net.ipv4.tcp_rfc1337|eq|1"

register_rule "HT-LNX-NET-017" network medium safe \
  "IPv6 ICMP redirects are not accepted (all)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv6.conf.all.accept_redirects = 0."
set_param "HT-LNX-NET-017" "net.ipv6.conf.all.accept_redirects|eq|0"

register_rule "HT-LNX-NET-018" network medium safe \
  "IPv6 ICMP redirects are not accepted (default)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv6.conf.default.accept_redirects = 0."
set_param "HT-LNX-NET-018" "net.ipv6.conf.default.accept_redirects|eq|0"

register_rule "HT-LNX-NET-019" network medium safe \
  "IPv6 source-routed packets are not accepted (all)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv6.conf.all.accept_source_route = 0."
set_param "HT-LNX-NET-019" "net.ipv6.conf.all.accept_source_route|eq|0"

register_rule "HT-LNX-NET-020" network medium safe \
  "IPv6 source-routed packets are not accepted (default)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv6.conf.default.accept_source_route = 0."
set_param "HT-LNX-NET-020" "net.ipv6.conf.default.accept_source_route|eq|0"

register_rule "HT-LNX-NET-021" network medium safe \
  "IPv4 forwarding for all interfaces is disabled" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.forwarding = 0."
set_param "HT-LNX-NET-021" "net.ipv4.conf.all.forwarding|eq|0"

register_rule "HT-LNX-NET-022" network medium safe \
  "IPv6 packet forwarding is disabled" \
  chk_sysctl fix_sysctl \
  "Set net.ipv6.conf.all.forwarding = 0."
set_param "HT-LNX-NET-022" "net.ipv6.conf.all.forwarding|eq|0"

register_rule "HT-LNX-NET-023" network low safe \
  "ARP replies are limited to configured addresses (arp_ignore)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.arp_ignore = 1."
set_param "HT-LNX-NET-023" "net.ipv4.conf.all.arp_ignore|eq|1"

register_rule "HT-LNX-NET-024" network low safe \
  "ARP announcements use the best local address (arp_announce)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.all.arp_announce = 2."
set_param "HT-LNX-NET-024" "net.ipv4.conf.all.arp_announce|eq|2"

register_rule "HT-LNX-NET-025" network low safe \
  "TCP timestamps are disabled" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.tcp_timestamps = 0."
set_param "HT-LNX-NET-025" "net.ipv4.tcp_timestamps|eq|0"

register_rule "HT-LNX-NET-026" network low safe \
  "Martian packets are logged for new interfaces" \
  chk_sysctl fix_sysctl \
  "Set net.ipv4.conf.default.log_martians = 1."
set_param "HT-LNX-NET-026" "net.ipv4.conf.default.log_martians|eq|1"

register_rule "HT-LNX-NET-027" network medium safe \
  "IPv6 router advertisements are not accepted (all)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv6.conf.all.accept_ra = 0."
set_param "HT-LNX-NET-027" "net.ipv6.conf.all.accept_ra|eq|0"

register_rule "HT-LNX-NET-028" network medium safe \
  "IPv6 router advertisements are not accepted (default)" \
  chk_sysctl fix_sysctl \
  "Set net.ipv6.conf.default.accept_ra = 0."
set_param "HT-LNX-NET-028" "net.ipv6.conf.default.accept_ra|eq|0"

register_rule "HT-LNX-NET-029" network low safe \
  "IPv6 temporary addresses use the privacy preference" \
  chk_sysctl fix_sysctl \
  "Set net.ipv6.conf.all.use_tempaddr = 2."
set_param "HT-LNX-NET-029" "net.ipv6.conf.all.use_tempaddr|eq|2"
