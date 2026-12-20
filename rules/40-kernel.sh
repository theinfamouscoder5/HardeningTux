#!/usr/bin/env bash
# rule pack: kernel hardening, modules, core dumps, AppArmor
# shellcheck shell=bash

register_rule "HT-LNX-KERN-001" kernel high safe \
  "Address space layout randomization is fully enabled" \
  chk_sysctl fix_sysctl \
  "Set kernel.randomize_va_space = 2."
set_param "HT-LNX-KERN-001" "kernel.randomize_va_space|eq|2"

register_rule "HT-LNX-KERN-002" kernel medium safe \
  "SUID programs do not dump core" \
  chk_sysctl fix_sysctl \
  "Set fs.suid_dumpable = 0."
set_param "HT-LNX-KERN-002" "fs.suid_dumpable|eq|0"

register_rule "HT-LNX-KERN-003" kernel medium safe \
  "Protected hard links are enabled" \
  chk_sysctl fix_sysctl \
  "Set fs.protected_hardlinks = 1."
set_param "HT-LNX-KERN-003" "fs.protected_hardlinks|eq|1"

register_rule "HT-LNX-KERN-004" kernel medium safe \
  "Protected symbolic links are enabled" \
  chk_sysctl fix_sysctl \
  "Set fs.protected_symlinks = 1."
set_param "HT-LNX-KERN-004" "fs.protected_symlinks|eq|1"

register_rule "HT-LNX-KERN-005" kernel medium safe \
  "Kernel log access is restricted (dmesg_restrict)" \
  chk_sysctl fix_sysctl \
  "Set kernel.dmesg_restrict = 1."
set_param "HT-LNX-KERN-005" "kernel.dmesg_restrict|eq|1"

register_rule "HT-LNX-KERN-006" kernel medium safe \
  "Kernel pointers are hidden (kptr_restrict)" \
  chk_sysctl fix_sysctl \
  "Set kernel.kptr_restrict = 2."
set_param "HT-LNX-KERN-006" "kernel.kptr_restrict|eq|2"

register_rule "HT-LNX-KERN-007" kernel medium safe \
  "Process tracing with ptrace is restricted" \
  chk_sysctl fix_sysctl \
  "Set kernel.yama.ptrace_scope = 1."
set_param "HT-LNX-KERN-007" "kernel.yama.ptrace_scope|eq|1"

register_rule "HT-LNX-KERN-008" kernel medium safe \
  "Performance event access is restricted" \
  chk_sysctl fix_sysctl \
  "Set kernel.perf_event_paranoid = 3 or higher."
set_param "HT-LNX-KERN-008" "kernel.perf_event_paranoid|ge|3"

register_rule "HT-LNX-KERN-009" kernel medium safe \
  "Unprivileged BPF is disabled" \
  chk_sysctl fix_sysctl \
  "Set kernel.unprivileged_bpf_disabled = 1 or higher."
set_param "HT-LNX-KERN-009" "kernel.unprivileged_bpf_disabled|ge|1"

register_rule "HT-LNX-KERN-010" kernel medium safe \
  "Unused filesystem and network protocol modules are disabled" \
  chk_modules fix_modules \
  "Write /etc/modprobe.d/99-hardeningtux.conf (install /bin/true plus blacklist) and unload loaded modules."

register_rule "HT-LNX-KERN-011" kernel medium safe \
  "Core dumps are disabled for all users" \
  chk_core_limits fix_core_limits \
  "Write '* hard core 0' and '* soft core 0' to /etc/security/limits.d/99-hardeningtux.conf."

register_rule "HT-LNX-KERN-012" kernel medium safe \
  "AppArmor is enabled in the kernel" \
  chk_apparmor fix_apparmor \
  "Install and enable AppArmor if the kernel supports it."

register_rule "HT-LNX-KERN-013" kernel medium safe \
  "Protected FIFOs are enabled" \
  chk_sysctl fix_sysctl \
  "Set fs.protected_fifos = 2."
set_param "HT-LNX-KERN-013" "fs.protected_fifos|eq|2"

register_rule "HT-LNX-KERN-014" kernel medium safe \
  "Protected regular files are enabled" \
  chk_sysctl fix_sysctl \
  "Set fs.protected_regular = 2."
set_param "HT-LNX-KERN-014" "fs.protected_regular|eq|2"

register_rule "HT-LNX-KERN-015" kernel medium safe \
  "Loading a new kernel at runtime is disabled (kexec)" \
  chk_sysctl fix_sysctl \
  "Set kernel.kexec_load_disabled = 1."
set_param "HT-LNX-KERN-015" "kernel.kexec_load_disabled|eq|1"

register_rule "HT-LNX-KERN-016" kernel medium safe \
  "Minimum virtual memory map address is at least 65536" \
  chk_sysctl fix_sysctl \
  "Set vm.mmap_min_addr = 65536."
set_param "HT-LNX-KERN-016" "vm.mmap_min_addr|ge|65536"
