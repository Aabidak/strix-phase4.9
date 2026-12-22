---
name: linux_and_host_hardening_cis
description: CIS Benchmark Linux server and workstation hardening audit covering SSH, PAM, systemd sandboxing, nftables/UFW, auditd, sysctl kernel hardening, and file permissions
---

# Linux & Host Hardening Audit (CIS Benchmarks)

Review Linux servers, containers, and developer workstations against CIS hardening baselines to reduce local attack surface and post-compromise blast radius.

## 1. Access, SSH & Privilege Controls
- **SSH Hardening (`/etc/ssh/sshd_config`)**: Disable root login (`PermitRootLogin no`), disable password auth (`PasswordAuthentication no`), enforce key-based/MFA auth, restrict `AllowUsers`/`AllowGroups`, and disable unused forwarding (`AllowTcpForwarding no`, `X11Forwarding no`).
- **Least Privilege & PAM**: Audit `sudoers` for wildcard `NOPASSWD` entries, enforce `pam_faillock` lockout policies, verify strong password hashing (`yescrypt`/`SHA-512`), and remove unnecessary SUID/SGID binaries (`CWE-250` / `CWE-732`).

## 2. Network, Kernel & Service Sandboxing
- **Firewall & Listening Services**: Audit listening ports (`ss -tulpn`), bind internal services strictly to `127.0.0.1` or private interfaces, and enforce default-deny host firewall rules (`nftables`/`ufw`).
- **Kernel `sysctl` Controls**: Verify ASLR (`kernel.randomize_va_space=2`), `kernel.dmesg_restrict=1`, `kernel.kptr_restrict=2`, `fs.protected_hardlinks=1`, `fs.protected_symlinks=1`, reverse-path filtering, and disabled ICMP redirects.
- **Systemd & Filesystem**: Apply systemd hardening directives (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `CapabilityBoundingSet=`), enforce `0600`/`0700` permissions on secrets/keys, and enable `auditd` + automatic security updates.
