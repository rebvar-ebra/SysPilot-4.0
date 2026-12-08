# SysPilot 4.1.1 — Cybersecurity Edition

A rootless modular Bash toolkit for Ubuntu/GNU Linux. Bash 4+ and GNU coreutils are required. Optional modules use installed Linux utilities; nothing is automatically installed or elevated.

## Install
```bash
bash install.sh
export PATH="$HOME/.local/bin:$PATH"
syspilot help
syspilot doctor
```
Or run `./bin/syspilot help` without installing. Run `bash tests/smoke.sh` for basic validation. Uninstall with `bash uninstall.sh --apply` from this package.

## Examples
```bash
syspilot file organize --by category ~/Downloads
syspilot file organize --by category --apply ~/Downloads
syspilot file history ~/Downloads
syspilot file undo SESSION --apply ~/Downloads
syspilot file duplicates ~/Downloads
syspilot file largest ~/Downloads
syspilot network diagnose
syspilot network dns example.com
syspilot network ssl example.com
syspilot system dashboard
syspilot docker status
syspilot dev versions
syspilot security audit
syspilot disk devices
syspilot report diagnostics.txt
syspilot backup create ~/Documents /path/to/existing/backup
syspilot backup create ~/Documents /path/to/existing/backup --apply
syspilot backup verify ~/Documents /path/to/existing/backup
syspilot backup restore /path/to/existing/backup ~/Documents --apply
syspilot recon dns example.com
syspilot recon reverse 192.0.2.1
syspilot recon cert example.com
syspilot web audit https://example.com
syspilot web dependencies ~/my-project
syspilot scan localhost
syspilot scan firewall
syspilot packet protocols traffic.pcap
syspilot forensic integrity ~/Documents ~/documents.sha256
syspilot forensic verify ~/Documents ~/documents.sha256
syspilot threat audit
syspilot audit tools
syspilot audit malware ~/Downloads
syspilot audit report local-security.txt
```

## Cybersecurity commands

SysPilot 4.1 retains every 4.0 administration feature and adds seven defensive modules:

- `recon dns|reverse|cert` performs explicit DNS, reverse-address and certificate inspection.
- `web headers|cors|cookies|redirect|tls|dependencies|audit` performs non-invasive web configuration checks. Cookie values are always redacted.
- `scan localhost|firewall|devices` inspects only local listening sockets, firewall state and the existing neighbor cache; it does not scan remote ports.
- `packet stats|protocols` summarizes an existing capture file and never captures live traffic.
- `forensic hash|metadata|timeline|integrity|verify` inspects local files and detects changed, added or deleted regular files without following symlinks.
- `threat listeners|logins|accounts|processes|audit` provides bounded, read-only host observations.
- `audit local|tools|malware|report` combines local checks, reports optional-tool availability, invokes ClamAV on an explicit local path and writes private reports without overwrite.

All network targets and local paths must be supplied explicitly. Remote checks are intended only for systems you own or are authorized to assess. Missing headers or tool findings require human review and are not, by themselves, proof of a vulnerability or compromise.

## Safety and limitations
- Organizer scans top-level regular files, ignores symlinks, and previews by default. Undo uses per-directory history and skips changed or occupied files. Do not use it in directories being modified concurrently by untrusted processes.
- Backup uses rsync, previews by default, never deletes and skips existing destination files. Verify reports differences with checksums; it does not automatically resolve them. Restore takes backup as source and destination as target. Existing directory metadata may be updated by rsync archive mode.
- Docker cleanup is an inspection only. Network devices displays the local neighbor cache, not an active network sweep. IP shows local addresses only. Dashboard is a snapshot.
- Explicit network ping, DNS, SSL and speed commands can contact external services. Only use diagnostics on systems you are authorized to inspect.
- Security audit is informational, not a vulnerability scanner. Some commands require privileges or a running systemd/Docker daemon; the toolkit never calls sudo.
- Diagnostic reports can contain local host and network information; review before sharing.
- Optional commands: iproute2, iputils-ping, curl, openssl, NetworkManager, Docker, rsync, smartmontools, lm-sensors, inotify-tools, speedtest-cli, ufw/firewalld/nftables, tshark, ClamAV, govulncheck, Lynis and Trivy. Use `syspilot doctor` or `syspilot audit tools` to check availability.
- No exploitation, credential attacks, active remote port scanning, live packet interception, privilege escalation, automatic remediation, automated updates, destructive cleanup, or remote backup transport are implemented in v4.1.
- Dependency audits and explicit web/DNS/TLS checks may contact external services. Automated cybersecurity tests use offline fixtures; live target checks must be verified separately on an authorized Ubuntu system.
- Security and diagnostic reports can contain sensitive local metadata. Review them before sharing and protect integrity baselines separately from the directory being monitored.

## Upgrade from 4.0

Run the 4.0 uninstaller with `--apply`, then install this release. Version 4.1 installs under `~/.local/share/syspilot-v4.1`; organizer history and user-created backups are not removed.

## 4.1.1 security hardening

Version 4.1.1 tightens hostname, IPv4, IPv6, URL, port, service and container validation; disables user curl configuration and URL globbing; prevents cookie and redirect-secret disclosure; preserves explicit HTTPS ports; handles newline-containing paths; rejects symlinked integrity baselines; and propagates failures from standalone forensic and threat commands.

## Development roadmap

| Version | Focus |
| --- | --- |
| v4.0 | Linux administration |
| v4.1 | Ethical hacking and security auditing |
| v4.2 | Automated security projects and reporting |
| v4.3 | Continuous monitoring and alerts |
| v4.4 | Go-powered engine and React dashboard |
| v5.0 | AI-assisted security analysis |

See `syspilot help` for the full command list and `syspilot file organize --help` for organizer filters.
