# SysPilot 4.0.0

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
```

## Safety and limitations
- Organizer scans top-level regular files, ignores symlinks, and previews by default. Undo uses per-directory history and skips changed or occupied files. Do not use it in directories being modified concurrently by untrusted processes.
- Backup uses rsync, previews by default, never deletes and skips existing destination files. Verify reports differences with checksums; it does not automatically resolve them. Restore takes backup as source and destination as target. Existing directory metadata may be updated by rsync archive mode.
- Docker cleanup is an inspection only. Network devices displays the local neighbor cache, not an active network sweep. IP shows local addresses only. Dashboard is a snapshot.
- Explicit network ping, DNS, SSL and speed commands can contact external services. Only use diagnostics on systems you are authorized to inspect.
- Security audit is informational, not a vulnerability scanner. Some commands require privileges or a running systemd/Docker daemon; the toolkit never calls sudo.
- Diagnostic reports can contain local host and network information; review before sharing.
- Optional commands: iproute2, iputils-ping, openssl, NetworkManager, Docker, rsync, smartmontools, lm-sensors, inotify-tools, speedtest-cli, ufw. Use doctor to check availability.
- No automated updates, destructive cleanup, or remote backup transport are implemented in v4.0.

See `syspilot help` for the full command list and `syspilot file organize --help` for organizer filters.
