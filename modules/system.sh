system_cmd(){
 local cmd=${1:-dashboard}; shift || :
 case "$cmd" in
 cpu) run lscpu;;
 memory) free -h; swapon --show;;
 temperature) run sensors;;
 battery) local p; for p in /sys/class/power_supply/BAT*; do [[ -d $p ]] || continue; printf '%s\n' "$p"; for f in capacity status energy_full energy_full_design charge_full charge_full_design; do [[ -r $p/$f ]] && printf '%s: %s\n' "$f" "$(cat "$p/$f")"; done; done;;
 processes) ps -eo pid,comm,%cpu,%mem --sort=-%cpu | head -n 16 || :;;
 boot) run systemd-analyze time;;
 dashboard|diagnose) section Uptime; uptime; section Memory; system_cmd memory; section Processes; system_cmd processes; section Disk; df -h /; section CPU; cat /proc/loadavg;;
 report) full_report "$@";;
 *) fail "Unknown system command: $cmd";;
 esac
}
