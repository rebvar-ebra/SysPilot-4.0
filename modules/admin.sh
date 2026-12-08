dev_cmd(){
 local cmd=${1:-versions}; shift || :
 case "$cmd" in
 ports) network_cmd ports;;
 versions) local c; for c in git node npm go python3 docker kubectl; do if command -v "$c" >/dev/null; then case "$c" in go) go version;; kubectl) kubectl version --client;; *) "$c" --version;; esac; fi; done;;
 git) git -C "${1:-.}" status --short --branch;;
 *) fail "Unknown dev command: $cmd";;
 esac
}
disk_cmd(){
 local cmd=${1:-status}; shift || :
 case "$cmd" in
 status) df -hT;;
 devices) run lsblk -o NAME,SIZE,FSTYPE,TYPE,MOUNTPOINTS;;
 largest) file_cmd largest "$@";;
 health) [[ ${1:-} == /dev/* ]] || { fail 'Specify device /dev/...'; return 2; }; run smartctl -H "$1";;
 *) fail "Unknown disk command: $cmd";;
 esac
}
security_cmd(){
 local cmd=${1:-audit}; shift || :
 case "$cmd" in
 firewall) run ufw status verbose;;
 ssh) run sshd -T | grep -E '^(permitrootlogin|passwordauthentication|pubkeyauthentication|port) ';;
 logins) run journalctl -u ssh --since '24 hours ago' --no-pager -n 100;;
 permissions) file_cmd permissions "$@";;
 updates) run apt list --upgradable;;
 audit) section Firewall; security_cmd firewall || :; section SSH; security_cmd ssh || :; section Listening; network_cmd ports || :;;
 *) fail "Unknown security command: $cmd";;
 esac
}
service_cmd(){
 local cmd=${1:-failed}; shift || :
 case "$cmd" in
 failed) run systemctl --failed --no-pager;;
 status|logs) valid_service_unit "${1:-}" || { fail 'Specify a valid systemd unit'; return 2; }; if [[ $cmd == status ]]; then run systemctl status --no-pager -- "$1"; else run journalctl -u "$1" -n 100 --no-pager; fi;;
 *) fail "Unknown service command: $cmd";;
 esac
}
