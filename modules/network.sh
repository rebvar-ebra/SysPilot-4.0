network_cmd(){
 local cmd=${1:-status}; shift || :
 case "$cmd" in
 status) run ip -brief address;;
 ip) run ip -brief address;;
 ports) run ss -lntu;;
 connections) run ss -tun state established;;
 route) run ip route;;
 devices) run ip neigh;;
 wifi) run nmcli -f IN-USE,SSID,SIGNAL,SECURITY device wifi list --rescan no;;
 dns) if [[ -n ${1:-} ]] && ! valid_hostname "$1" && ! valid_ip "$1"; then fail 'Specify a valid DNS hostname or IP address'; return 2; fi; if command -v resolvectl >/dev/null; then resolvectl status; else cat /etc/resolv.conf; fi; if [[ -n ${1:-} ]]; then getent ahosts "$1"; fi;;
 ping) if ! valid_hostname "${1:-}" && ! valid_ip "${1:-}"; then fail 'Specify a valid DNS hostname or IP address'; return 2; fi; run ping -c 4 -W 2 -- "$1";;
 ssl) local host=${1:-}; valid_hostname "$host" || { fail 'Specify a valid DNS hostname'; return 2; }; need openssl && timeout 15 openssl s_client -connect "$host:443" -servername "$host" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256;;
 speed) run speedtest-cli --simple;;
 diagnose) section Interfaces; network_cmd status || :; section Routes; network_cmd route || :; section DNS; network_cmd dns || :; section Listening; network_cmd ports || :; echo 'For external connectivity testing: syspilot network ping HOST';;
 *) fail "Unknown network command: $cmd";;
 esac
}
