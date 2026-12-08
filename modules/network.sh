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
 dns) if command -v resolvectl >/dev/null; then resolvectl status; else cat /etc/resolv.conf; fi; if [[ -n ${1:-} ]]; then getent ahosts "$1"; fi;;
 ping) [[ ${1:-} && $1 != -* ]] || { fail 'Specify host'; return 2; }; run ping -c 4 -W 2 -- "$1";;
 ssl) local host=${1:-}; [[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || { fail 'Specify a DNS hostname'; return 2; }; need openssl && timeout 15 openssl s_client -connect "$host:443" -servername "$host" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256;;
 speed) run speedtest-cli --simple;;
 diagnose) section Interfaces; network_cmd status || :; section Routes; network_cmd route || :; section DNS; network_cmd dns || :; section Listening; network_cmd ports || :; echo 'For external connectivity testing: syspilot network ping HOST';;
 *) fail "Unknown network command: $cmd";;
 esac
}
