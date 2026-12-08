fail(){ printf 'Error: %s\n' "$*" >&2; return 2; }
need(){ command -v "$1" >/dev/null || { fail "Missing optional command: $1"; return 127; }; }
run(){ need "$1" && "$@"; }
section(){ printf '\n=== %s ===\n' "$*"; }
doctor(){
 local c
 for c in ip ss ping curl openssl resolvectl nmcli docker rsync smartctl sensors inotifywait speedtest-cli ufw journalctl git node go python3; do
   if command -v "$c" >/dev/null; then printf 'OK      %s\n' "$c"; else printf 'MISSING %s (optional)\n' "$c"; fi
 done
}
full_report(){
 local output=${1:-}
 if [[ -n $output ]]; then
  (umask 077; set -o noclobber; report_body > "$output") || { fail 'Report failed or file already exists'; return 1; }
 else report_body; fi
}
report_body(){
 date -Is
 system_cmd diagnose || :
 network_cmd status || :
 network_cmd route || :
 disk_cmd status || :
 docker_cmd status || :
}
