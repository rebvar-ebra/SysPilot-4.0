fail(){ printf 'Error: %s\n' "$*" >&2; return 2; }
need(){ command -v "$1" >/dev/null || { fail "Missing optional command: $1"; return 127; }; }
run(){ need "$1" && "$@"; }
section(){ printf '\n=== %s ===\n' "$*"; }
valid_hostname(){
 local value=${1:-} label
 (( ${#value} > 0 && ${#value} <= 253 )) || return 1
 [[ $value != -* && $value != *..* && $value != .* && $value != *. ]] || return 1
 local IFS=.
 read -ra labels <<< "$value"
 for label in "${labels[@]}"; do
  (( ${#label} <= 63 )) || return 1
  [[ $label =~ ^[[:alnum:]]$|^[[:alnum:]][[:alnum:]-]{0,61}[[:alnum:]]$ ]] || return 1
 done
}
valid_ip(){
 local value=${1:-} part n colons
 if [[ $value == *.* ]]; then
  local IFS=.
  read -ra parts <<< "$value"
  (( ${#parts[@]} == 4 )) || return 1
  for part in "${parts[@]}"; do
   [[ $part =~ ^[0-9]{1,3}$ ]] || return 1
   n=$((10#$part))
   (( n <= 255 )) || return 1
  done
  return 0
 fi
 [[ $value == *:* && $value =~ ^[0-9A-Fa-f:]+$ && $value != *:::* ]] || return 1
 colons=${value//[^:]/}
 (( ${#colons} >= 2 && ${#colons} <= 7 ))
}
valid_url(){
 local value=${1:-} rest authority host port
 [[ $value =~ ^https?://[^[:space:]]+$ ]] || return 1
 rest=${value#*://}
 authority=${rest%%[/?#]*}
 [[ -n $authority && $authority != *@* ]] || return 1
 if [[ $authority == \[* ]]; then
  [[ $authority =~ ^\[([^]]+)\](:([0-9]{1,5}))?$ ]] || return 1
  host=${BASH_REMATCH[1]}; port=${BASH_REMATCH[3]:-}
  valid_ip "$host" || return 1
 else
  [[ $authority != *:*:* ]] || return 1
  if [[ $authority == *:* ]]; then host=${authority%:*}; port=${authority##*:}; else host=$authority; port=; fi
  valid_hostname "$host" || valid_ip "$host" || return 1
 fi
 if [[ -n $port ]]; then (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1; fi
}
private_output(){
 local output=${1:-}
 shift || :
 [[ -n $output && $# -gt 0 ]] || { fail 'Specify output and command'; return 2; }
 [[ ! -e $output && ! -L $output ]] || { fail 'Output already exists'; return 2; }
 local dir base tmp rc
 dir=$(dirname -- "$output") || return
 base=$(basename -- "$output") || return
 [[ -d $dir && ! -L $dir ]] || { fail 'Output directory is unsafe or missing'; return 2; }
 (
  umask 077
  tmp=$(mktemp --tmpdir="$dir" ".$base.tmp.XXXXXX") || exit
  trap 'rm -f -- "$tmp"' EXIT
  if "$@" > "$tmp"; then
   chmod 600 -- "$tmp" || exit
   mv -nT -- "$tmp" "$output" || exit
   [[ ! -e $tmp ]] || { fail 'Output already exists'; exit 2; }
   trap - EXIT
  else
   rc=$?
   exit "$rc"
  fi
 )
}
doctor(){
 local c
 for c in ip ss ping curl openssl resolvectl nmcli docker rsync smartctl sensors inotifywait speedtest-cli ufw firewall-cmd nft journalctl git node go python3 dig capinfos tshark clamscan govulncheck lynis trivy; do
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
