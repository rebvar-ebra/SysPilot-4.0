fail(){ printf 'Error: %s\n' "$*" >&2; return 2; }
need(){ command -v "$1" >/dev/null || { fail "Missing optional command: $1"; return 127; }; }
run(){ need "$1" && "$@"; }
section(){ printf '\n=== %s ===\n' "$*"; }
resolve_existing_path(){
 RESOLVED_PATH=
 IFS= read -r -d '' RESOLVED_PATH < <(realpath -z -e -- "$1")
}
resolve_future_path(){
 RESOLVED_PATH=
 IFS= read -r -d '' RESOLVED_PATH < <(realpath -z -m -- "$1")
}
valid_hostname(){
 local value=${1:-} label
 (( ${#value} > 0 && ${#value} <= 253 )) || return 1
 [[ $value != *[[:space:]]* ]] || return 1
 [[ $value != -* && $value != *..* && $value != .* && $value != *. ]] || return 1
 local IFS=.
 read -ra labels <<< "$value"
 for label in "${labels[@]}"; do
  (( ${#label} <= 63 )) || return 1
  [[ $label =~ ^[[:alnum:]]$|^[[:alnum:]][[:alnum:]-]{0,61}[[:alnum:]]$ ]] || return 1
 done
}
_ipv6_side_count(){
 local side=$1 group
 IPV6_GROUP_COUNT=0
 [[ -n $side ]] || return 0
 local IFS=:
 read -ra groups <<< "$side"
 for group in "${groups[@]}"; do
  [[ $group =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
  ((IPV6_GROUP_COUNT+=1))
 done
}
valid_ip(){
 local value=${1:-} part n left right left_count right_count
 [[ -n $value && $value != *[[:space:]]* ]] || return 1
 if [[ $value == *.* ]]; then
  [[ $value =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS=.
  read -ra parts <<< "$value"
  for part in "${parts[@]}"; do
   n=$((10#$part))
   (( n <= 255 )) || return 1
  done
  return 0
 fi
 [[ $value == *:* && $value =~ ^[0-9A-Fa-f:]+$ && $value != *:::* ]] || return 1
 if [[ $value == *::* ]]; then
  left=${value%%::*}
  right=${value#*::}
  [[ $right != *::* ]] || return 1
  _ipv6_side_count "$left" || return 1; left_count=$IPV6_GROUP_COUNT
  _ipv6_side_count "$right" || return 1; right_count=$IPV6_GROUP_COUNT
  (( left_count + right_count < 8 ))
 else
  [[ $value != :* && $value != *: ]] || return 1
  _ipv6_side_count "$value" || return 1
  (( IPV6_GROUP_COUNT == 8 ))
 fi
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
  if [[ $authority == *:* ]]; then
   host=${authority%:*}; port=${authority##*:}
   [[ $port =~ ^[0-9]{1,5}$ ]] || return 1
  else host=$authority; port=; fi
  if [[ $host =~ ^[0-9.]+$ ]]; then valid_ip "$host" || return 1; else valid_hostname "$host" || return 1; fi
 fi
 if [[ -n $port ]]; then
  [[ $port =~ ^[0-9]{1,5}$ ]] || return 1
  (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
 fi
}
valid_service_unit(){
 local value=${1:-}
 [[ $value =~ ^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,255}$ && $value != *..* ]]
}
valid_container_name(){
 local value=${1:-}
 [[ $value =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]]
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
