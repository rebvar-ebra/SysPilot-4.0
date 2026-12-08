_pending_cyber_cmd(){
 local module=$1 cmd=${2:-}
 fail "Unknown $module command: $cmd"
}

_require_hostname(){ valid_hostname "${1:-}" || { fail 'Specify a valid DNS hostname'; return 2; }; }
_require_ip(){ valid_ip "${1:-}" || { fail 'Specify a valid IP address'; return 2; }; }
_require_url(){ valid_url "${1:-}" || { fail 'Specify an http:// or https:// URL'; return 2; }; }

_tls_cert(){
 local host=$1
 need openssl && need timeout || return
 timeout 15 openssl s_client -connect "$host:443" -servername "$host" </dev/null 2>/dev/null |
  openssl x509 -noout -subject -issuer -dates -fingerprint -sha256
}

recon_cmd(){
 local cmd=${1:-}; shift || :
 case "$cmd" in
  dns)
   [[ $# == 1 ]] && _require_hostname "$1" || return 2
   run getent ahosts "$1"
   ;;
  reverse)
   [[ $# == 1 ]] && _require_ip "$1" || return 2
   run getent hosts "$1"
   ;;
  cert)
   [[ $# == 1 ]] && _require_hostname "$1" || return 2
   _tls_cert "$1"
   ;;
  *) _pending_cyber_cmd recon "$cmd";;
 esac
}

_web_headers(){
 local url=$1
 need curl || return
 curl --head --silent --show-error --max-time 15 -- "$url" | tr -d '\r'
}

_web_header_audit(){
 local url=$1 headers header
 headers=$(_web_headers "$url") || return
 for header in Strict-Transport-Security Content-Security-Policy X-Content-Type-Options Referrer-Policy Permissions-Policy; do
  if grep -qi "^$header:" <<< "$headers"; then
   printf 'PRESENT %s\n' "$header"
  else
   printf 'MISSING %s\n' "$header"
  fi
 done
}

_web_cors(){
 local headers
 headers=$(_web_headers "$1") || return
 grep -i '^Access-Control-' <<< "$headers" || printf 'No CORS response headers found.\n'
}

_web_cookies(){
 local headers line attrs found=0
 headers=$(_web_headers "$1") || return
 while IFS= read -r line; do
  [[ ${line,,} == set-cookie:* ]] || continue
  found=1
  if [[ $line == *';'* ]]; then
   attrs=${line#*;}
   attrs=${attrs# }
   printf 'Set-Cookie: [REDACTED]; %s\n' "$attrs"
  else
   printf 'Set-Cookie: [REDACTED]\n'
  fi
 done <<< "$headers"
 (( found )) || printf 'No Set-Cookie response headers found.\n'
}

_web_dependencies(){
 local dir=$1 found=0 rc=0
 [[ -d $dir ]] || { fail 'Specify an existing project directory'; return 2; }
 if [[ -f $dir/package.json ]]; then
  found=1
  need npm || rc=$?
  if (( rc == 0 )); then (cd -- "$dir" && npm audit) || rc=$?; fi
 fi
 if [[ -f $dir/go.mod ]]; then
  found=1
  if need govulncheck; then (cd -- "$dir" && govulncheck ./...) || rc=$?; else rc=$?; fi
 fi
 (( found )) || { fail 'No supported package.json or go.mod found'; return 2; }
 return "$rc"
}

_url_hostname(){
 local rest authority host
 rest=${1#*://}
 authority=${rest%%[/?#]*}
 if [[ $authority == \[* ]]; then host=${authority#\[}; host=${host%%\]*}; else host=${authority%%:*}; fi
 printf '%s\n' "$host"
}

web_cmd(){
 local cmd=${1:-}; shift || :
 case "$cmd" in
  headers|cors|cookies|redirect)
   [[ $# == 1 ]] && _require_url "$1" || return 2
   case "$cmd" in
    headers) _web_header_audit "$1";;
    cors) _web_cors "$1";;
    cookies) _web_cookies "$1";;
    redirect)
     need curl || return
     curl --silent --show-error --output /dev/null --max-time 15 --write-out '%{http_code} %{redirect_url}\n' -- "$1"
     ;;
   esac
   ;;
  tls)
   [[ $# == 1 ]] && _require_hostname "$1" || return 2
   _tls_cert "$1"
   ;;
  dependencies)
   [[ $# == 1 ]] || { fail 'Specify a project directory'; return 2; }
   _web_dependencies "$1"
   ;;
  audit)
   [[ $# == 1 ]] && _require_url "$1" || return 2
   local url=$1 host rc=0
   host=$(_url_hostname "$url") || return
   section Headers; _web_header_audit "$url" || rc=1
   section CORS; _web_cors "$url" || rc=1
   section Cookies; _web_cookies "$url" || rc=1
   section Redirect; web_cmd redirect "$url" || rc=1
   section TLS; _tls_cert "$host" || rc=1
   return "$rc"
   ;;
  *) _pending_cyber_cmd web "$cmd";;
 esac
}
scan_cmd(){
 local cmd=${1:-}; shift || :
 [[ $# == 0 ]] || { fail "Usage: scan $cmd"; return 2; }
 case "$cmd" in
  localhost) network_cmd ports;;
  devices) network_cmd devices;;
  firewall)
   if command -v ufw >/dev/null; then
    ufw status verbose
   elif command -v firewall-cmd >/dev/null; then
    firewall-cmd --list-all
   elif command -v nft >/dev/null; then
    nft list ruleset
   else
    fail 'Missing optional firewall command: ufw, firewall-cmd or nft'
    return 127
   fi
   ;;
  *) _pending_cyber_cmd scan "$cmd";;
 esac
}

packet_cmd(){
 local cmd=${1:-}; shift || :
 case "$cmd" in
  stats|protocols)
   [[ $# == 1 ]] || { fail "Usage: packet $cmd FILE"; return 2; }
   local file
   file=$(realpath -e -- "$1") || { fail 'Specify an existing packet file'; return 2; }
   [[ -f $file ]] || { fail 'Specify an existing packet file'; return 2; }
   need tshark || return
   if [[ $cmd == stats ]]; then
    tshark -r "$file" -q -z io,stat,0
   else
    tshark -r "$file" -q -z io,phs
   fi
   ;;
  *) _pending_cyber_cmd packet "$cmd";;
 esac
}
_integrity_manifest(){
 local dir=$1
 (cd -- "$dir" && find . -xdev -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum --)
}

_forensic_scope(){
 FORENSIC_DIR=$(realpath -e -- "$1") || return 2
 FORENSIC_BASELINE=$(realpath -m -- "$2") || return 2
 [[ -d $FORENSIC_DIR && $FORENSIC_DIR != / && $FORENSIC_BASELINE != "$FORENSIC_DIR" && $FORENSIC_BASELINE != "$FORENSIC_DIR/"* ]] || {
  fail 'Use a non-root directory and store the baseline outside it'
  return 2
 }
}

forensic_cmd(){
 local cmd=${1:-}; shift || :
 case "$cmd" in
  hash|metadata)
   [[ $# == 1 && -f $1 && ! -L $1 ]] || { fail "Usage: forensic $cmd FILE"; return 2; }
   if [[ $cmd == hash ]]; then sha256sum -- "$1"; else stat -- "$1"; fi
   ;;
  timeline)
   [[ $# == 1 && -d $1 ]] || { fail 'Usage: forensic timeline DIRECTORY'; return 2; }
   local dir record stamp path
   dir=$(realpath -e -- "$1") || return 2
   [[ $dir != / ]] || { fail 'Refusing to inspect the root directory'; return 2; }
   while IFS= read -r -d '' record; do
    stamp=${record%% *}
    path=${record#* }
    printf '%s %q\n' "$stamp" "$path"
   done < <(cd -- "$dir" && find . -xdev -type f -printf '%T@ %p\0' | LC_ALL=C sort -zn)
   ;;
  integrity|verify)
   [[ $# == 2 ]] || { fail 'Usage: forensic integrity|verify DIRECTORY BASELINE'; return 2; }
   local baseline
   _forensic_scope "$1" "$2" || return
   dir=$FORENSIC_DIR
   baseline=$FORENSIC_BASELINE
   if [[ $cmd == integrity ]]; then
    private_output "$baseline" _integrity_manifest "$dir"
   else
    [[ -f $baseline && ! -L $baseline ]] || { fail 'Baseline missing or unsafe'; return 2; }
    (
     umask 077
     local fresh
     fresh=$(mktemp --tmpdir="$(dirname -- "$baseline")" '.syspilot-verify.XXXXXX') || exit
     trap 'rm -f -- "$fresh"' EXIT
     _integrity_manifest "$dir" > "$fresh" || exit
     diff -u -- "$baseline" "$fresh"
    )
   fi
   ;;
  *) _pending_cyber_cmd forensic "$cmd";;
 esac
}
threat_cmd(){
 local cmd=${1:-}; shift || :
 [[ $# == 0 ]] || { fail "Usage: threat $cmd"; return 2; }
 case "$cmd" in
  listeners)
   need ss || return
   ss -lntup | awk 'NR <= 101'
   ;;
  logins) security_cmd logins;;
  accounts) awk -F: '$3 == 0 {print "UID 0 account: " $1}' /etc/passwd;;
  processes) system_cmd processes;;
  audit)
   section Listeners; threat_cmd listeners || :
   section 'Recent Logins'; threat_cmd logins || :
   section 'Privileged Accounts'; threat_cmd accounts || :
   section Processes; threat_cmd processes || :
   ;;
  *) _pending_cyber_cmd threat "$cmd";;
 esac
}

_audit_local(){
 section Firewall; security_cmd firewall || :
 section 'SSH Configuration'; security_cmd ssh || :
 threat_cmd audit
}

_audit_report(){
 date -Is
 _audit_local 2>&1
}

audit_cmd(){
 local cmd=${1:-}; shift || :
 case "$cmd" in
  local)
   [[ $# == 0 ]] || { fail 'Usage: audit local'; return 2; }
   _audit_local
   ;;
  tools)
   [[ $# == 0 ]] || { fail 'Usage: audit tools'; return 2; }
   local tool
   for tool in lynis trivy clamscan govulncheck dig capinfos tshark; do
    if command -v "$tool" >/dev/null; then printf 'OK %s\n' "$tool"; else printf 'MISSING %s\n' "$tool"; fi
   done
   ;;
  malware)
   [[ $# == 1 && -e $1 ]] || { fail 'Specify an existing local path'; return 2; }
   run clamscan --recursive --infected -- "$1"
   ;;
  report)
   [[ $# == 1 ]] || { fail 'Specify one output report path'; return 2; }
   private_output "$1" _audit_report
   ;;
  *) _pending_cyber_cmd audit "$cmd";;
 esac
}
