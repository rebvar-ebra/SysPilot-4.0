_pending_cyber_cmd(){
 local module=$1 cmd=${2:-}
 fail "Unknown $module command: $cmd"
}

_require_hostname(){ valid_hostname "${1:-}" || { fail 'Specify a valid DNS hostname'; return 2; }; }
_require_ip(){ valid_ip "${1:-}" || { fail 'Specify a valid IP address'; return 2; }; }
_require_url(){ valid_url "${1:-}" || { fail 'Specify an http:// or https:// URL'; return 2; }; }

_tls_cert(){
 local host=$1 port=${2:-443} target
 need openssl && need timeout || return
 if [[ $host == *:* ]]; then target="[$host]:$port"; else target="$host:$port"; fi
 if valid_hostname "$host"; then
  timeout 15 openssl s_client -connect "$target" -servername "$host" </dev/null 2>/dev/null |
   openssl x509 -noout -subject -issuer -dates -fingerprint -sha256
 else
  timeout 15 openssl s_client -connect "$target" </dev/null 2>/dev/null |
   openssl x509 -noout -subject -issuer -dates -fingerprint -sha256
 fi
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
 curl -q --globoff --head --silent --show-error --max-time 15 --connect-timeout 5 --proto '=http,https' -- "$url" | tr -d '\r'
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
 local headers line lower secure httponly samesite found=0 count=0
 headers=$(_web_headers "$1") || return
 while IFS= read -r line; do
  [[ ${line,,} == set-cookie:* ]] || continue
  found=1
  ((count+=1))
  lower=${line,,}
  secure=no; httponly=no; samesite=absent
  [[ $lower =~ \;[[:space:]]*secure([\;[:space:],]|$) ]] && secure=yes
  [[ $lower =~ \;[[:space:]]*httponly([\;[:space:],]|$) ]] && httponly=yes
  [[ $lower =~ \;[[:space:]]*samesite= ]] && samesite=present
  printf 'Cookie %d: Secure=%s HttpOnly=%s SameSite=%s\n' "$count" "$secure" "$httponly" "$samesite"
 done <<< "$headers"
 (( found )) || printf 'No Set-Cookie response headers found.\n'
}

_web_redirect(){
 local headers line value prefix
 headers=$(_web_headers "$1") || return
 while IFS= read -r line; do
  if [[ $line == HTTP/* ]]; then
   printf '%s\n' "$line"
  elif [[ ${line,,} == location:* ]]; then
   value=${line#*:}; value=${value# }
   if [[ $value == *'?'* || $value == *'#'* ]]; then
    prefix=${value%%[?#]*}
    printf 'Location: %s[redacted]\n' "$prefix"
   else
    printf 'Location: %s\n' "$value"
   fi
  fi
 done <<< "$headers"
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

_url_components(){
 local url=$1 rest authority
 URL_SCHEME=${url%%://*}
 rest=${url#*://}
 authority=${rest%%[/?#]*}
 if [[ $authority == \[* ]]; then
  URL_HOST=${authority#\[}; URL_HOST=${URL_HOST%%\]*}
  if [[ $authority == *']:'* ]]; then URL_PORT=${authority##*:}; else URL_PORT=; fi
 else
  URL_HOST=${authority%%:*}
  if [[ $authority == *:* ]]; then URL_PORT=${authority##*:}; else URL_PORT=; fi
 fi
 if [[ -z $URL_PORT ]]; then [[ $URL_SCHEME == https ]] && URL_PORT=443 || URL_PORT=80; fi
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
    redirect) _web_redirect "$1";;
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
   local url=$1 rc=0
   _url_components "$url"
   section Headers; _web_header_audit "$url" || rc=1
   section CORS; _web_cors "$url" || rc=1
   section Cookies; _web_cookies "$url" || rc=1
   section Redirect; web_cmd redirect "$url" || rc=1
   section TLS
   if [[ $URL_SCHEME == https ]]; then _tls_cert "$URL_HOST" "$URL_PORT" || rc=1; else printf 'SKIP TLS: URL uses http\n'; fi
   return "$rc"
   ;;
  *) _pending_cyber_cmd web "$cmd";;
 esac
}
_scan_firewall(){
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
}

scan_cmd(){
 local cmd=${1:-}; shift || :
 [[ $# == 0 ]] || { fail "Usage: scan $cmd"; return 2; }
 case "$cmd" in
  localhost) network_cmd ports;;
  devices) network_cmd devices;;
  firewall) _scan_firewall;;
  *) _pending_cyber_cmd scan "$cmd";;
 esac
}

packet_cmd(){
 local cmd=${1:-}; shift || :
 case "$cmd" in
  stats|protocols)
   [[ $# == 1 ]] || { fail "Usage: packet $cmd FILE"; return 2; }
   local file
   resolve_existing_path "$1" || { fail 'Specify an existing packet file'; return 2; }
   file=$RESOLVED_PATH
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
 (set -o pipefail; cd -- "$dir" && find . -xdev -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum --)
}

_forensic_scope(){
 [[ ! -L $2 ]] || { fail 'Baseline path must not be a symlink'; return 2; }
 resolve_existing_path "$1" || return 2
 FORENSIC_DIR=$RESOLVED_PATH
 resolve_future_path "$2" || return 2
 FORENSIC_BASELINE=$RESOLVED_PATH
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
   resolve_existing_path "$1" || return 2
   dir=$RESOLVED_PATH
   [[ $dir != / ]] || { fail 'Refusing to inspect the root directory'; return 2; }
   (
    set -o pipefail
    cd -- "$dir" || exit
    find . -xdev -type f -printf '%T@ %p\0' | LC_ALL=C sort -zn |
     while IFS= read -r -d '' record; do
      stamp=${record%% *}
      path=${record#* }
      printf '%s %q\n' "$stamp" "$path"
     done
   )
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
    (set -o pipefail; _integrity_manifest "$dir" | diff -u -- "$baseline" -)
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
  processes)
   need ps || return
   ps -eo pid,comm,%cpu,%mem --sort=-%cpu | awk 'NR <= 16'
   ;;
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
 section Firewall; scan_cmd firewall || :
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
