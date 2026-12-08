#!/usr/bin/env bash
set -euo pipefail

base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
s="$base/bin/syspilot"
tmp=$(mktemp -d)
trap 'chmod -R u+rwx -- "$tmp" 2>/dev/null || :; rm -rf -- "$tmp"' EXIT
fakebin="$tmp/fakebin"
mkdir "$fakebin"
export FAKE_LOG="$tmp/fake.log"
: > "$FAKE_LOG"

make_fake() {
  local name=$1 body=$2
  printf '#!/bin/bash\nset -u\n%s\n' "$body" > "$fakebin/$name"
  chmod +x "$fakebin/$name"
}

expect_status() {
  local expected=$1
  shift
  set +e
  "$@" >"$tmp/stdout" 2>"$tmp/stderr"
  local actual=$?
  set -e
  [[ $actual == "$expected" ]] || {
    printf 'Expected status %s, got %s: %q\n' "$expected" "$actual" "$*" >&2
    return 1
  }
}

assert_absent() {
  local needle=$1 file=$2
  if grep -Fq -- "$needle" "$file"; then
    printf 'Unexpected secret/value %q in %s\n' "$needle" "$file" >&2
    return 1
  fi
}

source "$base/lib/common.sh"
for value in $'example.com\nbad' '192.0.2.1.' 'a::b::c' 'f:0:1'; do
  expect_status 1 valid_hostname "$value"
  expect_status 1 valid_ip "$value"
done
for value in 'http://example.com:80+1/' 'http://example.com:/' 'http://999.1.1.1/'; do
  expect_status 1 valid_url "$value"
done

export CURL_FIXTURE="$tmp/headers"
printf '%s\r\n' \
  'HTTP/1.1 302 Found' \
  'Content-Security-Policy: default-src self' \
  'Set-Cookie: first=FIRST_SECRET; Secure, second=SECOND_SECRET; HttpOnly' \
  'Location: https://example.com/next?token=REDIRECT_SECRET#private' \
  > "$CURL_FIXTURE"
make_fake curl 'printf "curl:" >> "$FAKE_LOG"; printf " %q" "$@" >> "$FAKE_LOG"; echo >> "$FAKE_LOG"; cat "$CURL_FIXTURE"'
make_fake openssl 'printf "openssl:" >> "$FAKE_LOG"; printf " %q" "$@" >> "$FAKE_LOG"; echo >> "$FAKE_LOG"; if [[ ${1:-} == x509 ]]; then cat >/dev/null; echo CERTINFO; else echo CERTDATA; fi'
export PATH="$fakebin:$PATH"

out=$($s web cookies https://example.com/)
printf '%s\n' "$out" > "$tmp/cookies.out"
assert_absent FIRST_SECRET "$tmp/cookies.out"
assert_absent SECOND_SECRET "$tmp/cookies.out"

: > "$FAKE_LOG"
out=$($s web redirect 'https://example.com/start?request=PRIVATE_REQUEST')
printf '%s\n' "$out" > "$tmp/redirect.out"
assert_absent PRIVATE_REQUEST "$tmp/redirect.out"
assert_absent REDIRECT_SECRET "$tmp/redirect.out"
grep -q 'curl: -q .*--globoff .*--head ' "$FAKE_LOG"

: > "$FAKE_LOG"
$s web audit https://example.com:8443/ >/dev/null
grep -q 'openssl: s_client -connect example.com:8443 -servername example.com' "$FAKE_LOG"
: > "$FAKE_LOG"
$s web audit http://example.com/ >/dev/null
if grep -q '^openssl: s_client' "$FAKE_LOG"; then echo 'HTTP audit unexpectedly opened TLS' >&2; exit 1; fi
: > "$FAKE_LOG"
$s web audit 'https://[2001:db8::1]:9443/' >/dev/null
grep -Fq 'openssl: s_client -connect \[2001:db8::1\]:9443' "$FAKE_LOG"

make_fake tshark 'if [[ ${2:-} == *$'"'"'\n'"'"' ]]; then echo NEWLINE-PATH; else echo PLAIN-PATH; fi'
printf plain > "$tmp/capture"
printf newline > "$tmp/capture"$'\n'
[[ $($s packet stats "$tmp/capture"$'\n') == NEWLINE-PATH ]]

mkdir "$tmp/tree" "$tmp/tree"$'\n'
printf plain > "$tmp/tree/plain.txt"
printf newline > "$tmp/tree"$'\n/newline.txt'
$s forensic integrity "$tmp/tree"$'\n' "$tmp/tree-baseline" >/dev/null
printf changed >> "$tmp/tree"$'\n/newline.txt'
expect_status 1 "$s" forensic verify "$tmp/tree"$'\n' "$tmp/tree-baseline"

ln -s -- "$tmp/redirected-baseline" "$tmp/dangling-baseline"
expect_status 2 "$s" forensic integrity "$tmp/tree" "$tmp/dangling-baseline"
[[ ! -e $tmp/redirected-baseline ]]

mkdir "$tmp/readonly"
$s forensic integrity "$tmp/tree" "$tmp/readonly/baseline" >/dev/null
chmod 500 "$tmp/readonly"
set +e
$s forensic verify "$tmp/tree" "$tmp/readonly/baseline" >/dev/null
verify_rc=$?
set -e
chmod 700 "$tmp/readonly"
[[ $verify_rc == 0 ]]

make_fake find 'exit 12'
expect_status 12 "$s" forensic timeline "$tmp/tree"
rm -- "$fakebin/find"
make_fake ps 'exit 12'
expect_status 12 "$s" threat processes
rm -- "$fakebin/ps"

# Aggregate audits must use the same firewall selector as `scan firewall`.
aggregate=$(BASE="$base" /bin/bash -c '
  source "$BASE/lib/common.sh"
  source "$BASE/modules/cyber.sh"
  scan_cmd(){ [[ $1 == firewall ]] && echo FIREWALL-SELECTOR; }
  security_cmd(){ [[ $1 == ssh ]] && echo SSH-CHECK; }
  threat_cmd(){ :; }
  audit_cmd local
')
grep -q FIREWALL-SELECTOR <<< "$aggregate"

make_fake systemctl 'printf "systemctl:%s\n" "$*" >> "$FAKE_LOG"'
make_fake journalctl 'printf "journalctl:%s\n" "$*" >> "$FAKE_LOG"'
make_fake docker 'printf "docker:%s\n" "$*" >> "$FAKE_LOG"'
make_fake ping 'printf "ping:%s\n" "$*" >> "$FAKE_LOG"'
make_fake getent 'printf "getent:%s\n" "$*" >> "$FAKE_LOG"'
: > "$FAKE_LOG"
expect_status 2 "$s" service status 'bad/unit'
expect_status 2 "$s" docker logs 'bad/name'
expect_status 2 "$s" network ping 'bad host'
expect_status 2 "$s" network dns '-option.example'
expect_status 2 "$s" network ssl 'bad host'
[[ ! -s $FAKE_LOG ]]

echo 'Review regression tests passed'
