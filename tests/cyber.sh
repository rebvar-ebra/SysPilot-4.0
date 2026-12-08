#!/usr/bin/env bash
set -euo pipefail

base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
s="$base/bin/syspilot"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
fakebin="$tmp/fakebin"
mkdir "$fakebin"
export FAKE_LOG="$tmp/fake.log"
: > "$FAKE_LOG"

make_fake() {
  local name=$1 body=$2
  printf '#!/usr/bin/env bash\nset -u\n%s\n' "$body" > "$fakebin/$name"
  chmod +x "$fakebin/$name"
}

expect_fail() {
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

[[ $($s version) == 'SysPilot 4.1.0' ]]
help=$($s help)
for module in recon web scan packet forensic threat audit; do
  grep -Eq "^  $module[[:space:]]" <<<"$help"
done

if command -v script >/dev/null; then
  printf '0\n' | script -qec "$s" /dev/null | grep 'SysPilot 4.1'
fi

# Source public helpers without running the CLI dispatcher.
source "$base/lib/common.sh"
valid_hostname example.com
valid_hostname sub-domain.example
expect_fail 1 valid_hostname '-option.example'
expect_fail 1 valid_hostname 'bad host.example'
expect_fail 1 valid_hostname '.example.com'

valid_ip 192.0.2.1
valid_ip 2001:db8::1
expect_fail 1 valid_ip 256.1.2.3
expect_fail 1 valid_ip '-1.2.3.4'

valid_url 'https://example.com/a?b=c'
valid_url 'http://127.0.0.1:8080/'
expect_fail 1 valid_url 'ftp://example.com/'
expect_fail 1 valid_url 'https://user:secret@example.com/'
expect_fail 1 valid_url 'https://bad host/'

private_output "$tmp/private.txt" printf '%s\n' secret
[[ $(cat "$tmp/private.txt") == secret ]]
[[ $(stat -c '%a' "$tmp/private.txt") == 600 ]]
expect_fail 2 private_output "$tmp/private.txt" printf '%s\n' replacement
[[ $(cat "$tmp/private.txt") == secret ]]

expect_fail 2 "$s" recon unknown
grep -q 'Unknown recon command' "$tmp/stderr"

make_fake getent 'printf "getent:%s\n" "$*"; printf "getent:%s\n" "$*" >> "$FAKE_LOG"'
make_fake openssl 'printf "openssl:%s\n" "$*" >> "$FAKE_LOG"; if [[ ${1:-} == x509 ]]; then cat >/dev/null; echo CERTINFO; else echo CERTDATA; fi'
make_fake curl 'printf "curl:%s\n" "$*" >> "$FAKE_LOG"; if [[ " $* " == *" --write-out "* ]]; then echo "302 https://www.example.com/next"; else cat "$CURL_FIXTURE"; fi'
make_fake npm 'printf "npm:%s:%s\n" "$PWD" "$*" >> "$FAKE_LOG"; echo NPM-AUDIT; exit "${NPM_STATUS:-0}"'
make_fake govulncheck 'printf "govulncheck:%s:%s\n" "$PWD" "$*" >> "$FAKE_LOG"; echo GO-VULN; exit "${GOVULN_STATUS:-0}"'
export PATH="$fakebin:$PATH"

[[ $($s recon dns example.com) == 'getent:ahosts example.com' ]]
[[ $($s recon reverse 192.0.2.1) == 'getent:hosts 192.0.2.1' ]]
: > "$FAKE_LOG"
expect_fail 2 "$s" recon dns '-option.example'
[[ ! -s $FAKE_LOG ]]

[[ $($s recon cert example.com) == CERTINFO ]]
grep -q 'openssl:s_client -connect example.com:443 -servername example.com' "$FAKE_LOG"

export CURL_FIXTURE="$tmp/headers.txt"
printf '%s\r\n' \
  'HTTP/2 200' \
  "content-security-policy: default-src 'self'" \
  'ACCESS-CONTROL-ALLOW-ORIGIN: *' \
  'Set-Cookie: session=topsecret; Secure; HttpOnly; SameSite=Lax' \
  'Location: https://www.example.com/next' \
  > "$CURL_FIXTURE"

out=$($s web headers https://example.com/)
grep -q 'PRESENT Content-Security-Policy' <<< "$out"
grep -q 'MISSING Strict-Transport-Security' <<< "$out"
! grep -q topsecret <<< "$out"

out=$($s web cors https://example.com/)
grep -qi '^Access-Control-Allow-Origin: \*$' <<< "$out"

out=$($s web cookies https://example.com/)
grep -q '^Set-Cookie: \[REDACTED\]; Secure; HttpOnly; SameSite=Lax$' <<< "$out"
! grep -q topsecret <<< "$out"

[[ $($s web redirect https://example.com/) == '302 https://www.example.com/next' ]]
[[ $($s web tls example.com) == CERTINFO ]]
: > "$FAKE_LOG"
expect_fail 2 "$s" web headers 'ftp://example.com/'
[[ ! -s $FAKE_LOG ]]

mkdir "$tmp/node-project" "$tmp/go-project"
: > "$tmp/node-project/package.json"
: > "$tmp/go-project/go.mod"
[[ $($s web dependencies "$tmp/node-project") == NPM-AUDIT ]]
grep -q "npm:$tmp/node-project:audit" "$FAKE_LOG"
[[ $($s web dependencies "$tmp/go-project") == GO-VULN ]]
grep -q "govulncheck:$tmp/go-project:./..." "$FAKE_LOG"
export NPM_STATUS=7
expect_fail 7 "$s" web dependencies "$tmp/node-project"
unset NPM_STATUS

out=$($s web audit https://example.com/)
for heading in Headers CORS Cookies Redirect TLS; do grep -q "=== $heading ===" <<< "$out"; done
! grep -q topsecret <<< "$out"

make_fake ss 'printf "ss:%s\n" "$*" >> "$FAKE_LOG"; echo SS-LISTEN'
make_fake ip 'printf "ip:%s\n" "$*" >> "$FAKE_LOG"; echo IP-NEIGH'
make_fake ufw 'printf "ufw:%s\n" "$*" >> "$FAKE_LOG"; echo UFW-STATUS'
make_fake firewall-cmd 'printf "firewall-cmd:%s\n" "$*" >> "$FAKE_LOG"; echo FIREWALLD-STATUS'
make_fake nft 'printf "nft:%s\n" "$*" >> "$FAKE_LOG"; echo NFT-RULESET'
make_fake tshark 'printf "tshark:%s\n" "$*" >> "$FAKE_LOG"; echo TSHARK-STATS'

[[ $($s scan localhost) == SS-LISTEN ]]
grep -q '^ss:-lntu$' "$FAKE_LOG"
[[ $($s scan devices) == IP-NEIGH ]]
grep -q '^ip:neigh$' "$FAKE_LOG"
[[ $($s scan firewall) == UFW-STATUS ]]
grep -q '^ufw:status verbose$' "$FAKE_LOG"
rm -- "$fakebin/ufw"
export PATH="$fakebin:/usr/bin:/bin"
[[ $($s scan firewall) == FIREWALLD-STATUS ]]
grep -q '^firewall-cmd:--list-all$' "$FAKE_LOG"
rm -- "$fakebin/firewall-cmd"
[[ $($s scan firewall) == NFT-RULESET ]]
grep -q '^nft:list ruleset$' "$FAKE_LOG"

: > "$tmp/-capture.pcap"
out=$($s packet stats "$tmp/-capture.pcap")
[[ $out == TSHARK-STATS ]]
grep -q "^tshark:-r $tmp/-capture.pcap -q -z io,stat,0$" "$FAKE_LOG"
out=$($s packet protocols "$tmp/-capture.pcap")
[[ $out == TSHARK-STATS ]]
grep -q "^tshark:-r $tmp/-capture.pcap -q -z io,phs$" "$FAKE_LOG"
expect_fail 2 "$s" packet stats "$tmp/missing.pcap"
expect_fail 2 "$s" packet stats "$tmp"

echo 'Cyber tests passed'
