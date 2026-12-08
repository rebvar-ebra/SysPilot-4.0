#!/usr/bin/env bash
set -euo pipefail

base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
s="$base/bin/syspilot"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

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

echo 'Cyber tests passed'
