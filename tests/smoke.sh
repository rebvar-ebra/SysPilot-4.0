#!/usr/bin/env bash
set -euo pipefail
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
s="$base/bin/syspilot"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
while IFS= read -r -d '' f; do bash -n "$f"; done < <(find "$base" -type f \( -name '*.sh' -o -name syspilot \) -print0)
"$s" version | grep 4.1.1
"$s" help | grep backup
"$s" doctor >/dev/null
mkdir "$tmp/files"; echo abc > "$tmp/files/a.PDF"; cp "$tmp/files/a.PDF" "$tmp/files/b.pdf"
"$s" file duplicates "$tmp/files" | grep DUPLICATE
"$s" file organize --by category "$tmp/files" | grep PLAN
test -f "$tmp/files/a.PDF"
"$s" file organize --apply --by category "$tmp/files" >/dev/null
test -f "$tmp/files/Documents/a.PDF"
id=$("$s" file history "$tmp/files")
"$s" file undo "$id" --apply "$tmp/files" >/dev/null
test -f "$tmp/files/a.PDF"
"$s" file search "$tmp/files" '*.pdf' | grep a.PDF
"$s" file checksum "$tmp/files/a.PDF" >/dev/null
"$s" file compress "$tmp/files" "$tmp/archive.tar.gz"
tar -tzf "$tmp/archive.tar.gz" | grep a.PDF
"$s" system dashboard >/dev/null
"$s" disk status >/dev/null
"$s" report "$tmp/report.txt"
test -s "$tmp/report.txt"
if "$s" unknown >/dev/null 2>&1; then exit 1; fi
mkdir "$tmp/home"
HOME="$tmp/home" bash "$base/install.sh"
test -d "$tmp/home/.local/share/syspilot-v4.1"
test "$("$tmp/home/.local/bin/syspilot" version)" = 'SysPilot 4.1.1'
HOME="$tmp/home" bash "$base/uninstall.sh" --apply
test ! -e "$tmp/home/.local/bin/syspilot"

mkdir "$tmp/wrong-home"
HOME="$tmp/wrong-home" bash "$base/install.sh" >/dev/null
rm -- "$tmp/wrong-home/.local/bin/syspilot"
ln -s -- /bin/true "$tmp/wrong-home/.local/bin/syspilot"
if HOME="$tmp/wrong-home" bash "$base/uninstall.sh" --apply >/dev/null 2>&1; then
  echo 'Uninstaller accepted an unrelated launcher' >&2
  exit 1
fi
test -d "$tmp/wrong-home/.local/share/syspilot-v4.1"
echo 'Smoke tests passed'
