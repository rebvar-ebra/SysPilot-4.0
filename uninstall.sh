#!/usr/bin/env bash
set -euo pipefail
dest="$HOME/.local/share/syspilot-v4.1"
bin="$HOME/.local/bin/syspilot"
[[ -L $bin && $(readlink -- "$bin") == "$dest/bin/syspilot" && -d $dest && ! -L $dest ]] || { echo 'Installation not recognized.' >&2; exit 1; }
[[ ${1:-} == --apply ]] || { echo 'Preview: remove launcher and installed program only. Use --apply.'; exit 0; }
rm -- "$bin"
rm -r -- "$dest"
echo 'Uninstalled. File history and backups are preserved.'
