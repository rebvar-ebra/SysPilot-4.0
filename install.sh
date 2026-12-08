#!/usr/bin/env bash
set -euo pipefail
src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
dest="$HOME/.local/share/syspilot-v4.1"
bin="$HOME/.local/bin/syspilot"
[[ ! -e $dest && ! -L $dest && ! -e $bin && ! -L $bin ]] || { echo 'Existing installation: uninstall or move it first.' >&2; exit 1; }
mkdir -p -- "$HOME/.local/share" "$HOME/.local/bin"
mkdir -- "$dest"
cp -R -- "$src/bin" "$src/lib" "$src/modules" "$dest/"
ln -s -- "$dest/bin/syspilot" "$bin"
echo "Installed: $bin"
echo 'Add ~/.local/bin to PATH if necessary.'
