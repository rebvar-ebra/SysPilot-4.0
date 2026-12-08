#!/usr/bin/env bash
# Organize Pro 3.0 — Bash 4+, GNU/Linux
set -uo pipefail
shopt -s nullglob
umask 077
usage() {
cat <<'HELP'
Organize Pro 3.0
Usage: organize-pro.sh [OPTIONS] [DIRECTORY]
  --apply             Execute changes (default: preview)
  --dry-run           Preview changes
  --by MODE           extension (default), category, date, size
  --only EXT,...      Include extensions, e.g. pdf,jpg
  --exclude EXT,...   Exclude extensions
  --min-size MB       Minimum size (MiB, integer)
  --max-size MB       Maximum size (MiB, integer)
  --older-than DAYS   Filter by modification age
  --hidden            Include hidden files
  --collision MODE    skip (default) or rename
  --list              List matching files without organizing
  --stats             Show matching file counts and bytes by extension
  --duplicates        Report identical files using SHA-256 (never delete)
  --history           Show available undo sessions
  --undo SESSION      Restore files from a session (preview by default)
  --version           Print version
  -h, --help          Show help
Examples:
  organize-pro.sh --by category ~/Downloads
  organize-pro.sh --apply --only pdf,jpg ~/Downloads
  organize-pro.sh --undo SESSION --apply ~/Downloads
Only top-level regular files are scanned. Symlinks are ignored.
HELP
}
die(){ printf 'Error: %s\n' "$*" >&2; exit 2; }
apply=0 mode=extension only= exclude= min=0 max= age=0 collision=skip action=sort session= directory=. seen=0
while (( $# )); do
 case "$1" in
  -h|--help) usage; exit;;
  --version) echo 'Organize Pro 3.0'; exit;;
  --apply) apply=1;;
  --dry-run) apply=0;;
  --hidden) shopt -s dotglob;;
  --list|--stats|--duplicates|--history) action=${1#--};;
  --by|--only|--exclude|--min-size|--max-size|--older-than|--collision|--undo)
   (( $# >= 2 )) || die "Missing value for $1"
   case "$1" in
    --by) mode=$2;; --only) only=${2,,};; --exclude) exclude=${2,,};;
    --min-size) min=$2;; --max-size) max=$2;; --older-than) age=$2;;
    --collision) collision=$2;; --undo) action=undo; session=$2;;
   esac; shift;;
  --) shift; (( $# <= 1 && seen == 0 )) || die 'Expected one directory'; directory=${1:-.}; break;;
  -*) die "Unknown option $1";;
  *) (( seen == 0 )) || die 'Expected one directory'; directory=$1; seen=1;;
 esac
 shift
done
[[ $mode =~ ^(extension|category|date|size)$ ]] || die 'Invalid sorting mode'
[[ $collision =~ ^(skip|rename)$ ]] || die 'Invalid collision mode'
for n in "$min" "${max:-0}" "$age"; do [[ $n =~ ^(0|[1-9][0-9]{0,8})$ ]] || die 'Expected a nonnegative integer (up to 9 digits)'; done
script=$(realpath -- "${BASH_SOURCE[0]}") || exit 1
cd -- "$directory" || exit 1
root=$(pwd -P)
state=./.organize-history
exists(){ [[ -e $1 || -L $1 ]]; }
safe_dir(){ [[ ! -L $1 ]] && { [[ ! -e $1 ]] || [[ -d $1 ]]; }; }
safe_dir "$state" || die 'Unsafe history directory'
fingerprint(){ stat -c '%d:%i:%s:%y' -- "$1"; }
if [[ $action == history ]]; then
 for log in "$state"/*.log; do [[ -f $log && ! -L $log ]] && printf '%s\n' "${log##*/}"; done
 exit 0
fi
moved=0 skipped=0 errors=0 planned=0 total=0
if [[ $action == undo ]]; then
 [[ $session =~ ^[0-9]{8}T[0-9]{6}-[0-9]+(\.log)?$ ]] || die 'Invalid session ID'
 log="$state/${session%.log}.log"
 [[ -f $log && ! -L $log ]] || die 'Session not found'
 while IFS= read -r -d '' src && IFS= read -r -d '' dst && IFS= read -r -d '' identity; do
  # Only accept recorded top-level sources and one-level destination paths.
  [[ $src == ./* && ${src#./} != */* && $src != ./.. && $src != ./. ]] || { ((errors+=1)); continue; }
  folder=${dst%/*}
  [[ $folder == ./* && ${folder#./} != */* && $folder != ./.. && $folder != ./. ]] || { ((errors+=1)); continue; }
  if exists "$src" || ! safe_dir "$folder" || [[ ! -f $dst || -L $dst ]] || [[ $(fingerprint "$dst") != "$identity" ]]; then
   printf 'SKIP undo: %q (missing, modified or occupied)\n' "$dst"; ((skipped+=1)); continue
  fi
  if (( apply )); then
   if mv -nT -- "$dst" "$src" && ! exists "$dst"; then ((moved+=1)); printf 'RESTORED %q\n' "$src"; else ((errors+=1)); fi
  else printf 'PLAN restore %q -> %q\n' "$dst" "$src"; ((planned+=1)); fi
 done < "$log"
 printf 'Planned: %d | Restored: %d | Skipped: %d | Errors: %d\n' "$planned" "$moved" "$skipped" "$errors"
 (( errors == 0 )); exit
fi
declare -A counts=() sizes=() hashes=() reserved=()
now=$(date +%s)
log=
for file in ./*; do
 [[ -f $file && ! -L $file ]] || continue
 [[ $file -ef $script ]] && continue
 name=${file##*/}
 stem=${name#.}
 ext=no-extension
 if [[ $stem == *.* && -n ${stem##*.} ]]; then
  ext=${stem##*.}; ext=${ext,,}
  [[ $ext =~ ^[a-z0-9][a-z0-9_+-]*$ ]] || ext=other
 fi
 [[ -z $only || ,$only, == *,"$ext",* ]] || continue
 [[ -z $exclude || ,$exclude, != *,"$ext",* ]] || continue
 bytes=$(stat -c %s -- "$file") || { ((errors+=1)); continue; }
 (( bytes >= min*1048576 )) || continue
 [[ -z $max ]] || (( bytes <= max*1048576 )) || continue
 modified=$(stat -c %Y -- "$file") || { ((errors+=1)); continue; }
 (( age == 0 || now-modified >= age*86400 )) || continue
 ((total+=1))
 counts[$ext]=$(( ${counts[$ext]:-0}+1 ))
 sizes[$ext]=$(( ${sizes[$ext]:-0}+bytes ))
 case "$action" in
  list) printf '%12d bytes  %q\n' "$bytes" "$file"; continue;;
  stats) continue;;
  duplicates)
   hash=$(sha256sum < "$file") || { ((errors+=1)); continue; }
   hash=${hash%% *}
   if [[ -n ${hashes[$hash]+x} ]]; then printf 'DUPLICATE: %q = %q\n' "$file" "${hashes[$hash]}"; else hashes[$hash]=$file; fi
   continue;;
 esac
 case "$mode" in
  extension) group=$ext;;
  category)
   case "$ext" in
    jpg|jpeg|png|gif|webp|svg|heic|bmp|tiff) group=Images;;
    pdf|doc|docx|txt|odt|rtf|md|epub) group=Documents;;
    xls|xlsx|csv|ods) group=Spreadsheets;;
    ppt|pptx|odp) group=Presentations;;
    mp4|mov|mkv|avi|webm|m4v) group=Videos;;
    mp3|wav|flac|ogg|m4a|aac) group=Audio;;
    zip|gz|tar|rar|7z|bz2|xz) group=Archives;;
    sh|py|js|ts|jsx|tsx|go|rs|java|c|cpp|html|css|json|yaml|yml|sql) group=Code;;
    deb|rpm|appimage|exe|msi) group=Installers;;
    *) group=Other;;
   esac;;
  date) group=$(date -d "@$modified" +%Y-%m) || { ((errors+=1)); continue; };;
  size) if (( bytes < 1048576 )); then group=Small; elif (( bytes < 104857600 )); then group=Medium; else group=Large; fi;;
 esac
 folder="./$group"; target="$folder/$name"
 if ! safe_dir "$folder"; then printf 'ERROR unsafe folder %q\n' "$folder" >&2; ((errors+=1)); continue; fi
 if exists "$target" || [[ -n ${reserved[$target]+x} ]]; then
  if [[ $collision == skip ]]; then printf 'SKIP %q\n' "$file"; ((skipped+=1)); continue; fi
  i=1
  while exists "$target" || [[ -n ${reserved[$target]+x} ]]; do
   if [[ $ext != no-extension ]]; then target="$folder/${name%.*} ($i).${name##*.}"; else target="$folder/$name ($i)"; fi
   ((i+=1))
  done
 fi
 reserved[$target]=1
 if (( ! apply )); then printf 'PLAN %q -> %q\n' "$file" "$target"; ((planned+=1)); continue; fi
 if [[ -z $log ]]; then
  mkdir -p -- "$state" || die 'Cannot create history'
  log="$state/$(date +%Y%m%dT%H%M%S)-$$.log"
  (set -o noclobber; : > "$log") || die 'Cannot create session'
 fi
 # Record source, destination and identity before moving. NUL handles all filenames.
 identity=$(fingerprint "$file") || { ((errors+=1)); continue; }
 if ! mkdir -p -- "$folder" || ! printf '%s\0%s\0%s\0' "$file" "$target" "$identity" >> "$log"; then ((errors+=1)); continue; fi
 if mv -nT -- "$file" "$target" && ! exists "$file"; then printf 'MOVED %q -> %q\n' "$file" "$target"; ((moved+=1)); else ((errors+=1)); fi
done
if [[ $action == stats ]]; then
 printf '%-20s %10s %16s\n' Extension Files Bytes
 for ext in "${!counts[@]}"; do printf '%-20s %10d %16d\n' "$ext" "${counts[$ext]}" "${sizes[$ext]}"; done | sort
fi
printf '\nMatched: %d | Planned: %d | Moved: %d | Skipped: %d | Errors: %d\n' "$total" "$planned" "$moved" "$skipped" "$errors"
[[ -z $log ]] || printf 'Undo session: %s\n' "${log##*/}"
(( errors == 0 ))
