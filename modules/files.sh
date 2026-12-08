file_cmd(){
 local cmd=${1:-organize}; shift || :
 case "$cmd" in
 organize) bash "$BASE/lib/organize.sh" "$@";;
 duplicates|stats|list|history) bash "$BASE/lib/organize.sh" "--$cmd" "$@";;
 undo) bash "$BASE/lib/organize.sh" --undo "$@";;
 search) [[ $# == 2 ]] || { fail 'Usage: file search DIRECTORY PATTERN'; return 2; }; (cd -- "$1" && find . -type f -iname "$2" -print);;
 largest) (cd -- "${1:-.}" && find . -type f -printf '%s\t%p\0' | sort -znr | awk 'BEGIN {RS="\0"} NR<=20 {print}');;
 empty) (cd -- "${1:-.}" && find . -empty -print);;
 permissions) (cd -- "${1:-.}" && find . -type f -perm -0002 -print);;
 checksum) [[ $# == 1 ]] || { fail 'Specify a file'; return 2; }; sha256sum -- "$1";;
 watch) (cd -- "${1:-.}" && run inotifywait -m -e create,delete,move,close_write .);;
 report) bash "$BASE/lib/organize.sh" --stats "$@";;
 compress) [[ $# == 2 ]] || { fail 'Usage: file compress SOURCE OUTPUT.tar.gz'; return 2; }; local src out; src=$(realpath -e -- "$1") || return; out=$(realpath -m -- "$2") || return; [[ $out != "$src" && $out != "$src/"* && ! -e $out && ! -L $out ]] || { fail 'Unsafe or existing output'; return 2; }; (umask 077; set -o noclobber; tar -czf - -C "$(dirname -- "$src")" -- "$(basename -- "$src")" > "$out");;
 *) fail "Unknown file command: $cmd";;
 esac
}
