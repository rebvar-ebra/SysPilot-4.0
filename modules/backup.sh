backup_cmd(){
 local cmd=${1:-}; shift || :
 [[ $cmd =~ ^(create|verify|restore)$ ]] || { fail 'Usage: backup create|verify|restore SOURCE DEST [--apply]'; return 2; }
 [[ $# == 2 || ( $# == 3 && $3 == --apply ) ]] || { fail 'Specify source and destination directories, optionally --apply'; return 2; }
 local src dst
 src=$(realpath -e -- "$1") || return
 dst=$(realpath -e -- "$2") || return
 [[ -d $src && -d $dst && $src != "$dst" && $dst != "$src/"* && $src != "$dst/"* && $src != / && $dst != / ]] || { fail 'Use separate existing directories, neither nested nor root'; return 2; }
 local -a flags=(-a --itemize-changes --safe-links)
 if [[ $cmd == verify ]]; then flags+=(--dry-run --checksum); elif [[ ${3:-} == --apply ]]; then flags+=(--ignore-existing); else flags+=(--dry-run --ignore-existing); fi
 run rsync "${flags[@]}" -- "$src/" "$dst/"
}
