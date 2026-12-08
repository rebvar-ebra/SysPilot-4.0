docker_cmd(){
 local cmd=${1:-status}; shift || :
 need docker || return
 case "$cmd" in
 status) docker ps -a;;
 stats) docker stats --no-stream;;
 logs) [[ ${1:-} && $1 != -* ]] || { fail 'Specify container'; return 2; }; docker logs --tail 100 -- "$1";;
 health) docker ps -a --format 'table {{.Names}}\t{{.Status}}';;
 networks) docker network ls;;
 volumes) docker volume ls;;
 cleanup) docker system df; echo 'Read-only preview: no resources are deleted.';;
 *) fail "Unknown Docker command: $cmd";;
 esac
}
