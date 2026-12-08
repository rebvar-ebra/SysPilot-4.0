_pending_cyber_cmd(){
 local module=$1 cmd=${2:-}
 fail "Unknown $module command: $cmd"
}
recon_cmd(){ _pending_cyber_cmd recon "${1:-}"; }
web_cmd(){ _pending_cyber_cmd web "${1:-}"; }
scan_cmd(){ _pending_cyber_cmd scan "${1:-}"; }
packet_cmd(){ _pending_cyber_cmd packet "${1:-}"; }
forensic_cmd(){ _pending_cyber_cmd forensic "${1:-}"; }
threat_cmd(){ _pending_cyber_cmd threat "${1:-}"; }
audit_cmd(){ _pending_cyber_cmd audit "${1:-}"; }
