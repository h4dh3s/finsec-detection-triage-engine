#!/usr/bin/env bash
# collect_dmz_linux.sh - Correlates WAF attacker IP against local web access logs & active sockets
ATTACKER_IP="${1:?Usage: $0 <attacker_ip> [access_log_path]}"
LOG_PATH="${2:-/var/log/nginx/access.log}"

# 1. Count hits and extract HTTP status codes for the attacker IP
HTTP_SUMMARY=$(awk -v ip="$ATTACKER_IP" '$1 == ip {print $9}' "$LOG_PATH" 2>/dev/null | sort | uniq -c | awk '{printf "{\"status\": \"%s\", \"count\": %d}\n", $2, $1}' | jq -s .)

# 2. Check if web server user (www-data/nginx) has established outbound TCP connections (SSRF / Reverse Shell indicator)
WEB_OUTBOUND=$(ss -tupn state established 2>/dev/null | grep -E "nginx|apache|www-data|java|node" | awk '{print $5, $7}' | jq -R . | jq -s .)

cat <<EOF
{
  "hostname": "$(hostname)",
  "investigated_ip": "$ATTACKER_IP",
  "backend_http_responses": ${HTTP_SUMMARY:-[]},
  "webserver_established_egress": ${WEB_OUTBOUND:-[]}
}
EOF
