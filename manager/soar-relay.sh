#!/bin/bash
# =====================================================================
# soar-relay.sh - manager-side SOAR dispatcher
# Translates a Wazuh alert into a declarative containment order that
# the endpoint watcher polls for and enforces.
#   rule 100060 -> KILL_PROCESS (graduated response, carries the PID)
#   rule 100050 / 100070 -> ISOLATE (full network containment)
# =====================================================================
LOG="/var/ossec/logs/ar-relay.log"
ORDERS="/var/soar/orders/current.json"
ATTACKER_DEFAULT="192.168.213.130"

read -r INPUT
parse() { printf '%s' "$INPUT" | python3 -c "$1" 2>/dev/null; }

COMMAND=$(parse 'import sys,json;print(json.load(sys.stdin).get("command",""))')
RULEID=$(parse 'import sys,json;a=json.load(sys.stdin);print(((a.get("parameters",{}).get("alert",{}) or {}).get("rule",{}) or {}).get("id",""))')
SRCIP=$(parse 'import sys,json;a=json.load(sys.stdin);print(((a.get("parameters",{}).get("alert",{}) or {}).get("data",{}) or {}).get("srcip",""))')
PROCID=$(parse 'import sys,json;a=json.load(sys.stdin);print(((a.get("parameters",{}).get("alert",{}) or {}).get("data",{}) or {}).get("process_id",""))')

[ -z "$SRCIP" ] && SRCIP="$ATTACKER_DEFAULT"

TS=$(date '+%F %T')

if [ "$COMMAND" = "add" ]; then
    ORDER_ID=$(date +%s%N)

    if [ "$RULEID" = "100060" ]; then
        ACTION="KILL_PROCESS"
    else
        ACTION="ISOLATE"
    fi

    printf '{"order_id":"%s","action":"%s","srcip":"%s","process_id":"%s","rule":"%s","timeout":300,"ts":"%s"}\n' \
        "$ORDER_ID" "$ACTION" "$SRCIP" "$PROCID" "$RULEID" "$TS" > "$ORDERS"
    chmod 644 "$ORDERS"

    echo "$TS ORDER issued id=$ORDER_ID action=$ACTION rule=$RULEID srcip=$SRCIP pid=$PROCID" >> "$LOG"
else
    echo "$TS command=$COMMAND rule=$RULEID (no action)" >> "$LOG"
fi
