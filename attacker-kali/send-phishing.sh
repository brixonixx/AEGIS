#!/bin/bash
# =====================================================================
# send-phishing.sh - AEGIS lab attack simulator (run on the Kali VM)
#
# LAB USE ONLY. Targets the victim VM's hMailServer inside the isolated
# host-only network. Never point this at systems you do not own.
#
#   ./send-phishing.sh tc1   Test Case 1: EICAR attachment (signature path)
#   ./send-phishing.sh tc2   Test Case 2: macro document (behavioural path)
#   ./send-phishing.sh tc3   Test Case 3: spoofed internal sender (no attachment)
#
# Requires: swaks   (sudo apt install -y swaks)
# =====================================================================
set -euo pipefail

VICTIM_SMTP="192.168.213.132"          # Windows 11 victim running hMailServer
TARGET="finance@tnt-internal.local"    # victim mailbox
WORKDIR="/tmp"

need_swaks() { command -v swaks >/dev/null || { echo "swaks not found: sudo apt install -y swaks"; exit 1; }; }

check_smtp() {
    nc -zv -w 3 "$VICTIM_SMTP" 25 || { echo "SMTP on $VICTIM_SMTP:25 is not reachable"; exit 1; }
}

make_eicar() {
    # The EICAR test string is built from two halves so that this script file
    # is not itself flagged by antivirus on the machine that stores/clones it.
    local a='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR'
    local b='-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    printf '%s%s' "$a" "$b" > "$WORKDIR/test_invoice.exe"
}

tc1() {
    make_eicar
    swaks --to "$TARGET" \
          --from external-attacker@malicious.com \
          --server "$VICTIM_SMTP" \
          --header "Subject: Invoice attached - urgent" \
          --body "Please review the attached invoice urgently." \
          --attach-type application/octet-stream \
          --attach @"$WORKDIR/test_invoice.exe"
}

tc2() {
    local doc="${DOCM:-$WORKDIR/Q3-Payroll-Adjustment.docm}"
    [ -f "$doc" ] || { echo "Macro document not found: $doc (set DOCM=/path/to/file.docm)"; exit 1; }
    swaks --to "$TARGET" \
          --from it-support@tnt-internal.co \
          --server "$VICTIM_SMTP" \
          --header "Subject: Payroll system update - please review attached" \
          --body "Open the attached document and enable content to view the update." \
          --attach-type application/vnd.ms-word.document.macroEnabled.12 \
          --attach @"$doc"
}

tc3() {
    swaks --to "$TARGET" \
          --from hr@tnt-internal.local \
          --server "$VICTIM_SMTP" \
          --header "Subject: Internal HR Notice - Action Required" \
          --body "Please review the updated payroll policy."
}

need_swaks
check_smtp
case "${1:-}" in
    tc1) tc1 ;;
    tc2) tc2 ;;
    tc3) tc3 ;;
    *) echo "usage: $0 {tc1|tc2|tc3}"; exit 1 ;;
esac
