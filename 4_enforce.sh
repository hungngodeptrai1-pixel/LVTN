#!/bin/bash
# BUOC 4: chay that, tu dong shutdown port tan cong (chi cac port trong ALLOWED_BLOCK_PORTS cua auto_block.py).
cd "$(dirname "$0")"
export TELNET_USER=${TELNET_USER:-admin} TELNET_PASS=${TELNET_PASS:-cisco} TELNET_SECRET=${TELNET_SECRET:-cisco}
AI_MODE=enforce sudo -E python3 soar_app.py
