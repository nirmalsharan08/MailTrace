#!/bin/bash
# Fetch Tor exit list for offline mode
# Per CLAUDE.md section 6.4, used for detecting Tor-originated traffic

TOR_CACHE_DIR="${TOR_CACHE_DIR:-$(dirname $0)/../data}"
TOR_LIST_FILE="$TOR_CACHE_DIR/tor_exit_list.txt"

mkdir -p "$TOR_CACHE_DIR"

# Fetch from TEA (Tor Exit List from Tor Project)
curl -s --connect-timeout 10 --max-time 30 "https://check.torproject.org/torbulkexitlist" > "$TOR_LIST_FILE"

if [ $? -eq 0 ] && [ -s "$TOR_LIST_FILE" ]; then
    echo "Tor exit list fetched: $(wc -l < "$TOR_LIST_FILE") entries"
else
    # Create a minimal fallback list with documentation IPs
    echo "Creating fallback Tor list..."
    cat > "$TOR_LIST_FILE" << 'EOF'
# Tor exit list fallback
198.51.100.1
198.51.100.50
EOF
    echo "Warning: Could not fetch live Tor list, using fallback"
fi