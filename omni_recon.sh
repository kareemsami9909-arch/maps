#!/bin/bash

# ================== COLORS ==================
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
PURPLE='\033[0;35m'
NC='\033[0m'

# ================== DEFAULTS ==================
MODE="${2:-quick}"
TARGET="$1"

# Kali DIRB default path is commonly under /usr/share/dirb/wordlists/common.txt
# Fallbacks vary by installation, so we'll auto-detect below.
WORDLIST_CANDIDATES=(
  "/usr/share/dirb/wordlists/common.txt"
  "/usr/share/wordlists/dirb/common.txt"
  "/usr/share/wordlists/Web-Content/common.txt"
)

# ================== HELPERS ==================
log_info()    { echo -e "${BLUE}[*] $1${NC}"; }
log_ok()      { echo -e "${GREEN}[+] $1${NC}"; }
log_warn()    { echo -e "${YELLOW}[!] $1${NC}"; }
log_error()   { echo -e "${RED}[!] $1${NC}"; }
log_section() { echo -e "${PURPLE}$1${NC}"; }

tool_exists() {
    command -v "$1" &>/dev/null
}

require_arg() {
    if [ -z "$TARGET" ]; then
        log_error "Usage: $0 <domain_or_url> [mode: quick/deep]"
        echo -e "${BLUE}[*] Example: $0 target.com deep${NC}"
        exit 1
    fi
}

detect_wordlist() {
    for p in "${WORDLIST_CANDIDATES[@]}"; do
        if [ -f "$p" ]; then
            WORDLIST="$p"
            return 0
        fi
    done
    WORDLIST=""
    return 1
}

safe_tool_notice() {
    local t="$1"
    if ! tool_exists "$t"; then
        log_warn "$t not found. Skipping related phase."
        return 1
    fi
    return 0
}

# ================== INIT ==================
require_arg

DOMAIN=$(echo "$TARGET" | sed -e 's|^[^/]*//||' -e 's|/.*$||')
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUT_DIR="./recon_results/${DOMAIN}_${TIMESTAMP}"
mkdir -p "$OUT_DIR"

TMP_RESP="$(mktemp)"
trap 'rm -f "$TMP_RESP"' EXIT

detect_wordlist >/dev/null 2>&1

log_section "===================================================="
log_section "   OMNI-RECON ARSENAL v4.1 | MODE: ${MODE^^}"
log_section "   Target: $DOMAIN"
log_section "   Output: $OUT_DIR"
log_section "===================================================="

# ================== PHASE 0: TOOL CHECK ==================
log_info "Phase 0: Checking tools..."
for t in proxychains4 subfinder amass assetfinder dig whois host nmap nc whatweb wafw00f nikto ffuf curl grep awk sed sort; do
    if tool_exists "$t"; then
        log_ok "$t found"
    else
        log_warn "$t missing"
    fi
done

if [ -n "$WORDLIST" ]; then
    log_ok "Wordlist detected: $WORDLIST"
else
    log_warn "No default wordlist detected; ffuf phase may be skipped."
fi

# ================== PHASE 1: SUBDOMAIN ENUM ==================
log_info "Phase 1: Advanced Subdomain Enumeration..."
touch "$OUT_DIR/all_subs_raw.txt"

if tool_exists subfinder; then
    proxychains4 subfinder -d "$DOMAIN" -silent >> "$OUT_DIR/all_subs_raw.txt" 2>/dev/null
fi

if tool_exists amass; then
    proxychains4 amass enum -passive -d "$DOMAIN" >> "$OUT_DIR/all_subs_raw.txt" 2>/dev/null
fi

if tool_exists assetfinder; then
    assetfinder --subs-only "$DOMAIN" >> "$OUT_DIR/all_subs_raw.txt" 2>/dev/null
fi

if [ ! -s "$OUT_DIR/all_subs_raw.txt" ]; then
    echo "$DOMAIN" > "$OUT_DIR/all_subs_raw.txt"
fi

sort -u "$OUT_DIR/all_subs_raw.txt" > "$OUT_DIR/subdomains_final.txt"
log_ok "Total Unique Subdomains Found: $(wc -l < "$OUT_DIR/subdomains_final.txt")"

# ================== PHASE 2: DNS & NETWORK INTEL ==================
log_info "Phase 2: DNS & Network Intelligence..."
{
    echo "--- HOST ---"
    if tool_exists host; then
        host "$DOMAIN" 2>/dev/null
    else
        echo "host not available"
    fi

    echo
    echo "--- DIG Records (A, NS, MX, TXT) ---"
    if tool_exists dig; then
        for type in A NS MX TXT; do
            echo "[${type}]"
            dig +short "$type" "$DOMAIN" 2>/dev/null
            echo
        done
    else
        echo "dig not available"
    fi

    echo "--- WHOIS Data ---"
    if tool_exists whois; then
        whois "$DOMAIN" 2>/dev/null | grep -iE "Organization|Country|City|Admin|Registrar|Name Server"
    else
        echo "whois not available"
    fi
} | tee "$OUT_DIR/dns_network_intel.txt"

TARGET_IP=""
if tool_exists host; then
    TARGET_IP=$(host "$DOMAIN" 2>/dev/null | awk '/has address/ {print $4; exit}')
fi

if [ -n "$TARGET_IP" ]; then
    log_ok "Target IP: $TARGET_IP"
    if tool_exists dig; then
        log_info "Running Reverse DNS..."
        {
            echo
            echo "--- Reverse DNS ---"
            dig -x "$TARGET_IP" +short 2>/dev/null
        } >> "$OUT_DIR/dns_network_intel.txt"
    fi
fi

# ================== PHASE 3: PORT & SERVICE DISCOVERY ==================
log_info "Phase 3: Service Discovery..."
if [ "$MODE" = "deep" ]; then
    if tool_exists nmap; then
        log_warn "Launching Nmap scan (top 1000 ports)..."
        proxychains4 nmap -sS -Pn -T4 --top-ports 1000 "$DOMAIN" -oN "$OUT_DIR/nmap_deep.txt" 2>/dev/null
    else
        log_warn "nmap not found; falling back to quick nc probe."
        for port in 80 443 2083 2096 8080 8443; do
            if proxychains4 timeout 2 nc -zv "$DOMAIN" "$port" 2>&1 | grep -qiE "succeeded|open"; then
                echo "Port $port is OPEN"
            else
                echo "Port $port is Closed/Filtered"
            fi
        done | tee -a "$OUT_DIR/ports_quick.txt"
    fi
else
    log_info "Running Quick Port Probe (nc)..."
    for port in 80 443 2083 2096 8080 8443; do
        if proxychains4 timeout 2 nc -zv "$DOMAIN" "$port" 2>&1 | grep -qiE "succeeded|open"; then
            echo "Port $port is OPEN"
        else
            echo "Port $port is Closed/Filtered"
        fi
    done | tee -a "$OUT_DIR/ports_quick.txt"
fi

# ================== PHASE 4: WEB TECH & WAF ==================
log_info "Phase 4: Fingerprinting & WAF Detection..."

if tool_exists whatweb; then
    proxychains4 whatweb "https://$DOMAIN" --color=never > "$OUT_DIR/whatweb_report.txt" 2>/dev/null
    grep -iE "CMS|Server|IP|Framework|Country|Title|Powered" "$OUT_DIR/whatweb_report.txt" \
        > "$OUT_DIR/tech_summary.txt" 2>/dev/null || true
fi

if tool_exists wafw00f; then
    proxychains4 wafw00f "https://$DOMAIN" > "$OUT_DIR/waf_detection.txt" 2>/dev/null
fi

if tool_exists curl; then
    proxychains4 curl -k -s -I "https://$DOMAIN" > "$OUT_DIR/headers.txt" 2>/dev/null
fi

# ================== PHASE 5: WEB CONTENT AUDIT ==================
log_info "Phase 5: Web Content Audit..."

if tool_exists nikto; then
    log_info "Running Nikto basic scan..."
    proxychains4 nikto -h "https://$DOMAIN" -Tuning 123bde -o "$OUT_DIR/nikto_report.txt" -Format txt 2>/dev/null
else
    log_warn "nikto not found; skipping."
fi

if [ "$MODE" = "deep" ] && [ -n "$WORDLIST" ]; then
    if tool_exists ffuf; then
        log_info "Fuzzing paths with ffuf..."
        proxychains4 ffuf -u "https://$DOMAIN/FUZZ" -w "$WORDLIST" -mc 200,301,302,403 -s \
            -o "$OUT_DIR/ffuf_paths.json" 2>/dev/null
    else
        log_warn "ffuf not found; skipping path fuzzing."
    fi
fi

# ================== PHASE 6: SENSITIVE FILE CHECK ==================
log_info "Phase 6: Final check for sensitive files..."
SENSITIVE=(".env" ".bashrc" ".git/config" "robots.txt")

for file in "${SENSITIVE[@]}"; do
    res=$(proxychains4 curl -k -s -L -o "$TMP_RESP" -w "%{http_code},%{size_download}" "https://$DOMAIN/$file" 2>/dev/null)
    code="${res%%,*}"
    size="${res##*,}"

    if [ "$code" = "200" ] && [ "${size:-0}" -gt 50 ]; then
        if grep -qiE "Request Rejected|Support ID|Access Denied|Forbidden|Not Found" "$TMP_RESP"; then
            echo -e "  ${YELLOW}[?] /$file returned non-useful body or WAF block${NC}"
        else
            echo -e "  ${RED}[!] Potential Real Leak: /$file (size: $size)${NC}"
            cp "$TMP_RESP" "$OUT_DIR/leak_$(echo "$file" | tr '/.' '__').txt"
        fi
    else
        echo "  [-] /$file -> HTTP $code (size: $size)"
    fi
done

# ================== PHASE 7: LINK HARVESTING ==================
log_info "Phase 7: Harvesting links..."
if tool_exists curl; then
    proxychains4 curl -k -s "https://$DOMAIN" 2>/dev/null \
        | grep -oiE 'href="([^"#]+)"' \
        | cut -d'"' -f2 \
        | sort -u > "$OUT_DIR/scraped_links.txt"

    log_ok "Extracted $(wc -l < "$OUT_DIR/scraped_links.txt") unique links."
else
    log_warn "curl not found; skipping link harvesting."
fi

log_section "----------------------------------------------------"
log_ok "Arsenal Recon Complete. Report: $OUT_DIR"
