
#!/usr/bin/env bash
#
# Linux Security Audit
# Read-only security configuration audit for Ubuntu / Debian
# Version: 1.0.0
#
# Usage:
#   sudo bash linux-security-audit.sh
#   sudo bash linux-security-audit.sh example.com
#
# This script DOES NOT modify system configuration.
#

set -uo pipefail

VERSION="1.0.0"
DATE="$(date '+%Y-%m-%d_%H-%M-%S')"
HOST="$(hostname -f 2>/dev/null || hostname)"
REPORT="linux-security-audit-${HOST}-${DATE}.txt"

PASS=0
WARN=0
FAIL=0
INFO=0

# ------------------------------------------
# Output
# ------------------------------------------

report() {
    echo "$*" | tee -a "$REPORT"
}

section() {
    report ""
    report "=================================================="
    report " $*"
    report "=================================================="
}

result() {
    local status="$1"
    shift

    case "$status" in
        PASS) ((PASS+=1)) ;;
        WARN) ((WARN+=1)) ;;
        FAIL) ((FAIL+=1)) ;;
        INFO) ((INFO+=1)) ;;
    esac

    report "[$status] $*"
}

detail() {
    report "       $*"
}

has_command() {
    command -v "$1" >/dev/null 2>&1
}

# ------------------------------------------
# Header
# ------------------------------------------

clear 2>/dev/null || true

report "=================================================="
report "          LINUX SECURITY AUDIT"
report "=================================================="
report "Version: $VERSION"
report "Date: $(date)"
report "Hostname: $HOST"
report "OS: $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Unknown}")"
report "Kernel: $(uname -r)"
report "Report: $REPORT"
report ""

if [[ $EUID -ne 0 ]]; then
    result WARN "Script is not running as root."
    detail "Some checks may be incomplete."
fi

# ------------------------------------------
# 1. SSH SECURITY
# ------------------------------------------

section "1. SSH SECURITY"

if has_command sshd; then

    SSH_CONFIG="$(sshd -T 2>/dev/null || true)"

    if [[ -z "$SSH_CONFIG" ]]; then
        result FAIL "Unable to obtain effective SSH configuration."
    else
        PASSWORD_AUTH="$(awk '$1=="passwordauthentication"{print $2; exit}' <<< "$SSH_CONFIG")"
        PUBKEY_AUTH="$(awk '$1=="pubkeyauthentication"{print $2; exit}' <<< "$SSH_CONFIG")"
        ROOT_LOGIN="$(awk '$1=="permitrootlogin"{print $2; exit}' <<< "$SSH_CONFIG")"
        EMPTY_PASSWORD="$(awk '$1=="permitemptypasswords"{print $2; exit}' <<< "$SSH_CONFIG")"
        X11_FORWARD="$(awk '$1=="x11forwarding"{print $2; exit}' <<< "$SSH_CONFIG")"

        if [[ "$PASSWORD_AUTH" == "no" ]]; then
            result PASS "SSH password authentication disabled."
        else
            result FAIL "SSH password authentication: ${PASSWORD_AUTH:-unknown}"
        fi

        if [[ "$PUBKEY_AUTH" == "yes" ]]; then
            result PASS "SSH public key authentication enabled."
        else
            result WARN "SSH public key authentication: ${PUBKEY_AUTH:-unknown}"
        fi

        case "$ROOT_LOGIN" in
            no)
                result PASS "Root SSH login completely disabled."
                ;;
            prohibit-password)
                result PASS "Root SSH login allowed only without password."
                ;;
            *)
                result WARN "Root SSH login setting: ${ROOT_LOGIN:-unknown}"
                ;;
        esac

        if [[ "$EMPTY_PASSWORD" == "no" ]]; then
            result PASS "Empty SSH passwords disabled."
        else
            result FAIL "Empty SSH passwords may be permitted."
        fi

        if [[ "$X11_FORWARD" == "yes" ]]; then
            result WARN "SSH X11 forwarding enabled."
        else
            result PASS "SSH X11 forwarding disabled."
        fi
    fi

    if has_command sshd; then
        if sshd -t 2>/dev/null; then
            result PASS "SSH configuration syntax is valid."
        else
            result FAIL "SSH configuration syntax check failed."
        fi
    fi

else
    result WARN "sshd executable not found."
fi

# ------------------------------------------
# 2. FIREWALL AND NETWORK PORTS
# ------------------------------------------

section "2. FIREWALL AND NETWORK PORTS"

if has_command ufw; then

    UFW_STATUS="$(ufw status verbose 2>/dev/null || true)"

    if grep -q "Status: active" <<< "$UFW_STATUS"; then
        result PASS "UFW firewall is active."

        if grep -qE "Default: deny \(incoming\)" <<< "$UFW_STATUS"; then
            result PASS "Default incoming policy is DENY."
        else
            result FAIL "Default incoming policy is not DENY."
        fi

        detail "UFW rules:"
        while IFS= read -r line; do
            detail "$line"
        done <<< "$UFW_STATUS"

    else
        result FAIL "UFW firewall is inactive."
    fi

else
    result WARN "UFW is not installed."
fi

section "Listening network sockets"

if has_command ss; then

    SS_OUTPUT="$(ss -tulpn 2>/dev/null || true)"

    report "$SS_OUTPUT"

    if grep -Eq '0\.0\.0\.0:|\\*:|\\[::\]:' <<< "$SS_OUTPUT"; then
        result WARN "Services listening on external interfaces detected."
        detail "Review each listener and confirm it should be publicly accessible."
    else
        result PASS "No obvious wildcard network listeners detected."
    fi

else
    result WARN "ss command not found."
fi

# ------------------------------------------
# 3. DOCKER SECURITY
# ------------------------------------------

section "3. DOCKER SECURITY"

if has_command docker && docker info >/dev/null 2>&1; then

    result PASS "Docker daemon is accessible."

    DOCKER_PORTS="$(docker ps --format '{{.Names}} | {{.Ports}}' 2>/dev/null || true)"

    report "Running containers and published ports:"
    if [[ -n "$DOCKER_PORTS" ]]; then
        while IFS= read -r line; do
            detail "$line"
        done <<< "$DOCKER_PORTS"
    else
        detail "No running containers."
    fi

    if grep -Eq '0\.0\.0\.0:|:::|\\[::\]:' <<< "$DOCKER_PORTS"; then
        result WARN "Docker containers have externally published ports."
        detail "Check whether public access is intentional."
    else
        result PASS "No obvious wildcard Docker port publications detected."
    fi

else
    result INFO "Docker unavailable or daemon inaccessible."
fi

# Check Docker API exposure

if has_command ss; then

    if ss -lnt 2>/dev/null | grep -Eq '0\.0\.0\.0:2375|0\.0\.0\.0:2376|\[::\]:2375|\[::\]:2376|\*:2375|\*:2376'; then
        result FAIL "Docker API appears exposed on a wildcard interface (2375/2376)."
    else
        result PASS "No Docker API listener detected on wildcard interfaces."
    fi

fi

# ------------------------------------------
# 4. ENV FILES AND WEB EXPOSURE
# ------------------------------------------

section "4. ENV FILES AND WEB EXPOSURE"

if [[ -d /var/www ]]; then

    ENV_FILES="$(find /var/www -type f \( \
        -name '.env' -o \
        -name '.env.*' -o \
        -name '*.env' -o \
        -name '*.env.*' \
    \) -print 2>/dev/null || true)"

    if [[ -n "$ENV_FILES" ]]; then
        result WARN "Potential environment files found in /var/www."

        while IFS= read -r file; do
            detail "$file"
        done <<< "$ENV_FILES"

        detail "File contents were NOT read."
    else
        result PASS "No matching environment files found in /var/www."
    fi

else
    result INFO "/var/www directory does not exist."
fi

# Optional external domain check

DOMAIN="${1:-}"

if [[ -n "$DOMAIN" ]]; then

    section "External web exposure test"

    if ! has_command curl; then
        result WARN "curl is not installed. External checks skipped."
    else

        # Test common sensitive paths.
        for PATH_TO_TEST in \
            "/.env" \
            "/.env.local" \
            "/.env.production" \
            "/.git/config"
        do

            URL="https://${DOMAIN}${PATH_TO_TEST}"

            HTTP_CODE="$(curl -sS -o /dev/null \
                -w '%{http_code}' \
                --connect-timeout 5 \
                --max-time 10 \
                --max-redirs 0 \
                "$URL" 2>/dev/null || echo "000")"

            case "$HTTP_CODE" in
                200|206)
                    result FAIL "Potentially sensitive path accessible: $PATH_TO_TEST (HTTP $HTTP_CODE)"
                    ;;
                401|403|404|410)
                    result PASS "Protected or unavailable: $PATH_TO_TEST (HTTP $HTTP_CODE)"
                    ;;
                000)
                    result WARN "Connection failed: $PATH_TO_TEST"
                    ;;
                *)
                    result WARN "Unexpected response: $PATH_TO_TEST (HTTP $HTTP_CODE)"
                    ;;
            esac

        done
    fi

else
    result INFO "No domain specified. External web checks skipped."
    detail "Usage: sudo bash linux-security-audit.sh example.com"
fi

# ------------------------------------------
# 5. USER ACCOUNTS
# ------------------------------------------

section "5. USER ACCOUNTS"

if [[ -r /etc/passwd ]]; then

    LOGIN_USERS="$(awk -F: '
        $7 !~ /(nologin|false)$/ && $7 != "" {
            printf "%-20s UID=%-6s HOME=%-25s SHELL=%s\n", $1, $3, $6, $7
        }
    ' /etc/passwd)"

    report "Accounts with interactive-capable shells:"
    report "$LOGIN_USERS"

    if [[ -n "$LOGIN_USERS" ]]; then
        result WARN "Review interactive user accounts for unauthorized access."
    else
        result INFO "No interactive-capable accounts found."
    fi

    ROOT_COUNT="$(awk -F: '$3 == 0 {count++} END {print count+0}' /etc/passwd)"

    if [[ "$ROOT_COUNT" -gt 1 ]]; then
        result WARN "Multiple accounts with UID 0 detected."
        awk -F: '$3 == 0 {print "       " $1}' /etc/passwd | tee -a "$REPORT"
    else
        result PASS "No additional UID 0 accounts detected."
    fi

fi

# ------------------------------------------
# 6. FAILED SSH LOGINS
# ------------------------------------------

section "6. FAILED SSH LOGIN ATTEMPTS"

FAILED_LOGINS=""

if [[ -r /var/log/auth.log ]]; then

    FAILED_LOGINS="$(grep -hE 'Failed password|Invalid user' \
        /var/log/auth.log 2>/dev/null | tail -n 15 || true)"

elif has_command journalctl; then

    FAILED_LOGINS="$(journalctl -u ssh -u sshd \
        --since "7 days ago" --no-pager 2>/dev/null |
        grep -E 'Failed password|Invalid user' |
        tail -n 15 || true)"

fi

if [[ -n "$FAILED_LOGINS" ]]; then
    result WARN "Failed SSH login attempts detected."
    report "Last 15 failed login events:"
    report "$FAILED_LOGINS"
else
    result INFO "No failed SSH attempts found in the checked logs."
fi

# ------------------------------------------
# 7. FAIL2BAN
# ------------------------------------------

section "7. INTRUSION PREVENTION"

if has_command fail2ban-client; then

    if fail2ban-client ping >/dev/null 2>&1; then
        result PASS "Fail2ban is running."

        FAIL2BAN_STATUS="$(fail2ban-client status 2>/dev/null || true)"
        report "$FAIL2BAN_STATUS"
    else
        result WARN "Fail2ban is installed but not responding."
    fi

else
    result WARN "Fail2ban is not installed."
fi

# ------------------------------------------
# 8. SECURITY UPDATES
# ------------------------------------------

section "8. SECURITY UPDATES"

if has_command apt; then

    UPDATES="$(apt list --upgradable 2>/dev/null | tail -n +2 || true)"
    UPDATE_COUNT="$(grep -c . <<< "$UPDATES" || true)"

    if [[ "$UPDATE_COUNT" -gt 0 ]]; then
        result WARN "$UPDATE_COUNT package updates available."
        detail "First available updates:"
        head -n 10 <<< "$UPDATES" | while IFS= read -r line; do
            detail "$line"
        done
    else
        result PASS "No available package updates detected."
    fi

else
    result INFO "APT package manager not found."
fi

# ------------------------------------------
# 9. IP FORWARDING
# ------------------------------------------

section "9. KERNEL NETWORK SETTINGS"

if has_command sysctl; then

    IPV4_FORWARD="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo unknown)"
    IPV6_FORWARD="$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo unknown)"

    if [[ "$IPV4_FORWARD" == "1" ]]; then
        result WARN "IPv4 forwarding enabled."
        detail "May be intentional on VPN, router or Docker servers."
    elif [[ "$IPV4_FORWARD" == "0" ]]; then
        result PASS "IPv4 forwarding disabled."
    else
        result INFO "IPv4 forwarding status unknown."
    fi

    if [[ "$IPV6_FORWARD" == "1" ]]; then
        result WARN "IPv6 forwarding enabled."
        detail "Check whether routing is intentional."
    elif [[ "$IPV6_FORWARD" == "0" ]]; then
        result PASS "IPv6 forwarding disabled."
    else
        result INFO "IPv6 forwarding status unknown."
    fi

fi

# ------------------------------------------
# FINAL SUMMARY
# ------------------------------------------

section "FINAL SECURITY AUDIT SUMMARY"

report "PASS: $PASS"
report "WARN: $WARN"
report "FAIL: $FAIL"
report "INFO: $INFO"

TOTAL=$((PASS + WARN + FAIL + INFO))

if [[ "$FAIL" -gt 0 ]]; then
    report ""
    report "RESULT: CRITICAL ISSUES DETECTED"
elif [[ "$WARN" -gt 0 ]]; then
    report ""
    report "RESULT: REVIEW REQUIRED"
else
    report ""
    report "RESULT: NO AUTOMATICALLY DETECTED ISSUES"
fi

report ""
report "Report saved to: $REPORT"
report "Audit completed: $(date)"
report "=================================================="

exit 0
