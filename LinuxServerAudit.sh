
#!/usr/bin/env bash
#
# ============================================================
# Linux Server Audit Script
# ============================================================
#
# DESCRIPTION:
#   Performs a read-only audit of a Linux server and reports
#   PASS, WARN, FAIL, INFO, MANUAL, or N/A findings with
#   recommendations. This is the Linux equivalent of
#   WindowsServerAudit.ps1 / WindowsBackupAudit.ps1, restructured
#   around the Linux audit checklist:
#
#     Threat Protection, Software Updates, Server Health,
#     Backup, Software Life Time, Proactive Defence
#
# NOTES:
#   Run with sudo/root for the most complete results. Several
#   checks (package updates, chage, sshd -T, cron for other
#   users) require root and fall back to MANUAL otherwise.
#
# USAGE:
#   sudo bash LinuxServerAudit.sh
#
# ============================================================

# Bash 4.2 (commonly shipped with CloudLinux 7 / CentOS 7) treats an
# empty array expansion as an unbound variable under `set -u`. This audit
# intentionally uses empty arrays, so enable nounset only on Bash 4.4+, where
# empty-array handling was fixed. Keep pipefail enabled on all supported Bash versions.
set -o pipefail
if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
    set -u
fi

# ============================================================
# INITIALIZATION
# ============================================================

AUDIT_START_TIME="$(date '+%Y-%m-%d %H:%M:%S')"
HOSTNAME_VAL="$(hostname 2>/dev/null || echo "unknown")"

# Optional first argument: path to write the plain-text summary report to.
# Defaults to audit-report-<hostname>-<timestamp>.txt in the current directory.
OUTPUT_TXT_FILE="${1:-audit-report-$(hostname -s 2>/dev/null || echo server)-$(date +%Y%m%d-%H%M%S).txt}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
RESULTS_FILE="$(mktemp /tmp/audit_results.XXXXXX)"
trap 'rm -f "$RESULTS_FILE"' EXIT

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
MANUAL_COUNT=0
NA_COUNT=0
INFO_COUNT=0

IS_ROOT=false
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=true
fi

SYSTEM_TYPE="Unknown"
if command -v systemd-detect-virt >/dev/null 2>&1; then
    virt_type="$(systemd-detect-virt 2>/dev/null)"
    if [ "$virt_type" = "none" ] || [ -z "$virt_type" ]; then
        SYSTEM_TYPE="Physical Machine"
    else
        SYSTEM_TYPE="Virtual Machine ($virt_type)"
    fi
fi

# Colors
if [ -t 1 ]; then
    C_GREEN="\033[0;32m"
    C_YELLOW="\033[0;33m"
    C_RED="\033[0;31m"
    C_CYAN="\033[0;36m"
    C_GRAY="\033[0;90m"
    C_RESET="\033[0m"
else
    C_GREEN=""; C_YELLOW=""; C_RED=""; C_CYAN=""; C_GRAY=""; C_RESET=""
fi

# ============================================================
# SOFTWARE INVENTORY (populated as checks run, used later by
# the Software Life Time section)
# ============================================================

OS_ID=""; OS_VERSION_ID=""; OS_PRETTY=""
CP_NAME=""; CP_VERSION=""
PHP_VERSIONS=()
WEBSERVER_NAME=""; WEBSERVER_VERSION=""
DB_NAME=""; DB_VERSION=""
CMS_FINDINGS=()          # "Type|Path|Version"
CMS_SCAN_STATUS="not_run"
CMS_SCAN_NOTE=""
CMS_ACTION_FINDINGS=()
LOCAL_BACKUP_PATHS=()
PRIMARY_PUBLIC_IP=""
RDNS_PTR=""
UPTIME_PRETTY=""
WEB_SERVER_UPTIME=""
OS_LIFECYCLE_LABEL=""

# ============================================================
# HELPER FUNCTIONS
# ============================================================

have_cmd() {
    command -v "$1" >/dev/null 2>&1
}

# ------------------------------------------------------------
# add_result CATEGORY CHECK STATUS [DETAILS] [ISSUE] [RECOMMENDATION]
# ------------------------------------------------------------
add_result() {
    local category="$1"
    local check="$2"
    local status="$3"
    local details="${4:-}"
    local issue="${5:-}"
    local recommendation="${6:-}"
    local color="$C_RESET"

    case "$status" in
        PASS)   color="$C_GREEN" ;;
        WARN)   color="$C_YELLOW" ;;
        FAIL)   color="$C_RED" ;;
        MANUAL) color="$C_CYAN" ;;
        "N/A")  color="$C_GRAY" ;;
        INFO)   color="$C_CYAN" ;;
    esac

    echo ""
    echo "------------------------------------------------------------"
    echo "$check"
    echo "------------------------------------------------------------"
    printf 'Status         : %b%s%b\n' "$color" "$status" "$C_RESET"
    [ -n "$details" ]        && printf 'Details        : %s\n' "$details"
    [ -n "$issue" ]          && printf 'Issue          : %s\n' "$issue"
    [ -n "$recommendation" ] && printf 'Recommendation : %s\n' "$recommendation"

    local flat_details="${details//$'\n'/ | }"
    local flat_issue="${issue//$'\n'/ | }"
    local flat_recommendation="${recommendation//$'\n'/ | }"
    flat_details="${flat_details//$'\t'/ }"
    flat_issue="${flat_issue//$'\t'/ }"
    flat_recommendation="${flat_recommendation//$'\t'/ }"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$category" "$check" "$status" "$flat_details" "$flat_issue" "$flat_recommendation" >> "$RESULTS_FILE"

    case "$status" in
        PASS)   PASS_COUNT=$((PASS_COUNT + 1)) ;;
        WARN)   WARN_COUNT=$((WARN_COUNT + 1)) ;;
        FAIL)   FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
        MANUAL) MANUAL_COUNT=$((MANUAL_COUNT + 1)) ;;
        "N/A")  NA_COUNT=$((NA_COUNT + 1)) ;;
        INFO)   INFO_COUNT=$((INFO_COUNT + 1)) ;;
    esac
}

section_header() {
    echo ""
    echo "============================================================"
    echo " $1"
    echo "============================================================"
}

# Maps our internal PASS/WARN/FAIL/... status to the short label used
# in the plain-text summary report.
status_word() {
    case "$1" in
        PASS)   echo "Good" ;;
        WARN)   echo "Warning" ;;
        FAIL)   echo "FAIL" ;;
        MANUAL) echo "Manual" ;;
        "N/A")  echo "N/A" ;;
        INFO)   echo "Info" ;;
        *)      echo "$1" ;;
    esac
}

declare -A CATEGORY_NUM=(
    ["Threat Protection"]="1"
    ["Software Updates"]="2"
    ["Server Health"]="3"
    ["Backup"]="4"
    ["Software Life Time"]="5"
    ["Proactive Defence"]="6"
)
CATEGORY_ORDER=("Threat Protection" "Software Updates" "Server Health" "Backup" "Software Life Time" "Proactive Defence")

# ------------------------------------------------------------
# write_txt_report OUTPUT_PATH
#
# Writes a compact, section-based plain-text summary of the audit
# (one line per check: "<Check> : <Good/Warning/FAIL/...> - <details>")
# to OUTPUT_PATH, built from the results already recorded in
# RESULTS_FILE plus the system-info fields gathered during the run.
# ------------------------------------------------------------
write_txt_report() {
    local out_path="$1"

    {
        echo "=== System Information ==="
        printf '%-22s: %s\n' "Hostname" "$HOSTNAME_VAL"
        printf '%-22s: %s\n' "Main IP" "${PRIMARY_PUBLIC_IP:-Unknown}"
        printf '%-22s: %s\n' "rDNS" "${RDNS_PTR:-Unknown}"
        local os_line="${OS_PRETTY:-Unknown}"
        [ -n "$OS_LIFECYCLE_LABEL" ] && os_line="$os_line (${OS_LIFECYCLE_LABEL})"
        printf '%-22s: %s\n' "OS / Version" "$os_line"
        if [ -n "$CP_NAME" ]; then
            printf '%-22s: %s\n' "Control Panel" "$CP_NAME ${CP_VERSION:-unknown}"
        fi
        [ -n "$SYSTEM_TYPE" ] && printf '%-22s: %s\n' "System Type" "$SYSTEM_TYPE"
        printf '%-22s: %s\n' "Kernel" "$(uname -r 2>/dev/null)"
        [ -n "$UPTIME_PRETTY" ] && printf '%-22s: %s\n' "System Uptime" "$UPTIME_PRETTY"
        [ -n "$WEB_SERVER_UPTIME" ] && printf '%-22s: %s\n' "Web Server Uptime" "$WEB_SERVER_UPTIME"
        echo ""

        local cat
        for cat in "${CATEGORY_ORDER[@]}"; do
            echo "=== ${CATEGORY_NUM[$cat]}. $cat ==="
            while IFS=$'\t' read -r rcat rchk rstat rdet rissue rrec; do
                [ "$rcat" != "$cat" ] && continue
                printf '%-24s: %s - %s\n' "$rchk" "$(status_word "$rstat")" "$rdet"
                [ -n "$rissue" ] && printf '  Issue: %s\n' "$rissue"
                [ -n "$rrec" ] && printf '  Recommendation: %s\n' "$rrec"
            done < "$RESULTS_FILE"
            echo ""
        done

        if [ "${#CMS_FINDINGS[@]}" -gt 0 ]; then
            echo "=== Detailed CMS Inventory ==="
            printf 'Scan status: %s\n' "${CMS_SCAN_STATUS:-unknown}"
            [ -n "${CMS_SCAN_NOTE:-}" ] && printf 'Scan note  : %s\n' "$CMS_SCAN_NOTE"
            printf 'Count      : %s\n' "${#CMS_FINDINGS[@]}"
            local cms_item cms_type cms_path cms_version
            for cms_item in "${CMS_FINDINGS[@]}"; do
                IFS='|' read -r cms_type cms_path cms_version <<< "$cms_item"
                printf '%-10s | %-12s | %s\n' "$cms_type" "${cms_version:-unknown}" "$cms_path"
            done
            echo ""
        fi

        echo "Audit Complete!"
        echo "Generated : $(date '+%Y-%m-%d %H:%M:%S')"
    } > "$out_path"
}

# ------------------------------------------------------------
# SOFTWARE LIFECYCLE DATABASE
#
# Key format: "Product:Version" -> "Lifecycle|EOL(or blank)"
# ------------------------------------------------------------
# Dates reflect standard/community lifecycle where possible. This is a static reference,
# not a live vendor check; subscription-based ESM/ELS and downstream package backports are not verified.
declare -A LIFECYCLE_DB=(
    ["Ubuntu:24.04"]="Supported|2029-05-31"
    ["Ubuntu:22.04"]="Supported|2027-05-31"
    ["Ubuntu:20.04"]="End of Standard Support|2025-05-31; Ubuntu Pro ESM may extend security coverage through 2030-05-31; entitlement must be verified"
    ["Ubuntu:18.04"]="End of Standard Support|2023-05-31; Ubuntu Pro ESM may extend security coverage through 2028-05-31; entitlement must be verified"
    ["Ubuntu:16.04"]="End of Standard Support|2021-04-30; Ubuntu Pro/Legacy support may extend coverage, but entitlement and the applicable end date must be verified"
    ["Debian:13"]="Supported|2030-06-30"
    ["Debian:12"]="Supported|2028-06-30"
    ["Debian:11"]="End of Life|2026-08-31"
    ["Debian:10"]="End of Life|2024-06-30"
    ["AlmaLinux:10"]="Supported|2035-05-31"
    ["AlmaLinux:9"]="Supported|2032-05-31"
    ["AlmaLinux:8"]="Supported|2029-05-31"
    ["Rocky:10"]="Supported|2035-05-31"
    ["Rocky:9"]="Supported|2032-05-31"
    ["Rocky:8"]="Supported|2029-05-31"
    ["RHEL:10"]="Supported|2035-05-31"
    ["RHEL:9"]="Supported|2032-05-31"
    ["RHEL:8"]="Supported|2029-05-31"
    ["CloudLinux:10"]="Supported|2035-05-31"
    ["CloudLinux:9"]="Supported|2032-05-31"
    ["CloudLinux:8"]="Supported|2029-05-31"
    ["CloudLinux:7"]="End of Standard Support|2024-06-30; paid Extended Lifecycle Support may be available through 2027-06-30 and must be verified for this server"
    ["Oracle Linux:7"]="Extended Support (subscription-dependent)|2024-12-31; verify that the server has applicable Extended Support coverage"
    ["CentOS:7"]="End of Life|2024-06-30"
    ["CentOS:8"]="End of Life|2021-12-31"
    ["PHP:8.5"]="Supported|2027-12-31; security support through 2029-12-31"
    ["PHP:8.4"]="Supported|2026-12-31; security support through 2028-12-31"
    ["PHP:8.3"]="Security Fixes Only|2027-12-31"
    ["PHP:8.2"]="Security Fixes Only|2026-12-31"
    ["PHP:8.1"]="End of Life|2025-12-31"
    ["PHP:8.0"]="End of Life|2023-11-26"
    ["PHP:7.4"]="End of Life|2022-11-28"
    ["PHP:7.3"]="End of Life|2021-12-06"
    ["PHP:7.2"]="End of Life|2020-11-30"
    ["MariaDB:12.3"]="Supported|2029-06-12"
    ["MariaDB:11.8"]="LTS|2028-06-04"
    ["MariaDB:11.4"]="LTS|2029-05-29"
    ["MariaDB:10.11"]="LTS|2028-02-16"
    ["MariaDB:10.6"]="End of Life|2026-07-06"
    ["MariaDB:10.5"]="End of Life|2025-06-24"
    ["MariaDB:10.3"]="End of Life|2023-05-25"
    ["MySQL:9.7"]="LTS|2032-10-31"
    ["MySQL:8.4"]="LTS|2032-04-30"
    ["MySQL:8.0"]="End of Life|2026-04-21"
    ["MySQL:5.7"]="End of Life|2023-10-31"
    ["Plesk:18.0"]="Supported|"
)

lifecycle_status_from_text() {
    case "$1" in
        Supported|LTS) echo "PASS" ;;
        "Security Fixes Only"|"End of Standard Support"|"Extended Support (subscription-dependent)"|"End of Premier Support") echo "WARN" ;;
        "End of Life") echo "FAIL" ;;
        *) echo "INFO" ;;
    esac
}

# Evaluate the status against dated lifecycle milestones as well as the static label.
# References may include an active-support milestone followed by a security-support end date.
evaluate_lifecycle_reference() {
    local lifecycle="$1" reference="$2" today milestone security_end
    LIFECYCLE_EVALUATED_STATUS="$(lifecycle_status_from_text "$lifecycle")"
    LIFECYCLE_EVALUATED_NOTE=""
    today="$(date +%F)"
    milestone="$(printf '%s' "$reference" | grep -oE '^[0-9]{4}-[0-9]{2}-[0-9]{2}')"
    security_end="$(printf '%s' "$reference" | grep -oE 'security support through [0-9]{4}-[0-9]{2}-[0-9]{2}' | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)"
    if [ -n "$milestone" ] && [[ "$today" > "$milestone" ]]; then
        case "$lifecycle" in
            Supported|LTS)
                LIFECYCLE_EVALUATED_STATUS="WARN"
                LIFECYCLE_EVALUATED_NOTE=" The listed support milestone has passed; verify current vendor coverage."
                ;;
            "Security Fixes Only")
                LIFECYCLE_EVALUATED_STATUS="FAIL"
                LIFECYCLE_EVALUATED_NOTE=" The listed security-support end date has passed."
                ;;
        esac
    fi
    if [ -n "$security_end" ] && [[ "$today" > "$security_end" ]]; then
        LIFECYCLE_EVALUATED_STATUS="FAIL"
        LIFECYCLE_EVALUATED_NOTE=" The listed PHP security-support end date has passed."
    fi
}

# lookup_lifecycle PRODUCT VERSION -> echoes "Lifecycle|EOL" or empty
lookup_lifecycle() {
    local key="$1:$2"
    echo "${LIFECYCLE_DB[$key]:-}"
}

# ============================================================
# SECTION 1 - THREAT PROTECTION
# ============================================================

section_threat_protection() {
    section_header "THREAT PROTECTION"
    local Category="Threat Protection"

    # --------------------------------------------------------
    # SYSTEM FIREWALL
    # --------------------------------------------------------
    local fw_found="" fw_seen="" fw_active="" fw_output=""
    if have_cmd firewall-cmd; then
        fw_seen+="firewalld; "
        fw_output="$(timeout 5s firewall-cmd --state 2>/dev/null)"
        if [ "$fw_output" = "running" ]; then fw_active+="firewalld; "; fi
    fi
    if have_cmd ufw; then
        fw_seen+="UFW; "
        fw_output="$(timeout 5s ufw status 2>/dev/null)"
        if printf '%s\n' "$fw_output" | grep -qiE '^Status:[[:space:]]+active'; then fw_active+="UFW; "; fi
    fi
    if [ -f /etc/csf/csf.conf ] && have_cmd csf; then
        fw_seen+="CSF; "
        if ! grep -qiE '^[[:space:]]*TESTING[[:space:]]*=[[:space:]]*"?1"?([[:space:]]|$)' /etc/csf/csf.conf 2>/dev/null && timeout 5s csf -l >/dev/null 2>&1; then
            fw_active+="CSF; "
        fi
    fi
    if have_cmd nft; then
        fw_seen+="nftables; "
        fw_output="$(timeout 5s nft list ruleset 2>/dev/null)"
        if printf '%s\n' "$fw_output" | awk '
            /hook input/ { in_input=1 }
            in_input && /(^|[[:space:]])(drop|reject)([[:space:]]|$)/ { found=1 }
            in_input && /}/ { in_input=0 }
            END { exit(found ? 0 : 1) }
        '; then fw_active+="nftables input rules; "; fi
    fi
    if have_cmd iptables; then
        fw_seen+="iptables; "
        fw_output="$(timeout 5s iptables -S INPUT 2>/dev/null)"
        if printf '%s\n' "$fw_output" | grep -qiE '^-P[[:space:]]+INPUT[[:space:]]+(DROP|REJECT)$|^-A[[:space:]]+INPUT([[:space:]].*)?[[:space:]](-j|--jump)[[:space:]]+(DROP|REJECT)([[:space:]]|$)'; then
            fw_active+="iptables INPUT rules; "
        fi
    fi
    fw_seen="${fw_seen%; }"
    fw_active="${fw_active%; }"

    if [ -n "$fw_active" ]; then
        add_result "$Category" "System Firewall" "PASS" "Active firewall enforcement detected: $fw_active. Available firewall tooling: ${fw_seen:-unknown}."
    elif [ -n "$fw_seen" ]; then
        add_result "$Category" "System Firewall" "WARN" "Firewall tooling detected ($fw_seen), but active enforcement could not be confirmed from service state/rules." \
            "Installed firewall binaries alone do not prove that the host is filtering traffic." \
            "Verify the firewall service is active and that inbound rules protect exposed services; inspect the effective ruleset before making changes."
    else
        add_result "$Category" "System Firewall" "FAIL" "No firewall tool (firewalld, UFW, nftables, iptables, CSF) was detected." \
            "No recognized host-based firewall mechanism was found." \
            "Confirm upstream firewall protection or install and configure a host-based firewall during an approved change window."
    fi

    # --------------------------------------------------------
    # MALWARE SCANNER
    # --------------------------------------------------------
    local malware_found="" malware_details=""
    if [ -d /usr/local/imunify360-venv ] || have_cmd imunify360-agent; then
        malware_found="Imunify360"
    elif have_cmd maldet || [ -d /usr/local/maldetect ]; then
        malware_found="Linux Malware Detect (maldet)"
    elif have_cmd clamscan || have_cmd freshclam || systemctl list-unit-files 2>/dev/null | grep -qi clamav; then
        malware_found="ClamAV"
    elif have_cmd cxs; then
        malware_found="CXS (CloudLinux)"
    fi

    if [ -n "$malware_found" ]; then
        add_result "$Category" "Malware Scanner" "MANUAL" "$malware_found tooling was detected; this check does not prove that real-time protection is enabled, signatures are current, or scheduled scans are succeeding." \
            "Scanner presence alone does not confirm active protection or a clean scan." \
            "Verify the product's protection status, signature/update timestamp, scan schedule, and latest scan result in its management interface/logs."
    else
        add_result "$Category" "Malware Scanner" "FAIL" "No malware scanner (ClamAV, Imunify360, maldet, CXS) was detected." \
            "The server has no recognized malware scanning tooling installed." \
            "Confirm whether an externally managed scanner is in use; otherwise install/configure an appropriate scanner and schedule regular scans."
    fi

    # --------------------------------------------------------
    # FAILED LOGIN DETECTION
    # --------------------------------------------------------
    local fld_found="" fld_configured=""
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
        fld_found="fail2ban (active)"
    elif have_cmd sshguard && systemctl is-active --quiet sshguard 2>/dev/null; then
        fld_found="sshguard (active)"
    elif have_cmd csf && [ -f /etc/csf/csf.conf ]; then
        fld_configured="CSF/LFD"
        if pgrep -x lfd >/dev/null 2>&1 && timeout 5s csf -l >/dev/null 2>&1; then fld_found="CSF/LFD (active)"; fi
    elif [ -d /usr/local/cpanel ] && have_cmd whmapi1; then
        if pgrep -f '[c]phulkd' >/dev/null 2>&1; then fld_found="cPHulk daemon detected"; else fld_configured="cPHulk may be available; runtime status not confirmed"; fi
    fi

    if [ -n "$fld_found" ]; then
        add_result "$Category" "Failed Login Detection" "PASS" "$fld_found was detected. Confirm jail/rule configuration and recent block events in the product logs."
    elif [ -n "$fld_configured" ]; then
        add_result "$Category" "Failed Login Detection" "WARN" "$fld_configured appears configured, but active brute-force protection could not be confirmed." \
            "Configuration files or product availability do not prove that failed-login protection is enforcing blocks." \
            "Verify the relevant service/daemon status and active rules in CSF/LFD or cPHulk."
    else
        add_result "$Category" "Failed Login Detection" "FAIL" "No active failed-login/brute-force protection (fail2ban, sshguard, CSF/LFD, cPHulk) was detected." \
            "Automated protection against repeated failed login attempts could not be confirmed." \
            "Install and configure fail2ban or an equivalent control, and verify that it blocks repeated failed attempts."
    fi

    # --------------------------------------------------------
    # WEB APPLICATION FIREWALL
    # --------------------------------------------------------
    local waf_found=""
    if have_cmd imunify360-agent; then
        waf_found="Imunify360 WAF"
    elif have_cmd apachectl && apachectl -M 2>/dev/null | grep -qi security2_module; then
        waf_found="ModSecurity (Apache)"
    elif have_cmd apache2ctl && apache2ctl -M 2>/dev/null | grep -qi security2_module; then
        waf_found="ModSecurity (Apache)"
    elif have_cmd nginx && nginx -V 2>&1 | grep -qi modsecurity; then
        waf_found="ModSecurity (nginx)"
    elif [ -d /etc/csf ] && [ -f /etc/csf/csf.conf ] && grep -qi "^WAF" /etc/csf/csf.conf 2>/dev/null; then
        waf_found="ConfigServer WAF"
    fi

    if [ -n "$waf_found" ]; then
        add_result "$Category" "Web App Firewall" "MANUAL" "$waf_found tooling/module was detected; active policy, ruleset, and enforcement were not verified by this inventory check." \
            "A loaded module or installed agent does not confirm that protective rules are enabled and applied to hosted sites." \
            "Verify the WAF is enabled for each relevant virtual host, the rule set is loaded, and audit/blocking logs show enforcement as expected."
    else
        add_result "$Category" "Web App Firewall" "MANUAL" "No host-based web application firewall was detected; external or upstream WAF services were not checked." \
            "The presence or absence of an externally managed WAF cannot be established from this server inventory." \
            "Confirm whether Cloudflare, Sucuri, a load balancer, or another upstream WAF protects the sites; if not, assess deployment of a host-based WAF and ruleset."
    fi

    # --------------------------------------------------------
    # ROOTKIT SCANNER
    # --------------------------------------------------------
    local rootkit_found="" rootkit_last=""
    if have_cmd rkhunter; then
        rootkit_found="rkhunter"
        if [ -f /var/log/rkhunter.log ]; then
            rootkit_last=" Last log: $(date -r /var/log/rkhunter.log '+%Y-%m-%d %H:%M' 2>/dev/null)."
        fi
    elif have_cmd chkrootkit; then
        rootkit_found="chkrootkit"
    fi

    if [ -n "$rootkit_found" ]; then
        add_result "$Category" "Rootkit Scanner" "MANUAL" "$rootkit_found is installed.${rootkit_last} The latest successful scan result was not verified." \
            "Scanner installation and log modification time do not prove that an up-to-date scan completed cleanly." \
            "Review the latest scan result, signature/database update time, and scheduled scan status."
    else
        add_result "$Category" "Rootkit Scanner" "FAIL" "No rootkit scanner (rkhunter, chkrootkit) was detected." \
            "The server has no rootkit detection tooling installed." \
            "Install rkhunter or chkrootkit and schedule regular scans, updating the signature database beforehand."
    fi
}

# ============================================================
# SECTION 2 - SOFTWARE UPDATES
# ============================================================

detect_os() {
    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_VERSION_ID="${VERSION_ID:-unknown}"
        OS_PRETTY="${PRETTY_NAME:-$OS_ID $OS_VERSION_ID}"
    fi
}

detect_pkg_manager() {
    if have_cmd apt-get; then
        echo "apt"
    elif have_cmd dnf; then
        echo "dnf"
    elif have_cmd yum; then
        echo "yum"
    elif have_cmd zypper; then
        echo "zypper"
    else
        echo ""
    fi
}

# ------------------------------------------------------------
# PENDING_ALL_PKGS / PENDING_ALL_ORIGIN: parallel arrays of every
# pending update's package name and its repo/origin, so checks can
# tell an official OS package (Debian/Ubuntu/RHEL base repos) apart
# from a third-party one (New Relic, Imunify, etc.).
# ------------------------------------------------------------
PENDING_ALL_PKGS=()
PENDING_ALL_ORIGIN=()

is_os_origin() {
    local o
    o="$(echo "${1:-}" | tr '[:upper:]' '[:lower:]')"
    case "$o" in
        debian*|ubuntu*) return 0 ;;
        baseos|appstream|extras|updates|base|os|rhel*|centos*|ol[0-9]*|codeready*|almalinux*|rocky*|cloudlinux*|tuxcare*|els*) return 0 ;;
        *) return 1 ;;
    esac
}

# count_pending_matching REGEX -> number of PENDING_ALL_PKGS entries matching REGEX (case-insensitive)
count_pending_matching() {
    local pattern="$1" count=0 i
    if [ "${#PENDING_ALL_PKGS[@]}" -gt 0 ]; then
        for i in "${!PENDING_ALL_PKGS[@]}"; do
            if echo "${PENDING_ALL_PKGS[$i]}" | grep -qiE "$pattern"; then
                count=$((count + 1))
            fi
        done
    fi
    echo "$count"
}

# Status of the most recent package query. Never report "no updates" when
# the package manager timed out or failed.
PENDING_UPDATE_QUERY_STATUS="not_run"
PENDING_UPDATE_QUERY_ERROR=""

compute_pending_updates() {
    local pkg_mgr="$1" query_file error_file query_rc timeout_secs error_hint
    PENDING_ALL_PKGS=()
    PENDING_ALL_ORIGIN=()
    PENDING_UPDATE_QUERY_STATUS="ok"
    PENDING_UPDATE_QUERY_ERROR=""
    timeout_secs="${PACKAGE_QUERY_TIMEOUT:-90}"
    [[ "$timeout_secs" =~ ^[0-9]+$ ]] || timeout_secs=90
    [ "$timeout_secs" -gt 0 ] 2>/dev/null || timeout_secs=90

    if [ -z "$pkg_mgr" ]; then
        PENDING_UPDATE_QUERY_STATUS="error"
        PENDING_UPDATE_QUERY_ERROR="No supported package manager was detected."
        return 0
    fi
    if ! have_cmd timeout; then
        PENDING_UPDATE_QUERY_STATUS="error"
        PENDING_UPDATE_QUERY_ERROR="The timeout utility is unavailable; package queries were not run to avoid an unbounded audit."
        return 0
    fi

    query_file="$(mktemp /tmp/audit_pkg_query.XXXXXX 2>/dev/null)" || {
        PENDING_UPDATE_QUERY_STATUS="error"
        PENDING_UPDATE_QUERY_ERROR="Could not create a temporary file for package-query output."
        return 0
    }
    error_file="$(mktemp /tmp/audit_pkg_error.XXXXXX 2>/dev/null)" || {
        rm -f "$query_file"
        PENDING_UPDATE_QUERY_STATUS="error"
        PENDING_UPDATE_QUERY_ERROR="Could not create a temporary file for package-query diagnostics."
        return 0
    }

    case "$pkg_mgr" in
        apt)
            timeout --signal=TERM --kill-after=5s "${timeout_secs}s" apt-get -s dist-upgrade >"$query_file" 2>"$error_file"
            query_rc=$?
            ;;
        dnf|yum)
            timeout --signal=TERM --kill-after=5s "${timeout_secs}s" "$pkg_mgr" -q check-update >"$query_file" 2>"$error_file"
            query_rc=$?
            ;;
        zypper)
            timeout --signal=TERM --kill-after=5s "${timeout_secs}s" zypper -q lu >"$query_file" 2>"$error_file"
            query_rc=$?
            ;;
        *)
            query_rc=2
            PENDING_UPDATE_QUERY_STATUS="error"
            PENDING_UPDATE_QUERY_ERROR="Unsupported package manager: $pkg_mgr."
            ;;
    esac

    if [ "$PENDING_UPDATE_QUERY_STATUS" != "error" ]; then
        case "$query_rc" in
            124|137|143)
                PENDING_UPDATE_QUERY_STATUS="timeout"
                PENDING_UPDATE_QUERY_ERROR="$pkg_mgr update query exceeded ${timeout_secs}s."
                ;;
            0|100)
                # For yum/dnf, 100 means updates are available. Other managers normally return 0.
                if [ "$pkg_mgr" = "apt" ] && [ "$query_rc" -ne 0 ]; then
                    PENDING_UPDATE_QUERY_STATUS="error"
                    PENDING_UPDATE_QUERY_ERROR="apt-get simulation failed with exit status $query_rc."
                elif [ "$pkg_mgr" = "zypper" ] && [ "$query_rc" -ne 0 ]; then
                    PENDING_UPDATE_QUERY_STATUS="error"
                    PENDING_UPDATE_QUERY_ERROR="zypper list-updates failed with exit status $query_rc."
                else
                    local line pkgname repo originpart origin
                    case "$pkg_mgr" in
                        apt)
                            while IFS= read -r line; do
                                [[ "$line" == Inst\ * ]] || continue
                                pkgname="$(awk '{print $2}' <<< "$line")"
                                originpart="$(sed -n 's/.*(\([^)]*\)).*/\1/p' <<< "$line")"
                                origin="$(awk '{print $2}' <<< "$originpart")"
                                origin="${origin%%:*}"
                                [ -n "$pkgname" ] || continue
                                [ -n "$origin" ] || origin="unknown"
                                PENDING_ALL_PKGS+=("$pkgname")
                                PENDING_ALL_ORIGIN+=("$origin")
                            done < "$query_file"
                            ;;
                        dnf|yum)
                            while IFS= read -r line; do
                                # Ignore headers and require the normal package.arch version repo format.
                                [[ "$line" =~ ^[^[:space:]]+\.[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+ ]] || continue
                                pkgname="$(awk '{print $1}' <<< "$line")"
                                repo="$(awk '{print $3}' <<< "$line")"
                                [ -n "$pkgname" ] || continue
                                [ -n "$repo" ] || repo="unknown"
                                PENDING_ALL_PKGS+=("$pkgname")
                                PENDING_ALL_ORIGIN+=("$repo")
                            done < "$query_file"
                            ;;
                        zypper)
                            while IFS= read -r line; do
                                [[ "$line" == *'|'* ]] || continue
                                pkgname="$(awk -F'|' '{gsub(/^ +| +$/, "", $3); print $3}' <<< "$line")"
                                [ -n "$pkgname" ] || continue
                                PENDING_ALL_PKGS+=("$pkgname")
                                PENDING_ALL_ORIGIN+=("unknown")
                            done < "$query_file"
                            ;;
                    esac
                fi
                ;;
            *)
                PENDING_UPDATE_QUERY_STATUS="error"
                PENDING_UPDATE_QUERY_ERROR="$pkg_mgr update query failed with exit status $query_rc."
                ;;
        esac
    fi

    if [ "$PENDING_UPDATE_QUERY_STATUS" != "ok" ] && [ -s "$error_file" ]; then
        error_hint="$(tail -n 3 "$error_file" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]][[:space:]]*/ /g' | cut -c1-240)"
        [ -n "$error_hint" ] && PENDING_UPDATE_QUERY_ERROR+=" Diagnostic: $error_hint"
    fi
    rm -f "$query_file" "$error_file"
}
detect_cms_installations() {
    CMS_FINDINGS=()
    CMS_ACTION_FINDINGS=()
    CMS_SCAN_STATUS="complete"
    CMS_SCAN_NOTE=""

    local search_roots=() configured_roots root candidates error_file scan_rc candidate canonical wp_root wp_ver
    local joomla_root joomla_xml joomla_version_file joomla_ver major minor patch existing type existing_path existing_ver
    local cms_root
    # Optional colon-separated root list supports custom hosting layouts and isolated tests.
    configured_roots="${CMS_SCAN_ROOTS:-/var/www:/home:/usr/share/nginx/html:/srv/www:/usr/local/apache/htdocs:/opt/bitnami/wordpress}"
    IFS=':' read -r -a search_roots <<< "$configured_roots"
    local valid_roots=()
    for root in "${search_roots[@]}"; do
        [ -d "$root" ] && valid_roots+=("$root")
    done
    search_roots=("${valid_roots[@]}")
    if [ "${#search_roots[@]}" -eq 0 ]; then
        CMS_SCAN_STATUS="incomplete"
        CMS_SCAN_NOTE="No standard CMS scan roots were available; custom document roots were not inspected."
        return 0
    fi
    if ! have_cmd timeout || ! have_cmd find; then
        CMS_SCAN_STATUS="incomplete"
        CMS_SCAN_NOTE="The timeout or find utility is unavailable; CMS discovery was not run."
        return 0
    fi

    candidates="$(mktemp /tmp/audit_cms_candidates.XXXXXX 2>/dev/null)" || {
        CMS_SCAN_STATUS="incomplete"
        CMS_SCAN_NOTE="Could not create a temporary file for CMS discovery."
        return 0
    }
    error_file="$(mktemp /tmp/audit_cms_errors.XXXXXX 2>/dev/null)" || {
        rm -f "$candidates"
        CMS_SCAN_STATUS="incomplete"
        CMS_SCAN_NOTE="Could not create a temporary file for CMS scan diagnostics."
        return 0
    }

    # Search for CMS core metadata, not just configuration filenames. Skip common
    # backup/cache/vendor trees to avoid reporting copied installation artefacts.
    timeout --signal=TERM --kill-after=5s "${CMS_SCAN_TIMEOUT:-60}s" find "${search_roots[@]}" -maxdepth 10 \
        \( -type d \( -name .git -o -name .trash -o -name trash -o -name backup -o -name backups -o -name 'backup-*' -o -name softaculous_backups -o -name cache -o -name .cache -o -name node_modules -o -name vendor \) -prune \) -o \
        \( -type f \( -path '*/wp-includes/version.php' -o -name configuration.php \) -print \) >"$candidates" 2>"$error_file"
    scan_rc=$?
    if [ "$scan_rc" -eq 124 ] || [ "$scan_rc" -eq 137 ] || [ "$scan_rc" -eq 143 ]; then
        CMS_SCAN_STATUS="incomplete"
        CMS_SCAN_NOTE="CMS filesystem scan exceeded ${CMS_SCAN_TIMEOUT:-60}s; results may be incomplete."
    elif [ "$scan_rc" -ne 0 ]; then
        CMS_SCAN_STATUS="incomplete"
        CMS_SCAN_NOTE="CMS filesystem scan returned exit status $scan_rc; some directories may be inaccessible."
    fi

    while IFS= read -r candidate; do
        [ -n "$candidate" ] || continue
        case "$candidate" in
            */wp-includes/version.php)
                wp_root="$(dirname "$(dirname "$candidate")")"
                [ -f "$wp_root/wp-load.php" ] && [ -f "$wp_root/wp-settings.php" ] || continue
                if [ ! -f "$wp_root/wp-config.php" ] && [ ! -f "$(dirname "$wp_root")/wp-config.php" ]; then
                    continue
                fi
                canonical="$(readlink -f "$wp_root" 2>/dev/null)"
                [ -n "$canonical" ] || canonical="$wp_root"
                wp_ver="$(grep -m1 '\$wp_version' "$candidate" 2>/dev/null | sed -n "s/.*['\"]\([0-9][0-9.]*\)['\"].*/\1/p")"
                [ -n "$wp_ver" ] || wp_ver="unknown"
                existing="false"
                for cms_root in "${CMS_FINDINGS[@]}"; do
                    IFS='|' read -r type existing_path existing_ver <<< "$cms_root"
                    if [ "$type" = "WordPress" ] && [ "$existing_path" = "$canonical" ]; then existing="true"; break; fi
                done
                [ "$existing" = "true" ] || CMS_FINDINGS+=("WordPress|$canonical|$wp_ver")
                ;;
            */configuration.php)
                joomla_root="$(dirname "$candidate")"
                [ -f "$joomla_root/administrator/index.php" ] || continue
                joomla_xml="$joomla_root/administrator/manifests/files/joomla.xml"
                joomla_version_file="$joomla_root/libraries/src/Version.php"
                if [ ! -f "$joomla_xml" ] && [ ! -f "$joomla_version_file" ] && [ ! -f "$joomla_root/libraries/cms/version/version.php" ]; then
                    continue
                fi
                canonical="$(readlink -f "$joomla_root" 2>/dev/null)"
                [ -n "$canonical" ] || canonical="$joomla_root"
                joomla_ver=""
                if [ -f "$joomla_xml" ]; then
                    joomla_ver="$(grep -oE '<version>[0-9]+(\.[0-9]+){1,2}</version>' "$joomla_xml" 2>/dev/null | head -1 | sed -E 's#</?version>##g')"
                fi
                if [ -z "$joomla_ver" ] && [ -f "$joomla_version_file" ]; then
                    major="$(sed -n -E 's/.*MAJOR_VERSION[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$joomla_version_file" | head -1)"
                    minor="$(sed -n -E 's/.*MINOR_VERSION[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$joomla_version_file" | head -1)"
                    patch="$(sed -n -E 's/.*PATCH_VERSION[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$joomla_version_file" | head -1)"
                    if [ -n "$major" ] && [ -n "$minor" ]; then joomla_ver="$major.$minor${patch:+.$patch}"; fi
                fi
                if [ -z "$joomla_ver" ] && [ -f "$joomla_root/libraries/cms/version/version.php" ]; then
                    joomla_ver="$(grep -m1 -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' "$joomla_root/libraries/cms/version/version.php" 2>/dev/null)"
                fi
                [ -n "$joomla_ver" ] || joomla_ver="unknown"
                existing="false"
                for cms_root in "${CMS_FINDINGS[@]}"; do
                    IFS='|' read -r type existing_path existing_ver <<< "$cms_root"
                    if [ "$type" = "Joomla" ] && [ "$existing_path" = "$canonical" ]; then existing="true"; break; fi
                done
                [ "$existing" = "true" ] || CMS_FINDINGS+=("Joomla|$canonical|$joomla_ver")
                ;;
        esac
    done < "$candidates"

    if [ -s "$error_file" ] && [ "$CMS_SCAN_STATUS" = "complete" ]; then
        if grep -qiE 'Permission denied|Input/output error|No such file or directory' "$error_file"; then
            CMS_SCAN_STATUS="incomplete"
            CMS_SCAN_NOTE="The CMS scan reported inaccessible or changing paths; results may be incomplete."
        fi
    fi
    rm -f "$candidates" "$error_file"
}

cms_version_is_less() {
    local installed="$1" latest="$2" first
    [ -n "$installed" ] && [ -n "$latest" ] || return 2
    first="$(printf '%s\n%s\n' "$installed" "$latest" | sort -V | head -1)"
    [ "$first" = "$installed" ] && [ "$installed" != "$latest" ]
}

report_cms_inventory() {
    local Category="$1"
    detect_cms_installations

    local wp_count=0 joomla_count=0 wp_current=0 wp_outdated=0 wp_unknown=0 joomla_manual=0
    local latest_wp="" latest_wp_status="unavailable" cms_item type path version action action_count=0 cms_status="PASS" cms_details has_wordpress=false
    for cms_item in "${CMS_FINDINGS[@]}"; do
        [ "${cms_item%%|*}" = "WordPress" ] && has_wordpress=true && break
    done
    if [ "$has_wordpress" = true ] && [ "${CMS_SKIP_REMOTE_CHECK:-0}" != "1" ] && have_cmd curl && have_cmd timeout; then
        latest_wp="$(timeout --signal=TERM --kill-after=2s 10s curl -fsSL --connect-timeout 3 --max-time 8 'https://api.wordpress.org/core/version-check/1.7/' 2>/dev/null | grep -m1 -oE '"current":"[0-9.]+' | sed 's/.*"current":"//')"
        [ -n "$latest_wp" ] && latest_wp_status="ok"
    elif [ "$has_wordpress" = true ] && [ "${CMS_SKIP_REMOTE_CHECK:-0}" = "1" ]; then
        latest_wp_status="skipped"
    fi

    for cms_item in "${CMS_FINDINGS[@]}"; do
        IFS='|' read -r type path version <<< "$cms_item"
        case "$type" in
            WordPress)
                wp_count=$((wp_count + 1))
                if [ "$version" = "unknown" ]; then
                    wp_unknown=$((wp_unknown + 1))
                    if [ "$action_count" -lt 5 ]; then CMS_ACTION_FINDINGS+=("WordPress version unknown: $path"); action_count=$((action_count + 1)); fi
                elif [ "$latest_wp_status" != "ok" ]; then
                    wp_unknown=$((wp_unknown + 1))
                elif [ "$version" = "$latest_wp" ]; then
                    wp_current=$((wp_current + 1))
                elif cms_version_is_less "$version" "$latest_wp"; then
                    wp_outdated=$((wp_outdated + 1))
                    if [ "$action_count" -lt 5 ]; then CMS_ACTION_FINDINGS+=("WordPress $version is behind latest $latest_wp: $path"); action_count=$((action_count + 1)); fi
                else
                    wp_unknown=$((wp_unknown + 1))
                    if [ "$action_count" -lt 5 ]; then CMS_ACTION_FINDINGS+=("WordPress version $version is newer/unrecognized relative to API $latest_wp: $path"); action_count=$((action_count + 1)); fi
                fi
                ;;
            Joomla)
                joomla_count=$((joomla_count + 1))
                joomla_manual=$((joomla_manual + 1))
                if [ "$version" = "unknown" ] && [ "$action_count" -lt 5 ]; then CMS_ACTION_FINDINGS+=("Joomla version unknown: $path"); action_count=$((action_count + 1)); fi
                ;;
        esac
    done

    if [ "${#CMS_FINDINGS[@]}" -eq 0 ]; then
        if [ "$CMS_SCAN_STATUS" = "complete" ]; then
            add_result "$Category" "CMS" "MANUAL" "No validated WordPress/Joomla installation was found in the standard scan roots. Custom document roots and other CMS types may not be covered." \
                "CMS presence and update status could not be conclusively confirmed for every possible document root." \
                "Confirm any custom virtual-host document roots and other CMS platforms manually."
        else
            add_result "$Category" "CMS" "MANUAL" "No validated installation was found, but discovery was incomplete. ${CMS_SCAN_NOTE}" \
                "CMS presence and update status could not be conclusively confirmed." \
                "Review the scan scope/errors and verify known virtual-host document roots manually."
        fi
        return 0
    fi

    cms_details="Inventory: ${#CMS_FINDINGS[@]} verified filesystem installation(s) (WordPress: $wp_count; Joomla: $joomla_count)."
    [ "$CMS_SCAN_STATUS" = "incomplete" ] && cms_details+=" Scan incomplete: ${CMS_SCAN_NOTE}"
    if [ "$wp_count" -gt 0 ]; then
        if [ "$latest_wp_status" = "ok" ]; then
            cms_details+=" WordPress core: $wp_current at latest $latest_wp; $wp_outdated behind latest; $wp_unknown unknown/unclassified."
        elif [ "$latest_wp_status" = "skipped" ]; then
            cms_details+=" WordPress core comparison skipped by CMS_SKIP_REMOTE_CHECK; current/outdated status is unknown."
        else
            cms_details+=" WordPress core update comparison unavailable (official version API could not be queried)."
        fi
    fi
    [ "$joomla_count" -gt 0 ] && cms_details+=" Joomla update currency is not compared automatically ($joomla_count installation(s) require manual review)."
    if [ "${#CMS_ACTION_FINDINGS[@]}" -gt 0 ]; then
        cms_details+=" Action items (up to 5): "
        for action in "${CMS_ACTION_FINDINGS[@]}"; do cms_details+="$action; "; done
        cms_details="${cms_details%; }"
    fi
    cms_details+=" Full verified paths are included in the text report."

    if [ "$wp_outdated" -gt 0 ]; then
        cms_status="WARN"
    else
        # Even if all discovered WordPress cores match the current release, this audit
        # does not check Joomla core currency or CMS plugins/themes/extensions. Do not
        # label the overall CMS control PASS when those parts remain unverified.
        cms_status="MANUAL"
    fi
    local cms_issue="CMS core update currency or scan completeness requires attention where indicated above; plugin/theme/extension updates are not checked by this scan."
    local cms_recommendation="Verify Joomla core updates and all CMS plugins, themes, and extensions in their administration interfaces after taking backups."
    if [ "$wp_outdated" -gt 0 ]; then
        cms_recommendation="Review and plan updates for the listed outdated WordPress core installations; verify Joomla core updates and all plugins, themes, and extensions after taking backups."
    fi
    add_result "$Category" "CMS" "$cms_status" "$cms_details" "$cms_issue" "$cms_recommendation"
}

section_software_updates() {
    section_header "SOFTWARE UPDATES"
    local Category="Software Updates"
    local pkg_mgr
    pkg_mgr="$(detect_pkg_manager)"

    # --------------------------------------------------------
    # CONTROL PANEL
    # --------------------------------------------------------
    if [ -x /usr/local/cpanel/cpanel ]; then
        CP_NAME="cPanel"
        CP_VERSION="$(/usr/local/cpanel/cpanel -V 2>/dev/null | head -1)"
        add_result "$Category" "Control Panel" "MANUAL" "cPanel/WHM detected. Version: ${CP_VERSION:-unknown}." \
            "cPanel update status requires verification in WHM." \
            "Log in to WHM and confirm the update preferences (CURRENT/RELEASE/STABLE) and that automatic updates are functioning."
    elif have_cmd plesk; then
        CP_NAME="Plesk"
        CP_VERSION="$(plesk version 2>/dev/null | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+' )"
        add_result "$Category" "Control Panel" "MANUAL" "Plesk detected. Version: ${CP_VERSION:-unknown}." \
            "Plesk update status requires manual verification." \
            "Log in to the Plesk control panel and verify whether any Plesk updates are available."
    elif [ -x /usr/local/directadmin/directadmin ]; then
        CP_NAME="DirectAdmin"
        CP_VERSION="$(/usr/local/directadmin/directadmin v 2>/dev/null | grep -m1 -oE '[0-9]+\.[0-9]+(\.[0-9]+)?')"
        add_result "$Category" "Control Panel" "MANUAL" "DirectAdmin detected. Version: ${CP_VERSION:-unknown}." \
            "DirectAdmin update status requires manual verification." \
            "Log in to DirectAdmin and verify whether any updates are available."
    else
        add_result "$Category" "Control Panel" "N/A" "No control panel (cPanel, Plesk, DirectAdmin) was detected."
    fi

    # --------------------------------------------------------
    # OPERATING SYSTEM
    # --------------------------------------------------------
    detect_os
    compute_pending_updates "$pkg_mgr"

    local os_updates=0 other_updates=0 unknown_origin_updates=0
    local other_pkg_names=() unknown_origin_pkg_names=()
    if [ "${#PENDING_ALL_PKGS[@]}" -gt 0 ]; then
        local i
        for i in "${!PENDING_ALL_PKGS[@]}"; do
            if is_os_origin "${PENDING_ALL_ORIGIN[$i]}"; then
                os_updates=$((os_updates + 1))
            elif [ "${PENDING_ALL_ORIGIN[$i]}" = "unknown" ]; then
                unknown_origin_updates=$((unknown_origin_updates + 1))
                unknown_origin_pkg_names+=("${PENDING_ALL_PKGS[$i]}")
            else
                other_updates=$((other_updates + 1))
                other_pkg_names+=("${PENDING_ALL_PKGS[$i]} (${PENDING_ALL_ORIGIN[$i]})")
            fi
        done
    fi

    if [ -z "$pkg_mgr" ]; then
        add_result "$Category" "Operating System" "MANUAL" "Unable to determine the package manager in use (${OS_PRETTY:-unknown OS})." \
            "The pending operating system update count could not be determined automatically." \
            "Manually check for pending OS updates using the distribution's package manager."
    elif [ "$PENDING_UPDATE_QUERY_STATUS" != "ok" ]; then
        add_result "$Category" "Operating System" "MANUAL" "Unable to determine pending OS updates via $pkg_mgr: ${PENDING_UPDATE_QUERY_ERROR:-package query failed}." \
            "The package update query did not complete successfully, so the absence of pending updates cannot be confirmed." \
            "Check repository connectivity, package-manager logs, and repository configuration; then rerun the audit."
    elif [ "$os_updates" -gt 0 ] 2>/dev/null; then
        local unknown_note=""
        [ "$unknown_origin_updates" -gt 0 ] && unknown_note=" ${unknown_origin_updates} additional update(s) had an unclassified repository origin and require manual review."
        add_result "$Category" "Operating System" "WARN" "$os_updates pending OS-repository package update(s) detected via $pkg_mgr on ${OS_PRETTY:-this system}.${unknown_note} Third-party repository packages, if any, are reported separately under 'Other Softwares'." \
            "Pending operating system package updates were detected." \
            "Review and install pending OS updates during an approved maintenance window; manually classify any updates with unknown origins."
    elif [ "$unknown_origin_updates" -gt 0 ]; then
        local unknown_names_joined
        unknown_names_joined="$(printf '%s, ' "${unknown_origin_pkg_names[@]}")"
        unknown_names_joined="${unknown_names_joined%, }"
        add_result "$Category" "Operating System" "MANUAL" "$unknown_origin_updates package update(s) could not be assigned to an OS or third-party repository: $unknown_names_joined." \
            "Repository origin information was insufficient to classify these updates reliably." \
            "Review the package-manager output and repository metadata to classify the listed updates before deciding whether OS updates are pending."
    else
        add_result "$Category" "Operating System" "PASS" "No pending operating system (base repository) package updates were detected via $pkg_mgr on ${OS_PRETTY:-this system}."
    fi

    # --------------------------------------------------------
    # PHP
    # --------------------------------------------------------
    PHP_VERSIONS=()
    if have_cmd php; then
        PHP_VERSIONS+=("$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null)")
    fi
    # EasyApache4 (cPanel) multi-PHP
    if [ -d /opt/cpanel ]; then
        while IFS= read -r d; do
            [ -n "$d" ] && PHP_VERSIONS+=("$(echo "$d" | grep -oE '[0-9]+' | sed 's/^\(.\)\(.*\)/\1.\2/')")
        done < <(find /opt/cpanel -maxdepth 1 -type d -name 'ea-php*' 2>/dev/null | sed 's#.*/ea-php##')
    fi
    # Debian/Ubuntu multi-PHP
    if [ -d /etc/php ]; then
        while IFS= read -r v; do
            [ -n "$v" ] && PHP_VERSIONS+=("$v")
        done < <(find /etc/php -maxdepth 1 -mindepth 1 -type d 2>/dev/null | xargs -n1 basename 2>/dev/null)
    fi
    # De-duplicate
    if [ "${#PHP_VERSIONS[@]}" -gt 0 ]; then
        mapfile -t PHP_VERSIONS < <(printf '%s\n' "${PHP_VERSIONS[@]}" | sed '/^$/d' | sort -u)
    fi

    if [ "${#PHP_VERSIONS[@]}" -eq 0 ]; then
        add_result "$Category" "PHP" "N/A" "No PHP installation was detected on this server."
    else
        local php_list; php_list="$(printf '%s, ' "${PHP_VERSIONS[@]}")"; php_list="${php_list%, }"
        local php_pending
        php_pending="$(count_pending_matching '^(php|ea-php[0-9]+|alt-php[0-9]+)')"
        if [ "$PENDING_UPDATE_QUERY_STATUS" != "ok" ]; then
            add_result "$Category" "PHP" "MANUAL" "PHP version(s) detected: $php_list. Pending PHP package updates could not be verified because the package query failed." \
                "PHP update status is unknown." \
                "Resolve the package-manager query issue and rerun the audit, or check PHP updates manually."
        elif [ "$php_pending" -gt 0 ] 2>/dev/null; then
            add_result "$Category" "PHP" "WARN" "PHP version(s) detected: $php_list. $php_pending pending PHP-related package update(s) detected." \
                "Pending PHP package updates were detected." \
                "Review and install pending PHP updates during an approved maintenance window."
        else
            add_result "$Category" "PHP" "PASS" "PHP version(s) detected: $php_list. No pending PHP package updates were detected via $pkg_mgr."
        fi
    fi

    # --------------------------------------------------------
    # CMS inventory / core-update summary (full paths go to report file)
    # --------------------------------------------------------
    report_cms_inventory "$Category"

    # --------------------------------------------------------
    # WEB SERVER
    # --------------------------------------------------------
    local ws_components=() ws_versions=() ws_ver ws_apache_bin=""
    WEBSERVER_NAME=""
    WEBSERVER_VERSION=""
    if have_cmd nginx; then
        ws_ver="$(timeout 5s nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
        ws_components+=("Nginx")
        ws_versions+=("Nginx ${ws_ver:-version unknown}")
    fi
    if have_cmd apache2; then
        ws_apache_bin="apache2"
    elif have_cmd httpd; then
        ws_apache_bin="httpd"
    elif [ -x /usr/local/apache/bin/httpd ]; then
        ws_apache_bin="/usr/local/apache/bin/httpd"
    fi
    if [ -n "$ws_apache_bin" ]; then
        ws_ver="$(timeout 5s "$ws_apache_bin" -v 2>/dev/null | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
        ws_components+=("Apache")
        ws_versions+=("Apache ${ws_ver:-version unknown}")
    fi
    if [ -d /usr/local/lsws ]; then
        ws_ver="unknown"
        if [ -x /usr/local/lsws/bin/lshttpd ]; then
            ws_ver="$(timeout 5s /usr/local/lsws/bin/lshttpd -v 2>&1 | grep -m1 -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
            [ -n "$ws_ver" ] || ws_ver="unknown"
        fi
        ws_components+=("LiteSpeed")
        ws_versions+=("LiteSpeed $ws_ver")
    fi
    if [ "${#ws_components[@]}" -gt 0 ]; then
        WEBSERVER_NAME="$(printf '%s, ' "${ws_components[@]}")"
        WEBSERVER_NAME="${WEBSERVER_NAME%, }"
        WEBSERVER_VERSION="$(printf '%s; ' "${ws_versions[@]}")"
        WEBSERVER_VERSION="${WEBSERVER_VERSION%; }"
    fi

    if [ -z "$WEBSERVER_NAME" ]; then
        add_result "$Category" "Web Server" "N/A" "No common web server (nginx, Apache, LiteSpeed) was detected."
    else
        local ws_pending
        ws_pending="$(count_pending_matching '^(nginx|apache2|httpd|ea-apache|ea-nginx|litespeed|lsws)')"
        if [ "$PENDING_UPDATE_QUERY_STATUS" != "ok" ]; then
            add_result "$Category" "Web Server" "MANUAL" "$WEBSERVER_NAME detected. Versions: ${WEBSERVER_VERSION:-unknown}. Package updates could not be verified because the package query failed." \
                "Web server update status is unknown." \
                "Resolve the package-manager query issue and rerun the audit, or check web server updates manually."
        elif [ "$ws_pending" -gt 0 ] 2>/dev/null; then
            add_result "$Category" "Web Server" "WARN" "$WEBSERVER_NAME detected. Versions: ${WEBSERVER_VERSION:-unknown}. Pending package update(s) found." \
                "A pending web server update was detected." \
                "Review and install the pending web server update during an approved maintenance window."
        else
            add_result "$Category" "Web Server" "PASS" "$WEBSERVER_NAME detected. Versions: ${WEBSERVER_VERSION:-unknown}. No pending package updates were detected via $pkg_mgr."
        fi
    fi

    # --------------------------------------------------------
    # DATABASE SERVER
    # --------------------------------------------------------
    local mysql_server_bin="" pg_server_bin="" db_service_active=false db_mariadb_hint=false db_version_output="" mysql_client_hint=""
    for candidate in /usr/sbin/mariadbd /usr/sbin/mysqld /usr/libexec/mysqld /usr/local/mysql/bin/mysqld /usr/local/cpanel/bin/mysqld; do
        if [ -x "$candidate" ]; then mysql_server_bin="$candidate"; break; fi
    done
    if have_cmd mariadbd; then mysql_server_bin="$(command -v mariadbd)"; fi
    if have_cmd mysqld; then mysql_server_bin="$(command -v mysqld)"; fi
    for svc in mariadb mysql mysqld; do
        if have_cmd systemctl && systemctl is-active --quiet "$svc" 2>/dev/null; then
            db_service_active=true
            [ "$svc" = "mariadb" ] && db_mariadb_hint=true
        fi
    done
    if have_cmd mysql; then mysql_client_hint="$(timeout 5s mysql --version 2>/dev/null)"; fi
    if [ -n "$mysql_server_bin" ] || [ "$db_service_active" = true ] || pgrep -x mysqld >/dev/null 2>&1 || pgrep -x mariadbd >/dev/null 2>&1; then
        if [ -n "$mysql_server_bin" ]; then
            db_version_output="$(timeout 5s "$mysql_server_bin" --version 2>/dev/null)"
        fi
        if [ -z "$db_version_output" ] && have_cmd mysql; then
            # Query server version if local socket authentication permits; otherwise fall back to the client only for type, not version.
            db_version_output="$(timeout 5s mysql -NBe 'SELECT VERSION()' 2>/dev/null)"
        fi
        if printf '%s' "$db_version_output $mysql_client_hint" | grep -qi 'mariadb' || [ "$(basename "${mysql_server_bin:-}")" = "mariadbd" ] || [ "$db_mariadb_hint" = true ]; then
            DB_NAME="MariaDB"
        else
            DB_NAME="MySQL"
        fi
        DB_VERSION="$(printf '%s' "$db_version_output" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
    else
        for candidate in /usr/pgsql-*/bin/postgres /usr/lib/postgresql/*/bin/postgres /usr/sbin/postgres; do
            [ -x "$candidate" ] && { pg_server_bin="$candidate"; break; }
        done
        if [ -n "$pg_server_bin" ] || { have_cmd systemctl && systemctl is-active --quiet postgresql 2>/dev/null; } || pgrep -x postgres >/dev/null 2>&1; then
            DB_NAME="PostgreSQL"
            if [ -n "$pg_server_bin" ]; then
                DB_VERSION="$(timeout 5s "$pg_server_bin" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
            fi
        fi
    fi

    if [ -z "$DB_NAME" ]; then
        add_result "$Category" "Database Server" "N/A" "No common database server (MySQL, MariaDB, PostgreSQL) was detected."
    else
        local db_pending
        db_pending="$(count_pending_matching '^(mysql|mariadb|ea-mysql|postgresql|percona)')"
        if [ "$PENDING_UPDATE_QUERY_STATUS" != "ok" ]; then
            add_result "$Category" "Database Server" "MANUAL" "$DB_NAME ${DB_VERSION:-unknown} detected. Package updates could not be verified because the package query failed." \
                "Database server update status is unknown." \
                "Resolve the package-manager query issue and rerun the audit, or check database updates manually."
        elif [ "$db_pending" -gt 0 ] 2>/dev/null; then
            add_result "$Category" "Database Server" "WARN" "$DB_NAME ${DB_VERSION:-unknown} detected. $db_pending pending database package update(s) found." \
                "A pending database server update was detected." \
                "Review the $DB_NAME changelog (minor/security updates only) and apply during an approved maintenance window; avoid unattended major version upgrades."
        else
            add_result "$Category" "Database Server" "PASS" "$DB_NAME ${DB_VERSION:-unknown} detected. No pending database package updates were detected via $pkg_mgr."
        fi
    fi

    # --------------------------------------------------------
    # OTHER SOFTWARES
    # --------------------------------------------------------
    local uncovered_pattern='^(php|ea-php[0-9]+|alt-php[0-9]+|nginx|apache2|httpd|ea-apache|ea-nginx|litespeed|lsws|mysql|mariadb|ea-mysql|postgresql|percona)'
    local remaining_names=() n pkgname
    for n in "${other_pkg_names[@]}"; do
        pkgname="${n%% *}"
        if ! echo "$pkgname" | grep -qiE "$uncovered_pattern"; then
            remaining_names+=("$n")
        fi
    done

    if [ -z "$pkg_mgr" ]; then
        add_result "$Category" "Other Softwares" "MANUAL" "Unable to determine the package manager in use." \
            "Other installed software update status could not be determined automatically." \
            "Manually review installed software (mail server, SSH, OpenSSL, control panel add-ons, monitoring agents) for pending updates."
    elif [ "$PENDING_UPDATE_QUERY_STATUS" != "ok" ]; then
        add_result "$Category" "Other Softwares" "MANUAL" "Third-party/other package updates could not be verified: ${PENDING_UPDATE_QUERY_ERROR:-package query failed}." \
            "The package query did not complete successfully, so pending updates may have been missed." \
            "Resolve the package-manager query issue and rerun the audit; review vendor repositories and package updates manually if necessary."
    elif [ "${#remaining_names[@]}" -gt 0 ]; then
        local names_joined; names_joined="$(printf '%s, ' "${remaining_names[@]}")"; names_joined="${names_joined%, }"
        local unknown_note=""
        [ "$unknown_origin_updates" -gt 0 ] && unknown_note=" ${unknown_origin_updates} update(s) have unknown origins and require separate manual classification."
        add_result "$Category" "Other Softwares" "WARN" "${#remaining_names[@]} pending third-party/other package update(s) detected: $names_joined.${unknown_note}" \
            "Additional (non-base-OS) software packages have pending updates." \
            "Review and install these pending updates during an approved maintenance window; manually classify updates with unknown origins."
    elif [ "$unknown_origin_updates" -gt 0 ]; then
        local unknown_names_joined
        unknown_names_joined="$(printf '%s, ' "${unknown_origin_pkg_names[@]}")"
        unknown_names_joined="${unknown_names_joined%, }"
        add_result "$Category" "Other Softwares" "MANUAL" "No confirmed third-party updates were classified, but ${unknown_origin_updates} package update(s) have unknown origins: $unknown_names_joined." \
            "The package source could not be identified reliably." \
            "Review repository metadata and classify these packages manually."
    else
        add_result "$Category" "Other Softwares" "PASS" "No additional third-party/other pending package updates were detected."
    fi
}

# ============================================================
# SECTION 3 - SERVER HEALTH
# ============================================================

section_server_health() {
    section_header "SERVER HEALTH"
    local Category="Server Health"

    # --------------------------------------------------------
    # SERVER UPTIME
    # --------------------------------------------------------
    if [ -f /proc/uptime ]; then
        local uptime_seconds uptime_days uptime_hours uptime_minutes boot_time
        uptime_seconds="$(cut -d. -f1 /proc/uptime)"
        uptime_days=$((uptime_seconds / 86400))
        uptime_hours=$(((uptime_seconds % 86400) / 3600))
        uptime_minutes=$(((uptime_seconds % 3600) / 60))
        boot_time="$(uptime -s 2>/dev/null || date -d "@$(( $(date +%s) - uptime_seconds ))" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
        UPTIME_PRETTY="$(uptime -p 2>/dev/null || echo "up ${uptime_days} day(s), ${uptime_hours} hour(s), ${uptime_minutes} minute(s)")"

        if [ "$uptime_seconds" -lt 86400 ]; then
            add_result "$Category" "Server Uptime" "WARN" "Server uptime: ${uptime_days} day(s), ${uptime_hours} hour(s), ${uptime_minutes} minute(s). Last boot: $boot_time." \
                "The server was rebooted within the last 24 hours." \
                "Verify whether the recent server reboot was expected or associated with scheduled maintenance."
        else
            add_result "$Category" "Server Uptime" "PASS" "Server uptime: ${uptime_days} day(s), ${uptime_hours} hour(s), ${uptime_minutes} minute(s). Last boot: $boot_time."
        fi
    else
        add_result "$Category" "Server Uptime" "MANUAL" "Unable to determine server uptime (/proc/uptime not available)." \
            "Server uptime could not be determined automatically." \
            "Manually verify the server uptime and last boot time using the 'uptime' command."
    fi

    # --------------------------------------------------------
    # HTTP UPTIME
    # --------------------------------------------------------
    local web_active=false web_names=""
    for svc in nginx apache2 httpd litespeed lsws; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            web_active=true
            web_names+="$svc "
        fi
    done

    if [ "$web_active" = false ] && ! ss -tln 2>/dev/null | grep -qE ':80 |:443 '; then
        add_result "$Category" "HTTP Uptime" "N/A" "No running web server service or listener was detected on ports 80/443."
    else
        local http_code https_code
        http_code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1/ 2>/dev/null)"
        https_code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1/ 2>/dev/null)"

        if [ "$web_active" = true ] && have_cmd systemctl; then
            local first_web_svc start_ts start_epoch
            first_web_svc="$(echo "$web_names" | awk '{print $1}')"
            start_ts="$(systemctl show -p ActiveEnterTimestamp "$first_web_svc" 2>/dev/null | cut -d= -f2)"
            if [ -n "$start_ts" ] && [ "$start_ts" != "n/a" ]; then
                start_epoch="$(date -d "$start_ts" +%s 2>/dev/null)"
                if [ -n "$start_epoch" ]; then
                    local diff=$(( $(date +%s) - start_epoch ))
                    WEB_SERVER_UPTIME="$(printf '%d-%02d:%02d:%02d' $((diff/86400)) $((diff%86400/3600)) $((diff%3600/60)) $((diff%60)))"
                fi
            fi
        fi

        if [ "$web_active" = false ]; then
            add_result "$Category" "HTTP Uptime" "FAIL" "A listener was found on port 80/443 but no known web server service (${web_names:-none}) is active." \
                "The web server service does not appear to be running as a managed service." \
                "Verify which process is serving HTTP traffic and ensure the web server service starts correctly on boot."
        elif [[ "$http_code" =~ ^[234][0-9][0-9]$ ]] || [[ "$https_code" =~ ^[234][0-9][0-9]$ ]]; then
            add_result "$Category" "HTTP Uptime" "PASS" "Web server(s) active: ${web_names}. Local HTTP response: ${http_code:-none}, HTTPS response: ${https_code:-none}. An HTTP response confirms service reachability only, not that every hosted website is healthy."
        else
            add_result "$Category" "HTTP Uptime" "WARN" "Web server(s) active: ${web_names}. HTTP response: ${http_code:-none}, HTTPS response: ${https_code:-none}." \
                "The web server service is running but did not return a successful HTTP/HTTPS response on localhost." \
                "Review the web server configuration, default vhost, and error logs."
        fi
    fi

    # --------------------------------------------------------
    # CPU USAGE
    # --------------------------------------------------------
    if [ -f /proc/stat ]; then
        local idle1 total1 idle2 total2 diff_idle diff_total cpu_usage
        read -r total1 idle1 <<< "$(awk '/^cpu /{t=0; for(i=2;i<=NF;i++) t+=$i; print t, $5+$6}' /proc/stat)"
        sleep 1
        read -r total2 idle2 <<< "$(awk '/^cpu /{t=0; for(i=2;i<=NF;i++) t+=$i; print t, $5+$6}' /proc/stat)"
        diff_idle=$((idle2 - idle1)); diff_total=$((total2 - total1))

        if [ "$diff_total" -gt 0 ]; then
            cpu_usage=$(( (1000 * (diff_total - diff_idle) / diff_total + 5) / 10 ))
        else
            cpu_usage=0
        fi

        if [ "$cpu_usage" -ge 90 ]; then
            add_result "$Category" "CPU Usage" "FAIL" "CPU usage: ${cpu_usage}%." \
                "Critical CPU utilization was observed during the audit." \
                "Investigate running processes to identify the source of the high CPU utilization (e.g. 'top')."
        elif [ "$cpu_usage" -ge 80 ]; then
            add_result "$Category" "CPU Usage" "WARN" "CPU usage: ${cpu_usage}%." \
                "High CPU utilization was observed during the audit." \
                "Review running processes to determine whether the CPU utilization is expected."
        else
            add_result "$Category" "CPU Usage" "PASS" "CPU usage: ${cpu_usage}%."
        fi
    else
        add_result "$Category" "CPU Usage" "MANUAL" "Unable to determine CPU utilization (/proc/stat not available)." \
            "CPU utilization could not be determined automatically." \
            "Manually review CPU utilization using 'top' or 'mpstat'."
    fi

    # --------------------------------------------------------
    # RAM USAGE
    # Prefer MemAvailable. On older kernels without it, estimate availability
    # from free + buffers + cache + reclaimable slab - shared memory.
    if [ -r /proc/meminfo ]; then
        local mem_values mem_total mem_avail mem_used mem_pct
        mem_values="$(awk '
            /^MemTotal:/ {total=$2}
            /^MemAvailable:/ {available=$2}
            /^MemFree:/ {free_kb=$2}
            /^Buffers:/ {buffers=$2}
            /^Cached:/ {cached=$2}
            /^SReclaimable:/ {reclaim=$2}
            /^Shmem:/ {shmem=$2}
            END {
                if (total <= 0) exit 1
                if (available <= 0) {
                    available=free_kb+buffers+cached+reclaim-shmem
                    if (available < free_kb) available=free_kb
                }
                if (available < 0) available=0
                if (available > total) available=total
                printf "%.0f %.0f\n", total/1024, available/1024
            }
        ' /proc/meminfo 2>/dev/null)"
        if [ -n "$mem_values" ]; then
            read -r mem_total mem_avail <<< "$mem_values"
            mem_used=$((mem_total - mem_avail))
            if [ "$mem_total" -gt 0 ]; then mem_pct=$(( (mem_used * 100) / mem_total )); else mem_pct=0; fi
            local mem_details="RAM usage (estimated using MemAvailable where provided): ${mem_pct}%. Total: ${mem_total} MB; Used: ${mem_used} MB; Available: ${mem_avail} MB."
            if [ "$mem_pct" -ge 90 ]; then
                add_result "$Category" "RAM Usage" "FAIL" "$mem_details" \
                    "Critical memory utilization was detected." \
                    "Investigate processes consuming excessive memory and determine whether additional memory or optimization is required."
            elif [ "$mem_pct" -ge 80 ]; then
                add_result "$Category" "RAM Usage" "WARN" "$mem_details" \
                    "High memory utilization was detected." \
                    "Review memory-consuming processes and monitor the server for sustained high utilization."
            else
                add_result "$Category" "RAM Usage" "PASS" "$mem_details"
            fi
        else
            add_result "$Category" "RAM Usage" "MANUAL" "Unable to parse /proc/meminfo to estimate available memory." \
                "Memory utilization could not be determined reliably." \
                "Review memory utilization using 'free -m' or 'top'."
        fi
    else
        add_result "$Category" "RAM Usage" "MANUAL" "Unable to read /proc/meminfo." \
            "Memory utilization could not be determined automatically." \
            "Review memory utilization using 'free -m' or 'top'."
    fi

    # DISC SPACE USAGE
    if have_cmd df && have_cmd timeout; then
        local df_output df_rc overall="PASS" disk_details="" warn_list="" fail_list=""
        df_output="$(timeout --signal=TERM --kill-after=3s 15s df -kP -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null)"
        df_rc=$?
        if [ -z "$df_output" ] && [ "$df_rc" -eq 1 ]; then
            # Containers may expose only overlay filesystems; retry without excluding overlay.
            df_output="$(timeout --signal=TERM --kill-after=3s 15s df -kP -x tmpfs -x devtmpfs -x squashfs -x efivarfs 2>/dev/null)"
            df_rc=$?
        fi
        if [ "$df_rc" -eq 124 ] || [ "$df_rc" -eq 137 ] || [ "$df_rc" -eq 143 ]; then
            add_result "$Category" "Disc Space Usage" "MANUAL" "Filesystem usage query timed out after 15 seconds." \
                "Disk-space status is unknown; a slow or unreachable mount may have delayed the query." \
                "Check filesystem and remote-mount health, then rerun the audit."
        elif [ "$df_rc" -ne 0 ] || [ -z "$df_output" ]; then
            add_result "$Category" "Disc Space Usage" "MANUAL" "df failed with exit status $df_rc or returned no filesystem data." \
                "Disk-space status could not be determined." \
                "Review 'df -kP' output and filesystem health manually."
        else
            while IFS= read -r line; do
                local fs size_kb used_kb avail_kb usep mount
                read -r fs size_kb used_kb avail_kb usep mount <<< "$line"
                [ -z "$mount" ] && continue
                [[ "${size_kb:-0}" =~ ^[0-9]+$ ]] || continue
                [ "$size_kb" -eq 0 ] && continue
                local total_gb avail_gb used_pct status
                total_gb=$(awk -v s="$size_kb" 'BEGIN{printf "%.1f", s/1024/1024}')
                avail_gb=$(awk -v a="$avail_kb" 'BEGIN{printf "%.1f", a/1024/1024}')
                used_pct="${usep%\%}"
                [[ "$used_pct" =~ ^[0-9]+$ ]] || continue
                if [ "$used_pct" -gt 90 ]; then
                    status="FAIL"; fail_list+="$mount "
                elif [ "$used_pct" -ge 80 ]; then
                    status="WARN"; warn_list+="$mount "
                else
                    status="PASS"
                fi
                disk_details+="$mount Total: ${total_gb}GB, Used: ${used_pct}%, Free: ${avail_gb}GB [$status]; "
                if [ "$status" = "FAIL" ]; then overall="FAIL"; fi
                if [ "$status" = "WARN" ] && [ "$overall" != "FAIL" ]; then overall="WARN"; fi
            done <<< "$(printf '%s\n' "$df_output" | tail -n +2)"
            disk_details="${disk_details%; }"
            if [ -z "$disk_details" ]; then
                add_result "$Category" "Disc Space Usage" "MANUAL" "df returned no parseable filesystem rows." \
                    "Disk-space status could not be evaluated." \
                    "Review 'df -hP' output manually."
            elif [ "$overall" = "PASS" ]; then
                add_result "$Category" "Disc Space Usage" "PASS" "$disk_details"
            elif [ "$overall" = "WARN" ]; then
                add_result "$Category" "Disc Space Usage" "WARN" "$disk_details" \
                    "Low free disk space was detected on: ${warn_list% }." \
                    "Review disk usage and remove unnecessary data or increase available storage."
            else
                add_result "$Category" "Disc Space Usage" "FAIL" "$disk_details" \
                    "Critically low free disk space was detected on: ${fail_list% }." \
                    "Immediately review disk usage on the affected filesystem(s) to prevent service disruption."
            fi
        fi
    else
        add_result "$Category" "Disc Space Usage" "MANUAL" "The df or timeout utility is not available." \
            "Disk space could not be checked with a bounded command." \
            "Manually verify disk space utilization on all filesystems."
    fi

    # INODE USAGE
    if have_cmd df && have_cmd timeout; then
        local inode_output inode_rc inode_overall="PASS" inode_details="" inode_warn="" inode_fail=""
        inode_output="$(timeout --signal=TERM --kill-after=3s 15s df -iP -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null)"
        inode_rc=$?
        if [ -z "$inode_output" ] && [ "$inode_rc" -eq 1 ]; then
            inode_output="$(timeout --signal=TERM --kill-after=3s 15s df -iP -x tmpfs -x devtmpfs -x squashfs -x efivarfs 2>/dev/null)"
            inode_rc=$?
        fi
        if [ "$inode_rc" -eq 124 ] || [ "$inode_rc" -eq 137 ] || [ "$inode_rc" -eq 143 ]; then
            add_result "$Category" "Inode Usage" "MANUAL" "Inode usage query timed out after 15 seconds." \
                "Inode exhaustion status is unknown." \
                "Check filesystem health and inspect 'df -iP' manually."
        elif [ "$inode_rc" -ne 0 ] || [ -z "$inode_output" ]; then
            add_result "$Category" "Inode Usage" "MANUAL" "df -i failed with exit status $inode_rc or returned no filesystem data." \
                "Inode usage could not be determined." \
                "Review 'df -iP' output and filesystem health manually."
        else
            while IFS= read -r line; do
                local ifs inodes iused ifree iuse mount inode_pct inode_status
                read -r ifs inodes iused ifree iuse mount <<< "$line"
                [ -n "$mount" ] || continue
                [[ "${inodes:-}" =~ ^[0-9]+$ ]] || continue
                [ "$inodes" -gt 0 ] || continue
                inode_pct="${iuse%\%}"
                [[ "$inode_pct" =~ ^[0-9]+$ ]] || continue
                if [ "$inode_pct" -gt 90 ]; then
                    inode_status="FAIL"; inode_fail+="$mount "
                elif [ "$inode_pct" -ge 80 ]; then
                    inode_status="WARN"; inode_warn+="$mount "
                else
                    inode_status="PASS"
                fi
                inode_details+="$mount Inodes: $iused/$inodes used (${inode_pct}%) [$inode_status]; "
                if [ "$inode_status" = "FAIL" ]; then inode_overall="FAIL"; fi
                if [ "$inode_status" = "WARN" ] && [ "$inode_overall" != "FAIL" ]; then inode_overall="WARN"; fi
            done <<< "$(printf '%s\n' "$inode_output" | tail -n +2)"
            inode_details="${inode_details%; }"
            if [ -z "$inode_details" ]; then
                add_result "$Category" "Inode Usage" "MANUAL" "df returned no parseable inode rows." \
                    "Inode usage could not be evaluated." \
                    "Review 'df -iP' output manually."
            elif [ "$inode_overall" = "FAIL" ]; then
                add_result "$Category" "Inode Usage" "FAIL" "$inode_details" \
                    "Critical inode utilization was detected on: ${inode_fail% }." \
                    "Identify directories with many small files or increase inode capacity as appropriate."
            elif [ "$inode_overall" = "WARN" ]; then
                add_result "$Category" "Inode Usage" "WARN" "$inode_details" \
                    "High inode utilization was detected on: ${inode_warn% }." \
                    "Review directories with many files and monitor inode usage."
            else
                add_result "$Category" "Inode Usage" "PASS" "$inode_details"
            fi
        fi
    fi

    # EMAIL QUEUE
    # --------------------------------------------------------
    local mail_count="" mta="" mail_rc=0 mail_output="" mail_query_status="ok"
    if have_cmd postqueue; then
        mta="Postfix"
        if have_cmd timeout; then
            mail_output="$(timeout --signal=TERM --kill-after=2s 10s postqueue -p 2>/dev/null)"
            mail_rc=$?
        else
            mail_rc=127
        fi
        if [ "$mail_rc" -eq 0 ]; then
            mail_count="$(printf '%s\n' "$mail_output" | grep -c '^[A-F0-9]')"
        else
            mail_query_status="error"
        fi
    elif have_cmd exim; then
        mta="Exim"
        if have_cmd timeout; then
            mail_output="$(timeout --signal=TERM --kill-after=2s 10s exim -bpc 2>/dev/null)"
            mail_rc=$?
            mail_count="$(printf '%s' "$mail_output" | tr -d '[:space:]')"
        else
            mail_rc=127
        fi
        if [ "$mail_rc" -ne 0 ] || [[ ! "$mail_count" =~ ^[0-9]+$ ]]; then
            mail_query_status="error"
        fi
    elif have_cmd mailq; then
        mta="sendmail/mailq"
        if have_cmd timeout; then
            mail_output="$(timeout --signal=TERM --kill-after=2s 10s mailq 2>/dev/null)"
            mail_rc=$?
        else
            mail_rc=127
        fi
        if [ "$mail_rc" -eq 0 ]; then
            mail_count="$(printf '%s\n' "$mail_output" | grep -cE '^[A-Za-z0-9]+[[:space:]]+[0-9]+[[:space:]]')"
        else
            mail_query_status="error"
        fi
    fi

    if [ -z "$mta" ]; then
        add_result "$Category" "Email Queue" "N/A" "No mail transfer agent (Postfix, Exim, sendmail) was detected."
    elif [ "$mail_query_status" != "ok" ]; then
        add_result "$Category" "Email Queue" "MANUAL" "$mta queue could not be checked successfully (command exit status: $mail_rc)." \
            "The queue size is unknown; a failed command or timeout must not be treated as an empty queue." \
            "Check the MTA service and run its queue command manually; verify command availability and permissions."
    else
        mail_count=${mail_count:-0}
        if [ "$mail_count" -gt 100 ] 2>/dev/null; then
            add_result "$Category" "Email Queue" "FAIL" "$mta queue contains $mail_count message(s)." \
                "A critically large mail queue was detected, which may indicate a spam or delivery issue." \
                "Investigate the mail queue immediately for spam, misconfiguration, or delivery failures."
        elif [ "$mail_count" -gt 20 ] 2>/dev/null; then
            add_result "$Category" "Email Queue" "WARN" "$mta queue contains $mail_count message(s)." \
                "An elevated mail queue size was detected." \
                "Review the mail queue for stuck or undeliverable messages."
        else
            add_result "$Category" "Email Queue" "PASS" "$mta queue contains $mail_count message(s)."
        fi
    fi

    # --------------------------------------------------------
    # IP REPUTATION
    # --------------------------------------------------------
    local public_ips=""
    if have_cmd ip; then
        public_ips="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -Ev '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' | sort -u | tr '\n' ' ')"
    fi
    if [ -z "$public_ips" ] && have_cmd curl; then
        local fallback_ip
        fallback_ip="$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null)"
        if [[ "$fallback_ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
            public_ips="$fallback_ip"
        fi
    fi

    if [ -n "$public_ips" ]; then
        PRIMARY_PUBLIC_IP="$(echo "$public_ips" | awk '{print $1}')"
        add_result "$Category" "IP Reputation" "MANUAL" "Public IP address(es): ${public_ips% }." \
            "IP reputation/blacklist status requires manual verification." \
            "Check the listed public IP address(es) using MXToolbox Blacklist Check and review any reported blacklist listings."
    else
        add_result "$Category" "IP Reputation" "MANUAL" "No public IPv4 address was detected directly on the server network interfaces." \
            "The server may be behind NAT or use an external public IP address." \
            "Determine the server's external public IP address and check it using MXToolbox Blacklist Check."
    fi
}

# ============================================================
# SECTION 4 - BACKUP
# ============================================================

find_newest_file() {
    # $1 = path; echoes "epoch|path" of newest file, or nothing
    [ -e "$1" ] || return
    find "$1" -type f -printf '%T@|%p\n' 2>/dev/null | sort -rn | head -1
}

section_backup() {
    section_header "BACKUP"
    local Category="Backup"

    # --------------------------------------------------------
    # LOCAL BACKUP
    # --------------------------------------------------------
    LOCAL_BACKUP_PATHS=()
    local local_evidence=""

    if [ -f /etc/cpbackup.conf ] && grep -qi "^BACKUPENABLE=yes" /etc/cpbackup.conf 2>/dev/null; then
        local_evidence+="cPanel backup enabled (/etc/cpbackup.conf); "
        [ -d /backup ] && LOCAL_BACKUP_PATHS+=("/backup")
    fi
    for p in /backup /home/backup /root/backups /var/backups/local; do
        if [ -d "$p" ] && [ -n "$(find "$p" -maxdepth 3 -type f 2>/dev/null | head -1)" ]; then
            local_evidence+="Backup files found under $p; "
            LOCAL_BACKUP_PATHS+=("$p")
        fi
    done
    if [ -d /usr/local/jetbackup ] || [ -d /etc/jetbackup5 ]; then
        local_evidence+="JetBackup installed; "
        [ -d /backup ] && LOCAL_BACKUP_PATHS+=("/backup")
    fi
    if have_cmd rsnapshot && [ -f /etc/rsnapshot.conf ]; then
        local_evidence+="rsnapshot configured; "
        local rs_root
        rs_root="$(grep -m1 -E '^snapshot_root' /etc/rsnapshot.conf 2>/dev/null | awk '{print $2}')"
        [ -n "$rs_root" ] && LOCAL_BACKUP_PATHS+=("$rs_root")
    fi
    if have_cmd borg && [ -d /root/.config/borg ]; then
        local_evidence+="BorgBackup configured; "
    fi

    if [ -n "$local_evidence" ]; then
        add_result "$Category" "Local Backup" "PASS" "${local_evidence%; }"
    else
        add_result "$Category" "Local Backup" "FAIL" "No local backup solution or backup files were detected in common locations." \
            "No local backup mechanism was found." \
            "Implement a local backup solution (e.g. cPanel Backup, JetBackup, rsnapshot, Borg) with an appropriate retention policy."
    fi

    # --------------------------------------------------------
    # REMOTE BACKUP
    # --------------------------------------------------------
    local remote_evidence=""
    if [ -f /root/.config/rclone/rclone.conf ] || [ -f "$HOME/.config/rclone/rclone.conf" ]; then
        remote_evidence+="rclone remote(s) configured; "
    fi
    if [ -f /root/.s3cfg ]; then
        remote_evidence+="s3cmd (S3) configured; "
    fi
    if [ -d /etc/jetbackup5 ] && grep -rqiE '"type":\s*"(s3|sftp|ftp|backblaze|googledrive)"' /etc/jetbackup5 2>/dev/null; then
        remote_evidence+="JetBackup remote destination configured; "
    fi
    if [ -f /etc/cpbackup.conf ] && grep -qiE '^(FTP|SFTP|CPREMOTE)' /etc/cpbackup.conf 2>/dev/null; then
        remote_evidence+="cPanel remote backup destination configured; "
    fi
    if crontab -l 2>/dev/null | grep -qiE 'rsync .*(-e ssh| ssh ).*@'; then
        remote_evidence+="Cron job syncing to a remote host via rsync/ssh detected; "
    fi
    if mount 2>/dev/null | grep -qiE 'type (nfs|cifs|fuse.sshfs)'; then
        remote_evidence+="Remote filesystem (NFS/CIFS/SSHFS) mounted; "
    fi

    if [ -n "$remote_evidence" ]; then
        add_result "$Category" "Remote Backup" "PASS" "${remote_evidence%; }"
    else
        add_result "$Category" "Remote Backup" "FAIL" "No off-site/remote backup destination (rclone, S3, SFTP, JetBackup remote, mounted remote share) was detected." \
            "Backups, if present, are not being copied off-site." \
            "Configure an off-site/remote backup destination (S3, SFTP, or a secondary datacenter) in addition to local backups."
    fi

    # --------------------------------------------------------
    # DAILY / WEEKLY / MONTHLY BACKUP
    # --------------------------------------------------------
    local cron_backup_daily=false cron_backup_weekly=false cron_backup_monthly=false
    if [ -f /etc/cpbackup.conf ]; then
        grep -qi "^BACKUP_DAILY_ENABLE=yes\|^BACKUPENABLE=yes" /etc/cpbackup.conf 2>/dev/null && cron_backup_daily=true
        grep -qi "^BACKUP_WEEKLY_ENABLE=yes" /etc/cpbackup.conf 2>/dev/null && cron_backup_weekly=true
        grep -qi "^BACKUP_MONTHLY_ENABLE=yes" /etc/cpbackup.conf 2>/dev/null && cron_backup_monthly=true
    fi
    [ -n "$(find /etc/cron.daily -iname '*backup*' 2>/dev/null)" ] && cron_backup_daily=true
    [ -n "$(find /etc/cron.weekly -iname '*backup*' 2>/dev/null)" ] && cron_backup_weekly=true
    [ -n "$(find /etc/cron.monthly -iname '*backup*' 2>/dev/null)" ] && cron_backup_monthly=true
    if crontab -l 2>/dev/null | grep -qi backup; then
        cron_backup_daily=true
    fi

    if [ "$cron_backup_daily" = true ]; then
        add_result "$Category" "Daily Backup" "PASS" "Evidence of a daily backup schedule was found (cron.daily / crontab / backup config)."
    else
        add_result "$Category" "Daily Backup" "MANUAL" "No clear evidence of a daily backup schedule was found automatically." \
            "Daily backup schedule could not be confirmed." \
            "Manually verify that daily backups are scheduled and completing successfully."
    fi

    if [ "$cron_backup_weekly" = true ]; then
        add_result "$Category" "Weekly Backup" "PASS" "Evidence of a weekly backup schedule was found (cron.weekly / backup config)."
    else
        add_result "$Category" "Weekly Backup" "MANUAL" "No clear evidence of a weekly backup schedule was found automatically." \
            "Weekly backup schedule could not be confirmed." \
            "Manually verify whether weekly backup retention is configured and required."
    fi

    if [ "$cron_backup_monthly" = true ]; then
        add_result "$Category" "Monthly Backup" "PASS" "Evidence of a monthly backup schedule was found (cron.monthly / backup config)."
    else
        add_result "$Category" "Monthly Backup" "MANUAL" "No clear evidence of a monthly backup schedule was found automatically." \
            "Monthly backup schedule could not be confirmed." \
            "Manually verify whether monthly backup retention is configured and required."
    fi

    # --------------------------------------------------------
    # RECENT LAST BACKUP / SIZE OF LAST BACKUP
    # --------------------------------------------------------
    local search_paths=()
    if [ "${#LOCAL_BACKUP_PATHS[@]}" -gt 0 ]; then
        search_paths=("${LOCAL_BACKUP_PATHS[@]}")
    else
        search_paths=(/backup /home/backup /root/backups)
    fi

    local newest="" newest_path="" newest_epoch=0
    for p in "${search_paths[@]}"; do
        local result
        result="$(find_newest_file "$p")"
        [ -z "$result" ] && continue
        local epoch path
        epoch="${result%%|*}"
        path="${result#*|}"
        epoch="${epoch%.*}"
        if [ "$epoch" -gt "$newest_epoch" ] 2>/dev/null; then
            newest_epoch="$epoch"
            newest_path="$path"
        fi
    done

    if [ -z "$newest_path" ]; then
        add_result "$Category" "Recent Last Backup" "FAIL" "No backup files could be located in known backup locations to determine recency." \
            "No recent backup could be identified." \
            "Verify that backups are running and stored in a discoverable location."
        add_result "$Category" "Size Of Last Backup" "N/A" "No backup file was identified to measure."
    else
        local now age_days last_date
        now="$(date +%s)"
        age_days=$(( (now - newest_epoch) / 86400 ))
        last_date="$(date -d "@$newest_epoch" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"

        if [ "$age_days" -gt 30 ]; then
            add_result "$Category" "Recent Last Backup" "FAIL" "Most recent backup file: $newest_path, dated $last_date (${age_days} day(s) old)." \
                "The most recent backup is more than 30 days old." \
                "Investigate the backup job immediately; backups may not be completing."
        elif [ "$age_days" -gt 7 ]; then
            add_result "$Category" "Recent Last Backup" "WARN" "Most recent backup file: $newest_path, dated $last_date (${age_days} day(s) old)." \
                "The most recent backup is more than 7 days old." \
                "Verify that the backup schedule is running as expected."
        else
            add_result "$Category" "Recent Last Backup" "PASS" "Most recent backup file: $newest_path, dated $last_date (${age_days} day(s) old)."
        fi

        local size_human
        size_human="$(du -sh "$newest_path" 2>/dev/null | awk '{print $1}')"
        add_result "$Category" "Size Of Last Backup" "INFO" "Size of most recent backup file ($newest_path): ${size_human:-unknown}."
    fi
}

# ============================================================
# SECTION 5 - SOFTWARE LIFE TIME
# ============================================================

test_product_lifecycle() {
    local check="$1" product="$2" version="$3"
    if [ -z "$version" ]; then
        add_result "Software Life Time" "$check" "N/A" "No supported $check detected."
        [ "$check" = "Operating System" ] && OS_LIFECYCLE_LABEL="Unknown"
        return
    fi
    local info status_val eol
    info="$(lookup_lifecycle "$product" "$version")"
    if [ -z "$info" ]; then
        add_result "Software Life Time" "$check" "INFO" "$product $version was detected but no lifecycle information exists in the local database."
        [ "$check" = "Operating System" ] && OS_LIFECYCLE_LABEL="Unknown"
        return
    fi
    local lifecycle="${info%%|*}" lifecycle_note="" lifecycle_issue="" lifecycle_recommendation=""
    eol="${info#*|}"
    [ -z "$eol" ] && eol="Not yet announced by the vendor"
    evaluate_lifecycle_reference "$lifecycle" "$eol"
    status_val="$LIFECYCLE_EVALUATED_STATUS"
    lifecycle_note="$LIFECYCLE_EVALUATED_NOTE"
    case "$status_val" in
        WARN)
            lifecycle_issue="$product $version is outside full active support, is limited to security fixes, or requires confirmation of extended-support entitlement."
            lifecycle_recommendation="Verify the applicable vendor support tier and security-patch coverage; plan an upgrade to a fully supported release where appropriate."
            ;;
        FAIL)
            lifecycle_issue="$product $version is listed as end-of-life or has passed its listed security-support end date."
            lifecycle_recommendation="Plan and test migration to a vendor-supported release; verify application compatibility and backups before upgrading."
            ;;
        INFO)
            lifecycle_issue="No lifecycle status is defined for this product/version in the script's local reference table."
            lifecycle_recommendation="Verify lifecycle status and any extended-support entitlement with the vendor."
            ;;
    esac
    add_result "Software Life Time" "$check" "$status_val" "$product $version - $lifecycle. Lifecycle reference: $eol.$lifecycle_note" "$lifecycle_issue" "$lifecycle_recommendation"
    [ "$check" = "Operating System" ] && OS_LIFECYCLE_LABEL="$lifecycle"
}

section_software_lifetime() {
    section_header "SOFTWARE LIFE TIME"

    # CONTROL PANEL
    if [ "$CP_NAME" = "Plesk" ]; then
        local plesk_major
        plesk_major="$(echo "$CP_VERSION" | grep -oE '^[0-9]+\.[0-9]+')"
        test_product_lifecycle "Control Panel" "Plesk" "$plesk_major"
    elif [ -n "$CP_NAME" ]; then
        add_result "Software Life Time" "Control Panel" "INFO" "$CP_NAME uses a continuous/rolling release model with no fixed end-of-life date. Ensure automatic updates are enabled."
    else
        add_result "Software Life Time" "Control Panel" "N/A" "No control panel detected."
    fi

    # OPERATING SYSTEM
    local os_product="$OS_ID"
    case "$OS_ID" in
        ubuntu) os_product="Ubuntu" ;;
        debian) os_product="Debian" ;;
        almalinux) os_product="AlmaLinux" ;;
        rocky) os_product="Rocky" ;;
        rhel) os_product="RHEL" ;;
        centos) os_product="CentOS" ;;
        cloudlinux) os_product="CloudLinux" ;;
        ol|oracle) os_product="Oracle Linux" ;;
    esac
    local os_ver_major="$OS_VERSION_ID"
    if [[ "$OS_ID" =~ ^(almalinux|rocky|rhel|centos|cloudlinux|ol|oracle)$ ]]; then
        os_ver_major="${OS_VERSION_ID%%.*}"
    fi
    test_product_lifecycle "Operating System" "$os_product" "$os_ver_major"

    # CMS lifecycle: the static lifecycle database does not certify upstream CMS releases.
    # Core update status is summarized under Software Updates; extensions are not inventoried.
    if [ "${#CMS_FINDINGS[@]}" -eq 0 ]; then
        if [ "$CMS_SCAN_STATUS" = "incomplete" ]; then
            add_result "Software Life Time" "CMS Lifecycle" "MANUAL" "CMS lifecycle could not be assessed because filesystem discovery was incomplete. ${CMS_SCAN_NOTE}"
        else
            add_result "Software Life Time" "CMS Lifecycle" "N/A" "No verified WordPress/Joomla installations were discovered in the configured scan roots."
        fi
    else
        add_result "Software Life Time" "CMS Lifecycle" "MANUAL" "${#CMS_FINDINGS[@]} verified CMS installation(s) found. CMS core update currency is summarized under Software Updates; plugin/theme/extension lifecycle is not verified." \
            "CMS component lifecycle and extension support coverage are not fully verified automatically." \
            "Review vendor support policy and update status for each CMS core and all installed plugins, themes, and extensions."
    fi

    # SOFTWARE STACK (PHP + Database + Web Server)
    local stack_lines=()
    if [ "${#PHP_VERSIONS[@]}" -gt 0 ]; then
        for v in "${PHP_VERSIONS[@]}"; do
            local info status_val eol
            info="$(lookup_lifecycle "PHP" "$v")"
            if [ -n "$info" ]; then
                eol="${info#*|}"; [ -z "$eol" ] && eol="Not yet announced"
                evaluate_lifecycle_reference "${info%%|*}" "$eol"
                status_val="$LIFECYCLE_EVALUATED_STATUS"
                stack_lines+=("[$status_val] PHP $v - ${info%%|*} (Lifecycle reference: $eol${LIFECYCLE_EVALUATED_NOTE})")
            else
                stack_lines+=("[N/A] PHP $v - no lifecycle data")
            fi
        done
    fi
    if [ -n "$DB_NAME" ] && [ -n "$DB_VERSION" ]; then
        local db_major; db_major="$(echo "$DB_VERSION" | grep -oE '^[0-9]+\.[0-9]+')"
        local info; info="$(lookup_lifecycle "$DB_NAME" "$db_major")"
        if [ -n "$info" ]; then
            local eol="${info#*|}"; [ -z "$eol" ] && eol="Not yet announced"
            evaluate_lifecycle_reference "${info%%|*}" "$eol"
            local db_lifecycle_status="$LIFECYCLE_EVALUATED_STATUS"
            stack_lines+=("[$db_lifecycle_status] $DB_NAME $DB_VERSION - ${info%%|*} (Lifecycle reference: $eol${LIFECYCLE_EVALUATED_NOTE})")
        else
            stack_lines+=("[N/A] $DB_NAME $DB_VERSION - no lifecycle data")
        fi
    fi
    if [ -n "$WEBSERVER_NAME" ]; then
        stack_lines+=("[INFO] $WEBSERVER_NAME ${WEBSERVER_VERSION:-unknown} - rolling release, no fixed EOL")
    fi

    if [ "${#stack_lines[@]}" -eq 0 ]; then
        add_result "Software Life Time" "Software Stack" "N/A" "No PHP, database, or web server component was detected."
    else
        local worst="PASS" unknown_stack=false known_stack=false
        for l in "${stack_lines[@]}"; do
            if [[ "$l" == "[FAIL]"* ]]; then
                worst="FAIL"
            elif [[ "$l" == "[WARN]"* ]] && [ "$worst" != "FAIL" ]; then
                worst="WARN"
            elif [[ "$l" == "[N/A]"* ]]; then
                unknown_stack=true
            elif [[ "$l" == "[PASS]"* ]]; then
                known_stack=true
            fi
        done
        if [ "$worst" = "PASS" ] && [ "$unknown_stack" = true ]; then
            worst="MANUAL"
        elif [ "$worst" = "PASS" ] && [ "$known_stack" = false ]; then
            worst="INFO"
        fi
        local joined; joined="$(printf '%s; ' "${stack_lines[@]}")"
        add_result "Software Life Time" "Software Stack" "$worst" "${joined%; }"
    fi
}

# ============================================================
# SECTION 6 - PROACTIVE DEFENCE
# ============================================================

section_proactive_defence() {
    section_header "PROACTIVE DEFENCE"
    local Category="Proactive Defence"

    # --------------------------------------------------------
    # /tmp SECURITY
    local tmp_target="" tmp_opts=""
    if have_cmd findmnt; then
        tmp_target="$(findmnt -n -o TARGET -T /tmp 2>/dev/null)"
        tmp_opts="$(findmnt -n -o OPTIONS -T /tmp 2>/dev/null)"
    fi
    if [ -z "$tmp_target" ] || [ -z "$tmp_opts" ]; then
        add_result "$Category" "/tmp Security" "MANUAL" "Could not determine the effective mount and options for /tmp." \
            "/tmp hardening could not be verified." \
            "Review 'findmnt -T /tmp' and configure /tmp isolation and options appropriate to the operating environment."
    else
        local tmp_missing=() opt
        for opt in noexec nosuid nodev; do
            case ",$tmp_opts," in
                *",$opt,"*) ;;
                *) tmp_missing+=("$opt") ;;
            esac
        done
        if [ "$tmp_target" != "/tmp" ]; then
            add_result "$Category" "/tmp Security" "WARN" "/tmp resolves to mount '$tmp_target'; it is not a dedicated /tmp mount. Missing hardening flags (where applicable): ${tmp_missing[*]:-none}." \
                "A separate /tmp filesystem was not detected." \
                "Assess whether a dedicated /tmp mount is appropriate; ensure noexec,nosuid,nodev options where compatible."
        elif [ "${#tmp_missing[@]}" -eq 0 ]; then
            add_result "$Category" "/tmp Security" "PASS" "/tmp is a dedicated mount with required noexec,nosuid,nodev options."
        else
            add_result "$Category" "/tmp Security" "WARN" "/tmp is mounted with one or more missing hardening flags: ${tmp_missing[*]}." \
                "/tmp is missing recommended mount hardening options." \
                "Review application compatibility and remount /tmp with noexec,nosuid,nodev where appropriate."
        fi
    fi

    # REBOOT PROCEDURE
    # --------------------------------------------------------
    add_result "$Category" "Reboot Procedure" "MANUAL" "Server reboot procedure requires manual verification." \
        "The documented reboot procedure was not verified during the audit." \
        "Review the server's documented reboot procedure before scheduling a reboot."

    # --------------------------------------------------------
    # IP RDNS
    # --------------------------------------------------------
    if [ -z "$PRIMARY_PUBLIC_IP" ]; then
        add_result "$Category" "IP RDNS" "N/A" "Primary public IP address could not be determined."
    elif have_cmd dig; then
        local ptr
        ptr="$(timeout --signal=TERM --kill-after=1s 5s dig +time=2 +tries=1 +short -x "$PRIMARY_PUBLIC_IP" 2>/dev/null | sed 's/\.$//')"
        if [ -n "$ptr" ]; then
            RDNS_PTR="$ptr"
            add_result "$Category" "IP RDNS" "PASS" "$PRIMARY_PUBLIC_IP resolves to '$ptr'."
        else
            add_result "$Category" "IP RDNS" "WARN" "No PTR (reverse DNS) record found for $PRIMARY_PUBLIC_IP." \
                "The server's primary public IP address does not have a reverse DNS (PTR) record configured." \
                "Configure a reverse DNS (PTR) record for the server's primary public IP address."
        fi
    else
        add_result "$Category" "IP RDNS" "MANUAL" "The 'dig' command is not available to check reverse DNS for $PRIMARY_PUBLIC_IP." \
            "Reverse DNS could not be verified automatically." \
            "Manually verify the PTR record for $PRIMARY_PUBLIC_IP."
    fi

    # --------------------------------------------------------
    # MALWARE SCAN (review of scan report)
    # --------------------------------------------------------
    if [ -d /usr/local/imunify360-venv ] || have_cmd imunify360-agent; then
        add_result "$Category" "Malware Scan" "MANUAL" "Imunify360 was detected; the latest malware scan result and scan completion time were not verified by this script." \
            "Scanner presence does not prove that the latest scan completed cleanly." \
            "Review Imunify360's malware results, current protection status, and last scan activity in its management interface."
    elif have_cmd clamscan && [ -f /var/log/clamav/clamscan.log ]; then
        add_result "$Category" "Malware Scan" "MANUAL" "ClamAV is installed. Last scan log: $(date -r /var/log/clamav/clamscan.log '+%Y-%m-%d %H:%M' 2>/dev/null)." \
            "The malware scan results require administrative verification." \
            "Review the malware scan report and confirm that no threats or suspicious items were detected."
    elif have_cmd maldet; then
        add_result "$Category" "Malware Scan" "MANUAL" "Linux Malware Detect (maldet) is installed." \
            "The malware scan results require administrative verification." \
            "Run a full scan and review the malware scan report for detected threats."
    else
        add_result "$Category" "Malware Scan" "MANUAL" "No malware scanner was detected on this server." \
            "No malware scan report is available to review." \
            "Run a malware scan (installing a scanner such as ClamAV, Imunify360, or maldet if needed) and review the resulting report for threats."
    fi

    # --------------------------------------------------------
    # ROOTKIT CHECK (review of scan report)
    # --------------------------------------------------------
    if have_cmd rkhunter; then
        local rk_log_note=""
        [ -f /var/log/rkhunter.log ] && rk_log_note=" Last log: $(date -r /var/log/rkhunter.log '+%Y-%m-%d %H:%M' 2>/dev/null)."
        add_result "$Category" "Rootkit Check" "MANUAL" "rkhunter is installed.${rk_log_note}" \
            "Rootkit scan results require administrative verification." \
            "Review the malware scan report / rkhunter log for warnings after running 'rkhunter --update && rkhunter --check'."
    elif have_cmd chkrootkit; then
        add_result "$Category" "Rootkit Check" "MANUAL" "chkrootkit is installed." \
            "Rootkit scan results require administrative verification." \
            "Review the malware scan report / chkrootkit output for warnings."
    else
        add_result "$Category" "Rootkit Check" "MANUAL" "No rootkit scanner was detected on this server." \
            "No rootkit scan report is available to review." \
            "Run a rootkit scan (installing rkhunter or chkrootkit if needed) and review the resulting report for warnings."
    fi

    # --------------------------------------------------------
    # SSH ROOT ACCESS SECURITY
    # Use sshd's effective configuration (including Include/Match processing).
    # Do not infer the effective value from the first raw config line.
    # --------------------------------------------------------
    local permit_root="" sshd_effective="" sshd_rc=1
    if [ "$IS_ROOT" = true ] && have_cmd sshd; then
        sshd_effective="$(sshd -T 2>/dev/null)"
        sshd_rc=$?
        if [ "$sshd_rc" -eq 0 ]; then
            permit_root="$(awk 'tolower($1)=="permitrootlogin" {print tolower($2); exit}' <<< "$sshd_effective")"
        fi
    fi

    if [ -z "$permit_root" ]; then
        add_result "$Category" "SSH Root Access Security" "MANUAL" "Could not determine the effective PermitRootLogin setting using 'sshd -T'." \
            "SSH root-login policy could not be conclusively classified; raw configuration parsing may miss Include or Match rules." \
            "Run 'sshd -T | grep ^permitrootlogin' as root and review the effective SSH daemon configuration."
    else
        case "$permit_root" in
            no)
                add_result "$Category" "SSH Root Access Security" "PASS" "Effective PermitRootLogin is 'no'. Direct root login over SSH is disabled."
                ;;
            prohibit-password|without-password|forced-commands-only)
                add_result "$Category" "SSH Root Access Security" "WARN" "Effective PermitRootLogin is '$permit_root'; some forms of direct root SSH access remain permitted." \
                    "Direct root access is not fully disabled." \
                    "Prefer 'PermitRootLogin no' and require administrators to use named accounts with sudo, if compatible with operational requirements."
                ;;
            yes)
                add_result "$Category" "SSH Root Access Security" "FAIL" "Effective PermitRootLogin is 'yes'." \
                    "Direct root login over SSH is permitted, potentially including password authentication depending on other SSH settings." \
                    "Set 'PermitRootLogin no' and use a named administrative account with sudo, after confirming access and recovery arrangements."
                ;;
            *)
                add_result "$Category" "SSH Root Access Security" "MANUAL" "Unrecognized effective PermitRootLogin value: $permit_root." \
                    "SSH root-login policy could not be conclusively classified." \
                    "Review the effective SSH daemon configuration and validate the setting against the installed OpenSSH version."
                ;;
        esac
    fi

    # --------------------------------------------------------
    # PHP FUNCTIONS SECURITY
    # Inspect every discoverable PHP CLI binary, but do not claim that this
    # proves web SAPI/FPM settings: pool-level and per-directory overrides can differ.
    # --------------------------------------------------------
    local dangerous_funcs=(exec system shell_exec passthru popen proc_open pcntl_exec show_source)
    local php_bins=() php_bin php_disabled php_version php_label
    if have_cmd php; then
        php_bins+=("$(command -v php)")
    fi
    for php_bin in /opt/cpanel/ea-php*/root/usr/bin/php /opt/plesk/php/*/bin/php /usr/bin/php[0-9]*; do
        [ -x "$php_bin" ] && [ -f "$php_bin" ] && php_bins+=("$php_bin")
    done
    if [ "${#php_bins[@]}" -gt 0 ]; then
        mapfile -t php_bins < <(printf '%s\n' "${php_bins[@]}" | sort -u)
        local php_check_count=0 php_unchecked_count=0 php_missing_summary="" php_checked_summary="" php_rc
        for php_bin in "${php_bins[@]}"; do
            php_disabled="$(timeout --signal=TERM --kill-after=1s 5s "$php_bin" -r 'echo ini_get("disable_functions");' 2>/dev/null)"
            php_rc=$?
            if [ "$php_rc" -ne 0 ]; then
                php_unchecked_count=$((php_unchecked_count + 1))
                continue
            fi
            php_version="$(timeout --signal=TERM --kill-after=1s 5s "$php_bin" -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null)"
            php_rc=$?
            if [ "$php_rc" -ne 0 ] || [ -z "$php_version" ]; then
                php_unchecked_count=$((php_unchecked_count + 1))
                continue
            fi
            php_label="${php_version} ($php_bin)"
            php_checked_summary+="$php_label; "
            php_check_count=$((php_check_count + 1))
            local missing_for_bin=() f
            for f in "${dangerous_funcs[@]}"; do
                if ! grep -qw -- "$f" <<< "$php_disabled"; then
                    missing_for_bin+=("$f")
                fi
            done
            if [ "${#missing_for_bin[@]}" -gt 0 ]; then
                php_missing_summary+="$php_label: ${missing_for_bin[*]}; "
            fi
        done

        if [ -n "$php_missing_summary" ]; then
            add_result "$Category" "PHP Functions Security" "WARN" "One or more discovered PHP CLI configurations have commonly abused functions enabled: ${php_missing_summary%; }. Unchecked PHP executable(s): $php_unchecked_count." \
                "The CLI configurations checked do not disable all listed functions; additional CLI binary checks may have failed, and web SAPI settings may differ." \
                "Review disable_functions for each PHP version and the corresponding PHP-FPM/Apache configuration before changing settings; verify application compatibility first."
        elif [ "$php_check_count" -eq 0 ] || [ "$php_unchecked_count" -gt 0 ]; then
            add_result "$Category" "PHP Functions Security" "MANUAL" "PHP CLI checks completed for $php_check_count executable(s); $php_unchecked_count executable(s) could not be inspected successfully. ${php_checked_summary%; }" \
                "PHP function restrictions could not be verified." \
                "Inspect each PHP version's configuration and its PHP-FPM/Apache runtime configuration manually."
        else
            add_result "$Category" "PHP Functions Security" "MANUAL" "All commonly abused functions are disabled in the discovered PHP CLI configuration(s): ${php_checked_summary%; }. Web SAPI/FPM pool and per-directory overrides were not verified." \
                "CLI configuration alone does not prove that the same restrictions apply to websites." \
                "Verify disable_functions in the active PHP-FPM pools or Apache PHP SAPI and any per-directory overrides before marking this control fully compliant."
        fi
    elif compgen -G '/opt/cpanel/ea-php*' >/dev/null || compgen -G '/opt/plesk/php/*' >/dev/null || [ -d /etc/php ]; then
        add_result "$Category" "PHP Functions Security" "MANUAL" "PHP configuration directories were detected, but no PHP CLI executable was found for inspection." \
            "PHP function restrictions could not be verified automatically." \
            "Locate the installed PHP executables and inspect disable_functions in the corresponding web SAPI/FPM configuration."
    else
        add_result "$Category" "PHP Functions Security" "N/A" "No PHP executable or common PHP configuration directory was detected."
    fi

    # --------------------------------------------------------
    # ROOT PASSWORD HEALTH
    # --------------------------------------------------------
    if [ "$IS_ROOT" != true ] || ! have_cmd chage; then
        add_result "$Category" "Root Password Health" "MANUAL" "Root privileges (and 'chage') are required to verify root password age." \
            "Root password age could not be verified." \
            "Re-run this audit as root, or manually run 'chage -l root' and 'passwd -S root'."
    else
        local pw_status lock_note=""
        pw_status="$(passwd -S root 2>/dev/null | awk '{print $2}')"
        [ "$pw_status" = "L" ] && lock_note=" (account is currently locked)"

        if [ "$pw_status" = "NP" ]; then
            add_result "$Category" "Root Password Health" "FAIL" "The root account has no password set." \
                "An empty root password is a critical security risk." \
                "Set a strong root password immediately or lock the account and use sudo exclusively."
        else
            local last_change
            last_change="$(chage -l root 2>/dev/null | grep "Last password change" | awk -F: '{print $2}' | sed 's/^[[:space:]]*//')"

            if [ -z "$last_change" ] || [ "$last_change" = "never" ]; then
                add_result "$Category" "Root Password Health" "WARN" "Unable to determine when the root password was last changed (recorded as '${last_change:-unknown}').${lock_note}" \
                    "The root password age could not be confirmed." \
                    "Verify and rotate the root password; passwords should be updated at least every 90 days."
            else
                local last_epoch age_days
                last_epoch="$(date -d "$last_change" +%s 2>/dev/null)"
                if [ -z "$last_epoch" ]; then
                    add_result "$Category" "Root Password Health" "MANUAL" "Unable to parse root password last-change date: $last_change.${lock_note}" \
                        "Password age could not be verified automatically." \
                        "Manually run 'chage -l root' to verify the password was changed within the last 90 days."
                else
                    age_days=$(( ( $(date +%s) - last_epoch ) / 86400 ))
                    if [ "$age_days" -gt 90 ]; then
                        add_result "$Category" "Root Password Health" "WARN" "Root password was last changed on $last_change (${age_days} day(s) ago) - more than 90 days.${lock_note}" \
                            "The root account password has not been updated within 90 days." \
                            "Update the root password now, and rotate it at least every 90 days going forward."
                    else
                        add_result "$Category" "Root Password Health" "PASS" "Root password was last changed on $last_change (${age_days} day(s) ago) - within the 90-day policy.${lock_note}"
                    fi
                fi
            fi
        fi
    fi
}

# ============================================================
# RUN AUDIT CHECKS
# ============================================================

echo "============================================================"
echo " LINUX SERVER AUDIT"
echo "============================================================"
echo ""
echo "Server  : $HOSTNAME_VAL"
echo "Started : $AUDIT_START_TIME"
if [ "$IS_ROOT" != true ]; then
    echo ""
    echo "NOTE: Not running as root. Some checks (package updates, root"
    echo "      password health, full cron review) will be limited or MANUAL."
fi

section_threat_protection
section_software_updates
section_server_health
section_backup
section_software_lifetime
section_proactive_defence

# ============================================================
# AUDIT SUMMARY
# ============================================================

AUDIT_END_TIME="$(date '+%Y-%m-%d %H:%M:%S')"

section_header "LINUX SERVER AUDIT REPORT"
echo ""
echo "Server     : $HOSTNAME_VAL"
echo "Started    : $AUDIT_START_TIME"
echo "Completed  : $AUDIT_END_TIME"
echo ""
printf "%-20s %-32s %-8s %s\n" "CATEGORY" "CHECK" "STATUS" "DETAILS"
printf "%-20s %-32s %-8s %s\n" "--------" "-----" "------" "-------"
while IFS=$'\t' read -r cat chk stat det issue recommendation; do
    printf "%-20s %-32s %-8s %s\n" "$cat" "$chk" "$stat" "${det:0:120}"
done < "$RESULTS_FILE"

section_header "SUMMARY"
echo ""
echo "PASS   : $PASS_COUNT"
echo "WARN   : $WARN_COUNT"
echo "FAIL   : $FAIL_COUNT"
echo "MANUAL : $MANUAL_COUNT"
echo "N/A    : $NA_COUNT"
echo "INFO   : $INFO_COUNT"
echo ""

if write_txt_report "$OUTPUT_TXT_FILE"; then
    echo "Text summary report written to: $OUTPUT_TXT_FILE"
else
    echo "ERROR: Audit findings were printed, but the text report could not be written to: $OUTPUT_TXT_FILE" >&2
fi
