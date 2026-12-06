#!/usr/bin/env bash
#
# ============================================================
# Linux Server Audit Script
# ============================================================
#
# DESCRIPTION:
#   Performs a read-only audit of a Linux server and reports
#   PASS, WARN, FAIL, INFO, MANUAL, or N/A findings with
#   recommendations.
#
# USAGE:
#   sudo bash LinuxServerAudit.sh
#
# ============================================================

set -uo pipefail

# ============================================================
# INITIALIZATION
# ============================================================

AUDIT_START_TIME="$(date '+%Y-%m-%d %H:%M:%S')"
HOSTNAME_VAL="$(hostname 2>/dev/null || echo "unknown")"

# Output Files
OUTPUT_TXT_FILE="${1:-audit-report-$(hostname -s 2>/dev/null || echo server)-$(date +%Y%m%d-%H%M%S).txt}"
FULL_LOG_FILE="audit-detailed-$(hostname -s 2>/dev/null || echo server)-$(date +%Y%m%d-%H%M%S).log"

# Capture all script output to the detailed log file for the parser plugin
exec > >(tee "$FULL_LOG_FILE")

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
RESULTS_FILE="$(mktemp /tmp/audit_results.XXXXXX)"
trap 'rm -f "$RESULTS_FILE"' EXIT

PASS_COUNT=0; WARN_COUNT=0; FAIL_COUNT=0
MANUAL_COUNT=0; NA_COUNT=0; INFO_COUNT=0

IS_ROOT=false
if [ "$(id -u)" -eq 0 ]; then
    IS_ROOT=true
fi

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
    C_GREEN="\033[0;32m"; C_YELLOW="\033[0;33m"; C_RED="\033[0;31m"
    C_CYAN="\033[0;36m"; C_GRAY="\033[0;90m"; C_RESET="\033[0m"
else
    C_GREEN=""; C_YELLOW=""; C_RED=""; C_CYAN=""; C_GRAY=""; C_RESET=""
fi

# ============================================================
# SOFTWARE INVENTORY
# ============================================================

OS_ID=""; OS_VERSION_ID=""; OS_PRETTY=""
CP_NAME=""; CP_VERSION=""
PHP_VERSIONS=()
WEBSERVER_NAME=""; WEBSERVER_VERSION=""
DB_NAME=""; DB_VERSION=""
CMS_FINDINGS=()
LOCAL_BACKUP_PATHS=()
PRIMARY_PUBLIC_IP=""
RDNS_PTR=""
UPTIME_PRETTY=""
WEB_SERVER_UPTIME=""
SYSTEM_TYPE=""
OS_LIFECYCLE_LABEL=""

# ============================================================
# HELPER FUNCTIONS
# ============================================================

have_cmd() {
    command -v "$1" >/dev/null 2>&1
}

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
    echo -e "Status         : ${color}${status}${C_RESET}"
    [ -n "$details" ]        && echo "Details        : $details"
    [ -n "$issue" ]          && echo "Issue          : $issue"
    [ -n "$recommendation" ] && echo "Recommendation : $recommendation"

    local flat_details="${details//$'\n'/ | }"
    printf '%s\t%s\t%s\t%s\n' "$category" "$check" "$status" "$flat_details" >> "$RESULTS_FILE"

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
            while IFS=$'\t' read -r rcat rchk rstat rdet; do
                [ "$rcat" != "$cat" ] && continue
                printf '%-24s: %s - %s\n' "$rchk" "$(status_word "$rstat")" "$rdet"
            done < "$RESULTS_FILE"
            echo ""
        done

        echo "Audit Complete!"
        echo "Generated : $(date '+%Y-%m-%d %H:%M:%S')"
    } > "$out_path"
}

# ------------------------------------------------------------
# SOFTWARE LIFECYCLE DATABASE
# ------------------------------------------------------------
declare -A LIFECYCLE_DB=(
    ["Ubuntu:24.04"]="Supported|2029-04-25"
    ["Ubuntu:22.04"]="Supported|2027-04-01"
    ["Ubuntu:20.04"]="Security Fixes Only|2025-05-31"
    ["Ubuntu:18.04"]="End of Life|2023-05-31"
    ["Debian:12"]="Supported|2028-06-30"
    ["Debian:11"]="Security Fixes Only|2026-08-01"
    ["Debian:10"]="End of Life|2024-06-30"
    ["AlmaLinux:9"]="Supported|2032-05-31"
    ["AlmaLinux:8"]="Supported|2029-05-31"
    ["Rocky:9"]="Supported|2032-05-31"
    ["Rocky:8"]="Supported|2029-05-31"
    ["RHEL:9"]="Supported|2032-05-31"
    ["RHEL:8"]="Supported|2029-05-31"
    ["CentOS:7"]="End of Life|2024-06-30"
    ["CentOS:8"]="End of Life|2021-12-31"
    ["PHP:8.4"]="Supported|2028-12-31"
    ["PHP:8.3"]="Security Fixes Only|2027-12-31"
    ["PHP:8.2"]="Security Fixes Only|2026-12-31"
    ["PHP:8.1"]="End of Life|2025-12-31"
    ["PHP:8.0"]="End of Life|2023-11-26"
    ["PHP:7.4"]="End of Life|2022-11-28"
    ["PHP:7.3"]="End of Life|2021-12-06"
    ["PHP:7.2"]="End of Life|2020-11-30"
    ["MariaDB:11.8"]="Supported|2030-06-01"
    ["MariaDB:11.4"]="LTS|2029-05-29"
    ["MariaDB:10.11"]="LTS|2028-02-16"
    ["MariaDB:10.6"]="LTS|2026-07-06"
    ["MySQL:9.4"]="LTS|2032-07-31"
    ["MySQL:8.4"]="LTS|2032-04-30"
    ["MySQL:8.0"]="End of Life|2026-07-31"
    ["MySQL:5.7"]="End of Life|2023-10-31"
    ["Plesk:18.0"]="Supported|"
)

lifecycle_status_from_text() {
    case "$1" in
        Supported|LTS) echo "PASS" ;;
        "Security Fixes Only") echo "WARN" ;;
        "End of Life") echo "FAIL" ;;
        *) echo "INFO" ;;
    esac
}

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

    local fw_found=""
    if have_cmd firewall-cmd; then fw_found="firewalld"
    elif have_cmd ufw; then fw_found="UFW"
    elif have_cmd nft; then fw_found="nftables"
    elif have_cmd iptables; then fw_found="iptables"
    elif [ -d /etc/csf ] && [ -f /etc/csf/csf.conf ]; then fw_found="ConfigServer Firewall (CSF)"
    fi

    if [ -n "$fw_found" ]; then
        add_result "$Category" "System Firewall" "PASS" "$fw_found is installed on this server."
    else
        add_result "$Category" "System Firewall" "FAIL" "No firewall utility (firewalld, UFW, nftables, iptables, CSF) is installed on this server." \
            "No host-based firewall software is installed." \
            "Install a firewall (firewalld, UFW, or CSF) and configure appropriate rules."
    fi

    local malware_found=""
    if [ -d /usr/local/imunify360-venv ] || have_cmd imunify360-agent; then malware_found="Imunify360"
    elif have_cmd maldet || [ -d /usr/local/maldetect ]; then malware_found="Linux Malware Detect (maldet)"
    elif have_cmd clamscan || have_cmd freshclam || systemctl list-unit-files 2>/dev/null | grep -qi clamav; then malware_found="ClamAV"
    elif have_cmd cxs; then malware_found="CXS (CloudLinux)"
    fi

    if [ -n "$malware_found" ]; then
        add_result "$Category" "Malware Scanner" "PASS" "$malware_found was detected on this server."
    else
        add_result "$Category" "Malware Scanner" "FAIL" "No malware scanner (ClamAV, Imunify360, maldet, CXS) was detected." \
            "The server has no malware scanning solution installed." \
            "Install a malware scanner such as ClamAV, Imunify360, or Linux Malware Detect and schedule regular scans."
    fi

    local fld_found=""
    if systemctl is-active --quiet fail2ban 2>/dev/null; then fld_found="fail2ban (active)"
    elif have_cmd sshguard && systemctl is-active --quiet sshguard 2>/dev/null; then fld_found="sshguard (active)"
    elif pgrep -x lfd >/dev/null 2>&1 || [ -f /etc/csf/csf.conf ]; then fld_found="ConfigServer Firewall (LFD)"
    elif [ -d /usr/local/cpanel ] && pgrep -f cphulkd >/dev/null 2>&1; then fld_found="cPHulk (cPanel)"
    fi

    if [ -n "$fld_found" ]; then
        add_result "$Category" "Failed Login Detection" "PASS" "$fld_found was detected protecting against brute-force login attempts."
    else
        add_result "$Category" "Failed Login Detection" "FAIL" "No failed login/brute-force protection was detected." \
            "The server has no automated protection against repeated failed login attempts." \
            "Install and configure fail2ban (or an equivalent) to detect and block brute-force login attempts."
    fi

    local waf_found=""
    if have_cmd imunify360-agent; then waf_found="Imunify360 WAF"
    elif have_cmd apachectl && apachectl -M 2>/dev/null | grep -qi security2_module; then waf_found="ModSecurity (Apache)"
    elif have_cmd apache2ctl && apache2ctl -M 2>/dev/null | grep -qi security2_module; then waf_found="ModSecurity (Apache)"
    elif have_cmd nginx && nginx -V 2>&1 | grep -qi modsecurity; then waf_found="ModSecurity (nginx)"
    elif [ -d /etc/csf ] && [ -f /etc/csf/csf.conf ] && grep -qi "^WAF" /etc/csf/csf.conf 2>/dev/null; then waf_found="ConfigServer WAF"
    fi

    if [ -n "$waf_found" ]; then
        add_result "$Category" "Web App Firewall" "PASS" "$waf_found was detected."
    else
        add_result "$Category" "Web App Firewall" "FAIL" "No web application firewall (ModSecurity, Imunify360 WAF, CSF WAF) was detected." \
            "Web applications on this server are not protected by a WAF." \
            "Install ModSecurity (with the OWASP Core Rule Set) or an equivalent WAF for the web server in use."
    fi

    local rootkit_found="" rootkit_last=""
    if have_cmd rkhunter; then
        rootkit_found="rkhunter"
        if [ -f /var/log/rkhunter.log ]; then rootkit_last=" Last log: $(date -r /var/log/rkhunter.log '+%Y-%m-%d %H:%M' 2>/dev/null)."; fi
    elif have_cmd chkrootkit; then
        rootkit_found="chkrootkit"
    fi

    if [ -n "$rootkit_found" ]; then
        add_result "$Category" "Rootkit Scanner" "PASS" "$rootkit_found is installed.${rootkit_last}"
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
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_VERSION_ID="${VERSION_ID:-unknown}"
        OS_PRETTY="${PRETTY_NAME:-$OS_ID $OS_VERSION_ID}"
    fi
}

detect_pkg_manager() {
    if have_cmd apt-get; then echo "apt"
    elif have_cmd dnf; then echo "dnf"
    elif have_cmd yum; then echo "yum"
    elif have_cmd zypper; then echo "zypper"
    else echo ""
    fi
}

PENDING_ALL_PKGS=()
PENDING_ALL_ORIGIN=()

is_os_origin() {
    local o="$(echo "${1:-}" | tr '[:upper:]' '[:lower:]')"
    case "$o" in
        debian*|ubuntu*) return 0 ;;
        baseos|appstream|extras|updates|base|os|rhel*|centos*|ol[0-9]*|codeready*|almalinux*|rocky*) return 0 ;;
        *) return 1 ;;
    esac
}

count_pending_matching() {
    local pattern="$1" count=0 i
    if [ "${#PENDING_ALL_PKGS[@]}" -gt 0 ]; then
        for i in "${!PENDING_ALL_PKGS[@]}"; do
            if echo "${PENDING_ALL_PKGS[$i]}" | grep -qiE "$pattern"; then count=$((count + 1)); fi
        done
    fi
    echo "$count"
}

compute_pending_updates() {
    local pkg_mgr="$1"
    PENDING_ALL_PKGS=()
    PENDING_ALL_ORIGIN=()
    case "$pkg_mgr" in
        apt)
            local line pkgname originpart origin
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                pkgname="$(echo "$line" | awk '{print $2}')"
                originpart="$(echo "$line" | sed -n 's/.*(\([^)]*\)).*/\1/p' | awk '{print $2}')"
                origin="${originpart%%:*}"
                [ -z "$origin" ] && origin="unknown"
                PENDING_ALL_PKGS+=("$pkgname"); PENDING_ALL_ORIGIN+=("$origin")
            done < <(apt-get -s dist-upgrade 2>/dev/null | grep '^Inst ')
            ;;
        dnf|yum)
            local line pkgname repo
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                pkgname="$(echo "$line" | awk '{print $1}')"
                repo="$(echo "$line" | awk '{print $3}')"
                [ -z "$repo" ] && repo="unknown"
                PENDING_ALL_PKGS+=("$pkgname"); PENDING_ALL_ORIGIN+=("$repo")
            done < <("$pkg_mgr" -q check-update 2>/dev/null | grep -E '^\S+\.\S+\s')
            ;;
        zypper)
            local line pkgname
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                pkgname="$(echo "$line" | awk -F'|' '{gsub(/^ +| +$/,"",$3); print $3}')"
                [ -z "$pkgname" ] && continue
                PENDING_ALL_PKGS+=("$pkgname"); PENDING_ALL_ORIGIN+=("unknown")
            done < <(zypper -q lu 2>/dev/null | grep '|')
            ;;
    esac
}

section_software_updates() {
    section_header "SOFTWARE UPDATES"
    local Category="Software Updates"
    local pkg_mgr="$(detect_pkg_manager)"

    if [ -x /usr/local/cpanel/cpanel ]; then
        CP_NAME="cPanel"
        CP_VERSION="$(/usr/local/cpanel/cpanel -V 2>/dev/null | head -1)"
        add_result "$Category" "Control Panel" "MANUAL" "cPanel/WHM detected. Version: ${CP_VERSION:-unknown}." \
            "cPanel update status requires verification in WHM." \
            "Log in to WHM and confirm the update preferences and automatic updates."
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
        add_result "$Category" "Control Panel" "N/A" "No control panel was detected."
    fi

    detect_os
    compute_pending_updates "$pkg_mgr"

    local os_updates=0 other_updates=0 other_pkg_names=()
    if [ "${#PENDING_ALL_PKGS[@]}" -gt 0 ]; then
        for i in "${!PENDING_ALL_PKGS[@]}"; do
            if is_os_origin "${PENDING_ALL_ORIGIN[$i]}"; then os_updates=$((os_updates + 1))
            else
                other_updates=$((other_updates + 1))
                other_pkg_names+=("${PENDING_ALL_PKGS[$i]} (${PENDING_ALL_ORIGIN[$i]})")
            fi
        done
    fi

    if [ -z "$pkg_mgr" ]; then
        add_result "$Category" "Operating System" "MANUAL" "Unable to determine package manager (${OS_PRETTY:-unknown OS})." \
            "Pending operating system update count could not be determined automatically." \
            "Manually check for pending OS updates."
    elif [ "$os_updates" -gt 0 ] 2>/dev/null; then
        add_result "$Category" "Operating System" "WARN" "$os_updates pending OS package update(s) detected via $pkg_mgr on ${OS_PRETTY:-this system}." \
            "Pending operating system package updates were detected." \
            "Review and install pending OS updates during an approved maintenance window."
    else
        add_result "$Category" "Operating System" "PASS" "No pending OS package updates detected via $pkg_mgr on ${OS_PRETTY:-this system}."
    fi

    PHP_VERSIONS=()
    if have_cmd php; then PHP_VERSIONS+=("$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null)"); fi
    if [ -d /opt/cpanel ]; then
        while IFS= read -r d; do [ -n "$d" ] && PHP_VERSIONS+=("$(echo "$d" | grep -oE '[0-9]+' | sed 's/^\(.\)\(.*\)/\1.\2/')"); done < <(find /opt/cpanel -maxdepth 1 -type d -name 'ea-php*' 2>/dev/null | sed 's#.*/ea-php##')
    fi
    if [ -d /etc/php ]; then
        while IFS= read -r v; do [ -n "$v" ] && PHP_VERSIONS+=("$v"); done < <(find /etc/php -maxdepth 1 -mindepth 1 -type d 2>/dev/null | xargs -n1 basename 2>/dev/null)
    fi
    if [ "${#PHP_VERSIONS[@]}" -gt 0 ]; then
        mapfile -t PHP_VERSIONS < <(printf '%s\n' "${PHP_VERSIONS[@]}" | sed '/^$/d' | sort -u)
    fi

    if [ "${#PHP_VERSIONS[@]}" -eq 0 ]; then
        add_result "$Category" "PHP" "N/A" "No PHP installation was detected."
    else
        local php_list="$(printf '%s, ' "${PHP_VERSIONS[@]}")"
        php_list="${php_list%, }"
        local php_pending="$(count_pending_matching '^php')"
        
        if [ "$php_pending" -gt 0 ] 2>/dev/null; then
            add_result "$Category" "PHP" "WARN" "PHP version(s) detected: $php_list. $php_pending pending package update(s) detected." \
                "Pending PHP package updates were detected." \
                "Review and install pending PHP updates during an approved maintenance window."
        else
            add_result "$Category" "PHP" "PASS" "PHP version(s) detected: $php_list. No pending PHP package updates detected."
        fi
    fi

    CMS_FINDINGS=()
    local search_roots=(/var/www /home/*/public_html /usr/share/nginx/html)
    while IFS= read -r wp_file; do
        [ -z "$wp_file" ] && continue
        local wp_dir="$(dirname "$wp_file")"
        local wp_ver="$(grep -m1 "wp_version = " "$wp_dir/wp-includes/version.php" 2>/dev/null | grep -oE "'[0-9.]+'" | tr -d "'")"
        CMS_FINDINGS+=("WordPress|$wp_dir|${wp_ver:-unknown}")
    done < <(timeout 20 find "${search_roots[@]}" -maxdepth 4 -iname "wp-config.php" 2>/dev/null)

    while IFS= read -r joomla_file; do
        [ -z "$joomla_file" ] && continue
        CMS_FINDINGS+=("Joomla|$(dirname "$joomla_file")|unknown")
    done < <(timeout 20 find "${search_roots[@]}" -maxdepth 4 -iname "configuration.php" 2>/dev/null)

    if [ "${#CMS_FINDINGS[@]}" -eq 0 ]; then
        add_result "$Category" "CMS" "MANUAL" "No common CMS (WordPress, Joomla) was auto-detected in standard locations." \
            "CMS presence/update status requires manual verification." \
            "Review malware scan reports for any CMS installations and confirm they are up to date."
    else
        local cms_details=""
        for f in "${CMS_FINDINGS[@]}"; do cms_details+="${f//|/ - }; "; done
        add_result "$Category" "CMS" "MANUAL" "${#CMS_FINDINGS[@]} CMS installation(s) detected: ${cms_details%; }" \
            "CMS core/plugin update status requires manual verification." \
            "Log in to each CMS admin dashboard, and verify that the core, themes, and plugins are up to date."
    fi

    if have_cmd nginx; then WEBSERVER_NAME="nginx"; WEBSERVER_VERSION="$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
    elif have_cmd apache2; then WEBSERVER_NAME="Apache"; WEBSERVER_VERSION="$(apache2 -v 2>/dev/null | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+')"
    elif have_cmd httpd; then WEBSERVER_NAME="Apache"; WEBSERVER_VERSION="$(httpd -v 2>/dev/null | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+')"
    elif [ -d /usr/local/lsws ]; then WEBSERVER_NAME="LiteSpeed"
    fi

    if [ -z "$WEBSERVER_NAME" ]; then
        add_result "$Category" "Web Server" "N/A" "No common web server was detected."
    else
        local ws_pending="$(count_pending_matching '^(nginx|apache2|httpd)')"
        if [ "$ws_pending" -gt 0 ] 2>/dev/null; then
            add_result "$Category" "Web Server" "WARN" "$WEBSERVER_NAME ${WEBSERVER_VERSION:-} detected. Pending package update(s) found." \
                "A pending web server update was detected." \
                "Review and install the pending web server update."
        else
            add_result "$Category" "Web Server" "PASS" "$WEBSERVER_NAME ${WEBSERVER_VERSION:-} detected. No pending updates found."
        fi
    fi

    if have_cmd mariadb; then
        DB_NAME="MariaDB"
        DB_VERSION="$(mariadb --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
    elif have_cmd mysql; then
        if mysql --version 2>/dev/null | grep -qi mariadb; then DB_NAME="MariaDB"
        else DB_NAME="MySQL"; fi
        DB_VERSION="$(mysql --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
    elif have_cmd psql; then
        DB_NAME="PostgreSQL"
        DB_VERSION="$(psql --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1)"
    fi

    if [ -z "$DB_NAME" ]; then
        add_result "$Category" "Database Server" "N/A" "No common database server was detected."
    else
        local db_pending="$(count_pending_matching '^(mysql|mariadb|postgresql|percona)')"
        if [ "$db_pending" -gt 0 ] 2>/dev/null; then
            add_result "$Category" "Database Server" "WARN" "$DB_NAME ${DB_VERSION:-unknown} detected. $db_pending pending update(s) found." \
                "A pending database server update was detected." \
                "Apply minor/security updates during maintenance; avoid unattended major upgrades."
        else
            add_result "$Category" "Database Server" "PASS" "$DB_NAME ${DB_VERSION:-unknown} detected. No pending updates found."
        fi
    fi

    local uncovered_pattern='^(php|nginx|apache2|httpd|mysql|mariadb|postgresql|percona)'
    local remaining_names=()
    for n in "${other_pkg_names[@]}"; do
        if ! echo "${n%% *}" | grep -qiE "$uncovered_pattern"; then remaining_names+=("$n"); fi
    done

    if [ -z "$pkg_mgr" ]; then
        add_result "$Category" "Other Softwares" "MANUAL" "Unable to determine the package manager." \
            "Other installed software update status requires manual verification." \
            "Manually review installed software for pending updates."
    elif [ "${#remaining_names[@]}" -gt 0 ]; then
        local names_joined="$(printf '%s, ' "${remaining_names[@]}")"
        names_joined="${names_joined%, }"
        
        add_result "$Category" "Other Softwares" "WARN" "${#remaining_names[@]} pending third-party/other update(s): $names_joined." \
            "Additional (non-base-OS) software packages have pending updates." \
            "Review and install these pending updates."
    else
        add_result "$Category" "Other Softwares" "PASS" "No additional third-party/other pending updates detected."
    fi
}

# ============================================================
# SECTION 3 - SERVER HEALTH
# ============================================================

section_server_health() {
    section_header "SERVER HEALTH"
    local Category="Server Health"

    if [ -f /proc/uptime ]; then
        local uptime_seconds="$(cut -d. -f1 /proc/uptime)"
        local uptime_days=$((uptime_seconds / 86400))
        local uptime_hours=$(((uptime_seconds % 86400) / 3600))
        local uptime_minutes=$(((uptime_seconds % 3600) / 60))
        local boot_time="$(uptime -s 2>/dev/null || date -d "@$(( $(date +%s) - uptime_seconds ))" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
        UPTIME_PRETTY="$(uptime -p 2>/dev/null || echo "up ${uptime_days} day(s), ${uptime_hours} hour(s), ${uptime_minutes} minute(s)")"

        if [ "$uptime_seconds" -lt 86400 ]; then
            add_result "$Category" "Server Uptime" "WARN" "Server uptime: ${uptime_days} day(s), ${uptime_hours} hour(s), ${uptime_minutes} minute(s). Last boot: $boot_time." \
                "The server was rebooted within the last 24 hours." \
                "Verify whether the recent server reboot was expected."
        else
            add_result "$Category" "Server Uptime" "PASS" "Server uptime: ${uptime_days} day(s), ${uptime_hours} hour(s), ${uptime_minutes} minute(s). Last boot: $boot_time."
        fi
    else
        add_result "$Category" "Server Uptime" "MANUAL" "Unable to determine server uptime." \
            "Server uptime could not be determined automatically." \
            "Manually verify server uptime using 'uptime'."
    fi

    local web_active=false web_names=""
    for svc in nginx apache2 httpd litespeed lsws; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            web_active=true; web_names+="$svc "
        fi
    done

    if [ "$web_active" = false ] && ! ss -tln 2>/dev/null | grep -qE ':80 |:443 '; then
        add_result "$Category" "HTTP Uptime" "N/A" "No running web server service or listener was detected on ports 80/443."
    else
        local http_code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1/ 2>/dev/null)"
        local https_code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1/ 2>/dev/null)"

        if [ "$web_active" = true ] && have_cmd systemctl; then
            local start_ts="$(systemctl show -p ActiveEnterTimestamp "$(echo "$web_names" | awk '{print $1}')" 2>/dev/null | cut -d= -f2)"
            if [ -n "$start_ts" ] && [ "$start_ts" != "n/a" ]; then
                local start_epoch="$(date -d "$start_ts" +%s 2>/dev/null)"
                if [ -n "$start_epoch" ]; then
                    local diff=$(( $(date +%s) - start_epoch ))
                    WEB_SERVER_UPTIME="$(printf '%d-%02d:%02d:%02d' $((diff/86400)) $((diff%86400/3600)) $((diff%3600/60)) $((diff%60)))"
                fi
            fi
        fi

        if [ "$web_active" = false ]; then
            add_result "$Category" "HTTP Uptime" "FAIL" "Listener found on 80/443 but no known web service active." \
                "Web server not running as a managed service." \
                "Verify HTTP serving process and ensure proper service startup."
        elif [[ "$http_code" =~ ^[23] ]] || [[ "$https_code" =~ ^[23] ]]; then
            add_result "$Category" "HTTP Uptime" "PASS" "Web server(s) active: ${web_names}. HTTP/HTTPS OK."
        else
            add_result "$Category" "HTTP Uptime" "WARN" "Web server(s) active: ${web_names}. HTTP response: ${http_code:-none}." \
                "Web service running but returned unsuccessful response on localhost." \
                "Review web server configuration and error logs."
        fi
    fi

    if [ -f /proc/stat ]; then
        local idle1 total1 idle2 total2 cpu_usage
        read -r total1 idle1 <<< "$(awk '/^cpu /{t=0; for(i=2;i<=NF;i++) t+=$i; print t, $5+$6}' /proc/stat)"
        sleep 1
        read -r total2 idle2 <<< "$(awk '/^cpu /{t=0; for(i=2;i<=NF;i++) t+=$i; print t, $5+$6}' /proc/stat)"
        local diff_idle=$((idle2 - idle1)) diff_total=$((total2 - total1))
        if [ "$diff_total" -gt 0 ]; then cpu_usage=$(( (1000 * (diff_total - diff_idle) / diff_total + 5) / 10 ))
        else cpu_usage=0; fi

        if [ "$cpu_usage" -ge 90 ]; then
            add_result "$Category" "CPU Usage" "FAIL" "CPU usage: ${cpu_usage}%." "Critical CPU utilization." "Investigate processes."
        elif [ "$cpu_usage" -ge 80 ]; then
            add_result "$Category" "CPU Usage" "WARN" "CPU usage: ${cpu_usage}%." "High CPU utilization." "Review expected load."
        else
            add_result "$Category" "CPU Usage" "PASS" "CPU usage: ${cpu_usage}%."
        fi
    else
        add_result "$Category" "CPU Usage" "MANUAL" "Unable to determine CPU utilization." "Manual review required." "Use top."
    fi

    if have_cmd free; then
        local mem_total="$(free -m | awk '/^Mem:/{print $2}')"
        local mem_avail="$(free -m | awk '/^Mem:/{print $7}')"
        [ -z "$mem_avail" ] && mem_avail="$(free -m | awk '/^Mem:/{print $4}')"
        local mem_used=$((mem_total - mem_avail))
        local mem_pct=0
        [ "$mem_total" -gt 0 ] && mem_pct=$(( (mem_used * 100) / mem_total ))

        local mem_details="RAM usage: ${mem_pct}%. Total: ${mem_total}MB; Used: ${mem_used}MB; Available: ${mem_avail}MB."
        if [ "$mem_pct" -ge 90 ]; then
            add_result "$Category" "RAM Usage" "FAIL" "$mem_details" "Critical memory utilization." "Investigate high RAM processes."
        elif [ "$mem_pct" -ge 80 ]; then
            add_result "$Category" "RAM Usage" "WARN" "$mem_details" "High memory utilization." "Monitor memory consumption."
        else
            add_result "$Category" "RAM Usage" "PASS" "$mem_details"
        fi
    else
        add_result "$Category" "RAM Usage" "MANUAL" "Unable to determine RAM." "Manual review required." "Use free -m."
    fi

    if have_cmd df; then
        local overall="PASS" disk_details="" warn_list="" fail_list=""
        while IFS= read -r line; do
            local fs size_kb used_kb avail_kb usep mount
            read -r fs size_kb used_kb avail_kb usep mount <<< "$line"
            [ -z "$mount" ] || [ "${size_kb:-0}" -eq 0 ] 2>/dev/null && continue
            local total_gb=$(awk -v s="$size_kb" 'BEGIN{printf "%.1f", s/1024/1024}')
            local avail_gb=$(awk -v a="$avail_kb" 'BEGIN{printf "%.1f", a/1024/1024}')
            local used_pct="${usep%\%}"
            local status="PASS"

            if [ "$used_pct" -gt 90 ]; then status="FAIL"; fail_list+="$mount "
            elif [ "$used_pct" -ge 80 ]; then status="WARN"; warn_list+="$mount "
            fi
            disk_details+="$mount Total: ${total_gb}GB, Used: ${used_pct}%, Free: ${avail_gb}GB [$status]; "
            if [ "$status" = "FAIL" ]; then overall="FAIL"; fi
            if [ "$status" = "WARN" ] && [ "$overall" != "FAIL" ]; then overall="WARN"; fi
        done < <(df -kP -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | tail -n +2)

        if [ "$overall" = "PASS" ]; then add_result "$Category" "Disc Space Usage" "PASS" "${disk_details%; }"
        elif [ "$overall" = "WARN" ]; then
            add_result "$Category" "Disc Space Usage" "WARN" "${disk_details%; }" "Low free disk space on: ${warn_list% }." "Clear space."
        else
            add_result "$Category" "Disc Space Usage" "FAIL" "${disk_details%; }" "Critically low disk space on: ${fail_list% }." "Act immediately."
        fi
    else
        add_result "$Category" "Disc Space Usage" "MANUAL" "Unable to determine disk space." "Manual verify required." "Use df -h."
    fi

    local mail_count="" mta=""
    if have_cmd postqueue; then mta="Postfix"; mail_count="$(postqueue -p 2>/dev/null | grep -c '^[A-F0-9]' )"
    elif have_cmd exim; then mta="Exim"; mail_count="$(exim -bpc 2>/dev/null | tr -d '[:space:]')"
    elif have_cmd mailq; then mta="sendmail/mailq"; mail_count="$(mailq 2>/dev/null | grep -c '^[A-Za-z0-9]' )"
    fi

    if [ -z "$mta" ]; then
        add_result "$Category" "Email Queue" "N/A" "No MTA detected."
    else
        mail_count=${mail_count:-0}
        if [ "$mail_count" -gt 100 ] 2>/dev/null; then add_result "$Category" "Email Queue" "FAIL" "$mta queue: $mail_count message(s)." "Critical spam issue possible." "Review queue immediately."
        elif [ "$mail_count" -gt 20 ] 2>/dev/null; then add_result "$Category" "Email Queue" "WARN" "$mta queue: $mail_count message(s)." "Elevated mail queue." "Review for stuck messages."
        else add_result "$Category" "Email Queue" "PASS" "$mta queue: $mail_count message(s)."
        fi
    fi

    local public_ips=""
    if have_cmd ip; then public_ips="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -Ev '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' | sort -u | tr '\n' ' ')"; fi
    if [ -z "$public_ips" ] && have_cmd curl; then
        local fallback_ip="$(curl -s --max-time 5 https://api.ipify.org 2>/dev/null)"
        if [[ "$fallback_ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then public_ips="$fallback_ip"; fi
    fi

    if [ -n "$public_ips" ]; then
        PRIMARY_PUBLIC_IP="$(echo "$public_ips" | awk '{print $1}')"
        add_result "$Category" "IP Reputation" "MANUAL" "Public IP(s): ${public_ips% }." "Verify RBL blacklist status." "Check MXToolbox."
    else
        add_result "$Category" "IP Reputation" "MANUAL" "No public IPv4 detected directly." "Server may be behind NAT." "Find external IP and check."
    fi
}

# ============================================================
# SECTION 4 - BACKUP
# ============================================================

find_newest_file() {
    [ -e "$1" ] || return
    find "$1" -type f -printf '%T@|%p\n' 2>/dev/null | sort -rn | head -1
}

section_backup() {
    section_header "BACKUP"
    local Category="Backup"

    LOCAL_BACKUP_PATHS=()
    local local_evidence=""

    if [ -f /etc/cpbackup.conf ] && grep -qi "^BACKUPENABLE=yes" /etc/cpbackup.conf 2>/dev/null; then
        local_evidence+="cPanel backup enabled; "; [ -d /backup ] && LOCAL_BACKUP_PATHS+=("/backup")
    fi
    for p in /backup /home/backup /root/backups /var/backups/local; do
        if [ -d "$p" ] && [ -n "$(find "$p" -maxdepth 3 -type f 2>/dev/null | head -1)" ]; then
            local_evidence+="Backup files found under $p; "; LOCAL_BACKUP_PATHS+=("$p")
        fi
    done
    if [ -d /usr/local/jetbackup ] || [ -d /etc/jetbackup5 ]; then local_evidence+="JetBackup installed; "; [ -d /backup ] && LOCAL_BACKUP_PATHS+=("/backup"); fi
    if have_cmd rsnapshot && [ -f /etc/rsnapshot.conf ]; then
        local_evidence+="rsnapshot configured; "
        local rs_root="$(grep -m1 -E '^snapshot_root' /etc/rsnapshot.conf 2>/dev/null | awk '{print $2}')"
        [ -n "$rs_root" ] && LOCAL_BACKUP_PATHS+=("$rs_root")
    fi
    if have_cmd borg && [ -d /root/.config/borg ]; then local_evidence+="BorgBackup configured; "; fi

    if [ -n "$local_evidence" ]; then add_result "$Category" "Local Backup" "PASS" "${local_evidence%; }"
    else add_result "$Category" "Local Backup" "FAIL" "No local backup found." "Missing local backups." "Implement local backup."
    fi

    local remote_evidence=""
    if [ -f /root/.config/rclone/rclone.conf ] || [ -f "$HOME/.config/rclone/rclone.conf" ]; then remote_evidence+="rclone remote(s) configured; "; fi
    if [ -f /root/.s3cfg ]; then remote_evidence+="s3cmd (S3) configured; "; fi
    if [ -d /etc/jetbackup5 ] && grep -rqiE '"type":\s*"(s3|sftp|ftp|backblaze|googledrive)"' /etc/jetbackup5 2>/dev/null; then remote_evidence+="JetBackup remote configured; "; fi
    if [ -f /etc/cpbackup.conf ] && grep -qiE '^(FTP|SFTP|CPREMOTE)' /etc/cpbackup.conf 2>/dev/null; then remote_evidence+="cPanel remote backup configured; "; fi
    if crontab -l 2>/dev/null | grep -qiE 'rsync .*(-e ssh| ssh ).*@'; then remote_evidence+="Rsync ssh cron detected; "; fi
    if mount 2>/dev/null | grep -qiE 'type (nfs|cifs|fuse.sshfs)'; then remote_evidence+="Remote filesystem mounted; "; fi

    if [ -n "$remote_evidence" ]; then add_result "$Category" "Remote Backup" "PASS" "${remote_evidence%; }"
    else add_result "$Category" "Remote Backup" "FAIL" "No off-site backup found." "Backups aren't off-site." "Configure remote destination."
    fi

    local cron_backup_daily=false cron_backup_weekly=false cron_backup_monthly=false
    if [ -f /etc/cpbackup.conf ]; then
        grep -qi "^BACKUP_DAILY_ENABLE=yes\|^BACKUPENABLE=yes" /etc/cpbackup.conf 2>/dev/null && cron_backup_daily=true
        grep -qi "^BACKUP_WEEKLY_ENABLE=yes" /etc/cpbackup.conf 2>/dev/null && cron_backup_weekly=true
        grep -qi "^BACKUP_MONTHLY_ENABLE=yes" /etc/cpbackup.conf 2>/dev/null && cron_backup_monthly=true
    fi
    [ -n "$(find /etc/cron.daily -iname '*backup*' 2>/dev/null)" ] && cron_backup_daily=true
    [ -n "$(find /etc/cron.weekly -iname '*backup*' 2>/dev/null)" ] && cron_backup_weekly=true
    [ -n "$(find /etc/cron.monthly -iname '*backup*' 2>/dev/null)" ] && cron_backup_monthly=true
    if crontab -l 2>/dev/null | grep -qi backup; then cron_backup_daily=true; fi

    if [ "$cron_backup_daily" = true ]; then add_result "$Category" "Daily Backup" "PASS" "Daily schedule found."
    else add_result "$Category" "Daily Backup" "MANUAL" "No automatic daily schedule found." "Verify daily backups." "Manual verification."
    fi

    if [ "$cron_backup_weekly" = true ]; then add_result "$Category" "Weekly Backup" "PASS" "Weekly schedule found."
    else add_result "$Category" "Weekly Backup" "MANUAL" "No automatic weekly schedule found." "Verify weekly retention." "Manual verification."
    fi

    if [ "$cron_backup_monthly" = true ]; then add_result "$Category" "Monthly Backup" "PASS" "Monthly schedule found."
    else add_result "$Category" "Monthly Backup" "MANUAL" "No automatic monthly schedule found." "Verify monthly retention." "Manual verification."
    fi

    local search_paths=()
    if [ "${#LOCAL_BACKUP_PATHS[@]}" -gt 0 ]; then search_paths=("${LOCAL_BACKUP_PATHS[@]}"); else search_paths=(/backup /home/backup /root/backups); fi

    local newest_path="" newest_epoch=0
    for p in "${search_paths[@]}"; do
        local result="$(find_newest_file "$p")"
        [ -z "$result" ] && continue
        local epoch="${result%%|*}"; epoch="${epoch%.*}"
        local path="${result#*|}"
        if [ "$epoch" -gt "$newest_epoch" ] 2>/dev/null; then
            newest_epoch="$epoch"; newest_path="$path"
        fi
    done

    if [ -z "$newest_path" ]; then
        add_result "$Category" "Recent Last Backup" "FAIL" "No backup files located." "Missing recent backup." "Verify backups are running."
        add_result "$Category" "Size Of Last Backup" "N/A" "No file identified."
    else
        # Split variable assignments to fix the unbound variable syntax error
        local now
        now="$(date +%s)"
        local age_days=$(( (now - newest_epoch) / 86400 )) 
        local last_date="$(date -d "@$newest_epoch" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
        
        if [ "$age_days" -gt 30 ]; then add_result "$Category" "Recent Last Backup" "FAIL" "File: $newest_path (${age_days} day(s) old)." "Backup >30 days old." "Investigate backup immediately."
        elif [ "$age_days" -gt 7 ]; then add_result "$Category" "Recent Last Backup" "WARN" "File: $newest_path (${age_days} day(s) old)." "Backup >7 days old." "Verify backup schedule."
        else add_result "$Category" "Recent Last Backup" "PASS" "File: $newest_path (${age_days} day(s) old)."
        fi
        add_result "$Category" "Size Of Last Backup" "INFO" "Size: $(du -sh "$newest_path" 2>/dev/null | awk '{print $1}')"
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
    local info="$(lookup_lifecycle "$product" "$version")"
    if [ -z "$info" ]; then
        add_result "Software Life Time" "$check" "INFO" "$product $version detected; no DB entry exists."
        [ "$check" = "Operating System" ] && OS_LIFECYCLE_LABEL="Unknown"
        return
    fi
    local lifecycle="${info%%|*}" eol="${info#*|}"
    [ -z "$eol" ] && eol="Not yet announced"
    local status_val="$(lifecycle_status_from_text "$lifecycle")"
    add_result "Software Life Time" "$check" "$status_val" "$product $version - $lifecycle. End of Life: $eol"
    [ "$check" = "Operating System" ] && OS_LIFECYCLE_LABEL="$lifecycle"
}

section_software_lifetime() {
    section_header "SOFTWARE LIFE TIME"

    if [ "$CP_NAME" = "Plesk" ]; then
        test_product_lifecycle "Control Panel" "Plesk" "$(echo "$CP_VERSION" | grep -oE '^[0-9]+\.[0-9]+')"
    elif [ -n "$CP_NAME" ]; then add_result "Software Life Time" "Control Panel" "INFO" "$CP_NAME uses rolling release model."
    else add_result "Software Life Time" "Control Panel" "N/A" "No control panel detected."
    fi

    local os_product="$OS_ID"
    case "$OS_ID" in
        ubuntu) os_product="Ubuntu" ;; debian) os_product="Debian" ;;
        almalinux) os_product="AlmaLinux" ;; rocky) os_product="Rocky" ;;
        rhel) os_product="RHEL" ;; centos) os_product="CentOS" ;;
    esac
    local os_ver_major="$OS_VERSION_ID"
    [[ "$OS_ID" =~ ^(almalinux|rocky|rhel|centos)$ ]] && os_ver_major="${OS_VERSION_ID%%.*}"
    test_product_lifecycle "Operating System" "$os_product" "$os_ver_major"

    if [ "${#CMS_FINDINGS[@]}" -eq 0 ]; then
        add_result "Software Life Time" "CMS" "N/A" "No supported CMS detected."
    else
        local latest_wp=""
        if have_cmd curl; then
            latest_wp="$(curl -s --max-time 5 https://api.wordpress.org/core/version-check/1.7/ 2>/dev/null | grep -oE '"current":"[0-9.]+"' | head -1 | grep -oE '[0-9.]+')"
        fi
        
        local cms_warnings=()
        for f in "${CMS_FINDINGS[@]}"; do
            IFS='|' read -r type path ver <<< "$f"
            if [ "$type" = "WordPress" ] && [ -n "$latest_wp" ] && [ "$ver" != "unknown" ]; then
                if [ "$ver" != "$latest_wp" ]; then
                    cms_warnings+=("$type at $path ($ver -> $latest_wp)")
                fi
            else
                if [ "$ver" = "unknown" ]; then
                    cms_warnings+=("$type detected at $path (version: unknown)")
                fi
            fi
        done

        if [ "${#cms_warnings[@]}" -gt 0 ]; then
            local warn_joined="$(printf '%s; ' "${cms_warnings[@]}")"
            add_result "Software Life Time" "CMS" "WARN" "${#cms_warnings[@]} outdated or unverified CMS installation(s) found: ${warn_joined%; }" \
                "One or more CMS installations are not on the latest available version, or version currency could not be automatically verified." \
                "Update the CMS cores to the latest version after taking a backup, and manually verify unverified installations."
        else
            add_result "Software Life Time" "CMS" "PASS" "All detected CMS installations are on the latest known version."
        fi
    fi

    local stack_lines=()
    if [ "${#PHP_VERSIONS[@]}" -gt 0 ]; then
        for v in "${PHP_VERSIONS[@]}"; do
            local info="$(lookup_lifecycle "PHP" "$v")"
            if [ -n "$info" ]; then
                local eol="${info#*|}"; [ -z "$eol" ] && eol="Not yet announced"
                stack_lines+=("[$(lifecycle_status_from_text "${info%%|*}")] PHP $v - ${info%%|*} (EOL: $eol)")
            else stack_lines+=("[N/A] PHP $v - no lifecycle data")
            fi
        done
    fi
    if [ -n "$DB_NAME" ] && [ -n "$DB_VERSION" ]; then
        local db_major="$(echo "$DB_VERSION" | grep -oE '^[0-9]+\.[0-9]+')"
        local info="$(lookup_lifecycle "$DB_NAME" "$db_major")"
        if [ -n "$info" ]; then
            local eol="${info#*|}"; [ -z "$eol" ] && eol="Not yet announced"
            stack_lines+=("[$(lifecycle_status_from_text "${info%%|*}")] $DB_NAME $DB_VERSION - ${info%%|*} (EOL: $eol)")
        else stack_lines+=("[N/A] $DB_NAME $DB_VERSION - no lifecycle data")
        fi
    fi
    if [ -n "$WEBSERVER_NAME" ]; then stack_lines+=("[INFO] $WEBSERVER_NAME ${WEBSERVER_VERSION:-unknown} - rolling release"); fi

    if [ "${#stack_lines[@]}" -eq 0 ]; then
        add_result "Software Life Time" "Software Stack" "N/A" "No PHP, DB, or web server component detected."
    else
        local worst="PASS"
        for l in "${stack_lines[@]}"; do
            [[ "$l" == "[FAIL]"* ]] && worst="FAIL"
            [[ "$l" == "[WARN]"* && "$worst" != "FAIL" ]] && worst="WARN"
        done
        local joined="$(printf '%s; ' "${stack_lines[@]}")"
        add_result "Software Life Time" "Software Stack" "$worst" "${joined%; }"
    fi
}

# ============================================================
# SECTION 6 - PROACTIVE DEFENCE
# ============================================================

section_proactive_defence() {
    section_header "PROACTIVE DEFENCE"
    local Category="Proactive Defence"

    local tmp_opts="$(findmnt -no OPTIONS /tmp 2>/dev/null)"
    if [ -z "$tmp_opts" ]; then
        add_result "$Category" "/tmp Security" "MANUAL" "/tmp not on separate mount." "/tmp not hardened." "Mount /tmp properly."
    elif echo "$tmp_opts" | grep -q "noexec" && echo "$tmp_opts" | grep -q "nosuid"; then
        add_result "$Category" "/tmp Security" "PASS" "/tmp is mounted with options: $tmp_opts."
    else
        add_result "$Category" "/tmp Security" "WARN" "Options: $tmp_opts (missing noexec/nosuid)." "Missing hardering." "Remount /tmp."
    fi

    add_result "$Category" "Reboot Procedure" "MANUAL" "Reboot procedure requires manual verification." "Verify documentation." "Review procedure."

    if [ -z "$PRIMARY_PUBLIC_IP" ]; then
        add_result "$Category" "IP RDNS" "N/A" "Primary IP undetermined."
    elif have_cmd dig; then
        local ptr="$(dig +short -x "$PRIMARY_PUBLIC_IP" 2>/dev/null | sed 's/\.$//')"
        if [ -n "$ptr" ]; then add_result "$Category" "IP RDNS" "PASS" "$PRIMARY_PUBLIC_IP resolves to '$ptr'."
        else add_result "$Category" "IP RDNS" "WARN" "No PTR record found for $PRIMARY_PUBLIC_IP." "Missing rDNS." "Configure PTR."
        fi
    else
        add_result "$Category" "IP RDNS" "MANUAL" "'dig' not found." "Reverse DNS unverified." "Check manually."
    fi

    if have_cmd clamscan && [ -f /var/log/clamav/clamscan.log ]; then add_result "$Category" "Malware Scan" "MANUAL" "ClamAV installed." "Review report." "Check logs."
    elif have_cmd maldet; then add_result "$Category" "Malware Scan" "MANUAL" "maldet installed." "Review report." "Check logs."
    else add_result "$Category" "Malware Scan" "MANUAL" "No scanner detected." "No report." "Install and run scan."
    fi

    if have_cmd rkhunter; then add_result "$Category" "Rootkit Check" "MANUAL" "rkhunter installed." "Review logs." "Run check."
    elif have_cmd chkrootkit; then add_result "$Category" "Rootkit Check" "MANUAL" "chkrootkit installed." "Review logs." "Run check."
    else add_result "$Category" "Rootkit Check" "MANUAL" "No rootkit scanner." "No report." "Install and run."
    fi

    local permit_root=""
    if [ "$IS_ROOT" = true ] && have_cmd sshd; then permit_root="$(sshd -T 2>/dev/null | awk '/^permitrootlogin/{print $2}')"; fi
    if [ -z "$permit_root" ] && [ -f /etc/ssh/sshd_config ]; then permit_root="$(grep -m1 -i '^\s*PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null | awk '{print tolower($2)}')"; fi
    permit_root="${permit_root:-default(yes)}"

    case "$permit_root" in
        no) add_result "$Category" "SSH Root Access Security" "PASS" "PermitRootLogin is 'no'." ;;
        prohibit-password|without-password) add_result "$Category" "SSH Root Access Security" "WARN" "Value: '$permit_root'." "Key root login active." "Set to 'no'." ;;
        yes|"default(yes)") add_result "$Category" "SSH Root Access Security" "FAIL" "Value: '$permit_root'." "Password root login active." "Set to 'no'." ;;
        *) add_result "$Category" "SSH Root Access Security" "MANUAL" "Value: $permit_root." "Unverified policy." "Review manually." ;;
    esac

    local dangerous_funcs=(exec system shell_exec passthru popen proc_open pcntl_exec show_source)
    if have_cmd php; then
        local disabled="$(php -r 'echo ini_get("disable_functions");' 2>/dev/null)" missing=()
        for f in "${dangerous_funcs[@]}"; do echo "$disabled" | grep -qw "$f" || missing+=("$f"); done
        if [ "${#missing[@]}" -eq 0 ]; then add_result "$Category" "PHP Functions Security" "PASS" "Disabled: $disabled."
        else add_result "$Category" "PHP Functions Security" "WARN" "NOT disabled: ${missing[*]}." "Dangerous functions active." "Add to php.ini."
        fi
    else add_result "$Category" "PHP Functions Security" "N/A" "PHP not installed."
    fi

    if [ "$IS_ROOT" != true ] || ! have_cmd chage; then
        add_result "$Category" "Root Password Health" "MANUAL" "Root/chage required." "Password age unverified." "Check manually."
    else
        local pw_status="$(passwd -S root 2>/dev/null | awk '{print $2}')"
        if [ "$pw_status" = "NP" ]; then
            add_result "$Category" "Root Password Health" "FAIL" "No root password set." "Critical risk." "Set password immediately."
        else
            local last_change="$(chage -l root 2>/dev/null | grep "Last password change" | awk -F: '{print $2}' | sed 's/^[[:space:]]*//')"
            if [ -z "$last_change" ] || [ "$last_change" = "never" ]; then
                add_result "$Category" "Root Password Health" "WARN" "Unknown last change." "Age unconfirmed." "Rotate password."
            else
                local last_epoch="$(date -d "$last_change" +%s 2>/dev/null)"
                if [ -z "$last_epoch" ]; then add_result "$Category" "Root Password Health" "MANUAL" "Parse failure." "Age unverified." "Check manually."
                else
                    local age_days=$(( ( $(date +%s) - last_epoch ) / 86400 ))
                    if [ "$age_days" -gt 90 ]; then add_result "$Category" "Root Password Health" "WARN" "Changed: $last_change (${age_days}d ago)." "> 90 days." "Rotate password."
                    else add_result "$Category" "Root Password Health" "PASS" "Changed: $last_change (${age_days}d ago)."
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
    echo "NOTE: Not running as root. Some checks will be limited."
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
while IFS=$'\t' read -r cat chk stat det; do
    printf "%-20s %-32s %-8s %s\n" "$cat" "$chk" "$stat" "${det:0:80}"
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

write_txt_report "$OUTPUT_TXT_FILE"
echo "Text summary report written to: $OUTPUT_TXT_FILE"
echo "Full detailed log (for Plugin paste) written to: $FULL_LOG_FILE"
