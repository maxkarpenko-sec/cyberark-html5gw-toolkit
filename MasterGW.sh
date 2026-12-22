#!/usr/bin/env bash
# =============================================================================
#  CyberArk PSM HTML5 Gateway (HTML5GW) - Automated RPM Installer / Upgrader
# -----------------------------------------------------------------------------
#  Author   : Max Karpenko
#  Version  : 4.7.0 (2026-12-18)
#  Tested on: Rocky Linux 9.6  |  CARKpsmgw 14.6.x - 15.2.x
#  License  : MIT. Provided "as-is", without warranty. Test before production use.
#
#  Purpose  : Interactive / unattended INSTALLATION, UPGRADE, REPAIR and
#             read-only ANALYSIS of the CyberArk PSM HTML5 Gateway, from the
#             official RPM distribution.
#             Install mode : Tomcat deployment, TLS keystore build, guacd
#                            configuration, firewalld port-forwarding, JVM
#                            trust-store setup.
#             Upgrade mode : in-place RPM upgrade plus, on request, the Tomcat
#                            and Java migrations that the new component version
#                            requires, followed by a full health verification.
#             Update mode  : Tomcat and/or Java only, the gateway version stays.
#             Repair mode  : same-version re-deploy of any broken piece -
#                            RPM reinstall, Tomcat tree, SSL connector,
#                            tomcat.service, guacd.conf - then the same
#                            verification.
#             Certificates : replacement of each certificate (gateway, root
#                            CA, intermediate CA, PVWA CA, PSM CA) and of the
#                            PVWA address, then the same verification.
#             Analyze mode : read-only. The same verification plus the checks
#                            only a diagnosis needs; reports what does not
#                            work and how to fix it. Nothing is changed.
#             Every mode restores the JVM trust-store aliases before Tomcat
#             starts. The mode is chosen on the first screen.
#  Java     : 8, 11, 17, 21 (25) - RHEL/Rocky OpenJDK packages, vendor RPMs,
#             tarballs; Tomcat 9.0 (Java 8+), 10.1 (11+), 11.0 (17+).
#
#  Supports : CARKpsmgw 14.6.x and 15.0.x - 15.2.x. Java is auto-detected from
#             the RPM dependencies; the Tomcat major is read from the servlet
#             namespace of guac.war inside the RPM (javax -> Tomcat 9,
#             jakarta -> Tomcat 10.1/11), so 15.2's move to jakarta.servlet is
#             handled without a hard-coded table.
#  OS       : RHEL 8/9, Rocky Linux 8/9
#  Certs    : PFX (domain / org CA)  |  CRT+KEY  |  self-signed
#
#  Algorithms verified against the official CyberArk documentation:
#    docs.cyberark.com/.../install_psm_html5_rpm.htm   (install, hardening)
#    docs.cyberark.com/.../upgrading-the-psm.htm       (Upgrade the HTML5 Gateway)
#
# =============================================================================
set -uo pipefail   # Do NOT use -e: errors are handled explicitly so we always
                   # reach the final report and diagnostics.
# bash 5.2 turns '&' in a ${var//pattern/replacement} into the matched text;
# the XML escaping below relies on the classic behaviour (no-op on bash <= 5.1).
shopt -u patsub_replacement 2>/dev/null || true

# =============================================================================
# 0. PARAMETERS OVERRIDABLE VIA THE ENVIRONMENT
#    (lets you skip the interactive prompts in unattended runs)
#    Example:  GW_FQDN=psmgw.acme.local PVWA_ADDRESS=https://pvwa.acme.local/PasswordVault bash MasterGW.sh
# =============================================================================
CATALINA_HOME="${CATALINA_HOME:-/opt/tomcat}"   # Tomcat root
CONNECTOR_PORT="${CONNECTOR_PORT:-8443}"        # Tomcat SSL port (behind reverse proxy)
PUBLIC_PORT="${PUBLIC_PORT:-443}"               # public port (firewalld 443->8443)
CERT_DIR="${CERT_DIR:-/opt/psmgwcerts}"         # cert.crt + key.pem for guacd
PSMGW_PARMS="/var/tmp/psmgwparms"               # path hard-expected by the RPM
GUACD_CONF="${GUACD_CONF:-/etc/guacamole/guacd.conf}"
WEBAPP_CONF="${WEBAPP_CONF:-/etc/opt/CARKpsmgw/webapp/psmgw.conf}"

# Force the major Java version (e.g. "17"); otherwise it is auto-detected.

# Optional parameters (if unset, the script will prompt):
INSTALL_DIR="${INSTALL_DIR:-}"
GW_FQDN="${GW_FQDN:-}"
PVWA_ADDRESS="${PVWA_ADDRESS:-}"
KEYSTORE_PASS="${KEYSTORE_PASS:-}"
PFX_PASS="${PFX_PASS:-}"
APPLY_HARDENING="${APPLY_HARDENING:-}"        # CIS host hardening (RHELx-CIS/harden.sh)
HARDEN_TOMCAT="${HARDEN_TOMCAT:-}"            # Tomcat hardening (psmgwparms Hardening=Yes)          # yes/no
INTERNAL_COMM="${INTERNAL_COMM:-}"              # TLS/Normal (default TLS)
TARGET_COMM="${TARGET_COMM:-}"                  # RDP/TLS (default RDP)
PSM_CA_FILE="${PSM_CA_FILE:-}"                  # CA that signed the PSM certificate (for TARGET_COMM=TLS)

# =============================================================================
# GLOBALS (populated at runtime)
# =============================================================================
SCRIPT_VERSION="4.7.0"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
LOG_FILE="/var/log/cyberark_html5gw_install_${TIMESTAMP}.log"

# Vendor CIS script (host_hardening_menu fills these in; they MUST exist as
# globals, because the script runs under set -u).
HARDEN_SCRIPT="${HARDEN_SCRIPT:-}"
HARDEN_ARGS="${HARDEN_ARGS:-}"

# The saved <Connector> block contains the keystore password. It is only
# needed while the script runs, so it must not survive an unexpected exit.
cleanup_secrets() {
    rm -f "/var/tmp/psmgw_connector_${TIMESTAMP}.xml" 2>/dev/null || true
    unset _KSP _PFXP _KSP_XML _CACP _CACPN _CAPO _CAPW _PFCA _PFKS _KSCHK _KEYP 2>/dev/null || true
}
trap cleanup_secrets EXIT

# --- Repair and Certificates mode switches (pre-set them via the environment
#     for unattended runs) ------------------------------------------------------
R_OPT_RPM="${R_OPT_RPM:-}"            # dnf reinstall of the SAME CARKpsmgw version
R_OPT_CONNECTOR="${R_OPT_CONNECTOR:-}" # rebuild the SSL connector in server.xml
R_OPT_KEYSTORE="${R_OPT_KEYSTORE:-}"  # replace the gateway certificate (keystore + guacd + webapp_guacd_cert)
R_OPT_UNIT="${R_OPT_UNIT:-}"          # recreate/refresh tomcat.service
R_OPT_GUACD="${R_OPT_GUACD:-}"        # re-apply guacd.conf [ssl] paths + permissions
R_OPT_WEBAPP="${R_OPT_WEBAPP:-}"      # clear the exploded webapp so it redeploys
R_OPT_CERT_ROOT="${R_OPT_CERT_ROOT:-}"  # replace the root CA of the PVWA chain (jwt_chain_ca)
R_OPT_CERT_INT="${R_OPT_CERT_INT:-}"    # replace the intermediate CA (jwt_intermediate_ca)
R_OPT_CERT_PVWA="${R_OPT_CERT_PVWA:-}"  # replace the CA that signed PVWA (jwt_endpoint_cert)
R_OPT_CERT_PSM="${R_OPT_CERT_PSM:-}"    # replace or add a PSM CA (OpenSSL hash link for guacd)
R_OPT_ENDPOINT="${R_OPT_ENDPOINT:-}"    # change the PVWA address (EndPointAddress in psmgw.conf)
NEW_PVWA_ADDRESS="${NEW_PVWA_ADDRESS:-}" # the new address for R_OPT_ENDPOINT=yes (asked if empty)

RPM_FILE=""
GPG_KEY_FILE=""
HAS_GPG_KEY=false
TOMCAT_ARCHIVE=""
PSMGWPARMS_SAMPLE=""
CARK_VERSION=""        # e.g. 15.0.2.15
JAVA_MAJOR=""          # 21 / 17 / 8 ...
JAVA_BIN=""            # /usr/lib/jvm/.../bin/java
JAVA_HOME_DIR=""       # JDK directory
CACERTS=""             # JVM trust store

# Gateway certificate source
CERT_SOURCE=""         # pfx | crtkey | self
PFX_FILE=""
SRC_CERT=""            # source .crt (for crtkey)
SRC_KEY=""             # source .key (for crtkey)
CHAIN_FILE=""          # optional chain for the keystore
GW_CERT_PEM="${CERT_DIR}/psmgw_cert.crt"   # final PEM certificate (for guacd)
GW_KEY_PEM="${CERT_DIR}/psmgw_key.pem"     # final UNENCRYPTED PEM key (for guacd)
KEYSTORE="${CATALINA_HOME}/keystore"       # PKCS12 keystore (for Tomcat)

CERT_PVWA_CA=""        # CA that signed PVWA (for JWT validation)
USE_INTERNAL_CA=false
CERT_ROOT_CA=""        # root/intermediate CA of the PVWA chain
CERT_INT_CA=""         # intermediate CA of the PVWA chain (certificates menu)
PSM_CA_REPLACE=""      # OpenSSL hash link of the PSM CA being replaced (certificates menu)

# Trust material that must survive a rebuild of the JVM trust store. On RHEL the
# JDK cacerts is /etc/pki/java/cacerts, regenerated by update-ca-trust (also on
# every ca-certificates update): keytool imports disappear from it (Red Hat KB
# 7135126). A copy of every imported certificate is kept here (root only, out
# of the psmgwuser-owned certificate directory) and re-imported on every run
# before Tomcat starts; CA certificates can also be placed in
# /etc/pki/ca-trust/source/anchors, which survives the rebuild.
TRUST_SAVE_DIR="${TRUST_SAVE_DIR:-/var/lib/psmgw/trust}"
TRUST_ANCHORS="${TRUST_ANCHORS:-}"     # yes/no - asked once when the store is system-managed
# Every certificate somebody imported by hand into an OS-generated trust store is
# saved as well, not only the aliases this script knows: auto (when the store is
# generated by update-ca-trust) | yes | no.
TRUST_INVENTORY="${TRUST_INVENTORY:-auto}"

# =============================================================================
# COLORS / LOGGING
# =============================================================================
RED=$'\033[0;31m'; YELLOW=$'\033[1;33m'; GREEN=$'\033[0;32m'
CYAN=$'\033[0;36m'; BOLD=$'\033[1m'; NC=$'\033[0m'

# File-only logging: the console shows the pretty line once, the timestamped
# copy goes to the log.
logf() {
    printf '[%s] [%s] %s\n' "$(date '+%F %T')" "$1" "$2" >> "${LOG_FILE}"
}

log() {
    local level="$1" message="$2" ts line
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    line="[${ts}] [${level}] ${message}"
    echo "${line}" >> "${LOG_FILE}" 2>/dev/null || true
    case "${level}" in
        INFO)  echo "${line}" ;;
        OK)    echo "${GREEN}${line}${NC}" ;;
        WARN)  echo "${YELLOW}${line}${NC}" ;;
        ERROR) echo "${RED}${line}${NC}" ;;
        STEP)  echo "${CYAN}${BOLD}${line}${NC}" ;;
        *)     echo "${line}" ;;
    esac
}

# Run a command with logging. Returns its exit code (does not abort the script).
run() {
    local desc="$1"; shift
    logf "INFO" "Running: ${desc}"
    local _out="" _rc=0
    _out="$("$@" 2>&1)" || _rc=$?
    [[ -n "${_out}" ]] && printf '%s\n' "${_out}" >> "${LOG_FILE}"
    if [[ ${_rc} -eq 0 ]]; then
        log "OK" "${desc} - done"; return 0
    fi
    log "ERROR" "${desc} - failed (exit ${_rc})"
    # The WHY, on the console, not only in the log: the last lines of the
    # failed command are almost always the actual reason (dnf conflict,
    # missing file, unit error).
    if [[ -n "${_out}" ]]; then
        printf '%s\n' "${_out}" | tail -n 5 | sed "s/^/    ${RED}|${NC} /"
    fi
    return "${_rc}"
}

die() { log "ERROR" "$1"; log "ERROR" "Installation aborted. Log: ${LOG_FILE}"; exit 1; }

confirm() {
    local prompt="$1" raw tries=0
    while [[ ${tries} -lt 5 ]]; do
        printf '%b' "${YELLOW}${prompt} [y/n]: ${NC}"
        if ! read -r raw </dev/tty; then
            log "WARN" "confirm: no tty input - answering 'no' to: ${prompt}"
            return 1
        fi
        # A Cyrillic U+0443 renders exactly like a Latin 'y' when a Cyrillic
        # keyboard layout is active. The Cyrillic answers are matched by their
        # UTF-8 bytes (the script itself stays ASCII), and the raw bytes of
        # every answer are logged, so a mismatch is provable from the log.
        local hex
        hex="$(printf '%s' "${raw}" | od -An -tx1 2>/dev/null | tr -d ' \n')"
        printf 'confirm[%s] raw=%q hex=%s\n' "${prompt}" "${raw}" "${hex}" >> "${LOG_FILE}" 2>/dev/null || true
        case "${raw}" in
            [yY]|[yY][eE][sS]) return 0 ;;
            [nN]|[nN][oO])     return 1 ;;
        esac
        case "${hex}" in
            d183|d0a3|d0b4|d094|d0b4d0b0|d094d0b0|d0b4d090|d094d090) return 0 ;;   # y, Y, d, D, da
            d0bd|d09d|d0bdd0b5d182|d09dd0b5d182|d09dd095d0a2|d0bdd095d0a2) return 1 ;; # n, N, net
        esac
        tries=$((tries+1))
        echo "${RED}  Please answer y or n (got: '${raw}')${NC}"
    done
    log "WARN" "confirm: 5 unrecognized answers - treating as 'no' for: ${prompt}"
    return 1
}

# File-selection menu. All prompts go to stderr; the chosen path goes to stdout.
choose_from_list() {
    local prompt="$1"; shift
    local files=("$@") i=1 choice
    echo "${CYAN}${prompt}${NC}" >&2
    for f in "${files[@]}"; do echo "  ${i}) $(basename "${f}")" >&2; ((i++)); done
    while true; do
        printf '%b' "${YELLOW}Enter a number (1-$((i-1))): ${NC}" >&2
        read -r choice </dev/tty || choice=""
        if [[ "${choice}" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= i-1 )); then
            echo "${files[$((choice-1))]}"; return 0
        fi
        echo "${RED}Invalid choice${NC}" >&2
    done
}

# Find files by glob in a directory (maxdepth 1); result is returned into a named array.
# The internal names are prefixed, so they never shadow the caller's array name
# (eval would otherwise write into the function's own local).
find_files() {
    local __ff_dir="$1" __ff_pat="$2" __ff_out="$3"
    local __ff_arr=() __ff_f
    while IFS= read -r -d '' __ff_f; do __ff_arr+=("${__ff_f}"); done \
        < <(find "${__ff_dir%/}" -maxdepth 1 -name "${__ff_pat}" -print0 2>/dev/null)
    eval "${__ff_out}=(\"\${__ff_arr[@]}\")"
}

print_banner() {
    echo "${CYAN}${BOLD}"
    echo "============================================================"
    echo "  CyberArk PSM HTML5 Gateway - Install / Upgrade / Repair / Analyze v${SCRIPT_VERSION}"
    echo "  by Max Karpenko | supports 14.6 - 15.2 | log: ${LOG_FILE}"
    echo "============================================================"
    echo "${NC}"
}

# =============================================================================
# PHASE 1 - CHECKS AND DATA COLLECTION
# =============================================================================
check_root() {
    log "STEP" "--- Checking privileges ---"
    [[ "${EUID}" -eq 0 ]] || die "This script must be run as root (or via sudo)."
    log "OK" "Root privileges confirmed"
}

check_os() {
    log "STEP" "--- Checking OS ---"
    if [[ ! -f /etc/os-release ]]; then
        log "WARN" "/etc/os-release is missing"
        confirm "Continue on an unknown OS?" || exit 0
        return
    fi
    # shellcheck source=/dev/null
    source /etc/os-release
    local maj="${VERSION_ID%%.*}"
    log "INFO" "Detected: ${NAME:-?} ${VERSION_ID:-?}"
    if [[ "${ID:-}" =~ ^(rhel|rocky|almalinux|centos)$ ]] && [[ "${maj}" =~ ^(8|9)$ ]]; then
        log "OK" "OS is supported (RHEL/Rocky 8/9)"
    else
        log "WARN" "OS is not officially supported (RHEL/Rocky 8.x/9.x required)"
        confirm "Continue at your own risk?" || exit 0
    fi
}

find_install_files() {
    log "STEP" "--- Locating installation files ---"
    if [[ -z "${INSTALL_DIR}" ]]; then
        if grep -q . < <(find /tmp -maxdepth 1 -name 'CARKpsmgw-*.rpm' 2>/dev/null); then
            INSTALL_DIR="/tmp"
        else
            while true; do
                printf '%b' "${YELLOW}Path to the directory with installation files: ${NC}"
                read -r INSTALL_DIR </dev/tty
                [[ -d "${INSTALL_DIR}" ]] && break
                log "ERROR" "Directory does not exist: ${INSTALL_DIR}"
            done
        fi
    fi
    [[ -d "${INSTALL_DIR}" ]] || die "Directory not found: ${INSTALL_DIR}"
    log "OK" "Directory: ${INSTALL_DIR}"

    # --- RPM ---
    local rpms=() c p
    find_files "${INSTALL_DIR}" 'CARKpsmgw-*.rpm' rpms
    while [[ ${#rpms[@]} -eq 0 && ! -f "${RPM_FILE}" ]]; do
        log "WARN" "CARKpsmgw-*.rpm not found in ${INSTALL_DIR}"
        c="$(pf_choose "Where is the CARKpsmgw RPM?" \
             "Specify the .rpm file or the directory containing it" \
             "Search the filesystem for CARKpsmgw-*.rpm" \
             "Abort")"
        case "${c}" in
            1) p="$(pf_ask_path "Path to CARKpsmgw-<version>.rpm or to its directory")" || die "No RPM to install." ;;
            2) p="$(pf_search_file 'CARKpsmgw-*.rpm')" || die "No RPM found." ;;
            *) die "No RPM to install." ;;
        esac
        if [[ -d "${p}" ]]; then
            INSTALL_DIR="${p}"; find_files "${INSTALL_DIR}" 'CARKpsmgw-*.rpm' rpms
        elif [[ -f "${p}" ]]; then
            RPM_FILE="${p}"; INSTALL_DIR="$(dirname "${p}")"
        fi
    done
    if [[ ! -f "${RPM_FILE}" ]]; then
        if [[ ${#rpms[@]} -eq 1 ]]; then RPM_FILE="${rpms[0]}"
        else RPM_FILE="$(choose_from_list "Multiple RPMs found, choose one:" "${rpms[@]}")"
        fi
    fi
    log "OK" "RPM: $(basename "${RPM_FILE}")"

    # CARKpsmgw version parsed from the filename: CARKpsmgw-15.0.2.15.x86_64.rpm
    # (the version must end with a digit, otherwise the trailing dot is captured)
    CARK_VERSION="$(basename "${RPM_FILE}" | sed -E 's/^CARKpsmgw-([0-9.]*[0-9]).*/\1/')"
    log "INFO" "Package version: ${CARK_VERSION:-unknown}"

    # --- GPG key ---
    if [[ -f "${INSTALL_DIR}/RPM-GPG-KEY-CyberArk" ]]; then
        GPG_KEY_FILE="${INSTALL_DIR}/RPM-GPG-KEY-CyberArk"; HAS_GPG_KEY=true
        log "OK" "GPG key found"
    else
        log "WARN" "RPM-GPG-KEY-CyberArk not found - signature verification will be skipped"
        confirm "Continue without GPG signature verification?" || exit 0
    fi

    # The Tomcat major the webapp can run on is read from guac.war INSIDE the
    # RPM (javax -> 9, jakarta -> 10.1/11), BEFORE the archive is chosen, so
    # 14.6/15.0 and 15.2 each get the right ask.
    pf_detect_required_servlet
    local want="${REQ_TOMCAT_MAJOR:-9}"

    # --- Tomcat ---
    local toms=(); find_files "${INSTALL_DIR}" 'apache-tomcat-*.tar.gz' toms
    if [[ ${#toms[@]} -eq 1 ]]; then
        TOMCAT_ARCHIVE="${toms[0]}"
    elif [[ ${#toms[@]} -gt 1 ]]; then
        TOMCAT_ARCHIVE="$(choose_from_list "Multiple Tomcat archives (the webapp needs major ${want}):" "${toms[@]}")"
    fi
    while [[ -z "${TOMCAT_ARCHIVE}" || ! -f "${TOMCAT_ARCHIVE}" ]]; do
        log "WARN" "apache-tomcat-*.tar.gz not found in ${INSTALL_DIR} (the webapp needs Tomcat ${want})"
        c="$(pf_choose "Where does Tomcat ${want} come from?" \
             "Specify the path to apache-tomcat-${want}.x.tar.gz" \
             "Search the filesystem for it" \
             "Download Tomcat ${want} from apache.org now" \
             "Abort")"
        case "${c}" in
            1) TOMCAT_ARCHIVE="$(pf_ask_path "Path to apache-tomcat-<version>.tar.gz")" || TOMCAT_ARCHIVE="" ;;
            2) TOMCAT_ARCHIVE="$(pf_search_file 'apache-tomcat-*.tar.gz')" || TOMCAT_ARCHIVE="" ;;
            3) TOMCAT_ARCHIVE="$(ask_tomcat_download "${want}")" || TOMCAT_ARCHIVE="" ;;
            *) die "A Tomcat ${want}.x archive is required for the installation." ;;
        esac
    done
    log "OK" "Tomcat: $(basename "${TOMCAT_ARCHIVE}")"

    # --- psmgwparms.sample ---
    if [[ -f "${INSTALL_DIR}/psmgwparms.sample" ]]; then
        PSMGWPARMS_SAMPLE="${INSTALL_DIR}/psmgwparms.sample"
        log "OK" "psmgwparms: $(basename "${PSMGWPARMS_SAMPLE}")"
    elif [[ -f "${INSTALL_DIR}/psmgwparms" ]]; then
        PSMGWPARMS_SAMPLE="${INSTALL_DIR}/psmgwparms"
        log "OK" "psmgwparms: $(basename "${PSMGWPARMS_SAMPLE}")"
    else
        log "WARN" "psmgwparms.sample not found - a minimal psmgwparms will be generated (EULA + deployment parameters)"
    fi
}

# --- Detecting the required Java version -------------------------------------
# The source of truth is the RPM's own dependencies (rpm -qpR). This keeps the
# script correct for both 14.6 and 15.0 without hard-coding a version.
# Parse a "Requires:" list (stdin) into a Java major. The rpm metadata only
# ever pins a MAJOR (java-21-openjdk / java >= 1.8) - a full version simply
# does not exist there, which is why every menu asks for a major.
java_major_from_requires() {
    local m
    # Accepts java-21-openjdk / jre-1.8.0 / "jre >= 1.8" / "java >= 1:1.8.0":
    # the name, up to 8 non-digits (space, >=, dash), then the version.
    m="$(grep -oiE '(java|jre)[^0-9]{0,8}[0-9]+([.:][0-9]+)*' | head -1 \
         | grep -oE '[0-9]+([.:][0-9]+)*$')"
    m="${m#1:}"                                  # rpm epoch: 1:1.8.0 -> 1.8.0
    if [[ "${m}" == 1.* ]]; then m="${m#1.}"; fi # legacy: 1.8[.0] -> 8[.0]
    printf '%s' "${m%%[.:]*}"
}

# Documented fallback when rpm metadata is unreadable: HTML5GW version -> Java.
java_fallback_for_version() {
    local v="$1" maj min rest
    maj="${v%%.*}"; rest="${v#*.}"; min="${rest%%.*}"
    if   [[ "${maj}" =~ ^[0-9]+$ ]] && (( maj >= 15 )); then printf 21
    elif [[ "${maj}" == 14 ]]; then
        if [[ "${min}" =~ ^[0-9]+$ ]] && (( min >= 6 )); then printf 17; else printf 8; fi
    elif [[ "${maj}" == 13 ]]; then printf 11
    else printf 21
    fi
}

detect_java_major() {
    log "STEP" "--- Detecting required Java version ---"

    local reqs detected=""
    reqs="$(rpm -qpR "${RPM_FILE}" 2>/dev/null || true)"
    echo "=== rpm -qpR ${RPM_FILE} ===" >> "${LOG_FILE}"
    echo "${reqs}" >> "${LOG_FILE}"

    # java-21-openjdk... / jre-17... / java-17... ; "1.8" -> 8
    detected="$(printf '%s\n' "${reqs}" | java_major_from_requires)"

    if [[ "${detected}" =~ ^[0-9]+$ ]] && [[ "${detected}" != 0 ]]; then
        JAVA_MAJOR="${detected}"
        log "OK" "Java detected from RPM dependencies: ${JAVA_MAJOR}"
        return
    fi

    # Fallback based on the package version (in case of non-standard RPM metadata).
    JAVA_MAJOR="$(java_fallback_for_version "${CARK_VERSION}")"
    log "WARN" "Could not read Java from the RPM - falling back by version ${CARK_VERSION}: Java ${JAVA_MAJOR}"
    log "INFO" "You can verify with: rpm -qpR \"${RPM_FILE}\" | grep -iE 'java|jre'"
}

collect_certificates() {
    log "STEP" "--- Certificates ---"

    local pfx=() crt=() key=()
    find_files "${INSTALL_DIR}" '*.pfx' pfx
    find_files "${INSTALL_DIR}" '*.crt' crt
    local pem=() cer=()
    find_files "${INSTALL_DIR}" '*.pem' pem
    find_files "${INSTALL_DIR}" '*.cer' cer
    crt+=("${pem[@]}" "${cer[@]}")
    find_files "${INSTALL_DIR}" '*.key' key

    log "INFO" "Found: PFX=${#pfx[@]}, certificates(.crt/.pem/.cer)=${#crt[@]}, keys(.key)=${#key[@]}"

    # ---- Gateway certificate (TLS browser<->Tomcat and webapp<->guacd) ----
    echo ""; log "INFO" "=== Gateway certificate ==="
    if [[ -f "${INSTALL_DIR}/psmgw.pfx" ]]; then
        CERT_SOURCE="pfx"; PFX_FILE="${INSTALL_DIR}/psmgw.pfx"
        log "OK" "psmgw.pfx found by standard name"
    elif [[ -f "${INSTALL_DIR}/psmgw.crt" && -f "${INSTALL_DIR}/psmgw.key" ]]; then
        CERT_SOURCE="crtkey"; SRC_CERT="${INSTALL_DIR}/psmgw.crt"; SRC_KEY="${INSTALL_DIR}/psmgw.key"
        log "OK" "psmgw.crt + psmgw.key found by standard names"
    elif [[ ${#pfx[@]} -gt 0 ]] && confirm "Use a PFX file (domain / org certificate)?"; then
        CERT_SOURCE="pfx"
        if [[ ${#pfx[@]} -eq 1 ]]; then PFX_FILE="${pfx[0]}"
        else PFX_FILE="$(choose_from_list "Choose the gateway PFX:" "${pfx[@]}")"; fi
        log "OK" "Gateway PFX: $(basename "${PFX_FILE}")"
    elif [[ ${#crt[@]} -gt 0 ]]; then
        CERT_SOURCE="crtkey"
        SRC_CERT="$(choose_from_list "Choose the gateway certificate (.crt/.pem):" "${crt[@]}")"
        if [[ ${#key[@]} -eq 0 ]]; then
            die "The certificate needs a private key (.key). Place it alongside and re-run."
        elif [[ ${#key[@]} -eq 1 ]]; then SRC_KEY="${key[0]}"
        else SRC_KEY="$(choose_from_list "Choose the private key (.key):" "${key[@]}")"; fi
        log "OK" "Certificate: $(basename "${SRC_CERT}"), key: $(basename "${SRC_KEY}")"
    else
        if confirm "No suitable files. Generate a self-signed certificate (test use only)?"; then
            CERT_SOURCE="self"; log "WARN" "A self-signed certificate will be generated"
        else
            die "A gateway certificate is required."
        fi
    fi

    # ---- PVWA CA certificate (for JWT) ----
    echo ""; log "INFO" "=== PVWA CA certificate (JWT validation) ==="
    local remaining=()
    for f in "${crt[@]}"; do [[ "${f}" == "${SRC_CERT}" ]] && continue; remaining+=("${f}"); done
    if [[ -f "${INSTALL_DIR}/pvwa_ca.crt" ]]; then
        CERT_PVWA_CA="${INSTALL_DIR}/pvwa_ca.crt"; log "OK" "pvwa_ca.crt found by standard name"
    elif [[ ${#remaining[@]} -gt 0 ]]; then
        CERT_PVWA_CA="$(choose_from_list "Choose the PVWA CA certificate:" "${remaining[@]}")"
        log "OK" "PVWA CA: $(basename "${CERT_PVWA_CA}")"
    else
        log "WARN" "PVWA CA certificate not found - without it JWT validation (and gateway startup) will not work"
        confirm "Continue without the PVWA CA?" || die "Add the PVWA CA and re-run."
    fi

    # ---- Root/intermediate CA of the PVWA chain (optional) ----
    echo ""; log "INFO" "=== PVWA CA chain (optional) ==="
    local root_cands=()
    for f in "${crt[@]}"; do
        [[ "${f}" == "${SRC_CERT}" || "${f}" == "${CERT_PVWA_CA}" ]] && continue
        root_cands+=("${f}")
    done
    if confirm "Is PVWA signed by an internal corporate CA (intermediate/root present)?"; then
        USE_INTERNAL_CA=true
        if [[ -f "${INSTALL_DIR}/root_ca.crt" ]]; then CERT_ROOT_CA="${INSTALL_DIR}/root_ca.crt"
        elif [[ -f "${INSTALL_DIR}/root_ca.cer" ]]; then CERT_ROOT_CA="${INSTALL_DIR}/root_ca.cer"
        elif [[ ${#root_cands[@]} -gt 0 ]]; then
            CERT_ROOT_CA="$(choose_from_list "Choose the root/intermediate CA:" "${root_cands[@]}")"
        else
            log "WARN" "No separate CA found (this is normal for a 2-tier chain)"
            USE_INTERNAL_CA=false
        fi
        [[ -n "${CERT_ROOT_CA}" ]] && log "OK" "Root/Intermediate CA: $(basename "${CERT_ROOT_CA}")"
    else
        log "INFO" "No additional CA chain will be used"
    fi
}

collect_user_input() {
    log "STEP" "--- Installation parameters ---"

    while [[ -z "${GW_FQDN}" ]]; do
        printf '%b' "${YELLOW}FQDN of this server (e.g. psmgw.company.com): ${NC}"
        read -r GW_FQDN </dev/tty
    done
    log "OK" "FQDN: ${GW_FQDN}"

    while [[ ! "${PVWA_ADDRESS}" =~ ^https?:// ]]; do
        printf '%b' "${YELLOW}PVWA address (e.g. https://pvwa.company.com/PasswordVault): ${NC}"
        read -r PVWA_ADDRESS </dev/tty
    done
    log "OK" "PVWA: ${PVWA_ADDRESS}"

    # Keystore password
    while [[ ${#KEYSTORE_PASS} -lt 6 ]]; do
        printf '%b' "${YELLOW}Password for the Java keystore (>=6 chars): ${NC}"
        read -rs KEYSTORE_PASS </dev/tty; echo ""
        if [[ ${#KEYSTORE_PASS} -ge 6 ]]; then
            local c; printf '%b' "${YELLOW}Repeat the password: ${NC}"; read -rs c </dev/tty; echo ""
            [[ "${KEYSTORE_PASS}" == "${c}" ]] || { echo "${RED}Mismatch${NC}"; KEYSTORE_PASS=""; }
        fi
    done
    log "OK" "Keystore password accepted (not written to the log)"

    # PFX password (if required)
    if [[ "${CERT_SOURCE}" == "pfx" && -z "${PFX_PASS}" ]]; then
        log "INFO" "If the PFX has no password, just press Enter."
        printf '%b' "${YELLOW}PFX password: ${NC}"; read -rs PFX_PASS </dev/tty; echo ""
        log "OK" "PFX password accepted (not written to the log)"
    fi

    # Internal webapp<->guacd communication
    if [[ -z "${INTERNAL_COMM}" ]]; then
        if confirm "Secure webapp<->guacd communication with TLS? (recommended; 'No' = test use only)"; then
            INTERNAL_COMM="TLS"
        else
            INTERNAL_COMM="Normal"
        fi
    fi
    log "INFO" "InternalCommunicationType=${INTERNAL_COMM}"

    # guacd<->PSM communication (RDP by default; TLS if the PSM has RDP-over-TLS enabled)
    if [[ -z "${TARGET_COMM}" ]]; then
        if confirm "Does the target PSM have RDP-over-TLS enabled (TargetCommunicationType=TLS)?"; then
            TARGET_COMM="TLS"
        else
            TARGET_COMM="RDP"
        fi
    fi
    log "INFO" "TargetCommunicationType=${TARGET_COMM}"
    if [[ "${TARGET_COMM}" == "TLS" && -z "${PSM_CA_FILE}" ]]; then
        local cas=(); find_files "${INSTALL_DIR}" '*.pem' cas
        local more=(); find_files "${INSTALL_DIR}" '*.cer' more; cas+=("${more[@]}")
        local crts=(); find_files "${INSTALL_DIR}" '*.crt' crts; cas+=("${crts[@]}")
        if [[ ${#cas[@]} -gt 0 ]]; then
            PSM_CA_FILE="$(choose_from_list "Choose the CA that signed the PSM certificate:" "${cas[@]}")"
        else
            log "WARN" "PSM CA not found - TargetCommunicationType=TLS will require manual setup"
        fi
    fi

    # Tomcat hardening - item by item (see hardening_menu).
    hardening_menu "${HARDEN_TOMCAT}"
    prod_menu "install"

    # Host hardening (CIS) - script, inspection and arguments
    host_hardening_menu
    log "INFO" "CIS host hardening: ${APPLY_HARDENING}"
}

check_pvwa() {
    log "STEP" "--- Checking PVWA reachability ---"
    local code
    code="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 10 --max-time 15 "${PVWA_ADDRESS}" 2>/dev/null || true)"
    [[ -z "${code}" ]] && code="000"
    if [[ "${code}" == "000" ]]; then
        log "WARN" "PVWA is unreachable (no connection). JWT validation will not work without PVWA."
        confirm "Continue?" || exit 0
    elif [[ "${code}" =~ ^(200|301|302|401|403)$ ]]; then
        log "OK" "PVWA responds (HTTP ${code}) - network reachable (JWT is verified on the first user connection)"
    else
        log "WARN" "PVWA returned HTTP ${code}"
        confirm "Continue?" || exit 0
    fi
}

print_summary() {
    log "STEP" "--- Summary ---"
    echo "${CYAN}${BOLD}============================================================${NC}"
    printf '  RPM package:        %s\n' "$(basename "${RPM_FILE}")"
    printf '  Version / Java:     %s / Java %s\n' "${CARK_VERSION:-?}" "${JAVA_MAJOR}"
    printf '  Tomcat archive:     %s\n' "$(basename "${TOMCAT_ARCHIVE}")"
    printf '  Gateway FQDN:       %s\n' "${GW_FQDN}"
    printf '  PVWA address:       %s\n' "${PVWA_ADDRESS}"
    case "${CERT_SOURCE}" in
        pfx)    printf '  Gateway certificate:%s (PFX)\n' " $(basename "${PFX_FILE}")";;
        crtkey) printf '  Gateway certificate:%s + %s\n' " $(basename "${SRC_CERT}")" "$(basename "${SRC_KEY}")";;
        self)   printf '  Gateway certificate: SELF-SIGNED (will be created)\n';;
    esac
    printf '  PVWA CA (JWT):      %s\n' "${CERT_PVWA_CA:+$(basename "${CERT_PVWA_CA}")}"
    [[ -n "${CERT_ROOT_CA}" ]] && printf '  PVWA CA chain:      %s\n' "$(basename "${CERT_ROOT_CA}")"
    printf '  webapp<->guacd:     %s\n' "${INTERNAL_COMM}"
    printf '  guacd<->PSM:        %s%s\n' "${TARGET_COMM}" "$( [[ "${TARGET_COMM}" == TLS && -n "${PSM_CA_FILE}" ]] && echo " (CA: $(basename "${PSM_CA_FILE}"))" )"
    printf '  RPM GPG check:      %s\n' "$(${HAS_GPG_KEY} && echo Yes || echo 'No')"
    printf '  Tomcat hardening:   RPM=%s webapps=%s listings=%s verbs=%s version=%s shutdown=%s\n' \
        "${HARD_OPT_RPM}" "${HARD_OPT_WEBAPPS}" "${HARD_OPT_LISTINGS}" "${HARD_OPT_METHODS}" \
        "${HARD_OPT_SERVERINFO}" "${HARD_OPT_SHUTDOWN}"
    printf '  CIS host hardening: %s\n' "${APPLY_HARDENING}"
    printf '  Firewall / boot:    %s / %s\n' "${PROD_FIREWALL}" "${PROD_ENABLE_BOOT}"
    printf '  Start services:     %s\n' "${PROD_START_SERVICES}"
    echo "${CYAN}${BOLD}============================================================${NC}"
    confirm "All correct? Start the installation?" || { log "INFO" "Cancelled by user"; exit 0; }
}

# =============================================================================
# PHASE 2 - INSTALLATION
# =============================================================================
install_dependencies() {
    log "STEP" "--- Installing dependencies ---"
    # keytool and openssl must be present BEFORE the RPM (keystore build, cert
    # handling). The RPM pulls its own lib dependencies (guacd) via dnf.
    command -v openssl >/dev/null 2>&1 || dnf_try "Install openssl" openssl || true
    dnf_try "Install firewalld and curl" firewalld curl || true
    command -v python3 >/dev/null 2>&1 || dnf_try "Install python3" python3 || true

    # The JDK comes from the source chosen in java_menu (repositories, a local
    # RPM directory, a tarball or an existing JAVA_HOME). provide_java resolves
    # JAVA_HOME from the file list of the installed package - NOT from the
    # /usr/lib/jvm/java-N* glob, whose first match is the alternatives symlink
    # that may still point at another JDK.
    provide_java
    [[ -n "${JAVA_BIN}" && -x "${JAVA_BIN}" ]] || die "Java not found after installation."
    log "OK" "JDK: ${JAVA_HOME_DIR}"
    log "INFO" "cacerts: ${CACERTS}"
}

# SELinux: files unpacked from the tarball get the default context of /opt and
# systemd cannot execute bin/startup.sh (execve EACCES). The bin_t type is
# recorded as a file-context rule (semanage) and applied with restorecon, so
# it survives a relabel or a restorecon; chcon alone does not.
selinux_tomcat_bin() {
    command -v getenforce >/dev/null 2>&1 || return 0
    [[ "$(getenforce 2>/dev/null)" == "Disabled" ]] && return 0
    if command -v semanage >/dev/null 2>&1 && command -v restorecon >/dev/null 2>&1; then
        semanage fcontext -a -t bin_t "${CATALINA_HOME}/bin(/.*)?" >>"${LOG_FILE}" 2>&1 \
            || semanage fcontext -m -t bin_t "${CATALINA_HOME}/bin(/.*)?" >>"${LOG_FILE}" 2>&1 || true
        run "SELinux: bin_t on ${CATALINA_HOME}/bin (semanage rule + restorecon)" restorecon -R "${CATALINA_HOME}/bin" || true
    else
        run "SELinux: chcon bin_t on ${CATALINA_HOME}/bin (semanage missing - lost on a relabel)" \
            chcon -R -t bin_t "${CATALINA_HOME}/bin/" || true
    fi
}

setup_tomcat() {
    log "STEP" "--- Deploying Tomcat ---"
    run "Create ${CATALINA_HOME}" mkdir -p "${CATALINA_HOME}"
    if ! id tomcat &>/dev/null; then
        run "Create tomcat user" \
            useradd -m -s /sbin/nologin -k /dev/null -d "${CATALINA_HOME}" tomcat
    else
        log "INFO" "tomcat user already exists"
    fi
    run "Extract Tomcat" tar xf "${TOMCAT_ARCHIVE}" -C "${CATALINA_HOME}" --strip-components=1 \
        || die "Failed to extract Tomcat."
    run "Set tomcat:tomcat ownership on ${CATALINA_HOME}" chown -R tomcat:tomcat "${CATALINA_HOME}"
    run "Set execute bit on bin/*.sh" chmod +x "${CATALINA_HOME}"/bin/*.sh

    selinux_tomcat_bin
    run "Set 600 permissions on server.xml" chmod 600 "${CATALINA_HOME}/conf/server.xml"

    local jh; jh="$(java_stable_home "${JAVA_HOME_DIR}" "${JAVA_MAJOR}")"
    [[ -x "${jh}/bin/java" ]] || jh="${JAVA_HOME_DIR}"
    log "INFO" "Create /etc/systemd/system/tomcat.service (JAVA_HOME=${jh})"
    cat > /etc/systemd/system/tomcat.service <<EOF
[Unit]
Description=Apache Tomcat Web Application Container
After=syslog.target network.target

[Service]
Type=forking
Environment=JAVA_HOME=${jh}
Environment=CATALINA_PID=${CATALINA_HOME}/temp/tomcat.pid
Environment=CATALINA_HOME=${CATALINA_HOME}
Environment=CATALINA_BASE=${CATALINA_HOME}
Environment='CATALINA_OPTS=-Xms128M -Xmx765M -server -XX:+UseParallelGC'
Environment='JAVA_OPTS=-Djava.awt.headless=true -Djava.security.egd=file:/dev/./urandom'

ExecStart=${CATALINA_HOME}/bin/startup.sh
ExecStop=/bin/kill -15 \$MAINPID

User=tomcat
Group=tomcat

[Install]
WantedBy=multi-user.target
EOF
    run "Set ownership on tomcat.service" chown root:root /etc/systemd/system/tomcat.service
    run "systemctl daemon-reload" systemctl daemon-reload
    [[ "${PROD_ENABLE_BOOT}" == "yes" ]] && run "Enable tomcat at boot" systemctl enable tomcat \
                                         || log "INFO" "Boot enablement skipped by choice"
    return 0
}

# Unified pipeline for ALL certificate sources:
#   the output is always:  cert.crt (PEM)  +  key.pem (UNENCRYPTED PEM, required by guacd)
#   plus a PKCS12 keystore for Tomcat with a SINGLE password (store == key).
# Everything is built next to the live files as *.new and swapped in only when
# the whole set is ready, so a wrong password or a broken PFX leaves the
# running gateway untouched. The replaced files are kept as *.psmgw-<ts>.bak.
prepare_certificates() {
    log "STEP" "--- Preparing certificates and keystore ---"
    run "Create certificate directory ${CERT_DIR}" mkdir -p "${CERT_DIR}"
    local c="${GW_CERT_PEM}.new" k="${GW_KEY_PEM}.new" ks="${KEYSTORE}.new" f

    # Pass passwords via the environment (not argv) so they do not show up in ps.
    export _KSP="${KEYSTORE_PASS}" _PFXP="${PFX_PASS:-}"
    rm -f "${c}" "${k}" "${ks}"
    (umask 077; : > "${k}")

    case "${CERT_SOURCE}" in
        pfx)
            log "INFO" "Extracting cert.crt and key.pem from the PFX (unencrypted key, for guacd)"
            # OpenSSL 3.x may reject legacy algorithms in Windows PFX files -> retry with -legacy.
            local extra=""
            if ! openssl pkcs12 -in "${PFX_FILE}" -nocerts -nodes -passin env:_PFXP \
                    -out "${k}" >> "${LOG_FILE}" 2>&1; then
                log "WARN" "Standard extraction failed - retrying with -legacy (typical for Windows PFX)"
                extra="-legacy"
                openssl pkcs12 ${extra} -in "${PFX_FILE}" -nocerts -nodes -passin env:_PFXP \
                    -out "${k}" >> "${LOG_FILE}" 2>&1 \
                    || die "Failed to extract the private key from the PFX (check the PFX password). Nothing was changed."
            fi
            openssl pkcs12 ${extra} -in "${PFX_FILE}" -clcerts -nokeys -passin env:_PFXP \
                -out "${c}.raw" >> "${LOG_FILE}" 2>&1 \
                || die "Failed to extract the certificate from the PFX. Nothing was changed."
            # Normalize the certificate (strip bag attributes).
            openssl x509 -in "${c}.raw" -out "${c}" >> "${LOG_FILE}" 2>&1 || cp "${c}.raw" "${c}"
            rm -f "${c}.raw"
            # CA chain from the PFX (if present) - useful for the keystore.
            openssl pkcs12 ${extra} -in "${PFX_FILE}" -cacerts -nokeys -passin env:_PFXP \
                -out "${CERT_DIR}/chain.pem" >> "${LOG_FILE}" 2>&1 || true
            [[ -s "${CERT_DIR}/chain.pem" ]] && CHAIN_FILE="${CERT_DIR}/chain.pem"
            log "OK" "Extracted cert.crt + key.pem from the PFX"
            ;;
        crtkey)
            log "INFO" "Preparing cert.crt and key.pem from the provided files"
            openssl x509 -in "${SRC_CERT}" -out "${c}" >> "${LOG_FILE}" 2>&1 \
                || openssl x509 -inform DER -in "${SRC_CERT}" -out "${c}" >> "${LOG_FILE}" 2>&1 \
                || die "${SRC_CERT} is not an X.509 certificate. Nothing was changed."
            # Convert the key to an UNENCRYPTED PEM (guacd cannot prompt for a password).
            if openssl pkey -in "${SRC_KEY}" -passin pass: -out "${k}" >> "${LOG_FILE}" 2>&1; then
                :
            else
                log "WARN" "The key is encrypted - enter the private key password"
                local kp; printf '%b' "${YELLOW}Private key password: ${NC}"; read -rs kp </dev/tty; echo ""
                export _KEYP="${kp}"
                openssl pkey -in "${SRC_KEY}" -passin env:_KEYP -out "${k}" >> "${LOG_FILE}" 2>&1 \
                    || die "Failed to decrypt the private key. Nothing was changed."
                unset _KEYP
            fi
            log "OK" "cert.crt + key.pem prepared"
            ;;
        self)
            log "INFO" "Generating a self-signed certificate (CN/SAN=${GW_FQDN})"
            openssl req -x509 -nodes -days 365 -newkey rsa:4096 \
                -keyout "${k}" -out "${c}" \
                -subj "/CN=${GW_FQDN}/O=CyberArk/C=US" \
                -addext "subjectAltName=DNS:${GW_FQDN}" >> "${LOG_FILE}" 2>&1 \
                || die "Failed to generate the self-signed certificate."
            log "OK" "Self-signed certificate created"
            ;;
    esac

    # The key must match the certificate (public keys compared: RSA and EC alike).
    local cpub kpub
    cpub="$(openssl x509 -in "${c}" -noout -pubkey 2>/dev/null | openssl md5 2>/dev/null)"
    kpub="$(openssl pkey -in "${k}" -pubout 2>/dev/null | openssl md5 2>/dev/null)"
    if [[ -z "${cpub}" || -z "${kpub}" ]]; then
        log "WARN" "Could not compare the certificate and the key - verify them manually"
    elif [[ "${cpub}" != "${kpub}" ]]; then
        rm -f "${c}" "${k}"
        die "The private key does NOT match the certificate - TLS would not start. Nothing was changed."
    else
        log "OK" "The private key matches the certificate"
    fi

    # PKCS12 from cert.crt + key.pem with a SINGLE password, then imported by
    # keytool of the JVM that runs Tomcat, so the keystore is in the format this
    # JVM reads. OpenSSL 3 writes AES/PBKDF2 PKCS12 by default; a Java 8 older
    # than 8u301 cannot read that, so a failed import is retried once with the
    # 3DES/SHA1 PKCS12 every Java version reads (no legacy provider needed).
    local p12="${CERT_DIR}/keystore_tmp.p12" kt certfile_arg=() try
    kt="$(kt_of "${JAVA_HOME_DIR}")"
    [[ -n "${CHAIN_FILE}" ]] && certfile_arg=(-certfile "${CHAIN_FILE}")
    for try in default compat; do
        rm -f "${p12}" "${ks}"
        if [[ "${try}" == "default" ]]; then
            openssl pkcs12 -export -in "${c}" -inkey "${k}" "${certfile_arg[@]}" \
                -name psmgw -passout env:_KSP -out "${p12}" >> "${LOG_FILE}" 2>&1 \
                || die "Failed to build PKCS12 from the certificate and key. Nothing was changed."
        else
            log "WARN" "keytool could not read the PKCS12 - rebuilding it with PBE-SHA1-3DES / SHA1 MAC"
            openssl pkcs12 -export -in "${c}" -inkey "${k}" "${certfile_arg[@]}" \
                -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 \
                -name psmgw -passout env:_KSP -out "${p12}" >> "${LOG_FILE}" 2>&1 || break
        fi
        if "${kt}" -importkeystore \
                -srckeystore "${p12}" -srcstoretype PKCS12 -srcstorepass:env _KSP \
                -destkeystore "${ks}" -deststoretype PKCS12 -deststorepass:env _KSP \
                -noprompt >> "${LOG_FILE}" 2>&1; then
            break
        fi
        rm -f "${ks}"
    done
    rm -f "${p12}"
    [[ -s "${ks}" ]] || { rm -f "${c}" "${k}"; die "Failed to import the PKCS12 into a keystore (${kt}). Nothing was changed."; }

    # Swap the complete set in; keep what it replaces.
    for f in "${GW_CERT_PEM}" "${GW_KEY_PEM}" "${KEYSTORE}"; do
        [[ -f "${f}" ]] && cp -p "${f}" "${f}.psmgw-${TIMESTAMP}.bak"
    done
    mv -f "${c}" "${GW_CERT_PEM}"; mv -f "${k}" "${GW_KEY_PEM}"; mv -f "${ks}" "${KEYSTORE}"
    log "OK" "Keystore (PKCS12) ready: ${KEYSTORE}"

    run "Set keystore permissions (${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}, 600)" \
        chown "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${KEYSTORE}"
    chmod 600 "${KEYSTORE}" 2>/dev/null || true
    chmod 640 "${GW_CERT_PEM}" "${GW_KEY_PEM}" 2>/dev/null || true
    unset _KSP _PFXP
}

# The connector is generated in the form the deployed Tomcat major reads:
# attributes on <Connector> for Tomcat 9, a nested <SSLHostConfig><Certificate>
# for 10.1+ (15.2 needs Tomcat 10.1, where the attribute form leaves nothing
# listening on the port).
configure_tomcat_ssl() {
    log "STEP" "--- Tomcat SSL connector (server.xml) ---"
    local server_xml="${CATALINA_HOME}/conf/server.xml" maj
    maj="$(tomcat_major_of_tree)"
    [[ "${maj}" =~ ^[0-9]+$ ]] || maj="${REQ_TOMCAT_MAJOR:-9}"
    upg_build_connector "${maj}"
    serverxml_set_connector "${server_xml}" "${UPG_CONNECTOR_FILE}" || die "Failed to edit server.xml."
    log "OK" "server.xml configured (port ${CONNECTOR_PORT}, Tomcat ${maj} connector form)"
    chmod 600 "${server_xml}" 2>/dev/null || true
    chown tomcat:tomcat "${server_xml}" 2>/dev/null || true
}

setup_firewall() {
    if [[ "${PROD_FIREWALL}" != "yes" ]]; then
        log "INFO" "firewalld step skipped by choice - make sure ${PUBLIC_PORT}/tcp reaches ${CONNECTOR_PORT}"
        return 0
    fi
    log "STEP" "--- firewalld: ${PUBLIC_PORT} -> ${CONNECTOR_PORT} ---"
    run "Start firewalld" systemctl enable --now firewalld || true
    run "Forward port ${PUBLIC_PORT}->${CONNECTOR_PORT}" \
        firewall-cmd --permanent --add-forward-port=port="${PUBLIC_PORT}":proto=tcp:toport="${CONNECTOR_PORT}" || true
    run "Open port ${PUBLIC_PORT}/tcp" firewall-cmd --permanent --add-port="${PUBLIC_PORT}"/tcp || true
    run "Apply firewalld rules" firewall-cmd --reload || true
    log "INFO" "Note: the forward applies to EXTERNAL clients (PREROUTING);"
    log "INFO" "the local health-check hits port ${CONNECTOR_PORT} directly."
}

start_tomcat_early() {
    [[ "${PROD_START_SERVICES}" == "yes" ]] || { log "INFO" "Early Tomcat start skipped by choice"; return 0; }
    log "STEP" "--- First Tomcat start (keystore/connector check) ---"
    if run "Start Tomcat" systemctl start tomcat; then
        sleep 2
        if systemctl is-active --quiet tomcat; then
            log "OK" "Tomcat is active"
        else
            log "WARN" "Tomcat is not active after the first start"
            diag_service tomcat
        fi
    else
        log "WARN" "Tomcat did not start at this stage - continuing, will restart at the end"
    fi
}

configure_psmgwparms() { write_psmgwparms "tomcat" "tomcat" "${PVWA_ADDRESS}"; }

install_rpm() { rpm_transaction "install"; }

configure_guacd() {
    log "STEP" "--- Configuring guacd ---"

    # Grant the guacd service user access to the key/certificate.
    if id psmgwuser &>/dev/null; then
        grant_guacd_access "${GW_CERT_PEM}" "${GW_KEY_PEM}"
    else
        log "WARN" "psmgwuser not found - check permissions on ${CERT_DIR} manually"
    fi

    if [[ "${INTERNAL_COMM}" != "TLS" ]]; then
        log "INFO" "InternalCommunicationType=Normal - not configuring TLS between webapp and guacd"
    elif [[ ! -f "${GUACD_CONF}" ]]; then
        log "WARN" "${GUACD_CONF} not found - uncomment [ssl] manually"
    else
        # Uncomment [ssl] (handles both '#[ssl]' and '# [ssl]') and set the paths.
        sed -i -E 's|^[[:space:]]*#[[:space:]]*\[ssl\][[:space:]]*$|[ssl]|' "${GUACD_CONF}"
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*server_certificate[[:space:]]*=.*|server_certificate = ${GW_CERT_PEM}|" "${GUACD_CONF}"
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*server_key[[:space:]]*=.*|server_key = ${GW_KEY_PEM}|" "${GUACD_CONF}"
        # If the lines were absent from the template, append the whole section.
        grep -qE '^\[ssl\]' "${GUACD_CONF}" || printf '\n[ssl]\nserver_certificate = %s\nserver_key = %s\n' \
            "${GW_CERT_PEM}" "${GW_KEY_PEM}" >> "${GUACD_CONF}"
        log "OK" "guacd.conf configured ([ssl] -> cert.crt/key.pem)"
        { echo "=== guacd.conf ==="; cat "${GUACD_CONF}"; echo "=================="; } >> "${LOG_FILE}"
    fi
}

configure_webapp_conf() {
    log "STEP" "--- Webapp psmgw.conf ---"
    if [[ ! -f "${WEBAPP_CONF}" ]]; then
        log "WARN" "${WEBAPP_CONF} not found - skipping (the RPM may have installed to a different path)"
        return
    fi
    set_w() {
        local k="$1" v="$2"
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=.*|${k}=${v}|g" "${WEBAPP_CONF}"
        grep -qE "^${k}=" "${WEBAPP_CONF}" || echo "${k}=${v}" >> "${WEBAPP_CONF}"
    }
    set_w "InternalCommunicationType" "${INTERNAL_COMM}"
    set_w "TargetCommunicationType" "${TARGET_COMM}"
    set_w "EndPointAddress" "${PVWA_ADDRESS}"
    log "OK" "psmgw.conf: Internal=${INTERNAL_COMM}, Target=${TARGET_COMM}"

    # For guacd<->PSM over TLS - the PSM CA as an OpenSSL hash link.
    [[ "${TARGET_COMM}" == "TLS" && -n "${PSM_CA_FILE}" ]] && psm_ca_install "${PSM_CA_FILE}"
    return 0
}

restart_services() {
    if [[ "${PROD_START_SERVICES}" != "yes" ]]; then
        log "WARN" "Services are left stopped by choice. Start them when you are ready:"
        log "WARN" "  systemctl start guacd && systemctl start tomcat"
        return 0
    fi
    log "STEP" "--- Restarting guacd and Tomcat ---"
    [[ "${PROD_ENABLE_BOOT}" == "yes" ]] && systemctl enable guacd >> "${LOG_FILE}" 2>&1 || true

    systemctl restart guacd >> "${LOG_FILE}" 2>&1 || true
    sleep 2
    if systemctl is-active --quiet guacd; then
        log "OK" "guacd is active"
    else
        diag_service guacd
        log "WARN" "guacd-specific causes: missing/broken key.pem, encrypted key, wrong section in guacd.conf"
        log "WARN" "Check: cat -n ${GUACD_CONF}; ls -l ${CERT_DIR}"
    fi

    systemctl restart tomcat >> "${LOG_FILE}" 2>&1 || true
    sleep 2
    if systemctl is-active --quiet tomcat; then
        log "OK" "Tomcat is active"
    else
        diag_service tomcat
    fi
}

# --- Java selection ----------------------------------------------------------
#  The RPM dependency is a MINIMUM, not a pin: a package requiring Java 8 runs on
#  17 or 21. A newer JVM is therefore left alone and a downgrade is never offered.
JAVA_REQ_MIN=""          # minimum major required by the package
JAVA_SOURCE="repo"       # repo | local | existing
JAVA_LOCAL_DIR=""        # directory with JDK RPMs, when JAVA_SOURCE=local
JAVA_EXISTING_HOME=""    # JAVA_HOME chosen by the operator, when JAVA_SOURCE=existing
JAVA_TARBALL=""          # JDK tarball, when JAVA_SOURCE=tarball

# Majors offered by the repositories or already installed, ascending.
java_available_majors() {
    { repos_available && timeout 60 dnf -q list --available 'java-*-openjdk-headless' 2>/dev/null
      timeout 30 dnf -q list --installed 'java-*-openjdk-headless' 2>/dev/null; } \
      | awk '{print $1}' \
      | sed -nE 's/^java-1\.([0-9]+)\.0-openjdk-headless.*/\1/p; s/^java-([0-9]+)-openjdk-headless.*/\1/p' \
      | sort -un
}

# Majors present on this machine under /usr/lib/jvm.
java_installed_majors() {
    local d b
    for d in /usr/lib/jvm/*/; do
        [[ -d "${d}" ]] || continue
        b="$(basename "${d}")"
        case "${b}" in
            java-1.*) echo "${b}" | sed -nE 's/^java-1\.([0-9]+)\.0.*/\1/p' ;;
            java-*)   echo "${b}" | sed -nE 's/^java-([0-9]+)[-.].*/\1/p' ;;
        esac
    done | sort -un
}

# --- Local JDK packages ------------------------------------------------------
#  Match by package metadata, not by file name: a distro OpenJDK is called
#  java-21-openjdk-headless-*.rpm, Corretto is amazon-corretto-21-x64-linux-jdk.rpm
#  and Temurin is temurin-21-jdk-*.rpm. Without repositories dnf cannot fetch the
#  dependencies either: dnf_local adds the RPMs of the same folder that provide
#  what dnf reports missing (never the whole folder, never CyberArk artifacts).
java_local_rpms() {
    local dir="$1" want="$2" f name ver major sel=() hl=()
    [[ -d "${dir}" ]] || return 0
    while IFS= read -r f; do
        name="$(rpm -qp --qf '%{NAME}' "${f}" 2>/dev/null)" || continue
        ver="$(rpm -qp --qf '%{VERSION}' "${f}" 2>/dev/null)"
        major="${ver%%.*}"
        [[ "${major}" == "1" ]] && major="$(cut -d. -f2 <<<"${ver}")"   # 1.8.0 -> 8
        # Debug builds, sources, docs and jmods are never what the gateway runs on.
        case "${name}" in
            *debug*|*-src|*-demo*|*-javadoc*|*-jmods*|*-static-libs*) continue ;;
        esac
        case "${name}" in
            java-*-openjdk*|*corretto*|temurin-*|*-jdk|*jdk*)
                [[ -z "${want}" || "${major}" == "${want}" ]] || continue
                sel+=("${f}"); [[ "${name}" == *-headless ]] && hl+=("${f}")
                ;;
        esac
    done < <(find "${dir}" -maxdepth 2 -name '*.rpm' 2>/dev/null | sort)
    # With a distro OpenJDK set in the folder, only -headless is installed: the
    # desktop package needs X11 libraries an air-gapped host does not have.
    if [[ ${#hl[@]} -gt 0 ]]; then printf '%s\n' "${hl[@]}"
    elif [[ ${#sel[@]} -gt 0 ]]; then printf '%s\n' "${sel[@]}"
    fi
    return 0
}

# Local RPMs that provide what dnf reported missing ("nothing provides X
# needed by ..."), searched in the given directories. dnf installs EVERY file
# it is handed, so only these are added - never the whole folder.
rpms_for_missing() {   # <dnf output> <dir>...
    local out="$1" cap f d; shift
    grep -oE 'nothing provides [^ ]+' <<<"${out}" | awk '{print $3}' | sort -u | while IFS= read -r cap; do
        for d in "$@"; do
            [[ -n "${d}" && -d "${d}" ]] || continue
            while IFS= read -r f; do
                case "${f##*/}" in CARKpsmgw-*) continue ;; esac
                # grep's own status is taken (input by redirection): in a pipeline under
                # pipefail an early match ends grep, the writer dies of SIGPIPE and a
                # package that DOES provide the capability is reported as not providing it
                if grep -qxF -- "${cap}" < <(rpm -qp --provides "${f}" 2>/dev/null | awk '{print $1}') \
                   || { [[ "${cap}" == /* ]] && grep -qxF -- "${cap}" < <(rpm -qpl "${f}" 2>/dev/null); }; then
                    echo "${f}"; continue 3
                fi
            done < <(find "${d}" -maxdepth 2 -name '*.rpm' 2>/dev/null | sort -V)
        done
    done | sort -u
}

# dnf <action> of the given RPM files; a failure on missing dependencies is
# retried (3 rounds) with the local RPMs that provide them. Output: DNF_OUT.
DNF_OUT=""
dnf_local() {   # <action> <search dirs, ':'-separated> <rpm>...
    local action="$1" dirs="$2" rc=0 r add=() new=() extra=() x; shift 2
    local -a sdirs; IFS=':' read -r -a sdirs <<<"${dirs}"
    DNF_OUT="$(dnf "${action}" -y "${DNF_ARGS[@]}" "$@" 2>&1)" || rc=$?
    printf '%s\n' "${DNF_OUT}" >> "${LOG_FILE}"
    for r in 1 2 3; do
        [[ ${rc} -ne 0 ]] || break
        mapfile -t add < <(rpms_for_missing "${DNF_OUT}" "${sdirs[@]}")
        new=(); for x in "${add[@]}"; do [[ " ${extra[*]} " == *" ${x} "* ]] || new+=("${x}"); done
        [[ ${#new[@]} -gt 0 ]] || break
        extra+=("${new[@]}")
        log "WARN" "Missing dependencies found as local RPMs: ${new[*]##*/} - retrying (round ${r})"
        rc=0
        if [[ "${action}" == "reinstall" ]]; then
            # reinstall refuses packages that are not installed: deps first
            DNF_OUT="$(dnf install -y "${DNF_ARGS[@]}" "${extra[@]}" 2>&1 && dnf reinstall -y "${DNF_ARGS[@]}" "$@" 2>&1)" || rc=$?
        else
            DNF_OUT="$(dnf "${action}" -y "${DNF_ARGS[@]}" "$@" "${extra[@]}" 2>&1)" || rc=$?
        fi
        printf '%s\n' "${DNF_OUT}" >> "${LOG_FILE}"
    done
    if [[ ${rc} -ne 0 ]]; then
        grep -i 'nothing provides' <<<"${DNF_OUT}" | head -5 | while read -r x; do
            log "ERROR" "Missing dependency -> bring this RPM into ${dirs%%:*}: ${x#*nothing provides }"
        done
    fi
    return ${rc}
}

# Is this major available anywhere: installed, repository, local RPMs?
java_source_check() {
    local m="$1" base arr=()
    base="$(java_pkg_base "${m}")"
    rpm -q "${base}" >/dev/null 2>&1 && { echo "installed"; return 0; }
    rpm -q "${base}-headless" >/dev/null 2>&1 && { echo "installed"; return 0; }
    [[ -n "$(find /usr/lib/jvm -maxdepth 1 -name "$(java_dir_glob "${m}")" 2>/dev/null)" ]] && { echo "installed"; return 0; }
    repo_has_pkg "${base}-headless" && { echo "repo"; return 0; }
    repo_has_pkg "${base}" && { echo "repo"; return 0; }
    mapfile -t arr < <(java_local_rpms "${INSTALL_DIR}" "${m}")
    [[ ${#arr[@]} -gt 0 ]] && { echo "local"; return 0; }
    echo "none"; return 1
}

# Non-LTS releases get no updates and are usually not in the distribution repos.
java_is_lts() {
    case "$1" in 8|11|17|21|25) return 0 ;; *) return 1 ;; esac
}

# Unpack a JDK tarball into /usr/lib/jvm and register it with alternatives.
java_install_tarball() {
    local tb="$1" top=""
    [[ -f "${tb}" ]] || { log "ERROR" "Tarball not found: ${tb}"; return 1; }
    top="$(tar tzf "${tb}" 2>/dev/null | head -1 | cut -d/ -f1)"
    [[ -n "${top}" ]] || { log "ERROR" "Cannot read ${tb}"; return 1; }
    mkdir -p /usr/lib/jvm
    run "Unpack ${tb##*/} into /usr/lib/jvm" tar xzf "${tb}" -C /usr/lib/jvm || return 1
    java_set_home "/usr/lib/jvm/${top}" || { log "ERROR" "No bin/java inside /usr/lib/jvm/${top}"; return 1; }
    log "OK" "JDK unpacked: ${JAVA_HOME_DIR} (Java ${JAVA_MAJOR})"
    return 0
}

# A JDK outside the package manager still has to be the system java.
java_register_alternatives() {
    [[ -x "${JAVA_BIN}" ]] || return 0
    local jb; jb="$(readlink -f "${JAVA_BIN}")"     # alternatives knows real paths only
    if ! grep -q "^${jb} " < <(update-alternatives --display java 2>/dev/null); then
        run "Register ${jb} with alternatives" \
            update-alternatives --install /usr/bin/java java "${jb}" 20000 || true
    fi
    run "update-alternatives --set java ${jb}" update-alternatives --set java "${jb}" || true
    return 0
}

# The JVM must satisfy the package AND the Tomcat that will run the webapp.
java_compat_check() {
    local m="$1" tv need=""
    [[ "${m}" =~ ^[0-9]+$ ]] || return 0
    if [[ -n "${JAVA_REQ_MIN}" && "${JAVA_REQ_MIN}" =~ ^[0-9]+$ && "${m}" -lt "${JAVA_REQ_MIN}" ]]; then
        log "WARN" "Java ${m} is below the ${JAVA_REQ_MIN} the CyberArk package requires"
    fi
    # The real Tomcat version (archive being deployed, else the tree); with
    # none known, the major the webapp needs.
    tv="$(tomcat_target_version)"; need="$(tomcat_java_min "${tv}")"
    if [[ -z "${need}" ]]; then
        tv="${REQ_TOMCAT_MAJOR}"
        case "${tv}" in 11) need=17 ;; 10) need=11 ;; 9) need=8 ;; esac
    fi
    if [[ -n "${need}" && "${m}" -lt "${need}" ]]; then
        log "WARN" "Tomcat ${tv} needs Java ${need} or later - Java ${m} will not start it"
    fi
    java_is_lts "${m}" || log "WARN" "Java ${m} is not an LTS release: no security updates and not in the distribution repositories"
    return 0
}

# Interactive Java decision. Sets DO_JAVA, JAVA_MAJOR, JAVA_SOURCE and friends.
# Majors that satisfy the requirement of the (to-be-)installed package:
# union of the repositories, what is on disk, and the canonical LTS line-up
# (17/21) so the "switch major" list is never empty offline.
java_targets() {
    { java_available_majors; java_installed_majors
      echo "${JAVA_REQ_MIN:-8}"; echo 17; echo 21; } \
        | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -nu \
        | awk -v m="${JAVA_REQ_MIN:-8}" '$1 >= m'
}

# Ask where the JDK of ONE given major comes from. Sets JAVA_SOURCE plus the
# source-specific variables. Returns 1 when the operator backs out.
java_source_menu() {
    local m="$1" sopts=() sc p ihome=""
    if [[ "$(java_source_check "${m}")" == "installed" ]]; then
        ihome="$(find /usr/lib/jvm -maxdepth 1 -name "$(java_dir_glob "${m}")" ! -type l 2>/dev/null | sort -V | tail -1)"
        [[ -z "${ihome}" ]] && ihome="$(find /usr/lib/jvm -maxdepth 1 -name "$(java_dir_glob "${m}")" 2>/dev/null | head -1)"
    fi
    sopts=()
    if [[ "${REPOS_OK}" == "yes" ]]; then
        sopts+=("The repositories: dnf install the latest ${m} build ($(java_pkg_base "${m}")-headless)")
    else
        sopts+=("The repositories - UNREACHABLE now; dnf would fall back to local RPMs in ${INSTALL_DIR}")
    fi
    sopts+=("A directory with vendor RPMs, e.g. ${INSTALL_DIR} (OpenJDK/Corretto/Temurin/Oracle)")
    sopts+=("A JDK tarball (.tar.gz)")
    sopts+=("A JDK already unpacked on this machine (I give JAVA_HOME)")
    [[ -n "${ihome}" ]] && sopts+=("The Java ${m} already installed here: ${ihome}")
    sopts+=("Back")
    sc="$(pf_choose "Where does Java ${m} come from?" "${sopts[@]}")"
    local spick="${sopts[$((sc-1))]}"
    case "${spick}" in
        "The repositories"*)
            JAVA_SOURCE="repo"
            [[ "${REPOS_OK}" == "yes" ]] \
                || log "WARN" "Repositories are down - dnf will only succeed if the RPMs are in ${INSTALL_DIR}" ;;
        "A directory with vendor RPMs"*)
            p="$(pf_ask_path "Directory containing the JDK RPMs (Enter = ${INSTALL_DIR})")" || p=""
            [[ -z "${p}" ]] && p="${INSTALL_DIR}"
            JAVA_LOCAL_DIR="${p}"; JAVA_SOURCE="local"
            local found=(); mapfile -t found < <(java_local_rpms "${p}" "${m}")
            if [[ ${#found[@]} -gt 0 ]]; then
                log "OK" "Found in ${p}: $(basename "${found[-1]}")"
            else
                log "WARN" "No Java ${m} package detected in ${p} - the install step will fail unless it appears there"
            fi ;;
        "A JDK tarball"*)
            p="$(pf_ask_path "Path to the JDK tarball (.tar.gz)")" || return 1
            JAVA_TARBALL="${p}"; JAVA_SOURCE="tarball" ;;
        "A JDK already unpacked"*)
            p="$(pf_ask_path "Path to JAVA_HOME (the directory that contains bin/java)")" || return 1
            if [[ -x "${p}/bin/java" || -x "${p}/jre/bin/java" ]]; then
                JAVA_EXISTING_HOME="${p}"; JAVA_SOURCE="existing"
            else
                log "WARN" "Not a JDK directory"; return 1
            fi ;;
        "The Java ${m} already installed here"*)
            JAVA_EXISTING_HOME="${ihome}"; JAVA_SOURCE="existing" ;;
        *) return 1 ;;
    esac
    return 0
}

java_menu() {
    local cur="${UPG_JAVA_CUR_MAJOR:-}" avail=() inst=() c m opts=()
    JAVA_REQ_MIN="${JAVA_MAJOR}"

    # Unattended runs: everything preset through the environment is accepted.
    if [[ "${DO_JAVA}" == "yes" && -n "${JAVA_SOURCE}" ]]; then
        [[ "${JAVA_MAJOR}" =~ ^[0-9]+$ ]] || JAVA_MAJOR="${JAVA_REQ_MIN}"
        log "INFO" "Java preset from the environment: target=${JAVA_MAJOR}, source=${JAVA_SOURCE}"
        return 0
    fi

    # Install mode reaches this menu without an inventory pass - probe the
    # system java so the current major is known.
    if [[ -z "${cur}" ]]; then
        local _jm_jb; _jm_jb="$(command -v java 2>/dev/null || true)"
        if [[ -n "${_jm_jb}" && -x "${_jm_jb}" ]]; then
            cur="$(java_major_of "${_jm_jb}")"
            UPG_JAVA_CUR_MAJOR="${cur}"
            UPG_JAVA_CUR_REAL="$(readlink -f "${_jm_jb}")"
            UPG_JAVA_CUR_HOME="$(java_home_norm "${UPG_JAVA_CUR_REAL%/bin/java}" || true)"
        fi
    fi

    mapfile -t avail < <(java_available_majors)
    mapfile -t inst  < <(java_installed_majors)

    local curfull="" repoline
    [[ -n "${UPG_JAVA_CUR_HOME}" && -x "${UPG_JAVA_CUR_HOME}/bin/java" ]] \
        && curfull="$(java_full_version "${UPG_JAVA_CUR_HOME}/bin/java")"
    if [[ "${REPOS_OK}" == "yes" ]]; then
        repoline="Offered by the repositories: ${avail[*]:-none}"
    else
        repoline="Repositories: UNREACHABLE - 'repository' installs will fall back to local RPMs in ${INSTALL_DIR}"
    fi

    # ---- Step 1: what happens to Java? --------------------------------------
    #  The model: stay on the current major but move to its LATEST build, or
    #  switch to another major (17/21/...), or leave everything untouched.
    local jmode="" tlist=() others=() t
    mapfile -t tlist < <(java_targets)
    for t in "${tlist[@]}"; do [[ "${t}" != "${cur}" ]] && others+=("${t}"); done

    if [[ -n "${cur}" && "${cur}" =~ ^[0-9]+$ && "${JAVA_REQ_MIN}" =~ ^[0-9]+$ ]] \
       && [[ "${cur}" -ge "${JAVA_REQ_MIN}" ]]; then
        explain \
          "JAVA - current: ${cur}${curfull:+ (${curfull})}. The package requires ${JAVA_REQ_MIN} or later." \
          "" \
          "Update within the major = the newest ${cur} build from your chosen source." \
          "Switching major follows the same rules; below ${JAVA_REQ_MIN} is refused." \
          "Whatever changes: the trust-store aliases are migrated to the new cacerts," \
          "JAVA_HOME in tomcat.service is rewritten and update-alternatives repointed." \
          "" \
          "Installed on this machine: ${inst[*]:-none}" \
          "${repoline}"
        c="$(pf_choose "Java ${cur} is in use. What do we do?" \
             "Update within major ${cur} - move to the latest ${cur} build" \
             "Switch to another major (${others[*]:-none listed})" \
             "Keep Java exactly as it is (no changes)")"
        case "${c}" in
            1) jmode="same" ;;
            2) jmode="switch" ;;
            *) DO_JAVA="no"; JAVA_MAJOR="${cur}"
               log "INFO" "Java decision: change=no, target=${cur}, source=${JAVA_SOURCE:-none}"
               return 0 ;;
        esac
    else
        explain \
          "JAVA - an upgrade is required." \
          "" \
          "The package requires Java ${JAVA_REQ_MIN} or later; this host runs Java ${cur:-none}${curfull:+ (${curfull})}." \
          "The webapp will not start on a runtime older than the requirement." \
          "" \
          "Installed on this machine: ${inst[*]:-none}" \
          "${repoline}" \
          "" \
          "The trusted certificates (jwt_endpoint_cert, webapp_guacd_cert and custom" \
          "aliases) are copied into the new trust store, JAVA_HOME in tomcat.service" \
          "is updated and update-alternatives is pointed at the new JDK."
        jmode="switch"
    fi

    # ---- Step 2a: same-major update - only the source is asked --------------
    if [[ "${jmode}" == "same" ]]; then
        DO_JAVA="yes"; JAVA_MAJOR="${cur}"
        if ! java_source_menu "${cur}"; then
            DO_JAVA="no"; JAVA_MAJOR="${cur}"
            log "INFO" "Java decision: change=no, target=${cur}, source=none (backed out)"
            return 0
        fi
        log "INFO" "Java decision: change=yes, target=latest ${JAVA_MAJOR} build, source=${JAVA_SOURCE}"
        return 0
    fi

    # ---- Step 2b: switch major - pick the target, then the source -----------
    opts=()
    for t in "${others[@]}"; do
        local tag=""
        [[ " ${inst[*]} "  == *" ${t} "* ]] && tag=" (installed here)"
        [[ -z "${tag}" && " ${avail[*]} " == *" ${t} "* ]] && tag=" (in the repositories)"
        opts+=("Java ${t}${tag}")
    done
    opts+=("Another major - I will type it")
    opts+=("Back - keep Java as it is")
    c="$(pf_choose "Which major do we move to? (must be >= ${JAVA_REQ_MIN})" "${opts[@]}")"
    local pick="${opts[$((c-1))]}"
    case "${pick}" in
        "Back"*)
            DO_JAVA="no"; JAVA_MAJOR="${cur:-${JAVA_REQ_MIN}}"
            log "INFO" "Java decision: change=no, target=${JAVA_MAJOR}, source=none"
            return 0 ;;
        "Another major"*)
            while :; do
                printf '%b' "${YELLOW}  Java major (for example 11, 17, 21): ${NC}"
                read -r m </dev/tty || m=""
                [[ "${m}" =~ ^[0-9]+$ ]] || { echo "${RED}  Digits only${NC}"; continue; }
                if [[ -n "${JAVA_REQ_MIN}" && "${m}" -lt "${JAVA_REQ_MIN}" ]]; then
                    echo "${RED}  Java ${m} is below the ${JAVA_REQ_MIN} the package requires${NC}"
                    confirm "Use it anyway?" || continue
                fi
                break
            done ;;
        *)  m="${pick#Java }"; m="${m%% *}" ;;
    esac
    DO_JAVA="yes"; JAVA_MAJOR="${m}"
    java_compat_check "${m}"
    if ! java_source_menu "${m}"; then
        DO_JAVA=""; JAVA_SOURCE=""
        java_menu
        return 0
    fi

    # A downgrade is never the right answer to a version requirement.
    if [[ -n "${cur}" && "${cur}" =~ ^[0-9]+$ && "${JAVA_MAJOR}" -lt "${cur}" ]]; then
        log "WARN" "Java ${JAVA_MAJOR} is older than the ${cur} in use - that is a downgrade"
        confirm "Really move from Java ${cur} down to Java ${JAVA_MAJOR}?" \
            || { DO_JAVA="no"; JAVA_MAJOR="${cur}"; log "INFO" "Java left at ${cur}"; }
    fi
    log "INFO" "Java decision: change=${DO_JAVA}, target=${JAVA_MAJOR}, source=${JAVA_SOURCE}"
    return 0
}

# --- Hardening and production switches ---------------------------------------
#  Every item is separate: apply the recommended set with one keystroke or toggle
#  each one. All switches can be pre-set from the environment for unattended runs.

# --- Tomcat hardening switches ----------------------------------------------
HARD_OPT_RPM="${HARD_OPT_RPM:-yes}"                # psmgwparms Hardening=Yes
HARD_OPT_WEBAPPS="${HARD_OPT_WEBAPPS:-yes}"        # keep only guac / guac.war
HARD_OPT_LISTINGS="${HARD_OPT_LISTINGS:-yes}"      # no directory listings
HARD_OPT_METHODS="${HARD_OPT_METHODS:-yes}"        # HTTP verb default-deny
HARD_OPT_SERVERINFO="${HARD_OPT_SERVERINFO:-yes}"  # strip version from catalina.jar
HARD_OPT_SHUTDOWN="${HARD_OPT_SHUTDOWN:-yes}"      # dummy shutdown + server="Apache"

# --- production switches -----------------------------------------------------
PROD_FIREWALL="${PROD_FIREWALL:-yes}"              # firewalld 443 -> connector port
PROD_ENABLE_BOOT="${PROD_ENABLE_BOOT:-yes}"        # tomcat/guacd enabled at boot
PROD_START_SERVICES="${PROD_START_SERVICES:-yes}"  # start services at the end
PROD_KEEP_OLD_TOMCAT="${PROD_KEEP_OLD_TOMCAT:-yes}" # keep the renamed old tree
PROD_FAIL_ON_CHECK="${PROD_FAIL_ON_CHECK:-yes}"    # non-zero exit if checks fail
UPG_DNF_TXN=""                                     # dnf transaction id for rollback
REQ_SERVLET=""                                     # jakarta | javax, read from guac.war
REQ_SERVLET_VER=""                                 # servlet spec version from web.xml
REQ_TOMCAT_MAJOR=""                                # Tomcat major the webapp needs
CACERTS_PASS="${CACERTS_PASS:-changeit}"           # password of the OLD JVM trust store
CACERTS_PASS_NEW="${CACERTS_PASS_NEW:-changeit}"   # password of the NEW JVM trust store

# -----------------------------------------------------------------------------
# toggle_menu <title> <VARNAME|label|why it matters> ...
# -----------------------------------------------------------------------------
toggle_menu() {
    local title="$1"; shift
    local items=("$@")
    local it name rest label why input tok i on
    while true; do
        on=0
        for it in "${items[@]}"; do name="${it%%|*}"; [[ "${!name}" == "yes" ]] && on=$((on+1)); done
        echo ""
        echo "${CYAN}${BOLD}  ${title}${NC}"
        echo "${CYAN}  Numbers toggle an item (e.g. \"2 5\"), 'a' = all on, 'n' = none${NC}"
        echo ""
        i=1
        for it in "${items[@]}"; do
            name="${it%%|*}"; rest="${it#*|}"; label="${rest%%|*}"; why="${rest#*|}"
            if [[ "${!name}" == "yes" ]]; then
                printf '   %b[x]%b %d) %s\n' "${GREEN}" "${NC}" "${i}" "${label}"
            else
                printf '   %b[ ]%b %d) %s\n' "${RED}"   "${NC}" "${i}" "${label}"
            fi
            printf '         %s\n' "${why}"
            i=$((i+1))
        done
        on=0
        for it in "${items[@]}"; do name="${it%%|*}"; [[ "${!name}" == "yes" ]] && on=$((on+1)); done
        if [[ "${on}" -eq 0 ]]; then
            printf '%b' "${YELLOW}  Selection (Enter = APPLY NOTHING, nothing is selected): ${NC}"
        else
            printf '%b' "${YELLOW}  Selection (Enter = APPLY the ${on} item(s) marked [x]): ${NC}"
        fi
        read -r input </dev/tty || input=""
        [[ -z "${input}" ]] && break
        case "${input}" in
            a|A) for it in "${items[@]}"; do printf -v "${it%%|*}" '%s' "yes"; done; continue ;;
            n|N) for it in "${items[@]}"; do printf -v "${it%%|*}" '%s' "no";  done; continue ;;
        esac
        for tok in ${input}; do
            [[ "${tok}" =~ ^[0-9]+$ ]] || continue
            (( tok >= 1 && tok <= ${#items[@]} )) || continue
            it="${items[$((tok-1))]}"; name="${it%%|*}"
            if [[ "${!name}" == "yes" ]]; then printf -v "${name}" '%s' "no"
            else printf -v "${name}" '%s' "yes"; fi
        done
    done
    log "INFO" "${title}: $(for it in "${items[@]}"; do name="${it%%|*}"; printf '%s=%s ' "${name#*_OPT_}" "${!name}"; done)"
    return 0
}

# -----------------------------------------------------------------------------
# Hardening menu - used by both modes
# -----------------------------------------------------------------------------
hardening_menu() {
    local preset="$1"   # "yes"/"no" from the environment, or empty for interactive
    if [[ "${preset}" == "yes" || "${preset}" == "no" ]]; then
        HARD_OPT_RPM="${preset}"; HARD_OPT_WEBAPPS="${preset}"; HARD_OPT_LISTINGS="${preset}"
        HARD_OPT_METHODS="${preset}"; HARD_OPT_SERVERINFO="${preset}"; HARD_OPT_SHUTDOWN="${preset}"
        log "INFO" "Hardening preset from the environment: ${preset}"
        return 0
    fi

    explain \
      "TOMCAT HARDENING - six items, each applied separately." \
      "" \
      "Item 1 is done by the RPM (psmgwparms Hardening=Yes); items 2-6 are the manual steps from" \
      "the same documentation section and must be redone after Tomcat is replaced, because a" \
      "fresh tree brings a default web.xml, catalina.jar and server.xml." \
      "Every item is idempotent - re-running it on a hardened server is safe."

    local c
    c="$(pf_choose "How do you want to handle the Tomcat hardening?" \
         "Apply the recommended set (all six items)" \
         "Choose item by item" \
         "Skip the Tomcat hardening entirely")"
    case "${c}" in
        1) HARD_OPT_RPM=yes; HARD_OPT_WEBAPPS=yes; HARD_OPT_LISTINGS=yes
           HARD_OPT_METHODS=yes; HARD_OPT_SERVERINFO=yes; HARD_OPT_SHUTDOWN=yes
           log "INFO" "Hardening: recommended set" ;;
        3) HARD_OPT_RPM=no; HARD_OPT_WEBAPPS=no; HARD_OPT_LISTINGS=no
           HARD_OPT_METHODS=no; HARD_OPT_SERVERINFO=no; HARD_OPT_SHUTDOWN=no
           log "WARN" "Tomcat hardening skipped entirely" ;;
        *) toggle_menu "Tomcat hardening - select the items to apply" \
             "HARD_OPT_RPM|RPM hardening (psmgwparms Hardening=Yes)|Hides the Tomcat server info and limits the connector to TLSv1.2/1.3 with the approved cipher list. Turn off only if TLS is terminated upstream." \
             "HARD_OPT_WEBAPPS|Clean up webapps (keep only guac and guac.war)|Removes ROOT, docs, examples, manager, host-manager. The examples app is a known attack surface. Turn off if you deliberately host something else in this Tomcat." \
             "HARD_OPT_LISTINGS|Disable directory listings (conf/web.xml)|Stops the default servlet from serving a file index when no welcome page exists." \
             "HARD_OPT_METHODS|Restrict HTTP verbs (conf/web.xml)|Allows GET/POST/HEAD/OPTIONS, returns 403 for PUT, DELETE, PATCH, TRACE, PROPFIND and the rest." \
             "HARD_OPT_SERVERINFO|Strip the version from lib/catalina.jar|Sets server.info to \"Apache Tomcat\" so error pages and banners do not disclose the exact build." \
             "HARD_OPT_SHUTDOWN|Dummy shutdown command + server=\"Apache\"|Replaces the well-known SHUTDOWN string on the Server element and neutralises the connector server attribute." ;;
    esac

    # Any manual step implies the RPM must not fight it; warn about odd combinations.
    if [[ "${HARD_OPT_RPM}" == "no" ]]; then
        log "WARN" "RPM hardening is off - the connector keeps whatever TLS protocols and ciphers it has now"
    fi
    return 0
}

# -----------------------------------------------------------------------------
# Production options menu
# -----------------------------------------------------------------------------
prod_menu() {
    local mode="$1"     # install | upgrade
    explain \
      "PRODUCTION OPTIONS - what the script may do to the running system:" \
      "the firewall rule, boot enablement, whether the services come back up at the end or stay" \
      "down for your maintenance window, and what is kept for a rollback."

    if [[ "${mode}" == "upgrade" ]]; then
        toggle_menu "Production options" \
          "PROD_START_SERVICES|Start guacd and Tomcat when the upgrade finishes|Off = the upgrade completes but the services stay stopped, so you decide the exact moment the gateway comes back. The final health checks are skipped in that case." \
          "PROD_ENABLE_BOOT|Make sure guacd and Tomcat are enabled at boot|Off = the current systemd enablement is left exactly as it is." \
          "PROD_KEEP_OLD_TOMCAT|Keep the renamed old Tomcat directory|This is the rollback point after a Tomcat replacement. Off = removal is offered at the very end, after you confirm a working session through PVWA." \
          "DO_JAVA_REMOVE_OLD|Remove the old JDK at the end|Smaller attack surface, but a Java rollback then needs a reinstall. Offered only after you confirm a working session through PVWA." \
          "PROD_FIREWALL|Verify the firewalld forward 443 -> connector port|Off = the firewall is not touched or inspected at all." \
          "PROD_FAIL_ON_CHECK|Exit with a non-zero code if a final check fails|Keep it on when the script runs from Ansible, a pipeline or a scheduler."
    else
        toggle_menu "Production options" \
          "PROD_FIREWALL|Create the firewalld forward 443 -> ${CONNECTOR_PORT}|PVWA expects the gateway on 443. Off = you handle the port mapping yourself (load balancer, external firewall)." \
          "PROD_ENABLE_BOOT|Enable guacd and Tomcat at boot|Off = the services will not come back after a reboot until you enable them." \
          "PROD_START_SERVICES|Start the services at the end of the installation|Off = everything is configured but left stopped." \
          "PROD_FAIL_ON_CHECK|Exit with a non-zero code if a final check fails|Useful when the installation is driven by automation."
    fi
    return 0
}

# --- Tomcat hardening: the manual steps the RPM does not perform -------------
#  The RPM covers the server info and the TLS list on the connector. These are
#  the documented "Secure the Tomcat server" steps, required again after every
#  Tomcat replacement:
#    1. in $CATALINA_HOME/webapps keep only guac and guac.war
#    2. conf/web.xml: the default servlet must not serve directory listings
#    3. conf/web.xml: default-deny for HTTP verbs (allow GET/POST/HEAD/OPTIONS)
#    4. lib/catalina.jar: ServerInfo.properties -> server.info=Apache Tomcat
#    5. conf/server.xml: Connector server="Apache", Server shutdown=<dummy>
#  Idempotent. Runs after the RPM (guac.war must exist) and before Tomcat starts.
harden_tomcat_manual() {
    log "STEP" "--- Tomcat hardening (documented manual steps) ---"
    local ch="${CATALINA_HOME}"
    [[ -d "${ch}" ]] || { log "WARN" "CATALINA_HOME not found: ${ch} - hardening skipped"; return 0; }
    local tu="${UPG_TOMCAT_USER:-tomcat}" tg="${UPG_TOMCAT_GROUP:-tomcat}"
    if [[ "${HARD_OPT_WEBAPPS}" == "no" && "${HARD_OPT_LISTINGS}" == "no" \
       && "${HARD_OPT_METHODS}" == "no" && "${HARD_OPT_SERVERINFO}" == "no" \
       && "${HARD_OPT_SHUTDOWN}" == "no" ]]; then
        log "INFO" "All manual hardening steps are switched off - nothing to do"
        return 0
    fi

    # --- 1. webapps: keep only the gateway application -----------------------
    local f base removed=0
    if [[ "${HARD_OPT_WEBAPPS}" == "yes" && -d "${ch}/webapps" ]]; then
        for f in "${ch}"/webapps/*; do
            [[ -e "${f}" ]] || continue
            base="$(basename "${f}")"
            [[ "${base}" == "guac" || "${base}" == "guac.war" ]] && continue
            rm -rf "${f}" && { removed=$((removed+1)); log "INFO" "Removed default webapp: ${base}"; }
        done
        [[ "${removed}" -gt 0 ]] && log "OK" "webapps cleaned up (${removed} item(s) removed)" \
                                 || log "OK" "webapps already contains only the gateway application"
    elif [[ "${HARD_OPT_WEBAPPS}" != "yes" ]]; then
        log "INFO" "webapps cleanup skipped by choice"
    fi

    # --- 2 & 3. conf/web.xml -------------------------------------------------
    if [[ ( "${HARD_OPT_LISTINGS}" == "yes" || "${HARD_OPT_METHODS}" == "yes" ) && -f "${ch}/conf/web.xml" ]]; then
        DO_LISTINGS="${HARD_OPT_LISTINGS}" DO_METHODS="${HARD_OPT_METHODS}" \
        python3 - "${ch}/conf/web.xml" <<'PYEOF' >> "${LOG_FILE}" 2>&1
import os, re, sys
path = sys.argv[1]
do_listings = os.environ.get("DO_LISTINGS") == "yes"
do_methods  = os.environ.get("DO_METHODS")  == "yes"
s = open(path, encoding="utf-8").read()
changed = []

# Directory listings must be disabled for the default servlet.
def off(m):
    if re.search(r"<param-name>\s*listings\s*</param-name>", m.group(0)):
        new = re.sub(r"(<param-value>\s*)true(\s*</param-value>)", r"\1false\2", m.group(0))
        if new != m.group(0):
            changed.append("listings=false")
        return new
    return m.group(0)
if do_listings:
    s = re.sub(r"<init-param>.*?</init-param>", off, s, flags=re.S)

# Default-deny for every HTTP verb outside the allow list.
if do_methods and "Safe HTTP Methods" not in s:
    block = """
    <security-constraint>
        <web-resource-collection>
            <web-resource-name>Safe HTTP Methods</web-resource-name>
            <url-pattern>/*</url-pattern>
            <http-method>GET</http-method>
            <http-method>POST</http-method>
            <http-method>HEAD</http-method>
            <http-method>OPTIONS</http-method>
        </web-resource-collection>
    </security-constraint>
    <security-constraint>
        <web-resource-collection>
            <web-resource-name>All Other HTTP Methods</web-resource-name>
            <url-pattern>/*</url-pattern>
            <http-method-omission>GET</http-method-omission>
            <http-method-omission>POST</http-method-omission>
            <http-method-omission>HEAD</http-method-omission>
            <http-method-omission>OPTIONS</http-method-omission>
        </web-resource-collection>
        <auth-constraint/>
    </security-constraint>
"""
    if "</web-app>" in s:
        s = s.replace("</web-app>", block + "</web-app>", 1)
        changed.append("http-method restrictions")

if changed:
    open(path, "w", encoding="utf-8").write(s)
print("web.xml: " + (", ".join(changed) if changed else "already hardened"))
PYEOF
        if [[ $? -eq 0 ]]; then log "OK" "conf/web.xml updated (listings=${HARD_OPT_LISTINGS}, verbs=${HARD_OPT_METHODS})"
        else log "WARN" "Could not edit conf/web.xml - check it manually"; fi
        chown "${tu}:${tg}" "${ch}/conf/web.xml" 2>/dev/null || true
    elif [[ "${HARD_OPT_LISTINGS}" == "yes" || "${HARD_OPT_METHODS}" == "yes" ]]; then
        log "WARN" "conf/web.xml not found - skipping the servlet hardening"
    fi

    # --- 4. remove the server information from catalina.jar ------------------
    if [[ "${HARD_OPT_SERVERINFO}" == "yes" && -f "${ch}/lib/catalina.jar" ]]; then
        python3 - "${ch}/lib/catalina.jar" <<'PYEOF' >> "${LOG_FILE}" 2>&1
import os, shutil, sys, zipfile
jar = sys.argv[1]
entry = "org/apache/catalina/util/ServerInfo.properties"
try:
    with zipfile.ZipFile(jar) as z:
        if entry not in z.namelist():
            print("catalina.jar: ServerInfo.properties not present"); raise SystemExit(0)
        data = z.read(entry).decode("utf-8", "replace")
    if "server.info=Apache Tomcat\n" in data or data.strip().endswith("server.info=Apache Tomcat"):
        print("catalina.jar: server.info already neutral"); raise SystemExit(0)
    new = []
    for line in data.splitlines():
        new.append("server.info=Apache Tomcat" if line.startswith("server.info=") else line)
    payload = "\n".join(new) + "\n"
    tmp = jar + ".tmp"
    with zipfile.ZipFile(jar) as src, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            dst.writestr(item, payload.encode() if item.filename == entry else src.read(item.filename))
    shutil.move(tmp, jar)
    print("catalina.jar: server.info set to 'Apache Tomcat'")
except SystemExit:
    raise
except Exception as exc:                       # noqa: BLE001
    print("catalina.jar: %s" % exc)
    raise SystemExit(1)
PYEOF
        if [[ $? -eq 0 ]]; then log "OK" "lib/catalina.jar: version information removed"
        else log "WARN" "Could not patch catalina.jar - the Tomcat version stays visible"; fi
        chown "${tu}:${tg}" "${ch}/lib/catalina.jar" 2>/dev/null || true
        rm -rf "${ch}/lib/org" 2>/dev/null || true
    fi

    # --- 5. server.xml: shutdown value and the connector server attribute ----
    if [[ "${HARD_OPT_SHUTDOWN}" == "yes" && -f "${ch}/conf/server.xml" ]]; then
        python3 - "${ch}/conf/server.xml" <<'PYEOF' >> "${LOG_FILE}" 2>&1
import re, sys
path = sys.argv[1]
s = open(path, encoding="utf-8").read()
orig = s
# The shutdown command must not be the well-known default.
s = re.sub(r'(<Server\b[^>]*\bshutdown\s*=\s*")SHUTDOWN(")', r"\1DummyValue\2", s, flags=re.S)
# Every active connector must report a neutral server name.
def fix(m):
    c = m.group(0)
    if re.search(r'\bserver\s*=\s*"', c):
        return re.sub(r'\bserver\s*=\s*"[^"]*"', 'server="Apache"', c)
    return c.replace("<Connector", '<Connector server="Apache"', 1)
masked = []
def mask(m):
    masked.append(m.group(0)); return "\x00%d\x00" % (len(masked) - 1)
s = re.sub(r"<!--.*?-->", mask, s, flags=re.S)
s = re.sub(r"<Connector\b[^>]*?/>", fix, s, flags=re.S)
s = re.sub(r"<Connector\b[^>]*?>", fix, s, flags=re.S)
s = re.sub(r"\x00(\d+)\x00", lambda m: masked[int(m.group(1))], s)
if s != orig:
    open(path, "w", encoding="utf-8").write(s)
    print("server.xml: shutdown value and connector server attribute hardened")
else:
    print("server.xml: already hardened")
PYEOF
        if [[ $? -eq 0 ]]; then log "OK" "conf/server.xml: shutdown value and server attribute hardened"
        else log "WARN" "Could not edit conf/server.xml"; fi
        chmod 600 "${ch}/conf/server.xml" 2>/dev/null || true
        chown "${tu}:${tg}" "${ch}/conf/server.xml" 2>/dev/null || true
    fi
    return 0
}

# --- Host hardening: concrete items, each applied and reported separately ----
#  The vendor harden.sh only exists inside the full PSM distribution, so it is
#  offered when it is there and the script applies the individual CIS controls
#  itself otherwise. Every item is idempotent, edits are backed up next to the
#  original file, and the two items that can lock an administrator out refuse to
#  run unless another way in exists.
HARD_HOST_VENDOR="${HARD_HOST_VENDOR:-no}"        # run the vendor harden.sh
HARD_HOST_SSHD="${HARD_HOST_SSHD:-yes}"           # sshd timeouts and limits
HARD_HOST_SSH_ROOT="${HARD_HOST_SSH_ROOT:-no}"    # PermitRootLogin no
HARD_HOST_SSH_PASS="${HARD_HOST_SSH_PASS:-no}"    # keys only
HARD_HOST_BANNER="${HARD_HOST_BANNER:-yes}"       # login banners
HARD_HOST_SYSCTL="${HARD_HOST_SYSCTL:-yes}"       # network and kernel sysctl
HARD_HOST_COREDUMP="${HARD_HOST_COREDUMP:-yes}"   # no core dumps
HARD_HOST_SHM="${HARD_HOST_SHM:-yes}"             # /dev/shm nodev,nosuid,noexec
HARD_HOST_SERVICES="${HARD_HOST_SERVICES:-yes}"   # disable unused daemons
HARD_HOST_CRON="${HARD_HOST_CRON:-yes}"           # cron/at for root only
HARD_HOST_PERMS="${HARD_HOST_PERMS:-yes}"         # /etc/passwd,shadow,group modes
HARD_HOST_CAD="${HARD_HOST_CAD:-yes}"             # ignore Ctrl+Alt+Del
HARD_HOST_UMASK="${HARD_HOST_UMASK:-yes}"         # UMASK 027
HARD_HOST_SELINUX="${HARD_HOST_SELINUX:-yes}"     # keep SELinux enforcing
HARD_HOST_TIME="${HARD_HOST_TIME:-yes}"           # time sync on (JWT depends on it)
HARD_HOST_FAILLOCK="${HARD_HOST_FAILLOCK:-no}"    # account lockout
HARD_HOST_PWQUALITY="${HARD_HOST_PWQUALITY:-no}"  # password complexity
HARD_HOST_AUDITD="${HARD_HOST_AUDITD:-no}"        # auditd enabled
HARD_HOST_USB="${HARD_HOST_USB:-no}"              # block usb-storage

hh_backup() {
    local f="$1"
    [[ -f "${f}" ]] || return 0
    [[ -f "${f}.psmgw-${TIMESTAMP}.bak" ]] || cp -p "${f}" "${f}.psmgw-${TIMESTAMP}.bak"
}

hh_ok()   { log "OK"   "HARDENING: $1"; }
hh_skip() { log "INFO" "HARDENING: skipped - $1"; }
hh_warn() { log "WARN" "HARDENING: $1"; }

# sshd keeps the FIRST value it reads for a keyword. On RHEL 9 sshd_config
# starts with "Include /etc/ssh/sshd_config.d/*.conf", so a value written into
# sshd_config itself loses to 50-redhat.conf / 50-cloud-init.conf. Our values
# go into a drop-in that sorts first; without the Include (RHEL 8) into
# sshd_config, above any Match block. sshd -T then shows what is in effect.
SSHD_DROPIN="/etc/ssh/sshd_config.d/00-psmgw-hardening.conf"
SSHD_SET=()
sshd_target() {
    if [[ -d /etc/ssh/sshd_config.d ]] \
       && grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config 2>/dev/null; then
        echo "${SSHD_DROPIN}"
    else
        echo "/etc/ssh/sshd_config"
    fi
}

# Set a keyword, replacing any existing (even commented) line.
sshd_set() {
    local k="$1" v="$2" f
    f="$(sshd_target)"
    [[ -f "${f}" ]] || { [[ "${f}" == "${SSHD_DROPIN}" ]] && { (umask 077; : > "${f}"); } || return 1; }
    if grep -qiE "^[[:space:]]*#?[[:space:]]*${k}[[:space:]]" "${f}"; then
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*${k}[[:space:]].*|${k} ${v}|I" "${f}"
    elif grep -qiE '^[[:space:]]*Match[[:space:]]' "${f}"; then
        sed -i -E "0,/^[[:space:]]*Match[[:space:]]/I s//${k} ${v}\n&/" "${f}"
    else
        printf '%s %s\n' "${k}" "${v}" >> "${f}"
    fi
    SSHD_SET+=("${k} ${v}")
}

# Is there another way in besides root with a password?
hh_have_alt_admin() {
    local u home
    for u in $(getent group wheel 2>/dev/null | awk -F: '{print $4}' | tr ',' ' '); do
        [[ -z "${u}" || "${u}" == "root" ]] && continue
        home="$(getent passwd "${u}" | cut -d: -f6)"
        [[ -s "${home}/.ssh/authorized_keys" ]] && { echo "${u}"; return 0; }
    done
    return 1
}

hh_have_root_key() { [[ -s /root/.ssh/authorized_keys ]]; }

# =============================================================================
# Menu
# =============================================================================
host_hardening_menu() {
    local scripts=() ordered=() rest=() s_ os_maj items=()
    # shellcheck source=/dev/null
    source /etc/os-release 2>/dev/null || true
    os_maj="${VERSION_ID%%.*}"
    while IFS= read -r -d '' s_; do scripts+=("$s_"); done \
        < <(find "${INSTALL_DIR}" -name 'harden*.sh' -print0 2>/dev/null)
    # the script matching this OS major goes first
    for s_ in "${scripts[@]}"; do
        [[ "${s_}" == *"RHEL${os_maj}"* || "${s_}" == *"rhel${os_maj}"* ]] && ordered+=("${s_}") || rest+=("${s_}")
    done
    scripts=("${ordered[@]}" "${rest[@]}")

    explain \
      "HOST HARDENING - operating system level, applied item by item." \
      "" \
      "OS: ${PRETTY_NAME:-unknown}. Vendor harden.sh found in the package: ${#scripts[@]}." \
      "Everything below is idempotent and every edited file is backed up next to itself." \
      "The two items marked RISK can cut off your access - they are off by default and" \
      "refuse to apply unless another way into the machine exists."

    items=()
    [[ ${#scripts[@]} -gt 0 ]] && items+=("HARD_HOST_VENDOR|Run the vendor script $(basename "${scripts[0]}") from the package|Applies the CyberArk CIS profile as a whole. When this is on, the individual items below are still applied afterwards.")
    items+=(
      "HARD_HOST_SSHD|SSH daemon limits (timeouts, MaxAuthTries, no empty passwords)|ClientAliveInterval 300, ClientAliveCountMax 3, MaxAuthTries 4, LoginGraceTime 60, PermitEmptyPasswords no, X11Forwarding no, IgnoreRhosts yes. Does not touch how you authenticate."
      "HARD_HOST_SSH_ROOT|RISK: disable direct root login over SSH|PermitRootLogin no. Refuses to apply unless a wheel-group user with an SSH key exists."
      "HARD_HOST_SSH_PASS|RISK: keys only, no password authentication|PasswordAuthentication no. Refuses to apply unless an authorized_keys file exists."
      "HARD_HOST_BANNER|Login banners on console and SSH|Writes /etc/issue, /etc/issue.net and points sshd at them. Required by most audit checklists."
      "HARD_HOST_SYSCTL|Network and kernel sysctl profile|No source routing, no ICMP redirects, rp_filter on, martians logged, TCP SYN cookies, ASLR, dmesg restricted, suid dumps off. IP forwarding is deliberately left alone because the 443 to 8443 firewall forward needs it."
      "HARD_HOST_COREDUMP|Disable core dumps|limits.conf hard core 0, fs.suid_dumpable 0, systemd coredump storage none. A core dump of the gateway can contain session data."
      "HARD_HOST_SHM|Mount /dev/shm with nodev,nosuid,noexec|Adds the entry to fstab and remounts it immediately."
      "HARD_HOST_SERVICES|Disable daemons this appliance does not need|cups, avahi-daemon, bluetooth, rpcbind, nfs-client, smb, dovecot, named - only the ones actually installed are touched."
      "HARD_HOST_CRON|Restrict cron and at to root|Creates cron.allow and at.allow containing root, removes the deny files, mode 600."
      "HARD_HOST_PERMS|Permissions on the account databases|/etc/passwd and /etc/group 644, /etc/shadow and /etc/gshadow 000, owner root:root."
      "HARD_HOST_CAD|Ignore Ctrl+Alt+Del on the console|Masks ctrl-alt-del.target so a console keystroke cannot reboot the gateway."
      "HARD_HOST_UMASK|Default umask 027|Set in /etc/login.defs and /etc/profile.d so new files are not world-readable."
      "HARD_HOST_SELINUX|Keep SELinux enforcing|Switches permissive to enforcing and fixes /etc/selinux/config. If SELinux is fully disabled a reboot is needed and you are told so."
      "HARD_HOST_TIME|Time synchronisation enabled|Enables and starts chronyd. JWT validation rejects tokens when the clock drifts, so this is functional, not cosmetic."
      "HARD_HOST_FAILLOCK|Account lockout after failed logins|faillock deny=5 unlock_time=900. Review it if you use a central directory."
      "HARD_HOST_PWQUALITY|Password complexity policy|pwquality minlen 14, mixed classes, no dictionary words. Affects local accounts only."
      "HARD_HOST_AUDITD|Enable auditd|Installs it if missing and enables the service. Rules are left at the distribution default."
      "HARD_HOST_USB|Block usb-storage|Blacklists the module. Pointless on a VM, useful on physical hardware."
    )
    toggle_menu "Host hardening - choose what to apply" "${items[@]}"

    [[ ${#scripts[@]} -gt 0 && "${HARD_HOST_VENDOR}" == "yes" ]] && HARDEN_SCRIPT="${scripts[0]}"

    # --- refuse the lock-out items when there is no other way in -------------
    if [[ "${HARD_HOST_SSH_ROOT}" == "yes" ]]; then
        local alt; alt="$(hh_have_alt_admin || true)"
        if [[ -z "${alt}" ]]; then
            hh_warn "no wheel user with an SSH key - 'disable root login' switched back off"
            HARD_HOST_SSH_ROOT="no"
        else
            log "INFO" "Root login will be disabled; you will log in as ${alt}"
            confirm "${RED}Confirm: you can log in as ${alt} with a key right now${NC}" || HARD_HOST_SSH_ROOT="no"
        fi
    fi
    if [[ "${HARD_HOST_SSH_PASS}" == "yes" ]]; then
        if ! hh_have_root_key && ! hh_have_alt_admin >/dev/null; then
            hh_warn "no authorized_keys anywhere - 'keys only' switched back off"
            HARD_HOST_SSH_PASS="no"
        else
            confirm "${RED}Confirm: your SSH key works on this machine right now${NC}" || HARD_HOST_SSH_PASS="no"
        fi
    fi

    # --- what exactly will be done to this machine --------------------------
    local any="no" v selected=() it name label
    for it in "${items[@]}"; do
        name="${it%%|*}"; label="${it#*|}"; label="${label%%|*}"
        [[ "${!name}" == "yes" ]] && { selected+=("${label}"); any="yes"; }
    done
    if [[ "${any}" == "no" ]]; then
        APPLY_HARDENING="no"
        log "INFO" "Host hardening: nothing selected, the operating system is left untouched"
        return 0
    fi
    echo ""
    echo "${YELLOW}${BOLD}  These changes will be made to this machine:${NC}"
    printf '    - %s\n' "${selected[@]}"
    echo ""
    if confirm "Apply these ${#selected[@]} item(s) to the operating system?"; then
        APPLY_HARDENING="yes"
    else
        APPLY_HARDENING="no"
        for v in HARD_HOST_VENDOR HARD_HOST_SSHD HARD_HOST_SSH_ROOT HARD_HOST_SSH_PASS HARD_HOST_BANNER \
                 HARD_HOST_SYSCTL HARD_HOST_COREDUMP HARD_HOST_SHM HARD_HOST_SERVICES HARD_HOST_CRON \
                 HARD_HOST_PERMS HARD_HOST_CAD HARD_HOST_UMASK HARD_HOST_SELINUX HARD_HOST_TIME \
                 HARD_HOST_FAILLOCK HARD_HOST_PWQUALITY HARD_HOST_AUDITD HARD_HOST_USB; do
            printf -v "${v}" '%s' "no"
        done
        log "INFO" "Host hardening cancelled - the operating system is left untouched"
    fi
    return 0
}

# =============================================================================
# Application
# =============================================================================
apply_host_hardening() {
    [[ "${APPLY_HARDENING}" == "yes" ]] || return 0
    log "STEP" "--- Host hardening ---"
    local reboot_needed="no"

    # ---- vendor script ------------------------------------------------------
    if [[ "${HARD_HOST_VENDOR}" == "yes" && -f "${HARDEN_SCRIPT}" ]]; then
        log "INFO" "Running the vendor script: ${HARDEN_SCRIPT} ${HARDEN_ARGS}"
        if [[ -n "${HARDEN_ARGS}" ]]; then
            # shellcheck disable=SC2086  # arguments supplied by the operator
            run "Vendor CIS hardening" bash "${HARDEN_SCRIPT}" ${HARDEN_ARGS} || hh_warn "vendor script returned an error"
        else
            run "Vendor CIS hardening" bash "${HARDEN_SCRIPT}" || hh_warn "vendor script returned an error"
        fi
        reboot_needed="yes"
    fi

    # ---- sshd ---------------------------------------------------------------
    if [[ "${HARD_HOST_SSHD}" == "yes" || "${HARD_HOST_SSH_ROOT}" == "yes" || "${HARD_HOST_SSH_PASS}" == "yes" \
          || "${HARD_HOST_BANNER}" == "yes" ]]; then
        if [[ -f /etc/ssh/sshd_config ]]; then
            local dropin_new=no
            hh_backup /etc/ssh/sshd_config
            if [[ -f "${SSHD_DROPIN}" ]]; then hh_backup "${SSHD_DROPIN}"; else dropin_new=yes; fi
            if [[ "${HARD_HOST_SSHD}" == "yes" ]]; then
                sshd_set "ClientAliveInterval" "300"
                # 0 no longer drops anything since OpenSSH 8.2 ("Setting a zero
                # ClientAliveCountMax disables connection termination").
                sshd_set "ClientAliveCountMax" "3"
                sshd_set "MaxAuthTries" "4"
                sshd_set "LoginGraceTime" "60"
                sshd_set "PermitEmptyPasswords" "no"
                sshd_set "IgnoreRhosts" "yes"
                sshd_set "HostbasedAuthentication" "no"
                sshd_set "X11Forwarding" "no"
                sshd_set "MaxSessions" "4"
                hh_ok "sshd limits applied"
            fi
            [[ "${HARD_HOST_SSH_ROOT}" == "yes" ]] && { sshd_set "PermitRootLogin" "no"; hh_ok "direct root login disabled"; }
            [[ "${HARD_HOST_SSH_PASS}" == "yes" ]] && { sshd_set "PasswordAuthentication" "no"; sshd_set "PubkeyAuthentication" "yes"; hh_ok "password authentication disabled"; }
            [[ "${HARD_HOST_BANNER}" == "yes" ]] && sshd_set "Banner" "/etc/issue.net"   # validated and reloaded with the rest
            if sshd -t >>"${LOG_FILE}" 2>&1; then
                run "Reload sshd" systemctl reload sshd || systemctl restart sshd >>"${LOG_FILE}" 2>&1 || hh_warn "could not reload sshd"
                local eff kv want got
                eff="$(sshd -T 2>/dev/null)"
                for kv in "${SSHD_SET[@]}"; do
                    want="${kv#* }"; got="$(awk -v k="${kv%% *}" 'tolower($1)==tolower(k){print $2; exit}' <<<"${eff}")"
                    [[ -z "${eff}" || "${got,,}" == "${want,,}" ]] \
                        || hh_warn "sshd: ${kv%% *} is '${got}' in effect, not '${want}' - set earlier in another file (sshd -T; grep -ri '${kv%% *}' /etc/ssh)"
                done
            else
                hh_warn "sshd -t failed - configuration restored, sshd not reloaded"
                cp -p "/etc/ssh/sshd_config.psmgw-${TIMESTAMP}.bak" /etc/ssh/sshd_config
                if [[ "${dropin_new}" == "yes" ]]; then rm -f "${SSHD_DROPIN}"
                else cp -p "${SSHD_DROPIN}.psmgw-${TIMESTAMP}.bak" "${SSHD_DROPIN}" 2>/dev/null || true; fi
            fi
        else
            hh_skip "no /etc/ssh/sshd_config"
        fi
    fi

    # ---- banners ------------------------------------------------------------
    if [[ "${HARD_HOST_BANNER}" == "yes" ]]; then
        local banner="Authorized access only. All activity is monitored and logged."
        hh_backup /etc/issue; hh_backup /etc/issue.net
        printf '%s\n' "${banner}" > /etc/issue
        printf '%s\n' "${banner}" > /etc/issue.net
        chmod 644 /etc/issue /etc/issue.net
        hh_ok "login banners written"
    fi

    # ---- sysctl -------------------------------------------------------------
    if [[ "${HARD_HOST_SYSCTL}" == "yes" ]]; then
        cat > /etc/sysctl.d/99-psmgw-hardening.conf <<'EOF'
# Applied by the CyberArk HTML5GW installer. IP forwarding is intentionally not
# set here: the firewalld forward from 443 to the connector port depends on it.
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.suid_dumpable = 0
EOF
        run "Apply sysctl profile" sysctl --system >/dev/null || hh_warn "sysctl --system reported an error"
        hh_ok "sysctl profile applied (/etc/sysctl.d/99-psmgw-hardening.conf)"
    fi

    # ---- core dumps ---------------------------------------------------------
    if [[ "${HARD_HOST_COREDUMP}" == "yes" ]]; then
        printf '* hard core 0\n' > /etc/security/limits.d/99-psmgw-coredump.conf
        mkdir -p /etc/systemd/coredump.conf.d
        printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > /etc/systemd/coredump.conf.d/99-psmgw.conf
        systemctl daemon-reload >>"${LOG_FILE}" 2>&1 || true
        hh_ok "core dumps disabled"
    fi

    # ---- /dev/shm -----------------------------------------------------------
    if [[ "${HARD_HOST_SHM}" == "yes" ]]; then
        hh_backup /etc/fstab
        if grep -qE '^\S+\s+/dev/shm\s' /etc/fstab; then
            sed -i -E 's|^(\S+\s+/dev/shm\s+\S+\s+)\S+|\1defaults,nodev,nosuid,noexec|' /etc/fstab
        else
            printf 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n' >> /etc/fstab
        fi
        mount -o remount,nodev,nosuid,noexec /dev/shm >>"${LOG_FILE}" 2>&1 \
            && hh_ok "/dev/shm remounted nodev,nosuid,noexec" \
            || hh_warn "/dev/shm entry written to fstab but the remount failed"
    fi

    # ---- unused services ----------------------------------------------------
    if [[ "${HARD_HOST_SERVICES}" == "yes" ]]; then
        local svc stopped=0
        for svc in cups.service cups.socket avahi-daemon.service avahi-daemon.socket bluetooth.service \
                   rpcbind.service rpcbind.socket nfs-client.target smb.service dovecot.service named.service \
                   vsftpd.service telnet.socket; do
            if grep -q . < <(systemctl list-unit-files --no-pager --no-legend "${svc}" 2>/dev/null); then
                systemctl disable --now "${svc}" >>"${LOG_FILE}" 2>&1 && stopped=$((stopped+1))
            fi
        done
        hh_ok "unused services disabled: ${stopped}"
    fi

    # ---- cron / at ----------------------------------------------------------
    if [[ "${HARD_HOST_CRON}" == "yes" ]]; then
        rm -f /etc/cron.deny /etc/at.deny
        printf 'root\n' > /etc/cron.allow; chmod 600 /etc/cron.allow; chown root:root /etc/cron.allow
        printf 'root\n' > /etc/at.allow;   chmod 600 /etc/at.allow;   chown root:root /etc/at.allow
        chmod 600 /etc/crontab 2>/dev/null || true
        chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.monthly /etc/cron.weekly 2>/dev/null || true
        hh_ok "cron and at restricted to root"
    fi

    # ---- account database permissions --------------------------------------
    if [[ "${HARD_HOST_PERMS}" == "yes" ]]; then
        chown root:root /etc/passwd /etc/group 2>/dev/null || true
        chmod 644 /etc/passwd /etc/group 2>/dev/null || true
        chown root:root /etc/shadow /etc/gshadow 2>/dev/null || true
        chmod 000 /etc/shadow /etc/gshadow 2>/dev/null || true
        [[ -f /etc/passwd- ]] && chmod 644 /etc/passwd- /etc/group- 2>/dev/null
        [[ -f /etc/shadow- ]] && chmod 000 /etc/shadow- /etc/gshadow- 2>/dev/null
        hh_ok "account database permissions set"
    fi

    # ---- Ctrl+Alt+Del -------------------------------------------------------
    if [[ "${HARD_HOST_CAD}" == "yes" ]]; then
        systemctl mask ctrl-alt-del.target >>"${LOG_FILE}" 2>&1 \
            && hh_ok "Ctrl+Alt+Del on the console ignored" || hh_warn "could not mask ctrl-alt-del.target"
    fi

    # ---- umask --------------------------------------------------------------
    if [[ "${HARD_HOST_UMASK}" == "yes" ]]; then
        hh_backup /etc/login.defs
        if grep -qE '^[[:space:]]*UMASK' /etc/login.defs 2>/dev/null; then
            sed -i -E 's|^[[:space:]]*UMASK.*|UMASK 027|' /etc/login.defs
        else
            printf 'UMASK 027\n' >> /etc/login.defs
        fi
        printf 'umask 027\n' > /etc/profile.d/99-psmgw-umask.sh
        chmod 644 /etc/profile.d/99-psmgw-umask.sh
        hh_ok "default umask set to 027"
    fi

    # ---- SELinux ------------------------------------------------------------
    if [[ "${HARD_HOST_SELINUX}" == "yes" ]] && command -v getenforce >/dev/null 2>&1; then
        case "$(getenforce 2>/dev/null)" in
            Enforcing)  hh_ok "SELinux already enforcing" ;;
            Permissive) setenforce 1 >>"${LOG_FILE}" 2>&1 && hh_ok "SELinux switched to enforcing" || hh_warn "setenforce failed"
                        [[ -f /etc/selinux/config ]] && { hh_backup /etc/selinux/config
                            sed -i -E 's|^SELINUX=.*|SELINUX=enforcing|' /etc/selinux/config; } ;;
            Disabled)   [[ -f /etc/selinux/config ]] && { hh_backup /etc/selinux/config
                            sed -i -E 's|^SELINUX=.*|SELINUX=enforcing|' /etc/selinux/config; }
                        hh_warn "SELinux is disabled - enabling it needs a reboot and a filesystem relabel"
                        reboot_needed="yes" ;;
        esac
    fi

    # ---- time synchronisation ----------------------------------------------
    if [[ "${HARD_HOST_TIME}" == "yes" ]]; then
        if grep -q . < <(systemctl list-unit-files --no-pager --no-legend 'chronyd*' 2>/dev/null); then
            systemctl enable --now chronyd >>"${LOG_FILE}" 2>&1 \
                && hh_ok "chronyd enabled (JWT validation depends on the clock)" \
                || hh_warn "could not enable chronyd"
        else
            hh_skip "chronyd is not installed"
        fi
    fi

    # ---- faillock -----------------------------------------------------------
    if [[ "${HARD_HOST_FAILLOCK}" == "yes" ]]; then
        if [[ -f /etc/security/faillock.conf ]]; then
            hh_backup /etc/security/faillock.conf
            conf_set /etc/security/faillock.conf "deny" "5"
            conf_set /etc/security/faillock.conf "unlock_time" "900"
            conf_set /etc/security/faillock.conf "fail_interval" "900"
            hh_ok "account lockout configured (deny=5, unlock_time=900)"
        else
            hh_warn "no /etc/security/faillock.conf - configure the lockout with authselect on this release"
        fi
    fi

    # ---- password quality ---------------------------------------------------
    if [[ "${HARD_HOST_PWQUALITY}" == "yes" ]]; then
        if [[ -f /etc/security/pwquality.conf ]]; then
            hh_backup /etc/security/pwquality.conf
            conf_set /etc/security/pwquality.conf "minlen" "14"
            conf_set /etc/security/pwquality.conf "dcredit" "-1"
            conf_set /etc/security/pwquality.conf "ucredit" "-1"
            conf_set /etc/security/pwquality.conf "lcredit" "-1"
            conf_set /etc/security/pwquality.conf "ocredit" "-1"
            conf_set /etc/security/pwquality.conf "dictcheck" "1"
            hh_ok "password complexity policy applied"
        else
            hh_skip "pwquality is not present"
        fi
    fi

    # ---- auditd -------------------------------------------------------------
    if [[ "${HARD_HOST_AUDITD}" == "yes" ]]; then
        rpm -q audit >/dev/null 2>&1 || dnf_try "Install audit" audit >/dev/null 2>&1 || true
        systemctl enable --now auditd >>"${LOG_FILE}" 2>&1 \
            && hh_ok "auditd enabled" || hh_warn "could not enable auditd"
    fi

    # ---- usb-storage --------------------------------------------------------
    if [[ "${HARD_HOST_USB}" == "yes" ]]; then
        printf 'install usb-storage /bin/true\nblacklist usb-storage\n' > /etc/modprobe.d/99-psmgw-usb.conf
        hh_ok "usb-storage blocked"
    fi

    log "OK" "Host hardening finished. Backups: <file>.psmgw-${TIMESTAMP}.bak"
    [[ "${reboot_needed}" == "yes" ]] && log "WARN" "A reboot is required to complete the hardening"
    return 0
}

# =============================================================================
# PHASE 3 - VERIFICATION AND REPORT
# =============================================================================
verify_and_report() {
    log "STEP" "--- Service check ---"
    local ok=true
    if systemctl is-active --quiet guacd;  then log "OK" "guacd - running";  else log "ERROR" "guacd - not running";  ok=false; fi
    if systemctl is-active --quiet tomcat; then log "OK" "tomcat - running"; else log "ERROR" "tomcat - not running"; ok=false; fi

    log "STEP" "--- Health check (local, port ${CONNECTOR_PORT}) ---"
    local code hc waited
    # Documented gateway health-check REST API (returns 200 when the GW is available).
    log "INFO" "Waiting for the webapp to finish deploying (up to ${HEALTHCHECK_TIMEOUT}s)..."
    hc="$(healthcheck_wait "${CONNECTOR_PORT}")"
    code="${hc%%|*}"; waited="${hc##*|}"
    if [[ "${code}" == "200" ]]; then
        log "OK" "Health check /guac/rest/healthcheck -> HTTP 200 (after ${waited}s)"
    else
        healthcheck_diagnose "${CONNECTOR_PORT}"
        log "WARN" "Health check /guac/rest/healthcheck -> HTTP ${code} - checking the TLS port itself"
        code="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 10 "https://127.0.0.1:${CONNECTOR_PORT}/" 2>/dev/null || true)"
        [[ -z "${code}" ]] && code="000"
        if [[ "${code}" =~ ^(200|302|401|403|404)$ ]]; then
            log "WARN" "Tomcat answers (HTTP ${code}) but the webapp is not healthy yet - check catalina.out"
        else
            log "ERROR" "No answer on https://127.0.0.1:${CONNECTOR_PORT} (HTTP ${code}) - check Tomcat and the certificates"
            ok=false
        fi
    fi
    log "STEP" "--- Trust checks (webapp -> guacd, Tomcat JVM -> PVWA, guacd -> PSM) ---"
    trust_verify
    [[ "${UPG_FAILED}" -gt 0 ]] && ok=false

    echo ""
    echo "${GREEN}${BOLD}============================================================${NC}"
    echo "${GREEN}${BOLD}  CyberArk HTML5 Gateway installation complete${NC}"
    echo "${GREEN}${BOLD}============================================================${NC}"
    printf '  Gateway URL:       https://%s\n' "${GW_FQDN}"
    printf '  PVWA:              %s\n' "${PVWA_ADDRESS}"
    printf '  Version / Java:    %s / Java %s\n' "${CARK_VERSION:-?}" "${JAVA_MAJOR}"
    printf '  Keystore:          %s\n' "${KEYSTORE}"
    printf '  guacd certificates:%s , %s\n' " ${GW_CERT_PEM}" "${GW_KEY_PEM}"
    printf '  guacd.conf:        %s\n' "${GUACD_CONF}"
    printf '  webapp psmgw.conf: %s\n' "${WEBAPP_CONF}"
    printf '  Install log:       %s\n' "${LOG_FILE}"
    echo ""
    echo "${CYAN}${BOLD}  Next - in PVWA (manual):${NC}"
    echo "  1. Log in to PVWA as an administrator"
    echo "  2. Options > Privileged Session Management > Add Configured PSM Gateway Servers"
    echo "  3. Gateway address: https://${GW_FQDN}"
    echo "  4. Associate the Gateway with the relevant PSM servers"
    echo "  5. Verify a real user connection through the browser (JWT)"
    echo ""

    if [[ "${APPLY_HARDENING}" == "yes" ]]; then
        echo "${RED}${BOLD}  CIS hardening applied - a reboot is required.${NC}"
        echo "${RED}  After it, root will most likely be unable to log in over SSH.${NC}"
        if confirm "Reboot the server now?"; then
            log "INFO" "Rebooting..."; sleep 3; reboot
        else
            log "WARN" "Reboot deferred - remember to reboot the server"
        fi
    fi
    if ${ok}; then log "OK" "Done. Log: ${LOG_FILE}"; else log "WARN" "Issues detected - see the log: ${LOG_FILE}"; fi
}

# =============================================================================
# PHASE U - UPGRADE OF AN EXISTING HTML5GW INSTALLATION
#  Verified against the official CyberArk documentation:
#    Upgrade the PSM > Upgrade the HTML5 Gateway > Using RPM
#    Upgrade the PSM > Upgrade the HTML5 Gateway > Upgrade the Tomcat web service
#    Install PSM HTML5 Gateway using an RPM package (prerequisites, hardening)
#
#  Observed on an upgrade from CARKpsmgw 15.0.2-15 to 15.2.0-4: the %prein
#  scriptlet runs on an UPGRADE as well and reads /var/tmp/psmgwparms. If the
#  EULA parameter it expects is not Yes, the whole transaction is rejected and
#  nothing is replaced - the previously installed package stays intact.
#  The parameter was renamed between versions (AcceptCyberArkEULA -> 15.2:
#  AcceptIdiraEULA), so the script sets whichever name the shipped template
#  uses, and retries once under the name the scriptlet asks for.
#
#  Documented upgrade flow (RPM):
#    1) PSM CA certificates must be present in /etc/pki/tls/certs (hash symlink)
#    2) dnf install CARKpsmgw-<version>.rpm
#       update-alternatives --set java /usr/lib/jvm/java-21*/bin/java
#    3) systemctl restart tomcat
#  Tomcat must be updated if it is older than 8.5.72 / 9.0.54. HTML5GW 15.0
#  requires Java 21 and OpenSSL 3.1.x and supports Tomcat 9 - but the required
#  Tomcat major changed in 15.2 (jakarta.servlet -> Tomcat 10.1), so the script
#  reads the requirement from guac.war inside the RPM instead of trusting a
#  version-specific statement in the documentation.
# =============================================================================

RUN_MODE="${RUN_MODE:-}"          # install | upgrade | update | repair | certs | analyze  (start menu; pre-set it to skip the menu)

# --- discovered state of the CURRENT installation ---------------------------
UPG_CUR_VER=""            # CARKpsmgw version currently installed
UPG_NEW_VER=""            # version of the RPM we are about to install
UPG_TOMCAT_NUM=""         # e.g. 9.0.85.0
UPG_JAVA_CUR_MAJOR=""     # 17 / 21 ...
UPG_JAVA_CUR_HOME=""      # JAVA_HOME Tomcat runs on (the unit value, or the system java)
UPG_JAVA_CUR_CACERTS=""
UPG_JAVA_CUR_REAL=""      # real path of that java binary, taken before anything changes
UPG_JAVA_CUR_CACERTS_REAL=""  # real path of its trust store (shared stores are detected by it)
UPG_CACERTS_SNAP=""       # copy of that trust store taken at inventory (migration source)
UPG_UNIT_JAVA_BAD=false   # JAVA_HOME in tomcat.service has no executable bin/java
UPG_KEYSTORE=""           # keystoreFile taken from the live server.xml
UPG_KEYSTORE_PASS=""      # keystorePass taken from the live server.xml
UPG_CONNECTOR_FILE=""     # extracted <Connector> block (kept verbatim)
UPG_TOMCAT_USER="tomcat"
UPG_TOMCAT_GROUP="tomcat"
UPG_PSMGW_TARGET=""       # TargetCommunicationType from psmgw.conf
UPG_PSMGW_INTERNAL=""     # InternalCommunicationType from psmgw.conf
UPG_PSMGW_ENDPOINT=""     # EndPointAddress from psmgw.conf
UPG_GUAC_CERT=""          # server_certificate from guacd.conf
UPG_GUAC_KEY=""           # server_key from guacd.conf
UPG_OLD_CATALINA=""       # renamed old Tomcat home (kept for rollback)
UPG_WORK_DIR=""           # working copies of the configs we must re-apply
UPG_JAVA_CHANGED=false
UPG_SAME_VERSION=false
UPG_TOMCAT_REPAIR=false       # deploy Tomcat from scratch (nothing to rename)
UPG_CONNECTOR_REBUILD=false   # generate a standard SSL connector instead of reusing one
UPG_EXTRA_ALIASES=()          # additional cacerts aliases named by the operator
DNF_EXTRA_REPO=""             # directory with local RPMs registered as a repository
DNF_ARGS=()                   # extra dnf arguments (--repofrompath ...)
UPG_PSMGW_TARGET_SET=false    # was TargetCommunicationType explicitly set before?
UPG_PSMGW_INTERNAL_SET=false  # was InternalCommunicationType explicitly set before?

# --- user choices (pre-set them via the environment for unattended runs) -----
DO_JAVA="${DO_JAVA:-}"                       # yes/no
DO_JAVA_REMOVE_OLD="${DO_JAVA_REMOVE_OLD:-}" # yes/no
DO_TOMCAT="${DO_TOMCAT:-}"                   # yes/no
TOMCAT_UPG_ARCHIVE="${TOMCAT_UPG_ARCHIVE:-}" # path to apache-tomcat-*.tar.gz
DO_HARDEN_TOMCAT="${DO_HARDEN_TOMCAT:-}"     # yes/no  (psmgwparms Hardening)
DO_CERT_REPLACE="${DO_CERT_REPLACE:-}"       # yes/no  (explicit order only)
DO_PSMGWCONF_EDIT="${DO_PSMGWCONF_EDIT:-}"   # yes/no

# =============================================================================
# U0. SMALL HELPERS
# =============================================================================
explain() {
    local line
    echo ""
    echo "${CYAN}${BOLD}------------------------------------------------------------${NC}"
    for line in "$@"; do echo "  ${line}"; done
    echo "${CYAN}${BOLD}------------------------------------------------------------${NC}"
}

# ver_ge A B -> true if A >= B (version sort)
ver_ge() {
    [[ "$1" == "$2" ]] && return 0
    [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" == "$1" ]]
}

# --- Repository availability -------------------------------------------------
#  A dead proxy does not make dnf fail: it retries the metadata download until
#  the timeout expires. Six such queries along the route is ten minutes of a
#  maintenance window spent staring at a hung terminal. So the repositories are
#  probed ONCE, briefly, and every later query is skipped when they are down.
REPOS_OK=""                             # yes | no, filled in by repos_available
REPO_PROBE_TIMEOUT="${REPO_PROBE_TIMEOUT:-20}"

repos_available() {
    if [[ -n "${REPOS_OK}" ]]; then [[ "${REPOS_OK}" == "yes" ]]; return; fi
    command -v dnf >/dev/null 2>&1 || { REPOS_OK="no"; return 1; }
    log "INFO" "Checking the package repositories (up to ${REPO_PROBE_TIMEOUT}s)..."

    # Step 1: are any repositories ENABLED at all? repolist reads the config
    # only - no network - so an empty answer is its own diagnosis.
    local enabled
    enabled="$(timeout 15 dnf -q repolist --enabled 2>/dev/null | awk 'NR>1' | grep -c . || true)"
    if [[ "${enabled}" == "0" ]]; then
        REPOS_OK="no"
        log "WARN" "No repositories are ENABLED on this host - local RPMs will be used"
        log "INFO" "Check: dnf repolist --all ; ls /etc/yum.repos.d/"
        DNF_ARGS+=("--disablerepo=*")
        log "INFO" "dnf will run with --disablerepo='*' so local RPM installs cannot be blocked by repository metadata"
        log "WARN" "Every repository query is skipped from here on, so nothing else will hang"
        return 1
    fi

    # Step 2: can the metadata actually be read? repoquery consults the repo
    # metadata regardless of what is installed, so an up-to-date bash cannot
    # produce a false "No matching Packages to list".
    local probe_all="" probe_rc=0
    probe_all="$(timeout "${REPO_PROBE_TIMEOUT}" dnf -q repoquery --qf '%{name}' bash 2>&1)" || probe_rc=$?
    if [[ ${probe_rc} -eq 0 && "${probe_all}" == *bash* ]]; then
        REPOS_OK="yes"; log "OK" "Repositories answer (${enabled} enabled, metadata readable)"
    elif [[ ${probe_rc} -eq 0 ]]; then
        REPOS_OK="yes"
        log "WARN" "Repositories answered but 'bash' was not found - a partial/custom mirror; dependency resolution may be incomplete"
    else
        REPOS_OK="no"
        { echo "=== dnf repoquery probe (exit ${probe_rc}) ==="; echo "${probe_all}"; echo "==="; } >> "${LOG_FILE}"
        if [[ ${probe_rc} -eq 124 ]]; then
            log "WARN" "Repositories: dnf hung past ${REPO_PROBE_TIMEOUT}s (typical for a dead proxy) - local RPMs will be used"
        elif grep -qiE 'Failed to download metadata|Cannot download|Curl error|Could not resolve host|Connection refused|Timed out|Network is unreachable' <<<"${probe_all}"; then
            log "WARN" "Repositories: metadata download failed (network/proxy/DNS) - local RPMs will be used"
        elif grep -qiE 'not registered|subscription|entitlement' <<<"${probe_all}"; then
            log "WARN" "Repositories: subscription problem - local RPMs will be used"
        else
            log "WARN" "Repositories: dnf failed (exit ${probe_rc}) - local RPMs will be used"
        fi
        log "WARN" "dnf said: $(printf '%s' "${probe_all}" | grep -v '^$' | head -1 | cut -c1-160)"
        log "INFO" "Reproduce manually: dnf repolist ; dnf -q repoquery bash"
        DNF_ARGS+=("--disablerepo=*")
        log "INFO" "dnf will run with --disablerepo='*' so local RPM installs cannot be blocked by dead repositories"
        log "WARN" "Every repository query is skipped from here on, so nothing else will hang"
    fi
    [[ "${REPOS_OK}" == "yes" ]]
}

# Is a package offered by the repositories? Instant "no" when they are down.
# The answer per package is cached: java_source_check and the pre-flight ask
# about the same names repeatedly, and each miss costs a metadata round-trip.
declare -A REPO_PKG_CACHE=()
repo_has_pkg() {
    repos_available || return 1
    local k="$1"
    if [[ -n "${REPO_PKG_CACHE[${k}]:-}" ]]; then
        [[ "${REPO_PKG_CACHE[${k}]}" == "yes" ]]; return
    fi
    if timeout 60 dnf -q list --available "${k}" >/dev/null 2>&1; then
        REPO_PKG_CACHE[${k}]="yes"; return 0
    fi
    REPO_PKG_CACHE[${k}]="no"; return 1
}

# Install packages from the repositories; on failure fall back to local RPMs
# found in INSTALL_DIR (air-gapped / broken-repo servers).
dnf_try() {
    local desc="$1"; shift
    local pkgs=("$@")
    if repos_available; then
        if run "${desc} (repositories)" dnf install -y "${DNF_ARGS[@]}" "${pkgs[@]}"; then return 0; fi
        log "WARN" "Repository install failed - looking for local RPMs"
    else
        log "INFO" "${desc}: repositories unavailable, going straight to local RPMs"
    fi
    local found=() arr=() p d dirs=("${INSTALL_DIR}")
    [[ -n "${DNF_EXTRA_REPO}" ]] && dirs+=("${DNF_EXTRA_REPO}")
    for p in "${pkgs[@]}"; do
        for d in "${dirs[@]}"; do
            arr=(); find_files "${d}" "${p}*.rpm" arr
            [[ ${#arr[@]} -gt 0 ]] && found+=("${arr[@]}")
        done
    done
    if [[ ${#found[@]} -eq 0 ]]; then
        log "ERROR" "No local RPMs matching (${pkgs[*]}) in ${INSTALL_DIR}"
        return 1
    fi
    run "${desc} (local RPMs)" dnf install -y "${DNF_ARGS[@]}" "${found[@]}"
}

# Major Java version of a given java binary (1.8.0 -> 8, 21.0.3 -> 21). The
# version line is searched for, not taken as line 1: with JAVA_TOOL_OPTIONS set
# the JVM prints "Picked up JAVA_TOOL_OPTIONS: ..." first.
java_major_of() {
    local jb="$1" v=""
    [[ -x "${jb}" ]] || { echo ""; return; }
    v="$("${jb}" -version 2>&1 | grep -m1 ' version "' | sed -E 's/.*version "([0-9._]+).*/\1/')"
    [[ "${v}" == 1.* ]] && v="${v#1.}"
    echo "${v%%[._]*}"
}

# The directory to use as JAVA_HOME: the one whose bin/java exists. Java 8 from
# the RHEL headless package has no <JDK>/bin/java - the runtime is <JDK>/jre -
# and Tomcat's setclasspath.sh refuses a JAVA_HOME without an executable
# bin/java, so a JDK root of Java 8 is turned into its jre directory here.
# Java 11/17/21/25 keep bin/ at the root and come back unchanged.
java_home_norm() {
    local h="${1%/}"
    [[ -n "${h}" ]] || return 1
    if [[ -x "${h}/bin/java" ]]; then echo "${h}"
    elif [[ -x "${h}/jre/bin/java" ]]; then echo "${h}/jre"
    else return 1
    fi
}

# keytool that belongs to a given JAVA_HOME (same fallback as java_home_norm).
kt_of() {
    if [[ -x "$1/bin/keytool" ]]; then echo "$1/bin/keytool"
    elif [[ -x "$1/jre/bin/keytool" ]]; then echo "$1/jre/bin/keytool"
    else command -v keytool 2>/dev/null || echo "$1/bin/keytool"
    fi
}

# JAVA_HOME as it should be written into tomcat.service. A versioned directory
# (java-17-openjdk-17.0.13...) is removed by the next "dnf update" of the JDK
# and Tomcat would no longer start; the alternatives link of the SAME major
# (jre-17-openjdk, jre-1.8.0-openjdk) follows such updates and never jumps to
# another major. It is used only when it points at exactly this JDK right now;
# otherwise (tarball, vendor JDK, two builds side by side) the real directory
# is written.
java_stable_home() {
    local home="$1" m="$2" real c
    real="$(readlink -f "${home}/bin/java" 2>/dev/null)"
    [[ -n "${real}" && "${m}" =~ ^[0-9]+$ ]] || { echo "${home}"; return; }
    if [[ "${m}" -le 8 ]]; then
        set -- "/usr/lib/jvm/jre-1.${m}.0-openjdk" "/usr/lib/jvm/jre-1.${m}.0"
    else
        set -- "/usr/lib/jvm/jre-${m}-openjdk" "/usr/lib/jvm/jre-${m}"
    fi
    for c in "$@"; do
        [[ -x "${c}/bin/java" && "$(readlink -f "${c}/bin/java")" == "${real}" ]] && { echo "${c}"; return; }
    done
    echo "${home}"
}

# Lowest Java a Tomcat version runs on (tomcat.apache.org/whichversion.html:
# 11.0 -> 17, 10.1 -> 11, 10.0 -> 8, 9.0 -> 8, 8.5 -> 7). Empty if unknown.
tomcat_java_min() {
    case "$1" in
        11.*)   echo 17 ;;
        10.0.*) echo 8 ;;
        10.*)   echo 11 ;;
        9.*)    echo 8 ;;
        8.5.*)  echo 7 ;;
    esac
}

# Tomcat version the run ends up with: the archive being deployed, else the tree.
tomcat_target_version() {
    local a="" v=""
    [[ "${DO_TOMCAT}" == "yes" || "${RUN_MODE}" == "install" ]] && a="${TOMCAT_UPG_ARCHIVE:-${TOMCAT_ARCHIVE}}"
    [[ -n "${a}" ]] && v="$(basename "${a}" | sed -nE 's/^apache-tomcat-([0-9.]*[0-9]).*/\1/p')"
    echo "${v:-${UPG_TOMCAT_NUM}}"
}

# Resolve JAVA_BIN / JAVA_HOME_DIR / CACERTS for the currently selected JAVA_MAJOR
# Package base name for a Java major on RHEL-like systems.
java_pkg_base() {
    local m="${1:-${JAVA_MAJOR}}"
    if [[ "${m}" =~ ^[0-9]+$ ]] && [[ "${m}" -le 8 ]]; then
        echo "java-1.${m}.0-openjdk"
    else
        echo "java-${m}-openjdk"
    fi
}

# Directory glob under /usr/lib/jvm for a Java major.
java_dir_glob() {
    local m="${1:-${JAVA_MAJOR}}"
    if [[ "${m}" =~ ^[0-9]+$ ]] && [[ "${m}" -le 8 ]]; then
        echo "java-1.${m}.0*"
    else
        echo "java-${m}*"
    fi
}

# Full version string of a java binary: 21.0.12, 1.8.0_492 ...
java_full_version() {
    local jb="$1"
    [[ -x "${jb}" ]] || return 1
    "${jb}" -version 2>&1 | grep -m1 ' version "' | sed -E 's/.*version "([^"]+)".*/\1/'
}

# Point every Java variable at one directory. JAVA_HOME_DIR always ends up as
# the directory with an executable bin/java (see java_home_norm), so JAVA_BIN,
# keytool and cacerts sit at the same relative places for Java 8 and 11+.
java_set_home() {
    local home
    home="$(java_home_norm "$1")" || return 1
    JAVA_HOME_DIR="${home}"
    JAVA_BIN="${JAVA_HOME_DIR}/bin/java"
    CACERTS="${JAVA_HOME_DIR}/lib/security/cacerts"
    [[ -f "${CACERTS}" ]] || CACERTS="${JAVA_HOME_DIR}/jre/lib/security/cacerts"
    JAVA_MAJOR="$(java_major_of "${JAVA_BIN}")"
    return 0
}

# JAVA_HOME of an installed package, taken from the file list of that package.
# This is the only reliable way to find the JDK that was just installed: several
# JDKs of the same major can live side by side and /usr/lib/jvm/java-<major> is
# an alternatives symlink pointing at whichever one is currently selected.
java_home_of_pkg() {
    local pkg="$1" p
    p="$(rpm -ql "${pkg}" 2>/dev/null | grep -m1 -E '^/usr/lib/jvm/[^/]+/bin/java$')"
    [[ -z "${p}" ]] && p="$(rpm -ql "${pkg}" 2>/dev/null | grep -m1 -E '^/usr/lib/jvm/[^/]+/jre/bin/java$')"
    [[ -n "${p}" ]] || return 1
    echo "${p%/bin/java}"
    return 0
}

# All installed packages belonging to the JDK that lives in <java home>.
java_pkgs_of_home() {
    local home="$1" bin owner base
    [[ -n "${home}" ]] || return 1
    bin="${home}/bin/java"; [[ -e "${bin}" ]] || bin="${home}/jre/bin/java"
    [[ -e "${bin}" ]] || return 1
    bin="$(readlink -f "${bin}")"     # an alternatives link is owned by no package
    owner="$(rpm -qf --qf '%{NAME}\n' "${bin}" 2>/dev/null | head -1)"
    [[ -n "${owner}" && "${owner}" != *"not owned"* ]] || return 1
    base="${owner%-headless}"; base="${base%-devel}"; base="${base%-jdk}"
    rpm -qa "${base}*" 2>/dev/null
    return 0
}

# Fallback resolver, used when the JDK did not come from a package we can query.
# /usr/lib/jvm holds real JDK directories AND alternatives symlinks such as
# java-21 or java-21-openjdk, which point at whichever JDK is currently selected.
# Following one of those brings back the OLD Java right after a new one has been
# installed, so symlinks are skipped and the highest real version wins.
resolve_java_paths() {
    local d best="" bestver="" ver jb
    JAVA_BIN=""
    for d in /usr/lib/jvm/$(java_dir_glob "${JAVA_MAJOR}"); do
        [[ -d "${d}" && ! -L "${d}" ]] || continue
        jb="${d}/bin/java"; [[ -x "${jb}" ]] || jb="${d}/jre/bin/java"
        [[ -x "${jb}" ]] || continue
        ver="$(java_full_version "${jb}")"
        [[ -n "${ver}" ]] || continue
        if [[ -z "${best}" ]] || [[ "$(printf '%s\n%s\n' "${bestver}" "${ver}" | sort -V | tail -1)" == "${ver}" ]]; then
            best="${d}"; bestver="${ver}"
        fi
    done
    if [[ -n "${best}" ]]; then
        java_set_home "${best}" && return 0
    fi
    JAVA_BIN="$(command -v java || true)"
    [[ -n "${JAVA_BIN}" && -x "${JAVA_BIN}" ]] || return 1
    java_set_home "$(readlink -f "${JAVA_BIN}" | sed 's:/bin/java::')"
}

# Is <dir> a directory that holds nothing but the listed files (compared by real
# path)? Prints the first entry that is not one of them and returns 1 otherwise.
dir_holds_only() {   # <dir> <real path of a file>...
    local dir="$1" e r f known; shift
    while IFS= read -r -d '' e; do
        r="$(readlink -f "${e}" 2>/dev/null || echo "${e}")"; known=0
        for f in "$@"; do [[ "${r}" == "${f}" ]] && { known=1; break; }; done
        [[ ${known} -eq 1 ]] || { printf '%s' "${e}"; return 1; }
    done < <(find "${dir}" -mindepth 1 ! -type d -print0 2>/dev/null)
    return 0
}

# Can <user> read <file>? Tested as that user: root reads everything, so a test
# run by this script itself proves nothing. Returns 2 when it cannot be tested.
user_can_read() {   # <user> <file>
    command -v runuser >/dev/null 2>&1 && id "$1" &>/dev/null || return 2
    runuser -u "$1" -- test -r "$2" 2>/dev/null
}

# Give guacd (psmgwuser) access to the certificate/key. The documentation does
# "chown -R psmgwuser:psmgwuser <certificate directory>" for a directory made
# for it (example /opt/psmcerts). That is done only for such a directory - the
# script's own CERT_DIR or a first-level directory under /opt - and only while
# it holds nothing but guacd's own files. Operators keep other things next to
# the guacd certificate, typically the Tomcat keystore (/opt/certs/tomcat.jks):
# a recursive chown hands it to psmgwuser, Tomcat can no longer open it and
# stops listening on the TLS port. A directory with anything else in it, a
# shared place (/etc/pki/tls/certs, a home directory) or the Tomcat tree gets
# file-level access only; every other file keeps its owner. Whatever the case,
# the result is tested as psmgwuser.
grant_guacd_access() {
    id psmgwuser &>/dev/null || return 0
    local f dir="" other="" own=() rc
    for f in "$@"; do
        [[ -n "${f}" && -e "${f}" ]] || continue
        chown psmgwuser:psmgwuser "${f}" 2>/dev/null || true
        chmod 640 "${f}" 2>/dev/null || true
        log "OK" "psmgwuser granted access to ${f}"
        [[ -n "${dir}" ]] || dir="$(dirname "${f}")"
        own+=("$(readlink -f "${f}" 2>/dev/null || echo "${f}")")
    done
    [[ ${#own[@]} -gt 0 ]] || return 0
    case "${dir}" in
        "" | . | / | /opt | /etc | /usr | /var | /root | /home | /tmp | "${CATALINA_HOME}" | "${CATALINA_HOME}"/*)
            log "INFO" "Skipping recursive chown of ${dir} (Tomcat tree or system directory)" ;;
        "${CERT_DIR%/}" | /opt/[!/]*)
            if [[ "${dir}" != "${CERT_DIR%/}" && "${dir}" == /opt/*/* ]]; then
                log "INFO" "Skipping recursive chown of ${dir} (not a dedicated certificate directory)"
            elif other="$(dir_holds_only "${dir}" "${own[@]}")"; then
                chown -R psmgwuser:psmgwuser "${dir}" 2>/dev/null || true
                log "OK" "psmgwuser owns the certificate directory ${dir}"
            else
                log "INFO" "${dir} also holds files that are not guacd's (${other}) - they keep their owner; only the guacd files were handed to psmgwuser"
            fi ;;
        *)
            log "INFO" "Skipping recursive chown of ${dir} (shared or system directory)" ;;
    esac
    # The owner of the files is right now; what can still be in the way is the
    # directory itself (created under a strict umask, or owned by another
    # service). Passing through it is all guacd needs.
    for f in "${own[@]}"; do
        user_can_read psmgwuser "${f}"; rc=$?
        [[ ${rc} -eq 0 || ${rc} -eq 2 ]] && continue
        dir="$(dirname "${f}")"
        if command -v setfacl >/dev/null 2>&1 && setfacl -m u:psmgwuser:x "${dir}" 2>/dev/null; then
            logf "INFO" "ACL u:psmgwuser:x set on ${dir}"
        else
            chmod o+x "${dir}" 2>/dev/null || true
            logf "INFO" "chmod o+x ${dir}"
        fi
        if user_can_read psmgwuser "${f}"; then
            log "OK" "psmgwuser can pass through ${dir} (search permission added; other files there are untouched)"
        else
            log "ERROR" "psmgwuser still cannot read ${f} - guacd will not start; check the permissions of ${dir} and of the directories above it"
        fi
    done
    return 0
}

# The keystore belongs to the Tomcat service user. A keystore that only another
# account can open passes every keytool test of this script (root reads it) and
# still leaves Tomcat without TLS - nothing listens on the connector port. So
# the access is tested as the service user and put right before the start.
ensure_keystore_access() {
    local ks="${KEYSTORE}" rc
    [[ -n "${ks}" && -f "${ks}" ]] || return 0
    user_can_read "${UPG_TOMCAT_USER}" "${ks}"; rc=$?
    [[ ${rc} -eq 1 ]] || return 0
    log "WARN" "The Tomcat service user ${UPG_TOMCAT_USER} cannot read the keystore ${ks} (owner $(stat -c '%U:%G, mode %a' "${ks}" 2>/dev/null)) - Tomcat would start without TLS"
    chown "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${ks}" 2>/dev/null || true
    chmod 600 "${ks}" 2>/dev/null || true
    if user_can_read "${UPG_TOMCAT_USER}" "${ks}"; then
        log "OK" "Keystore handed back to ${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP} (mode 600)"
    else
        log "ERROR" "${UPG_TOMCAT_USER} still cannot read ${ks} - check the permissions of $(dirname "${ks}") and of the directories above it"
    fi
    return 0
}

# Accept the EULA under whatever name this package version uses.
psmgwparms_accept_eula() {
    local file="$1" keys=() k
    [[ -f "${file}" ]] || return 1
    mapfile -t keys < <(grep -oE '^[[:space:]]*#?[[:space:]]*Accept[A-Za-z]*EULA' "${file}" 2>/dev/null \
                        | sed -E 's/^[[:space:]]*#?[[:space:]]*//' | sort -u)
    if [[ ${#keys[@]} -eq 0 ]]; then
        printf 'AcceptCyberArkEULA=Yes\nAcceptIdiraEULA=Yes\n' >> "${file}"
        log "WARN" "No Accept*EULA parameter found in the template - both known names appended"
        return 0
    fi
    for k in "${keys[@]}"; do
        conf_set "${file}" "${k}" "Yes"
        log "OK" "EULA accepted: ${k}=Yes"
    done
    if grep -qiE '^[[:space:]]*Accept[A-Za-z]*EULA[[:space:]]*=[[:space:]]*No' "${file}"; then
        log "ERROR" "An Accept*EULA parameter is still set to No in ${file} - the RPM will refuse to install"
        return 1
    fi
    return 0
}

# Verify a JVM trust-store password and ask for the real one if it does not fit.
# The JDK default is "changeit"; a hardened host may have changed it.
cacerts_password() {
    local kt="$1" store="$2" varname="$3" label="$4" tries=0
    [[ -x "${kt}" && -f "${store}" ]] || return 1
    while [[ ${tries} -lt 3 ]]; do
        export _CAPW="${!varname}"
        if "${kt}" -list -keystore "${store}" -storepass:env _CAPW >>"${LOG_FILE}" 2>&1; then
            unset _CAPW; return 0
        fi
        unset _CAPW
        tries=$((tries+1))
        log "WARN" "${label}: the trust store does not open with the current password (attempt ${tries}/3)"
        log "INFO" "Store: ${store}"
        printf '%b' "${YELLOW}Password for this trust store (Enter = skip): ${NC}"
        local pw=""; read -rs pw </dev/tty || pw=""; echo ""
        [[ -z "${pw}" ]] && { log "WARN" "${label}: skipped - certificates cannot be handled in this store"; return 1; }
        printf -v "${varname}" '%s' "${pw}"
    done
    return 1
}

# =============================================================================
# JVM TRUST STORE - every import, restore and check goes through here
#  CyberArk "Install PSM HTML5 Gateway using an RPM package": the certificate
#  guacd serves is imported as webapp_guacd_cert and the CA that signed PVWA as
#  jwt_endpoint_cert, into <java home>/lib/security/cacerts of the JVM that
#  runs Tomcat. This script adds jwt_chain_ca / jwt_intermediate_ca for the rest
#  of the PVWA chain. A file with several certificates becomes <alias>,
#  <alias>_2, ... (keytool imports only the first certificate of a file).
# =============================================================================
TRUST_KT=""          # keytool of the JVM that runs Tomcat
TRUST_STORE=""       # the store opened for this run
TRUST_SYS=false      # the store is generated by update-ca-trust (RHEL)
TRUST_BAK=""         # copy of the store taken before the first change of this run

# SHA-256 fingerprint / one-line description of the first certificate in a file.
cert_fp() {
    { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null \
      || openssl x509 -inform DER -in "$1" -noout -fingerprint -sha256 2>/dev/null; } | sed 's/.*=//'
}
cert_desc() {
    openssl x509 -in "$1" -noout -subject -enddate 2>/dev/null \
        | sed -E 's/^subject= ?//; s/^notAfter=/| valid until /' | tr '\n' ' '
}
# p11-kit takes only CA certificates from the anchors into the Java store
# (Red Hat KB 7135126: the server certificate placed there was not imported).
cert_is_ca() { grep -q 'CA:TRUE' < <(openssl x509 -in "$1" -noout -text 2>/dev/null); }

# Split a PEM (one or many certificates) or DER file into <dir>/cert-N.pem;
# prints the files that hold a valid certificate.
cert_split() {
    local in="$1" out="$2" f
    mkdir -p "${out}"; rm -f "${out}"/cert-*.pem
    if grep -q -- '-----BEGIN CERTIFICATE-----' "${in}" 2>/dev/null; then
        awk -v d="${out}" '/-----BEGIN CERTIFICATE-----/{n++; f=sprintf("%s/cert-%d.pem", d, n)}
                           f{print > f} /-----END CERTIFICATE-----/{close(f); f=""}' "${in}"
    else
        openssl x509 -inform DER -in "${in}" -out "${out}/cert-1.pem" 2>/dev/null
    fi
    for f in "${out}"/cert-*.pem; do
        [[ -f "${f}" ]] && openssl x509 -in "${f}" -noout 2>/dev/null && echo "${f}"
    done | sort -V
}

# Dump a store: <dir>/N.pem per entry, <dir>/index lines "N<TAB>alias<TAB>sha256".
store_dump() {   # <keytool> <store> <name of the env var with the password> <dir>
    local kt="$1" st="$2" pv="$3" out="$4" n a
    mkdir -p "${out}"; : > "${out}/index"
    "${kt}" -list -rfc -keystore "${st}" -storepass:env "${pv}" 2>/dev/null | awk -v d="${out}" '
        /^Alias name: /{a=substr($0,13); n++; print n "\t" a > (d "/names")}
        /-----BEGIN CERTIFICATE-----/{f=d "/" n ".pem"}
        f{print > f} /-----END CERTIFICATE-----/{close(f); f=""}'
    [[ -f "${out}/names" ]] || return 1
    while IFS=$'\t' read -r n a; do
        printf '%s\t%s\t%s\n' "${n}" "${a}" "$(cert_fp "${out}/${n}.pem")" >> "${out}/index"
    done < "${out}/names"
}

# Open the trust store of the JVM in JAVA_HOME_DIR (the one Tomcat runs on).
trust_store_open() {
    [[ -n "${TRUST_STORE}" && "${TRUST_STORE}" == "${CACERTS}" ]] && return 0
    TRUST_KT="$(kt_of "${JAVA_HOME_DIR}")"; TRUST_STORE=""; TRUST_BAK=""; TRUST_SYS=false
    if [[ ! -x "${TRUST_KT}" || ! -f "${CACERTS}" ]]; then
        log "WARN" "JVM trust store not available (keytool ${TRUST_KT}, store ${CACERTS:-?}) - certificates not handled"
        return 1
    fi
    cacerts_password "${TRUST_KT}" "${CACERTS}" CACERTS_PASS_NEW "JVM trust store" || return 1
    TRUST_STORE="${CACERTS}"
    if [[ "$(readlink -f "${CACERTS}")" == /etc/pki/ca-trust/extracted/* ]]; then
        TRUST_SYS=true
        log "WARN" "${CACERTS} -> $(readlink -f "${CACERTS}") is rebuilt by update-ca-trust and by every ca-certificates update; keytool imports are lost then (Red Hat KB 7135126)"
        log "INFO" "Copies of the imported certificates are kept in ${TRUST_SAVE_DIR}; every run of this script puts them back"
    fi
    return 0
}

trust_backup() {
    [[ -n "${TRUST_BAK}" ]] && return 0
    TRUST_BAK="${UPG_WORK_DIR:-/var/tmp}/cacerts.${TIMESTAMP}.bak"
    cp -p "$(readlink -f "${TRUST_STORE}")" "${TRUST_BAK}" 2>/dev/null \
        && log "INFO" "Trust store backup: ${TRUST_BAK}"
}

# Saved copy, used to put the alias back after the OS rebuilt the store.
trust_save() {   # <alias> <pem>...
    local a="$1"; shift
    [[ "${a}" == webapp_guacd_cert ]] && return 0      # its source is guacd.conf
    mkdir -p "${TRUST_SAVE_DIR}" && chmod 700 "${TRUST_SAVE_DIR}"
    cat "$@" > "${TRUST_SAVE_DIR}/${a}.pem" && chmod 600 "${TRUST_SAVE_DIR}/${a}.pem"
}

# CA certificates also go to the system anchors when the store is generated by
# update-ca-trust, so the next rebuild keeps them. Asked once per run;
# update-ca-trust is NOT run here (it would drop every keytool import now) -
# the anchors are read at the next rebuild.
trust_anchor() {   # <alias> <pem>...
    local a="$1" c cas=() dst="/etc/pki/ca-trust/source/anchors"; shift
    ${TRUST_SYS} && [[ -d "${dst}" ]] || return 0
    for c in "$@"; do cert_is_ca "${c}" && cas+=("${c}"); done
    if [[ ${#cas[@]} -eq 0 ]]; then
        [[ "${a}" == webapp_guacd_cert ]] && log "WARN" "webapp_guacd_cert is a server certificate - the anchors cannot keep it; after an OS update this script (any mode) re-imports it from guacd.conf"
        return 0
    fi
    if [[ -z "${TRUST_ANCHORS}" ]]; then
        echo "${CYAN}  The JVM trust store is rebuilt by update-ca-trust; certificates in ${dst} survive it.${NC}"
        confirm "Also place the CA certificates (PVWA chain, guacd issuer) in ${dst}?" && TRUST_ANCHORS=yes || TRUST_ANCHORS=no
    fi
    [[ "${TRUST_ANCHORS}" == "yes" ]] || return 0
    cat "${cas[@]}" > "${dst}/psmgw-${a}.pem.tmp" && chmod 644 "${dst}/psmgw-${a}.pem.tmp"
    if cmp -s "${dst}/psmgw-${a}.pem.tmp" "${dst}/psmgw-${a}.pem"; then
        rm -f "${dst}/psmgw-${a}.pem.tmp"
    else
        mv -f "${dst}/psmgw-${a}.pem.tmp" "${dst}/psmgw-${a}.pem"
        log "OK" "${a}: CA certificate(s) placed in ${dst}/psmgw-${a}.pem (read at the next update-ca-trust)"
    fi
}

# Make <alias> hold exactly the certificate(s) of <file>. Nothing is written
# when the alias already holds the same certificate; a failed import puts the
# previous one back. Each import is read back and compared by SHA-256.
trust_import() {   # <alias> <file> <label>
    local a0="$1" file="$2" label="$3" tmp parts=() c a i=0 fp cur rc=0 j have
    [[ -n "${file}" && -s "${file}" ]] || { log "WARN" "${label}: no certificate file (${file:-none}) - skipped"; return 1; }
    trust_store_open || return 1
    tmp="$(mktemp -d)"
    mapfile -t parts < <(cert_split "${file}" "${tmp}/in")
    if [[ ${#parts[@]} -eq 0 ]]; then
        log "WARN" "${label}: ${file} holds no X.509 certificate - skipped"; rm -rf "${tmp}"; return 1
    fi
    export _CACP="${CACERTS_PASS_NEW}"
    # Aliases in the store now (one keytool run; every keytool call starts a JVM).
    have="$("${TRUST_KT}" -list -keystore "${TRUST_STORE}" -storepass:env _CACP 2>/dev/null \
            | awk -F', ' '/(trustedCertEntry|PrivateKeyEntry)/ {print $1}')"
    for c in "${parts[@]}"; do
        i=$((i+1)); a="${a0}"; [[ ${i} -gt 1 ]] && a="${a0}_${i}"
        fp="$(cert_fp "${c}")"; cur=""
        if grep -qxF -- "${a}" <<<"${have}" \
           && "${TRUST_KT}" -exportcert -rfc -alias "${a}" -keystore "${TRUST_STORE}" -storepass:env _CACP \
                -file "${tmp}/old-${i}.pem" >>"${LOG_FILE}" 2>&1; then
            cur="$(cert_fp "${tmp}/old-${i}.pem")"
        fi
        if [[ -n "${cur}" && "${cur}" == "${fp}" ]]; then
            log "OK" "${label}: ${a} is in place"; continue
        fi
        openssl x509 -in "${c}" -noout -checkend 0 >/dev/null 2>&1 \
            || log "WARN" "${label}: the certificate for ${a} has EXPIRED ($(cert_desc "${c}"))"
        trust_backup
        [[ -n "${cur}" ]] && "${TRUST_KT}" -delete -alias "${a}" -keystore "${TRUST_STORE}" \
            -storepass:env _CACP >>"${LOG_FILE}" 2>&1
        if "${TRUST_KT}" -importcert -noprompt -trustcacerts -alias "${a}" -file "${c}" \
                -keystore "${TRUST_STORE}" -storepass:env _CACP >>"${LOG_FILE}" 2>&1 \
           && "${TRUST_KT}" -exportcert -rfc -alias "${a}" -keystore "${TRUST_STORE}" -storepass:env _CACP \
                -file "${tmp}/chk.pem" >>"${LOG_FILE}" 2>&1 \
           && [[ "$(cert_fp "${tmp}/chk.pem")" == "${fp}" ]]; then
            log "OK" "${label}: ${cur:+replaced, }imported as ${a} ($(cert_desc "${c}"))"
        else
            log "ERROR" "${label}: import of ${a} into ${TRUST_STORE} failed"
            if [[ -n "${cur}" ]] && "${TRUST_KT}" -importcert -noprompt -trustcacerts -alias "${a}" \
                    -file "${tmp}/old-${i}.pem" -keystore "${TRUST_STORE}" -storepass:env _CACP >>"${LOG_FILE}" 2>&1; then
                log "WARN" "${label}: the previous ${a} was put back"
            fi
            rc=1
        fi
    done
    # A shorter bundle than last time: drop the stale <alias>_N entries.
    for ((j = i + 1; j <= 9; j++)); do
        grep -qxF -- "${a0}_${j}" <<<"${have}" || continue
        "${TRUST_KT}" -delete -alias "${a0}_${j}" -keystore "${TRUST_STORE}" -storepass:env _CACP >>"${LOG_FILE}" 2>&1 \
            && log "INFO" "${label}: stale ${a0}_${j} removed"
    done
    unset _CACP
    if [[ ${rc} -eq 0 ]]; then
        trust_save "${a0}" "${parts[@]}"
        trust_anchor "${a0}" "${parts[@]}"
    fi
    rm -rf "${tmp}"
    return ${rc}
}

# File brought by this run for an alias (install answers, pre-flight, certificates menu).
trust_new_file() {
    case "$1" in
        jwt_endpoint_cert)   echo "${CERT_PVWA_CA}" ;;
        jwt_chain_ca)        ${USE_INTERNAL_CA} && echo "${CERT_ROOT_CA}" ;;
        jwt_intermediate_ca) echo "${CERT_INT_CA}" ;;
    esac
    return 0
}

trust_label() {
    case "$1" in
        webapp_guacd_cert)   echo "Gateway certificate served by guacd" ;;
        jwt_endpoint_cert)   echo "PVWA CA" ;;
        jwt_chain_ca)        echo "Root CA of the PVWA chain" ;;
        jwt_intermediate_ca) echo "Intermediate CA of the PVWA chain" ;;
        *)                   echo "Alias $1" ;;
    esac
}

# The CA aliases as they were before this run (copy of the store taken at
# inventory) become the saved copies, unless this run brings a new file.
trust_seed() {
    [[ -n "${UPG_CACERTS_SNAP}" && -f "${UPG_CACERTS_SNAP}" ]] || return 0
    local kt tmp a x files=() n=()
    kt="$(kt_of "${JAVA_HOME_DIR}")"
    cacerts_password "${kt}" "${UPG_CACERTS_SNAP}" CACERTS_PASS "Trust store before this run" || return 0
    tmp="$(mktemp -d)"
    export _CAPO="${CACERTS_PASS}"
    store_dump "${kt}" "${UPG_CACERTS_SNAP}" _CAPO "${tmp}" || { unset _CAPO; rm -rf "${tmp}"; return 0; }
    unset _CAPO
    for a in jwt_endpoint_cert jwt_chain_ca jwt_intermediate_ca ${UPG_EXTRA_ALIASES[@]+"${UPG_EXTRA_ALIASES[@]}"}; do
        [[ -n "$(trust_new_file "${a}")" ]] && continue
        mapfile -t n < <(awk -F'\t' -v a="${a}" '$2==a || $2 ~ ("^" a "_[0-9]+$") {print $1}' "${tmp}/index" | sort -n)
        [[ ${#n[@]} -gt 0 ]] || continue
        files=(); for x in "${n[@]}"; do files+=("${tmp}/${x}.pem"); done
        trust_save "${a}" "${files[@]}"
        logf "INFO" "trust: ${a} saved from the current store (${#files[@]} certificate(s))"
    done
    trust_inventory "${kt}" "${tmp}"
    rm -rf "${tmp}"
}

# What update-ca-trust would generate right now, written to <file> without
# touching the live store: the same "trust extract" call the OS runs.
trust_system_baseline() {   # <out file>
    command -v trust >/dev/null 2>&1 || return 1
    trust extract --format=java-cacerts --filter=ca-anchors --purpose=server-auth --overwrite "$1" >>"${LOG_FILE}" 2>&1 \
        && [[ -s "$1" ]]
}

TRUST_DRYRUN=false     # report only: nothing is saved (analysis)
TRUST_UNSAVED=()       # filled in a dry run: hand-imported aliases without a saved copy

# Certificates that were imported with keytool into a store the OS regenerates.
# Copies used to be kept of this script's own aliases only, so the next rebuild
# of the store (update-ca-trust run by hand, a ca-certificates update) removed
# every other import for good: another team's CA, a second PVWA, a monitoring
# endpoint. Whatever the store holds that the OS would not put there itself is
# such an import. Each one is saved next to the documented aliases and from
# then on put back by every run, exactly like they are.
trust_inventory() {   # <keytool> <dump of the store as it was before this run>
    local kt="$1" snap="$2" tmp n a fp f saved=() odd=()
    case "${TRUST_INVENTORY}" in
        no)  return 0 ;;
        yes) ;;
        *)   [[ "${UPG_JAVA_CUR_CACERTS_REAL}" == /etc/pki/ca-trust/extracted/* ]] || return 0 ;;
    esac
    tmp="$(mktemp -d)"
    if ! trust_system_baseline "${tmp}/base.jks"; then
        logf "INFO" "trust: the system baseline could not be generated (trust extract) - only the documented aliases are kept"
        rm -rf "${tmp}"; return 0
    fi
    export _CAPB="changeit"                 # password of a store written by "trust extract"
    if ! store_dump "${kt}" "${tmp}/base.jks" _CAPB "${tmp}/base"; then
        unset _CAPB; rm -rf "${tmp}"; return 0
    fi
    unset _CAPB
    while IFS=$'\t' read -r n a fp; do
        [[ -n "${fp}" ]] || continue
        [[ "${a}" =~ ^(webapp_guacd_cert|jwt_endpoint_cert|jwt_chain_ca|jwt_intermediate_ca)(_[0-9]+)?$ ]] && continue
        grep -qF -- "${fp}" "${tmp}/base/index" && continue        # the OS generates this one itself
        if [[ ! "${a}" =~ ^[A-Za-z0-9._-]+$ ]]; then odd+=("'${a}'"); continue; fi
        f="${TRUST_SAVE_DIR}/${a}.pem"
        [[ -s "${f}" && "$(cert_fp "${f}")" == "${fp}" ]] && continue   # saved by an earlier run
        if ${TRUST_DRYRUN}; then TRUST_UNSAVED+=("${a}"); continue; fi
        trust_save "${a}" "${snap}/${n}.pem"
        saved+=("${a}")
    done < "${snap}/index"
    if ${TRUST_DRYRUN}; then
        [[ ${#odd[@]} -gt 0 ]] && TRUST_UNSAVED+=("${odd[@]}")
        rm -rf "${tmp}"; return 0
    fi
    if [[ ${#saved[@]} -gt 0 ]]; then
        log "INFO" "Trust store: ${#saved[@]} certificate(s) imported by hand are not part of the system trust: ${saved[*]}"
        log "INFO" "Copies are kept in ${TRUST_SAVE_DIR}; every run puts them back after the OS rebuilds the store (delete a file there to stop that)"
    fi
    [[ ${#odd[@]} -gt 0 ]] \
        && log "WARN" "Hand-imported aliases whose names cannot be kept as file names - export them yourself: ${odd[*]}"
    trust_recover_lost "${kt}" "${snap}/index" "${tmp}/base/index" "${tmp}"
    rm -rf "${tmp}"
    return 0
}

# Imports that were lost BEFORE this run: somebody ran "update-ca-trust extract"
# by hand, or the OS rebuilt the store after an update. Earlier runs of this
# script left copies of the store in /var/tmp/psmgw_upgrade_*; what they hold
# beyond the system baseline, and the store no longer has, is offered back.
trust_recover_lost() {   # <keytool> <index of the current store> <baseline index> <scratch dir>
    local kt="$1" cur="$2" base="$3" tmp="$4" old olds=() i=0 d n a fp f seen="" cand=() line
    mapfile -t olds < <(ls -1t /var/tmp/psmgw_upgrade_*/cacerts.pre /var/tmp/psmgw_upgrade_*/cacerts.*.bak \
                              /var/tmp/cacerts.*.bak 2>/dev/null | head -n 8)
    for old in ${olds[@]+"${olds[@]}"}; do
        [[ "${old}" == "${UPG_CACERTS_SNAP}" || "${old}" == "${TRUST_BAK}" ]] && continue
        i=$((i+1)); d="${tmp}/old${i}"
        export _CAPB="${CACERTS_PASS}"
        if ! store_dump "${kt}" "${old}" _CAPB "${d}"; then
            export _CAPB="changeit"
            store_dump "${kt}" "${old}" _CAPB "${d}" || continue
        fi
        while IFS=$'\t' read -r n a fp; do
            [[ -n "${fp}" ]] || continue
            [[ "${a}" =~ ^webapp_guacd_cert(_[0-9]+)?$ ]] && continue      # its source is guacd.conf
            [[ "${a}" =~ ^[A-Za-z0-9._-]+$ ]] || continue
            grep -qF -- "${fp}" "${base}" && continue                      # a system CA
            grep -qF -- "${fp}" "${cur}"  && continue                      # still in the store
            [[ "${seen}" == *"${fp}"* ]] && continue
            [[ -s "${TRUST_SAVE_DIR}/${a}.pem" || -n "$(trust_new_file "${a}")" ]] && continue   # put back anyway
            grep -qxF -- "${fp}" "${TRUST_SAVE_DIR}/.declined" 2>/dev/null && continue
            openssl x509 -in "${d}/${n}.pem" -noout -checkend 0 >/dev/null 2>&1 || continue   # expired
            seen+=" ${fp}"; cand+=("${a}"$'\t'"${d}/${n}.pem"$'\t'"${old}"$'\t'"${fp}")
        done < "${d}/index"
    done
    unset _CAPB
    [[ ${#cand[@]} -gt 0 ]] || return 0
    echo "${CYAN}  The trust store has lost certificates that earlier copies of it still hold${NC}"
    echo "${CYAN}  (an OS rebuild of the store removes everything imported with keytool):${NC}"
    for line in "${cand[@]}"; do
        IFS=$'\t' read -r a f old fp <<<"${line}"
        printf '    %-26s %s\n    %-26s from %s\n' "${a}" "$(cert_desc "${f}")" "" "${old}"
    done
    if ! { : </dev/tty; } 2>/dev/null; then
        log "WARN" "${#cand[@]} lost certificate(s) found, not restored: no terminal to ask on (see the list in the log)"
        for line in "${cand[@]}"; do IFS=$'\t' read -r a f old fp <<<"${line}"; logf "WARN" "trust: lost ${a} - ${old}"; done
        return 0
    fi
    if confirm "Put these certificates back into the trust store?"; then
        for line in "${cand[@]}"; do
            IFS=$'\t' read -r a f old fp <<<"${line}"
            trust_save "${a}" "${f}"
        done
        log "OK" "${#cand[@]} lost certificate(s) are imported again before the services start"
    else
        mkdir -p "${TRUST_SAVE_DIR}" && chmod 700 "${TRUST_SAVE_DIR}"
        for line in "${cand[@]}"; do
            IFS=$'\t' read -r a f old fp <<<"${line}"
            echo "${fp}" >> "${TRUST_SAVE_DIR}/.declined"
        done
        log "INFO" "Not restored - these certificates will not be offered again"
    fi
    return 0
}

# Before the services start, in every mode: the store of the JVM Tomcat runs on
# gets guacd's certificate as webapp_guacd_cert and every CA alias back - from
# this run's files, else from the saved copies. Correct aliases are untouched.
trust_apply() {
    log "STEP" "--- JVM trust store: ${CACERTS:-?} ---"
    trust_store_open || return 0
    trust_seed
    local a f gc list=()
    if [[ "${INTERNAL_COMM}" == "TLS" ]]; then
        gc="$(conf_get "${GUACD_CONF}" server_certificate)"; [[ -n "${gc}" ]] || gc="${GW_CERT_PEM}"
        trust_import webapp_guacd_cert "${gc}" "$(trust_label webapp_guacd_cert)"
    fi
    list=(jwt_endpoint_cert jwt_chain_ca jwt_intermediate_ca ${UPG_EXTRA_ALIASES[@]+"${UPG_EXTRA_ALIASES[@]}"})
    for f in "${TRUST_SAVE_DIR}"/*.pem; do
        [[ -f "${f}" ]] || continue
        a="$(basename "${f}" .pem)"
        [[ " ${list[*]} " == *" ${a} "* ]] || list+=("${a}")
    done
    for a in "${list[@]}"; do
        f="$(trust_new_file "${a}")"
        [[ -n "${f}" ]] || f="${TRUST_SAVE_DIR}/${a}.pem"
        [[ -s "${f}" ]] || continue
        trust_import "${a}" "${f}" "$(trust_label "${a}")"
    done
    [[ -s "${TRUST_SAVE_DIR}/jwt_endpoint_cert.pem" ]] \
        || log "WARN" "No PVWA CA known as jwt_endpoint_cert - JWT validation needs it (Certificates mode); the final check tests PVWA by content"
    return 0
}

# Host and port of an https URL -> URL_HOST / URL_PORT. Fails for anything else.
URL_HOST=""; URL_PORT=""
url_host_port() {
    URL_HOST=""; URL_PORT=""
    [[ "$1" =~ ^https://([^/:]+)(:([0-9]+))? ]] || return 1
    URL_HOST="${BASH_REMATCH[1]}"; URL_PORT="${BASH_REMATCH[3]:-443}"
    return 0
}

# Is a certificate issued for <host> (a DNS name or an IP address)? OpenSSL
# applies the rules of a TLS client: the SAN entries, wildcards included.
cert_matches_host() {   # <pem> <host>
    local opt="-checkhost"
    [[ "$2" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$2" == *:* ]] && opt="-checkip"
    grep -q 'does match certificate' < <(openssl x509 -in "$1" -noout "${opt}" "$2" 2>/dev/null)
}

# The names a certificate is issued for, on one line.
cert_san() {
    openssl x509 -in "$1" -noout -text 2>/dev/null \
        | awk '/Subject Alternative Name/{getline; gsub(/^[[:space:]]+/, ""); print; exit}'
}

# Append every certificate of <file> (PEM, bundle or DER) to <out> as PEM.
pem_append() {   # <file> <out> <scratch dir>
    local parts=()
    mapfile -t parts < <(cert_split "$1" "$3")
    [[ ${#parts[@]} -gt 0 ]] && cat "${parts[@]}" >> "$2"
    return 0
}

# Does a trust store accept what PVWA serves at <url>? The chain is verified
# against the CONTENT of the store (<bundle>: every certificate in it, so a CA
# under any alias or from the system anchors counts) and the certificate
# against the host name of the URL. Java refuses a certificate that chains
# correctly but is issued for another name, and "openssl verify" alone does not
# look at names.
#   0 trusted and issued for the name | 1 chain not trusted | 2 another name
#   3 no certificate could be read    | 4 not an https URL
# Sets PVWA_HOST, PVWA_PORT, PVWA_LEAF (description), PVWA_ISSUER, PVWA_SAN.
PVWA_HOST=""; PVWA_PORT=""; PVWA_LEAF=""; PVWA_ISSUER=""; PVWA_SAN=""
pvwa_trust_probe() {   # <bundle.pem> <url>
    local bundle="$1" tmp pv=() untr=() rc=0
    PVWA_HOST=""; PVWA_PORT=""; PVWA_LEAF=""; PVWA_ISSUER=""; PVWA_SAN=""
    url_host_port "$2" || return 4
    PVWA_HOST="${URL_HOST}"; PVWA_PORT="${URL_PORT}"
    tmp="$(mktemp -d)"
    echo | timeout 15 openssl s_client -connect "${PVWA_HOST}:${PVWA_PORT}" -servername "${PVWA_HOST}" -showcerts \
        > "${tmp}/pvwa.txt" 2>/dev/null
    mapfile -t pv < <(cert_split "${tmp}/pvwa.txt" "${tmp}/pv")
    if [[ ${#pv[@]} -eq 0 ]]; then rm -rf "${tmp}"; return 3; fi
    PVWA_LEAF="$(cert_desc "${pv[0]}")"
    PVWA_ISSUER="$(openssl x509 -in "${pv[0]}" -noout -issuer 2>/dev/null | sed -E 's/^issuer= ?//')"
    PVWA_SAN="$(cert_san "${pv[0]}")"
    if [[ ${#pv[@]} -gt 1 ]]; then cat "${pv[@]:1}" > "${tmp}/pv-chain.pem"; untr=(-untrusted "${tmp}/pv-chain.pem"); fi
    if ! openssl verify -partial_chain -CAfile "${bundle}" "${untr[@]}" "${pv[0]}" >>"${LOG_FILE}" 2>&1; then
        rc=1
    elif ! cert_matches_host "${pv[0]}" "${PVWA_HOST}"; then
        rc=2
    fi
    rm -rf "${tmp}"
    return ${rc}
}

# Final checks of what Tomcat's JVM really trusts - by content, so a CA that
# came in under another alias (or from the system anchors) counts.
trust_verify() {
    local kt tmp bundle a gc served port ep cnt=0
    kt="$(kt_of "${JAVA_HOME_DIR}")"
    if [[ ! -x "${kt}" || ! -f "${CACERTS}" ]]; then chk_warn "JVM trust store not readable - trust checks skipped"; return 0; fi
    cacerts_password "${kt}" "${CACERTS}" CACERTS_PASS_NEW "JVM trust store" \
        || { chk_warn "Trust store password unknown - trust checks skipped"; return 0; }
    tmp="$(mktemp -d)"; bundle="${tmp}/jvm-bundle.pem"
    export _CACP="${CACERTS_PASS_NEW}"
    store_dump "${kt}" "${CACERTS}" _CACP "${tmp}/st"
    unset _CACP
    cat "${tmp}"/st/*.pem > "${bundle}" 2>/dev/null
    ${TRUST_SYS} && chk_warn "The JVM trust store is rebuilt by update-ca-trust - imports are lost on OS updates; re-run this script (any mode) after one"

    # documented aliases: present, not expired
    for a in jwt_endpoint_cert $( [[ "${INTERNAL_COMM}" == "TLS" ]] && echo webapp_guacd_cert ); do
        local n; n="$(awk -F'\t' -v a="${a}" '$2==a{print $1; exit}' "${tmp}/st/index")"
        if [[ -z "${n}" ]]; then
            chk_warn "${a} is not in ${CACERTS} (trust is checked by content below)"
        elif ! openssl x509 -in "${tmp}/st/${n}.pem" -noout -checkend 0 >/dev/null 2>&1; then
            chk_fail "${a} in ${CACERTS} has EXPIRED: $(cert_desc "${tmp}/st/${n}.pem")"
        else
            openssl x509 -in "${tmp}/st/${n}.pem" -noout -checkend 2592000 >/dev/null 2>&1 \
                && chk_ok "${a}: $(cert_desc "${tmp}/st/${n}.pem")" \
                || chk_warn "${a} expires within 30 days: $(cert_desc "${tmp}/st/${n}.pem")"
        fi
    done

    # webapp -> guacd: what guacd serves = server_certificate, trusted by the JVM
    gc="$(conf_get "${GUACD_CONF}" server_certificate)"
    if [[ "${INTERNAL_COMM}" == "TLS" ]]; then
        port="$(conf_get "${GUACD_CONF}" bind_port)"; port="${port:-4822}"
        served="${tmp}/guacd.pem"
        echo | timeout 10 openssl s_client -connect "127.0.0.1:${port}" 2>/dev/null \
            | openssl x509 -out "${served}" 2>/dev/null
        if ! grep -qE '^[[:space:]]*\[ssl\]' "${GUACD_CONF}" 2>/dev/null || [[ -z "${gc}" ]]; then
            chk_fail "InternalCommunicationType=TLS but guacd.conf has no active [ssl] section with server_certificate"
        elif [[ ! -s "${served}" ]]; then
            chk_fail "guacd does not answer TLS on 127.0.0.1:${port}"
        else
            [[ "$(cert_fp "${served}")" == "$(cert_fp "${gc}")" ]] \
                && chk_ok "guacd serves ${gc} on ${port}" \
                || chk_fail "guacd serves a certificate other than ${gc} (restart guacd?)"
            openssl verify -partial_chain -CAfile "${bundle}" "${served}" >>"${LOG_FILE}" 2>&1 \
                && chk_ok "The JVM trusts the certificate guacd serves (webapp -> guacd)" \
                || chk_fail "The JVM does NOT trust the certificate guacd serves - the webapp fails with PKIX (Repair re-imports webapp_guacd_cert)"
        fi
    elif grep -qE '^[[:space:]]*\[ssl\]' "${GUACD_CONF}" 2>/dev/null && [[ -n "${gc}" ]]; then
        chk_fail "InternalCommunicationType=${INTERNAL_COMM} but guacd.conf enables [ssl] - the webapp would talk plain text to a TLS guacd"
    fi

    # Tomcat's JVM -> PVWA (JWT validation): the chain PVWA serves must verify
    # against the store, and the certificate must be issued for the name that
    # EndPointAddress uses.
    ep="${UPG_PSMGW_ENDPOINT:-${PVWA_ADDRESS}}"
    if [[ -n "${ep}" ]]; then
        local prc=0
        pvwa_trust_probe "${bundle}" "${ep}" || prc=$?
        case "${prc}" in
            0) chk_ok "The JVM trusts the PVWA chain of ${PVWA_HOST}:${PVWA_PORT} and the certificate is issued for that name (JWT validation)" ;;
            1) chk_fail "The JVM does NOT trust ${PVWA_HOST}:${PVWA_PORT} - JWT validation fails with PKIX; import the CA that signed the PVWA certificate (issuer: ${PVWA_ISSUER:-?}) - Certificates mode" ;;
            2) chk_fail "The PVWA certificate is not issued for ${PVWA_HOST} (it covers: ${PVWA_SAN:-no SAN entries}) - Java rejects it although the chain is trusted; use a name from the certificate in EndPointAddress (Certificates mode) or reissue the certificate" ;;
            3) chk_warn "Could not read the certificate chain of ${PVWA_HOST}:${PVWA_PORT}" ;;
        esac
    fi

    # guacd -> PSM over TLS: the PSM CA links in OPENSSLDIR/certs
    if [[ "${TARGET_COMM}" == "TLS" ]]; then
        local osdir l
        osdir="$(openssl version -d 2>/dev/null | sed -E 's/.*"(.*)".*/\1/')"; [[ -n "${osdir}" ]] || osdir="/etc/pki/tls"
        for l in "${osdir}"/certs/*.[0-9]; do
            [[ -L "${l}" || -f "${l}" ]] || continue
            [[ "$(basename "${l}")" =~ ^[0-9a-f]{8}\.[0-9]+$ ]] || continue
            cnt=$((cnt+1))
            if [[ ! -e "${l}" ]]; then chk_fail "PSM CA link ${l} points at a missing file"
            elif ! openssl x509 -in "${l}" -noout -checkend 0 >/dev/null 2>&1; then chk_fail "PSM CA ${l} has EXPIRED: $(cert_desc "${l}")"
            else chk_ok "PSM CA ${l}: $(cert_desc "${l}")"; fi
        done
        [[ ${cnt} -gt 0 ]] || chk_fail "TargetCommunicationType=TLS but no PSM CA link in ${osdir}/certs"
    fi
    rm -rf "${tmp}"
    return 0
}

# Read "key = value" from a simple config file (last occurrence wins)
conf_get() {
    local cfile="$1" ckey="$2"
    [[ -f "${cfile}" ]] || { echo ""; return; }
    sed -nE "s/^[[:space:]]*${ckey}[[:space:]]*=[[:space:]]*(.*)$/\1/p" "${cfile}" \
        | tr -d '\r' | tail -1
}

# Set "key=value" in a simple config file (uncomments the line if commented)
conf_set() {
    local file="$1" k="$2" v="$3"
    [[ -f "${file}" ]] || return 1
    sed -i -E "s|^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=.*|${k}=${v}|g" "${file}"
    grep -qE "^${k}=" "${file}" || echo "${k}=${v}" >> "${file}"
}

# =============================================================================
# U1. INVENTORY OF THE CURRENT INSTALLATION
# =============================================================================
upg_detect_current() {
    log "STEP" "--- Inventory of the current installation ---"

    # VERSION-RELEASE, so that 15.0.2-15 and 15.0.2-16 are not treated as equal.
    UPG_CUR_VER="$(rpm -q --qf '%{VERSION}-%{RELEASE}' CARKpsmgw 2>/dev/null || true)"
    [[ -n "${UPG_CUR_VER}" ]] || die "CARKpsmgw is not installed - upgrade mode is not applicable. Use install mode."
    log "OK" "Installed package: CARKpsmgw ${UPG_CUR_VER}"

    # --- Tomcat home / service user, taken from the live systemd unit --------
    local unit="/etc/systemd/system/tomcat.service" v=""
    if [[ -f "${unit}" ]]; then
        v="$(sed -nE 's|^Environment=CATALINA_HOME=(.*)$|\1|p' "${unit}" | head -1)"
        [[ -n "${v}" ]] && CATALINA_HOME="${v}"
        v="$(sed -nE 's|^User=(.*)$|\1|p' "${unit}" | head -1)";  [[ -n "${v}" ]] && UPG_TOMCAT_USER="${v}"
        v="$(sed -nE 's|^Group=(.*)$|\1|p' "${unit}" | head -1)"; [[ -n "${v}" ]] && UPG_TOMCAT_GROUP="${v}"
        UPG_JAVA_CUR_HOME="$(sed -nE 's|^Environment=JAVA_HOME=(.*)$|\1|p' "${unit}" | head -1)"
    else
        log "WARN" "${unit} not found - using CATALINA_HOME=${CATALINA_HOME}"
    fi
    KEYSTORE="${CATALINA_HOME}/keystore"
    log "INFO" "CATALINA_HOME=${CATALINA_HOME} (service user ${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP})"

    # --- current Java: the JVM Tomcat runs on ------------------------------
    # JAVA_HOME of the unit is the truth. Without an executable bin/java Tomcat
    # does not start at all (setclasspath.sh) - typical: a Java 8 JDK root from
    # the headless package, or a versioned directory removed by a JDK update.
    # That is flagged for repair; the jre/ under it, else the system java (what
    # setclasspath.sh falls back to without JAVA_HOME), is taken as current.
    local h=""
    if [[ -n "${UPG_JAVA_CUR_HOME}" ]]; then
        if [[ ! -x "${UPG_JAVA_CUR_HOME}/bin/java" ]]; then
            UPG_UNIT_JAVA_BAD=true
            log "WARN" "tomcat.service: JAVA_HOME=${UPG_JAVA_CUR_HOME} has no executable bin/java - Tomcat cannot start with it; the unit will be corrected"
        fi
        h="$(java_home_norm "${UPG_JAVA_CUR_HOME}" || true)"
    fi
    if [[ -z "${h}" ]]; then
        local jb; jb="$(command -v java || true)"
        [[ -n "${jb}" ]] && h="$(java_home_norm "$(readlink -f "${jb}" | sed 's:/bin/java$::')" || true)"
    fi
    if [[ -n "${h}" ]]; then
        UPG_JAVA_CUR_HOME="${h}"
        UPG_JAVA_CUR_MAJOR="$(java_major_of "${h}/bin/java")"
        UPG_JAVA_CUR_REAL="$(readlink -f "${h}/bin/java")"
        UPG_JAVA_CUR_CACERTS="${h}/lib/security/cacerts"
        [[ -f "${UPG_JAVA_CUR_CACERTS}" ]] || UPG_JAVA_CUR_CACERTS="${h}/jre/lib/security/cacerts"
        UPG_JAVA_CUR_CACERTS_REAL="$(readlink -f "${UPG_JAVA_CUR_CACERTS}" 2>/dev/null || true)"
        log "INFO" "Current Java: ${UPG_JAVA_CUR_MAJOR} (${UPG_JAVA_CUR_HOME} -> ${UPG_JAVA_CUR_REAL})"
        log "INFO" "Current cacerts: ${UPG_JAVA_CUR_CACERTS}${UPG_JAVA_CUR_CACERTS_REAL:+ -> ${UPG_JAVA_CUR_CACERTS_REAL}}"
    else
        log "WARN" "Could not resolve the current Java runtime"
    fi

    # --- Tomcat version ------------------------------------------------------
    if [[ -f "${CATALINA_HOME}/lib/catalina.jar" && -n "${UPG_JAVA_CUR_HOME}" ]]; then
        UPG_TOMCAT_NUM="$("${UPG_JAVA_CUR_HOME}/bin/java" -cp "${CATALINA_HOME}/lib/catalina.jar" \
            org.apache.catalina.util.ServerInfo 2>/dev/null | sed -nE 's/^Server number:[[:space:]]*(.*)$/\1/p' | head -1)"
    fi
    log "INFO" "Tomcat version: ${UPG_TOMCAT_NUM:-unknown}"

    # --- live SSL connector (port / keystore / password), kept verbatim ------
    upg_parse_connector

    # --- webapp configuration ------------------------------------------------
    UPG_PSMGW_TARGET="$(conf_get "${WEBAPP_CONF}" TargetCommunicationType)"
    UPG_PSMGW_INTERNAL="$(conf_get "${WEBAPP_CONF}" InternalCommunicationType)"
    UPG_PSMGW_ENDPOINT="$(conf_get "${WEBAPP_CONF}" EndPointAddress)"
    [[ -n "${UPG_PSMGW_TARGET}"   ]] && UPG_PSMGW_TARGET_SET=true
    [[ -n "${UPG_PSMGW_INTERNAL}" ]] && UPG_PSMGW_INTERNAL_SET=true
    # The pre-flight runs before the menu, so the live values become the
    # working values right away; the menu may still change them afterwards.
    TARGET_COMM="${UPG_PSMGW_TARGET:-RDP}"
    INTERNAL_COMM="${UPG_PSMGW_INTERNAL:-TLS}"
    PVWA_ADDRESS="${UPG_PSMGW_ENDPOINT}"
    log "INFO" "psmgw.conf: Target=${UPG_PSMGW_TARGET:-?}, Internal=${UPG_PSMGW_INTERNAL:-?}, EndPointAddress=${UPG_PSMGW_ENDPOINT:-?}"

    # --- guacd configuration -------------------------------------------------
    UPG_GUAC_CERT="$(conf_get "${GUACD_CONF}" server_certificate)"
    UPG_GUAC_KEY="$(conf_get "${GUACD_CONF}" server_key)"
    log "INFO" "guacd.conf: cert=${UPG_GUAC_CERT:-none}, key=${UPG_GUAC_KEY:-none}"

    # --- services ------------------------------------------------------------
    systemctl is-active --quiet tomcat && log "INFO" "tomcat: running" || log "WARN" "tomcat: not running"
    systemctl is-active --quiet guacd  && log "INFO" "guacd: running"  || log "WARN" "guacd: not running"

    [[ "${RUN_MODE}" == "analyze" ]] && return 0      # read-only: nothing is copied

    # Working copies of the files we must be able to re-apply after the RPM.
    UPG_WORK_DIR="/var/tmp/psmgw_upgrade_${TIMESTAMP}"
    mkdir -p "${UPG_WORK_DIR}"; chmod 700 "${UPG_WORK_DIR}"
    [[ -f "${WEBAPP_CONF}" ]] && cp "${WEBAPP_CONF}" "${UPG_WORK_DIR}/psmgw.conf.pre"
    [[ -f "${GUACD_CONF}"  ]] && cp "${GUACD_CONF}"  "${UPG_WORK_DIR}/guacd.conf.pre"
    # The trust store as it is now: the source for the saved alias copies and
    # for a Java migration, even after a JDK update has removed the old one.
    if [[ -f "${UPG_JAVA_CUR_CACERTS}" ]]; then
        UPG_CACERTS_SNAP="${UPG_WORK_DIR}/cacerts.pre"
        cp "${UPG_JAVA_CUR_CACERTS}" "${UPG_CACERTS_SNAP}" 2>/dev/null && chmod 600 "${UPG_CACERTS_SNAP}" || UPG_CACERTS_SNAP=""
    fi
    log "INFO" "Pre-upgrade config copies: ${UPG_WORK_DIR}"
}

# Extract the active SSL <Connector> from the live server.xml.
# The block is kept byte-for-byte so hardening attributes (ciphers,
# sslEnabledProtocols, server="Apache") survive a Tomcat replacement.
upg_parse_connector() {
    local sx="${CATALINA_HOME}/conf/server.xml"
    if [[ ! -f "${sx}" ]]; then
        log "WARN" "server.xml not found: ${sx}"
        return
    fi
    UPG_CONNECTOR_FILE="/var/tmp/psmgw_connector_${TIMESTAMP}.xml"
    (umask 077; : > "${UPG_CONNECTOR_FILE}")      # holds the keystore password
    local out=""
    out="$(python3 - "${sx}" "${UPG_CONNECTOR_FILE}" <<'PYEOF' 2>>"${LOG_FILE}"
import html, re, sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding="utf-8", errors="replace").read()
s = re.sub(r"<!--.*?-->", "", s, flags=re.S)          # ignore commented examples
cands = re.findall(r"<Connector\b[^>]*?/>", s, flags=re.S)
cands += re.findall(r"<Connector\b.*?</Connector>", s, flags=re.S)
best = ""
for c in cands:
    if 'SSLEnabled="true"' in c or "SSLEnabled='true'" in c:
        best = c; break
if not best and cands:
    best = cands[0]
if not best:
    sys.exit(2)
open(dst, "w", encoding="utf-8").write(best)
def attr(n):
    # XML entities are resolved: the password in the file may be &amp;-escaped
    m = re.search(r'\b' + n + r'\s*=\s*"([^"]*)"', best)
    return html.unescape(m.group(1)) if m else ""
# Old-style attributes first, then the Tomcat 9 <SSLHostConfig><Certificate ...>
ks = attr("keystoreFile")  or attr("certificateKeystoreFile")
kp = attr("keystorePass")  or attr("certificateKeystorePassword")
# One value per line: a password may contain any separator character.
sys.stdout.write("%s\n%s\n%s\n" % (attr("port"), ks, kp))
PYEOF
)"
    if [[ -z "${out}" ]]; then
        log "WARN" "No active <Connector> found in server.xml"
        UPG_CONNECTOR_FILE=""
        return
    fi
    local p="" kf="" kp=""
    { IFS= read -r p; IFS= read -r kf; IFS= read -r kp; } <<<"${out}"
    [[ "${p}" =~ ^[0-9]+$ ]] && CONNECTOR_PORT="${p}"
    UPG_KEYSTORE="${kf}"; UPG_KEYSTORE_PASS="${kp}"
    [[ -n "${UPG_KEYSTORE}" ]] && KEYSTORE="${UPG_KEYSTORE}"
    chmod 600 "${UPG_CONNECTOR_FILE}" 2>/dev/null || true
    log "OK" "Active connector: port ${CONNECTOR_PORT}, keystore ${UPG_KEYSTORE:-?}"
}

# =============================================================================
# U2. UPGRADE FILES AND VERSION CHECK
# =============================================================================
upg_find_files() {
    log "STEP" "--- Locating upgrade files ---"
    if [[ -z "${INSTALL_DIR}" ]]; then
        if grep -q . < <(find /tmp -maxdepth 1 -name 'CARKpsmgw-*.rpm' 2>/dev/null); then
            INSTALL_DIR="/tmp"
        else
            while true; do
                printf '%b' "${YELLOW}Path to the directory with the new installation files: ${NC}"
                read -r INSTALL_DIR </dev/tty
                [[ -d "${INSTALL_DIR}" ]] && break
                log "ERROR" "Directory does not exist: ${INSTALL_DIR}"
            done
        fi
    fi
    [[ -d "${INSTALL_DIR}" ]] || die "Directory not found: ${INSTALL_DIR}"
    log "OK" "Directory: ${INSTALL_DIR}"

    local rpms=(); find_files "${INSTALL_DIR}" 'CARKpsmgw-*.rpm' rpms
    if   [[ ${#rpms[@]} -eq 0 ]]; then die "CARKpsmgw-*.rpm not found in ${INSTALL_DIR}."
    elif [[ ${#rpms[@]} -eq 1 ]]; then RPM_FILE="${rpms[0]}"
    else RPM_FILE="$(choose_from_list "Multiple RPMs found, choose the target version:" "${rpms[@]}")"
    fi
    # rpm is the authority: the file name uses dots where the package metadata
    # uses VERSION-RELEASE (CARKpsmgw-15.2.0.4.rpm == VERSION 15.2.0, RELEASE 4).
    UPG_NEW_VER="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "${RPM_FILE}" 2>/dev/null || true)"
    [[ -z "${UPG_NEW_VER}" ]] && UPG_NEW_VER="$(basename "${RPM_FILE}" | sed -E 's/^CARKpsmgw-([0-9.]*[0-9]).*/\1/')"
    CARK_VERSION="${UPG_NEW_VER}"
    log "OK" "Target RPM: $(basename "${RPM_FILE}") (version ${UPG_NEW_VER})"

    if [[ -f "${INSTALL_DIR}/RPM-GPG-KEY-CyberArk" ]]; then
        GPG_KEY_FILE="${INSTALL_DIR}/RPM-GPG-KEY-CyberArk"; HAS_GPG_KEY=true
        log "OK" "GPG key found"
    else
        log "WARN" "RPM-GPG-KEY-CyberArk not found - signature verification will be skipped"
    fi

    if [[ -f "${INSTALL_DIR}/psmgwparms.sample" ]]; then
        PSMGWPARMS_SAMPLE="${INSTALL_DIR}/psmgwparms.sample"
        log "OK" "psmgwparms.sample found"
    else
        log "INFO" "psmgwparms.sample not found - a minimal psmgwparms will be generated"
    fi

    if [[ -z "${TOMCAT_UPG_ARCHIVE}" ]]; then
        local toms=(); find_files "${INSTALL_DIR}" 'apache-tomcat-*.tar.gz' toms
        if   [[ ${#toms[@]} -eq 1 ]]; then TOMCAT_UPG_ARCHIVE="${toms[0]}"
        elif [[ ${#toms[@]} -gt 1 ]]; then TOMCAT_UPG_ARCHIVE="$(choose_from_list "Multiple Tomcat archives found:" "${toms[@]}")"
        fi
    fi
    [[ -n "${TOMCAT_UPG_ARCHIVE}" ]] && log "OK" "Tomcat archive: $(basename "${TOMCAT_UPG_ARCHIVE}")"
    return 0
}

upg_version_check() {
    log "STEP" "--- Version check ---"
    log "INFO" "Installed: ${UPG_CUR_VER}   ->   Target: ${UPG_NEW_VER}"
    if [[ "${UPG_CUR_VER}" == "${UPG_NEW_VER}" ]]; then
        log "WARN" "The target version is identical to the installed one."
        log "WARN" "'dnf install' would do nothing, so 'dnf reinstall' will be used to redeploy the component files."
        UPG_SAME_VERSION=true
        confirm "Continue anyway?" || { log "INFO" "Cancelled by user"; exit 0; }
    elif ! ver_ge "${UPG_NEW_VER}" "${UPG_CUR_VER}"; then
        log "ERROR" "The target version is OLDER than the installed one (downgrade)."
        log "ERROR" "dnf install does not downgrade. A downgrade must be done manually:"
        log "ERROR" "  dnf downgrade <rpm>   or   rpm -e CARKpsmgw + install of the older package."
        die "Downgrade is not supported by this script."
    else
        log "OK" "Upgrade path accepted: ${UPG_CUR_VER} -> ${UPG_NEW_VER}"
    fi
}

# =============================================================================
# U3. INTERACTIVE MENU - every step is explained before it is offered
# =============================================================================
upg_menu() {
    log "STEP" "========== UPGRADE PLAN =========="

    # ---------------------------------------------------------------- Java --
    if [[ -z "${DO_JAVA}" ]]; then
        java_menu
    fi

    # Removal of the old JDK is offered in the production options menu below.
    if [[ -z "${UPG_JAVA_CUR_MAJOR}" || "${UPG_JAVA_CUR_MAJOR}" == "${JAVA_MAJOR}" || "${DO_JAVA}" != "yes" ]]; then
        DO_JAVA_REMOVE_OLD="no"
    fi
    DO_JAVA_REMOVE_OLD="${DO_JAVA_REMOVE_OLD:-yes}"

    # -------------------------------------------------------------- Tomcat --
    if [[ -z "${DO_TOMCAT}" ]]; then
        local tc_must="no"
        case "${UPG_TOMCAT_NUM}" in
            8.5.*) ver_ge "${UPG_TOMCAT_NUM}" "8.5.72" || tc_must="yes" ;;
            9.0.*) ver_ge "${UPG_TOMCAT_NUM}" "9.0.54" || tc_must="yes" ;;
            "")    tc_must="unknown" ;;
        esac
        explain \
          "TOMCAT - current version: ${UPG_TOMCAT_NUM:-unknown}, replacement mandatory: ${tc_must}" \
          "" \
          "The webapp needs Tomcat ${REQ_TOMCAT_MAJOR:-9}; CyberArk also requires at least 8.5.72 / 9.0.54." \
          "" \
          "Replacing it: services stop, ${CATALINA_HOME} is renamed (that is the rollback point)," \
          "the archive is unpacked in its place, and your connector, keystore, certificates and" \
          "guac.war are carried over. The connector is converted to the SSLHostConfig form if the" \
          "new Tomcat is 10 or newer, otherwise it is copied as it is." \
          "" \
          "A fresh tree arrives unhardened, so keep the hardening items selected in the next step."
        confirm "Upgrade Tomcat? (recommended: yes if mandatory=yes or a newer archive is available)" \
            && DO_TOMCAT=yes || DO_TOMCAT=no
    fi

    if [[ "${DO_TOMCAT}" == "yes" && -z "${TOMCAT_UPG_ARCHIVE}" ]]; then
        local tc_want="${REQ_TOMCAT_MAJOR:-9}"
        log "WARN" "No apache-tomcat-*.tar.gz in ${INSTALL_DIR} (the webapp needs Tomcat ${tc_want})"
        if confirm "Download Tomcat ${tc_want} from apache.org now?"; then
            TOMCAT_UPG_ARCHIVE="$(ask_tomcat_download "${tc_want}")" || TOMCAT_UPG_ARCHIVE=""
        fi
        if [[ -z "${TOMCAT_UPG_ARCHIVE}" ]]; then
            printf '%b' "${YELLOW}Full path to apache-tomcat-*.tar.gz (empty = skip Tomcat upgrade): ${NC}"
            read -r TOMCAT_UPG_ARCHIVE </dev/tty || TOMCAT_UPG_ARCHIVE=""
        fi
        if [[ -z "${TOMCAT_UPG_ARCHIVE}" || ! -f "${TOMCAT_UPG_ARCHIVE}" ]]; then
            log "WARN" "Tomcat archive unavailable - Tomcat upgrade skipped"
            DO_TOMCAT=no; TOMCAT_UPG_ARCHIVE=""
        fi
    fi
    log "INFO" "Tomcat upgrade: ${DO_TOMCAT}${TOMCAT_UPG_ARCHIVE:+ ($(basename "${TOMCAT_UPG_ARCHIVE}"))}"

    # ------------------------------------------------------------ Hardening --
    if [[ "${DO_TOMCAT}" == "yes" ]]; then
        log "INFO" "Tomcat is being replaced - the new tree arrives with a default, unhardened configuration."
    fi
    hardening_menu "${DO_HARDEN_TOMCAT}"

    [[ -n "${APPLY_HARDENING}" ]] || host_hardening_menu

    # ----------------------------------------------------------- psmgw.conf --
    if [[ -z "${DO_PSMGWCONF_EDIT}" ]]; then
        explain \
          "psmgw.conf - current values:" \
          "  EndPointAddress           = ${UPG_PSMGW_ENDPOINT:-<not set>}" \
          "  TargetCommunicationType   = ${UPG_PSMGW_TARGET:-<default RDP>}" \
          "  InternalCommunicationType = ${UPG_PSMGW_INTERNAL:-<default TLS>}" \
          "" \
          "They are preserved across the upgrade and re-applied if the RPM replaces the file." \
          "Change them only if this upgrade is also meant to change the PVWA address or the" \
          "communication types. Recommended answer: no."
        confirm "Change psmgw.conf parameters during this upgrade? (recommended: no)" \
            && DO_PSMGWCONF_EDIT=yes || DO_PSMGWCONF_EDIT=no
    fi
    log "INFO" "Edit psmgw.conf: ${DO_PSMGWCONF_EDIT}"

    if [[ "${DO_PSMGWCONF_EDIT}" == "yes" ]]; then
        local v=""
        printf '%b' "${YELLOW}EndPointAddress [${UPG_PSMGW_ENDPOINT}]: ${NC}"; read -r v </dev/tty || v=""
        [[ -n "${v}" ]] && UPG_PSMGW_ENDPOINT="${v}"
        printf '%b' "${YELLOW}TargetCommunicationType RDP/TLS [${UPG_PSMGW_TARGET:-RDP}]: ${NC}"; read -r v </dev/tty || v=""
        [[ -n "${v}" ]] && UPG_PSMGW_TARGET="${v}"
        printf '%b' "${YELLOW}InternalCommunicationType TLS/Normal [${UPG_PSMGW_INTERNAL:-TLS}]: ${NC}"; read -r v </dev/tty || v=""
        [[ -n "${v}" ]] && UPG_PSMGW_INTERNAL="${v}"
    fi
    PVWA_ADDRESS="${UPG_PSMGW_ENDPOINT}"
    INTERNAL_COMM="${UPG_PSMGW_INTERNAL:-TLS}"
    TARGET_COMM="${UPG_PSMGW_TARGET:-RDP}"

    # ---------------------------------------------------------- certificates --
    if [[ -z "${DO_CERT_REPLACE}" ]]; then
        local exp="unknown"
        if [[ -n "${UPG_GUAC_CERT}" && -f "${UPG_GUAC_CERT}" ]]; then
            exp="$(openssl x509 -enddate -noout -in "${UPG_GUAC_CERT}" 2>/dev/null | cut -d= -f2)"
        fi
        explain \
          "GATEWAY CERTIFICATE - not touched by default" \
          "" \
          "In use: ${UPG_GUAC_CERT:-<unknown>}, valid until ${exp:-unknown}" \
          "Keystore: ${UPG_KEYSTORE:-${KEYSTORE}}" \
          "" \
          "An upgrade does not need a new certificate. Answer yes only for a deliberate rotation" \
          "(expiry, FQDN change, new CA) - you will be asked for the files and the password."
        confirm "Replace the gateway certificate? (default: no)" \
            && DO_CERT_REPLACE=yes || DO_CERT_REPLACE=no
    fi
    log "INFO" "Certificate replacement: ${DO_CERT_REPLACE}"

    # Collect the new certificate NOW, while nothing has been changed yet:
    # a missing file or a wrong password must abort before the services stop.
    [[ "${DO_CERT_REPLACE}" == "yes" ]] && upg_collect_new_certificate

    prod_menu "upgrade"
    return 0
}

# Collect new certificate material. Used by the menu and by the pre-flight
# repair paths. The files do not have to be in the package directory.
upg_collect_new_certificate() {
    local saved_dir="${INSTALL_DIR}" d=""
    log "STEP" "--- Collecting the new certificate ---"
    while [[ -z "${GW_FQDN}" ]]; do
        printf '%b' "${YELLOW}FQDN of this gateway: ${NC}"
        read -r GW_FQDN </dev/tty
    done
    printf '%b' "${YELLOW}Directory with the certificate files [${INSTALL_DIR}]: ${NC}"
    read -r d </dev/tty || d=""
    if [[ -n "${d}" ]]; then
        if [[ -d "${d}" ]]; then INSTALL_DIR="${d}"
        else log "WARN" "Not a directory: ${d} - using ${INSTALL_DIR}"; fi
    fi
    collect_certificates
    while [[ ${#KEYSTORE_PASS} -lt 6 ]]; do
        printf '%b' "${YELLOW}Password for the new Java keystore (>=6 chars): ${NC}"
        read -rs KEYSTORE_PASS </dev/tty; echo ""
    done
    if [[ "${CERT_SOURCE}" == "pfx" && -z "${PFX_PASS}" ]]; then
        printf '%b' "${YELLOW}PFX password (empty if the PFX has none): ${NC}"
        read -rs PFX_PASS </dev/tty; echo ""
    fi
    INSTALL_DIR="${saved_dir}"
    [[ -n "${CERT_SOURCE}" ]] || return 1
    log "OK" "New certificate material collected (${CERT_SOURCE})"
    return 0
}

# Current release of each supported Tomcat branch - used only as the example
# in the download prompt (the operator types the version they want).
# Source: tomcat.apache.org / versionlog.com, July 2026.
tomcat_example_version() {
    case "$1" in
        9)  echo "9.0.120" ;;
        10) echo "10.1.57" ;;
        11) echo "11.0.24" ;;
        *)  echo "${1}.0" ;;
    esac
}

# Ask for a Tomcat version of the REQUIRED major and download it.
# Prints the archive path on success, nothing on failure/cancel.
ask_tomcat_download() {
    local want="${1:-${REQ_TOMCAT_MAJOR:-9}}" tv=""
    printf '%b' "${YELLOW}  Tomcat ${want} version to download (e.g. $(tomcat_example_version "${want}")): ${NC}" >&2
    read -r tv </dev/tty || tv=""
    [[ -n "${tv}" ]] || return 1
    if [[ "${tv%%.*}" != "${want}" ]]; then
        log "WARN" "Requested Tomcat ${tv}, but the webapp needs major ${want}" >&2
        local a=""
        printf '%b' "${YELLOW}Download ${tv} anyway? [y/n]: ${NC}" >&2
        read -r a </dev/tty || a=""
        [[ "${a,,}" =~ ^(y|yes)$ ]] || return 1
    fi
    upg_download_tomcat "${tv}"
}

upg_download_tomcat() {
    local ver="$1" url dst maj
    maj="${ver%%.*}"
    dst="${INSTALL_DIR}/apache-tomcat-${ver}.tar.gz"
    for url in "https://dlcdn.apache.org/tomcat/tomcat-${maj}/v${ver}/bin/apache-tomcat-${ver}.tar.gz" \
               "https://archive.apache.org/dist/tomcat/tomcat-${maj}/v${ver}/bin/apache-tomcat-${ver}.tar.gz"; do
        log "INFO" "Downloading ${url}" >&2
        if curl -fsSL --connect-timeout 15 -o "${dst}" "${url}" >>"${LOG_FILE}" 2>&1; then
            log "OK" "Downloaded: ${dst}" >&2
            echo "${dst}"; return 0
        fi
    done
    log "ERROR" "Download failed - provide the archive manually" >&2
    rm -f "${dst}"
    return 1
}

upg_summary() {
    local ttl="Upgrade" full=true t_pvwa
    case "${RUN_MODE}" in repair) ttl="Repair" ;; update) ttl="Update" ;; certs) ttl="Certificate change"; full=false ;; esac
    log "STEP" "--- ${ttl} summary ---"
    echo "${CYAN}${BOLD}============================================================${NC}"
    printf '  CARKpsmgw:            %s  ->  %s\n' "${UPG_CUR_VER}" "${UPG_NEW_VER}"
    printf '  Java:                 %s  ->  %s\n' "${UPG_JAVA_CUR_MAJOR:-?}" \
        "$( [[ "${DO_JAVA}" == yes ]] && echo "${JAVA_MAJOR}" || echo "${UPG_JAVA_CUR_MAJOR:-?} (unchanged)" )"
    ${full} && printf '  Remove old JDK:       %s\n' "${DO_JAVA_REMOVE_OLD}"
    printf '  Tomcat:               %s\n' \
        "$( [[ "${DO_TOMCAT}" == yes ]] && echo "${UPG_TOMCAT_NUM:-?} -> $(basename "${TOMCAT_UPG_ARCHIVE}")" || echo "${UPG_TOMCAT_NUM:-?} (unchanged)" )"
    if [[ "${DO_TOMCAT}" != "yes" && -n "${TOMCAT_UPG_ARCHIVE}" && -f "${TOMCAT_UPG_ARCHIVE}" ]]; then
        printf '%b  NOTE: %s is present but the Tomcat upgrade is NOT selected.\n  If that is not what you chose, answer "n" below and re-run (DO_TOMCAT=yes skips the question).%b\n' \
            "${YELLOW}" "$(basename "${TOMCAT_UPG_ARCHIVE}")" "${NC}"
    fi
    printf '  CATALINA_HOME:        %s\n' "${CATALINA_HOME}"
    printf '  Connector port:       %s (kept as is)\n' "${CONNECTOR_PORT}"
    printf '  Keystore:             %s (kept as is)\n' "${UPG_KEYSTORE:-${KEYSTORE}}"
    if ${full}; then
        printf '  Tomcat hardening:     RPM=%s webapps=%s listings=%s verbs=%s version=%s shutdown=%s\n' \
            "${HARD_OPT_RPM}" "${HARD_OPT_WEBAPPS}" "${HARD_OPT_LISTINGS}" "${HARD_OPT_METHODS}" \
            "${HARD_OPT_SERVERINFO}" "${HARD_OPT_SHUTDOWN}"
        printf '  CIS host hardening:   %s\n' "${APPLY_HARDENING}"
    fi
    printf '  Start services after: %s   Enable at boot: %s\n' "${PROD_START_SERVICES}" "${PROD_ENABLE_BOOT}"
    if ${full}; then
        printf '  Keep old Tomcat:      %s   Remove old JDK: %s\n' "${PROD_KEEP_OLD_TOMCAT}" "${DO_JAVA_REMOVE_OLD}"
        printf '  psmgw.conf changes:   %s\n' "${DO_PSMGWCONF_EDIT}"
    fi
    printf '  EndPointAddress:      %s%s\n' "${UPG_PSMGW_ENDPOINT:-<not set>}" \
        "$( [[ -n "${UPG_PSMGW_ENDPOINT}" && "$(conf_get "${WEBAPP_CONF}" EndPointAddress)" != "${UPG_PSMGW_ENDPOINT}" ]] && echo "   (new - will be written to psmgw.conf)" )"
    printf '  Target / Internal:    %s / %s\n' "${TARGET_COMM}" "${INTERNAL_COMM}"
    printf '  Certificate replace:  %s\n' "${DO_CERT_REPLACE}"
    # a CA taken in the pre-flight (PVWA not trusted) is imported as well, without its menu item
    t_pvwa="${R_OPT_CERT_PVWA:-no}"
    [[ "${t_pvwa}" != "yes" && -n "${CERT_PVWA_CA}" && -f "${CERT_PVWA_CA}" ]] && t_pvwa="yes ($(basename "${CERT_PVWA_CA}"), taken in the pre-flight)"
    [[ "${RUN_MODE}" == "repair" || "${RUN_MODE}" == "certs" ]] && printf '  Trust replacements:   root CA=%s  intermediate=%s  PVWA CA=%s  PSM CA=%s\n' \
        "${R_OPT_CERT_ROOT:-no}" "${R_OPT_CERT_INT:-no}" "${t_pvwa}" "${R_OPT_CERT_PSM:-no}"
    printf '  Trust aliases:        verified and restored before the start (saved copies: %s)\n' "${TRUST_SAVE_DIR}"
    ${full} && printf '  RPM GPG check:        %s\n' "$(${HAS_GPG_KEY} && echo Yes || echo No)"
    echo "${CYAN}${BOLD}============================================================${NC}"
    # the pre-flight can drop a replacement that would break PVWA trust
    if [[ "${RUN_MODE}" == "certs" ]] && ! certs_selected && [[ "${t_pvwa}" == "no" ]] \
       && [[ "$(conf_get "${WEBAPP_CONF}" EndPointAddress)" == "${UPG_PSMGW_ENDPOINT}" ]]; then
        echo "${YELLOW}  NOTE: nothing is left to replace - this run would only restart the services and put the trust aliases back.${NC}"
    fi
    echo "${YELLOW}  tomcat and guacd will be stopped - active HTML5 sessions will drop.${NC}"
    confirm "Start the ${ttl,,}?" || { log "INFO" "Cancelled by user"; exit 0; }
}

# =============================================================================
# U4. EXECUTION
# =============================================================================
upg_stop_services() {
    log "STEP" "--- Stopping services ---"
    run "Stop tomcat" systemctl stop tomcat || true
    run "Stop guacd"  systemctl stop guacd  || true
    sleep 2
}

# PSM CA for guacd -> PSM over TLS: OPENSSLDIR/certs/<subject hash>.N -> CA file
# in CERT_DIR (owned by psmgwuser, as documented). CyberArk docs: CAs with the
# same subject name (a renewed CA) each need their own link with the next
# sequential number - an existing .0 is never overwritten. A bundle file gives
# one link per certificate. <link to replace>: dropped first (certificates menu).
psm_osdir() {
    local d; d="$(openssl version -d 2>/dev/null | sed -E 's/.*"(.*)".*/\1/')"
    echo "${d:-/etc/pki/tls}"
}

psm_ca_install() {   # <ca file> [link to replace]
    local src="$1" old="${2:-}" osdir tmp parts=() c h fp n l tgt
    osdir="$(psm_osdir)"
    mkdir -p "${osdir}/certs" "${CERT_DIR}"; chmod 705 "${osdir}" "${osdir}/certs" 2>/dev/null || true
    tmp="$(mktemp -d)"
    mapfile -t parts < <(cert_split "${src}" "${tmp}")
    if [[ ${#parts[@]} -eq 0 ]]; then
        log "WARN" "PSM CA: ${src} holds no X.509 certificate - not linked"; rm -rf "${tmp}"; return 1
    fi
    if [[ -n "${old}" ]] && [[ -L "${old}" || -e "${old}" ]]; then
        tgt="$(readlink -f "${old}")"
        rm -f "${old}"
        log "OK" "PSM CA link ${old} removed (it pointed at ${tgt})"
        [[ "${tgt}" == "${CERT_DIR%/}"/psm_ca* ]] && mv -f "${tgt}" "${tgt}.replaced-${TIMESTAMP}" 2>/dev/null
    fi
    for c in "${parts[@]}"; do
        h="$(openssl x509 -noout -hash -in "${c}")"; fp="$(cert_fp "${c}")"; n=0
        while [[ -L "${osdir}/certs/${h}.${n}" || -e "${osdir}/certs/${h}.${n}" ]]; do
            if [[ "$(cert_fp "${osdir}/certs/${h}.${n}")" == "${fp}" ]]; then
                log "OK" "PSM CA already linked: ${osdir}/certs/${h}.${n} ($(cert_desc "${c}"))"; continue 2
            fi
            n=$((n+1))
        done
        l="${CERT_DIR%/}/psm_ca_${h}_${n}.pem"
        cp "${c}" "${l}" && ln -sf "${l}" "${osdir}/certs/${h}.${n}"
        openssl x509 -in "${c}" -noout -checkend 0 >/dev/null 2>&1 || log "WARN" "PSM CA $(cert_desc "${c}") has EXPIRED"
        log "OK" "PSM CA linked: ${osdir}/certs/${h}.${n} -> ${l} ($(cert_desc "${c}"))"
        grant_guacd_access "${l}"
    done
    rm -rf "${tmp}"
    return 0
}

# Documented pre-upgrade step: PSM CA certificates must be reachable through
# OPENSSLDIR/certs as a hash symlink (only relevant for TargetCommunicationType=TLS).
upg_psm_ca_trust() {
    log "STEP" "--- PSM CA trust store ($(psm_osdir)/certs) ---"
    if [[ -n "${PSM_CA_FILE}" ]]; then
        [[ "${TARGET_COMM}" == "TLS" ]] \
            || log "INFO" "TargetCommunicationType=${TARGET_COMM} - the PSM CA is linked as asked, guacd uses it with TLS only"
        psm_ca_install "${PSM_CA_FILE}" "${PSM_CA_REPLACE}"
        return 0
    fi
    if [[ "${TARGET_COMM}" != "TLS" ]]; then
        log "INFO" "TargetCommunicationType=${TARGET_COMM} - PSM CA trust store not required"
        return 0
    fi
    local links cands=() more=()
    links="$(find "$(psm_osdir)/certs" -maxdepth 1 -regextype posix-extended -regex '.*/[0-9a-f]{8}\.[0-9]+' 2>/dev/null | wc -l)"
    if [[ "${links}" -gt 0 ]]; then
        log "OK" "PSM CA hash links present (${links}) - nothing to do"
        return 0
    fi
    find_files "${CERT_DIR}" '*.pem' cands
    find_files "${INSTALL_DIR}" '*.pem' more; cands+=("${more[@]}")
    if [[ ${#cands[@]} -gt 0 ]] && confirm "No PSM CA link found. Select the PSM CA .pem now?"; then
        PSM_CA_FILE="$(choose_from_list "Choose the CA that signed the PSM certificate:" "${cands[@]}")"
        psm_ca_install "${PSM_CA_FILE}"
    else
        log "WARN" "PSM CA not linked - RDP-over-TLS to PSM may fail"
    fi
}

# Provision the JDK the operator chose in java_menu. Shared by ALL modes.
provide_java() {
    if [[ "${DO_JAVA}" != "yes" ]]; then
        # Java stays: everything (keytool, cacerts, the unit) is about the JVM
        # Tomcat already runs on - not "the highest JDK of that major", which
        # can be a different directory than the one in tomcat.service.
        if [[ -n "${UPG_JAVA_CUR_HOME}" ]] && java_set_home "${UPG_JAVA_CUR_HOME}"; then
            log "OK" "Java stays: ${JAVA_HOME_DIR} (java $(java_full_version "${JAVA_BIN}"))"
            return
        fi
        JAVA_MAJOR="${UPG_JAVA_CUR_MAJOR:-${JAVA_MAJOR}}"
        if ! resolve_java_paths; then
            [[ "${RUN_MODE}" == "install" ]] \
                && die "No usable Java on this host and none was selected - the installation cannot continue." \
                || log "WARN" "Could not resolve the Java paths"
        fi
        return
    fi
    log "STEP" "--- Providing Java ${JAVA_MAJOR} (source: ${JAVA_SOURCE}) ---"
    # Build-level delta: "latest 8 / latest 17" is the whole point of a
    # same-major update, so name the exact before -> after builds.
    local _pre_build=""
    _pre_build="$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$(java_pkg_base "${JAVA_MAJOR}")-headless" 2>/dev/null || true)"
    [[ "${_pre_build}" == *"not installed"* ]] && _pre_build=""
    case "${JAVA_SOURCE}" in
        existing)
            java_set_home "${JAVA_EXISTING_HOME}" || die "No java binary under ${JAVA_EXISTING_HOME}"
            log "OK" "Using the JDK already on disk: ${JAVA_HOME_DIR}"
            ;;
        tarball)
            java_install_tarball "${JAVA_TARBALL}" || die "Could not unpack ${JAVA_TARBALL}"
            ;;
        local)
            local arr=()
            mapfile -t arr < <(java_local_rpms "${JAVA_LOCAL_DIR}" "${JAVA_MAJOR}")
            [[ ${#arr[@]} -gt 0 ]] || die "No Java ${JAVA_MAJOR} package found in ${JAVA_LOCAL_DIR}"
            log "INFO" "JDK packages: $(printf '%s ' "${arr[@]##*/}")"
            if dnf_local install "${JAVA_LOCAL_DIR}:${INSTALL_DIR}:${DNF_EXTRA_REPO}" "${arr[@]}"; then
                log "OK" "JDK installed from ${JAVA_LOCAL_DIR}"
            else
                printf '%s\n' "${DNF_OUT}" | tail -n 5 | sed "s/^/    ${RED}|${NC} /"
                die "Failed to install the JDK from ${JAVA_LOCAL_DIR}"
            fi
            # The JDK we just installed is identified by its own file list, not
            # by a directory glob: /usr/lib/jvm/java-<major> is an alternatives
            # symlink that still points at the previous JDK at this moment.
            # Every package is asked: the first one in the list may be a part
            # without bin/java (the desktop java-1.8.0-openjdk, -devel, ...).
            local pkgname newhome="" f
            for f in "${arr[@]}"; do
                pkgname="$(rpm -qp --qf '%{NAME}' "${f}" 2>/dev/null)"
                [[ -n "${pkgname}" ]] && newhome="$(java_home_of_pkg "${pkgname}" || true)"
                [[ -n "${newhome}" ]] && break
            done
            if [[ -n "${newhome}" ]] && java_set_home "${newhome}"; then
                log "OK" "JDK from ${pkgname}: ${JAVA_HOME_DIR}"
            else
                resolve_java_paths || die "Java ${JAVA_MAJOR} not found after installation."
            fi
            ;;
        *)
            dnf_try "Install $(java_pkg_base)-headless" "$(java_pkg_base)-headless" \
                || die "Failed to install Java ${JAVA_MAJOR} (no repositories and no local RPM in ${INSTALL_DIR})."
            local rhome=""
            rhome="$(java_home_of_pkg "$(java_pkg_base)-headless" || java_home_of_pkg "$(java_pkg_base)" || true)"
            if [[ -n "${rhome}" ]] && java_set_home "${rhome}"; then
                log "OK" "JDK from $(java_pkg_base): ${JAVA_HOME_DIR}"
            else
                resolve_java_paths || die "Java ${JAVA_MAJOR} not found after installation."
            fi
            ;;
    esac
    if [[ "${JAVA_SOURCE}" == "repo" || "${JAVA_SOURCE}" == "local" ]]; then
        local _post_build=""
        _post_build="$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$(java_pkg_base "${JAVA_MAJOR}")-headless" 2>/dev/null || true)"
        [[ "${_post_build}" == *"not installed"* ]] && _post_build=""
        if [[ -n "${_post_build}" ]]; then
            if [[ -z "${_pre_build}" ]]; then
                log "OK" "Java ${JAVA_MAJOR}: build ${_post_build} installed"
            elif [[ "${_pre_build}" == "${_post_build}" ]]; then
                log "OK" "Java ${JAVA_MAJOR} was already at the latest available build (${_post_build})"
            else
                log "OK" "Java ${JAVA_MAJOR} build updated: ${_pre_build} -> ${_post_build}"
            fi
        fi
    fi
    java_compat_check "${JAVA_MAJOR}"
    java_register_alternatives
    log "OK" "New JDK: ${JAVA_HOME_DIR} (java $(java_full_version "${JAVA_BIN}"))"
    log "INFO" "New cacerts: ${CACERTS}"
    # Same JVM or not is decided by the real path of the java binary taken at
    # inventory: an alternatives link and the versioned directory are the same
    # JVM, and after a same-major update the old directory no longer exists.
    if [[ "$(readlink -f "${JAVA_BIN}")" != "${UPG_JAVA_CUR_REAL:-none}" ]]; then
        UPG_JAVA_CHANGED=true
        log "INFO" "Java changes: ${UPG_JAVA_CUR_REAL:-unknown} -> $(readlink -f "${JAVA_BIN}")"
    else
        log "WARN" "The JVM did not change (${JAVA_HOME_DIR}) - the running Java stays as it was"
    fi
    return 0
}

# Java moved to another JVM. The documented aliases come back through
# trust_apply (saved copies seeded from the old store). Here: certificates that
# only the old store holds - compared by SHA-256, so the same public CAs under
# other alias names (JDK vs p11-kit naming) are not offered. A store shared by
# both JVMs (RHEL /etc/pki/java/cacerts) needs nothing.
upg_migrate_cacerts() {
    ${UPG_JAVA_CHANGED} || return 0
    log "STEP" "--- Trust store after the Java change ---"
    if [[ -n "${UPG_JAVA_CUR_CACERTS_REAL}" && "$(readlink -f "${CACERTS}")" == "${UPG_JAVA_CUR_CACERTS_REAL}" ]]; then
        log "OK" "The new JVM uses the same trust store as the old one (${UPG_JAVA_CUR_CACERTS_REAL}) - nothing to migrate"
        return 0
    fi
    if [[ -z "${UPG_CACERTS_SNAP}" || ! -f "${UPG_CACERTS_SNAP}" ]]; then
        log "WARN" "No copy of the old trust store - only the documented aliases are restored"
        return 0
    fi
    trust_store_open || return 0
    cacerts_password "${TRUST_KT}" "${UPG_CACERTS_SNAP}" CACERTS_PASS "Old JVM trust store" \
        || { log "WARN" "Old trust store unreadable - only the documented aliases are restored"; return 0; }
    local tmp n a fp missing=()
    tmp="$(mktemp -d)"
    export _CAPO="${CACERTS_PASS}" _CACP="${CACERTS_PASS_NEW}"
    store_dump "${TRUST_KT}" "${UPG_CACERTS_SNAP}" _CAPO "${tmp}/old"
    store_dump "${TRUST_KT}" "${CACERTS}" _CACP "${tmp}/new"
    unset _CAPO _CACP
    while IFS=$'\t' read -r n a fp; do
        [[ -n "${fp}" ]] || continue
        [[ "${a}" =~ ^(webapp_guacd_cert|jwt_endpoint_cert|jwt_chain_ca|jwt_intermediate_ca)(_[0-9]+)?$ ]] && continue
        grep -qF -- "${fp}" "${tmp}/new/index" 2>/dev/null || missing+=("${n}"$'\t'"${a}")
    done < "${tmp}/old/index"
    if [[ ${#missing[@]} -eq 0 ]]; then
        log "OK" "Every certificate of the old trust store is in the new one"
    else
        echo "${CYAN}Certificates present only in the OLD trust store:${NC}"
        for a in "${missing[@]}"; do printf '  %s  %s\n' "${a#*$'\t'}" "$(cert_desc "${tmp}/old/${a%%$'\t'*}.pem")"; done
        if confirm "Import these certificates into the new trust store as well?"; then
            for a in "${missing[@]}"; do
                trust_import "${a#*$'\t'}" "${tmp}/old/${a%%$'\t'*}.pem" "Alias ${a#*$'\t'}" || true
            done
        else
            log "INFO" "Extra aliases skipped by user"
        fi
    fi
    rm -rf "${tmp}"
    if [[ "${CACERTS_PASS}" != "${CACERTS_PASS_NEW}" ]]; then
        log "WARN" "The old trust store used a non-default password; the new JDK keeps the JDK default."
        log "WARN" "If your policy requires a changed cacerts password, set it on ${CACERTS} after the upgrade:"
        log "WARN" "  keytool -storepasswd -keystore ${CACERTS}"
    fi
    return 0
}

# JKS starts with 0xFEEDFEED, JCEKS with 0xCECECECE, PKCS12 is DER (0x30 82).
# Declaring the wrong keystoreType makes Tomcat fail to load the certificate.
keystore_type_of() {
    local f="$1" magic=""
    [[ -f "${f}" ]] || { echo "PKCS12"; return; }
    magic="$(od -An -tx1 -N4 "${f}" 2>/dev/null | tr -d ' \n')"
    case "${magic}" in
        feedfeed) echo "JKS" ;;
        cececece) echo "JCEKS" ;;
        *)        echo "PKCS12" ;;
    esac
}

# --- Connector form ----------------------------------------------------------
#  Tomcat 9 takes the SSL settings as <Connector> attributes; Tomcat 10.1 removed
#  them and needs a nested <SSLHostConfig><Certificate/>. Copying a Tomcat 9
#  connector as is into 10.1 fails with "No SSLHostConfig element was found",
#  the protocol handler never starts and nothing listens on the port.

# Major version of the Tomcat tree currently in CATALINA_HOME.
tomcat_major_of_tree() {
    local jb="" num=""
    for jb in "${JAVA_HOME_DIR}/bin/java" "${UPG_JAVA_CUR_HOME}/bin/java" "$(command -v java 2>/dev/null)"; do
        [[ -n "${jb}" && -x "${jb}" ]] || continue
        num="$("${jb}" -cp "${CATALINA_HOME}/lib/catalina.jar" org.apache.catalina.util.ServerInfo 2>/dev/null \
               | sed -nE 's/^Server number:[[:space:]]*(.*)$/\1/p' | head -1)"
        [[ -n "${num}" ]] && break
    done
    [[ -z "${num}" && -n "${TOMCAT_UPG_ARCHIVE:-${TOMCAT_ARCHIVE}}" ]] && \
        num="$(basename "${TOMCAT_UPG_ARCHIVE:-${TOMCAT_ARCHIVE}}" | sed -E 's/^apache-tomcat-([0-9.]*[0-9]).*/\1/')"
    echo "${num%%.*}"
}

# Convert the saved connector to <SSLHostConfig> form for Tomcat 10+.
upg_adapt_connector() {
    local target="$1"
    [[ -n "${UPG_CONNECTOR_FILE}" && -f "${UPG_CONNECTOR_FILE}" ]] || return 0
    [[ "${target}" =~ ^[0-9]+$ ]] || return 0
    local out
    out="$(TARGET_MAJOR="${target}" python3 - "${UPG_CONNECTOR_FILE}" <<'PYEOF' 2>>"${LOG_FILE}"
import html, os, re, sys

path = sys.argv[1]
target = int(os.environ.get("TARGET_MAJOR", "9"))
conn = open(path, encoding="utf-8").read().strip()
has_shc = "<SSLHostConfig" in conn or "certificateKeystoreFile" in conn
# Values are unescaped here and escaped once by esc() on output, so an escaped
# value is never escaped twice (&amp; -> &amp;amp; would change the password).
attrs = {k: html.unescape(v) for k, v in re.findall(r'([A-Za-z_][\w.-]*)\s*=\s*"([^"]*)"', conn)}

# attributes that live on SSLHostConfig/Certificate in the modern form
LEGACY = {"keystoreFile", "keystorePass", "keystoreType", "keystoreProvider",
          "keyAlias", "keyPass", "truststoreFile", "truststorePass",
          "truststoreType", "truststoreProvider", "sslProtocol",
          "sslEnabledProtocols", "sslProtocols", "ciphers", "clientAuth",
          "algorithm", "crlFile", "sessionCacheSize", "sessionTimeout",
          "useServerCipherSuitesOrder", "allowUnsafeLegacyRenegotiation",
          "trustMaxCertLength", "certificateVerificationDepth"}

def esc(v):
    return v.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")

if target >= 10 and not has_shc:
    keep = []
    for k, v in attrs.items():
        if k in LEGACY:
            continue
        keep.append('%s="%s"' % (k, esc(v)))
    protocols = attrs.get("sslEnabledProtocols") or attrs.get("sslProtocols") or ""
    protocols = "+".join(p.strip() for p in re.split(r"[,+]", protocols) if p.strip())
    shc = []
    if protocols:
        shc.append('protocols="%s"' % esc(protocols))
    if attrs.get("ciphers"):
        shc.append('ciphers="%s"' % esc(attrs["ciphers"]))
    if attrs.get("useServerCipherSuitesOrder"):
        shc.append('honorCipherOrder="%s"' % esc(attrs["useServerCipherSuitesOrder"]))
    ca = attrs.get("clientAuth", "").lower()
    if ca in ("true", "required"):
        shc.append('certificateVerification="required"')
    elif ca in ("want", "optional"):
        shc.append('certificateVerification="optional"')
    cert = ['certificateKeystoreFile="%s"' % esc(attrs.get("keystoreFile", ""))]
    if attrs.get("keystorePass"):
        cert.append('certificateKeystorePassword="%s"' % esc(attrs["keystorePass"]))
    if attrs.get("keystoreType"):
        cert.append('certificateKeystoreType="%s"' % esc(attrs["keystoreType"]))
    if attrs.get("keyAlias"):
        cert.append('certificateKeyAlias="%s"' % esc(attrs["keyAlias"]))
    if attrs.get("keyPass"):
        cert.append('certificateKeyPassword="%s"' % esc(attrs["keyPass"]))
    body = "<Connector " + "\n               ".join(keep) + ">\n"
    body += "        <SSLHostConfig" + (" " + " ".join(shc) if shc else "") + ">\n"
    body += "            <Certificate " + "\n                         ".join(cert) + " />\n"
    body += "        </SSLHostConfig>\n"
    body += "    </Connector>"
    open(path, "w", encoding="utf-8").write(body)
    print("converted-to-sslhostconfig")

else:
    print("no-conversion-needed")
PYEOF
)"
    case "${out}" in
        converted-to-sslhostconfig)
            log "OK" "Connector converted to the Tomcat ${target} form (<SSLHostConfig><Certificate>)" ;;
        no-conversion-needed)
            log "INFO" "Connector already matches the Tomcat ${target} form" ;;
        *)
            log "WARN" "Could not adapt the connector to Tomcat ${target} - check server.xml manually" ;;
    esac
    { echo "=== connector for Tomcat ${target} ==="; cat "${UPG_CONNECTOR_FILE}"; echo "==="; } >> "${LOG_FILE}"
    return 0
}

# Write the saved <Connector> block into a server.xml: comments are masked so
# the commented-out examples survive, every ACTIVE connector is removed, ours
# goes in before </Service>. Shared by the Tomcat replacement and by the
# repair mode's stand-alone connector rebuild.
serverxml_set_connector() {
    local sx="$1" cf="$2"
    [[ -f "${sx}" && -f "${cf}" ]] || return 1
    python3 - "${sx}" "${cf}" <<'PYEOF' >>"${LOG_FILE}" 2>&1
import re, sys
sx, cf = sys.argv[1], sys.argv[2]
s = open(sx, encoding="utf-8").read()
conn = open(cf, encoding="utf-8").read().strip()
comments = []
def mask(m):
    comments.append(m.group(0)); return "\x00%d\x00" % (len(comments) - 1)
s = re.sub(r"<!--.*?-->", mask, s, flags=re.S)
s = re.sub(r"<Connector\b[^>]*?/>", "", s, flags=re.S)
s = re.sub(r"<Connector\b.*?</Connector>", "", s, flags=re.S)
s = s.replace("</Service>", "    " + conn + "\n</Service>", 1)
s = re.sub(r"\x00(\d+)\x00", lambda m: comments[int(m.group(1))], s)
open(sx, "w", encoding="utf-8").write(s)
print("connector written")
PYEOF
}

# Static check: an SSLEnabled connector must match the Tomcat major in use.
verify_connector_form() {
    local sx="${CATALINA_HOME}/conf/server.xml" maj
    [[ -f "${sx}" ]] || return 0
    maj="$(tomcat_major_of_tree)"
    [[ "${maj}" =~ ^[0-9]+$ ]] || return 0
    if [[ "${maj}" -ge 10 ]] && grep -q 'keystoreFile=' "${sx}" && ! grep -q 'SSLHostConfig' "${sx}"; then
        log "ERROR" "server.xml uses the Tomcat 9 SSL attributes but this is Tomcat ${maj}"
        log "ERROR" "Tomcat will fail with: No SSLHostConfig element was found ... and nothing will listen"
        return 1
    fi
    if [[ "${maj}" -lt 10 ]] && grep -q 'SSLHostConfig' "${sx}" && ! grep -q 'keystoreFile=' "${sx}"; then
        log "INFO" "server.xml uses SSLHostConfig on Tomcat ${maj} - supported, no action needed"
    fi
    return 0
}

# Build a standard SSL connector when the live server.xml has none to reuse.
# Optional $1 = target Tomcat major (defaults to what the webapp requires);
# the repair mode passes the major of the EXISTING tree here.
# XML attribute value: a keystore password with & < > " ' would otherwise
# break server.xml (Tomcat does not start) or silently change the password.
xml_esc() {
    local v="$1"
    v="${v//&/&amp;}"; v="${v//</&lt;}"; v="${v//>/&gt;}"; v="${v//\"/&quot;}"; v="${v//\'/&apos;}"
    printf '%s' "${v}"
}

upg_build_connector() {
    local pass="${UPG_KEYSTORE_PASS}" kstype epass eks
    [[ -z "${pass}" ]] && pass="${KEYSTORE_PASS}"
    if [[ -z "${pass}" ]]; then
        printf '%b' "${YELLOW}Keystore password for the new connector: ${NC}"
        read -rs pass </dev/tty; echo ""
        UPG_KEYSTORE_PASS="${pass}"
    fi
    kstype="$(keystore_type_of "${KEYSTORE}")"
    epass="$(xml_esc "${pass}")"; eks="$(xml_esc "${KEYSTORE}")"
    UPG_CONNECTOR_FILE="/var/tmp/psmgw_connector_${TIMESTAMP}.xml"
    local want="${1:-${REQ_TOMCAT_MAJOR:-9}}"
    (umask 077; : > "${UPG_CONNECTOR_FILE}")
    if [[ "${want}" -ge 10 ]]; then
        cat > "${UPG_CONNECTOR_FILE}" <<EOF
<Connector port="${CONNECTOR_PORT}"
               protocol="org.apache.coyote.http11.Http11NioProtocol"
               maxThreads="150" SSLEnabled="true"
               scheme="https" secure="true"
               server="Apache">
        <SSLHostConfig>
            <Certificate certificateKeystoreFile="${eks}"
                         certificateKeystorePassword="${epass}"
                         certificateKeystoreType="${kstype}" />
        </SSLHostConfig>
    </Connector>
EOF
    else
        cat > "${UPG_CONNECTOR_FILE}" <<EOF
<Connector port="${CONNECTOR_PORT}"
               protocol="org.apache.coyote.http11.Http11NioProtocol"
               maxThreads="150" SSLEnabled="true"
               scheme="https" secure="true" clientAuth="false" sslProtocol="TLS"
               server="Apache"
               keystoreFile="${eks}" keystoreType="${kstype}"
               keystorePass="${epass}" />
EOF
    fi
    chmod 600 "${UPG_CONNECTOR_FILE}" 2>/dev/null || true
    log "OK" "Standard SSL connector generated for port ${CONNECTOR_PORT} (keystore ${KEYSTORE}, type ${kstype})"
}

upg_tomcat_upgrade() {
    [[ "${DO_TOMCAT}" == "yes" ]] || return 0
    log "STEP" "--- Upgrading Tomcat ---"
    [[ -f "${TOMCAT_UPG_ARCHIVE}" ]] || { log "ERROR" "Archive not found: ${TOMCAT_UPG_ARCHIVE}"; return 1; }
    ${UPG_CONNECTOR_REBUILD} && upg_build_connector

    if [[ -d "${CATALINA_HOME}" ]] && ! ${UPG_TOMCAT_REPAIR}; then
        UPG_OLD_CATALINA="${CATALINA_HOME}_${UPG_TOMCAT_NUM:-old}_${TIMESTAMP}"
        run "Rename the old Tomcat home to ${UPG_OLD_CATALINA}" mv "${CATALINA_HOME}" "${UPG_OLD_CATALINA}" \
            || die "Failed to rename ${CATALINA_HOME}"
    elif [[ -d "${CATALINA_HOME}" ]]; then
        UPG_OLD_CATALINA="${CATALINA_HOME}_broken_${TIMESTAMP}"
        run "Move the broken Tomcat directory aside" mv "${CATALINA_HOME}" "${UPG_OLD_CATALINA}" || true
        log "WARN" "Repair mode: Tomcat is deployed from scratch, the previous directory is kept at ${UPG_OLD_CATALINA}"
    else
        UPG_OLD_CATALINA=""
        log "WARN" "Repair mode: ${CATALINA_HOME} did not exist - deploying Tomcat from scratch"
    fi

    run "Create ${CATALINA_HOME}" mkdir -p "${CATALINA_HOME}"
    run "Extract the new Tomcat" tar xf "${TOMCAT_UPG_ARCHIVE}" -C "${CATALINA_HOME}" --strip-components=1 \
        || die "Failed to extract ${TOMCAT_UPG_ARCHIVE}"
    run "chmod 755 ${CATALINA_HOME}" chmod 755 "${CATALINA_HOME}"
    run "chown ${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" chown -R "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${CATALINA_HOME}"
    run "chmod +x bin/*.sh" chmod +x "${CATALINA_HOME}"/bin/*.sh
    selinux_tomcat_bin

    # --- bring back everything that used to live under the Tomcat home ------
    # cp -p keeps the original owner and mode. The keystore must stay readable
    # by Tomcat, the guacd certificate/key by psmgwuser - they are NOT the same
    # user, so they are handled separately.
    local item rel src restored_certs=()
    for item in "${UPG_KEYSTORE}" "${UPG_GUAC_CERT}" "${UPG_GUAC_KEY}"; do
        [[ -n "${item}" && -n "${UPG_OLD_CATALINA}" ]] || continue
        case "${item}" in
            "${CATALINA_HOME}"/*)
                rel="${item#"${CATALINA_HOME}"/}"
                src="${UPG_OLD_CATALINA}/${rel}"
                if [[ -f "${src}" ]]; then
                    mkdir -p "$(dirname "${item}")"
                    run "Restore ${rel} from the old Tomcat home" cp -p "${src}" "${item}"
                    if [[ "${item}" == "${UPG_KEYSTORE}" ]]; then
                        chown "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${item}" 2>/dev/null || true
                        chmod 600 "${item}" 2>/dev/null || true
                    else
                        restored_certs+=("${item}")
                    fi
                else
                    log "WARN" "Expected file not found in the old home: ${src}"
                fi
                ;;
        esac
    done
    [[ ${#restored_certs[@]} -gt 0 ]] && grant_guacd_access "${restored_certs[@]}"

    # --- the connector must match the SSL configuration form of this major ---
    local new_major
    new_major="$(tomcat_major_of_tree)"
    log "INFO" "New Tomcat major: ${new_major:-unknown}"
    [[ -n "${new_major}" ]] && upg_adapt_connector "${new_major}"

    # --- reinstate the existing connector ------------------------------------
    if [[ -n "${UPG_CONNECTOR_FILE}" && -f "${UPG_CONNECTOR_FILE}" ]]; then
        if serverxml_set_connector "${CATALINA_HOME}/conf/server.xml" "${UPG_CONNECTOR_FILE}"; then
            log "OK" "Existing <Connector> copied into the new server.xml (all others removed)"
        else
            log "ERROR" "Failed to write the connector into the new server.xml"
        fi
    else
        log "WARN" "No saved connector - Tomcat will start without an SSL connector until you add one"
    fi
    run "chmod 600 server.xml" chmod 600 "${CATALINA_HOME}/conf/server.xml"
    run "chown server.xml" chown "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${CATALINA_HOME}/conf/server.xml"

    # --- webapp ---------------------------------------------------------------
    if [[ -f "${UPG_OLD_CATALINA}/webapps/guac.war" ]]; then
        run "Move guac.war to the new Tomcat" mv "${UPG_OLD_CATALINA}/webapps/guac.war" "${CATALINA_HOME}/webapps/"
        chown "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${CATALINA_HOME}/webapps/guac.war" 2>/dev/null || true
    fi

    # --- documented post-upgrade guacd requirement ---------------------------
    if [[ -f "${GUACD_CONF}" ]] && grep -qE '^[[:space:]]*#?[[:space:]]*bind_host' "${GUACD_CONF}"; then
        sed -i -E 's|^[[:space:]]*#?[[:space:]]*bind_host[[:space:]]*=.*|bind_host = 127.0.0.1|' "${GUACD_CONF}"
        log "OK" "guacd.conf: bind_host set to 127.0.0.1"
    fi

    [[ -n "${UPG_OLD_CATALINA}" ]] \
        && log "OK" "Tomcat replaced. Old home kept at ${UPG_OLD_CATALINA} (rollback point)" \
        || log "OK" "Tomcat deployed from scratch into ${CATALINA_HOME}"
}

# JAVA_HOME in the unit = the JVM whose trust store this run prepared. It is
# written only when Java changed, when the value in the unit cannot start
# Tomcat (no executable bin/java) or when there is none; a working value that
# already names this JVM (e.g. the documented /usr/lib/jvm/jre) is kept. A new
# value is the same-major alternatives link when it points at this JVM, so a
# later "dnf update" of the JDK does not leave a removed directory in the unit.
upg_update_service_unit() {
    local unit="/etc/systemd/system/tomcat.service" cur="" target=""
    if [[ -z "${JAVA_HOME_DIR}" || ! -x "${JAVA_HOME_DIR}/bin/java" ]]; then
        log "ERROR" "No usable JAVA_HOME (${JAVA_HOME_DIR:-unset}) - tomcat.service left untouched"
        return 0
    fi
    target="$(java_stable_home "${JAVA_HOME_DIR}" "${JAVA_MAJOR}")"
    [[ -x "${target}/bin/java" ]] || target="${JAVA_HOME_DIR}"
    if [[ ! -f "${unit}" ]]; then
        log "WARN" "${unit} not found - recreating it"
        cat > "${unit}" <<EOF
[Unit]
Description=Apache Tomcat Web Application Container
After=syslog.target network.target

[Service]
Type=forking
Environment=JAVA_HOME=${target}
Environment=CATALINA_PID=${CATALINA_HOME}/temp/tomcat.pid
Environment=CATALINA_HOME=${CATALINA_HOME}
Environment=CATALINA_BASE=${CATALINA_HOME}
Environment='CATALINA_OPTS=-Xms128M -Xmx765M -server -XX:+UseParallelGC'
Environment='JAVA_OPTS=-Djava.awt.headless=true -Djava.security.egd=file:/dev/./urandom'

ExecStart=${CATALINA_HOME}/bin/startup.sh
ExecStop=/bin/kill -15 \$MAINPID

User=${UPG_TOMCAT_USER}
Group=${UPG_TOMCAT_GROUP}

[Install]
WantedBy=multi-user.target
EOF
        chown root:root "${unit}"
        log "OK" "tomcat.service created: JAVA_HOME=${target}"
    else
        cur="$(sed -nE 's|^Environment=JAVA_HOME=(.*)$|\1|p' "${unit}" | head -1)"
        if [[ "${DO_JAVA}" != "yes" && -n "${cur}" && -x "${cur}/bin/java" \
              && "$(readlink -f "${cur}/bin/java")" == "$(readlink -f "${JAVA_BIN}")" ]]; then
            log "OK" "tomcat.service: JAVA_HOME=${cur} kept (it is the JVM in use)"
        else
            cp -p "${unit}" "${UPG_WORK_DIR:-/var/tmp}/tomcat.service.pre" 2>/dev/null || true
            if grep -q '^Environment=JAVA_HOME=' "${unit}"; then
                sed -i -E "s|^Environment=JAVA_HOME=.*|Environment=JAVA_HOME=${target}|" "${unit}"
            else
                sed -i "/^\[Service\]/a Environment=JAVA_HOME=${target}" "${unit}"
            fi
            log "OK" "tomcat.service: JAVA_HOME=${target}${cur:+ (was ${cur})}"
        fi
    fi
    run "systemctl daemon-reload" systemctl daemon-reload
    if [[ "${PROD_ENABLE_BOOT}" == "yes" ]]; then
        run "Enable tomcat at boot" systemctl enable tomcat || true
        run "Enable guacd at boot" systemctl enable guacd || true
    else
        log "INFO" "Boot enablement left untouched by choice"
    fi
    return 0
}

upg_clean_webapp() {
    log "STEP" "--- Clearing the previously exploded webapp ---"
    # Tomcat does not always redeploy a war over an existing exploded directory
    # with a newer timestamp, which is how a stale webapp survives an upgrade.
    # It is removed only when something brings it back: guac.war beside it, or
    # the package this run installs. Without either it is the only copy.
    local returns=false
    [[ -f "${CATALINA_HOME}/webapps/guac.war" ]] && returns=true
    [[ "${RUN_MODE}" == "upgrade" ]] && returns=true
    [[ "${R_OPT_RPM:-no}" == "yes" && -f "${RPM_FILE:-}" ]] && returns=true
    if [[ -d "${CATALINA_HOME}/webapps/guac" ]]; then
        if ! ${returns}; then
            log "WARN" "guac.war is not in ${CATALINA_HOME}/webapps and the package is not reinstalled in this run - the exploded webapp is the only copy and is kept"
            return 0
        fi
        run "Remove ${CATALINA_HOME}/webapps/guac" rm -rf "${CATALINA_HOME}/webapps/guac"
    else
        log "INFO" "No exploded guac directory"
    fi
    rm -rf "${CATALINA_HOME}/work/Catalina/localhost/guac" 2>/dev/null || true
}

upg_psmgwparms() { write_psmgwparms "${UPG_TOMCAT_USER}" "${UPG_TOMCAT_GROUP}" "${UPG_PSMGW_ENDPOINT}"; }

# Build /var/tmp/psmgwparms, the file the RPM scriptlet reads. Shared by both
# modes: copies the shipped template when there is one, accepts the EULA under
# whatever name this package version uses, and sets the deployment parameters.
write_psmgwparms() {
    local svc_user="$1" svc_group="$2" endpoint="$3" hard
    hard="$( [[ "${HARD_OPT_RPM}" == yes ]] && echo Yes || echo No )"
    log "STEP" "--- psmgwparms (read by the RPM scriptlet) ---"
    if [[ -n "${PSMGWPARMS_SAMPLE}" && -f "${PSMGWPARMS_SAMPLE}" ]]; then
        run "Copy psmgwparms template" cp "${PSMGWPARMS_SAMPLE}" "${PSMGW_PARMS}"
    else
        log "INFO" "No template - generating a minimal psmgwparms"
        printf 'AcceptCyberArkEULA=Yes\nAcceptIdiraEULA=Yes\nHardening=%s\n' "${hard}" > "${PSMGW_PARMS}"
    fi
    psmgwparms_accept_eula "${PSMGW_PARMS}" || log "WARN" "Check the EULA parameter in ${PSMGW_PARMS} manually"
    conf_set "${PSMGW_PARMS}" "Hardening" "${hard}"
    conf_set "${PSMGW_PARMS}" "WebAppsDir" "${CATALINA_HOME}/webapps"
    conf_set "${PSMGW_PARMS}" "WebApplicationServerUser" "${svc_user}"
    conf_set "${PSMGW_PARMS}" "WebApplicationServerGroup" "${svc_group}"
    [[ -n "${endpoint}" ]] && conf_set "${PSMGW_PARMS}" "EndPointAddress" "${endpoint}"
    chmod 600 "${PSMGW_PARMS}" 2>/dev/null || true
    log "OK" "psmgwparms ready (Hardening=${hard})"
    { echo "=== psmgwparms ==="; cat "${PSMGW_PARMS}"; echo "=================="; } >> "${LOG_FILE}"
    return 0
}

# After the RPM: re-apply the webapp/guacd settings if the package replaced them.
upg_restore_configs() {
    log "STEP" "--- Post-RPM configuration check ---"

    if [[ -f "${WEBAPP_CONF}.rpmnew" ]]; then
        log "INFO" "${WEBAPP_CONF}.rpmnew exists - your psmgw.conf was preserved, the new template is next to it"
        log "INFO" "Review new parameters later: diff ${WEBAPP_CONF} ${WEBAPP_CONF}.rpmnew"
    fi
    if [[ -f "${WEBAPP_CONF}.rpmsave" ]]; then
        log "WARN" "${WEBAPP_CONF}.rpmsave exists - the RPM replaced psmgw.conf; re-applying your values"
    fi

    if [[ -f "${WEBAPP_CONF}" ]]; then
        # Only write a parameter that was explicitly set before the upgrade or
        # that the operator changed on purpose. A parameter left commented out
        # keeps its documented default and stays commented out.
        if ${UPG_PSMGW_TARGET_SET} || [[ "${DO_PSMGWCONF_EDIT}" == "yes" ]]; then
            [[ -n "${TARGET_COMM}" ]] && conf_set "${WEBAPP_CONF}" "TargetCommunicationType" "${TARGET_COMM}"
        fi
        if ${UPG_PSMGW_INTERNAL_SET} || [[ "${DO_PSMGWCONF_EDIT}" == "yes" ]]; then
            [[ -n "${INTERNAL_COMM}" ]] && conf_set "${WEBAPP_CONF}" "InternalCommunicationType" "${INTERNAL_COMM}"
        fi
        [[ -n "${UPG_PSMGW_ENDPOINT}" ]] && conf_set "${WEBAPP_CONF}" "EndPointAddress" "${UPG_PSMGW_ENDPOINT}"
        log "OK" "psmgw.conf: Target=${TARGET_COMM}, Internal=${INTERNAL_COMM}, EndPointAddress=${UPG_PSMGW_ENDPOINT:-<unset>}"
        { echo "=== psmgw.conf (after upgrade) ==="; cat "${WEBAPP_CONF}"; echo "================================="; } >> "${LOG_FILE}"
    else
        log "WARN" "${WEBAPP_CONF} not found after the RPM installation"
    fi

    if [[ "${INTERNAL_COMM}" == "TLS" && -f "${GUACD_CONF}" ]]; then
        local c="${UPG_GUAC_CERT}" k="${UPG_GUAC_KEY}"
        # During an upgrade we only re-apply paths that were already in use.
        # Inventing a path the RPM never had would stop guacd from starting.
        # A replacement certificate is written to the paths guacd already uses
        # (upg_replace_certificate, right after this step); the script's default
        # paths come into play only when guacd.conf names none.
        if [[ "${DO_CERT_REPLACE}" == "yes" ]]; then
            c="${UPG_GUAC_CERT:-${GW_CERT_PEM}}"; k="${UPG_GUAC_KEY:-${GW_KEY_PEM}}"
        fi
        if [[ -z "${c}" || -z "${k}" ]]; then
            log "ERROR" "InternalCommunicationType=TLS but guacd.conf has no [ssl] certificate/key configured."
            log "ERROR" "Set server_certificate and server_key in ${GUACD_CONF} manually, or re-run the upgrade"
            log "ERROR" "with certificate replacement enabled. guacd.conf left untouched."
            grant_guacd_access "${UPG_GUAC_CERT}" "${UPG_GUAC_KEY}"
            return 0
        fi
        sed -i -E 's|^[[:space:]]*#[[:space:]]*\[ssl\][[:space:]]*$|[ssl]|' "${GUACD_CONF}"
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*server_certificate[[:space:]]*=.*|server_certificate = ${c}|" "${GUACD_CONF}"
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*server_key[[:space:]]*=.*|server_key = ${k}|" "${GUACD_CONF}"
        grep -qE '^\[ssl\]' "${GUACD_CONF}" || printf '\n[ssl]\nserver_certificate = %s\nserver_key = %s\n' "${c}" "${k}" >> "${GUACD_CONF}"
        log "OK" "guacd.conf: [ssl] -> ${c} / ${k}"
        if [[ ! -f "${c}" || ! -f "${k}" ]]; then
            if [[ "${DO_CERT_REPLACE}" == "yes" ]]; then
                log "INFO" "guacd.conf: the certificate and key are written by the certificate replacement that follows"
            else
                log "ERROR" "The certificate or key referenced by guacd.conf does not exist - guacd will not start"
            fi
        fi
        { echo "=== guacd.conf (after upgrade) ==="; cat "${GUACD_CONF}"; echo "================================="; } >> "${LOG_FILE}"
    fi

    grant_guacd_access "${UPG_GUAC_CERT}" "${UPG_GUAC_KEY}"
    return 0
}

# Optional, explicit-order-only certificate rotation.
upg_replace_certificate() {
    [[ "${DO_CERT_REPLACE}" == "yes" ]] || return 0
    log "STEP" "--- Replacing the gateway certificate (explicit request) ---"
    [[ -n "${CERT_SOURCE}" ]] || { log "ERROR" "No certificate source collected - skipping replacement"; return 1; }

    KEYSTORE="${UPG_KEYSTORE:-${CATALINA_HOME}/keystore}"
    [[ -n "${UPG_GUAC_CERT}" ]] && GW_CERT_PEM="${UPG_GUAC_CERT}"
    [[ -n "${UPG_GUAC_KEY}"  ]] && GW_KEY_PEM="${UPG_GUAC_KEY}"
    CERT_DIR="$(dirname "${GW_CERT_PEM}")"
    prepare_certificates

    # The connector keeps every other attribute; only the keystore data changes.
    local rc=0
    KS="${KEYSTORE}" _KSP_XML="${KEYSTORE_PASS}" python3 - "${CATALINA_HOME}/conf/server.xml" <<'PYEOF' >>"${LOG_FILE}" 2>&1 || rc=$?
import os, re, sys
from xml.sax.saxutils import quoteattr
path = sys.argv[1]
# quoteattr()[1:-1]: the values go between the existing double quotes, escaped
ks = quoteattr(os.environ["KS"], {'"': "&quot;"})[1:-1]
kp = quoteattr(os.environ["_KSP_XML"], {'"': "&quot;"})[1:-1]
s = open(path, encoding="utf-8").read()

def put(c, name, value, legacy):
    """Set name="value" (a function as replacement: a backslash in the
    password must not be read as a regex escape). Missing legacy attributes
    are added to the <Connector> element itself."""
    rx = (r'\b' if legacy else '') + name + r'\s*=\s*"[^"]*"'
    if re.search(rx, c):
        return re.sub(rx, lambda m: '%s="%s"' % (name, value), c)
    if legacy:
        return c.replace("<Connector", '<Connector %s="%s"' % (name, value), 1)
    return c

def point_at_new_keystore(c):
    """Handle both the legacy connector attributes and the
    <SSLHostConfig><Certificate certificateKeystoreFile=...> form."""
    if 'SSLEnabled="true"' not in c and "SSLEnabled='true'" not in c:
        return c
    if "certificateKeystoreFile" in c:
        c = put(c, "certificateKeystoreFile", ks, False)
        c = put(c, "certificateKeystorePassword", kp, False)
        return put(c, "certificateKeystoreType", "PKCS12", False)
    c = put(c, "keystoreFile", ks, True)
    c = put(c, "keystorePass", kp, True)
    return put(c, "keystoreType", "PKCS12", True)

masked = []
def mask(m):
    masked.append(m.group(0)); return "\x00%d\x00" % (len(masked) - 1)
s = re.sub(r"<!--.*?-->", mask, s, flags=re.S)
s = re.sub(r"<Connector\b[^>]*?/>", lambda m: point_at_new_keystore(m.group(0)), s, flags=re.S)
s = re.sub(r"<Connector\b.*?</Connector>", lambda m: point_at_new_keystore(m.group(0)), s, flags=re.S)
s = re.sub(r"\x00(\d+)\x00", lambda m: masked[int(m.group(1))], s)
open(path, "w", encoding="utf-8").write(s)
print("connector keystore updated")
PYEOF
    if [[ ${rc} -ne 0 ]]; then
        log "ERROR" "server.xml was NOT updated for the new keystore - set its path and password in the connector by hand"
    else
        UPG_KEYSTORE_PASS="${KEYSTORE_PASS}"
    fi
    chmod 600 "${CATALINA_HOME}/conf/server.xml" 2>/dev/null || true
    chown "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${CATALINA_HOME}/conf/server.xml" 2>/dev/null || true
    chown "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${KEYSTORE}" 2>/dev/null || true
    chmod 600 "${KEYSTORE}" 2>/dev/null || true
    grant_guacd_access "${GW_CERT_PEM}" "${GW_KEY_PEM}"
    # webapp_guacd_cert is re-imported from guacd.conf by trust_apply right
    # before the services start (after guacd.conf has its final paths).
    log "OK" "Certificate replaced"
}

# dnf install performs the in-place upgrade; for an identical version only
# dnf reinstall actually redeploys guac.war and the daemon files.
upg_install_rpm() {
    local act="install"
    ${UPG_SAME_VERSION} && act="reinstall"
    rpm_transaction "${act}"
}

# Install or upgrade the component RPM. Shared by both modes: verifies the
# signature, retries once when the scriptlet rejects the EULA parameter, and
# offers to bring the service back up when the transaction fails.
rpm_transaction() {
    local action="$1" out="" rc=0
    # "dnf install" of a package identical to the installed one is a no-op:
    # nothing is redeployed and the run reports success while fixing nothing.
    # That is exactly the fresh-install-over-existing and the repair case, so
    # an identical NEVRA silently becomes a reinstall.
    if [[ "${action}" == "install" ]] && rpm -q CARKpsmgw >/dev/null 2>&1; then
        local _inst _file
        _inst="$(rpm -q --qf '%{VERSION}-%{RELEASE}' CARKpsmgw 2>/dev/null)"
        _file="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "${RPM_FILE}" 2>/dev/null)"
        if [[ -n "${_inst}" && "${_inst}" == "${_file}" ]]; then
            action="reinstall"
            log "INFO" "CARKpsmgw ${_inst} is already installed - dnf reinstall will redeploy the component files"
        fi
    fi
    log "STEP" "--- Installing the HTML5GW RPM (${action}) ---"
    if ${HAS_GPG_KEY}; then
        run "Import the CyberArk GPG key" rpm --import "${GPG_KEY_FILE}" || true
        if rpm -K -v "${RPM_FILE}" >> "${LOG_FILE}" 2>&1; then
            log "OK" "RPM signature verified"
        else
            log "WARN" "RPM signature not verified"
            confirm "Install an unverified RPM?" || die "Cancelled."
        fi
    fi
    # A dependency that only exists as a file next to the RPM (air-gapped
    # hosts) is found by what dnf reports missing and handed over on retry.
    log "INFO" "Running: dnf ${action} ${RPM_FILE##*/}"
    dnf_local "${action}" "${INSTALL_DIR}:${DNF_EXTRA_REPO}" "${RPM_FILE}"; rc=$?; out="${DNF_OUT}"

    # The scriptlet rejects the transaction when the EULA parameter it expects
    # is not accepted. The parameter name differs between package versions, so
    # correct the file under the name the RPM actually asked for and retry once.
    if [[ ${rc} -ne 0 ]] && grep -qiE 'EULA|license agreement' <<<"${out}"; then
        local asked
        asked="$(grep -oE 'Accept[A-Za-z]*EULA' <<<"${out}" | sort -u | head -1)"
        log "WARN" "The RPM refused the transaction: the EULA parameter is not accepted"
        [[ -n "${asked}" ]] && log "WARN" "This package expects: ${asked}"
        if [[ -n "${asked}" ]]; then
            conf_set "${PSMGW_PARMS}" "${asked}" "Yes"
            log "OK" "${asked}=Yes written to ${PSMGW_PARMS}"
        fi
        psmgwparms_accept_eula "${PSMGW_PARMS}" || true
        log "INFO" "Retrying the RPM transaction once"
        dnf_local "${action}" "${INSTALL_DIR}:${DNF_EXTRA_REPO}" "${RPM_FILE}"; rc=$?; out="${DNF_OUT}"
    fi

    if [[ ${rc} -ne 0 ]]; then
        log "ERROR" "dnf ${action} failed (exit ${rc})"
        printf '%s\n' "${out}" | grep -iE 'error|scriptlet|conflict|nothing provides|failed' | tail -n 12
        [[ "${RUN_MODE}" == "upgrade" ]] && upg_rpm_failure_recovery
        die "RPM step failed. Log: ${LOG_FILE}"
    fi
    log "OK" "dnf ${action} - done"
    # Documented step after the RPM: the system java is the gateway's JVM
    # (the package may have pulled another JDK in as a dependency).
    if [[ -n "${JAVA_BIN}" && -x "${JAVA_BIN}" ]] \
       && grep -q "^$(readlink -f "${JAVA_BIN}") " < <(update-alternatives --display java 2>/dev/null); then
        run "update-alternatives --set java" update-alternatives --set java "$(readlink -f "${JAVA_BIN}")" || true
    fi
    # Remember the dnf transaction so the RPM step itself can be rolled back.
    UPG_DNF_TXN="$(dnf history list 2>/dev/null | awk '/^ *[0-9]+/ {print $1; exit}' || true)"
    [[ -n "${UPG_DNF_TXN}" ]] && log "INFO" "dnf transaction id: ${UPG_DNF_TXN} (rollback: dnf history undo ${UPG_DNF_TXN})"
    log "OK" "RPM step finished: CARKpsmgw $(rpm -q --qf '%{VERSION}' CARKpsmgw 2>/dev/null || echo '?')"
}

# The RPM transaction aborts atomically, so the package that was installed
# before the attempt is still the one on disk. Offer to bring the gateway back
# up on that version instead of leaving it down.
upg_rpm_failure_recovery() {
    local cur c
    cur="$(rpm -q --qf '%{VERSION}-%{RELEASE}' CARKpsmgw 2>/dev/null || echo 'not installed')"
    echo ""
    echo "${YELLOW}${BOLD}  The package on this server is still: CARKpsmgw ${cur}${NC}"
    echo "${YELLOW}  An RPM transaction is atomic - a failed scriptlet means no files were replaced.${NC}"
    [[ -n "${UPG_OLD_CATALINA}" ]] && echo "${YELLOW}  The previous Tomcat tree is at ${UPG_OLD_CATALINA}${NC}"
    echo "${YELLOW}  Pre-upgrade configuration copies: ${UPG_WORK_DIR}${NC}"
    echo ""
    c="$(pf_choose "The services are stopped right now. What do you want to do?" \
         "Start guacd and Tomcat on the version that is installed (restore the service)" \
         "Leave everything stopped so I can investigate")"
    if [[ "${c}" == "1" ]]; then
        log "STEP" "--- Restoring the service on CARKpsmgw ${cur} ---"
        systemctl start guacd >> "${LOG_FILE}" 2>&1 || true
        sleep 2
        systemctl start tomcat >> "${LOG_FILE}" 2>&1 || true
        sleep 5
        systemctl is-active --quiet guacd  && log "OK" "guacd is active"  || log "ERROR" "guacd did not start"
        systemctl is-active --quiet tomcat && log "OK" "tomcat is active" || log "ERROR" "tomcat did not start"
        local code
        code="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 10 --max-time 20 \
                "https://127.0.0.1:${CONNECTOR_PORT}/guac/rest/healthcheck" 2>/dev/null || true)"
        [[ "${code}" == "200" ]] && log "OK" "Health check answers 200 - the gateway is serving again" \
                                 || log "WARN" "Health check returned ${code:-000} - check catalina.out"
    else
        log "WARN" "Services left stopped. Start them with: systemctl start guacd && systemctl start tomcat"
    fi
    return 0
}

# The menu offers to verify the 443 -> connector forward; implement it.
upg_check_firewall() {
    [[ "${PROD_FIREWALL}" == "yes" ]] || { log "INFO" "Firewall check skipped by choice"; return 0; }
    command -v firewall-cmd >/dev/null 2>&1 || { log "INFO" "firewalld is not installed - skipping the port-forward check"; return 0; }
    if ! systemctl is-active --quiet firewalld; then
        log "INFO" "firewalld is not running - the port forward is handled elsewhere"
        return 0
    fi
    local fwd
    fwd="$(firewall-cmd --list-forward-ports 2>/dev/null || true)"
    if grep -q "port=${PUBLIC_PORT}:proto=tcp:toport=${CONNECTOR_PORT}" <<<"${fwd}"; then
        log "OK" "firewalld forward ${PUBLIC_PORT} -> ${CONNECTOR_PORT} is in place"
        return 0
    fi
    log "WARN" "No firewalld forward ${PUBLIC_PORT} -> ${CONNECTOR_PORT} (PVWA expects the gateway on ${PUBLIC_PORT})"
    if confirm "Create the forward now?"; then
        run "Forward ${PUBLIC_PORT}->${CONNECTOR_PORT}" \
            firewall-cmd --permanent --add-forward-port=port="${PUBLIC_PORT}":proto=tcp:toport="${CONNECTOR_PORT}" || true
        run "Open ${PUBLIC_PORT}/tcp" firewall-cmd --permanent --add-port="${PUBLIC_PORT}"/tcp || true
        run "Reload firewalld" firewall-cmd --reload || true
    else
        log "INFO" "Forward not created - make sure ${PUBLIC_PORT}/tcp reaches ${CONNECTOR_PORT} some other way"
    fi
    return 0
}

upg_start_services() {
    if [[ "${PROD_START_SERVICES}" != "yes" ]]; then
        log "WARN" "Services are left stopped by choice - the gateway is offline until you start them:"
        log "WARN" "  systemctl start guacd && systemctl start tomcat"
        return 0
    fi
    log "STEP" "--- Starting services ---"
    run "Start guacd" systemctl start guacd || true
    sleep 2
    systemctl is-active --quiet guacd || diag_service guacd
    CATALINA_OUT_POS="$(stat -c %s "${CATALINA_HOME}/logs/catalina.out" 2>/dev/null || echo 0)"
    run "Start tomcat" systemctl start tomcat || true
    sleep 5
    systemctl is-active --quiet tomcat || diag_service tomcat
}

# =============================================================================
# U5. FINAL VERIFICATION - reports exactly what works and what does not
# =============================================================================
UPG_FAILED=0
UPG_WARNED=0
CATALINA_OUT_POS=""   # byte offset of catalina.out at the moment tomcat was started this run
ANALYZING=false       # the checks run as a read-only analysis: findings also go to its report
AN_SEP=$'\x1f'
AN_PROBLEMS=()        # "FAIL<sep>what<sep>fix" | "WARN<sep>what<sep>fix"
chk_ok()   { echo "  ${GREEN}[ OK ]${NC}   $1"; logf "OK" "CHECK: $1"; return 0; }
chk_warn() {
    echo "  ${YELLOW}[WARN]${NC}   $1"; logf "WARN" "CHECK: $1"; UPG_WARNED=$((UPG_WARNED+1))
    ${ANALYZING} && AN_PROBLEMS+=("WARN${AN_SEP}$1${AN_SEP}")
    return 0
}
chk_fail() {
    echo "  ${RED}[FAIL]${NC}   $1"; logf "ERROR" "CHECK: $1"; UPG_FAILED=$((UPG_FAILED+1))
    ${ANALYZING} && AN_PROBLEMS+=("FAIL${AN_SEP}$1${AN_SEP}")
    return 0
}

upg_verify() {
    echo ""
    if ${ANALYZING}; then
        echo "${CYAN}${BOLD}---------------------- HEALTH CHECKS -----------------------${NC}"
    else
        log "STEP" "========== PHASE V: verification =========="
        echo "${CYAN}${BOLD}------------------- POST-UPGRADE CHECKS --------------------${NC}"
    fi

    # 1. package version (VERSION-RELEASE on both sides, dots and dashes equalised)
    local now; now="$(rpm -q --qf '%{VERSION}-%{RELEASE}' CARKpsmgw 2>/dev/null || true)"
    if [[ "${now}" == "${UPG_NEW_VER}" || "${now//-/.}" == "${UPG_NEW_VER//-/.}" ]]; then
        chk_ok "CARKpsmgw version: ${now}"
    elif [[ -n "${now}" ]]; then
        chk_fail "CARKpsmgw version is ${now}, expected ${UPG_NEW_VER}"
    else
        chk_fail "CARKpsmgw is not installed"
    fi

    # 2. services
    systemctl is-active --quiet guacd  && chk_ok "guacd service is active" || chk_fail "guacd service is NOT active"
    systemctl is-active --quiet tomcat && chk_ok "tomcat service is active" || chk_fail "tomcat service is NOT active"

    # 3. the JVM Tomcat actually uses: JAVA_HOME of the unit must hold an
    #    executable bin/java (setclasspath.sh refuses anything else), be the JVM
    #    this run prepared (compared by real path - links and versioned
    #    directories name the same JVM), and be new enough for the Tomcat tree.
    local unit_home unit_jb="" unit_ver tv tmin
    unit_home="$(sed -nE 's|^Environment=JAVA_HOME=(.*)$|\1|p' /etc/systemd/system/tomcat.service 2>/dev/null | head -1)"
    [[ -n "${unit_home}" ]] && unit_jb="${unit_home}/bin/java"
    if [[ -n "${unit_jb}" && -x "${unit_jb}" ]]; then
        unit_ver="$(java_full_version "${unit_jb}")"
        if [[ -n "${JAVA_BIN}" && "$(readlink -f "${unit_jb}")" != "$(readlink -f "${JAVA_BIN}")" ]]; then
            chk_fail "Tomcat runs on ${unit_home} (java ${unit_ver}), not on the prepared JVM ${JAVA_HOME_DIR} - its trust store was not the one prepared"
        else
            chk_ok "Tomcat runs on java ${unit_ver} (JAVA_HOME=${unit_home})"
        fi
        tv="$(tomcat_target_version)"; tmin="$(tomcat_java_min "${tv}")"
        if [[ -n "${tmin}" && "$(java_major_of "${unit_jb}")" -lt "${tmin}" ]]; then
            chk_fail "Tomcat ${tv} needs Java ${tmin} or later - java ${unit_ver} cannot run it"
        fi
    elif [[ -n "${unit_home}" ]]; then
        chk_fail "JAVA_HOME=${unit_home} in tomcat.service has no executable bin/java - Tomcat cannot start (Repair -> tomcat.service)"
    else
        chk_warn "No JAVA_HOME in tomcat.service - Tomcat uses the system java"
    fi
    local altj althome; altj="$(readlink -f "$(command -v java 2>/dev/null)" 2>/dev/null || true)"
    if [[ -n "${altj}" ]]; then
        althome="${altj%/bin/java}"
        if [[ "${DO_JAVA}" == "yes" && -n "${JAVA_BIN}" && "${altj}" != "$(readlink -f "${JAVA_BIN}")" ]]; then
            chk_warn "System default java is still ${althome} (java $(java_full_version "${altj}")), not the JDK just installed"
        else
            chk_ok "System default java: $(java_full_version "${altj}") (${althome})"
        fi
    fi

    # 4. tomcat version
    local tnum=""
    if [[ -f "${CATALINA_HOME}/lib/catalina.jar" && -x "${unit_jb}" ]]; then
        tnum="$("${unit_jb}" -cp "${CATALINA_HOME}/lib/catalina.jar" \
              org.apache.catalina.util.ServerInfo 2>/dev/null | sed -nE 's/^Server number:[[:space:]]*(.*)$/\1/p' | head -1)"
    fi
    [[ -n "${tnum}" ]] && chk_ok "Tomcat version: ${tnum}" || chk_warn "Could not read the Tomcat version"

    # 5. webapp deployed
    if [[ -d "${CATALINA_HOME}/webapps/guac" ]]; then
        chk_ok "Webapp deployed: ${CATALINA_HOME}/webapps/guac"
    elif [[ -f "${CATALINA_HOME}/webapps/guac.war" ]]; then
        chk_warn "guac.war present but not yet exploded - Tomcat may still be deploying"
    else
        chk_fail "guac.war is missing from ${CATALINA_HOME}/webapps"
    fi

    # 6. keystore usable by Tomcat (the classic "active but no TLS" failure)
    local kspass="${UPG_KEYSTORE_PASS}"
    [[ "${DO_CERT_REPLACE}" == "yes" ]] && kspass="${KEYSTORE_PASS}"
    if [[ -n "${KEYSTORE}" && -f "${KEYSTORE}" ]]; then
        chk_ok "Keystore present: ${KEYSTORE}"
        local ksrc=0
        user_can_read "${UPG_TOMCAT_USER}" "${KEYSTORE}" || ksrc=$?
        if [[ ${ksrc} -eq 0 ]]; then
            chk_ok "Keystore is readable by the Tomcat service user (${UPG_TOMCAT_USER})"
        elif [[ ${ksrc} -eq 1 ]]; then
            chk_fail "The Tomcat service user ${UPG_TOMCAT_USER} cannot read ${KEYSTORE} (owner $(stat -c '%U:%G, mode %a' "${KEYSTORE}" 2>/dev/null)) - Tomcat cannot serve TLS: chown ${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP} ${KEYSTORE} && chmod 600 ${KEYSTORE}"
        fi
        if [[ -n "${kspass}" && -x "$(kt_of "${JAVA_HOME_DIR}")" ]]; then
            export _KSCHK="${kspass}"
            if "$(kt_of "${JAVA_HOME_DIR}")" -list -keystore "${KEYSTORE}" \
                    -storepass:env _KSCHK >>"${LOG_FILE}" 2>&1; then
                chk_ok "Keystore opens with the password configured in server.xml"
            else
                chk_fail "Keystore does NOT open with the password in server.xml - Tomcat cannot serve TLS"
            fi
            unset _KSCHK
        else
            chk_warn "Keystore password not readable from server.xml - skipped the open test"
        fi
    else
        chk_fail "Keystore not found: ${KEYSTORE:-<unset>}"
    fi

    # 7. listening port
    if command -v ss >/dev/null 2>&1 && grep -q ":${CONNECTOR_PORT}[[:space:]]" < <(ss -ltn 2>/dev/null); then
        chk_ok "Port ${CONNECTOR_PORT}/tcp is listening"
    else
        chk_fail "Nothing is listening on port ${CONNECTOR_PORT}/tcp"
    fi

    # 8. HTML5GW health check REST API (documented: 200 OK when the GW is available)
    local hc code waited
    log "INFO" "Waiting for the webapp to finish deploying (up to ${HEALTHCHECK_TIMEOUT}s)..."
    hc="$(healthcheck_wait "${CONNECTOR_PORT}")"
    code="${hc%%|*}"; waited="${hc##*|}"
    if [[ "${code}" == "200" ]]; then
        chk_ok "Health check /guac/rest/healthcheck -> HTTP 200 (after ${waited}s)"
    else
        chk_fail "Health check /guac/rest/healthcheck -> HTTP ${code} after ${waited}s"
        healthcheck_diagnose "${CONNECTOR_PORT}"
    fi

    # 9. TLS certificate served by the connector
    local dates
    dates="$(echo | timeout 15 openssl s_client -connect "127.0.0.1:${CONNECTOR_PORT}" 2>/dev/null \
             | openssl x509 -noout -subject -enddate 2>/dev/null | tr '\n' ' ')"
    [[ -n "${dates}" ]] && chk_ok "TLS: ${dates}" || chk_warn "Could not read the TLS certificate from the connector"

    # 10. PVWA reachability (JWT validation endpoint)
    if [[ -n "${UPG_PSMGW_ENDPOINT}" ]]; then
        code="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 10 --max-time 15 "${UPG_PSMGW_ENDPOINT}" 2>/dev/null || true)"
        [[ -z "${code}" ]] && code="000"
        if [[ "${code}" =~ ^(200|301|302|401|403)$ ]]; then
            chk_ok "PVWA (${UPG_PSMGW_ENDPOINT}) responds with HTTP ${code}"
        else
            chk_warn "PVWA (${UPG_PSMGW_ENDPOINT}) responded with HTTP ${code} - JWT validation may fail"
        fi
    else
        chk_warn "EndPointAddress is not set in psmgw.conf - JWT validation will not work"
    fi

    # 11. trust: what Tomcat's JVM trusts (guacd, PVWA chain, PSM CA links)
    trust_verify

    # 12. fresh errors in the logs - counted from the byte where tomcat was
    #     started THIS run, so leftovers from before the upgrade cannot warn.
    local errs="" co="${CATALINA_HOME}/logs/catalina.out"
    if [[ -f "${co}" ]]; then
        if [[ "${CATALINA_OUT_POS}" =~ ^[0-9]+$ ]]; then
            errs="$(tail -c +"$((CATALINA_OUT_POS + 1))" "${co}" 2>/dev/null | grep -Eic 'SEVERE|Exception|FAIL' || true)"
            [[ "${errs}" =~ ^[0-9]+$ ]] || errs=0
            if [[ "${errs}" -gt 0 ]]; then
                chk_warn "catalina.out: ${errs} error line(s) since the services were started - see the log file"
                tail -c +"$((CATALINA_OUT_POS + 1))" "${co}" | grep -Ei 'SEVERE|Exception|FAIL' | tail -n 15 >> "${LOG_FILE}"
            else
                chk_ok "No SEVERE/Exception entries in catalina.out since the start"
            fi
        else
            errs="$(tail -n 300 "${co}" 2>/dev/null | grep -Eic 'SEVERE|Exception|FAIL' || true)"
            [[ "${errs}" =~ ^[0-9]+$ ]] || errs=0
            if [[ "${errs}" -gt 0 ]]; then
                chk_warn "catalina.out: ${errs} error line(s) in the last 300 (start offset unknown) - see the log file"
                tail -n 300 "${co}" | grep -Ei 'SEVERE|Exception|FAIL' | tail -n 15 >> "${LOG_FILE}"
            else
                chk_ok "No SEVERE/Exception entries in the tail of catalina.out"
            fi
        fi
    fi
    journalctl -u guacd --since "10 min ago" --no-pager >> "${LOG_FILE}" 2>/dev/null || true

    echo "${CYAN}${BOLD}------------------------------------------------------------${NC}"
    echo ""
}

upg_report() {
    local ttl="UPGRADE"
    case "${RUN_MODE}" in repair) ttl="REPAIR" ;; update) ttl="UPDATE" ;; certs) ttl="CERTIFICATE CHANGE" ;; esac
    echo ""
    if [[ "${UPG_FAILED}" -eq 0 ]]; then
        echo "${GREEN}${BOLD}============================================================${NC}"
        echo "${GREEN}${BOLD}  ${ttl} COMPLETED: CARKpsmgw ${UPG_CUR_VER} -> ${UPG_NEW_VER}${NC}"
        echo "${GREEN}${BOLD}============================================================${NC}"
    else
        echo "${RED}${BOLD}============================================================${NC}"
        echo "${RED}${BOLD}  ${ttl} FINISHED WITH ${UPG_FAILED} FAILED CHECK(S)${NC}"
        echo "${RED}${BOLD}============================================================${NC}"
    fi
    printf '  Warnings:            %s\n' "${UPG_WARNED}"
    printf '  Gateway URL:         https://%s\n' "$( [[ -n "${GW_FQDN}" ]] && echo "${GW_FQDN}" || hostname -f 2>/dev/null || echo "<this host>" )"
    printf '  Health check:        https://127.0.0.1:%s/guac/rest/healthcheck\n' "${CONNECTOR_PORT}"
    printf '  Java:                %s (%s)\n' "${JAVA_MAJOR}" "${JAVA_HOME_DIR}"
    printf '  CATALINA_HOME:       %s\n' "${CATALINA_HOME}"
    [[ -n "${UPG_OLD_CATALINA}" ]] && printf '  Old Tomcat (rollback): %s\n' "${UPG_OLD_CATALINA}"
    printf '  psmgw.conf:          %s\n' "${WEBAPP_CONF}"
    printf '  guacd.conf:          %s\n' "${GUACD_CONF}"
    printf '  Pre-upgrade configs: %s\n' "${UPG_WORK_DIR}"
    printf '  Log:                 %s\n' "${LOG_FILE}"
    echo ""
    if [[ "${UPG_FAILED}" -gt 0 ]]; then
        echo "${YELLOW}  Where to look first:${NC}"
        echo "   journalctl -xeu tomcat --no-pager | tail -50"
        echo "   journalctl -xeu guacd  --no-pager | tail -50"
        echo "   tail -100 ${CATALINA_HOME}/logs/catalina.out"
        echo "   grep -i 'jwt\\|certificate' ${LOG_FILE}"
        echo ""
        if [[ -n "${UPG_OLD_CATALINA}" ]]; then
            echo "${YELLOW}  Tomcat rollback:${NC}"
            echo "   systemctl stop tomcat && mv ${CATALINA_HOME} ${CATALINA_HOME}.failed"
            echo "   mv ${UPG_OLD_CATALINA} ${CATALINA_HOME} && systemctl start tomcat"
            echo ""
        fi
        if ${UPG_JAVA_CHANGED} && [[ -n "${UPG_JAVA_CUR_REAL}" && -x "${UPG_JAVA_CUR_REAL}" ]]; then
            echo "${YELLOW}  Java rollback (the old JDK is still installed):${NC}"
            echo "   sed -i 's|^Environment=JAVA_HOME=.*|Environment=JAVA_HOME=${UPG_JAVA_CUR_REAL%/bin/java}|' /etc/systemd/system/tomcat.service"
            echo "   update-alternatives --set java ${UPG_JAVA_CUR_REAL}"
            echo "   systemctl daemon-reload && systemctl restart tomcat"
            echo ""
        fi
        if [[ -n "${UPG_DNF_TXN}" ]]; then
            echo "${YELLOW}  RPM rollback (reverts the package to the previous version):${NC}"
            echo "   dnf history undo ${UPG_DNF_TXN}"
            echo ""
        fi
        echo "${YELLOW}  Config rollback: the pre-upgrade psmgw.conf / guacd.conf are in ${UPG_WORK_DIR}${NC}"
        echo ""
    else
        echo "${CYAN}${BOLD}  Verify in PVWA:${NC}"
        echo "  1. Options > Privileged Session Management > Configured PSM Gateway Servers"
        echo "  2. Open a real HTML5 session through the browser (this exercises JWT end to end)"
        echo ""
    fi
    if [[ "${APPLY_HARDENING}" == "yes" ]]; then
        echo "${RED}${BOLD}  CIS hardening was applied - a reboot is required.${NC}"
        confirm "Reboot now?" && { log "INFO" "Rebooting..."; sleep 3; reboot; } \
                              || log "WARN" "Reboot deferred"
    fi
}

# =============================================================================
# PRE-FLIGHT - what is required / what was found / what is missing
#  Phase 1 runs before any question, phase 2 after the menus. Nothing is a dead
#  end: a missing or non-standard item can be pointed at, searched for, repaired
#  or skipped. A STOP is recorded only when every option was refused.
# =============================================================================
PF_OK=0
PF_WARN=0
PF_STOP=0
FORCE_PREFLIGHT="${FORCE_PREFLIGHT:-no}"

pf_head() { echo ""; echo "${CYAN}${BOLD}  ${1}${NC}"; }
pf_ok()   { printf '  %b[ OK ]%b  %s\n' "${GREEN}"  "${NC}" "$1"; logf "OK"    "PREFLIGHT: $1"; PF_OK=$((PF_OK+1));     return 0; }
pf_warn() { printf '  %b[WARN]%b  %s\n' "${YELLOW}" "${NC}" "$1"; logf "WARN"  "PREFLIGHT: $1"; PF_WARN=$((PF_WARN+1)); return 0; }
pf_stop() { printf '  %b[STOP]%b  %s\n' "${RED}"    "${NC}" "$1"; logf "ERROR" "PREFLIGHT: $1"; PF_STOP=$((PF_STOP+1)); return 0; }
pf_info() { printf '  %b[ -- ]%b  %s\n' "${CYAN}"   "${NC}" "$1"; logf "INFO"  "PREFLIGHT: $1"; return 0; }
pf_fix()  { printf '  %b[FIXED]%b %s\n' "${GREEN}"  "${NC}" "$1"; logf "OK"    "PREFLIGHT-FIX: $1"; PF_OK=$((PF_OK+1)); return 0; }

# --- interactive helpers ------------------------------------------------------
# All prompts go to stderr, the result to stdout, so they can be used in $( ).
pf_choose() {                     # <prompt> <option>... -> prints the chosen number
    local prompt="$1"; shift
    local opts=("$@") i=1 c o
    echo "" >&2
    echo "${YELLOW}  ${prompt}${NC}" >&2
    for o in "${opts[@]}"; do echo "       ${i}) ${o}" >&2; i=$((i+1)); done
    while true; do
        printf '%b' "${YELLOW}  Choose 1-$((i-1)): ${NC}" >&2
        read -r c </dev/tty || c=""
        if [[ "${c}" =~ ^[0-9]+$ ]] && (( c >= 1 && c <= i-1 )); then echo "${c}"; return 0; fi
        echo "${RED}  Invalid choice${NC}" >&2
    done
}

pf_ask_path() {                   # <prompt> -> prints an existing path, or fails
    local prompt="$1" p=""
    while true; do
        printf '%b' "${YELLOW}  ${prompt}\n  (empty = cancel): ${NC}" >&2
        read -r p </dev/tty || p=""
        [[ -z "${p}" ]] && return 1
        if [[ -e "${p}" ]]; then echo "${p}"; return 0; fi
        echo "${RED}  Not found: ${p}${NC}" >&2
    done
}

pf_search_file() {                # <glob> [roots...] -> prints the chosen match, or fails
    local pat="$1"; shift
    local roots=("$@")
    [[ ${#roots[@]} -eq 0 ]] && roots=(/opt /etc /var /usr/local /home /root /srv)
    local existing=() r found=()
    for r in "${roots[@]}"; do [[ -d "${r}" ]] && existing+=("${r}"); done
    [[ ${#existing[@]} -eq 0 ]] && return 1
    echo "${CYAN}  Searching for ${pat} ...${NC}" >&2
    while IFS= read -r -d '' f; do found+=("$f"); done \
        < <(timeout 120 find "${existing[@]}" -xdev -maxdepth 6 -name "${pat}" -print0 2>/dev/null)
    if [[ ${#found[@]} -eq 0 ]]; then
        echo "${RED}  Nothing found${NC}" >&2; return 1
    elif [[ ${#found[@]} -eq 1 ]]; then
        echo "${GREEN}  Found: ${found[0]}${NC}" >&2; echo "${found[0]}"; return 0
    fi
    choose_from_list "Several matches found, choose one:" "${found[@]}"
}

pf_free_mb() { df -Pk "$1" 2>/dev/null | awk 'NR==2{printf "%d", $4/1024}'; }

pf_need_space() {                 # <path> <required MB> <label>
    local path="$1" need="$2" label="$3" free="" c
    while [[ ! -d "${path}" && "${path}" != "/" ]]; do path="$(dirname "${path}")"; done
    free="$(pf_free_mb "${path}")"
    if [[ -z "${free}" ]]; then
        pf_warn "${label}: could not read the free space of ${path}"
    elif [[ "${free}" -ge "${need}" ]]; then
        pf_ok "${label}: ${free} MB free in ${path} (about ${need} MB needed)"
    else
        pf_warn "${label}: only ${free} MB free in ${path}, the estimate is about ${need} MB"
        c="$(pf_choose "The estimate is deliberately generous. How do you want to proceed?" \
             "Continue anyway (I know this host)" \
             "Abort and free up space first")"
        [[ "${c}" == "1" ]] && pf_info "Continuing with ${free} MB in ${path}" \
                            || pf_stop "${label}: not enough free space in ${path}"
    fi
}

# --- what the operator selected in the hardening menu ------------------------
pf_hardening_state() {
    local on=0 off=()
    local it name label
    for it in "HARD_OPT_RPM:RPM hardening (TLS + server info)" \
              "HARD_OPT_WEBAPPS:webapps cleanup" \
              "HARD_OPT_LISTINGS:directory listings off" \
              "HARD_OPT_METHODS:HTTP verb restrictions" \
              "HARD_OPT_SERVERINFO:catalina.jar version removal" \
              "HARD_OPT_SHUTDOWN:dummy shutdown + server attribute"; do
        name="${it%%:*}"
        label="${it#*:}"
        if [[ "${!name}" == "yes" ]]; then on=$((on+1)); else off+=("${label}"); fi
    done
    if [[ ${#off[@]} -eq 0 ]]; then
        pf_ok "Tomcat hardening: all 6 items selected"
    elif [[ "${on}" -eq 0 ]]; then
        pf_warn "Tomcat hardening: nothing selected - the gateway keeps the default Tomcat exposure"
    else
        pf_warn "Tomcat hardening: ${on}/6 selected; skipped: $(IFS=', '; echo "${off[*]}")"
    fi
    return 0
}

# Print "namespace|servletVersion" for a war file: jakarta, javax or unknown.
servlet_namespace_of() {
    python3 - "$1" <<'PYEOF' 2>>"${LOG_FILE}"
import re, sys, zipfile
try:
    z = zipfile.ZipFile(sys.argv[1])
except Exception:
    print("unknown|"); raise SystemExit(0)
names = z.namelist()
ns = ""; ver = ""
if "WEB-INF/web.xml" in names:
    head = z.read("WEB-INF/web.xml").decode("utf-8", "replace")[:4000]
    # the version of the <web-app> element, not the XML declaration
    m = re.search(r'<web-app\b[^>]*\bversion\s*=\s*"([0-9.]+)"', head, re.S)
    if m:
        ver = m.group(1)
    if "jakarta.ee" in head:
        ns = "jakarta"
    elif "xmlns.jcp.org" in head or "java.sun.com" in head:
        ns = "javax"
if not ns:
    checked = 0
    for n in names:
        if not n.endswith(".class") or checked >= 300:
            continue
        try:
            data = z.read(n)
        except Exception:
            continue
        checked += 1
        if b"jakarta/servlet" in data:
            ns = "jakarta"; break
        if b"javax/servlet" in data:
            ns = "javax"; break
if not ns:
    joined = " ".join(names)
    if "jakarta.servlet" in joined:
        ns = "jakarta"
    elif "javax.servlet" in joined:
        ns = "javax"
print("%s|%s" % (ns or "unknown", ver))
PYEOF
}

# The required Tomcat major is NOT a constant. CARKpsmgw 15.2 ships a webapp
# built against jakarta.servlet (only Tomcat 10.1+ provides it); earlier
# packages were built against javax.servlet and need Tomcat 9. The published
# documentation still says "Tomcat v9", so the only reliable source is the
# artifact: read the namespace out of guac.war inside the RPM before installing.
pf_detect_required_servlet() {
    REQ_SERVLET=""; REQ_SERVLET_VER=""; REQ_TOMCAT_MAJOR=""
    [[ -f "${RPM_FILE}" ]] || return 0
    local warpath tmpd war="" out=""
    warpath="$(rpm -qlp "${RPM_FILE}" 2>/dev/null | grep -E '/guac\.war$' | head -1)"
    if [[ -z "${warpath}" ]]; then
        pf_info "guac.war is not listed in the RPM - the servlet namespace cannot be verified"
        return 0
    fi
    tmpd="$(mktemp -d /var/tmp/psmgw_war.XXXXXX)" || return 0
    if command -v rpm2cpio >/dev/null 2>&1 && command -v cpio >/dev/null 2>&1; then
        ( cd "${tmpd}" && rpm2cpio "${RPM_FILE}" | cpio -idm ".${warpath}" ) >>"${LOG_FILE}" 2>&1
        [[ -f "${tmpd}${warpath}" ]] && war="${tmpd}${warpath}"
    fi
    if [[ -z "${war}" ]] && command -v rpm2archive >/dev/null 2>&1; then
        cp -f "${RPM_FILE}" "${tmpd}/pkg.rpm"
        ( cd "${tmpd}" && rpm2archive pkg.rpm && tar xzf pkg.rpm.tgz ".${warpath}" ) >>"${LOG_FILE}" 2>&1
        [[ -f "${tmpd}${warpath}" ]] && war="${tmpd}${warpath}"
    fi
    if [[ -z "${war}" ]]; then
        rm -rf "${tmpd}"
        pf_info "Could not extract guac.war from the RPM - the servlet namespace cannot be verified"
        return 0
    fi
    out="$(servlet_namespace_of "${war}")"
    rm -rf "${tmpd}"
    REQ_SERVLET="${out%%|*}"; REQ_SERVLET_VER="${out##*|}"
    case "${REQ_SERVLET}" in
        jakarta)
            case "${REQ_SERVLET_VER}" in
                6.1*) REQ_TOMCAT_MAJOR="11" ;;
                *)    REQ_TOMCAT_MAJOR="10" ;;
            esac
            pf_ok "The webapp in this package uses jakarta.servlet${REQ_SERVLET_VER:+ ${REQ_SERVLET_VER}} - it needs Tomcat ${REQ_TOMCAT_MAJOR}"
            ;;
        javax)
            REQ_TOMCAT_MAJOR="9"
            pf_ok "The webapp in this package uses javax.servlet${REQ_SERVLET_VER:+ ${REQ_SERVLET_VER}} - it needs Tomcat 9 (or 8.5)"
            ;;
        *)
            REQ_TOMCAT_MAJOR="9"
            pf_info "Could not determine the servlet namespace of guac.war - assuming the documented Tomcat 9"
            ;;
    esac
    return 0
}

# Compare what the webapp needs with the Tomcat that is installed.
pf_tomcat_compat() {
    local cur="${UPG_TOMCAT_NUM%%.*}" c
    [[ -n "${REQ_TOMCAT_MAJOR}" ]] || return 0
    if [[ -z "${cur}" ]]; then
        pf_warn "The installed Tomcat version is unknown - cannot confirm it matches the webapp"
        return 0
    fi
    if [[ "${cur}" == "${REQ_TOMCAT_MAJOR}" ]]; then
        pf_ok "Installed Tomcat ${UPG_TOMCAT_NUM} matches what the new webapp needs (major ${REQ_TOMCAT_MAJOR})"
        return 0
    fi
    pf_warn "MISMATCH: the new webapp needs Tomcat ${REQ_TOMCAT_MAJOR}, this host runs Tomcat ${UPG_TOMCAT_NUM}"
    pf_warn "On the wrong major the webapp fails with ClassNotFoundException on the servlet API:"
    pf_warn "Tomcat starts, the port listens, and everything under /guac answers 404"
    c="$(pf_choose "Tomcat has to be replaced for this package to work. What do you want to do?" \
         "Replace Tomcat as part of this upgrade (recommended)" \
         "Continue without replacing Tomcat (the gateway will not serve sessions)")"
    if [[ "${c}" == "1" ]]; then
        DO_TOMCAT="yes"
        pf_fix "Tomcat replacement selected - a Tomcat ${REQ_TOMCAT_MAJOR}.x archive is required"
    else
        pf_warn "Continuing on Tomcat ${UPG_TOMCAT_NUM} - the webapp is expected to fail to deploy"
    fi
    return 0
}

# --- the Tomcat major version the gateway webapp can actually run on ---------
# CyberArk states that the PSM HTML5 Gateway supports Tomcat v9 (the upgrade
# section also allows 8.5). Tomcat 10 and 11 switched the servlet API from
# javax.* to jakarta.*, so guac.war silently fails to deploy: Tomcat starts,
# the port listens, and every session request returns 404.
pf_tomcat_archive_check() {
    local arc="$1" varname="$2"     # varname holds the archive path (may be reset)
    local ver major want c p tv
    [[ -f "${arc}" ]] || return 0
    want="${REQ_TOMCAT_MAJOR:-9}"
    ver="$(basename "${arc}" | sed -E 's/^apache-tomcat-([0-9.]*[0-9]).*/\1/')"
    major="${ver%%.*}"
    if [[ -z "${major}" ]]; then
        pf_warn "Could not determine the Tomcat version from $(basename "${arc}")"
        return 0
    fi
    if [[ "${major}" == "${want}" ]]; then
        if [[ "${major}" == "9" ]] && ! ver_ge "${ver}" "9.0.54"; then
            pf_warn "Tomcat ${ver} is older than the required 9.0.54"
        elif [[ "${major}" == "8" ]] && ! ver_ge "${ver}" "8.5.72"; then
            pf_warn "Tomcat ${ver} is older than the required 8.5.72"
        else
            pf_ok "Tomcat archive ${ver} matches what the webapp needs (major ${want})"
        fi
        return 0
    fi

    pf_warn "Tomcat archive is ${ver}, but the webapp in this package needs Tomcat ${want}"
    if [[ "${want}" -ge 10 ]]; then
        pf_warn "This package uses jakarta.servlet; Tomcat 9 provides javax.servlet - the webapp would not deploy"
    else
        pf_warn "This package uses javax.servlet; Tomcat 10+ provides jakarta.servlet - the webapp would not deploy"
    fi
    c="$(pf_choose "A Tomcat ${want}.x archive is required. What do you want to do?" \
         "Point at a Tomcat ${want}.x archive" \
         "Download Tomcat ${want} from apache.org now" \
         "Skip the Tomcat upgrade in this run" \
         "Continue with Tomcat ${major} anyway (I know what I am doing)")"
    case "${c}" in
        1) p="$(pf_ask_path "Path to apache-tomcat-${want}.x.tar.gz")" || p=""
           if [[ -n "${p}" ]]; then
               printf -v "${varname}" '%s' "${p}"; pf_fix "Tomcat archive: ${p}"
               pf_tomcat_archive_check "${p}" "${varname}"
           else
               pf_stop "No matching Tomcat archive selected"
           fi ;;
        2) printf '%b' "${YELLOW}  Tomcat ${want} version (for example ${want}.1.57): ${NC}"
           read -r tv </dev/tty || tv=""
           if [[ -n "${tv}" ]]; then
               p="$(upg_download_tomcat "${tv}")" || p=""
               if [[ -n "${p}" ]]; then printf -v "${varname}" '%s' "${p}"; pf_fix "Downloaded ${p}"
               else pf_stop "Download failed - provide a Tomcat ${want}.x archive manually"; fi
           else pf_stop "No matching Tomcat archive selected"; fi ;;
        3) DO_TOMCAT="no"; printf -v "${varname}" '%s' ""
           pf_warn "Tomcat upgrade disabled - the existing Tomcat stays as it is" ;;
        *) pf_warn "Continuing with Tomcat ${major} at your own risk - verify that /guac deploys" ;;
    esac
    return 0
}

# Poll the documented health-check endpoint until it answers or the deadline
# passes. Prints "code|seconds waited".
HEALTHCHECK_TIMEOUT="${HEALTHCHECK_TIMEOUT:-120}"
healthcheck_wait() {
    local port="${1:-${CONNECTOR_PORT}}" deadline="${2:-${HEALTHCHECK_TIMEOUT}}"
    local code="000" waited=0
    while :; do
        code="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 \
                "https://127.0.0.1:${port}/guac/rest/healthcheck" 2>/dev/null || true)"
        [[ -z "${code}" ]] && code="000"
        [[ "${code}" == "200" ]] && { echo "${code}|${waited}"; return 0; }
        [[ ${waited} -ge ${deadline} ]] && break
        sleep 5; waited=$((waited+5))
    done
    echo "${code}|${waited}"
    return 1
}

# Why is the gateway answering 404? Separate "webapp not deployed" from
# "wrong path" and show the deployment errors instead of only counting them.
# Why did a service fail to start? status + journal into the log, and the
# recognised causes named on the console. Called whenever is-active says no.
diag_service() {
    local svc="$1"
    if ${ANALYZING}; then echo "${RED}${BOLD}--- ${svc} is not running - diagnostics ---${NC}"
    else echo "${RED}${BOLD}--- ${svc} did not start - diagnostics ---${NC}"; fi
    { echo "=== diag ${svc}: systemctl status ==="
      systemctl --no-pager -l status "${svc}" 2>&1 | head -15
      echo "=== diag ${svc}: journalctl -n 25 ==="
      journalctl -u "${svc}" -n 25 --no-pager 2>&1
    } >> "${LOG_FILE}"
    systemctl --no-pager -l status "${svc}" 2>&1 | sed -n '1,6p' | sed 's/^/    /'
    log "INFO" "Full status and journal are in the log (journalctl -u ${svc} -n 25)"

    local causes=() tailtxt=""
    if [[ "${svc}" == "tomcat" ]]; then
        local co="${CATALINA_HOME}/logs/catalina.out"
        if [[ -f "${co}" ]]; then
            tailtxt="$(tail -n 80 "${co}" 2>/dev/null)"
            { echo "=== diag tomcat: catalina.out tail ==="; printf '%s\n' "${tailtxt}"; } >> "${LOG_FILE}"
        fi
        grep -qiE 'keystore was tampered|password was incorrect|failed to load keystore' <<<"${tailtxt}" \
            && causes+=("the keystore password in server.xml does not open ${KEYSTORE}")
        if grep -qiE 'BindException|Address already in use' <<<"${tailtxt}"; then
            causes+=("port ${CONNECTOR_PORT} is already in use: $(ss -ltnp 2>/dev/null | grep ":${CONNECTOR_PORT} " | head -1 | tr -s ' ')")
        fi
        grep -qE 'NoClassDefFoundError: javax/servlet|ClassNotFoundException: javax\.servlet' <<<"${tailtxt}" \
            && causes+=("javax webapp on a Tomcat 10/11 tree - the servlet namespaces do not match (deploy on Tomcat 9)")
        grep -qE 'NoClassDefFoundError: jakarta/servlet|ClassNotFoundException: jakarta\.servlet' <<<"${tailtxt}" \
            && causes+=("jakarta webapp on a Tomcat 9 tree - the servlet namespaces do not match (deploy on Tomcat ${REQ_TOMCAT_MAJOR:-10})")
        grep -qi 'UnsupportedClassVersionError' <<<"${tailtxt}" \
            && causes+=("the JVM is older than this Tomcat/webapp build needs - check JAVA_HOME in tomcat.service")
        grep -q 'Unrecognized option: --add-opens' <<<"${tailtxt}" \
            && causes+=("Tomcat 10.1+ started on Java 8 (catalina.sh passes --add-opens, Java 8 rejects it) - Tomcat 10.1 needs Java 11+, check JAVA_HOME in tomcat.service")
        grep -q 'No SSLHostConfig element was found' <<<"${tailtxt}" \
            && causes+=("the SSL connector is in the Tomcat 9 attribute form on a 10.1+ tree - it must be converted to <SSLHostConfig>")
    fi
    local mainstat
    mainstat="$(systemctl show "${svc}" -p ExecMainStatus --value 2>/dev/null || true)"
    [[ "${mainstat}" == "203" ]] \
        && causes+=("exec failed (status 203): a path inside ${svc}.service points at a missing binary (JAVA_HOME?)")
    if command -v ausearch >/dev/null 2>&1; then
        local avc
        avc="$(ausearch -m avc -ts recent 2>/dev/null | grep -c denied || true)"
        [[ "${avc}" =~ ^[0-9]+$ ]] && [[ "${avc}" -gt 0 ]] \
            && causes+=("SELinux: ${avc} recent denial(s) - see ausearch -m avc -ts recent; Tomcat bin/ needs bin_t: semanage fcontext -a -t bin_t '${CATALINA_HOME}/bin(/.*)?' && restorecon -R ${CATALINA_HOME}/bin")
    fi
    if [[ ${#causes[@]} -gt 0 ]]; then
        log "ERROR" "Probable cause(s):"
        local _c
        for _c in "${causes[@]}"; do
            echo "  ${RED}- ${_c}${NC}"
            echo "  - ${_c}" >> "${LOG_FILE}"
        done
    else
        log "WARN" "No known failure pattern matched - read the status above and the log tail"
    fi
    return 0
}

healthcheck_diagnose() {
    local port="${1:-${CONNECTOR_PORT}}" code=""
    code="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 \
            "https://127.0.0.1:${port}/guac/" 2>/dev/null || true)"
    log "INFO" "Webapp root https://127.0.0.1:${port}/guac/ -> HTTP ${code:-000}"
    case "${code}" in
        200|302|401|403)
            log "WARN" "The webapp answers but /guac/rest/healthcheck does not - check the deployed version" ;;
        404|000)
            log "ERROR" "The /guac context is not serving - the war did not deploy or its context failed to start" ;;
    esac
    if [[ -d "${CATALINA_HOME}/webapps/guac" ]]; then
        log "INFO" "Exploded webapp present: ${CATALINA_HOME}/webapps/guac ($(find "${CATALINA_HOME}/webapps/guac" -maxdepth 1 2>/dev/null | wc -l) entries)"
    else
        log "ERROR" "No exploded webapp at ${CATALINA_HOME}/webapps/guac"
    fi
    local out
    if [[ -f "${CATALINA_HOME}/logs/catalina.out" ]]; then
        # The single most common cause: the webapp and the Tomcat major disagree
        # about the servlet namespace.
        if grep -q 'No SSLHostConfig element was found' "${CATALINA_HOME}/logs/catalina.out" 2>/dev/null; then
            log "ERROR" "The SSL connector did not initialise: Tomcat 10.1 removed the connector SSL"
            log "ERROR" "attributes (keystoreFile, keystorePass, sslEnabledProtocols, ciphers, clientAuth)."
            log "ERROR" "They must be moved into a nested <SSLHostConfig><Certificate .../></SSLHostConfig>."
            log "ERROR" "Nothing listens on the TLS port until server.xml is converted."
        fi
        if grep -q 'ClassNotFoundException: jakarta.servlet' "${CATALINA_HOME}/logs/catalina.out" 2>/dev/null; then
            log "ERROR" "The webapp needs jakarta.servlet - this Tomcat provides javax.servlet"
            log "ERROR" "Fix: deploy the webapp on Tomcat 10.1.x (a Tomcat 9 tree cannot run this package)"
        elif grep -q 'ClassNotFoundException: javax.servlet' "${CATALINA_HOME}/logs/catalina.out" 2>/dev/null; then
            log "ERROR" "The webapp needs javax.servlet - this Tomcat provides jakarta.servlet"
            log "ERROR" "Fix: deploy the webapp on Tomcat 9.0.x"
        fi
        out="$(grep -iE 'SEVERE|Exception|Error deploying|Unable to|context \[/guac\]' \
               "${CATALINA_HOME}/logs/catalina.out" 2>/dev/null | tail -n 8)"
        if [[ -n "${out}" ]]; then
            echo "${YELLOW}  Last deployment errors from catalina.out:${NC}"
            printf '    %s\n' "${out}" | tee -a "${LOG_FILE}"
        fi
    fi
    return 0
}

# --- clock: JWT validation is time-sensitive ---------------------------------
pf_clock() {
    local sync=""
    command -v timedatectl >/dev/null 2>&1 || return 0
    sync="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    case "${sync}" in
        yes) pf_ok "System clock is NTP-synchronised (JWT validation is time-sensitive)" ;;
        no)  pf_warn "System clock is NOT NTP-synchronised - JWT validation may reject valid tokens" ;;
        *)   pf_info "Clock synchronisation state unknown" ;;
    esac
}

# --- tools -------------------------------------------------------------------
pf_tools() {
    pf_head "Tools required by the script"
    local t missing=() c
    for t in python3 openssl curl tar sed awk find df rpm dnf systemctl; do
        command -v "${t}" >/dev/null 2>&1 || missing+=("${t}")
    done
    if [[ ${#missing[@]} -eq 0 ]]; then
        pf_ok "python3, openssl, curl, tar, rpm, dnf, systemctl - all present"
    else
        pf_warn "Missing: ${missing[*]}  (python3 is what edits server.xml safely)"
        c="$(pf_choose "How do you want to handle the missing tools?" \
             "Install them now: dnf install ${missing[*]}" \
             "Continue anyway (the steps that need them will fail)" \
             "Abort")"
        case "${c}" in
            1) if dnf_try "Install missing tools" "${missing[@]}"; then pf_fix "Installed: ${missing[*]}"
               else pf_stop "Could not install: ${missing[*]}"; fi ;;
            2) pf_warn "Continuing without: ${missing[*]}" ;;
            *) pf_stop "Missing tools: ${missing[*]}" ;;
        esac
    fi
    command -v ss >/dev/null 2>&1 \
        || pf_warn "ss not found - the listening-port check will be skipped (dnf install -y iproute)"
    if : > "${PSMGW_PARMS}.probe" 2>/dev/null; then
        rm -f "${PSMGW_PARMS}.probe"
        pf_ok "/var/tmp is writable (the RPM reads psmgwparms from there)"
    else
        pf_warn "/var/tmp is not writable - psmgwparms cannot be written"
        c="$(pf_choose "Continue?" "Continue anyway" "Abort")"
        [[ "${c}" == "1" ]] && pf_info "Continuing without psmgwparms" || pf_stop "/var/tmp is not writable"
    fi
}

# --- Java obtainable? --------------------------------------------------------
pf_java_available() {
    local base pkg arr=() p
    base="$(java_pkg_base "${JAVA_MAJOR}")"; pkg="${base}-headless"
    case "${JAVA_SOURCE}" in
        tarball)
            if [[ -f "${JAVA_TARBALL}" ]] && tar tzf "${JAVA_TARBALL}" >/dev/null 2>&1; then
                pf_ok "JDK tarball is readable: $(basename "${JAVA_TARBALL}")"
            else
                pf_stop "JDK tarball missing or corrupted: ${JAVA_TARBALL:-<unset>}"
            fi
            return ;;
        existing)
            if [[ -x "${JAVA_EXISTING_HOME}/bin/java" || -x "${JAVA_EXISTING_HOME}/jre/bin/java" ]]; then
                pf_ok "Java ${JAVA_MAJOR} will be taken from ${JAVA_EXISTING_HOME}"
            else
                pf_stop "No java binary under ${JAVA_EXISTING_HOME}"
            fi
            return ;;
        local)
            mapfile -t arr < <(java_local_rpms "${JAVA_LOCAL_DIR}" "${JAVA_MAJOR}")
            if [[ ${#arr[@]} -gt 0 ]]; then
                pf_ok "Java ${JAVA_MAJOR} package found in ${JAVA_LOCAL_DIR}: $(basename "${arr[0]}")"
                [[ ${#arr[@]} -gt 1 ]] && pf_info "$(( ${#arr[@]} - 1 )) further JDK package(s) in the same directory"
            else
                pf_warn "No Java ${JAVA_MAJOR} package in ${JAVA_LOCAL_DIR}"
                p="$(pf_ask_path "Directory containing the JDK RPMs")" || { pf_stop "Java ${JAVA_MAJOR} unavailable"; return; }
                mapfile -t arr < <(java_local_rpms "${p}" "${JAVA_MAJOR}")
                [[ ${#arr[@]} -gt 0 ]] && { JAVA_LOCAL_DIR="${p}"; pf_fix "Java ${JAVA_MAJOR}: $(basename "${arr[0]}")"; } \
                                       || pf_stop "No Java ${JAVA_MAJOR} package in ${p}"
            fi
            return ;;
    esac

    if rpm -q "${pkg}" >/dev/null 2>&1 || rpm -q "${base}" >/dev/null 2>&1; then
        pf_ok "Java ${JAVA_MAJOR} is already installed on this host"; return
    fi
    if repo_has_pkg "${pkg}" || repo_has_pkg "${base}"; then
        pf_ok "${pkg} is available from the repositories - it will be installed during the upgrade"; return
    fi
    mapfile -t arr < <(java_local_rpms "${INSTALL_DIR}" "${JAVA_MAJOR}")
    if [[ ${#arr[@]} -gt 0 ]]; then
        JAVA_SOURCE="local"; JAVA_LOCAL_DIR="${INSTALL_DIR}"
        pf_ok "Java ${JAVA_MAJOR} found as a local package: $(basename "${arr[0]}")"
        return
    fi
    if repos_available; then
        pf_warn "Java ${JAVA_MAJOR} (${pkg}) is neither installed nor offered by the repositories"
    else
        pf_warn "Java ${JAVA_MAJOR} (${pkg}) is not installed and the repositories are unreachable"
    fi
    local c
    c="$(pf_choose "How should Java ${JAVA_MAJOR} be obtained?" \
         "Try to install it now from the repositories" \
         "Point at a directory with the JDK RPMs" \
         "Keep the Java that is running and continue" \
         "Abort")"
    case "${c}" in
        1) dnf_try "Install ${pkg}" "${pkg}" && pf_fix "Java ${JAVA_MAJOR} installed" \
             || pf_stop "The repositories could not provide ${pkg}" ;;
        2) p="$(pf_ask_path "Directory containing the JDK RPMs")" || { pf_stop "Java ${JAVA_MAJOR} unavailable"; return; }
           mapfile -t arr < <(java_local_rpms "${p}" "${JAVA_MAJOR}")
           [[ ${#arr[@]} -gt 0 ]] && { JAVA_LOCAL_DIR="${p}"; JAVA_SOURCE="local"; pf_fix "Java ${JAVA_MAJOR}: $(basename "${arr[0]}")"; } \
                                  || pf_stop "No Java ${JAVA_MAJOR} package in ${p}" ;;
        3) DO_JAVA="no"; DO_JAVA_REMOVE_OLD="no"; JAVA_MAJOR="${UPG_JAVA_CUR_MAJOR:-${JAVA_MAJOR}}"
           pf_warn "Java left at ${JAVA_MAJOR}" ;;
        *) pf_stop "Java ${JAVA_MAJOR} unavailable" ;;
    esac
}

# --- can dnf resolve the component RPM? --------------------------------------
pf_dnf_resolve() {
    command -v dnf >/dev/null 2>&1 || return 0
    [[ -f "${RPM_FILE}" ]] || return 0
    local out="" c p
    if ! repos_available; then
        pf_warn "Repositories unavailable - dependency resolution is skipped"
        pf_info "Missing dependencies will only surface during the RPM step; keep the needed RPMs in ${INSTALL_DIR}"
        return 0
    fi
    pf_info "Resolving the RPM dependencies with dnf (nothing is installed)..."
    out="$(timeout 240 dnf --assumeno install "${RPM_FILE}" 2>&1 || true)"
    { echo "=== dnf --assumeno install (pre-flight) ==="; echo "${out}"; echo "==="; } >> "${LOG_FILE}"
    if grep -qiE 'nothing provides|no match for argument|cannot install|conflicts with' <<<"${out}"; then
        pf_warn "dnf cannot resolve the dependencies of $(basename "${RPM_FILE}")"
        grep -iE 'nothing provides|conflicts with' <<<"${out}" | head -5 | sed 's/^/           /'
        c="$(pf_choose "The missing packages must come from somewhere. What now?" \
             "Point at a directory with the missing RPMs (it will be added as a temporary repository)" \
             "Continue anyway (the detection may be a false positive)" \
             "Abort and fix the repositories")"
        case "${c}" in
            1) p="$(pf_ask_path "Directory containing the dependency RPMs")" || { pf_stop "Dependencies unresolved"; return; }
               if command -v createrepo_c >/dev/null 2>&1 || command -v createrepo >/dev/null 2>&1; then
                   ( cd "${p}" && (createrepo_c . || createrepo .) ) >>"${LOG_FILE}" 2>&1 || true
               fi
               DNF_EXTRA_REPO="${p}"
               if [[ -f "${p}/repodata/repomd.xml" ]]; then
                   # enabled after any --disablerepo=* (dnf applies them in order)
                   DNF_ARGS+=("--repofrompath=psmgw-local,${p}" "--enablerepo=psmgw-local")
                   pf_fix "Local package directory registered as a repository: ${p} (dnf --repofrompath)"
               else
                   pf_fix "Local package directory: ${p} - the RPMs dnf reports missing are taken from it"
               fi ;;
            2) pf_warn "Continuing despite the dependency warning" ;;
            *) pf_stop "RPM dependencies cannot be resolved" ;;
        esac
    elif grep -qiE 'already installed|Total download size|Installed size|Upgrading|Installing|Operation aborted' <<<"${out}"; then
        pf_ok "dnf resolves every dependency of $(basename "${RPM_FILE}")"
    else
        pf_warn "Could not confirm dependency resolution - see the dnf output in the log"
    fi
}

# =============================================================================
# PRE-FLIGHT FOR THE UPGRADE
# =============================================================================
# Runs immediately after the operator chooses "upgrade", before any question.
preflight_upgrade_early() {
    PF_OK=0; PF_WARN=0; PF_STOP=0
    log "STEP" "========== PRE-FLIGHT 1/2: state of this server =========="
    echo "${CYAN}${BOLD}-- PRE-FLIGHT 1/2: server state (nothing changed yet) --${NC}"

    pf_tools
    pf_files_upgrade_base
    pf_detect_required_servlet
    pf_state_upgrade
    pf_tomcat_compat
    pf_config_upgrade
    pf_packages_base
    preflight_verdict "1/2"
}

# Runs after the menus: only the checks that depend on the chosen options.
preflight_upgrade_choices() {
    log "STEP" "========== PRE-FLIGHT 2/2: what your selections need =========="
    echo "${CYAN}${BOLD}-- PRE-FLIGHT 2/2: what the selected options require --${NC}"

    pf_files_upgrade_choices
    [[ "${RUN_MODE}" == "certs" ]] || pf_hardening_state   # a certificates run hardens nothing
    pf_packages_choices
    preflight_verdict "2/2"
}

# ------------------------------------------------------------------- files --
pf_files_upgrade_base() {
    pf_head "Installation files in ${INSTALL_DIR}"
    local c p arr=()

    # Repair may legitimately run without a package file: the operator chose
    # to fix Tomcat / connector / keystore only. Do not nag for an RPM then.
    if [[ "${RUN_MODE}" != "upgrade" && ! -f "${RPM_FILE}" && "${R_OPT_RPM}" == "no" ]]; then
        pf_info "Repair without an RPM - the package reinstall is skipped by choice"
    fi

    while [[ ! -f "${RPM_FILE}" ]]; do
        [[ "${RUN_MODE}" != "upgrade" && "${R_OPT_RPM}" == "no" ]] && break
        pf_warn "CARKpsmgw RPM not found in ${INSTALL_DIR}"
        c="$(pf_choose "Where is the new CARKpsmgw RPM?" \
             "Specify the .rpm file or the directory containing it" \
             "Search the filesystem for CARKpsmgw-*.rpm" \
             "Abort")"
        case "${c}" in
            1) p="$(pf_ask_path "Path to CARKpsmgw-<version>.rpm or to its directory")" || { pf_stop "No RPM to upgrade to"; break; } ;;
            2) p="$(pf_search_file 'CARKpsmgw-*.rpm')" || { pf_stop "No RPM found"; break; } ;;
            *) pf_stop "No RPM to upgrade to"; break ;;
        esac
        if [[ -d "${p}" ]]; then
            arr=(); find_files "${p}" 'CARKpsmgw-*.rpm' arr
            [[ ${#arr[@]} -gt 0 ]] && { RPM_FILE="${arr[0]}"; INSTALL_DIR="${p}"; }
        elif [[ -f "${p}" ]]; then
            RPM_FILE="${p}"; INSTALL_DIR="$(dirname "${p}")"
        fi
        if [[ -f "${RPM_FILE}" ]]; then
            UPG_NEW_VER="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "${RPM_FILE}" 2>/dev/null || true)"
            [[ -z "${UPG_NEW_VER}" ]] && UPG_NEW_VER="$(basename "${RPM_FILE}" | sed -E 's/^CARKpsmgw-([0-9.]*[0-9]).*/\1/')"
            CARK_VERSION="${UPG_NEW_VER}"
            [[ -f "${INSTALL_DIR}/RPM-GPG-KEY-CyberArk" ]] && { GPG_KEY_FILE="${INSTALL_DIR}/RPM-GPG-KEY-CyberArk"; HAS_GPG_KEY=true; }
            pf_fix "RPM: $(basename "${RPM_FILE}") -> version ${UPG_NEW_VER}"
        fi
    done
    [[ -f "${RPM_FILE}" ]] && pf_ok "CARKpsmgw RPM: $(basename "${RPM_FILE}")  ->  version ${UPG_NEW_VER}"

    ${HAS_GPG_KEY} && pf_ok "RPM-GPG-KEY-CyberArk found - the signature will be verified" \
                   || pf_warn "RPM-GPG-KEY-CyberArk missing - the signature will NOT be verified"

    if [[ -n "${PSMGWPARMS_SAMPLE}" && -f "${PSMGWPARMS_SAMPLE}" ]]; then
        local ekey
        ekey="$(grep -oE '^[[:space:]]*#?[[:space:]]*Accept[A-Za-z]*EULA' "${PSMGWPARMS_SAMPLE}" 2>/dev/null \
                | sed -E 's/^[[:space:]]*#?[[:space:]]*//' | sort -u | tr '\n' ' ')"
        if [[ -n "${ekey}" ]]; then
            pf_ok "psmgwparms.sample: $(basename "${PSMGWPARMS_SAMPLE}") (EULA parameter: ${ekey%% })"
        else
            pf_warn "psmgwparms.sample has no Accept*EULA parameter - both known names will be written"
        fi
    else
        pf_info "psmgwparms.sample absent - one will be generated from the live configuration"
    fi
    if [[ -n "${TOMCAT_UPG_ARCHIVE}" && -f "${TOMCAT_UPG_ARCHIVE}" ]]; then
        pf_info "Tomcat archive available: $(basename "${TOMCAT_UPG_ARCHIVE}") (used only if you choose the Tomcat upgrade)"
    fi
    return 0
}

pf_files_upgrade_choices() {
    pf_head "Files required by the selected options"
    local c p

    # --- Tomcat archive, only if the Tomcat step was selected ----------------
    if [[ "${DO_TOMCAT}" == "yes" ]]; then
        local tc_want="${REQ_TOMCAT_MAJOR:-9}"
        while [[ ! -f "${TOMCAT_UPG_ARCHIVE}" ]]; do
            pf_warn "Tomcat upgrade selected but the archive was not found (the webapp needs major ${tc_want})"
            c="$(pf_choose "Tomcat archive:" \
                 "Specify the path to apache-tomcat-*.tar.gz" \
                 "Search the filesystem for it" \
                 "Download Tomcat ${tc_want} from apache.org" \
                 "Skip the Tomcat upgrade in this run")"
            case "${c}" in
                1) TOMCAT_UPG_ARCHIVE="$(pf_ask_path "Path to apache-tomcat-<version>.tar.gz")" || TOMCAT_UPG_ARCHIVE="" ;;
                2) TOMCAT_UPG_ARCHIVE="$(pf_search_file 'apache-tomcat-*.tar.gz')" || TOMCAT_UPG_ARCHIVE="" ;;
                3) TOMCAT_UPG_ARCHIVE="$(ask_tomcat_download "${tc_want}")" || TOMCAT_UPG_ARCHIVE="" ;;
                *) DO_TOMCAT="no"; TOMCAT_UPG_ARCHIVE=""
                   pf_warn "Tomcat upgrade disabled - only the CyberArk component will be upgraded"
                   break ;;
            esac
            [[ -f "${TOMCAT_UPG_ARCHIVE}" ]] && pf_fix "Tomcat archive: ${TOMCAT_UPG_ARCHIVE}"
        done
        if [[ "${DO_TOMCAT}" == "yes" && -f "${TOMCAT_UPG_ARCHIVE}" ]]; then
            pf_ok "Tomcat archive: $(basename "${TOMCAT_UPG_ARCHIVE}")"
            pf_tomcat_archive_check "${TOMCAT_UPG_ARCHIVE}" TOMCAT_UPG_ARCHIVE
            if [[ -n "${TOMCAT_UPG_ARCHIVE}" ]] && tar tzf "${TOMCAT_UPG_ARCHIVE}" >/dev/null 2>&1; then
                pf_ok "Tomcat archive is readable and not corrupted"
            else
                pf_warn "Tomcat archive is corrupted - tar cannot list it"
                c="$(pf_choose "Corrupted archive:" "Specify another archive" "Skip the Tomcat upgrade")"
                if [[ "${c}" == "1" ]]; then
                    TOMCAT_UPG_ARCHIVE="$(pf_ask_path "Path to a working apache-tomcat-*.tar.gz")" || { DO_TOMCAT=no; TOMCAT_UPG_ARCHIVE=""; }
                    [[ -f "${TOMCAT_UPG_ARCHIVE}" ]] && pf_fix "New archive: ${TOMCAT_UPG_ARCHIVE}"
                else
                    DO_TOMCAT="no"; TOMCAT_UPG_ARCHIVE=""; pf_warn "Tomcat upgrade disabled"
                fi
            fi
        fi
    else
        pf_info "Tomcat archive not needed (Tomcat upgrade not selected)"
    fi

    # --- vendor CIS hardening script (only when the vendor item is on) -------
    # The path is stored in HARDEN_SCRIPT; INSTALL_DIR is NOT rewritten,
    # because the local-RPM fallback of dnf_try depends on it.
    if [[ "${APPLY_HARDENING}" == "yes" && "${HARD_HOST_VENDOR}" == "yes" ]]; then
        [[ -z "${HARDEN_SCRIPT}" ]] && HARDEN_SCRIPT="$(find "${INSTALL_DIR}" -name 'harden*.sh' 2>/dev/null | head -1)"
        if [[ -n "${HARDEN_SCRIPT}" && -f "${HARDEN_SCRIPT}" ]]; then
            pf_ok "Vendor CIS script: ${HARDEN_SCRIPT}"
        else
            pf_warn "The vendor CIS item is selected but harden.sh was not found in ${INSTALL_DIR}"
            c="$(pf_choose "Vendor CIS script:" "Specify the path to harden.sh" "Turn the vendor item off (the individual controls still apply)")"
            if [[ "${c}" == "1" ]]; then
                HARDEN_SCRIPT="$(pf_ask_path "Path to harden.sh")" || HARDEN_SCRIPT=""
                [[ -n "${HARDEN_SCRIPT}" ]] && pf_fix "harden.sh: ${HARDEN_SCRIPT}" \
                                            || { HARD_HOST_VENDOR=no; pf_warn "Vendor CIS item disabled"; }
            else
                HARD_HOST_VENDOR="no"; pf_warn "Vendor CIS item disabled"
            fi
        fi
    fi

    # --- new certificate material, only if a replacement was ordered ---------
    if [[ "${DO_CERT_REPLACE}" == "yes" ]]; then
        case "${CERT_SOURCE}" in
            pfx)    [[ -f "${PFX_FILE}" ]] && pf_ok "New certificate (PFX): $(basename "${PFX_FILE}")" \
                                           || pf_stop "PFX file not found: ${PFX_FILE}" ;;
            crtkey) [[ -f "${SRC_CERT}" && -f "${SRC_KEY}" ]] \
                        && pf_ok "New certificate: $(basename "${SRC_CERT}") + $(basename "${SRC_KEY}")" \
                        || pf_stop "Certificate or key file not found" ;;
            self)   pf_warn "A self-signed certificate will be generated - test environments only" ;;
            *)      pf_warn "Certificate replacement selected but no source was collected"
                    if confirm "Collect the certificate now?"; then
                        upg_collect_new_certificate && pf_fix "Certificate material collected (${CERT_SOURCE})"
                    else
                        DO_CERT_REPLACE="no"; pf_warn "Certificate replacement disabled"
                    fi ;;
        esac
    else
        pf_info "Certificate files not needed (the current certificate is kept)"
    fi
    return 0
}

# ------------------------------------------------------- state of the host --
pf_state_upgrade() {
    pf_head "Current installation"
    local c p
    pf_ok "CARKpsmgw ${UPG_CUR_VER} is installed"

    # --- Tomcat home: the classic non-default path ---------------------------
    while [[ ! -f "${CATALINA_HOME}/lib/catalina.jar" ]]; do
        pf_warn "No Tomcat found at ${CATALINA_HOME} (lib/catalina.jar is missing)"
        c="$(pf_choose "Where is Tomcat?" \
             "Specify the real CATALINA_HOME" \
             "Search the filesystem for catalina.jar" \
             "Repair: deploy Tomcat from the archive into ${CATALINA_HOME}" \
             "Continue anyway (only the RPM will be upgraded)")"
        case "${c}" in
            1) p="$(pf_ask_path "Path to CATALINA_HOME (the directory containing conf/ and lib/)")" || p="" ;;
            2) p="$(pf_search_file 'catalina.jar')" && p="$(dirname "$(dirname "${p}")")" || p="" ;;
            3) if [[ -f "${TOMCAT_UPG_ARCHIVE}" ]]; then
                   DO_TOMCAT="yes"; UPG_TOMCAT_REPAIR=true
                   pf_fix "Tomcat will be deployed from $(basename "${TOMCAT_UPG_ARCHIVE}") into ${CATALINA_HOME}"
               else
                   pf_warn "No Tomcat archive available for the repair - select it in the previous step"
               fi
               break ;;
            *) pf_warn "Continuing without a verified Tomcat installation"; break ;;
        esac
        if [[ -n "${p}" && -f "${p}/lib/catalina.jar" ]]; then
            CATALINA_HOME="${p}"
            KEYSTORE="${CATALINA_HOME}/keystore"
            upg_parse_connector
            pf_fix "CATALINA_HOME: ${CATALINA_HOME}"
        elif [[ -n "${p}" ]]; then
            echo "${RED}  ${p} does not look like a Tomcat home (no lib/catalina.jar)${NC}"
        fi
    done
    [[ -f "${CATALINA_HOME}/lib/catalina.jar" ]] \
        && pf_ok "Tomcat found at ${CATALINA_HOME} (version ${UPG_TOMCAT_NUM:-unknown})"

    [[ -f /etc/systemd/system/tomcat.service ]] \
        && pf_ok "tomcat.service present (service account ${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP})" \
        || pf_warn "tomcat.service missing - it will be created from the template"

    if id "${UPG_TOMCAT_USER}" >/dev/null 2>&1; then
        pf_ok "Service account ${UPG_TOMCAT_USER} exists"
    else
        pf_warn "Service account ${UPG_TOMCAT_USER} does not exist"
        c="$(pf_choose "Tomcat service account:" \
             "Enter the account Tomcat really runs as" \
             "Create the ${UPG_TOMCAT_USER} account now" \
             "Continue anyway")"
        case "${c}" in
            1) printf '%b' "${YELLOW}  User name: ${NC}"; read -r p </dev/tty || p=""
               if id "${p}" >/dev/null 2>&1; then
                   UPG_TOMCAT_USER="${p}"; UPG_TOMCAT_GROUP="$(id -gn "${p}")"
                   pf_fix "Service account: ${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}"
               else pf_stop "User ${p} does not exist"; fi ;;
            2) if run "Create ${UPG_TOMCAT_USER}" useradd -m -s /sbin/nologin -k /dev/null -d "${CATALINA_HOME}" "${UPG_TOMCAT_USER}"; then
                   pf_fix "Created service account ${UPG_TOMCAT_USER}"
               else pf_stop "Could not create ${UPG_TOMCAT_USER}"; fi ;;
            *) pf_warn "Continuing without the ${UPG_TOMCAT_USER} account" ;;
        esac
    fi

    id psmgwuser >/dev/null 2>&1 \
        && pf_ok "Service account psmgwuser exists (owner of guacd)" \
        || pf_warn "psmgwuser not found - it is created by the RPM; certificate permissions will be set afterwards"

    if grep -q . < <(systemctl list-unit-files --no-pager --no-legend 'guacd*' 2>/dev/null) \
       || systemctl cat guacd >/dev/null 2>&1; then
        pf_ok "guacd unit is registered"
    else
        pf_warn "guacd unit not found - it will be (re)created by the RPM"
    fi

    systemctl is-active --quiet tomcat \
        && pf_ok "tomcat is running (it will be stopped during the upgrade)" \
        || pf_warn "tomcat is NOT running right now - worth understanding why before the upgrade"
    systemctl is-active --quiet guacd \
        && pf_ok "guacd is running (it will be stopped during the upgrade)" \
        || pf_warn "guacd is NOT running right now - worth understanding why before the upgrade"

    # --- current Java --------------------------------------------------------
    ${UPG_UNIT_JAVA_BAD} && pf_warn "JAVA_HOME in tomcat.service has no executable bin/java - Tomcat cannot start; this run corrects it (JVM found: ${UPG_JAVA_CUR_HOME:-none})"
    if [[ -n "${UPG_JAVA_CUR_HOME}" && -x "${UPG_JAVA_CUR_HOME}/bin/java" ]]; then
        pf_ok "Current Java ${UPG_JAVA_CUR_MAJOR}: ${UPG_JAVA_CUR_HOME}"
    else
        pf_warn "The current Java runtime could not be resolved"
        c="$(pf_choose "The old JVM is only needed to copy the trusted certificates into the new one." \
             "Specify the current JAVA_HOME" \
             "Continue: I will import the PVWA CA from a file instead" \
             "Continue anyway")"
        case "${c}" in
            1) p="$(pf_ask_path "Path to the current JAVA_HOME (the directory containing bin/java)")" || p=""
               if [[ -n "${p}" ]] && p="$(java_home_norm "${p}")"; then
                   UPG_JAVA_CUR_HOME="${p}"
                   UPG_JAVA_CUR_MAJOR="$(java_major_of "${p}/bin/java")"
                   UPG_JAVA_CUR_REAL="$(readlink -f "${p}/bin/java")"
                   UPG_JAVA_CUR_CACERTS="${p}/lib/security/cacerts"
                   [[ -f "${UPG_JAVA_CUR_CACERTS}" ]] || UPG_JAVA_CUR_CACERTS="${p}/jre/lib/security/cacerts"
                   UPG_JAVA_CUR_CACERTS_REAL="$(readlink -f "${UPG_JAVA_CUR_CACERTS}" 2>/dev/null || true)"
                   if [[ -z "${UPG_CACERTS_SNAP}" && -f "${UPG_JAVA_CUR_CACERTS}" && -d "${UPG_WORK_DIR}" ]]; then
                       UPG_CACERTS_SNAP="${UPG_WORK_DIR}/cacerts.pre"
                       cp "${UPG_JAVA_CUR_CACERTS}" "${UPG_CACERTS_SNAP}" 2>/dev/null || UPG_CACERTS_SNAP=""
                   fi
                   pf_fix "Current Java ${UPG_JAVA_CUR_MAJOR}: ${UPG_JAVA_CUR_HOME}"
               else pf_warn "Not a JDK/JRE directory - continuing without trust-store migration"; fi ;;
            2) p="$(pf_ask_path "Path to the PVWA CA certificate (.crt/.cer/.pem)")" || p=""
               if [[ -n "${p}" ]]; then CERT_PVWA_CA="${p}"; pf_fix "PVWA CA will be imported from ${p}"; fi ;;
            *) pf_warn "Continuing without trust-store migration" ;;
        esac
    fi
    [[ -f "${UPG_JAVA_CUR_CACERTS}" ]] \
        && pf_ok "Current JVM trust store: ${UPG_JAVA_CUR_CACERTS}" \
        || pf_warn "Current cacerts not found - trusted certificates cannot be copied automatically"
    return 0
}

# ------------------------------------------------ configuration and certs --
# The certificates the trust store holds once this run has done its imports:
# the entries of the aliases this run replaces leave it (trust_import puts the
# new file in their place), their new files come in, and so do the saved copies
# of aliases the store has lost. Sets PF_TRUST_REPL to the replaced aliases.
#   0 the run changes what the store holds | 1 it does not
PF_TRUST_REPL=""
pf_trust_after() {   # <store_dump dir> <out bundle> <scratch dir>
    local st="$1" out="$2" scr="$3" a f n nm fp skip i=0 changed=1 repl=() have=" "
    for a in jwt_endpoint_cert jwt_chain_ca jwt_intermediate_ca; do
        f="$(trust_new_file "${a}")"
        [[ -n "${f}" && -s "${f}" ]] && repl+=("${a}")
    done
    : > "${out}"
    while IFS=$'\t' read -r n nm fp; do
        have+="${nm} "
        skip=false
        for a in ${repl[@]+"${repl[@]}"}; do
            [[ "${nm}" == "${a}" || "${nm}" =~ ^${a}_[2-9]$ ]] && skip=true
        done
        ${skip} || cat "${st}/${n}.pem" >> "${out}" 2>/dev/null
    done < "${st}/index"
    for a in ${repl[@]+"${repl[@]}"}; do
        i=$((i+1)); pem_append "$(trust_new_file "${a}")" "${out}" "${scr}/new${i}"; changed=0
    done
    for f in "${TRUST_SAVE_DIR}"/*.pem; do
        [[ -s "${f}" ]] || continue
        a="$(basename "${f}" .pem)"
        [[ "${have}" == *" ${a} "* ]] && continue      # in the store: the store's own entry counts
        i=$((i+1)); pem_append "${f}" "${out}" "${scr}/sav${i}"; changed=0
    done
    PF_TRUST_REPL="${repl[*]-}"
    return ${changed}
}

# Is the chain PVWA serves right now accepted by the trust store Tomcat runs
# with - as it is, and as this run leaves it? A run that replaces a PVWA alias
# with a file of another CA would break a store that works now; that is caught
# here, before anything is stopped.
#   0 trusted | 1 settled here (fixed, or decided by the operator)
#   2 unresolved (a STOP is recorded)
#   3 could not be tested (no address, PVWA silent, store unreadable)
# Expects _PFCA (password of the current store) in the environment.
pf_pvwa_trust() {
    local kt tmp bundle after rc=0 arc=0 prc=0 c p a n=0 keep
    [[ -n "${UPG_PSMGW_ENDPOINT}" ]] || return 3
    kt="$(kt_of "${UPG_JAVA_CUR_HOME}")"
    tmp="$(mktemp -d)"; bundle="${tmp}/store.pem"; after="${tmp}/after.pem"
    if ! store_dump "${kt}" "${UPG_JAVA_CUR_CACERTS}" _PFCA "${tmp}/st"; then
        rm -rf "${tmp}"
        pf_info "The current trust store could not be listed - PVWA trust is tested in the final checks"
        return 3
    fi
    cat "${tmp}"/st/*.pem > "${bundle}" 2>/dev/null
    pvwa_trust_probe "${bundle}" "${UPG_PSMGW_ENDPOINT}" || rc=$?
    if [[ ${rc} -ge 3 ]]; then
        pf_info "The certificate chain of PVWA could not be read now - trust is tested in the final checks"
        rm -rf "${tmp}"; return 3
    fi

    # The same test against the store as this run leaves it.
    arc=${rc}
    if pf_trust_after "${tmp}/st" "${after}" "${tmp}/a0"; then
        arc=0; pvwa_trust_probe "${after}" "${UPG_PSMGW_ENDPOINT}" || arc=$?
        [[ ${arc} -ge 3 ]] && arc=${rc}
    fi

    if [[ ${rc} -ne 1 && ${arc} -eq 1 ]]; then
        # Trusted now, not after the run: a replacement file is not the CA of
        # the certificate PVWA serves.
        pf_warn "The trust store accepts the chain ${PVWA_HOST}:${PVWA_PORT} serves now, but would NOT after this run: the file given for ${PF_TRUST_REPL// /, } is not the CA of the current PVWA certificate"
        pf_info "PVWA certificate: ${PVWA_LEAF}"
        pf_info "Issued by:        ${PVWA_ISSUER:-?}"
        c="$(pf_choose "Replacing ${PF_TRUST_REPL// /, } with that file would break JWT validation." \
             "Keep the entries that work now - the replacement is dropped" \
             "Replace anyway (no session opens until PVWA has a certificate of the new CA)")"
        if [[ "${c}" != "1" ]]; then
            pf_warn "Replacing ${PF_TRUST_REPL// /, } anyway - PVWA will not be trusted after this run"
            rm -rf "${tmp}"; return 1
        fi
        keep="${PF_TRUST_REPL}"
        for a in ${keep}; do
            case "${a}" in
                jwt_endpoint_cert)   CERT_PVWA_CA=""; R_OPT_CERT_PVWA="no" ;;
                jwt_chain_ca)        CERT_ROOT_CA=""; R_OPT_CERT_ROOT="no" ;;
                jwt_intermediate_ca) CERT_INT_CA="";  R_OPT_CERT_INT="no" ;;
            esac
        done
        pf_fix "The replacement of ${keep// /, } is dropped - the trust store entries that work now are kept"
        arc=${rc}
        pf_trust_after "${tmp}/st" "${after}" "${tmp}/a1" || cp "${bundle}" "${after}"
        if [[ ${rc} -eq 0 ]]; then rm -rf "${tmp}"; return 1; fi
    fi

    if [[ ${rc} -eq 1 ]]; then
        # Not trusted as the store is now.
        if [[ ${arc} -eq 0 || ${arc} -eq 2 ]]; then
            pf_warn "The trust store as it is now does NOT accept the chain ${PVWA_HOST}:${PVWA_PORT} serves; the certificates this run imports or puts back make it accepted"
            [[ ${arc} -eq 2 ]] && rc=2 || { rm -rf "${tmp}"; return 1; }
        else
            pf_warn "The JVM does NOT trust the chain ${PVWA_HOST}:${PVWA_PORT} serves - JWT validation fails with PKIX and no session opens"
            pf_info "PVWA certificate: ${PVWA_LEAF}"
            pf_info "Issued by:        ${PVWA_ISSUER:-?}"
            [[ -n "${PF_TRUST_REPL}" ]] && pf_info "The file(s) given for ${PF_TRUST_REPL// /, } do not make it trusted either"
            while :; do
                c="$(pf_choose "The CA that signed the CURRENT PVWA certificate must be in the trust store." \
                     "Point at that CA file - it is imported as jwt_endpoint_cert" \
                     "Continue without it")"
                [[ "${c}" == "1" ]] || break
                p="$(pf_ask_path "CA certificate that issued the PVWA certificate (PEM or DER)")" || break
                keep="${CERT_PVWA_CA}"; CERT_PVWA_CA="${p}"; n=$((n+1))
                pf_trust_after "${tmp}/st" "${after}" "${tmp}/b${n}" || cp "${bundle}" "${after}"
                prc=0; pvwa_trust_probe "${after}" "${UPG_PSMGW_ENDPOINT}" || prc=$?
                if [[ ${prc} -eq 0 || ${prc} -eq 2 ]]; then
                    pf_fix "PVWA CA: ${p} completes the chain - it is imported as jwt_endpoint_cert before the start"
                    [[ ${prc} -eq 2 ]] && { rc=2; break; }
                    rm -rf "${tmp}"; return 1
                fi
                CERT_PVWA_CA="${keep}"
                echo "${RED}  ${p} does not complete the chain of ${PVWA_HOST} - the issuer needed is: ${PVWA_ISSUER:-?}${NC}"
            done
            if [[ ${rc} -ne 2 ]]; then
                rm -rf "${tmp}"
                pf_stop "PVWA is not trusted by the JVM trust store - the CA of the current PVWA certificate is needed (issuer: ${PVWA_ISSUER:-?})"
                return 2
            fi
        fi
    fi

    case "${rc}" in
        0)  if [[ -n "${PF_TRUST_REPL}" ]]; then
                pf_ok "The JVM trust store accepts the chain ${PVWA_HOST}:${PVWA_PORT} serves, now and with the file(s) given for ${PF_TRUST_REPL// /, }; the certificate is issued for that name"
            else
                pf_ok "The JVM trust store accepts the chain ${PVWA_HOST}:${PVWA_PORT} serves, and the certificate is issued for that name"
            fi
            rm -rf "${tmp}"; return 0 ;;
        2)  pf_warn "The PVWA certificate is not issued for ${PVWA_HOST} (it covers: ${PVWA_SAN:-no SAN entries}) - Java rejects it and JWT validation fails"
            c="$(pf_choose "EndPointAddress must use a name the PVWA certificate covers." \
                 "Enter another PVWA address now" \
                 "Continue without changing it")"
            if [[ "${c}" == "1" ]]; then
                NEW_PVWA_ADDRESS=""
                if certs_ask_endpoint; then
                    [[ -s "${after}" ]] || cp "${bundle}" "${after}"
                    prc=0; pvwa_trust_probe "${after}" "${UPG_PSMGW_ENDPOINT}" || prc=$?
                    if [[ ${prc} -eq 0 ]]; then
                        pf_fix "EndPointAddress ${UPG_PSMGW_ENDPOINT}: the certificate covers this name and the chain is trusted"
                        rm -rf "${tmp}"; return 1
                    fi
                    pf_warn "With ${UPG_PSMGW_ENDPOINT} the PVWA check still fails"
                fi
            fi
            rm -rf "${tmp}"
            pf_stop "EndPointAddress uses a name the PVWA certificate does not cover (it covers: ${PVWA_SAN:-no SAN entries})"
            return 2 ;;
    esac
    rm -rf "${tmp}"
    return 3
}

pf_config_upgrade() {
    pf_head "Configuration and certificates"
    local c p

    # --- psmgw.conf / guacd.conf may sit somewhere else ----------------------
    if [[ ! -f "${WEBAPP_CONF}" ]]; then
        pf_warn "psmgw.conf not found at ${WEBAPP_CONF}"
        c="$(pf_choose "Webapp configuration:" "Specify the path to psmgw.conf" "Search for it" "Continue (the RPM will create it)")"
        case "${c}" in
            1) p="$(pf_ask_path "Path to psmgw.conf")" || p="" ;;
            2) p="$(pf_search_file 'psmgw.conf' /etc /opt /var)" || p="" ;;
            *) p="" ;;
        esac
        if [[ -n "${p}" && -f "${p}" ]]; then
            WEBAPP_CONF="${p}"
            UPG_PSMGW_TARGET="$(conf_get "${WEBAPP_CONF}" TargetCommunicationType)"
            UPG_PSMGW_INTERNAL="$(conf_get "${WEBAPP_CONF}" InternalCommunicationType)"
            UPG_PSMGW_ENDPOINT="$(conf_get "${WEBAPP_CONF}" EndPointAddress)"
            [[ -n "${UPG_PSMGW_TARGET}"   ]] && UPG_PSMGW_TARGET_SET=true
            [[ -n "${UPG_PSMGW_INTERNAL}" ]] && UPG_PSMGW_INTERNAL_SET=true
            TARGET_COMM="${UPG_PSMGW_TARGET:-RDP}"; INTERNAL_COMM="${UPG_PSMGW_INTERNAL:-TLS}"
            pf_fix "psmgw.conf: ${WEBAPP_CONF}"
        fi
    else
        pf_ok "psmgw.conf: ${WEBAPP_CONF}"
    fi

    if [[ ! -f "${GUACD_CONF}" ]]; then
        pf_warn "guacd.conf not found at ${GUACD_CONF}"
        c="$(pf_choose "guacd configuration:" "Specify the path to guacd.conf" "Search for it" "Continue (the RPM will create it)")"
        case "${c}" in
            1) p="$(pf_ask_path "Path to guacd.conf")" || p="" ;;
            2) p="$(pf_search_file 'guacd.conf' /etc /opt /var)" || p="" ;;
            *) p="" ;;
        esac
        if [[ -n "${p}" && -f "${p}" ]]; then
            GUACD_CONF="${p}"
            UPG_GUAC_CERT="$(conf_get "${GUACD_CONF}" server_certificate)"
            UPG_GUAC_KEY="$(conf_get "${GUACD_CONF}" server_key)"
            pf_fix "guacd.conf: ${GUACD_CONF}"
        fi
    else
        pf_ok "guacd.conf: ${GUACD_CONF}"
    fi

    # --- SSL connector --------------------------------------------------------
    if [[ -n "${UPG_CONNECTOR_FILE}" && -f "${UPG_CONNECTOR_FILE}" ]]; then
        pf_ok "SSL connector read from server.xml (port ${CONNECTOR_PORT}) and saved for reuse"
    elif [[ "${DO_TOMCAT}" != "no" ]]; then
        pf_warn "No SSL connector found in server.xml - replacing Tomcat would leave the gateway without TLS"
        c="$(pf_choose "Connector:" \
             "Specify another server.xml to copy the connector from" \
             "Repair: build a new connector from the keystore path and password" \
             "Skip the Tomcat upgrade in this run")"
        case "${c}" in
            1) p="$(pf_ask_path "Path to a server.xml containing the working connector")" || p=""
               if [[ -n "${p}" ]]; then
                   local save="${CATALINA_HOME}"; CATALINA_HOME="$(dirname "$(dirname "${p}")")"
                   upg_parse_connector; CATALINA_HOME="${save}"
                   [[ -n "${UPG_CONNECTOR_FILE}" ]] && pf_fix "Connector taken from ${p}" \
                                                    || pf_warn "No connector in ${p} either"
               fi ;;
            2) UPG_CONNECTOR_REBUILD=true; pf_fix "A standard SSL connector will be generated on port ${CONNECTOR_PORT}" ;;
            *) DO_TOMCAT="no"; pf_warn "Tomcat upgrade disabled - server.xml stays untouched" ;;
        esac
    else
        pf_warn "No SSL connector found in server.xml - check how TLS is terminated for this gateway"
    fi

    # --- keystore -------------------------------------------------------------
    while [[ -z "${KEYSTORE}" || ! -f "${KEYSTORE}" ]]; do
        pf_warn "Keystore not found: ${KEYSTORE:-<not set in server.xml>}"
        c="$(pf_choose "The keystore is what Tomcat serves TLS from. Where is it?" \
             "Specify the path to the keystore" \
             "Search the filesystem for it" \
             "Repair: build a new keystore from a certificate (PFX or CRT+KEY)" \
             "Continue anyway")"
        case "${c}" in
            1) KEYSTORE="$(pf_ask_path "Path to the keystore file")" || KEYSTORE="" ;;
            2) KEYSTORE="$(pf_search_file 'keystore*' /opt /etc /var /home)" || KEYSTORE="" ;;
            3) if upg_collect_new_certificate; then
                   DO_CERT_REPLACE="yes"; KEYSTORE="${CATALINA_HOME}/keystore"
                   pf_fix "A new keystore will be created at ${KEYSTORE}"
               else
                   pf_warn "No certificate material collected"
               fi
               break ;;
            *) pf_warn "Continuing without a verified keystore - Tomcat may fail to start"; break ;;
        esac
        [[ -n "${KEYSTORE}" && -f "${KEYSTORE}" ]] && { UPG_KEYSTORE="${KEYSTORE}"; pf_fix "Keystore: ${KEYSTORE}"; }
    done

    if [[ -n "${KEYSTORE}" && -f "${KEYSTORE}" ]]; then
        pf_ok "Keystore in place: ${KEYSTORE}"
        pf_keystore_password
    fi

    # --- guacd TLS material ---------------------------------------------------
    if [[ "${INTERNAL_COMM}" == "TLS" ]]; then
        if [[ -n "${UPG_GUAC_CERT}" && -f "${UPG_GUAC_CERT}" && -n "${UPG_GUAC_KEY}" && -f "${UPG_GUAC_KEY}" ]]; then
            pf_ok "guacd TLS material present: ${UPG_GUAC_CERT} + ${UPG_GUAC_KEY}"
        elif [[ "${DO_CERT_REPLACE}" == "yes" ]]; then
            pf_info "guacd TLS material will be regenerated together with the new certificate"
        else
            pf_warn "InternalCommunicationType=TLS but the certificate/key from guacd.conf is missing"
            c="$(pf_choose "guacd needs a certificate and an unencrypted key:" \
                 "Specify the paths to the certificate and the key" \
                 "Repair: create them from a certificate (PFX or CRT+KEY)" \
                 "Switch InternalCommunicationType to Normal (test environments only)" \
                 "Continue anyway")"
            case "${c}" in
                1) p="$(pf_ask_path "Path to the certificate (.crt/.pem)")" || p=""
                   [[ -n "${p}" ]] && UPG_GUAC_CERT="${p}"
                   p="$(pf_ask_path "Path to the unencrypted key (.pem)")" || p=""
                   [[ -n "${p}" ]] && UPG_GUAC_KEY="${p}"
                   [[ -f "${UPG_GUAC_CERT}" && -f "${UPG_GUAC_KEY}" ]] \
                       && pf_fix "guacd TLS material: ${UPG_GUAC_CERT} + ${UPG_GUAC_KEY}" \
                       || pf_stop "guacd TLS material still missing" ;;
                2) if upg_collect_new_certificate; then DO_CERT_REPLACE="yes"; pf_fix "guacd material will be generated"
                   else pf_stop "No certificate material collected"; fi ;;
                3) INTERNAL_COMM="Normal"; UPG_PSMGW_INTERNAL="Normal"; UPG_PSMGW_INTERNAL_SET=true
                   pf_warn "InternalCommunicationType set to Normal - traffic between the webapp and guacd is not encrypted" ;;
                *) pf_warn "Continuing - guacd may fail to start" ;;
            esac
        fi
    else
        pf_info "InternalCommunicationType=${INTERNAL_COMM} - no TLS material needed between webapp and guacd"
    fi

    # --- JWT endpoint ---------------------------------------------------------
    if [[ -z "${UPG_PSMGW_ENDPOINT}" ]]; then
        pf_warn "EndPointAddress is not set - the gateway cannot validate JWT"
        c="$(pf_choose "PVWA address for JWT validation:" "Enter it now" "Continue anyway")"
        if [[ "${c}" == "1" ]]; then
            printf '%b' "${YELLOW}  PVWA address (https://pvwa.company.com/PasswordVault): ${NC}"
            read -r p </dev/tty || p=""
            if [[ "${p}" =~ ^https?:// ]]; then
                UPG_PSMGW_ENDPOINT="${p}"; PVWA_ADDRESS="${p}"
                pf_fix "EndPointAddress: ${p} (it will be written to psmgw.conf)"
            else
                pf_stop "EndPointAddress is still not set"
            fi
        else
            pf_warn "Continuing without EndPointAddress - sessions will not work"
        fi
    else
        pf_ok "EndPointAddress: ${UPG_PSMGW_ENDPOINT}"
    fi
    if [[ -n "${UPG_PSMGW_ENDPOINT}" ]]; then
        local code
        code="$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 10 --max-time 15 "${UPG_PSMGW_ENDPOINT}" 2>/dev/null || true)"
        [[ -z "${code}" ]] && code="000"
        [[ "${code}" =~ ^(200|301|302|401|403)$ ]] \
            && pf_ok "PVWA answers (HTTP ${code}) - the JWT endpoint is reachable" \
            || pf_warn "PVWA did not answer (HTTP ${code}) - sessions will not work until it does"
    fi

    # --- trust store: does the JVM accept what PVWA serves right now? ---------
    # Missing aliases are put back before Tomcat starts (trust_apply, every
    # mode): webapp_guacd_cert from guacd.conf, the PVWA CA from the saved copy
    # or from a file named here. A store rebuilt by the OS shows up here first.
    # An alias being present proves nothing, though: after PVWA received a
    # certificate from another CA the old jwt_endpoint_cert is still in the
    # store and JWT validation fails with PKIX. So the chain PVWA serves is
    # verified against the CONTENT of the store, plus what this run imports.
    if [[ -x "$(kt_of "${UPG_JAVA_CUR_HOME}")" && -f "${UPG_JAVA_CUR_CACERTS}" ]]; then
        export _PFCA="${CACERTS_PASS}"
        [[ "${UPG_JAVA_CUR_CACERTS_REAL}" == /etc/pki/ca-trust/extracted/* ]] \
            && pf_info "The JVM trust store is generated by update-ca-trust (RHEL) - keytool imports are lost when the OS rebuilds it"
        local prc=0
        pf_pvwa_trust || prc=$?
        if "$(kt_of "${UPG_JAVA_CUR_HOME}")" -list -alias jwt_endpoint_cert -keystore "${UPG_JAVA_CUR_CACERTS}" \
                -storepass:env _PFCA >>"${LOG_FILE}" 2>&1; then
            pf_ok "PVWA CA (jwt_endpoint_cert) present in the current trust store"
        elif [[ -s "${TRUST_SAVE_DIR}/jwt_endpoint_cert.pem" ]]; then
            pf_warn "jwt_endpoint_cert is missing from the current trust store - it is put back from ${TRUST_SAVE_DIR} before the start"
        elif [[ ${prc} -eq 0 ]]; then
            pf_info "No jwt_endpoint_cert alias, but the store already trusts the PVWA chain (another alias or the system anchors)"
        elif [[ ${prc} -eq 3 ]]; then
            # PVWA could not be asked, so the content cannot be tested: the alias is all there is to go by.
            pf_warn "jwt_endpoint_cert is not in the current trust store - it may use a different alias"
            c="$(pf_choose "The PVWA CA must be in the trust store Tomcat runs with (JWT validation)." \
                 "Name the alias actually used" \
                 "Point at the PVWA CA file - it is imported as jwt_endpoint_cert" \
                 "Continue (PVWA does not answer now, so its chain cannot be tested)")"
            case "${c}" in
                1) printf '%b' "${YELLOW}  Alias name: ${NC}"; read -r p </dev/tty || p=""
                   [[ -n "${p}" ]] && { UPG_EXTRA_ALIASES+=("${p}"); pf_fix "Alias ${p} is kept and carried to a new JVM"; } ;;
                2) p="$(pf_ask_path "Path to the PVWA CA certificate")" || p=""
                   [[ -n "${p}" ]] && { CERT_PVWA_CA="${p}"; pf_fix "PVWA CA will be imported from ${p}"; } ;;
                *) pf_warn "Continuing without a known PVWA CA - see the trust checks at the end" ;;
            esac
        fi
        if [[ "${INTERNAL_COMM}" == "TLS" ]]; then
            "$(kt_of "${UPG_JAVA_CUR_HOME}")" -list -alias webapp_guacd_cert -keystore "${UPG_JAVA_CUR_CACERTS}" \
                -storepass:env _PFCA >>"${LOG_FILE}" 2>&1 \
                && pf_ok "Gateway certificate (webapp_guacd_cert) present in the current trust store" \
                || pf_warn "webapp_guacd_cert is missing from the current trust store - it is re-imported from guacd.conf before the start"
        fi
        unset _PFCA
    fi

    # --- PSM CA for RDP-over-TLS ---------------------------------------------
    if [[ "${TARGET_COMM}" == "TLS" ]]; then
        local osdir links
        osdir="$(openssl version -d 2>/dev/null | sed -E 's/.*"(.*)".*/\1/')"; [[ -z "${osdir}" ]] && osdir="/etc/pki/tls"
        links="$(find "${osdir}/certs" -maxdepth 1 -name '*.0' 2>/dev/null | wc -l)"
        if [[ "${links}" -gt 0 ]]; then
            pf_ok "PSM CA hash symlinks present in ${osdir}/certs (${links})"
        else
            pf_warn "TargetCommunicationType=TLS but there is no CA hash symlink in ${osdir}/certs"
            c="$(pf_choose "guacd verifies the PSM certificate against this directory." \
                 "Point at the PSM CA file - the symlink will be created" \
                 "Continue anyway")"
            if [[ "${c}" == "1" ]]; then
                p="$(pf_ask_path "Path to the PSM CA (.pem/.cer/.crt)")" || p=""
                [[ -n "${p}" ]] && { PSM_CA_FILE="${p}"; pf_fix "PSM CA: ${p} (the symlink is created during the upgrade)"; }
            else
                pf_warn "Continuing - RDP-over-TLS to PSM may fail"
            fi
        fi
    fi
    return 0
}

# Verify (and if needed correct) the keystore password.
pf_keystore_password() {
    local kt c p
    kt="$(kt_of "${UPG_JAVA_CUR_HOME}")"
    [[ -x "${kt}" ]] || kt="$(command -v keytool || true)"
    if [[ -z "${kt}" || ! -x "${kt}" ]]; then
        pf_warn "keytool not available - the keystore could not be tested"; return 0
    fi
    if [[ -z "${UPG_KEYSTORE_PASS}" ]]; then
        pf_warn "No keystore password found in server.xml (a nested SSLHostConfig, or an external secret?)"
        c="$(pf_choose "Keystore password:" "Enter it now (used only to verify the keystore)" "Skip the test")"
        if [[ "${c}" == "1" ]]; then
            printf '%b' "${YELLOW}  Keystore password: ${NC}"; read -rs UPG_KEYSTORE_PASS </dev/tty; echo ""
        else
            pf_info "Keystore test skipped"; return 0
        fi
    fi
    local tries=0
    while [[ ${tries} -lt 3 ]]; do
        export _PFKS="${UPG_KEYSTORE_PASS}"
        if "${kt}" -list -keystore "${KEYSTORE}" -storepass:env _PFKS >>"${LOG_FILE}" 2>&1; then
            pf_ok "The keystore opens with this password"
            local kend kdays
            kend="$("${kt}" -list -v -keystore "${KEYSTORE}" -storepass:env _PFKS 2>/dev/null \
                    | sed -nE 's/.*until: (.*)$/\1/p' | head -1)"
            if [[ -n "${kend}" ]]; then
                kdays=$(( ( $(date -d "${kend}" +%s 2>/dev/null || echo 0) - $(date +%s) ) / 86400 ))
                if   [[ "${kdays}" -lt 0  ]]; then
                    pf_warn "The gateway certificate EXPIRED on ${kend}"
                    c="$(pf_choose "An expired certificate means browsers refuse the gateway." \
                         "Replace the certificate as part of this upgrade" "Continue anyway")"
                    if [[ "${c}" == "1" ]] && upg_collect_new_certificate; then
                        DO_CERT_REPLACE="yes"; pf_fix "The certificate will be replaced during the upgrade"
                    fi
                elif [[ "${kdays}" -lt 30 ]]; then
                    pf_warn "The gateway certificate expires in ${kdays} days (${kend})"
                else
                    pf_ok "Gateway certificate valid for ${kdays} more days (${kend})"
                fi
            fi
            unset _PFKS; return 0
        fi
        unset _PFKS
        tries=$((tries+1))
        pf_warn "The keystore does not open with this password (attempt ${tries}/3)"
        c="$(pf_choose "Tomcat uses this password to load the certificate." \
             "Enter another password" \
             "Repair: build a new keystore from a certificate" \
             "Continue anyway (Tomcat may fail to serve TLS)")"
        case "${c}" in
            1) printf '%b' "${YELLOW}  Keystore password: ${NC}"; read -rs UPG_KEYSTORE_PASS </dev/tty; echo "" ;;
            2) if upg_collect_new_certificate; then
                   DO_CERT_REPLACE="yes"; pf_fix "A new keystore will be created during the upgrade"
               else pf_stop "The keystore cannot be opened"; fi
               return 0 ;;
            *) pf_warn "Continuing with an unverified keystore"; return 0 ;;
        esac
    done
    pf_stop "The keystore password could not be verified"
    return 0
}

# ------------------------------------------------- packages, repos, space ---
pf_packages_base() {
    pf_head "Packages, repositories and disk space"
    # Read-only report: the decision about Java is made in the menu afterwards.
    local base pkg jdirs=() arr=() d
    base="$(java_pkg_base "${JAVA_MAJOR}")"; pkg="${base}-headless"
    while IFS= read -r -d '' d; do jdirs+=("$d"); done \
        < <(find /usr/lib/jvm -maxdepth 1 -name "$(java_dir_glob "${JAVA_MAJOR}")" -print0 2>/dev/null)
    # The RPM dependency is a MINIMUM: a newer JVM is fine, a downgrade is not.
    if [[ -n "${UPG_JAVA_CUR_MAJOR}" && "${UPG_JAVA_CUR_MAJOR}" =~ ^[0-9]+$ ]] \
       && [[ "${JAVA_MAJOR}" =~ ^[0-9]+$ ]] && [[ "${UPG_JAVA_CUR_MAJOR}" -ge "${JAVA_MAJOR}" ]]; then
        pf_ok "The package needs Java ${JAVA_MAJOR} or later; this host runs Java ${UPG_JAVA_CUR_MAJOR} - no change needed"
    elif rpm -q "${pkg}" >/dev/null 2>&1 || rpm -q "${base}" >/dev/null 2>&1 || [[ ${#jdirs[@]} -gt 0 ]]; then
        pf_warn "The package needs Java ${JAVA_MAJOR} or later (currently ${UPG_JAVA_CUR_MAJOR:-?}) - a suitable JDK is already installed"
    elif repo_has_pkg "${pkg}" || repo_has_pkg "${base}"; then
        pf_warn "The package needs Java ${JAVA_MAJOR} or later (currently ${UPG_JAVA_CUR_MAJOR:-?}) - ${pkg} is available from the repositories"
    else
        mapfile -t arr < <(java_local_rpms "${INSTALL_DIR}" "${JAVA_MAJOR}")
        [[ ${#arr[@]} -gt 0 ]] \
            && pf_warn "The package needs Java ${JAVA_MAJOR} or later - found in ${INSTALL_DIR}: $(basename "${arr[0]}")" \
            || pf_warn "The package needs Java ${JAVA_MAJOR} or later (${pkg}): not installed, not in the repositories, not in ${INSTALL_DIR}"
    fi
    pf_dnf_resolve
    pf_need_space "/var" 500 "RPM installation and dnf cache"
    pf_clock
    if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null)" != "Disabled" ]]; then
        command -v semanage >/dev/null 2>&1 \
            && pf_info "SELinux $(getenforce 2>/dev/null) - bin_t for Tomcat bin/ is set as a semanage rule (persistent)" \
            || pf_warn "SELinux $(getenforce 2>/dev/null) but semanage is missing (policycoreutils-python-utils) - bin_t is set with chcon and lost on a relabel"
    fi
    return 0
}

# Java <-> Tomcat: the JVM this run leaves Tomcat on must be new enough for the
# Tomcat that will run (tomcat.apache.org: 9.0 -> 8+, 10.1 -> 11+, 11.0 -> 17+).
pf_java_tomcat() {
    local jm tv need
    if [[ "${DO_JAVA}" == "yes" || "${RUN_MODE}" == "install" ]]; then jm="${JAVA_MAJOR}"; else jm="${UPG_JAVA_CUR_MAJOR}"; fi
    tv="$(tomcat_target_version)"; need="$(tomcat_java_min "${tv}")"
    [[ "${jm}" =~ ^[0-9]+$ && -n "${need}" ]] || return 0
    if [[ "${jm}" -ge "${need}" ]]; then
        pf_ok "Java ${jm} can run Tomcat ${tv} (Tomcat ${tv%.*} needs Java ${need} or later)"
    else
        pf_stop "Tomcat ${tv} needs Java ${need} or later, Tomcat would stay on Java ${jm} and not start - update Java or take another Tomcat archive"
    fi
}

pf_packages_choices() {
    pf_head "Packages and disk space for the selected options"
    pf_java_tomcat
    [[ "${DO_JAVA}" == "yes" ]] && pf_java_available \
                                || pf_info "Java stays at version ${UPG_JAVA_CUR_MAJOR:-current} - no package needed"
    if [[ "${DO_TOMCAT}" == "yes" && -f "${TOMCAT_UPG_ARCHIVE}" ]]; then
        local asz need
        asz="$(( $(stat -c %s "${TOMCAT_UPG_ARCHIVE}" 2>/dev/null || echo 0) / 1048576 ))"
        need=$(( asz * 4 + 200 )); [[ "${need}" -lt 400 ]] && need=400
        pf_need_space "${CATALINA_HOME}" "${need}" "Tomcat (new tree plus the old one kept for rollback)"
    fi
    [[ "${DO_JAVA}" == "yes" ]] && pf_need_space "/usr/lib/jvm" 600 "New JDK"
    return 0
}

# =============================================================================
# PRE-FLIGHT FOR A FRESH INSTALLATION
# =============================================================================
preflight_install() {
    PF_OK=0; PF_WARN=0; PF_STOP=0
    log "STEP" "========== PRE-FLIGHT CHECK =========="
    echo "${CYAN}${BOLD}-- PRE-FLIGHT: nothing changed yet --${NC}"
    local c p

    pf_tools
    # The servlet namespace was already read in find_install_files (it had to
    # be, to pick the right Tomcat archive); just restate the result here.
    case "${REQ_SERVLET}" in
        jakarta) pf_ok "Webapp servlet namespace: jakarta${REQ_SERVLET_VER:+ ${REQ_SERVLET_VER}} -> Tomcat ${REQ_TOMCAT_MAJOR}" ;;
        javax)   pf_ok "Webapp servlet namespace: javax${REQ_SERVLET_VER:+ ${REQ_SERVLET_VER}} -> Tomcat ${REQ_TOMCAT_MAJOR}" ;;
        *)       pf_info "Servlet namespace of guac.war unknown - assuming the documented Tomcat ${REQ_TOMCAT_MAJOR:-9}" ;;
    esac

    pf_head "Installation files in ${INSTALL_DIR}"
    [[ -f "${RPM_FILE}" ]]       && pf_ok "CARKpsmgw RPM: $(basename "${RPM_FILE}") (version ${CARK_VERSION})" \
                                 || pf_stop "CARKpsmgw RPM not found"
    if [[ -f "${TOMCAT_ARCHIVE}" ]]; then
        pf_ok "Tomcat archive: $(basename "${TOMCAT_ARCHIVE}")"
        pf_tomcat_archive_check "${TOMCAT_ARCHIVE}" TOMCAT_ARCHIVE
        tar tzf "${TOMCAT_ARCHIVE}" >/dev/null 2>&1 && pf_ok "Tomcat archive is readable and not corrupted" \
                                                    || pf_stop "Tomcat archive is corrupted"
    else
        pf_stop "Tomcat archive not found"
    fi
    [[ -f "${PSMGWPARMS_SAMPLE}" ]] && pf_ok "psmgwparms: $(basename "${PSMGWPARMS_SAMPLE}")" \
                                    || pf_info "psmgwparms.sample absent - a minimal one is generated (EULA + deployment parameters)"
    ${HAS_GPG_KEY} && pf_ok "RPM-GPG-KEY-CyberArk found - the signature will be verified" \
                   || pf_warn "RPM-GPG-KEY-CyberArk missing - the signature will NOT be verified"
    case "${CERT_SOURCE}" in
        pfx)    [[ -f "${PFX_FILE}" ]] && pf_ok "Gateway certificate (PFX): $(basename "${PFX_FILE}")" \
                                       || pf_stop "PFX file not found" ;;
        crtkey) [[ -f "${SRC_CERT}" && -f "${SRC_KEY}" ]] \
                    && pf_ok "Gateway certificate: $(basename "${SRC_CERT}") + $(basename "${SRC_KEY}")" \
                    || pf_stop "Certificate or key file not found" ;;
        self)   pf_warn "A self-signed certificate will be generated - test environments only" ;;
    esac
    if [[ -n "${CERT_PVWA_CA}" && -f "${CERT_PVWA_CA}" ]]; then
        pf_ok "PVWA CA for JWT: $(basename "${CERT_PVWA_CA}")"
    else
        pf_warn "PVWA CA certificate missing - without it JWT validation fails and no session will start"
        c="$(pf_choose "PVWA CA:" "Specify the path to the CA file" "Search for it" "Continue anyway (import it manually later)")"
        case "${c}" in
            1) p="$(pf_ask_path "Path to the PVWA CA (.crt/.cer/.pem)")" || p="" ;;
            2) p="$(pf_search_file '*.crt' /root /home /opt /tmp)" || p="" ;;
            *) p="" ; pf_warn "Continuing without the PVWA CA - import it before the first session" ;;
        esac
        [[ -n "${p}" && -f "${p}" ]] && { CERT_PVWA_CA="${p}"; pf_fix "PVWA CA: ${p}"; }
    fi
    pf_hardening_state
    if [[ "${APPLY_HARDENING}" == "yes" && "${HARD_HOST_VENDOR}" == "yes" ]]; then
        [[ -z "${HARDEN_SCRIPT}" ]] && HARDEN_SCRIPT="$(find "${INSTALL_DIR}" -name 'harden*.sh' 2>/dev/null | head -1)"
        [[ -n "${HARDEN_SCRIPT}" && -f "${HARDEN_SCRIPT}" ]] \
            && pf_ok "Vendor CIS script: ${HARDEN_SCRIPT}" \
            || pf_warn "Vendor CIS item selected but harden.sh was not found - that item will be skipped"
    fi

    pf_head "State of this server"
    if rpm -q CARKpsmgw >/dev/null 2>&1; then
        pf_warn "CARKpsmgw $(rpm -q --qf '%{VERSION}' CARKpsmgw) is already installed - a fresh install overwrites its configuration"
    else
        pf_ok "CARKpsmgw is not installed - clean installation"
    fi
    if [[ -d "${CATALINA_HOME}" ]] && [[ -n "$(ls -A "${CATALINA_HOME}" 2>/dev/null)" ]]; then
        pf_warn "${CATALINA_HOME} is not empty - the Tomcat archive will be unpacked on top of it"
    else
        pf_ok "${CATALINA_HOME} is free"
    fi
    if command -v ss >/dev/null 2>&1; then
        grep -q ":${CONNECTOR_PORT}[[:space:]]" < <(ss -ltn 2>/dev/null) \
            && pf_warn "Port ${CONNECTOR_PORT}/tcp is already in use by another process" \
            || pf_ok "Port ${CONNECTOR_PORT}/tcp is free"
    fi
    pf_clock

    pf_head "Packages, repositories and disk space"
    pf_java_available
    pf_java_tomcat
    pf_dnf_resolve
    local asz need
    asz="$(( $(stat -c %s "${TOMCAT_ARCHIVE}" 2>/dev/null || echo 0) / 1048576 ))"
    need=$(( asz * 4 + 200 )); [[ "${need}" -lt 400 ]] && need=400
    pf_need_space "${CATALINA_HOME}" "${need}" "Tomcat"
    pf_need_space "/usr/lib/jvm" 600 "JDK"
    pf_need_space "/var" 500 "RPM installation and dnf cache"

    preflight_verdict
}

preflight_verdict() {
    local phase="${1:-}"
    echo ""
    echo "${CYAN}${BOLD}------------------------------------------------------------${NC}"
    [[ -n "${phase}" ]] && printf '  Pre-flight %s\n' "${phase}"
    printf '  Result:  %b%s passed%b  |  %b%s warning(s)%b  |  %b%s blocker(s)%b\n' \
        "${GREEN}" "${PF_OK}" "${NC}" "${YELLOW}" "${PF_WARN}" "${NC}" "${RED}" "${PF_STOP}" "${NC}"
    echo "${CYAN}${BOLD}------------------------------------------------------------${NC}"
    if [[ "${PF_STOP}" -gt 0 ]]; then
        echo ""
        echo "${RED}${BOLD}  ${PF_STOP} item(s) were left unresolved and would break the procedure part-way.${NC}"
        echo "${RED}  Every one of them was offered a way out and none was taken.${NC}"
        if [[ "${FORCE_PREFLIGHT}" == "yes" ]]; then
            log "WARN" "FORCE_PREFLIGHT=yes - continuing despite ${PF_STOP} unresolved item(s)"
            confirm "${RED}Continue anyway (lab / at your own risk)?${NC}" || { log "INFO" "Cancelled by user"; exit 0; }
        else
            echo "${RED}  Fix the items marked [STOP] and run the script again.${NC}"
            echo "${RED}  To override in a lab: FORCE_PREFLIGHT=yes bash $0${NC}"
            echo ""
            die "Aborted by the pre-flight check. Nothing on this server has been modified."
        fi
    elif [[ "${PF_WARN}" -gt 0 ]]; then
        echo "${YELLOW}  No blockers. Review the warnings above before continuing.${NC}"
    else
        echo "${GREEN}  Everything required is in place.${NC}"
    fi
    echo ""
}

# =============================================================================
# FINALIZE - verify through PVWA, then clean the machine up
#  Automated checks prove the webapp is alive; only a real session proves the
#  upgrade. Nothing old is deleted until the operator confirms that session.
# =============================================================================
upg_finalize() {
    [[ "${PROD_START_SERVICES}" == "yes" ]] || return 0
    local c leftovers=() sizes="" item

    echo ""
    echo "${CYAN}${BOLD}============================================================${NC}"
    echo "${CYAN}${BOLD}  VERIFY THROUGH PVWA BEFORE ANYTHING IS DELETED${NC}"
    echo "${CYAN}${BOLD}============================================================${NC}"
    echo "  1. Log in to PVWA: ${UPG_PSMGW_ENDPOINT:-<PVWA address>}"
    echo "  2. Options > Privileged Session Management > Configured PSM Gateway Servers"
    echo "     - this gateway must be listed and reachable"
    echo "  3. Open a real HTML5 session to a target through this gateway"
    echo "     (that is the only thing exercising JWT, guacd and the PSM connection end to end)"
    echo ""
    if [[ "${UPG_FAILED}" -gt 0 ]]; then
        echo "${RED}  ${UPG_FAILED} automated check(s) failed - fix those first, nothing will be deleted.${NC}"
        return 0
    fi

    c="$(pf_choose "Did a real session through PVWA work?" \
         "Yes - the gateway works, offer to clean up the leftovers" \
         "No - something is wrong, keep everything for a rollback" \
         "Not now - I will check later, keep everything")"
    case "${c}" in
        2) log "WARN" "Session verification failed - everything is kept"
           echo ""
           echo "${YELLOW}  Rollback material is intact:${NC}"
           [[ -n "${UPG_OLD_CATALINA}" ]] && echo "   old Tomcat: ${UPG_OLD_CATALINA}"
           [[ -n "${UPG_DNF_TXN}"     ]] && echo "   RPM:        dnf history undo ${UPG_DNF_TXN}"
           echo "   configs:    ${UPG_WORK_DIR}"
           return 0 ;;
        3) log "INFO" "Verification postponed - everything is kept"
           echo "${CYAN}  When the session works, remove the leftovers listed in the report.${NC}"
           return 0 ;;
    esac

    log "OK" "Session through PVWA confirmed by the operator"

    # ---- collect what can go now -------------------------------------------
    [[ "${PROD_KEEP_OLD_TOMCAT}" != "yes" && -n "${UPG_OLD_CATALINA}" && -d "${UPG_OLD_CATALINA}" ]] \
        && leftovers+=("tomcat:${UPG_OLD_CATALINA}")
    # The previous JDK is worth removing whenever the gateway moved to another
    # one - that happens with a different major AND with the same major from a
    # different build, which is the usual case when only the patch level changes.
    # Compared by real path: the old value may be a link (/usr/lib/jvm/jre)
    # that now points at the NEW JDK.
    if [[ "${DO_JAVA_REMOVE_OLD}" == "yes" ]] && ${UPG_JAVA_CHANGED} \
       && [[ -n "${UPG_JAVA_CUR_REAL}" && -e "${UPG_JAVA_CUR_REAL}" \
             && "${UPG_JAVA_CUR_REAL}" != "$(readlink -f "${JAVA_BIN}")" ]]; then
        local oldpkgs newpkgs keep pkg
        oldpkgs="$(java_pkgs_of_home "${UPG_JAVA_CUR_REAL%/bin/java}" 2>/dev/null || true)"
        newpkgs="$(java_pkgs_of_home "${JAVA_HOME_DIR}" 2>/dev/null || true)"
        keep=""
        while IFS= read -r pkg; do
            [[ -n "${pkg}" ]] || continue
            grep -qxF "${pkg}" <<<"${newpkgs}" && continue   # never touch the new JDK
            keep+="${pkg} "
        done <<<"${oldpkgs}"
        [[ -n "${keep}" ]] && leftovers+=("java:${keep}")
    fi
    [[ -d "${UPG_WORK_DIR}" ]] && leftovers+=("work:${UPG_WORK_DIR}")
    local oldtc
    while IFS= read -r oldtc; do
        [[ -n "${oldtc}" && "${oldtc}" != "${UPG_OLD_CATALINA}" ]] && leftovers+=("tomcat_old:${oldtc}")
    done < <(find "$(dirname "${CATALINA_HOME}")" -maxdepth 1 -name "$(basename "${CATALINA_HOME}")_*" -type d 2>/dev/null)
    [[ -f "${WEBAPP_CONF}.rpmsave" ]] && leftovers+=("rpmsave:${WEBAPP_CONF}.rpmsave")

    if [[ ${#leftovers[@]} -eq 0 ]]; then
        log "OK" "Nothing left over - the machine is already clean"
        return 0
    fi

    echo ""
    echo "${YELLOW}${BOLD}  Leftovers from this upgrade:${NC}"
    for item in "${leftovers[@]}"; do
        case "${item%%:*}" in
            tomcat)     sizes="$(du -sh "${item#*:}" 2>/dev/null | cut -f1)"
                        printf '    previous Tomcat tree      %s (%s)\n' "${item#*:}" "${sizes:-?}" ;;
            tomcat_old) sizes="$(du -sh "${item#*:}" 2>/dev/null | cut -f1)"
                        printf '    Tomcat tree from an older run  %s (%s)\n' "${item#*:}" "${sizes:-?}" ;;
            java)       printf '    previous JDK (%s)\n' "${UPG_JAVA_CUR_REAL%/bin/java}"
                        printf '      packages: %s\n' "${item#*:}" ;;
            work)       printf '    pre-upgrade config copies %s\n' "${item#*:}" ;;
            rpmsave)    printf '    replaced configuration    %s\n' "${item#*:}" ;;
        esac
    done
    echo ""
    echo "${YELLOW}  After this the RPM rollback (dnf history undo ${UPG_DNF_TXN:-N}) still exists,${NC}"
    echo "${YELLOW}  but the previous Tomcat tree and the old JDK will be gone.${NC}"
    echo ""

    confirm "Remove all of the above?" || { log "INFO" "Cleanup declined - everything is kept"; return 0; }

    for item in "${leftovers[@]}"; do
        case "${item%%:*}" in
            tomcat|tomcat_old|work)
                run "Remove ${item#*:}" rm -rf "${item#*:}" || log "WARN" "Could not remove ${item#*:}" ;;
            java)
                # shellcheck disable=SC2086  # the package list must be split
                run "Remove the old JDK" dnf remove -y ${item#*:} || log "WARN" "Could not remove the old JDK" ;;
            rpmsave)
                run "Remove ${item#*:}" rm -f "${item#*:}" || true ;;
        esac
    done
    [[ -n "${UPG_CONNECTOR_FILE}" ]] && rm -f "${UPG_CONNECTOR_FILE}" 2>/dev/null
    rm -f /var/tmp/psmgw_connector_*.xml 2>/dev/null || true
    UPG_OLD_CATALINA=""
    log "OK" "Cleanup finished - this is now a clean installation of CARKpsmgw ${UPG_NEW_VER}"
    echo ""
    echo "${GREEN}${BOLD}  Done: CARKpsmgw ${UPG_CUR_VER} -> ${UPG_NEW_VER}, leftovers removed${NC}"
    echo "${GREEN}  Tomcat $(tomcat_major_of_tree 2>/dev/null || echo '?')  |  Java ${JAVA_MAJOR}  |  session verified through PVWA${NC}"
    echo ""
    return 0
}

# =============================================================================
# R. REPAIR MODE - same-version re-deploy of any broken piece
#  Everything the upgrade pre-flight can fix one item at a time
#  (missing Tomcat tree, dead connector, unreadable keystore, lost trust-store
#  aliases, absent tomcat.service) is a menu of its own here. The package step
#  is a dnf reinstall of the SAME version, which is the only dnf action that
#  actually redeploys guac.war and the daemon files. An RPM file is optional:
#  without one, everything except the package step still works.
# =============================================================================

# What Java does the repair have to satisfy? With an RPM file: read it from
# there, as the other modes do. Without one: the installed gateway already ran
# on the current JVM, so the current major IS the requirement.
repair_detect_java() {
    log "STEP" "--- CyberArk requirements of the INSTALLED version ---"
    if [[ -f "${RPM_FILE}" ]]; then
        detect_java_major
    else
        # The requirement of the INSTALLED package - same rpm metadata that
        # detect_java_major reads from the file, taken via rpm -qR instead.
        local reqs det=""
        reqs="$(rpm -qR CARKpsmgw 2>/dev/null || true)"
        { echo "=== rpm -qR CARKpsmgw ==="; echo "${reqs}"; } >> "${LOG_FILE}"
        det="$(printf '%s\n' "${reqs}" | java_major_from_requires)"
        if [[ "${det}" =~ ^[0-9]+$ ]] && [[ "${det}" != 0 ]]; then
            JAVA_MAJOR="${det}"
            log "OK" "Installed CARKpsmgw ${UPG_CUR_VER} requires Java ${JAVA_MAJOR} or later (rpm -qR)"
        else
            JAVA_MAJOR="$(java_fallback_for_version "${UPG_CUR_VER%%-*}")"
            log "WARN" "Could not read Java from the installed package - falling back by version ${UPG_CUR_VER}: Java ${JAVA_MAJOR}"
        fi
    fi
    repair_detect_servlet
    return 0
}

# Which Tomcat major can the INSTALLED webapp run on? Read jakarta/javax from
# the DEPLOYED guac.war, so a Tomcat-only update cannot cross the namespace
# boundary (a javax webapp dies on 10/11 and vice versa).
repair_detect_servlet() {
    [[ -n "${REQ_TOMCAT_MAJOR}" ]] && return 0
    local war="" out=""
    [[ -f "${CATALINA_HOME}/webapps/guac.war" ]] && war="${CATALINA_HOME}/webapps/guac.war"
    [[ -z "${war}" ]] && war="$(rpm -ql CARKpsmgw 2>/dev/null | grep -E '/guac\.war$' | head -1)"
    if [[ -n "${war}" && -f "${war}" ]]; then
        out="$(servlet_namespace_of "${war}")"
        REQ_SERVLET="${out%%|*}"; REQ_SERVLET_VER="${out##*|}"
        case "${REQ_SERVLET}" in
            jakarta)
                case "${REQ_SERVLET_VER}" in 6.1*) REQ_TOMCAT_MAJOR="11" ;; *) REQ_TOMCAT_MAJOR="10" ;; esac
                log "OK" "Deployed webapp uses jakarta.servlet${REQ_SERVLET_VER:+ ${REQ_SERVLET_VER}} - a Tomcat update must stay on major ${REQ_TOMCAT_MAJOR}" ;;
            javax)
                REQ_TOMCAT_MAJOR="9"
                log "OK" "Deployed webapp uses javax.servlet${REQ_SERVLET_VER:+ ${REQ_SERVLET_VER}} - a Tomcat update must stay on major 9 (or 8.5)" ;;
        esac
    fi
    if [[ -z "${REQ_TOMCAT_MAJOR}" && -n "${UPG_TOMCAT_NUM}" ]]; then
        REQ_TOMCAT_MAJOR="${UPG_TOMCAT_NUM%%.*}"
        log "INFO" "Servlet namespace unknown - the running Tomcat major (${REQ_TOMCAT_MAJOR}) is taken as the boundary"
    fi
    return 0
}

# Latest build of one Java major offered by the repositories (empty when the
# repos are down or the installed build already IS the candidate).
java_repo_latest_build() {
    local m="$1"
    repos_available || return 1
    timeout 60 dnf -q list --available "$(java_pkg_base "${m}")-headless" 2>/dev/null \
        | awk '$2 ~ /^[0-9]/ {print $2}' | sort -V | tail -1
}

# --- Repair action: update Tomcat from a folder ------------------------------
repair_tomcat_menu() {
    local want="${REQ_TOMCAT_MAJOR:-9}" curv="${UPG_TOMCAT_NUM:-unknown}" p="" toms=() pick="" c
    while :; do
        p="$(pf_ask_path "Folder with apache-tomcat-*.tar.gz (Enter = ${INSTALL_DIR})")" || p=""
        [[ -z "${p}" ]] && p="${INSTALL_DIR}"
        toms=(); find_files "${p}" 'apache-tomcat-*.tar.gz' toms
        if [[ ${#toms[@]} -eq 0 ]]; then
            log "WARN" "No apache-tomcat-*.tar.gz in ${p} (the webapp needs major ${want})"
            c="$(pf_choose "No archive found:" \
                 "Download Tomcat ${want} from apache.org now" \
                 "Try another folder" \
                 "Back - no Tomcat update")"
            case "${c}" in
                1) pick="$(ask_tomcat_download "${want}")" || pick=""
                   [[ -n "${pick}" ]] && break ;;
                2) continue ;;
                *) return 0 ;;
            esac
            [[ -z "${pick}" ]] && continue
        elif [[ ${#toms[@]} -eq 1 ]]; then
            pick="${toms[0]}"; break
        else
            pick="$(choose_from_list "Archives in ${p} (the webapp needs major ${want}):" "${toms[@]}")"; break
        fi
    done
    local av; av="$(basename "${pick}" | sed -E 's/^apache-tomcat-([0-9.]+)\.tar\.gz$/\1/')"
    if [[ "${av%%.*}" != "${want}" ]]; then
        log "WARN" "Archive is Tomcat ${av}, the deployed webapp needs major ${want} - it will not start across that boundary"
        confirm "Use ${av} anyway?" || return 0
    fi
    TOMCAT_UPG_ARCHIVE="${pick}"
    DO_TOMCAT="yes"
    log "OK" "Tomcat update selected: ${curv} -> $(basename "${pick}")"
    return 0
}

# --- Repair action: update Java from the repositories ------------------------
repair_java_repo_menu() {
    local m="${UPG_JAVA_CUR_MAJOR:-}" req="${JAVA_REQ_MIN:-${JAVA_MAJOR}}"
    local curfull="" inst_build="" latest="" c t others=() opts=() pick
    # The first probe runs here, not inside $( ): there its messages would land
    # in the build number and its result would be lost with the subshell.
    repos_available || true
    [[ -n "${UPG_JAVA_CUR_HOME}" && -x "${UPG_JAVA_CUR_HOME}/bin/java" ]] \
        && curfull="$(java_full_version "${UPG_JAVA_CUR_HOME}/bin/java")"
    if [[ -n "${m}" ]]; then
        inst_build="$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$(java_pkg_base "${m}")-headless" 2>/dev/null || true)"
        [[ "${inst_build}" == *"not installed"* ]] && inst_build=""
        latest="$(java_repo_latest_build "${m}" || true)"
    fi
    mapfile -t others < <(java_targets)
    local o2=(); for t in "${others[@]}"; do [[ "${t}" != "${m}" ]] && o2+=("${t}"); done

    local line2 line3
    line2="Current Java: ${m:-none}${curfull:+ (${curfull})}${inst_build:+, rpm build ${inst_build}}."
    if [[ -n "${latest}" ]]; then
        line3="The repositories offer the latest ${m} build: ${latest}."
    elif [[ "${REPOS_OK}" == "yes" && -n "${m}" ]]; then
        line3="This is already the latest ${m} build the repositories have."
    else
        line3="Repositories are unreachable - no candidate build is visible."
    fi
    explain \
      "JAVA - update from the repositories (plain dnf)." \
      "" \
      "${line2}" \
      "${line3}" \
      "" \
      "The floor is Java ${req} - the requirement of the installed CARKpsmgw."

    opts=()
    [[ -n "${latest}" ]] && opts+=("Update to the latest ${m} build: ${latest}")
    opts+=("Update the major version (move to: ${o2[*]:-type one})")
    opts+=("Back - keep Java as it is")
    c="$(pf_choose "Java from the repositories:" "${opts[@]}")"
    pick="${opts[$((c-1))]}"
    case "${pick}" in
        "Update to the latest"*)
            DO_JAVA="yes"; JAVA_MAJOR="${m}"; JAVA_SOURCE="repo"
            log "OK" "Java: update within major ${m} to build ${latest} (repositories)" ;;
        "Update the major version"*)
            local mopts=() mm
            for t in "${o2[@]}"; do mopts+=("Java ${t}"); done
            mopts+=("Another major - I will type it")
            mopts+=("Back")
            c="$(pf_choose "Which major? (must be >= ${req})" "${mopts[@]}")"
            case "${mopts[$((c-1))]}" in
                "Back") return 0 ;;
                "Another major"*)
                    while :; do
                        printf '%b' "${YELLOW}  Java major (for example 17, 21): ${NC}"
                        read -r mm </dev/tty || mm=""
                        [[ "${mm}" =~ ^[0-9]+$ ]] || { echo "${RED}  Digits only${NC}"; continue; }
                        if [[ "${mm}" -lt "${req}" ]]; then
                            echo "${RED}  Java ${mm} is below the ${req} the package requires${NC}"
                            confirm "Use it anyway?" || continue
                        fi
                        break
                    done ;;
                *) mm="${mopts[$((c-1))]#Java }" ;;
            esac
            if [[ -n "${m}" && "${mm}" -lt "${m}" ]]; then
                log "WARN" "Java ${mm} is older than the ${m} in use - that is a downgrade"
                confirm "Really move from Java ${m} down to Java ${mm}?" || return 0
            fi
            DO_JAVA="yes"; JAVA_MAJOR="${mm}"; JAVA_SOURCE="repo"
            java_compat_check "${mm}"
            case "$(java_source_check "${mm}")" in
                repo|installed) : ;;
                *) log "WARN" "Java ${mm} is not visible in the repositories - dnf will fall back to local RPMs in ${INSTALL_DIR} if they are there" ;;
            esac
            log "OK" "Java: switch major to ${mm} (repositories)" ;;
        *) return 0 ;;
    esac
    return 0
}

# --- Repair action: update Java from RPM files in a folder --------------------
repair_java_local_menu() {
    local req="${JAVA_REQ_MIN:-${JAVA_MAJOR}}" m="${UPG_JAVA_CUR_MAJOR:-}"
    local p="" t best="" opts=() files=() majors=() c pick
    p="$(pf_ask_path "Folder with the JDK RPMs (Enter = ${INSTALL_DIR})")" || p=""
    [[ -z "${p}" ]] && p="${INSTALL_DIR}"
    # What majors does this folder actually contain?
    declare -A jfound=()
    for t in $( { echo "${m}"; java_targets; } | grep -E '^[0-9]+$' | sort -nu ); do
        files=(); mapfile -t files < <(java_local_rpms "${p}" "${t}")
        [[ ${#files[@]} -gt 0 ]] && jfound[${t}]="$(printf '%s\n' "${files[@]}" | sort -V | tail -1)"
    done
    if [[ ${#jfound[@]} -eq 0 ]]; then
        log "WARN" "No JDK packages (OpenJDK/Corretto/Temurin/Oracle) detected in ${p}"
        return 0
    fi
    opts=(); majors=()
    if [[ -n "${m}" && -n "${jfound[${m}]:-}" ]]; then
        opts+=("Update within major ${m} from this folder: $(basename "${jfound[${m}]}")"); majors+=("${m}")
    fi
    for t in $(printf '%s\n' "${!jfound[@]}" | sort -n); do
        [[ "${t}" == "${m}" ]] && continue
        [[ "${t}" -lt "${req}" ]] && continue
        opts+=("Java ${t} from this folder: $(basename "${jfound[${t}]}")"); majors+=("${t}")
    done
    opts+=("Back - keep Java as it is")
    c="$(pf_choose "JDK packages jfound in ${p}:" "${opts[@]}")"
    pick="${opts[$((c-1))]}"
    [[ "${pick}" == "Back"* ]] && return 0
    t="${majors[$((c-1))]}"
    if [[ -n "${m}" && "${t}" -lt "${m}" ]]; then
        log "WARN" "Java ${t} is older than the ${m} in use - that is a downgrade"
        confirm "Really move from Java ${m} down to Java ${t}?" || return 0
    fi
    DO_JAVA="yes"; JAVA_MAJOR="${t}"; JAVA_SOURCE="local"; JAVA_LOCAL_DIR="${p}"
    java_compat_check "${t}"
    log "OK" "Java: install $(basename "${jfound[${t}]}") from ${p}"
    return 0
}

# --- Repair action: Java - where from? ---------------------------------------
repair_java_menu() {
    local c
    c="$(pf_choose "Update Java - where from?" \
         "From the repositories (recommended): dnf, latest build" \
         "From packages: RPM files in a folder (e.g. ${INSTALL_DIR})" \
         "Back")"
    case "${c}" in
        1) repair_java_repo_menu ;;
        2) repair_java_local_menu ;;
        *) return 0 ;;
    esac
    return 0
}

# --- Repair action: fix broken pieces (no updates, no hardening) --------------
repair_fix_menu() {
    # Silent scan: the RPM of the INSTALLED version, if it sits in the folder.
    if [[ ! -f "${RPM_FILE}" ]]; then
        local _rr=() _f _v
        find_files "${INSTALL_DIR}" 'CARKpsmgw-*.rpm' _rr
        for _f in "${_rr[@]}"; do
            _v="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "${_f}" 2>/dev/null)"
            if [[ "${_v}" == "${UPG_CUR_VER}" || "${_v//-/.}" == "${UPG_CUR_VER//-/.}" ]]; then
                RPM_FILE="${_f}"; break
            fi
        done
    fi
    if [[ -f "${RPM_FILE}" ]]; then
        UPG_SAME_VERSION=true
        [[ -z "${R_OPT_RPM}" ]] && R_OPT_RPM="yes"    # the obvious hole: redeploy the package files
    fi
    local rpm_label
    if [[ -f "${RPM_FILE}" ]]; then
        rpm_label="Reinstall CARKpsmgw ${UPG_CUR_VER} ($(basename "${RPM_FILE}"))"
    else
        rpm_label="Reinstall CARKpsmgw - no ${UPG_CUR_VER} RPM in ${INSTALL_DIR}"
    fi
    ${UPG_CONNECTOR_REBUILD}            && R_OPT_CONNECTOR="yes"
    R_OPT_RPM="${R_OPT_RPM:-no}";       R_OPT_CONNECTOR="${R_OPT_CONNECTOR:-no}"
    R_OPT_UNIT="${R_OPT_UNIT:-no}";     R_OPT_GUACD="${R_OPT_GUACD:-no}"
    R_OPT_WEBAPP="${R_OPT_WEBAPP:-no}"

    toggle_menu "Fix components" \
      "R_OPT_RPM|${rpm_label}|dnf reinstall: redeploys guac.war and the daemon files." \
      "R_OPT_CONNECTOR|Rebuild the SSL connector in server.xml|Standard connector for the current keystore." \
      "R_OPT_UNIT|Recreate/refresh tomcat.service|JAVA_HOME (kept when it works) + daemon-reload." \
      "R_OPT_GUACD|Re-apply guacd.conf and cert permissions|[ssl] paths + psmgwuser access." \
      "R_OPT_WEBAPP|Clear the exploded webapp|Tomcat re-explodes guac.war on start."
    echo "${CYAN}  Certificates and the PVWA address have a mode of their own: start menu -> Certificates.${NC}"

    if [[ "${R_OPT_RPM}" == "yes" && ! -f "${RPM_FILE}" ]]; then
        local c p _v
        while [[ ! -f "${RPM_FILE}" ]]; do
            c="$(pf_choose "The ${UPG_CUR_VER} RPM is needed:" \
                 "Specify the .rpm file" "Search the filesystem" "Turn the reinstall off")"
            case "${c}" in
                1) p="$(pf_ask_path "Path to CARKpsmgw-${UPG_CUR_VER%%-*}*.rpm")" || p="" ;;
                2) p="$(pf_search_file 'CARKpsmgw-*.rpm')" || p="" ;;
                *) R_OPT_RPM="no"; break ;;
            esac
            if [[ -f "${p}" ]]; then
                _v="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "${p}" 2>/dev/null)"
                if [[ "${_v}" == "${UPG_CUR_VER}" || "${_v//-/.}" == "${UPG_CUR_VER//-/.}" ]]; then
                    RPM_FILE="${p}"; UPG_SAME_VERSION=true
                else
                    log "WARN" "That file is ${_v}; the installed version is ${UPG_CUR_VER} - repair reinstalls the SAME version"
                fi
            fi
        done
    fi
    if [[ -f "${RPM_FILE}" ]]; then
        local _d; _d="$(dirname "${RPM_FILE}")"
        [[ -f "${_d}/RPM-GPG-KEY-CyberArk" ]] && { GPG_KEY_FILE="${_d}/RPM-GPG-KEY-CyberArk"; HAS_GPG_KEY=true; }
        [[ -z "${PSMGWPARMS_SAMPLE}" && -f "${_d}/psmgwparms.sample" ]] && PSMGWPARMS_SAMPLE="${_d}/psmgwparms.sample"
    fi

    [[ "${R_OPT_CONNECTOR}" == "yes" ]] && UPG_CONNECTOR_REBUILD=true
    return 0
}

# --- Certificates and the PVWA address -----------------------------------------
#  A mode of its own (start menu). The same switches can be pre-set through the
#  environment for an unattended Repair run: certs_collect then asks only for
#  the files of what is switched on.
certs_defaults() {
    [[ "${DO_CERT_REPLACE}" == "yes" ]] && R_OPT_KEYSTORE="yes"
    R_OPT_KEYSTORE="${R_OPT_KEYSTORE:-no}"
    R_OPT_CERT_ROOT="${R_OPT_CERT_ROOT:-no}"; R_OPT_CERT_INT="${R_OPT_CERT_INT:-no}"
    R_OPT_CERT_PVWA="${R_OPT_CERT_PVWA:-no}"; R_OPT_CERT_PSM="${R_OPT_CERT_PSM:-no}"
    R_OPT_ENDPOINT="${R_OPT_ENDPOINT:-no}"
    return 0
}

certs_selected() {
    [[ "${R_OPT_KEYSTORE}" == "yes" || "${R_OPT_CERT_ROOT}" == "yes" || "${R_OPT_CERT_INT}" == "yes" \
       || "${R_OPT_CERT_PVWA}" == "yes" || "${R_OPT_CERT_PSM}" == "yes" || "${R_OPT_ENDPOINT}" == "yes" ]]
}

certs_menu() {
    certs_defaults
    explain \
      "CERTIFICATES - every run (any mode) already puts the trust aliases back before Tomcat" \
      "starts: webapp_guacd_cert from guacd.conf, the PVWA CA and chain from ${TRUST_SAVE_DIR}." \
      "Select an item below only to REPLACE a certificate, ADD a PSM CA or change the PVWA" \
      "address; each asks for its file or value."
    toggle_menu "Certificates and PVWA address" \
      "R_OPT_KEYSTORE|Replace the gateway certificate|Tomcat keystore (TLS port) + guacd cert/key + webapp_guacd_cert. PFX or CRT+KEY." \
      "R_OPT_CERT_ROOT|Replace the root CA certificate|Root of the PVWA chain in the JVM trust store (alias jwt_chain_ca)." \
      "R_OPT_CERT_INT|Replace the intermediate CA certificate|Intermediate(s) of the PVWA chain (alias jwt_intermediate_ca)." \
      "R_OPT_CERT_PVWA|Replace the PVWA certificate (CA that signed PVWA)|JWT validation (alias jwt_endpoint_cert)." \
      "R_OPT_CERT_PSM|Replace or add a PSM CA certificate|guacd -> PSM over TLS: OpenSSL hash link in $(psm_osdir)/certs." \
      "R_OPT_ENDPOINT|Change the PVWA address (EndPointAddress)|psmgw.conf. For a PVWA that answers on another name now; no certificate has to change for it."
    return 0
}

# Files and values of whatever is switched on - collected now, while nothing
# has been stopped or changed.
certs_collect() {
    certs_defaults
    if [[ "${R_OPT_KEYSTORE}" == "yes" && "${DO_CERT_REPLACE}" != "yes" ]]; then
        if upg_collect_new_certificate; then
            DO_CERT_REPLACE="yes"
        else
            log "WARN" "No certificate material - keystore rebuild off"
            R_OPT_KEYSTORE="no"
        fi
    fi
    if [[ "${R_OPT_CERT_ROOT}" == "yes" ]]; then
        if repair_ask_cert "Root CA of the PVWA chain" jwt_chain_ca CERT_ROOT_CA; then USE_INTERNAL_CA=true
        else R_OPT_CERT_ROOT="no"; fi
    fi
    if [[ "${R_OPT_CERT_INT}" == "yes" ]]; then
        repair_ask_cert "Intermediate CA of the PVWA chain" jwt_intermediate_ca CERT_INT_CA || R_OPT_CERT_INT="no"
    fi
    if [[ "${R_OPT_CERT_PVWA}" == "yes" ]]; then
        repair_ask_cert "CA that signed the PVWA certificate" jwt_endpoint_cert CERT_PVWA_CA || R_OPT_CERT_PVWA="no"
    fi
    if [[ "${R_OPT_CERT_PSM}" == "yes" ]]; then
        repair_psm_ca_menu || R_OPT_CERT_PSM="no"
    fi
    if [[ "${R_OPT_ENDPOINT}" == "yes" ]]; then
        certs_ask_endpoint || R_OPT_ENDPOINT="no"
    fi
    return 0
}

# The new EndPointAddress. The documented form is https://<PVWA>/PasswordVault.
certs_ask_endpoint() {
    local v="${NEW_PVWA_ADDRESS}" tries=0
    while :; do
        if [[ -z "${v}" ]]; then
            echo "  Current EndPointAddress: ${UPG_PSMGW_ENDPOINT:-<not set>}"
            printf '%b' "${YELLOW}  New PVWA address, e.g. https://pvwa.company.com/PasswordVault (empty = cancel): ${NC}"
            read -r v </dev/tty || v=""
            [[ -n "${v}" ]] || { log "INFO" "PVWA address left unchanged"; return 1; }
        fi
        v="${v%/}"
        [[ "${v}" =~ ^https?://[A-Za-z0-9._:-]+(/[A-Za-z0-9._~/-]*)?$ ]] && break
        echo "${RED}  Not a PVWA address: ${v} (expected https://<host>/PasswordVault)${NC}"
        v=""; tries=$((tries+1))
        [[ ${tries} -lt 5 ]] || { log "WARN" "No valid PVWA address given - left unchanged"; return 1; }
    done
    if [[ "${v}" == "${UPG_PSMGW_ENDPOINT}" ]]; then
        log "INFO" "EndPointAddress already is ${v}"
        return 1
    fi
    log "OK" "EndPointAddress: ${UPG_PSMGW_ENDPOINT:-<not set>} -> ${v} (written to psmgw.conf in phase 2)"
    UPG_PSMGW_ENDPOINT="${v}"; PVWA_ADDRESS="${v}"
    return 0
}

# EndPointAddress is written whenever the value of this run differs from the
# file, whichever mode runs and whatever else is selected. It used to be written
# only together with the guacd.conf settings, so an address entered in the
# pre-flight, or changed on its own, never reached psmgw.conf.
apply_endpoint_address() {
    [[ -n "${UPG_PSMGW_ENDPOINT}" && -f "${WEBAPP_CONF}" ]] || return 0
    local cur; cur="$(conf_get "${WEBAPP_CONF}" EndPointAddress)"
    [[ "${cur}" == "${UPG_PSMGW_ENDPOINT}" ]] && return 0
    if conf_set "${WEBAPP_CONF}" "EndPointAddress" "${UPG_PSMGW_ENDPOINT}" \
       && [[ "$(conf_get "${WEBAPP_CONF}" EndPointAddress)" == "${UPG_PSMGW_ENDPOINT}" ]]; then
        log "OK" "psmgw.conf: EndPointAddress ${cur:-<not set>} -> ${UPG_PSMGW_ENDPOINT} (the previous file: ${UPG_WORK_DIR}/psmgw.conf.pre)"
    else
        log "ERROR" "EndPointAddress could not be written to ${WEBAPP_CONF} - set it by hand: EndPointAddress=${UPG_PSMGW_ENDPOINT}"
    fi
    return 0
}

# One certificate file for <alias>: what is in it (subject, expiry, CA flag of
# every certificate) is shown before it is accepted. Sets <var>.
repair_ask_cert() {   # <label> <alias> <var>
    local label="$1" alias="$2" var="$3" p tmp c parts=()
    while :; do
        p="$(pf_ask_path "${label} (${alias}): certificate file, PEM or DER (a bundle becomes ${alias}, ${alias}_2, ...)")" || return 1
        tmp="$(mktemp -d)"
        mapfile -t parts < <(cert_split "${p}" "${tmp}")
        if [[ ${#parts[@]} -eq 0 ]]; then
            echo "${RED}  ${p} holds no X.509 certificate${NC}"; rm -rf "${tmp}"; continue
        fi
        for c in "${parts[@]}"; do
            echo "    $(cert_desc "${c}")"
            openssl x509 -in "${c}" -noout -checkend 0 >/dev/null 2>&1 || echo "${RED}      EXPIRED${NC}"
            cert_is_ca "${c}" || echo "${YELLOW}      not a CA certificate (no basicConstraints CA:TRUE)${NC}"
        done
        rm -rf "${tmp}"
        if confirm "Use ${p} as ${alias}?"; then
            printf -v "${var}" '%s' "${p}"
            log "OK" "${label}: ${p} will be imported as ${alias}"
            return 0
        fi
    done
}

# PSM CA: replace one of the links that exist now, or add another one.
repair_psm_ca_menu() {
    local osdir l opts=() links=() c p
    osdir="$(psm_osdir)"
    for l in "${osdir}"/certs/*; do
        [[ "$(basename "${l}")" =~ ^[0-9a-f]{8}\.[0-9]+$ ]] || continue
        links+=("${l}"); opts+=("Replace ${l##*/}: $(cert_desc "${l}")")
    done
    opts+=("Add a PSM CA (a new link next to the existing ones)" "Back")
    c="$(pf_choose "PSM CA certificates in ${osdir}/certs:" "${opts[@]}")"
    case "${opts[$((c-1))]}" in
        Back) return 1 ;;
        Add*) PSM_CA_REPLACE="" ;;
        *)    PSM_CA_REPLACE="${links[$((c-1))]}" ;;
    esac
    p="$(pf_ask_path "File of the CA that signed the PSM certificate (PEM or DER)")" || return 1
    if ! openssl x509 -in "${p}" -noout 2>/dev/null && ! openssl x509 -inform DER -in "${p}" -noout 2>/dev/null; then
        log "WARN" "${p} is not an X.509 certificate - PSM CA unchanged"; return 1
    fi
    PSM_CA_FILE="${p}"
    if [[ -n "${PSM_CA_REPLACE}" ]]; then log "OK" "PSM CA: ${p} replaces ${PSM_CA_REPLACE##*/}"
    else log "OK" "PSM CA: ${p} will be added"; fi
    return 0
}


# Stand-alone connector rebuild: no Tomcat replacement, the block is written
# into the LIVE server.xml in the form the existing tree expects.
repair_rebuild_connector() {
    [[ "${R_OPT_CONNECTOR}" == "yes" && "${DO_TOMCAT}" != "yes" ]] || return 0
    log "STEP" "--- Rebuilding the SSL connector in the live server.xml ---"
    local sx="${CATALINA_HOME}/conf/server.xml" maj
    [[ -f "${sx}" ]] || { log "ERROR" "server.xml not found: ${sx}"; return 1; }
    maj="$(tomcat_major_of_tree)"; [[ "${maj}" =~ ^[0-9]+$ ]] || maj="${REQ_TOMCAT_MAJOR:-9}"
    upg_build_connector "${maj}"
    if serverxml_set_connector "${sx}" "${UPG_CONNECTOR_FILE}"; then
        log "OK" "Standard SSL connector written into ${sx} (Tomcat ${maj} form, port ${CONNECTOR_PORT})"
    else
        log "ERROR" "Failed to write the connector into ${sx}"
    fi
    chmod 600 "${sx}" 2>/dev/null || true
    chown "${UPG_TOMCAT_USER}:${UPG_TOMCAT_GROUP}" "${sx}" 2>/dev/null || true
    return 0
}


# --- Shared defaults + phase 2 for the update and repair modes ----------------
mode_defaults() {
    DO_JAVA="${DO_JAVA:-no}"
    [[ "${DO_JAVA}" == "no" ]] && JAVA_MAJOR="${UPG_JAVA_CUR_MAJOR:-${JAVA_MAJOR}}"
    DO_TOMCAT="${DO_TOMCAT:-no}"
    R_OPT_RPM="${R_OPT_RPM:-no}";         R_OPT_CONNECTOR="${R_OPT_CONNECTOR:-no}"
    R_OPT_KEYSTORE="${R_OPT_KEYSTORE:-no}"
    R_OPT_UNIT="${R_OPT_UNIT:-no}";       R_OPT_GUACD="${R_OPT_GUACD:-no}"
    R_OPT_WEBAPP="${R_OPT_WEBAPP:-no}"
    DO_CERT_REPLACE="${DO_CERT_REPLACE:-no}"
    DO_PSMGWCONF_EDIT="${DO_PSMGWCONF_EDIT:-no}"
    DO_JAVA_REMOVE_OLD="${DO_JAVA_REMOVE_OLD:-no}"
    logf "INFO" "Prod defaults: start=${PROD_START_SERVICES} boot=${PROD_ENABLE_BOOT} keep_old=${PROD_KEEP_OLD_TOMCAT} fw=${PROD_FIREWALL}"
}

service_phase2() {
    upg_stop_services
    upg_psm_ca_trust
    provide_java
    upg_migrate_cacerts
    upg_tomcat_upgrade
    repair_rebuild_connector
    if [[ "${R_OPT_UNIT}" == "yes" || "${DO_TOMCAT}" == "yes" || "${DO_JAVA}" == "yes" ]] || ${UPG_UNIT_JAVA_BAD}; then
        upg_update_service_unit
    fi
    [[ "${R_OPT_WEBAPP}" == "yes" || "${R_OPT_RPM}" == "yes" ]] && upg_clean_webapp
    if [[ "${R_OPT_RPM}" == "yes" && -f "${RPM_FILE}" ]]; then
        upg_psmgwparms
        upg_install_rpm
    fi
    if [[ "${R_OPT_GUACD}" == "yes" ]]; then
        upg_restore_configs
    else
        grant_guacd_access "${UPG_GUAC_CERT}" "${UPG_GUAC_KEY}"
    fi
    apply_endpoint_address
    upg_replace_certificate
    [[ "${DO_TOMCAT}" == "yes" ]] && harden_tomcat_manual
    verify_connector_form || log "WARN" "Fix server.xml before the services are started"
    upg_check_firewall
    trust_apply                # last before the start: an OS-rebuilt cacerts gets its aliases back
    ensure_keystore_access     # Tomcat's own user must be able to open the keystore
    upg_start_services
    if [[ "${PROD_START_SERVICES}" == "yes" ]]; then
        upg_verify
    else
        log "WARN" "Final checks skipped - the services were intentionally left stopped"
    fi
    upg_report
    upg_finalize
    if [[ "${UPG_FAILED}" -gt 0 && "${PROD_FAIL_ON_CHECK}" == "yes" ]]; then
        log "ERROR" "Finished with failed checks. Log: ${LOG_FILE}"
        exit 1
    fi
    log "OK" "Done. Log: ${LOG_FILE}"
}

# --- Mode 3: update Tomcat / Java, the gateway version stays -------------------
update_menu() {
    APPLY_HARDENING="no"
    JAVA_REQ_MIN="${JAVA_MAJOR}"
    local c ttag jtag
    while :; do
        ttag=""; jtag=""
        [[ "${DO_TOMCAT}" == "yes" && -n "${TOMCAT_UPG_ARCHIVE}" ]] && ttag="  [$(basename "${TOMCAT_UPG_ARCHIVE}")]"
        [[ "${DO_JAVA}" == "yes" ]] && jtag="  [${JAVA_SOURCE} -> Java ${JAVA_MAJOR}]"
        c="$(pf_choose "UPDATE - CARKpsmgw ${UPG_CUR_VER} stays at this version" \
             "Update Tomcat${ttag}" \
             "Update Java${jtag}" \
             "Proceed" \
             "Cancel")"
        case "${c}" in
            1) repair_tomcat_menu ;;
            2) repair_java_menu ;;
            3) if [[ "${DO_TOMCAT}" == "yes" || "${DO_JAVA}" == "yes" ]]; then break; fi
               log "WARN" "Nothing is selected" ;;
            4) log "INFO" "Cancelled by user"; exit 0 ;;
        esac
    done
    mode_defaults
}

run_update() {
    upg_detect_current
    [[ -z "${INSTALL_DIR}" ]] && INSTALL_DIR="/tmp"
    UPG_NEW_VER="${UPG_CUR_VER}"
    repair_detect_java
    update_menu
    preflight_upgrade_early
    preflight_upgrade_choices
    upg_summary
    log "STEP" "========== PHASE 2: update =========="
    service_phase2
}

# --- Mode 4: repair - close the obvious failure points -------------------------
#  The gateway is broken. The pre-selected items fix the usual causes: the
#  package files, the trust aliases, tomcat.service, guacd.conf, a stale
#  webapp. A dead Tomcat tree, keystore or connector is caught by the
#  pre-flight right after and repaired interactively there.
run_repair() {
    upg_detect_current
    [[ -z "${INSTALL_DIR}" ]] && INSTALL_DIR="/tmp"
    UPG_NEW_VER="${UPG_CUR_VER}"
    repair_detect_java
    APPLY_HARDENING="no"
    JAVA_REQ_MIN="${JAVA_MAJOR}"
    R_OPT_UNIT="${R_OPT_UNIT:-yes}"
    R_OPT_GUACD="${R_OPT_GUACD:-yes}";     R_OPT_WEBAPP="${R_OPT_WEBAPP:-yes}"
    # The same read-only analysis as the Analyze mode, to see what is broken
    # before choosing what to fix.
    if [[ -z "${ANALYZE_FIRST}" ]] && { : </dev/tty; } 2>/dev/null; then
        [[ "$(pf_choose "REPAIR - CARKpsmgw ${UPG_CUR_VER}" \
              "Analyze first (read-only), then choose what to fix" \
              "Go straight to the repair menu")" == "1" ]] && ANALYZE_FIRST="yes"
    fi
    [[ "${ANALYZE_FIRST}" == "yes" ]] && analyze_checks
    repair_fix_menu
    certs_collect              # nothing is asked unless a certificate switch was pre-set
    mode_defaults
    preflight_upgrade_early
    preflight_upgrade_choices
    upg_summary
    log "STEP" "========== PHASE 2: repair =========="
    service_phase2
}

# --- Mode 5: certificates and the PVWA address ----------------------------------
#  Nothing is redeployed: only the selected certificates (and the address) are
#  replaced, the trust aliases are put back and the full verification runs.
run_certs() {
    upg_detect_current
    [[ -z "${INSTALL_DIR}" ]] && INSTALL_DIR="/tmp"
    UPG_NEW_VER="${UPG_CUR_VER}"
    repair_detect_java
    APPLY_HARDENING="no"
    JAVA_REQ_MIN="${JAVA_MAJOR}"
    certs_menu
    certs_collect
    if ! certs_selected; then
        log "INFO" "Nothing is selected - nothing was changed"
        exit 0
    fi
    mode_defaults
    preflight_upgrade_early
    preflight_upgrade_choices
    upg_summary
    log "STEP" "========== PHASE 2: certificates =========="
    service_phase2
}

# =============================================================================
# ANALYZE - read-only diagnosis
#  Nothing on the server is changed: no service is stopped and no file is
#  written apart from the log. The checks every other mode ends with run first,
#  then the ones only a diagnosis needs. Each finding names its fix, and the
#  report at the end lists what does not work.
# =============================================================================
ANALYZE_FIRST="${ANALYZE_FIRST:-}"    # Repair: run the analysis before the menu (yes/no, asked if empty)
PSM_HOSTS="${PSM_HOSTS:-}"            # PSM servers to test from the gateway, space-separated

an_head() { echo ""; echo "${CYAN}${BOLD}  ${1}${NC}"; }
an_ok()   { printf '  %b[ OK ]%b   %s\n' "${GREEN}" "${NC}" "$1"; logf "OK"   "ANALYZE: $1"; return 0; }
an_info() { printf '  %b[ -- ]%b   %s\n' "${CYAN}"  "${NC}" "$1"; logf "INFO" "ANALYZE: $1"; return 0; }
an_warn() {   # <what> [<fix>]
    printf '  %b[WARN]%b   %s\n' "${YELLOW}" "${NC}" "$1"; logf "WARN" "ANALYZE: $1"
    AN_PROBLEMS+=("WARN${AN_SEP}$1${AN_SEP}${2:-}")
    return 0
}
an_fail() {   # <what> [<fix>]
    printf '  %b[FAIL]%b   %s\n' "${RED}" "${NC}" "$1"; logf "ERROR" "ANALYZE: $1"
    AN_PROBLEMS+=("FAIL${AN_SEP}$1${AN_SEP}${2:-}")
    return 0
}

# Expiry of a certificate as a finding.
an_cert_expiry() {   # <pem> <label> <fix>
    local d; d="$(openssl x509 -in "$1" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')"
    if [[ -z "${d}" ]]; then
        an_fail "$2 cannot be read as an X.509 certificate ($1)" "$3"
    elif ! openssl x509 -in "$1" -noout -checkend 0 >/dev/null 2>&1; then
        an_fail "$2 has EXPIRED (${d})" "$3"
    elif ! openssl x509 -in "$1" -noout -checkend 2592000 >/dev/null 2>&1; then
        an_warn "$2 expires within 30 days (${d})" "$3"
    else
        an_ok "$2 is valid until ${d}"
    fi
}

tcp_open() {   # <host> <port>
    timeout 5 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" 2>/dev/null
}

# What only a diagnosis looks at, on top of the final checks of every mode.
analyze_extra() {
    local s gport fwd ks kspass kt tmp c k f fqdn names n psm rc pc pk

    an_head "Start at boot, guacd port, firewall"
    for s in guacd tomcat; do
        if systemctl is-enabled --quiet "${s}" 2>/dev/null; then
            an_ok "${s} starts at boot"
        else
            an_warn "${s} is not enabled at boot - the gateway stays down after the server restarts" "systemctl enable ${s}"
        fi
    done
    gport="$(conf_get "${GUACD_CONF}" bind_port)"; gport="${gport:-4822}"
    if command -v ss >/dev/null 2>&1 && systemctl is-active --quiet guacd; then
        if grep -q ":${gport}[[:space:]]" < <(ss -ltn 2>/dev/null); then
            an_ok "guacd listens on ${gport}/tcp"
        else
            an_fail "guacd is active but nothing listens on ${gport}/tcp (bind_port of guacd.conf)" "journalctl -u guacd -n 50 --no-pager; then systemctl restart guacd"
        fi
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
        fwd="$(firewall-cmd --list-forward-ports 2>/dev/null || true)"
        if grep -q "port=${PUBLIC_PORT}:proto=tcp:toport=${CONNECTOR_PORT}" <<<"${fwd}"; then
            an_ok "firewalld forwards ${PUBLIC_PORT} -> ${CONNECTOR_PORT}"
        else
            an_warn "No firewalld forward ${PUBLIC_PORT} -> ${CONNECTOR_PORT} (PVWA expects the gateway on ${PUBLIC_PORT})" \
                    "firewall-cmd --permanent --add-forward-port=port=${PUBLIC_PORT}:proto=tcp:toport=${CONNECTOR_PORT} && firewall-cmd --permanent --add-port=${PUBLIC_PORT}/tcp && firewall-cmd --reload"
        fi
    else
        an_info "firewalld is not running - ${PUBLIC_PORT}/tcp has to reach ${CONNECTOR_PORT} some other way (load balancer, iptables)"
    fi

    an_head "Gateway certificate (Tomcat keystore)"
    ks="${KEYSTORE}"; kspass="${UPG_KEYSTORE_PASS}"; kt="$(kt_of "${JAVA_HOME_DIR}")"; tmp="$(mktemp -d)"
    fqdn="${GW_FQDN:-$(hostname -f 2>/dev/null || hostname)}"
    if [[ -n "${ks}" && -f "${ks}" && -n "${kspass}" && -x "${kt}" ]]; then
        export _KSCHK="${kspass}"
        "${kt}" -list -rfc -keystore "${ks}" -storepass:env _KSCHK 2>/dev/null \
            | awk '/-----BEGIN CERTIFICATE-----/{f=1} f{print} /-----END CERTIFICATE-----/{exit}' > "${tmp}/ks.pem"
        unset _KSCHK
    fi
    if [[ -s "${tmp}/ks.pem" ]]; then
        an_info "In the keystore: $(cert_desc "${tmp}/ks.pem")"
        an_cert_expiry "${tmp}/ks.pem" "The gateway certificate" "Certificates mode -> Replace the gateway certificate"
        names="$(cert_san "${tmp}/ks.pem")"
        if cert_matches_host "${tmp}/ks.pem" "${fqdn}"; then
            an_ok "The gateway certificate is issued for this host (${fqdn})"
        else
            an_warn "The gateway certificate is not issued for ${fqdn} (it covers: ${names:-no SAN entries})" \
                    "PVWA has to address the gateway by a name the certificate covers; otherwise reissue it: Certificates mode -> Replace the gateway certificate"
        fi
        echo | timeout 10 openssl s_client -connect "127.0.0.1:${CONNECTOR_PORT}" 2>/dev/null \
            | openssl x509 -out "${tmp}/served.pem" 2>/dev/null
        if [[ -s "${tmp}/served.pem" ]]; then
            if [[ "$(cert_fp "${tmp}/served.pem")" == "$(cert_fp "${tmp}/ks.pem")" ]]; then
                an_ok "Tomcat serves the certificate of the keystore on ${CONNECTOR_PORT}"
            else
                an_warn "Tomcat serves another certificate than the keystore holds - the keystore changed after Tomcat started" "systemctl restart tomcat"
            fi
        fi
    else
        an_info "The certificate inside the keystore could not be read - see the keystore checks above"
    fi

    an_head "guacd certificate and key"
    if [[ "${INTERNAL_COMM}" == "TLS" ]]; then
        c="$(conf_get "${GUACD_CONF}" server_certificate)"; k="$(conf_get "${GUACD_CONF}" server_key)"
        if [[ -z "${c}" || -z "${k}" ]]; then
            an_fail "guacd.conf names no certificate or key although InternalCommunicationType=TLS" \
                    "Repair -> Re-apply guacd.conf and cert permissions, or Certificates mode -> Replace the gateway certificate"
        elif [[ ! -f "${c}" || ! -f "${k}" ]]; then
            an_fail "guacd.conf points at a file that does not exist: $( [[ -f "${c}" ]] || echo "${c} " )$( [[ -f "${k}" ]] || echo "${k}" )" \
                    "Certificates mode -> Replace the gateway certificate (it writes both files)"
        else
            for f in "${c}" "${k}"; do
                rc=0; user_can_read psmgwuser "${f}" || rc=$?
                if [[ ${rc} -eq 0 ]]; then
                    an_ok "psmgwuser can read ${f}"
                elif [[ ${rc} -eq 1 ]]; then
                    an_fail "psmgwuser cannot read ${f} (owner $(stat -c '%U:%G, mode %a' "${f}" 2>/dev/null)) - guacd cannot offer TLS" \
                            "Repair -> Re-apply guacd.conf and cert permissions (by hand: chown psmgwuser:psmgwuser ${f} && chmod 640 ${f}, and search permission on $(dirname "${f}"))"
                fi
            done
            pc="$(openssl x509 -in "${c}" -noout -pubkey 2>/dev/null)"
            pk="$(openssl pkey -in "${k}" -pubout -passin pass: 2>/dev/null)"
            if [[ -z "${pc}" ]]; then
                an_fail "The guacd certificate file ${c} holds no X.509 certificate in PEM form - guacd cannot offer TLS" \
                        "Certificates mode -> Replace the gateway certificate (it writes the certificate and the key)"
            elif [[ -z "${pk}" ]]; then
                an_fail "The guacd key file ${k} holds no private key guacd can use (unencrypted PEM is expected)" \
                        "Certificates mode -> Replace the gateway certificate (it writes the certificate and the key)"
            else
                if [[ "${pc}" == "${pk}" ]]; then
                    an_ok "The guacd key belongs to the guacd certificate"
                else
                    an_fail "The guacd key does not belong to the guacd certificate (${c} / ${k})" \
                            "Certificates mode -> Replace the gateway certificate (it writes the certificate and the key)"
                fi
                an_cert_expiry "${c}" "The guacd certificate" "Certificates mode -> Replace the gateway certificate"
            fi
        fi
    else
        an_info "InternalCommunicationType=${INTERNAL_COMM}: the webapp talks to guacd without TLS"
    fi

    an_head "Names and reachability"
    if getent hosts "${fqdn}" >/dev/null 2>&1; then
        an_ok "This host resolves its own name (${fqdn})"
    else
        an_warn "This host cannot resolve its own name ${fqdn}" "add the name to DNS or to /etc/hosts"
    fi
    if url_host_port "${UPG_PSMGW_ENDPOINT}"; then
        if getent hosts "${URL_HOST}" >/dev/null 2>&1; then
            an_ok "PVWA ${URL_HOST} resolves to $(getent hosts "${URL_HOST}" | awk '{print $1; exit}')"
            if tcp_open "${URL_HOST}" "${URL_PORT}"; then
                an_ok "PVWA ${URL_HOST}:${URL_PORT} is reachable from the gateway"
            else
                an_fail "PVWA ${URL_HOST}:${URL_PORT} is not reachable from the gateway - JWT validation cannot work" \
                        "allow ${URL_PORT}/tcp from this host to PVWA on the firewalls in between"
            fi
        else
            an_fail "The PVWA name ${URL_HOST} does not resolve on the gateway - JWT validation cannot work" \
                    "check /etc/resolv.conf and the DNS record, or add the name to /etc/hosts"
        fi
    fi
    psm="${PSM_HOSTS}"
    if [[ -z "${psm}" ]] && { : </dev/tty; } 2>/dev/null; then
        printf '%b' "${YELLOW}  PSM servers to test from this gateway, space-separated (Enter = skip): ${NC}"
        read -r psm </dev/tty || psm=""
    fi
    if [[ -z "${psm}" ]]; then
        an_info "PSM servers were not tested (answer the question, or set PSM_HOSTS=\"psm1 psm2\")"
    fi
    for n in ${psm}; do
        if ! getent hosts "${n}" >/dev/null 2>&1; then
            an_fail "PSM ${n} does not resolve on the gateway" "check DNS, or add the name to /etc/hosts"
        elif tcp_open "${n}" 3389; then
            an_ok "PSM ${n}: 3389/tcp is reachable"
        else
            an_fail "PSM ${n}: 3389/tcp is not reachable from the gateway - sessions cannot be opened through it" \
                    "allow 3389/tcp from this host to the PSM on the firewalls in between"
        fi
    done

    an_head "Trust store, clock, SELinux, logs"
    if [[ "${UPG_JAVA_CUR_CACERTS_REAL}" == /etc/pki/ca-trust/extracted/* || "${TRUST_INVENTORY}" == "yes" ]] \
       && [[ "${TRUST_INVENTORY}" != "no" && -x "${kt}" && -f "${CACERTS}" ]]; then
        export _CACP="${CACERTS_PASS_NEW}"
        if store_dump "${kt}" "${CACERTS}" _CACP "${tmp}/store"; then
            TRUST_DRYRUN=true; TRUST_UNSAVED=()
            trust_inventory "${kt}" "${tmp}/store"
            TRUST_DRYRUN=false
            if [[ ${#TRUST_UNSAVED[@]} -gt 0 ]]; then
                an_warn "${#TRUST_UNSAVED[@]} hand-imported certificate(s) have no saved copy and disappear when the OS rebuilds the trust store: ${TRUST_UNSAVED[*]}" \
                        "run this script once in any other mode: it saves copies in ${TRUST_SAVE_DIR} and puts them back on every run"
            else
                an_ok "Every hand-imported certificate of the trust store has a saved copy in ${TRUST_SAVE_DIR}"
            fi
        fi
        unset _CACP
    else
        an_info "The JVM trust store (${CACERTS:-?}) is not regenerated by the OS on this host"
    fi
    if command -v timedatectl >/dev/null 2>&1; then
        case "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" in
            yes) an_ok "The clock is NTP-synchronised (PVWA tokens are time-limited)" ;;
            no)  an_warn "The clock is NOT NTP-synchronised - a drifting clock makes valid PVWA tokens fail" "systemctl enable --now chronyd && chronyc tracking" ;;
        esac
    fi
    if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]] && command -v ausearch >/dev/null 2>&1; then
        n="$(ausearch -m avc -ts today 2>/dev/null | grep -cE 'comm="(java|guacd|tomcat)' || true)"
        if [[ "${n}" =~ ^[0-9]+$ && "${n}" -gt 0 ]]; then
            an_warn "SELinux denied ${n} action(s) of tomcat or guacd today" "ausearch -m avc -ts today | audit2why"
        else
            an_ok "No SELinux denials for tomcat or guacd today"
        fi
    fi
    if command -v journalctl >/dev/null 2>&1; then
        n="$(journalctl -u guacd --since "1 hour ago" -p err --no-pager -q 2>/dev/null | wc -l)"
        if [[ "${n}" =~ ^[0-9]+$ && "${n}" -gt 0 ]]; then
            an_warn "guacd logged ${n} error line(s) in the last hour" "journalctl -u guacd --since '1 hour ago' -p err --no-pager"
        else
            an_ok "No guacd errors in the journal of the last hour"
        fi
    fi
    rm -rf "${tmp}"
    return 0
}

# A fix for the findings of the final checks: those carry none of their own.
an_hint() {   # <finding>
    local lg="${CATALINA_HOME}/logs/catalina.out"
    case "$1" in
        "CARKpsmgw is not installed"*)       echo "run the Fresh install mode" ;;
        "guacd service is NOT active"*)      echo "systemctl start guacd; if it stops again: journalctl -u guacd -n 50 --no-pager" ;;
        "tomcat service is NOT active"*)     echo "systemctl start tomcat; if it stops again: journalctl -u tomcat -n 50 --no-pager and tail -100 ${lg}" ;;
        "guac.war is missing"*)              echo "Repair mode -> Reinstall CARKpsmgw (the RPM of the installed version has to be in the folder)" ;;
        "guac.war present but not yet"*)     echo "run the analysis again in a minute; if it stays: Repair mode -> Clear the exploded webapp" ;;
        "Keystore does NOT open"*)           echo "Repair mode -> Rebuild the SSL connector (it asks for the password), or Certificates mode -> Replace the gateway certificate" ;;
        "Keystore not found"*)               echo "Certificates mode -> Replace the gateway certificate (it builds the keystore)" ;;
        "Nothing is listening on port"*)     echo "tail -100 ${lg} - why the connector did not start is written there" ;;
        "Health check "*)                    echo "tail -100 ${lg}; if the webapp did not deploy: Repair mode -> Clear the exploded webapp" ;;
        "No JAVA_HOME in tomcat.service"*)   echo "Repair mode -> Recreate/refresh tomcat.service" ;;
        "EndPointAddress is not set"*)       echo "Certificates mode -> Change the PVWA address" ;;
        "PVWA ("*"responded with HTTP"*)     echo "open the address from another host; to change it: Certificates mode -> Change the PVWA address" ;;
        "webapp_guacd_cert"*)                echo "Certificates mode -> Replace the gateway certificate" ;;
        "jwt_endpoint_cert"*)                echo "Certificates mode -> Replace the PVWA certificate (CA that signed PVWA)" ;;
        "jwt_chain_ca"*)                     echo "Certificates mode -> Replace the root CA certificate" ;;
        "jwt_intermediate_ca"*)              echo "Certificates mode -> Replace the intermediate CA certificate" ;;
        "guacd serves a certificate other"*) echo "systemctl restart guacd" ;;
        "The JVM does NOT trust the certificate guacd serves"*) echo "Repair mode with nothing selected: every run puts webapp_guacd_cert back before the start" ;;
        "The JVM does NOT trust "*"JWT validation"*) echo "Certificates mode -> Replace the PVWA certificate (CA that signed PVWA): give it the CA file of that issuer" ;;
        "The PVWA certificate is not issued for"*)   echo "Certificates mode -> Change the PVWA address (use a name the certificate covers)" ;;
        "guacd does not answer TLS"*)        echo "journalctl -u guacd -n 50 --no-pager; the guacd certificate and key checks name the usual cause" ;;
        "InternalCommunicationType=TLS but guacd.conf has no"*) echo "Repair mode -> Re-apply guacd.conf and cert permissions" ;;
        "InternalCommunicationType="*"but guacd.conf enables"*) echo "set InternalCommunicationType=TLS in psmgw.conf, then restart tomcat" ;;
        "catalina.out:"*)                    echo "grep -nE 'SEVERE|Exception' ${lg} | tail -20" ;;
        "PSM CA "*|"TargetCommunicationType=TLS but no PSM CA"*) echo "Certificates mode -> Replace or add a PSM CA certificate" ;;
    esac
    return 0
}

# Which service a failed check belongs to, and whether it names a cause or only
# what the cause leads to. "Nothing listens on 8443" beside "the keystore cannot
# be read" is one problem, not two: it is listed under the cause.
an_role() {   # <finding> -> tomcat:cause | tomcat:effect | guacd:cause | guacd:effect | ""
    case "$1" in
        "tomcat service is NOT active"*|*"Tomcat cannot serve TLS"*|"Keystore not found"*|"guac.war is missing"*|\
        "JAVA_HOME="*"has no executable"*|"Tomcat "*" needs Java "*)
            echo "tomcat:cause" ;;
        "Nothing is listening on port"*|"Health check "*|"Could not read the TLS certificate from the connector"*)
            echo "tomcat:effect" ;;
        "guacd service is NOT active"*|"psmgwuser cannot read"*|"guacd.conf points at"*|"guacd.conf names no"*|\
        "The guacd certificate file"*|"The guacd key"*|"InternalCommunicationType=TLS but guacd.conf has no"*)
            echo "guacd:cause" ;;
        "guacd does not answer TLS"*|"guacd is active but nothing listens"*)
            echo "guacd:effect" ;;
    esac
    return 0
}

analyze_report() {
    local p kind rest what fix role i=0 col
    local causes=() effects=() warns=() has_tomcat=false has_guacd=false
    for p in ${AN_PROBLEMS[@]+"${AN_PROBLEMS[@]}"}; do
        [[ "${p%%"${AN_SEP}"*}" == "FAIL" ]] || continue
        rest="${p#*"${AN_SEP}"}"
        case "$(an_role "${rest%%"${AN_SEP}"*}")" in
            tomcat:cause) has_tomcat=true ;;
            guacd:cause)  has_guacd=true ;;
        esac
    done
    for p in ${AN_PROBLEMS[@]+"${AN_PROBLEMS[@]}"}; do
        kind="${p%%"${AN_SEP}"*}"; rest="${p#*"${AN_SEP}"}"; what="${rest%%"${AN_SEP}"*}"
        role="$(an_role "${what}")"
        if [[ "${role}" == "tomcat:effect" ]] && ${has_tomcat}; then effects+=("${p}")
        elif [[ "${role}" == "guacd:effect" ]] && ${has_guacd}; then effects+=("${p}")
        elif [[ "${kind}" == "FAIL" ]]; then causes+=("${p}")
        else warns+=("${p}"); fi
    done

    echo ""
    if [[ $(( ${#causes[@]} + ${#effects[@]} + ${#warns[@]} )) -eq 0 ]]; then
        echo "${GREEN}${BOLD}============================================================${NC}"
        echo "${GREEN}${BOLD}  ANALYSIS: no problem found${NC}"
        echo "${GREEN}${BOLD}============================================================${NC}"
    else
        col="${YELLOW}"; [[ ${#causes[@]} -gt 0 ]] && col="${RED}"
        echo "${col}${BOLD}============================================================${NC}"
        echo "${col}${BOLD}  ANALYSIS: ${#causes[@]} problem(s) to fix, ${#warns[@]} warning(s)${NC}"
        echo "${col}${BOLD}============================================================${NC}"
        if [[ ${#causes[@]} -gt 0 ]]; then
            echo "${BOLD}  Fix these:${NC}"
            for p in "${causes[@]}"; do
                rest="${p#*"${AN_SEP}"}"; what="${rest%%"${AN_SEP}"*}"; fix="${rest#*"${AN_SEP}"}"
                [[ -n "${fix}" ]] || fix="$(an_hint "${what}")"
                i=$((i+1))
                printf '  %b%2d. [FAIL]%b %s\n' "${RED}" "${i}" "${NC}" "${what}"
                [[ -n "${fix}" ]] && printf '      Fix: %s\n' "${fix}"
            done
        fi
        if [[ ${#effects[@]} -gt 0 ]]; then
            echo ""
            echo "${BOLD}  These follow from the problems above and should clear with them:${NC}"
            for p in "${effects[@]}"; do
                rest="${p#*"${AN_SEP}"}"; what="${rest%%"${AN_SEP}"*}"
                printf '      - %s\n' "${what}"
            done
        fi
        if [[ ${#warns[@]} -gt 0 ]]; then
            echo ""
            echo "${BOLD}  Warnings (the gateway works with them):${NC}"
            for p in "${warns[@]}"; do
                rest="${p#*"${AN_SEP}"}"; what="${rest%%"${AN_SEP}"*}"; fix="${rest#*"${AN_SEP}"}"
                [[ -n "${fix}" ]] || fix="$(an_hint "${what}")"
                i=$((i+1))
                printf '  %b%2d. [WARN]%b %s\n' "${YELLOW}" "${i}" "${NC}" "${what}"
                [[ -n "${fix}" ]] && printf '      Fix: %s\n' "${fix}"
            done
        fi
    fi
    echo ""
    echo "  The analysis changed nothing on this server. Log: ${LOG_FILE}"
    echo ""
    logf "INFO" "ANALYZE: ${#causes[@]} problem(s) to fix, ${#effects[@]} that follow from them, ${#warns[@]} warning(s)"
    return 0
}

# The whole analysis. Used by the Analyze mode and, on request, at the start of
# Repair: the variables the other modes rely on are put back afterwards.
analyze_checks() {
    local s_home="${JAVA_HOME_DIR}" s_bin="${JAVA_BIN}" s_ca="${CACERTS}" s_new="${UPG_NEW_VER}"
    local s_hc="${HEALTHCHECK_TIMEOUT}" s_pw="${CACERTS_PASS_NEW}" s
    ANALYZING=true; AN_PROBLEMS=(); UPG_FAILED=0; UPG_WARNED=0
    UPG_NEW_VER="${UPG_CUR_VER}"
    if [[ -n "${UPG_JAVA_CUR_HOME}" ]]; then
        JAVA_HOME_DIR="${UPG_JAVA_CUR_HOME}"; JAVA_BIN="${UPG_JAVA_CUR_HOME}/bin/java"
        CACERTS="${UPG_JAVA_CUR_CACERTS}"; CACERTS_PASS_NEW="${CACERTS_PASS}"
    fi
    HEALTHCHECK_TIMEOUT=10            # a diagnosis does not wait for a deployment to finish

    upg_verify
    for s in guacd tomcat; do
        systemctl is-active --quiet "${s}" || diag_service "${s}"
    done
    analyze_extra
    analyze_report

    ANALYZING=false; UPG_FAILED=0; UPG_WARNED=0
    JAVA_HOME_DIR="${s_home}"; JAVA_BIN="${s_bin}"; CACERTS="${s_ca}"; UPG_NEW_VER="${s_new}"
    HEALTHCHECK_TIMEOUT="${s_hc}"; CACERTS_PASS_NEW="${s_pw}"
    return 0
}

# --- Mode 6: analyze ------------------------------------------------------------
run_analyze() {
    log "STEP" "========== ANALYZE: read-only, nothing on this server is changed =========="
    upg_detect_current
    analyze_checks
    local p
    for p in ${AN_PROBLEMS[@]+"${AN_PROBLEMS[@]}"}; do
        [[ "${p%%"${AN_SEP}"*}" == "FAIL" && "${PROD_FAIL_ON_CHECK}" == "yes" ]] && exit 1
    done
    return 0
}

# =============================================================================
# U6. UPGRADE ORCHESTRATION
# =============================================================================
run_upgrade() {
    log "STEP" "========== PHASE 1: inventory and plan =========="
    upg_detect_current
    upg_find_files
    upg_version_check
    detect_java_major          # required Java, read from the new RPM's dependencies
    preflight_upgrade_early    # state of the server, before a single question
    upg_menu
    preflight_upgrade_choices  # what the chosen options require
    upg_summary

    log "STEP" "========== PHASE 2: upgrade =========="
    upg_stop_services
    upg_psm_ca_trust
    provide_java             # JDK from the source chosen in java_menu
    upg_migrate_cacerts
    upg_tomcat_upgrade
    upg_update_service_unit
    upg_clean_webapp
    upg_psmgwparms
    upg_install_rpm            # dnf install/reinstall + update-alternatives
    upg_restore_configs
    upg_replace_certificate
    harden_tomcat_manual       # each step is gated by its own HARD_OPT_* switch
    apply_host_hardening       # runs only when APPLY_HARDENING=yes
    verify_connector_form || log "WARN" "Fix server.xml before the services are started"
    upg_check_firewall
    trust_apply                # after the RPM (dnf may have rebuilt cacerts) and the certificate swap
    ensure_keystore_access     # Tomcat's own user must be able to open the keystore
    upg_start_services

    if [[ "${PROD_START_SERVICES}" == "yes" ]]; then
        upg_verify
    else
        log "WARN" "Final checks skipped - the services were intentionally left stopped"
        log "WARN" "After starting them, verify: curl -sk -o /dev/null -w '%{http_code}\n' https://127.0.0.1:${CONNECTOR_PORT}/guac/rest/healthcheck"
    fi
    upg_report
    upg_finalize               # PVWA session first, only then remove anything

    if [[ "${UPG_FAILED}" -gt 0 && "${PROD_FAIL_ON_CHECK}" == "yes" ]]; then
        log "ERROR" "Upgrade finished with failed checks. Log: ${LOG_FILE}"
        exit 1
    fi
    log "OK" "Upgrade finished. Log: ${LOG_FILE}"
}

# =============================================================================
# ENTRY POINT
# =============================================================================
run_install() {
    log "STEP" "========== PHASE 1: checks and data collection =========="
    find_install_files
    detect_java_major
    java_menu                  # where the JDK comes from: repo / local RPM / tarball / existing
    collect_certificates
    collect_user_input
    check_pvwa
    preflight_install          # everything required present? nothing changed yet
    print_summary

    log "STEP" "========== PHASE 2: installation =========="
    install_dependencies
    setup_tomcat
    prepare_certificates
    configure_tomcat_ssl     # connector created BEFORE the RPM (so Hardening=Yes augments it)
    setup_firewall
    start_tomcat_early
    configure_psmgwparms
    install_rpm
    configure_guacd
    configure_webapp_conf
    trust_apply                # webapp_guacd_cert from guacd.conf, PVWA CA and chain
    harden_tomcat_manual
    restart_services
    apply_host_hardening

    log "STEP" "========== PHASE 3: verification and report =========="
    verify_and_report
}

select_mode() {
    local installed="" cur=""
    if rpm -q CARKpsmgw >/dev/null 2>&1; then
        installed="yes"; cur="$(rpm -q --qf '%{VERSION}' CARKpsmgw 2>/dev/null)"
    fi
    echo ""
    [[ -n "${installed}" ]] \
        && echo "${CYAN}${BOLD}  CARKpsmgw ${cur} is installed on this host.${NC}" \
        || echo "${CYAN}${BOLD}  CARKpsmgw is not installed on this host.${NC}"
    # A mode pre-set in the environment skips the menu: RUN_MODE=analyze ./MasterGW.sh
    if [[ -n "${RUN_MODE}" ]]; then
        case "${RUN_MODE}" in
            install)
                if [[ -n "${installed}" ]]; then
                    echo "${RED}A fresh install overwrites the current configuration.${NC}"
                    confirm "Are you sure?" || { log "INFO" "Cancelled"; exit 0; }
                fi ;;
            upgrade|update|repair|certs|analyze)
                [[ -n "${installed}" ]] || die "RUN_MODE=${RUN_MODE}: CARKpsmgw is not installed on this host" ;;
            *)  die "RUN_MODE=${RUN_MODE} is not a mode (install, upgrade, update, repair, certs, analyze)" ;;
        esac
        log "INFO" "Mode: ${RUN_MODE} (pre-set in the environment)"
        return 0
    fi
    echo "    1) Fresh install"
    echo "    2) Upgrade the existing HTML5GW"
    echo "    3) Update Tomcat / Java (the gateway version stays)"
    echo "    4) Repair (close the obvious failure points)"
    echo "    5) Certificates (replace or add a certificate, change the PVWA address)"
    echo "    6) Analyze (read-only: what does not work and how to fix it)"
    echo "    7) Exit"
    local c=""
    while true; do
        printf '%b' "${YELLOW}Choose 1-7: ${NC}"
        { read -r c </dev/tty; } 2>/dev/null || die "No terminal to choose the mode on - pre-set it, e.g. RUN_MODE=analyze"
        case "${c}" in
            1) if [[ -n "${installed}" ]]; then
                   echo "${RED}A fresh install overwrites the current configuration.${NC}"
                   confirm "Are you sure?" || continue
               fi
               RUN_MODE="install"; break ;;
            2|3|4|5|6)
               [[ -n "${installed}" ]] || { echo "${RED}CARKpsmgw is not installed - use option 1.${NC}"; continue; }
               case "${c}" in 2) RUN_MODE="upgrade" ;; 3) RUN_MODE="update" ;; 4) RUN_MODE="repair" ;;
                              5) RUN_MODE="certs" ;;   6) RUN_MODE="analyze" ;; esac
               break ;;
            7) log "INFO" "Exit by user"; exit 0 ;;
            *) echo "${RED}Invalid choice${NC}" ;;
        esac
    done
    log "INFO" "Mode: ${RUN_MODE}"
}

main() {
    mkdir -p "$(dirname "${LOG_FILE}")"; touch "${LOG_FILE}"; chmod 600 "${LOG_FILE}"
    print_banner
    log "INFO" "Starting HTML5GW installer v${SCRIPT_VERSION}"
    check_root
    check_os
    select_mode
    case "${RUN_MODE}" in
        install) run_install ;;
        upgrade) run_upgrade ;;
        update)  run_update ;;
        repair)  run_repair ;;
        certs)   run_certs ;;
        analyze) run_analyze ;;
    esac
}

main "$@"
