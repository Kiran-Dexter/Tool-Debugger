#!/usr/bin/env bash
#==============================================================================
#  nginx-setup.sh  -  Interactive Nginx install + TLS + hardening + API reverse proxy
#
#  What it does
#    * Checks prerequisites (OS, ports, SELinux, firewall, existing nginx)
#    * Installs Nginx (distro package or nginx.org stable repo)
#    * Builds a site: HTTP->HTTPS redirect, TLS 1.2/1.3, security headers,
#      rate limiting, reverse-proxy routes for your API/back-ends (keepalive,
#      WebSocket, optional prefix stripping), optional static root
#    * Certificates: self-signed, Let's Encrypt (certbot, auto-renew) or your own
#    * Hardening: server_tokens off, timeouts/buffer limits, hidden files denied,
#      catch-all default server (unknown Host -> connection dropped)
#    * Firewall (firewalld/ufw) and SELinux (httpd_can_network_connect)
#    * Every change: backup -> nginx -t -> reload, automatic rollback on failure
#    * Answers are saved to /etc/nginx/nginx-setup.state for re-runs/enhancements
#
#  Usage:  sudo ./nginx-setup.sh            interactive menu
#          sudo ./nginx-setup.sh --wizard   guided end-to-end setup
#          sudo ./nginx-setup.sh --check    prerequisite check only
#  Supports: RHEL/Rocky/Alma/CentOS Stream 8-9, Fedora, Ubuntu, Debian
#==============================================================================

set -o pipefail
umask 022

readonly KX_VER="1.2.0"
readonly KX_NAME="nginx-setup"
NGINX_DIR="${NGINX_DIR:-/etc/nginx}"
STATE_FILE="$NGINX_DIR/nginx-setup.state"
BACKUP_DIR="/var/backups/$KX_NAME"
ACME_ROOT="/var/www/letsencrypt"

# ------------------------------------------------------------------ state ---
DOMAIN=""; ALIASES=""; ADMIN_EMAIL=""
CERT_MODE=""            # selfsigned | letsencrypt | existing
TLS_PROFILE="intermediate"   # intermediate (TLS1.2+1.3) | modern (TLS1.3 only)
HSTS="yes"; HSTS_SUBDOMAINS="no"
CSP_MODE="api"          # api | off
RATE="10"; BURST="20"; MAX_BODY="10m"
HTTPS_PORTS="443"      # one or more HTTPS ports, e.g. "443" "8443" "443 8443"
HTTP_MODE="redirect"   # redirect (HTTP port -> HTTPS) | off (no plain-HTTP listener)
HTTP_PORT="80"
DEFAULT_LOC="404"       # 404 | static | proxy
ROUTES=()               # "path|backend1,backend2|strip(yes/no)|websocket(yes/no)|scheme(http/https)"
OS_FAMILY=""; OS_NAME=""; PKG=""; NGINX_USER="nginx"
LOG_FILE=""; LAST_BACKUP=""

# ---------------------------------------------------------------- colours ---
setup_colors() {
    if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
        R=$'\e[1;31m'; G=$'\e[1;32m'; Y=$'\e[1;33m'; B=$'\e[1;34m'; M=$'\e[1;35m'
        C=$'\e[1;36m'; W=$'\e[1;97m'; D=$'\e[2m'; N=$'\e[0m'; BG=$'\e[42m\e[30m'
    else R=""; G=""; Y=""; B=""; M=""; C=""; W=""; D=""; N=""; BG=""; fi
}
log()  { printf '%s %s\n' "$(date '+%F %T')" "$*" | sed 's/\x1b\[[0-9;]*m//g' >> "$LOG_FILE" 2>/dev/null; }
info() { printf '  %s[INFO]%s %s\n' "$B" "$N" "$*"; log "INFO  $*"; }
ok()   { printf '  %s[ OK ]%s %s\n' "$G" "$N" "$*"; log "OK    $*"; }
warn() { printf '  %s[WARN]%s %s\n' "$Y" "$N" "$*"; log "WARN  $*"; }
err()  { printf '  %s[FAIL]%s %s\n' "$R" "$N" "$*" >&2; log "ERROR $*"; }
step() { printf '\n%s==>%s %s%s%s\n' "$M" "$N" "$W" "$*" "$N"; log "STEP  $*"; }
hint() { printf '         %s%s%s\n' "$D" "$*" "$N"; }

banner() {
    clear 2>/dev/null || true
    printf '%s  %-74s%s\n' "$BG" "NGINX SETUP  -  TLS  |  Hardening  |  API Reverse Proxy   (v$KX_VER)" "$N"
    printf '  %sHost:%s %s   %sOS:%s %s   %sNginx:%s %s\n' "$C" "$N" "$(hostname)" "$C" "$N" "${OS_NAME:-?}" "$C" "$N" "$(nginx_version || echo 'not installed')"
    printf '  %sSite:%s %s   %sLog:%s %s\n' "$C" "$N" "${DOMAIN:-<not configured>}" "$C" "$N" "$LOG_FILE"
}

trap 'printf "\n"; warn "Interrupted."; exit 130' INT TERM

# ---------------------------------------------------------------- prompts ---
ask() {   # ask <var> <prompt> [default] [validator]   (ALLOW_EMPTY=1 for optional)
    local __v=$1 __p=$2 __d=${3-} __f=${4-} __a
    while true; do
        if [[ -n $__d ]]; then printf '  %s?%s %s %s[%s]%s: ' "$C" "$N" "$__p" "$D" "$__d" "$N"
        else printf '  %s?%s %s: ' "$C" "$N" "$__p"; fi
        IFS= read -r __a || { printf '\n'; err "Input closed."; exit 1; }
        __a="${__a%$'\r'}"; __a="${__a#"${__a%%[![:space:]]*}"}"; __a="${__a%"${__a##*[![:space:]]}"}"
        [[ -z $__a ]] && __a=$__d
        if [[ -z $__a ]]; then [[ -n ${ALLOW_EMPTY:-} ]] && { printf -v "$__v" '%s' ""; return 0; }; warn "A value is required."; continue; fi
        if [[ -n $__f ]] && ! "$__f" "$__a"; then continue; fi
        printf -v "$__v" '%s' "$__a"; log "INPUT $__p = $__a"; return 0
    done
}
ask_yn() {
    local q=$1 def=${2:-y} a h; [[ $def == y ]] && h="Y/n" || h="y/N"
    while true; do
        printf '  %s?%s %s %s(%s)%s: ' "$C" "$N" "$q" "$D" "$h" "$N"
        IFS= read -r a || { printf '\n'; exit 1; }; a=${a%$'\r'}; a=${a:-$def}
        case ${a,,} in y|yes) log "INPUT $q = yes"; return 0 ;; n|no) log "INPUT $q = no"; return 1 ;; *) warn "Please answer y or n." ;; esac
    done
}
choose() {  # choose <var> <max>
    local __v=$1 __m=$2 __a
    while true; do
        printf '\n  %sSelect%s [0-%s]: ' "$W" "$N" "$__m"; IFS= read -r __a || exit 1; __a=${__a%$'\r'}
        [[ $__a =~ ^[0-9]+$ ]] && (( __a <= __m )) && { printf -v "$__v" '%s' "$__a"; return 0; }
        warn "Invalid choice."
    done
}
opt()   { printf '    %s%2s)%s %s %s%s%s\n' "$C" "$1" "$N" "$2" "$D" "${3:-}" "$N"; }
pause() { printf '\n  %sPress Enter to continue...%s' "$D" "$N"; IFS= read -r _ || true; }

# ------------------------------------------------------------- validators ---
v_domain() {
    local d
    for d in $1; do
        [[ $d =~ ^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ || $d == localhost || $d =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] \
            || { warn "Invalid domain/host: $d"; return 1; }
    done
}
v_email()   { [[ $1 =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || { warn "Invalid e-mail address."; return 1; }; }
v_number()  { [[ $1 =~ ^[0-9]+$ ]] && (( $1 > 0 )) || { warn "Enter a positive number."; return 1; }; }
v_size()    { [[ $1 =~ ^[0-9]+[kKmMgG]?$ ]] || { warn "Use a size like 10m, 512k, 1g."; return 1; }; }
v_path()    { [[ $1 =~ ^/[A-Za-z0-9._~/-]*$ ]] || { warn "Path must start with / and contain only URL-safe characters."; return 1; }; }
v_backends() {   # host:port[,host:port]   (IPv4, hostname, or [IPv6])
    local b IFS=,
    for b in $1; do
        [[ $b =~ ^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$ ]] && (( ${b##*:} >= 1 && ${b##*:} <= 65535 )) \
            || { warn "Invalid back-end '$b' (use host:port, e.g. 127.0.0.1:8080)."; return 1; }
    done
}

v_ports() {   # space/comma separated list of unique TCP ports
    local p seen=" " list=${1//,/ }
    for p in $list; do
        [[ $p =~ ^[0-9]{1,5}$ ]] && (( p >= 1 && p <= 65535 )) || { warn "Invalid port '$p'."; return 1; }
        [[ $seen == *" $p "* ]] && { warn "Port $p listed twice."; return 1; }
        seen+="$p "
    done
}
v_port1() { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( $1 >= 1 && $1 <= 65535 )) || { warn "Enter a single port (1-65535)."; return 1; }; }

# ---------------------------------------------------------------- helpers ---
https_ports()    { local l=${HTTPS_PORTS//,/ }; printf '%s\n' $l; }     # one per line
first_https()    { https_ports | head -1; }
all_ports()      { [[ $HTTP_MODE == redirect ]] && echo "$HTTP_PORT"; https_ports; }
https_url_base() { local p; p=$(first_https); if [[ $p == 443 ]]; then echo 'https://$host'; else echo "https://\$host:$p"; fi; }
have()  { command -v "$1" >/dev/null 2>&1; }
run()   { # run <description> <cmd...>
    local d=$1 out rc; shift; log "RUN   $*"
    out=$("$@" 2>&1); rc=$?; printf '%s\n' "$out" >> "$LOG_FILE"
    if (( rc == 0 )); then ok "$d"; else err "$d (exit $rc)"; printf '%s\n' "$out" | tail -n 8 | sed 's/^/         /' >&2; fi
    return $rc
}
nginx_version() { have nginx && nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1; }
version_ge()    { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" == "$2" ]]; }   # $1 >= $2
selinux_on()    { have getenforce && [[ $(getenforce 2>/dev/null) != Disabled ]]; }
safe_name()     { printf '%s' "$1" | tr -c 'A-Za-z0-9' '_' | sed 's/_\+/_/g; s/^_//; s/_$//'; }
port_owner()    { ss -tlnpH "sport = :$1" 2>/dev/null | grep -oE 'users:\(\("[^"]+' | head -1 | cut -d'"' -f2; }

# ------------------------------------------------------------------ state ---
save_state() {
    mkdir -p "$NGINX_DIR"
    {
        printf '# %s state - used as defaults on the next run\n' "$KX_NAME"
        local v; for v in DOMAIN ALIASES ADMIN_EMAIL CERT_MODE TLS_PROFILE HSTS HSTS_SUBDOMAINS CSP_MODE RATE BURST MAX_BODY DEFAULT_LOC HTTPS_PORTS HTTP_MODE HTTP_PORT; do
            printf '%s=%q\n' "$v" "${!v}"
        done
        local r; for r in "${ROUTES[@]}"; do printf 'ROUTES+=(%q)\n' "$r"; done
    } > "$STATE_FILE"
    chmod 600 "$STATE_FILE"
}
load_state() {
    [[ -f $STATE_FILE ]] || return 0
    ROUTES=()
    # shellcheck disable=SC1090
    source <(grep -E '^(DOMAIN|ALIASES|ADMIN_EMAIL|CERT_MODE|TLS_PROFILE|HSTS|HSTS_SUBDOMAINS|CSP_MODE|RATE|BURST|MAX_BODY|DEFAULT_LOC|HTTPS_PORTS|HTTP_MODE|HTTP_PORT)=|^ROUTES\+=' "$STATE_FILE")
    info "Loaded previous answers from $STATE_FILE"
}

# ------------------------------------------------------- backup/rollback ---
backup_nginx() {
    mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
    LAST_BACKUP="$BACKUP_DIR/nginx-$(date +%Y%m%d-%H%M%S).tar.gz"
    tar -czf "$LAST_BACKUP" -C "$(dirname "$NGINX_DIR")" "$(basename "$NGINX_DIR")" 2>>"$LOG_FILE" \
        && info "Backup of $NGINX_DIR -> $LAST_BACKUP" || { err "Backup failed - aborting change."; return 1; }
}
rollback() {
    [[ -n $LAST_BACKUP && -f $LAST_BACKUP ]] || { err "No backup to roll back to."; return 1; }
    warn "Rolling back to $LAST_BACKUP"
    rm -rf "${NGINX_DIR:?}.rollback-tmp"; mv "$NGINX_DIR" "${NGINX_DIR}.rollback-tmp"
    if tar -xzf "$LAST_BACKUP" -C "$(dirname "$NGINX_DIR")"; then rm -rf "${NGINX_DIR}.rollback-tmp"; ok "Previous configuration restored."
    else mv "${NGINX_DIR}.rollback-tmp" "$NGINX_DIR"; err "Rollback failed - check $NGINX_DIR manually."; fi
    selinux_on && restorecon -R "$NGINX_DIR" >/dev/null 2>&1
}
apply_config() {   # nginx -t ; reload/start ; rollback on failure
    local out
    if ! out=$(nginx -t 2>&1); then
        err "nginx configuration test failed:"; printf '%s\n' "$out" | sed 's/^/         /'
        log "$out"; rollback; return 1
    fi
    ok "nginx -t: configuration is valid"
    if systemctl is-active --quiet nginx; then run "Reload nginx" systemctl reload nginx
    else run "Enable and start nginx" systemctl enable --now nginx; fi || {
        journalctl -u nginx -n 15 --no-pager 2>/dev/null | sed 's/^/         /'; rollback; systemctl restart nginx >/dev/null 2>&1; return 1; }
}

#==============================================================================
#  DETECTION / PREREQUISITES
#==============================================================================
detect_os() {
    local ID="" ID_LIKE="" PRETTY_NAME=""
    if [[ -r /etc/os-release ]]; then   # read in a subshell: os-release sets NAME/VERSION etc.
        ID=$(. /etc/os-release; echo "${ID:-}"); ID_LIKE=$(. /etc/os-release; echo "${ID_LIKE:-}")
        PRETTY_NAME=$(. /etc/os-release; echo "${PRETTY_NAME:-}")
    fi
    OS_NAME=${PRETTY_NAME:-$(uname -sr)}
    case " ${ID:-} ${ID_LIKE:-} " in
        *" debian "*|*" ubuntu "*) OS_FAMILY=debian; PKG=apt; NGINX_USER=www-data ;;
        *" rhel "*|*" fedora "*|*" centos "*) OS_FAMILY=rhel; PKG=$(have dnf && echo dnf || echo yum); NGINX_USER=nginx ;;
        *) OS_FAMILY=unknown; PKG="" ;;
    esac
}
pkg_install() {
    case $PKG in
        apt) DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
        dnf|yum) "$PKG" install -y "$@" ;;
        *) err "Unsupported package manager."; return 1 ;;
    esac
}

check_prereqs() {
    step "Checking prerequisites"
    local issues=0 o p
    (( EUID == 0 )) && ok "Running as root" || { err "Must run as root"; ((issues++)); }
    [[ $OS_FAMILY != unknown ]] && ok "OS: $OS_NAME ($OS_FAMILY, $PKG)" || { err "Unsupported OS: $OS_NAME"; ((issues++)); }
    for p in openssl curl ss tar; do have "$p" && ok "$p available" || { warn "$p missing (will be installed)"; }; done
    if have nginx; then
        ok "nginx installed: $(nginx_version)"
        systemctl is-active --quiet nginx && ok "nginx service running" || warn "nginx service not running"
        nginx -t >/dev/null 2>&1 && ok "Current nginx configuration is valid" || warn "Current nginx configuration has errors (nginx -t)"
    else info "nginx not installed yet"; fi
    for p in $(all_ports); do
        o=$(port_owner "$p")
        if [[ -z $o ]]; then ok "Port $p free"
        elif [[ $o == nginx ]]; then ok "Port $p used by nginx"
        else err "Port $p is used by '$o' - stop it or nginx cannot start"; ((issues++)); fi
    done
    if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
        firewall-cmd --list-services | grep -qw https && ok "firewalld allows https" || warn "firewalld: http/https not open yet"
    elif have ufw && ufw status | grep -q 'Status: active'; then
        ufw status | grep -qE '443|Nginx' && ok "ufw allows 443" || warn "ufw: 80/443 not open yet"
    else info "No active host firewall detected"; fi
    if selinux_on; then
        info "SELinux: $(getenforce)"
        [[ $(getsebool httpd_can_network_connect 2>/dev/null) == *on ]] && ok "SELinux httpd_can_network_connect = on" \
            || warn "SELinux httpd_can_network_connect = off (needed for proxy_pass - will be set)"
    else info "SELinux: disabled / not present"; fi
    info "Public IP check: curl -s ifconfig.me (Let's Encrypt needs DNS -> this server on port 80)"
    printf '\n'
    (( issues == 0 )) && ok "Prerequisites OK." || warn "$issues blocking issue(s) found."
    return $issues
}

#==============================================================================
#  INSTALL
#==============================================================================
install_nginx() {
    step "Install Nginx"
    if have nginx; then ok "nginx already installed ($(nginx_version))"; ask_yn "Re-install / upgrade anyway?" n || { post_install; return 0; }; fi
    opt 1 "Distribution package" "(simplest, vendor-supported)"
    opt 2 "nginx.org stable repository" "(newer version, official upstream packages)"
    local c; choose c 2; (( c == 0 )) && return 0
    pkg_install openssl curl tar >/dev/null 2>&1
    if (( c == 2 )); then
        if [[ $OS_FAMILY == rhel ]]; then
            cat > /etc/yum.repos.d/nginx.repo <<'EOF'
[nginx-stable]
name=nginx stable repo
baseurl=https://nginx.org/packages/rhel/$releasever/$basearch/
gpgcheck=1
enabled=1
gpgkey=https://nginx.org/keys/nginx_signing.key
module_hotfixes=true
EOF
            ok "Added /etc/yum.repos.d/nginx.repo"
        else
            pkg_install gnupg2 ca-certificates lsb-release curl >/dev/null 2>&1
            curl -fsSL https://nginx.org/keys/nginx_signing.key | gpg --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg 2>>"$LOG_FILE" \
                || { err "Could not download the nginx.org signing key."; return 1; }
            local distro; distro=$(. /etc/os-release; echo "$ID")   # subshell
            echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/$distro $(lsb_release -cs) nginx" > /etc/apt/sources.list.d/nginx.list
            printf 'Package: *\nPin: origin nginx.org\nPin-Priority: 900\n' > /etc/apt/preferences.d/99nginx
            ok "Added nginx.org apt repository"
        fi
    elif [[ $OS_FAMILY == rhel ]] && have dnf && dnf -q module list nginx >/dev/null 2>&1; then
        info "Available nginx module streams:"; dnf -q module list nginx 2>/dev/null | grep -E '^nginx' | sed 's/^/         /'
        local s; ALLOW_EMPTY=1 ask s "Stream to enable (e.g. 1.24) - blank for default" ""
        [[ -n $s ]] && { dnf -y module reset nginx >/dev/null 2>&1; run "Enable module nginx:$s" dnf -y module enable "nginx:$s"; }
    fi
    run "Install nginx" pkg_install nginx || { hint "Check repository/proxy access."; return 1; }
    post_install
}

post_install() {
    mkdir -p "$NGINX_DIR/conf.d" "$NGINX_DIR/snippets" "$NGINX_DIR/ssl" "$ACME_ROOT"
    chmod 700 "$NGINX_DIR/ssl"
    systemctl enable nginx >/dev/null 2>&1
    if ! grep -qE 'include[[:space:]]+(/etc/nginx/)?conf\.d/\*\.conf' "$NGINX_DIR/nginx.conf"; then
        warn "nginx.conf does not include conf.d/*.conf - adding it to the http block."
        backup_nginx && sed -i '0,/^[[:space:]]*http[[:space:]]*{/s||&\n    include /etc/nginx/conf.d/*.conf;|' "$NGINX_DIR/nginx.conf"
    fi
    ok "nginx $(nginx_version) ready"
}

#==============================================================================
#  SITE QUESTIONS
#==============================================================================
collect_site() {
    step "Site settings"
    ask DOMAIN "Primary domain name (e.g. api.example.com)" "$DOMAIN" v_domain
    ALLOW_EMPTY=1 ask ALIASES "Additional names, space separated (optional)" "$ALIASES" v_domain
    collect_ports
    step "TLS profile"
    opt 1 "Intermediate - TLS 1.2 + 1.3" "(recommended: works with almost all clients)"
    opt 2 "Modern - TLS 1.3 only" "(strongest; old clients/Java 8/Windows 2012 cannot connect)"
    local c; choose c 2; case $c in 1) TLS_PROFILE=intermediate ;; 2) TLS_PROFILE=modern ;; esac
    step "Security headers"
    ask_yn "Send HSTS (browsers must always use HTTPS for this domain)?" "$([[ $HSTS == yes ]] && echo y || echo n)" && HSTS=yes || HSTS=no
    if [[ $HSTS == yes ]]; then ask_yn "Apply HSTS to all sub-domains too?" n && HSTS_SUBDOMAINS=yes || HSTS_SUBDOMAINS=no; fi
    opt 1 "Strict API Content-Security-Policy" "(default-src 'none' - for JSON APIs)"
    opt 2 "No CSP for now" "(if this host also serves a web front-end - add a tailored CSP later)"
    choose c 2; case $c in 1) CSP_MODE=api ;; 2) CSP_MODE=off ;; esac
    step "Limits"
    ask RATE  "Rate limit per client IP (requests/second)" "$RATE" v_number
    ask BURST "Burst allowance (extra queued requests)" "$BURST" v_number
    ask MAX_BODY "Maximum request body size (uploads)" "$MAX_BODY" v_size
    collect_routes
    save_state
}

collect_ports() {
    step "Listening ports"
    hint "HTTPS port(s): 443 is the standard; 8443 is common for APIs/admin. Several are allowed, e.g. '443 8443'."
    hint "The FIRST port listed is the one plain-HTTP requests are redirected to."
    local p o c
    while true; do
        ask HTTPS_PORTS "HTTPS port(s)" "$HTTPS_PORTS" v_ports
        HTTPS_PORTS=$(echo ${HTTPS_PORTS//,/ })
        opt 1 "Plain HTTP on a port redirects to HTTPS" "(recommended; required for Let's Encrypt)"
        opt 2 "No plain-HTTP listener at all" "(only the HTTPS ports are open)"
        choose c 2; [[ $c == 2 ]] && HTTP_MODE=off || HTTP_MODE=redirect
        if [[ $HTTP_MODE == redirect ]]; then
            ask HTTP_PORT "Plain-HTTP port" "$HTTP_PORT" v_port1
            if [[ " $HTTPS_PORTS " == *" $HTTP_PORT "* ]]; then warn "Port $HTTP_PORT cannot be both HTTP and HTTPS."; continue; fi
            [[ $HTTP_PORT != 80 ]] && warn "Let's Encrypt validation only works on port 80."
        fi
        break
    done
    for p in $(all_ports); do
        o=$(port_owner "$p")
        [[ -n $o && $o != nginx ]] && warn "Port $p is currently used by '$o' - nginx cannot start until it is freed."
    done
    ok "HTTPS: ${HTTPS_PORTS// /, }   HTTP: $([[ $HTTP_MODE == redirect ]] && echo "$HTTP_PORT -> redirect to HTTPS port $(first_https)" || echo off)"
}

collect_routes() {
    step "Reverse-proxy routes (API / back-end services)"
    if (( ${#ROUTES[@]} )); then
        info "Current routes:"; show_routes
        ask_yn "Keep these routes?" y && { collect_default; return; }
        ROUTES=()
    fi
    hint "Each route maps a URL prefix to one or more back-ends (load-balanced)."
    hint "Example: /api/  ->  127.0.0.1:8080,127.0.0.1:8081"
    local path be strip ws scheme
    while true; do
        ask path "URL prefix (e.g. /api/)" "/api/" v_path
        [[ $path == */ ]] || path="$path/"
        ask be "Back-end(s) host:port, comma separated" "127.0.0.1:8080" v_backends
        ask_yn "Back-end speaks HTTPS (not plain HTTP)?" n && scheme=https || scheme=http
        strip=no
        [[ $path != / ]] && ask_yn "Strip '$path' before forwarding? (/api/users -> /users)" n && strip=yes
        ask_yn "Enable WebSocket support on this route?" n && ws=yes || ws=no
        ROUTES+=("$path|$be|$strip|$ws|$scheme")
        ok "Route added: $path -> $scheme://$be (strip=$strip, websocket=$ws)"
        ask_yn "Add another route?" n || break
    done
    collect_default
}
collect_default() {
    local has_root=no r; for r in "${ROUTES[@]}"; do [[ ${r%%|*} == / ]] && has_root=yes; done
    [[ $has_root == yes ]] && { DEFAULT_LOC=proxy; return; }
    step "What should requests to other paths (e.g. /) return?"
    opt 1 "404 JSON response" "(API-only host)"
    opt 2 "Static files from /var/www/$DOMAIN" "(e.g. a front-end build)"
    local c; choose c 2; case $c in 1|0) DEFAULT_LOC=404 ;; 2) DEFAULT_LOC=static ;; esac
}
show_routes() {
    local r p b s w sc
    for r in "${ROUTES[@]}"; do IFS='|' read -r p b s w sc <<<"$r"
        printf '         %-16s -> %s://%s  %s(strip=%s websocket=%s)%s\n' "$p" "$sc" "$b" "$D" "$s" "$w" "$N"; done
}

#==============================================================================
#  CONFIG GENERATION
#==============================================================================
write_http_level() {   # conf.d/00-hardening.conf : http{} context directives
    cat > "$NGINX_DIR/conf.d/00-hardening.conf" <<EOF
# Managed by $KX_NAME $KX_VER - http-level hardening. Re-generated on each run.

# --- Rate / connection limiting (used by the site config) ---
limit_req_zone  \$binary_remote_addr zone=api_limit:10m rate=${RATE}r/s;
limit_conn_zone \$binary_remote_addr zone=conn_limit:10m;
limit_req_status  429;
limit_conn_status 429;

# --- WebSocket / keepalive aware Connection header ---
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ''      '';
}

# --- Request size / slow-client protection ---
client_body_buffer_size     16k;
client_header_buffer_size   1k;
large_client_header_buffers 4 16k;
client_body_timeout         15s;
client_header_timeout       15s;
send_timeout                30s;
reset_timedout_connection   on;

# --- Log format with timings (request + upstream) ---
log_format kx_main '\$remote_addr - \$remote_user [\$time_local] "\$request" \$status \$body_bytes_sent '
                   '"\$http_referer" "\$http_user_agent" rt=\$request_time '
                   'uct=\$upstream_connect_time urt=\$upstream_response_time ua="\$upstream_addr"';
EOF
    # server_tokens: edit in place if nginx.conf already sets it (avoids "duplicate directive")
    if grep -qE '^[[:space:]]*server_tokens' "$NGINX_DIR/nginx.conf"; then
        sed -i -E 's/^([[:space:]]*)server_tokens[[:space:]]+[a-z]+;/\1server_tokens off;/' "$NGINX_DIR/nginx.conf"
    else
        printf '\n# --- Hide nginx version ---\nserver_tokens off;\n' >> "$NGINX_DIR/conf.d/00-hardening.conf"
    fi
    ok "Wrote conf.d/00-hardening.conf (limits, timeouts, log format, server_tokens off)"
}

write_snippets() {
    local d="$NGINX_DIR/snippets" ciphers protos
    mkdir -p "$d"
    if [[ $TLS_PROFILE == modern ]]; then protos="TLSv1.3"; ciphers=""
    else
        protos="TLSv1.2 TLSv1.3"
        # Mozilla "intermediate" without DHE suites (no dhparam needed, ECDHE only)
        ciphers="ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
    fi
    {
        printf '# Managed by %s - TLS settings (%s profile)\n' "$KX_NAME" "$TLS_PROFILE"
        printf 'ssl_protocols %s;\n' "$protos"
        [[ -n $ciphers ]] && printf 'ssl_ciphers %s;\n' "$ciphers"
        printf 'ssl_prefer_server_ciphers off;\n'
        printf 'ssl_ecdh_curve X25519:prime256v1:secp384r1;\n'
        printf 'ssl_session_timeout 1d;\nssl_session_cache shared:KXSSL:10m;\nssl_session_tickets off;\n'
    } > "$d/kx-ssl.conf"

    local hsts="max-age=31536000"; [[ $HSTS_SUBDOMAINS == yes ]] && hsts+="; includeSubDomains"
    {
        printf '# Managed by %s - security headers.\n' "$KX_NAME"
        printf '# NOTE: an add_header inside a location{} REPLACES these - re-include this file there.\n'
        [[ $HSTS == yes ]] && printf 'add_header Strict-Transport-Security "%s" always;\n' "$hsts"
        printf 'add_header X-Content-Type-Options "nosniff" always;\n'
        printf 'add_header X-Frame-Options "DENY" always;\n'
        printf 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
        printf 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=()" always;\n'
        printf 'add_header Cross-Origin-Opener-Policy "same-origin" always;\n'
        [[ $CSP_MODE == api ]] && printf 'add_header Content-Security-Policy "default-src '"'"'none'"'"'; frame-ancestors '"'"'none'"'"'" always;\n'
    } > "$d/kx-security-headers.conf"

    cat > "$d/kx-proxy.conf" <<'EOF'
# Managed by nginx-setup - common reverse-proxy settings
proxy_http_version 1.1;
proxy_set_header Host              $host;
proxy_set_header X-Real-IP         $remote_addr;
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host  $host;
proxy_set_header X-Forwarded-Port  $server_port;
proxy_set_header Upgrade           $http_upgrade;
proxy_set_header Connection        $connection_upgrade;
proxy_connect_timeout 5s;
# proxy_read_timeout / proxy_send_timeout are set per route in the site file
proxy_next_upstream   error timeout http_502 http_503 http_504;
proxy_next_upstream_tries 2;
proxy_hide_header X-Powered-By;
proxy_hide_header X-AspNet-Version;
proxy_hide_header X-AspNetMvc-Version;
EOF
    ok "Wrote snippets: kx-ssl.conf ($TLS_PROFILE), kx-security-headers.conf, kx-proxy.conf"
}

cert_paths() {   # sets CRT KEY for the current DOMAIN / CERT_MODE
    if [[ $CERT_MODE == letsencrypt && -f /etc/letsencrypt/live/$DOMAIN/fullchain.pem ]]; then
        CRT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"; KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
    else
        CRT="$NGINX_DIR/ssl/$DOMAIN/fullchain.pem"; KEY="$NGINX_DIR/ssl/$DOMAIN/privkey.pem"
    fi
}

write_site() {
    local f="$NGINX_DIR/conf.d/$DOMAIN.conf" ver names r p b s w sc up be IFS_OLD http2_listen="" http2_dir=""
    ver=$(nginx_version); ver=${ver:-1.20.0}
    if version_ge "$ver" "1.25.1"; then http2_dir="    http2 on;"; else http2_listen=" http2"; fi
    names="$DOMAIN${ALIASES:+ $ALIASES}"
    cert_paths
    {
        printf '# Managed by %s %s - site %s - generated %s\n' "$KX_NAME" "$KX_VER" "$DOMAIN" "$(date '+%F %T')"
        printf '# Re-run the script to regenerate; manual edits will be overwritten.\n\n'
        # upstreams
        for r in "${ROUTES[@]}"; do
            IFS='|' read -r p b s w sc <<<"$r"
            up="up_$(safe_name "$DOMAIN")_$(safe_name "$p")"; [[ $p == / ]] && up="up_$(safe_name "$DOMAIN")_root"
            printf 'upstream %s {\n' "$up"
            IFS_OLD=$IFS; IFS=,; for be in $b; do printf '    server %s max_fails=3 fail_timeout=10s;\n' "$be"; done; IFS=$IFS_OLD
            printf '    keepalive 32;\n}\n\n'
        done
        if [[ $HTTP_MODE == redirect ]]; then
            cat <<EOF
# ---- HTTP (port $HTTP_PORT): ACME challenge + redirect everything to HTTPS ----
server {
    listen $HTTP_PORT;
    listen [::]:$HTTP_PORT;
    server_name $names;

    location ^~ /.well-known/acme-challenge/ {
        root $ACME_ROOT;
        default_type "text/plain";
    }
    location / {
        return 301 $(https_url_base)\$request_uri;
    }
}

EOF
        fi
        printf '# ---- HTTPS (port(s) %s) ----\nserver {\n' "${HTTPS_PORTS// /, }"
        local hp; for hp in $(https_ports); do
            printf '    listen %s ssl%s;\n    listen [::]:%s ssl%s;\n' "$hp" "$http2_listen" "$hp" "$http2_listen"
        done
        cat <<EOF
${http2_dir}
    server_name $names;

    ssl_certificate     $CRT;
    ssl_certificate_key $KEY;
    include $NGINX_DIR/snippets/kx-ssl.conf;
    include $NGINX_DIR/snippets/kx-security-headers.conf;

    access_log /var/log/nginx/$DOMAIN.access.log kx_main;
    error_log  /var/log/nginx/$DOMAIN.error.log warn;

    client_max_body_size $MAX_BODY;
    keepalive_timeout 30s;
    limit_conn conn_limit 50;

    # Block hidden files (.git, .env, ...) except ACME
    location ~ /\.(?!well-known/) {
        deny all;
        access_log off;
        log_not_found off;
    }

    # Local health check for monitoring (localhost only)
    location = /nginx-health {
        allow 127.0.0.1;
        allow ::1;
        deny all;
        access_log off;
        default_type text/plain;
        return 200 "ok\n";
    }

EOF
        for r in "${ROUTES[@]}"; do
            IFS='|' read -r p b s w sc <<<"$r"
            up="up_$(safe_name "$DOMAIN")_$(safe_name "$p")"; [[ $p == / ]] && up="up_$(safe_name "$DOMAIN")_root"
            printf '    # Route %s -> %s (strip=%s, websocket=%s)\n' "$p" "$b" "$s" "$w"
            printf '    location %s {\n' "$p"
            printf '        limit_req zone=api_limit burst=%s nodelay;\n' "$BURST"
            printf '        include %s/snippets/kx-proxy.conf;\n' "$NGINX_DIR"
            if [[ $w == yes ]]; then printf '        proxy_read_timeout 3600s;\n        proxy_send_timeout 3600s;\n'
            else printf '        proxy_read_timeout 60s;\n        proxy_send_timeout 60s;\n'; fi
            if [[ $sc == https ]]; then
                printf '        proxy_ssl_server_name on;\n        proxy_ssl_protocols TLSv1.2 TLSv1.3;\n'
                printf '        # proxy_ssl_verify on; proxy_ssl_trusted_certificate /path/ca.pem;   # enable to verify the back-end cert\n'
            fi
            if [[ $s == yes ]]; then printf '        proxy_pass %s://%s/;\n' "$sc" "$up"
            else printf '        proxy_pass %s://%s;\n' "$sc" "$up"; fi
            printf '    }\n\n'
        done
        case $DEFAULT_LOC in
            404)    printf '    location / {\n        default_type application/json;\n        return 404 '"'"'{"error":"not found"}'"'"';\n    }\n' ;;
            static) printf '    root /var/www/%s;\n    index index.html;\n    location / {\n        limit_req zone=api_limit burst=%s nodelay;\n        try_files $uri $uri/ /index.html;\n    }\n' "$DOMAIN" "$BURST" ;;
            proxy)  : ;;  # "/" is one of the routes
        esac
        printf '}\n'
    } > "$f"
    if [[ $DEFAULT_LOC == static ]]; then
        mkdir -p "/var/www/$DOMAIN"
        [[ -f /var/www/$DOMAIN/index.html ]] || printf '<!doctype html><title>%s</title><h1>%s is up</h1>\n' "$DOMAIN" "$DOMAIN" > "/var/www/$DOMAIN/index.html"
        selinux_on && restorecon -R "/var/www/$DOMAIN" >/dev/null 2>&1
    fi
    ok "Wrote site config: $f"
}

write_catchall() {   # unknown Host headers / direct-IP access -> drop connection
    local ver f="$NGINX_DIR/conf.d/zz-default-deny.conf"; ver=$(nginx_version); ver=${ver:-1.20.0}
    if ! version_ge "$ver" "1.19.4"; then warn "nginx < 1.19.4: skipping HTTPS catch-all (needs ssl_reject_handshake)."; return 0; fi
    local hp
    {
        printf '# Managed by %s - requests for unknown hosts / bare IP are dropped\n' "$KX_NAME"
        if [[ $HTTP_MODE == redirect ]]; then
            printf 'server {\n    listen %s default_server;\n    listen [::]:%s default_server;\n    server_name _;\n' "$HTTP_PORT" "$HTTP_PORT"
            printf '    location ^~ /.well-known/acme-challenge/ { root %s; }\n    location / { return 444; }\n}\n' "$ACME_ROOT"
        fi
        printf 'server {\n'
        for hp in $(https_ports); do printf '    listen %s ssl default_server;\n    listen [::]:%s ssl default_server;\n' "$hp" "$hp"; done
        printf '    server_name _;\n    ssl_reject_handshake on;\n}\n'
    } > "$f"
    ok "Wrote catch-all default server (unknown hosts are rejected)"
}

disable_distro_default() {
    # Debian/Ubuntu: sites-enabled/default ; nginx.org: conf.d/default.conf ; RHEL: server{} inside nginx.conf
    local changed=0
    if [[ -L $NGINX_DIR/sites-enabled/default || -f $NGINX_DIR/sites-enabled/default ]]; then
        rm -f "$NGINX_DIR/sites-enabled/default"; ok "Disabled sites-enabled/default"; changed=1; fi
    if [[ -f $NGINX_DIR/conf.d/default.conf ]]; then
        mv "$NGINX_DIR/conf.d/default.conf" "$NGINX_DIR/conf.d/default.conf.disabled"; ok "Disabled conf.d/default.conf"; changed=1; fi
    if grep -qE '^[[:space:]]*server[[:space:]]*\{' "$NGINX_DIR/nginx.conf"; then
        # comment out every active server{} block directly inside http{} of nginx.conf
        awk '
            function count(s, ch,   n) { n = gsub(ch, "", s); return n }
            {
                line = $0; code = line; sub(/#.*/, "", code)
                if (!inblk && depth == 1 && code ~ /^[[:space:]]*server[[:space:]]*\{/) { inblk = 1; bd = 0 }
                if (inblk) {
                    bd += count(code, "{") - count(code, "}")
                    print "#KX# " line
                    if (bd <= 0) inblk = 0
                    next
                }
                depth += count(code, "{") - count(code, "}")
                print line
            }' "$NGINX_DIR/nginx.conf" > "$NGINX_DIR/nginx.conf.kx" && mv "$NGINX_DIR/nginx.conf.kx" "$NGINX_DIR/nginx.conf"
        ok "Commented out the default server{} block(s) in nginx.conf (marked #KX#)"; changed=1
    fi
    (( changed )) || info "No distribution default site found."
}

#==============================================================================
#  CERTIFICATES
#==============================================================================
make_selfsigned() {   # bootstrap or permanent self-signed cert
    local dir="$NGINX_DIR/ssl/$DOMAIN" san="DNS:$DOMAIN" a
    mkdir -p "$dir"; chmod 700 "$dir"
    for a in $ALIASES; do san+=",DNS:$a"; done
    [[ $DOMAIN =~ ^[0-9.]+$ ]] && san="IP:$DOMAIN"
    if openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 825 \
        -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" -subj "/CN=$DOMAIN" \
        -addext "subjectAltName=$san" -addext "extendedKeyUsage=serverAuth" >>"$LOG_FILE" 2>&1; then
        chmod 600 "$dir/privkey.pem"; ok "Self-signed certificate created ($dir, valid 825 days, SAN $san)"
    else err "openssl failed to create a self-signed certificate - see $LOG_FILE"; return 1; fi
}

# --- helpers for certificate import -------------------------------------------
ask_password() {  # ask_password <var> <prompt>  (hidden input, may be empty)
    local __v=$1 __a
    printf '  %s?%s %s: ' "$C" "$N" "$2"; IFS= read -rs __a; printf '\n'
    printf -v "$__v" '%s' "$__a"
}
is_pkcs12() {   # binary file that openssl recognises as PKCS#12 (asks for / rejects a password)
    grep -q -- '-----BEGIN' "$1" 2>/dev/null && return 1
    openssl pkcs12 -in "$1" -info -noout -passin pass: >/dev/null 2>&1 && return 0
    local out; out=$(openssl pkcs12 -in "$1" -info -noout -passin pass: 2>&1)   # no pipe: pipefail is set
    grep -qi 'mac verify\|invalid password\|MAC:' <<<"$out"
}
pkcs12_run() {    # pkcs12_run <pfx> <args...>  - retries with -legacy (old RC2/3DES PFX on OpenSSL 3)
    local f=$1; shift
    PFXPASS="$PFXPASS" openssl pkcs12 -in "$f" -passin env:PFXPASS "$@" 2>>"$LOG_FILE" && return 0
    PFXPASS="$PFXPASS" openssl pkcs12 -legacy -in "$f" -passin env:PFXPASS "$@" 2>>"$LOG_FILE"
}
extract_pfx() {   # extract_pfx <pfx> <workdir>  -> sets c k ch
    local f=$1 w=$2 tries=0
    while true; do
        ask_password PFXPASS "Password for $(basename "$f") (Enter if none)"
        export PFXPASS
        if pkcs12_run "$f" -info -noout </dev/null >/dev/null 2>&1 || pkcs12_run "$f" -nokeys -out /dev/null >/dev/null 2>&1; then break; fi
        ((++tries >= 3)) && { err "Wrong password (or damaged file) - giving up."; unset PFXPASS; return 1; }
        warn "Wrong password - try again."
    done
    pkcs12_run "$f" -clcerts -nokeys -out "$w/cert.pem"  || { err "Could not extract the certificate from the PFX."; return 1; }
    pkcs12_run "$f" -nocerts -nodes  -out "$w/key.pem"   || { err "Could not extract the private key from the PFX."; return 1; }
    pkcs12_run "$f" -cacerts -nokeys -out "$w/chain.pem" || : > "$w/chain.pem"
    unset PFXPASS
    # strip "Bag Attributes" text so only PEM blocks remain
    openssl x509 -in "$w/cert.pem" -out "$w/cert.clean" 2>>"$LOG_FILE" && mv "$w/cert.clean" "$w/cert.pem"
    openssl pkey -in "$w/key.pem" -out "$w/key.clean" 2>>"$LOG_FILE" && mv "$w/key.clean" "$w/key.pem"
    sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$w/chain.pem" > "$w/chain.clean" && mv "$w/chain.clean" "$w/chain.pem"
    [[ -s $w/key.pem ]] || { err "The PFX does not contain a private key."; return 1; }
    c="$w/cert.pem"; k="$w/key.pem"; ch=""
    [[ -s $w/chain.pem ]] && ch="$w/chain.pem"
    ok "Extracted from PFX: certificate, private key$([[ -n $ch ]] && echo ", $(grep -c 'BEGIN CERTIFICATE' "$ch") CA certificate(s)")"
}
to_pem_cert() {   # converts a DER (.cer/.der) cert to PEM if needed; echoes the usable path
    local f=$1 w=$2 n
    grep -q -- '-----BEGIN CERTIFICATE-----' "$f" 2>/dev/null && { echo "$f"; return 0; }   # already PEM (may hold several certs)
    n="$w/$(basename "$f").pem"
    openssl x509 -inform der -in "$f" -outform pem -out "$n" 2>>"$LOG_FILE" && grep -q 'BEGIN CERTIFICATE' "$n" && { info "Converted binary (DER) certificate $(basename "$f") to PEM" >&2; echo "$n"; return 0; }
    # PKCS#7 bundle (.p7b)
    openssl pkcs7 -in "$f" -print_certs -out "$n" 2>>"$LOG_FILE" || openssl pkcs7 -inform der -in "$f" -print_certs -out "$n" 2>>"$LOG_FILE" \
        && { sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$n" > "$n.c" && mv "$n.c" "$n"; info "Converted PKCS#7 bundle $(basename "$f") to PEM" >&2; echo "$n"; return 0; }
    return 1
}
to_plain_key() {  # decrypts a password-protected key / converts DER key; echoes usable path
    local f=$1 w=$2 n="$w/key.plain.pem" pw tries=0
    openssl pkey -in "$f" -passin pass: -out "$n" 2>/dev/null && { echo "$n"; return 0; }
    openssl pkey -inform der -in "$f" -out "$n" 2>/dev/null && { echo "$n"; return 0; }
    grep -q 'ENCRYPTED' "$f" 2>/dev/null || return 1
    info "The private key is password-protected (nginx needs it unencrypted)." >&2
    while (( tries++ < 3 )); do
        ask_password pw "Key password" >&2
        KEYPASS="$pw" openssl pkey -in "$f" -passin env:KEYPASS -out "$n" 2>/dev/null && { info "Private key decrypted" >&2; echo "$n"; return 0; }
        warn "Wrong password." >&2
    done
    return 1
}

import_existing_cert() {
    step "Use your own certificate"
    hint "Accepted: .pfx/.p12 (certificate + key in one file), or separate .crt/.cer/.pem + .key files."
    hint "PFX, binary .cer, .p7b chains and password-protected keys are converted automatically."
    local c k ch="" dir="$NGINX_DIR/ssl/$DOMAIN" end w
    w=$(mktemp -d /tmp/kxcert.XXXXXX) || return 1; chmod 700 "$w"
    # shellcheck disable=SC2064
    trap "rm -rf '$w'" RETURN
    ask c "Path to the certificate file (.pfx / .p12 / .crt / .cer / .pem)"
    [[ -r $c ]] || { err "Cannot read $c"; return 1; }
    if [[ ${c,,} == *.pfx || ${c,,} == *.p12 ]] || { ! openssl x509 -in "$c" -noout </dev/null >/dev/null 2>&1 && is_pkcs12 "$c"; }; then
        info "PKCS#12 (PFX) file detected - extracting certificate, key and chain."
        extract_pfx "$c" "$w" || return 1
        if [[ -z $ch ]]; then
            warn "The PFX contains no intermediate CA certificate(s)."
            ALLOW_EMPTY=1 ask ch "Path to the intermediate CA bundle from your CA (blank to continue without)" ""
        fi
    else
        c=$(to_pem_cert "$c" "$w") || { err "Not a recognised certificate (PEM, DER, PKCS#7 or PFX)."; return 1; }
        ask k "Path to the private key file (.key / .pem)"
        [[ -r $k ]] || { err "Cannot read $k"; return 1; }
        k=$(to_plain_key "$k" "$w") || { err "Not a usable private key (or wrong password)."; return 1; }
        ALLOW_EMPTY=1 ask ch "Path to separate intermediate CA bundle (blank if already in the certificate file)" ""
    fi
    if [[ -n $ch ]]; then
        [[ -r $ch ]] || { err "Cannot read $ch"; return 1; }
        ch=$(to_pem_cert "$ch" "$w") || { err "Intermediate bundle is not a recognised certificate format."; return 1; }
    fi
    openssl x509 -in "$c" -noout </dev/null >/dev/null 2>&1 || { err "Certificate could not be read."; return 1; }
    openssl pkey -in "$k" -noout </dev/null >/dev/null 2>&1 || { err "Private key could not be read."; return 1; }
    if [[ "$(openssl x509 -in "$c" -noout -pubkey | openssl sha256)" != "$(openssl pkey -in "$k" -pubout | openssl sha256)" ]]; then
        err "Private key does NOT match the certificate."; return 1; fi
    ok "Key matches certificate"
    end=$(openssl x509 -in "$c" -noout -enddate | cut -d= -f2)
    openssl x509 -in "$c" -noout -checkend 0 >/dev/null || { err "Certificate EXPIRED on $end"; return 1; }
    openssl x509 -in "$c" -noout -checkend 2592000 >/dev/null || warn "Certificate expires within 30 days ($end)"
    info "Subject: $(openssl x509 -in "$c" -noout -subject | cut -d= -f2-)   Expires: $end"
    openssl x509 -in "$c" -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:$DOMAIN" || warn "Certificate SAN does not list $DOMAIN - browsers will reject it."
    mkdir -p "$dir"; chmod 700 "$dir"
    cat "$c" > "$dir/fullchain.pem"; [[ -n $ch ]] && { printf '\n' >> "$dir/fullchain.pem"; cat "$ch" >> "$dir/fullchain.pem"; }
    cat "$k" > "$dir/privkey.pem"; chmod 600 "$dir/privkey.pem"; chmod 644 "$dir/fullchain.pem"
    selinux_on && restorecon -R "$dir" >/dev/null 2>&1
    (( $(grep -c 'BEGIN CERTIFICATE' "$dir/fullchain.pem") < 2 )) && warn "Only one certificate in the chain - add the intermediate CA or some clients will fail."
    ok "Certificate installed to $dir"
}

install_certbot() {
    have certbot && return 0
    info "Installing certbot..."
    if [[ $OS_FAMILY == rhel ]]; then
        pkg_install certbot >>"$LOG_FILE" 2>&1 || {
            warn "certbot not in enabled repos - it is provided by EPEL."
            ask_yn "Enable EPEL and install certbot?" y || return 1
            pkg_install epel-release >>"$LOG_FILE" 2>&1 || pkg_install "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm" >>"$LOG_FILE" 2>&1
            pkg_install certbot >>"$LOG_FILE" 2>&1; }
    else pkg_install certbot >>"$LOG_FILE" 2>&1; fi
    have certbot && ok "certbot installed" || { err "certbot installation failed."; return 1; }
}

obtain_letsencrypt() {
    step "Let's Encrypt certificate"
    hint "Requirements: DNS for $DOMAIN ${ALIASES} points to this server and TCP 80 is reachable from the internet."
    install_certbot || return 1
    ask ADMIN_EMAIL "E-mail for expiry notices" "$ADMIN_EMAIL" v_email
    local d args=(-d "$DOMAIN"); for d in $ALIASES; do args+=(-d "$d"); done
    mkdir -p "$ACME_ROOT"; selinux_on && restorecon -R "$ACME_ROOT" >/dev/null 2>&1
    local test=(); ask_yn "Do a dry run against the staging server first? (avoids rate limits)" y && test=(--dry-run)
    if ((${#test[@]})); then
        run "Let's Encrypt dry run" certbot certonly --webroot -w "$ACME_ROOT" "${args[@]}" -m "$ADMIN_EMAIL" --agree-tos -n "${test[@]}" \
            || { hint "Check DNS (dig +short $DOMAIN), port 80 reachability and $LOG_FILE"; return 1; }
    fi
    run "Request certificate for ${args[*]//-d /}" certbot certonly --webroot -w "$ACME_ROOT" "${args[@]}" -m "$ADMIN_EMAIL" \
        --agree-tos -n --keep-until-expiring --deploy-hook "systemctl reload nginx" || return 1
    systemctl enable --now certbot-renew.timer >/dev/null 2>&1 || systemctl enable --now certbot.timer >/dev/null 2>&1
    ok "Certificate issued; auto-renewal timer enabled (renewals reload nginx)"
    save_state
}

#==============================================================================
#  FIREWALL / SELINUX
#==============================================================================
selinux_label_port() {   # nginx may only bind ports labelled http_port_t
    local p=$1 list
    have semanage || pkg_install policycoreutils-python-utils >>"$LOG_FILE" 2>&1 || { warn "semanage missing - cannot label port $p"; return 1; }
    list=$(semanage port -l 2>/dev/null)          # captured first: grep -q in a pipe + pipefail gives false negatives
    if grep -E '^http_port_t[[:space:]]+tcp' <<<"$list" | grep -qE "(^|[ ,])$p(,|$)"; then ok "SELinux: port $p already allowed for nginx (http_port_t)"; return 0; fi
    { semanage port -a -t http_port_t -p tcp "$p" || semanage port -m -t http_port_t -p tcp "$p"; } >>"$LOG_FILE" 2>&1 \
        && ok "SELinux: port $p labelled http_port_t" || err "SELinux: could not label port $p (nginx will fail to bind it)"
}
configure_firewall_selinux() {
    step "Firewall and SELinux"
    local p
    if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
        for p in $(all_ports); do
            case $p in
                80)  run "firewalld: allow service http"  firewall-cmd --permanent --add-service=http ;;
                443) run "firewalld: allow service https" firewall-cmd --permanent --add-service=https ;;
                *)   run "firewalld: allow ${p}/tcp" firewall-cmd --permanent --add-port="${p}/tcp" ;;
            esac
        done
        firewall-cmd --reload >/dev/null 2>&1 && ok "firewalld reloaded"
    elif have ufw && ufw status | grep -q 'Status: active'; then
        for p in $(all_ports); do run "ufw: allow ${p}/tcp" ufw allow "${p}/tcp"; done
    else info "No active firewall - nothing to open."; fi
    hint "Also open TCP $(all_ports | paste -sd, -) on any network / cloud firewall in front of this server."
    if selinux_on; then
        run "SELinux: allow nginx to connect to back-ends (httpd_can_network_connect)" setsebool -P httpd_can_network_connect 1
        for p in $(all_ports); do selinux_label_port "$p"; done
        restorecon -R "$NGINX_DIR" "$ACME_ROOT" >/dev/null 2>&1
    fi
}

#==============================================================================
#  BUILD / TEST
#==============================================================================
build_config() {   # generate everything for the current answers and apply
    [[ -n $DOMAIN ]] || { err "Site not configured - run 'Configure site' first."; return 1; }
    have nginx || { err "nginx is not installed."; return 1; }
    step "Generating configuration for $DOMAIN"
    backup_nginx || return 1
    mkdir -p "$NGINX_DIR/conf.d" "$NGINX_DIR/snippets" "$NGINX_DIR/ssl" "$ACME_ROOT"
    cert_paths
    [[ -f $CRT && -f $KEY ]] || { info "No certificate yet - creating a temporary self-signed one."; make_selfsigned || return 1; cert_paths; }
    write_http_level
    write_snippets
    write_site
    if ask_yn "Disable the distribution's default site and drop requests for unknown hosts? (recommended)" y; then
        disable_distro_default; write_catchall
    fi
    apply_config && save_state
}

setup_certificate() {
    [[ -n $DOMAIN ]] || { err "Configure the site first."; return 1; }
    step "Certificate for $DOMAIN"
    opt 1 "Let's Encrypt (free, trusted, auto-renew)" "(needs public DNS + port 80)"
    opt 2 "My own certificate (company / commercial CA)"
    opt 3 "Self-signed" "(testing / internal only - clients show a warning)"
    local c; choose c 3
    case $c in
        0) return 0 ;;
        1) if [[ $HTTP_MODE != redirect || $HTTP_PORT != 80 ]]; then
               err "Let's Encrypt needs plain HTTP on port 80 (currently: $([[ $HTTP_MODE == redirect ]] && echo "port $HTTP_PORT" || echo off))."
               hint "Change the ports in 'Configure site', or use your own certificate / PFX."; return 1
           fi
           CERT_MODE=letsencrypt
           # nginx must already serve the ACME path on port 80
           systemctl is-active --quiet nginx || build_config || return 1
           obtain_letsencrypt || { warn "Keeping the current (temporary) certificate."; CERT_MODE=selfsigned; save_state; return 1; } ;;
        2) CERT_MODE=existing; import_existing_cert || return 1 ;;
        3) CERT_MODE=selfsigned; make_selfsigned || return 1; [[ $HSTS == yes ]] && warn "HSTS with a self-signed cert: browsers cannot click through warnings." ;;
    esac
    save_state
    backup_nginx && write_site && apply_config
}

test_site() {
    [[ -n $DOMAIN ]] || { err "No site configured."; return 1; }
    step "Testing $DOMAIN"
    local code hdr r p b s w sc be proto tp loc hp
    tp=$(first_https)
    nginx -t >/dev/null 2>&1 && ok "nginx -t OK" || err "nginx -t reports errors"
    systemctl is-active --quiet nginx && ok "nginx running" || err "nginx not running"
    if [[ $HTTP_MODE == redirect ]]; then
        read -r code loc < <(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --resolve "$DOMAIN:$HTTP_PORT:127.0.0.1" "http://$DOMAIN:$HTTP_PORT/" --max-time 5)
        [[ $code == 301 ]] && ok "HTTP :$HTTP_PORT -> $loc (301)" || warn "HTTP :$HTTP_PORT returned $code (expected 301)"
    else
        ok "Plain HTTP disabled (no listener)"
    fi
    for hp in $(https_ports); do
        code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$DOMAIN:$hp:127.0.0.1" "https://$DOMAIN:$hp/" --max-time 5)
        [[ $code != 000 ]] && ok "HTTPS port $hp responds (HTTP $code)" || err "No HTTPS response on 127.0.0.1:$hp"
    done
    hdr=$(curl -sk -D - -o /dev/null --resolve "$DOMAIN:$tp:127.0.0.1" "https://$DOMAIN:$tp/" --max-time 5)
    for h in Strict-Transport-Security X-Content-Type-Options X-Frame-Options Referrer-Policy; do
        grep -qi "^$h:" <<<"$hdr" && ok "Header $h present" || { [[ $h == Strict-Transport-Security && $HSTS == no ]] || warn "Header $h missing"; }
    done
    grep -qi '^Server: nginx/' <<<"$hdr" && warn "Server header still shows the version" || ok "nginx version hidden"
    for proto in tls1 tls1_1 tls1_2 tls1_3; do
        if echo | timeout 5 openssl s_client -connect "127.0.0.1:$tp" -servername "$DOMAIN" "-$proto" >/dev/null 2>&1; then
            case $proto in tls1|tls1_1) err "${proto//_/.} ACCEPTED (should be refused)";; *) ok "${proto//_/.} accepted";; esac
        else
            case $proto in tls1|tls1_1) ok "${proto//_/.} refused";; tls1_2) [[ $TLS_PROFILE == modern ]] && ok "tls1.2 refused (modern)" || err "tls1.2 refused";; *) err "${proto//_/.} refused";; esac
        fi
    done
    local exp; exp=$(echo | openssl s_client -connect "127.0.0.1:$tp" -servername "$DOMAIN" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
    [[ -n $exp ]] && info "Certificate served expires: $exp"
    for r in "${ROUTES[@]}"; do
        IFS='|' read -r p b s w sc <<<"$r"
        local IFS_OLD=$IFS; IFS=,
        for be in $b; do
            if timeout 3 bash -c "exec 3<>/dev/tcp/${be%:*}/${be##*:}" 2>/dev/null; then ok "Back-end $be (route $p) reachable"
            else err "Back-end $be (route $p) NOT reachable - nginx will return 502"; fi
        done; IFS=$IFS_OLD
        code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$DOMAIN:$tp:127.0.0.1" "https://$DOMAIN:$tp$p" --max-time 8)
        info "GET https://$DOMAIN:$tp$p -> HTTP $code"
    done
    if [[ $tp == 443 ]]; then hint "External grade: https://www.ssllabs.com/ssltest/analyze.html?d=$DOMAIN"
    else hint "External check for port $tp: testssl.sh $DOMAIN:$tp  (SSL Labs only tests port 443)"; fi
}

show_summary() {
    step "Summary"
    cert_paths 2>/dev/null
    printf '   %-20s %s\n' "Domain:" "${DOMAIN:-<none>} ${ALIASES}"
    printf '   %-20s %s\n' "Certificate:" "${CERT_MODE:-<none>}  ${CRT:-}"
    printf '   %-20s %s\n' "TLS profile:" "$TLS_PROFILE"
    printf '   %-20s %s\n' "HSTS / CSP:" "$HSTS (subdomains: $HSTS_SUBDOMAINS) / $CSP_MODE"
    printf '   %-20s %s\n' "Ports:" "HTTPS ${HTTPS_PORTS// /, }  |  HTTP $([[ $HTTP_MODE == redirect ]] && echo "$HTTP_PORT (redirect)" || echo off)"
    printf '   %-20s %s\n' "Rate limit:" "${RATE} r/s per IP, burst $BURST, max body $MAX_BODY"
    printf '   %-20s %s\n' "Default location:" "$DEFAULT_LOC"
    printf '   %-20s\n' "Routes:"; show_routes
    printf '   %-20s %s\n' "Site config:" "$NGINX_DIR/conf.d/${DOMAIN:-?}.conf"
    printf '   %-20s %s\n' "nginx:" "$(nginx_version || echo -) ($(systemctl is-active nginx 2>/dev/null))"
    printf '   %-20s %s\n' "Backups:" "$BACKUP_DIR"
    printf '   %-20s %s\n' "Log:" "$LOG_FILE"
}

restore_backup_menu() {
    step "Restore a previous configuration"
    local files=() f i c
    while IFS= read -r f; do files+=("$f"); done < <(ls -1t "$BACKUP_DIR"/nginx-*.tar.gz 2>/dev/null | head -10)
    (( ${#files[@]} )) || { info "No backups found."; return 0; }
    for i in "${!files[@]}"; do opt "$((i+1))" "$(basename "${files[$i]}")"; done
    choose c "${#files[@]}"; (( c == 0 )) && return 0
    LAST_BACKUP=${files[$((c-1))]}
    ask_yn "Replace the current $NGINX_DIR with this backup?" n || return 0
    rollback && apply_config
}

#==============================================================================
#  WIZARD / MENU
#==============================================================================
wizard() {
    banner; step "Guided setup: prerequisites -> install -> site -> config -> certificate -> firewall -> test"
    check_prereqs || ask_yn "Continue anyway?" n || return 1
    have nginx || install_nginx || return 1
    post_install
    collect_site
    configure_firewall_selinux
    build_config || return 1
    setup_certificate
    test_site
    show_summary
}

main_menu() {
    local c
    while true; do
        banner
        printf '\n  %sSetup%s\n' "$W" "$N"
        opt 1 "Check prerequisites"
        opt 2 "Install Nginx"
        opt 3 "Configure site (domain, TLS profile, headers, limits, proxy routes)"
        opt 4 "Generate & apply configuration (with hardening)"
        opt 5 "Certificate: Let's Encrypt / own certificate / self-signed"
        opt 6 "Firewall & SELinux"
        printf '  %sOperate%s\n' "$W" "$N"
        opt 7 "Test the site (redirect, headers, TLS versions, back-ends)"
        opt 8 "Edit proxy routes only"
        opt 9 "Show summary"
        opt 10 "Restore a previous configuration backup"
        opt 11 "${G}Guided end-to-end setup (wizard)${N}"
        opt 0 "Exit"
        choose c 11
        case $c in
            0) show_summary; printf '\n'; exit 0 ;;
            1) check_prereqs ;;
            2) install_nginx ;;
            3) collect_site ;;
            4) build_config ;;
            5) setup_certificate ;;
            6) configure_firewall_selinux ;;
            7) test_site ;;
            8) collect_routes; save_state; ask_yn "Apply now?" y && build_config ;;
            9) show_summary ;;
            10) restore_backup_menu ;;
            11) wizard ;;
        esac
        pause
    done
}

main() {
    local mode=menu a
    for a in "$@"; do case $a in
        --wizard) mode=wizard ;; --check) mode=check ;; --no-color) NO_COLOR=1 ;;
        -h|--help) echo "Usage: sudo $0 [--wizard|--check] [--no-color]"; exit 0 ;;
        *) echo "Unknown option $a" >&2; exit 2 ;; esac; done
    setup_colors
    (( EUID == 0 )) || { have sudo && exec sudo -E bash "$0" "$@"; echo "Run as root." >&2; exit 1; }
    [[ -t 0 ]] || { echo "Interactive script - run it from a terminal." >&2; exit 1; }
    mkdir -p "/var/log/$KX_NAME"; LOG_FILE="/var/log/$KX_NAME/$KX_NAME-$(date +%Y%m%d-%H%M%S).log"; : > "$LOG_FILE"; chmod 600 "$LOG_FILE"
    log "==== $KX_NAME $KX_VER started ===="
    detect_os; load_state
    case $mode in
        check) banner; check_prereqs; exit $? ;;
        wizard) wizard; pause; main_menu ;;
        *) main_menu ;;
    esac
}

main "$@"
