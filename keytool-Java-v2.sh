#!/usr/bin/env bash
# =============================================================================
#  keytool_csr_pfx.sh
#  Interactive helper around Java keytool:
#    1) Generate a new key pair + CSR (with SAN support), or a self-signed cert
#    2) Import the CA-signed certificate (+ root / intermediate) into the keystore
#    3) Import a PFX / P12 file into a new or existing keystore
#    4) View a keystore or a CSR
#    5) Export a key + its full certificate chain to PFX (and optional PEMs)
#
#  - Spaces and special characters in CN / OU / O / L / ST are handled safely
#    (values are trimmed, repeated spaces collapsed, and , + " \ < > ; = #
#    are escaped for keytool's -dname).
#  - Passwords are never put on the command line (passed via environment
#    variables using keytool's ":env" option), so they do not show in `ps`.
#  - File / folder names with spaces are fine.
#  - Existing keystores are backed up before they are changed.
# =============================================================================

set -o pipefail
set -u

SCRIPT_NAME="$(basename "$0")"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
LOG_FILE="${KEYTOOL_HELPER_LOG:-$PWD/keytool_helper_${TIMESTAMP}.log}"
KEYTOOL=""

# -----------------------------------------------------------------------------
# Colours (only when writing to a terminal)
# -----------------------------------------------------------------------------
if [[ -t 1 ]]; then
    C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_BLU=$'\e[36m'
    C_BLD=$'\e[1m';  C_RST=$'\e[0m'
else
    C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_BLD=""; C_RST=""
fi

info()  { printf '%s[INFO]%s  %s\n'  "$C_BLU" "$C_RST" "$*"; log "INFO  $*"; }
ok()    { printf '%s[ OK ]%s  %s\n'  "$C_GRN" "$C_RST" "$*"; log "OK    $*"; }
warn()  { printf '%s[WARN]%s  %s\n'  "$C_YEL" "$C_RST" "$*" >&2; log "WARN  $*"; }
err()   { printf '%s[FAIL]%s  %s\n'  "$C_RED" "$C_RST" "$*" >&2; log "ERROR $*"; }
title() { printf '\n%s==== %s ====%s\n' "$C_BLD" "$*" "$C_RST"; }
log()   { printf '%s  %s\n' "$(date '+%F %T')" "$*" >> "$LOG_FILE" 2>/dev/null || true; }

# -----------------------------------------------------------------------------
# Cleanup: never leave passwords in the environment or the terminal in no-echo
# -----------------------------------------------------------------------------
cleanup() {
    stty echo 2>/dev/null || true
    unset KT_STOREPASS KT_SRCPASS KT_DESTPASS KT_KEYPASS 2>/dev/null || true
}
on_interrupt() { echo; warn "Interrupted by user."; cleanup; exit 130; }
trap cleanup EXIT
trap on_interrupt INT TERM

# -----------------------------------------------------------------------------
# String helpers
# -----------------------------------------------------------------------------
# Trim leading/trailing whitespace, remove CR (Windows paste), turn tabs into
# spaces and collapse repeated spaces into one.
clean_text() {
    local s="$1"
    s="${s//$'\r'/}"
    s="${s//$'\t'/ }"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    while [[ "$s" == *"  "* ]]; do s="${s//  / }"; done
    printf '%s' "$s"
}

# Escape one RDN value for keytool -dname (RFC 2253 special characters).
dn_escape() {
    local s="$1" bs='\'
    s="${s//"$bs"/"$bs$bs"}"      # backslash first
    s="${s//,/"$bs,"}"
    s="${s//+/"$bs+"}"
    s="${s//\"/"$bs\""}"
    s="${s//</"$bs<"}"
    s="${s//>/"$bs>"}"
    s="${s//;/"$bs;"}"
    s="${s//=/"$bs="}"
    [[ "$s" == "#"* ]] && s="$bs$s"
    printf '%s' "$s"
}

# Turn "~/x" into "$HOME/x" and strip surrounding quotes someone may have typed
# or that a drag-and-drop into the terminal added.
clean_path() {
    local p
    p="$(clean_text "$1")"
    if [[ "$p" == \"*\" || "$p" == \'*\' ]]; then p="${p:1:${#p}-2}"; fi
    p="${p//\\ / }"                          # "my\ file.pfx" -> "my file.pfx"
    [[ "$p" == "~"* ]] && p="$HOME${p:1}"
    printf '%s' "$p"
}

# Make a safe file name from a CN, e.g. "*.my site.com" -> "wildcard.my_site.com"
safe_name() {
    local s="$1"
    s="${s//\*/wildcard}"
    s="$(printf '%s' "$s" | tr -c 'A-Za-z0-9._-' '_')"
    s="${s##_}"; s="${s%%_}"
    [[ -z "$s" ]] && s="server"
    printf '%s' "$s"
}

is_ipv4() {
    local ip="$1" o
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
    return 0
}
is_ipv6()     { [[ "$1" == *:* && "$1" =~ ^[0-9A-Fa-f:.]+$ ]]; }
is_hostname() {
    local h="$1"
    (( ${#h} <= 253 )) || return 1
    [[ "$h" =~ ^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]]
}

# -----------------------------------------------------------------------------
# Prompt helpers
# -----------------------------------------------------------------------------
# ask VAR "Question" [default] [required:yes|no]
ask() {
    local __var="$1" __q="$2" __def="${3:-}" __req="${4:-no}" __ans
    while true; do
        if [[ -n "$__def" ]]; then
            IFS= read -r -p "  $__q [$__def]: " __ans || { echo; exit 1; }
        else
            IFS= read -r -p "  $__q: " __ans || { echo; exit 1; }
        fi
        __ans="$(clean_text "$__ans")"
        [[ -z "$__ans" ]] && __ans="$__def"
        if [[ "$__req" == "yes" && -z "$__ans" ]]; then
            warn "This value is required."
            continue
        fi
        printf -v "$__var" '%s' "$__ans"
        return 0
    done
}

# ask_yn "Question" [default y|n]  -> returns 0 for yes, 1 for no
ask_yn() {
    local q="$1" def="${2:-n}" a hint
    [[ "$def" == "y" ]] && hint="Y/n" || hint="y/N"
    while true; do
        IFS= read -r -p "  $q [$hint]: " a || { echo; exit 1; }
        a="$(clean_text "$a")"; a="${a,,}"
        [[ -z "$a" ]] && a="$def"
        case "$a" in
            y|yes) return 0 ;;
            n|no)  return 1 ;;
            *)     warn "Please answer y or n." ;;
        esac
    done
}

# choose VAR "Question" default_index option1 option2 ...
choose() {
    local __var="$1" __q="$2" __def="$3"; shift 3
    local __opts=("$@") __i __a
    echo "  $__q"
    for __i in "${!__opts[@]}"; do
        printf '     %d) %s\n' $((__i + 1)) "${__opts[$__i]}"
    done
    while true; do
        IFS= read -r -p "  Choose 1-${#__opts[@]} [$__def]: " __a || { echo; exit 1; }
        __a="$(clean_text "$__a")"
        [[ -z "$__a" ]] && __a="$__def"
        if [[ "$__a" =~ ^[0-9]+$ ]] && (( __a >= 1 && __a <= ${#__opts[@]} )); then
            printf -v "$__var" '%s' "${__opts[$((__a - 1))]}"
            return 0
        fi
        warn "Invalid choice."
    done
}

# ask_password ENVVAR "Prompt" confirm(yes|no)
# Stored in an exported variable so keytool can read it with -xxxpass:env
ask_password() {
    local __var="$1" __q="$2" __confirm="${3:-yes}" __p1 __p2
    while true; do
        IFS= read -r -s -p "  $__q: " __p1 || { echo; exit 1; }; echo
        __p1="${__p1//$'\r'/}"
        if (( ${#__p1} < 6 )); then
            warn "keytool needs a password of at least 6 characters."
            continue
        fi
        if [[ "$__confirm" == "yes" ]]; then
            IFS= read -r -s -p "  Re-enter to confirm: " __p2 || { echo; exit 1; }; echo
            __p2="${__p2//$'\r'/}"
            if [[ "$__p1" != "$__p2" ]]; then
                warn "Passwords do not match, try again."
                continue
            fi
        fi
        printf -v "$__var" '%s' "$__p1"
        export "${__var?}"
        return 0
    done
}

# ask_existing_file VAR "Prompt"
ask_existing_file() {
    local __var="$1" __q="$2" __f
    while true; do
        IFS= read -r -p "  $__q: " __f || { echo; exit 1; }
        __f="$(clean_path "$__f")"
        if [[ -z "$__f" ]]; then warn "Please enter a path."; continue; fi
        if [[ ! -f "$__f" ]]; then warn "File not found: $__f"; continue; fi
        if [[ ! -r "$__f" ]]; then warn "File is not readable: $__f"; continue; fi
        printf -v "$__var" '%s' "$__f"
        return 0
    done
}

pause() { IFS= read -r -p "  Press Enter to continue..." _ || true; }

# -----------------------------------------------------------------------------
# keytool helpers
# -----------------------------------------------------------------------------
find_keytool() {
    if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/keytool" ]]; then
        KEYTOOL="$JAVA_HOME/bin/keytool"
    elif command -v keytool >/dev/null 2>&1; then
        KEYTOOL="$(command -v keytool)"
    else
        local c
        for c in /usr/lib/jvm/*/bin/keytool /opt/java/*/bin/keytool /usr/java/*/bin/keytool; do
            [[ -x "$c" ]] && { KEYTOOL="$c"; break; }
        done
    fi
    if [[ -z "$KEYTOOL" ]]; then
        err "keytool not found. Install a JDK/JRE (e.g. 'sudo dnf install java-17-openjdk' or"
        err "'sudo apt install openjdk-17-jre-headless') or set JAVA_HOME."
        exit 1
    fi
}

# Run keytool in English (so output parsing works on any locale).
# Output goes to KT_OUT; JVM "Picked up ..." noise is removed.
KT_OUT=""
kt() {
    local rc
    log "CMD   keytool $*"
    KT_OUT="$("$KEYTOOL" -J-Duser.language=en -J-Duser.country=US "$@" 2>&1)"
    rc=$?
    KT_OUT="$(printf '%s\n' "$KT_OUT" | grep -v '^Picked up ')"
    log "RC=$rc"
    [[ -n "$KT_OUT" ]] && log "OUT   $KT_OUT"
    return $rc
}

# Show keytool's error in a readable way
kt_error() {
    local msg="${1:-keytool failed}"
    err "$msg"
    printf '%s\n' "$KT_OUT" | sed 's/^/        /' >&2
    if [[ "$KT_OUT" == *"password was incorrect"* || "$KT_OUT" == *"keystore password was incorrect"* ]]; then
        warn "Hint: the password is wrong."
    elif [[ "$KT_OUT" == *"Failed to establish chain"* ]]; then
        warn "Hint: import the Root and Intermediate CA certificates first (option 2 asks for them)."
    elif [[ "$KT_OUT" == *"Public keys in reply and keystore don't match"* ]]; then
        warn "Hint: this certificate was not issued for the key under that alias / keystore."
    fi
}

# Detect keystore type from the file's magic bytes.
detect_store_type() {
    local f="$1" magic
    magic="$(od -An -tx1 -N4 "$f" 2>/dev/null | tr -d ' \n')"
    case "$magic" in
        feedfeed) echo "JKS" ;;
        cececece) echo "JCEKS" ;;
        30*)      echo "PKCS12" ;;
        *)        echo "UNKNOWN" ;;
    esac
}

# Ask for a keystore password and verify it against the file (3 attempts).
# open_keystore FILE TYPE ENVVAR
open_keystore() {
    local f="$1" t="$2" v="$3" i
    for i in 1 2 3; do
        ask_password "$v" "Password for '$(basename "$f")'" no
        if kt -list -keystore "$f" -storetype "$t" "-storepass:env" "$v"; then
            return 0
        fi
        if [[ "$KT_OUT" == *"password was incorrect"* || "$KT_OUT" == *"Given final block not properly padded"* || "$KT_OUT" == *"mac"* ]]; then
            warn "Wrong password (attempt $i of 3)."
        else
            kt_error "Could not open keystore."
            return 1
        fi
    done
    err "Too many wrong attempts."
    return 1
}

# Print aliases (one per line) of a given entry type (PrivateKeyEntry,
# trustedCertEntry, or ALL)
list_aliases() {
    local f="$1" t="$2" v="$3" want="${4:-ALL}"
    kt -list -v -keystore "$f" -storetype "$t" "-storepass:env" "$v" || return 1
    printf '%s\n' "$KT_OUT" | awk -v want="$want" '
        /^Alias name: / { a = substr($0, 13); next }
        /^Entry type: / { e = substr($0, 13); if (want == "ALL" || e == want) print a }'
}

# Print the EKU of the FIRST certificate of an entry, comma separated
# (e.g. "codeSigning" or "serverAuth,clientAuth"); empty if none.
get_eku() {
    local f="$1" t="$2" v="$3" a="$4"
    kt -list -v -alias "$a" -keystore "$f" -storetype "$t" "-storepass:env" "$v" || return 1
    printf '%s\n' "$KT_OUT" | awk '
        /^Certificate\[2\]:/ {exit}
        /ExtendedKeyUsages \[/ {f=1; next}
        f && /^\]/ {exit}
        f {gsub(/^[ \t]+|[ \t]+$/, ""); if ($0 != "") printf "%s%s", (n++ ? "," : ""), $0}'
}

# Human readable purpose for an EKU list
eku_label() {
    local e="$1" out="" x
    [[ -z "$e" ]] && { printf 'not restricted (no EKU)'; return; }
    IFS=, read -r -a _ekus <<< "$e"
    for x in "${_ekus[@]}"; do
        case "$x" in
            serverAuth)      x="SSL/TLS Server" ;;
            clientAuth)      x="Client Auth" ;;
            codeSigning)     x="Code Signing" ;;
            emailProtection) x="Email (S/MIME)" ;;
            timeStamping)    x="Time Stamping" ;;
            OCSPSigning)     x="OCSP Signing" ;;
        esac
        out+="${out:+, }$x"
    done
    printf '%s' "$out"
}

alias_exists() {
    local f="$1" t="$2" v="$3" a="$4"
    [[ -f "$f" ]] || return 1
    kt -list -alias "$a" -keystore "$f" -storetype "$t" "-storepass:env" "$v"
}

backup_file() {
    local f="$1" b
    [[ -f "$f" ]] || return 0
    b="${f}.bak_${TIMESTAMP}"
    if cp -p -- "$f" "$b"; then
        ok "Backup created: $b"
    else
        err "Could not create backup of $f - aborting to be safe."
        return 1
    fi
}

# Pick an alias from a list
pick_alias() {
    local __var="$1" __q="$2"; shift 2
    local __list=("$@")
    if (( ${#__list[@]} == 0 )); then return 1; fi
    if (( ${#__list[@]} == 1 )); then
        info "Using the only matching alias: '${__list[0]}'"
        printf -v "$__var" '%s' "${__list[0]}"
        return 0
    fi
    choose "$__var" "$__q" 1 "${__list[@]}"
}

# =============================================================================
# 1) Generate key pair + CSR
# =============================================================================
# Called after a self-signed key pair was created (KT_STOREPASS is set)
finish_self_signed() {
    local ks="$1" stype="$2" alias="$3" purpose="$4" eku="$5" validity="$6" got
    got="$(get_eku "$ks" "$stype" KT_STOREPASS "$alias")"
    if kt -list -v -alias "$alias" -keystore "$ks" -storetype "$stype" "-storepass:env" KT_STOREPASS; then
        echo
        printf '%s\n' "$KT_OUT" | grep -E '^(Owner|Issuer|Valid from):' | head -3 | sed 's/^/    /'
    fi
    if [[ "$got" == "$eku" ]]; then
        ok "Self-signed certificate ready - purpose: $(eku_label "$got"), valid $validity days."
    else
        warn "Certificate EKU is '$got', expected '$eku'."
    fi

    local infofile="${ks%.*}_${alias// /_}_info.txt"
    {
        echo "Generated : $(date)"
        echo "Type      : Self-signed (no CA)"
        echo "Purpose   : $purpose ($eku)"
        echo "Keystore  : $ks ($stype)"
        echo "Alias     : $alias"
        echo "Validity  : $validity days"
        echo
        echo "Next: run this script, option 5, to export a PFX (key) and a .cer (public cert)."
        echo "Install the .cer as trusted on every machine that must trust this certificate."
    } > "$infofile"
    ok "Details saved to: $infofile"

    echo
    if ask_yn "Export it to PFX now (+ .cer to install as trusted)?" y; then
        KT_SRCPASS="$KT_STOREPASS"; export KT_SRCPASS
        unset KT_STOREPASS
        export_pfx "$ks" "$alias"
        return $?
    fi
    echo
    echo "  ${C_BLD}Next steps:${C_RST}"
    echo "   1. Run option 5 to export the PFX and the public .cer."
    echo "   2. Install the .cer as trusted on the machines that will use/trust it."
    echo "   3. Keep '$ks' and its password safe - the private key is only in there."
    unset KT_STOREPASS
}

generate_csr() {
    title "Generate Key Pair (CSR for a CA, or Self-signed)"
    echo "  Spaces are fine in every field, just type normally."
    echo "  Optional fields can be left empty and will be left out of the certificate."
    echo

    # ---- Certificate purpose -> Extended Key Usage (EKU) + Key Usage (KU) ----
    local purpose eku ku want_san=yes def_key=1 def_alias=""
    choose purpose "What is this certificate for?" 1 \
        "SSL/TLS Server   (web server, Tomcat, IIS, load balancer)" \
        "Code Signing     (sign JAR / EXE / MSI / scripts)" \
        "Client Auth      (user / device / API client certificate)" \
        "Server + Client  (mutual TLS, internal services)"
    case "$purpose" in
        SSL*)    purpose="SSL/TLS Server"; eku="serverAuth" ;;
        Code*)   purpose="Code Signing";   eku="codeSigning"; want_san=no; def_key=2; def_alias="autosigner" ;;
        Client*) purpose="Client Auth";    eku="clientAuth" ;;
        Server*) purpose="Server + Client"; eku="serverAuth,clientAuth" ;;
    esac
    if [[ "$purpose" == "Code Signing" ]]; then
        echo
        info "Code Signing: EKU=codeSigning and KeyUsage=digitalSignature will be set."
        warn "Public CAs (DigiCert, Sectigo, GlobalSign...) only issue code signing"
        warn "certificates for keys on a hardware token/HSM. A keystore-file key like this"
        warn "is for an internal CA (e.g. Microsoft AD CS 'Code Signing' template) or self-signed use."
    fi
    echo

    # ---- Who signs the certificate? ----
    local mode
    choose mode "Who will sign the certificate?" 1 \
        "A Certificate Authority (create a CSR to send to the CA)" \
        "Self-signed only (no CA, no CSR - ready to use immediately)"
    case "$mode" in
        A*)   mode="csr" ;;
        Self*) mode="self"
              info "Self-signed: the certificate is signed by its own key. Machines that"
              info "use it must trust the exported .cer file." ;;
    esac
    echo

    local CN OU O L ST C
    while true; do
        if [[ "$purpose" == "Code Signing" ]]; then
            ask CN "Common Name (CN) - publisher name, e.g. Example Company Pvt Ltd" "" yes
            break
        elif [[ "$purpose" == "Client Auth" ]]; then
            ask CN "Common Name (CN) - user, device or service name" "" yes
            break
        fi
        ask CN "Common Name (CN) - e.g. www.example.com" "" yes
        if ! is_hostname "$CN" && ! is_ipv4 "$CN"; then
            warn "'$CN' is not a host name. Public CAs require the CN to be a FQDN."
            ask_yn "Use it anyway?" n || continue
        fi
        break
    done
    ask OU "Organizational Unit (OU) - e.g. IT Department" ""
    ask O  "Organization (O) - e.g. Example Company Pvt Ltd" ""
    ask L  "City / Locality (L)" ""
    ask ST "State / Province (ST) - full name, not abbreviated" ""
    while true; do
        ask C "Country code (C) - 2 letters, e.g. IN, US, SG" ""
        C="${C^^}"
        [[ -z "$C" || "$C" =~ ^[A-Z]{2}$ ]] && break
        warn "Country must be exactly 2 letters (ISO 3166), e.g. IN, US, GB."
    done

    # Build the DN, skipping empty fields
    local dn="CN=$(dn_escape "$CN")"
    [[ -n "$OU" ]] && dn+=", OU=$(dn_escape "$OU")"
    [[ -n "$O"  ]] && dn+=", O=$(dn_escape "$O")"
    [[ -n "$L"  ]] && dn+=", L=$(dn_escape "$L")"
    [[ -n "$ST" ]] && dn+=", ST=$(dn_escape "$ST")"
    [[ -n "$C"  ]] && dn+=", C=$C"

    # ---- Subject Alternative Names (not used for code signing) ----
    local san_in="" san_items=() item san_ext="" seen=" "
    if [[ "$want_san" == yes ]]; then
        echo
        echo "  Subject Alternative Names (SAN). Modern browsers only trust names in SAN."
        echo "  Enter extra host names / IPs separated by commas or spaces (optional)."
        if is_hostname "$CN" && [[ "$CN" == *.* ]]; then
            san_items+=("dns:$CN"); seen+="${CN,,} "
            info "CN '$CN' will be added to SAN automatically."
        elif is_ipv4 "$CN"; then
            san_items+=("ip:$CN"); seen+="$CN "
            info "CN '$CN' will be added to SAN automatically."
        fi
        ask san_in "Additional SAN entries" ""
        san_in="${san_in//,/ }"
        for item in $san_in; do
            item="${item%.}"
            [[ " $seen " == *" ${item,,} "* ]] && continue
            if is_ipv4 "$item" || is_ipv6 "$item"; then
                san_items+=("ip:$item")
            elif is_hostname "$item"; then
                san_items+=("dns:$item")
            else
                warn "Skipping invalid SAN entry: '$item'"
                continue
            fi
            seen+="${item,,} "
        done
        if (( ${#san_items[@]} > 0 )); then
            san_ext="SAN=$(IFS=,; printf '%s' "${san_items[*]}")"
        fi
    fi

    # ---- Key settings ----
    echo
    local keyalg keysize sigalg kchoice
    choose kchoice "Key type" "$def_key" "RSA 2048 (most compatible)" "RSA 3072 (recommended for code signing)" \
        "RSA 4096" "EC P-256" "EC P-384"
    case "$kchoice" in
        "RSA 2048"*) keyalg=RSA; keysize=2048; sigalg=SHA256withRSA ;;
        "RSA 3072"*) keyalg=RSA; keysize=3072; sigalg=SHA256withRSA ;;
        "RSA 4096")  keyalg=RSA; keysize=4096; sigalg=SHA256withRSA ;;
        "EC P-256")  keyalg=EC;  keysize=256;  sigalg=SHA256withECDSA ;;
        "EC P-384")  keyalg=EC;  keysize=384;  sigalg=SHA384withECDSA ;;
    esac

    # Key Usage: RSA TLS/client keys also need keyEncipherment; EC and code signing do not
    ku="digitalSignature"
    [[ "$keyalg" == RSA && "$purpose" != "Code Signing" ]] && ku="digitalSignature,keyEncipherment"

    # ---- Validity of the self-signed placeholder (the CA sets the real one) ----
    local validity
    while true; do
        if [[ "$mode" == self ]]; then
            ask validity "Validity in days (365 = 1 year, 1095 = 3 years)" 365
        else
            ask validity "Validity in days (self-signed placeholder; the CA decides the final one)" 365
        fi
        [[ "$validity" =~ ^[0-9]+$ ]] && (( validity >= 1 && validity <= 36500 )) && break
        warn "Enter a number of days between 1 and 36500."
    done

    # All extensions go into BOTH the key pair and the CSR
    local exts=(-ext "EKU=$eku" -ext "KU:c=$ku")
    [[ -n "$san_ext" ]] && exts+=(-ext "$san_ext")

    # ---- Files ----
    echo
    local base outdir
    base="$(safe_name "$CN")"
    ask outdir "Output folder" "$PWD"
    outdir="$(clean_path "$outdir")"
    if [[ ! -d "$outdir" ]]; then
        if ask_yn "Folder '$outdir' does not exist. Create it?" y; then
            mkdir -p -- "$outdir" || { err "Cannot create $outdir"; return 1; }
        else
            return 1
        fi
    fi
    [[ -w "$outdir" ]] || { err "Folder is not writable: $outdir"; return 1; }

    local stype ks alias csr=""
    choose stype "Keystore type" 1 "PKCS12" "JKS"
    local ext="p12"; [[ "$stype" == "JKS" ]] && ext="jks"
    ask ks    "Keystore file name" "${base}.${ext}"
    ks="$(clean_path "$ks")"; [[ "$ks" != /* ]] && ks="$outdir/$ks"
    ask alias "Key alias" "${def_alias:-${base,,}}"
    if [[ "$mode" == csr ]]; then
        ask csr   "CSR file name" "${base}.csr"
        csr="$(clean_path "$csr")"; [[ "$csr" != /* ]] && csr="$outdir/$csr"
    fi

    # ---- Existing keystore? ----
    if [[ -f "$ks" ]]; then
        local real_t; real_t="$(detect_store_type "$ks")"
        if [[ "$real_t" == "UNKNOWN" ]]; then
            err "'$ks' exists but is not a keystore. Choose another name."
            return 1
        fi
        if [[ "$real_t" != "$stype" ]]; then
            warn "Existing keystore is $real_t, using that type."
            stype="$real_t"
        fi
        info "Keystore exists - the new key will be added to it."
        open_keystore "$ks" "$stype" KT_STOREPASS || return 1
        while alias_exists "$ks" "$stype" KT_STOREPASS "$alias"; do
            warn "Alias '$alias' already exists in this keystore."
            ask alias "Enter a different alias" "" yes
        done
        backup_file "$ks" || return 1
    else
        echo
        echo "  Choose a keystore password (min 6 chars). Spaces/symbols are allowed."
        ask_password KT_STOREPASS "Keystore password" yes
    fi

    if [[ -n "$csr" && -f "$csr" ]]; then
        ask_yn "CSR file '$csr' already exists. Overwrite?" n || return 1
    fi

    # ---- Summary ----
    title "Summary"
    local signed_by="Certificate Authority (CSR)"; [[ "$mode" == self ]] && signed_by="Self-signed (no CA)"
    printf '  %-12s %s\n' "Purpose:" "$purpose" "Signed by:" "$signed_by" \
        "EKU:" "$eku" "Key Usage:" "$ku (critical)" \
        "Subject:" "$dn" "SAN:" "${san_ext:+${san_ext#SAN=}}${san_ext:-none}" \
        "Key:" "$keyalg $keysize ($sigalg)" "Validity:" "$validity days" \
        "Keystore:" "$ks ($stype)" "Alias:" "$alias" "CSR:" "${csr:-none (self-signed)}"
    echo
    ask_yn "Proceed?" y || { info "Cancelled."; return 0; }

    # ---- Generate key pair ----
    local gen=(-genkeypair -alias "$alias" -keyalg "$keyalg" -keysize "$keysize"
               -sigalg "$sigalg" -validity "$validity" -dname "$dn"
               -keystore "$ks" -storetype "$stype"
               "-storepass:env" KT_STOREPASS "-keypass:env" KT_STOREPASS
               "${exts[@]}")

    info "Generating key pair..."
    if ! kt "${gen[@]}"; then
        kt_error "Key pair generation failed."
        return 1
    fi
    ok "Key pair created in $ks (alias '$alias')."
    chmod 600 -- "$ks" 2>/dev/null || true

    if [[ "$mode" == self ]]; then
        finish_self_signed "$ks" "$stype" "$alias" "$purpose" "$eku" "$validity"
        return $?
    fi

    # ---- Generate CSR ----
    local req=(-certreq -alias "$alias" -sigalg "$sigalg" -file "$csr"
               -keystore "$ks" -storetype "$stype"
               "-storepass:env" KT_STOREPASS "-keypass:env" KT_STOREPASS
               "${exts[@]}")

    info "Generating CSR..."
    if ! kt "${req[@]}"; then
        kt_error "CSR generation failed."
        return 1
    fi
    chmod 600 -- "$ks" 2>/dev/null || true
    ok "CSR created: $csr"

    # ---- Verify ----
    if kt -printcertreq -file "$csr"; then
        echo
        printf '%s\n' "$KT_OUT" | grep -E 'Subject:|DNSName|IPAddress' | sed 's/^/    /'
        local csr_eku
        csr_eku="$(printf '%s\n' "$KT_OUT" | awk '
            /ExtendedKeyUsages \[/ {f=1; next}
            f && /^\]/ {exit}
            f {gsub(/^[ \t]+|[ \t]+$/, ""); if ($0 != "") printf "%s%s", (n++ ? "," : ""), $0}')"
        if [[ "$csr_eku" == "$eku" ]]; then
            ok "CSR requests EKU: $csr_eku ($purpose)"
        else
            warn "CSR EKU is '$csr_eku', expected '$eku'."
        fi
    fi
    if command -v openssl >/dev/null 2>&1; then
        if openssl req -in "$csr" -noout -verify >/dev/null 2>&1; then
            ok "CSR signature verified with openssl."
        else
            warn "openssl could not verify the CSR signature."
        fi
    fi

    # ---- Info file ----
    local infofile="${csr%.*}_info.txt"
    {
        echo "Generated : $(date)"
        echo "Purpose   : $purpose"
        echo "EKU       : $eku"
        echo "Key Usage : $ku (critical)"
        echo "Subject   : $dn"
        echo "SAN       : ${san_ext#SAN=}"
        echo "Key       : $keyalg $keysize ($sigalg)"
        echo "Keystore  : $ks ($stype)"
        echo "Alias     : $alias"
        echo "CSR       : $csr"
        echo
        echo "Next: send the CSR to your CA, then run this script again and"
        echo "choose 'Import CA-signed certificate' with the same keystore + alias."
    } > "$infofile"
    echo
    ok "Details saved to: $infofile"
    echo
    echo "  ${C_BLD}Next steps:${C_RST}"
    echo "   1. Send '$csr' to your Certificate Authority."
    echo "   2. When you get the signed certificate back, run this script again"
    echo "      and choose option 2 (same keystore, alias '$alias')."
    echo "   3. Keep '$ks' and its password safe - the private key is only in there."
    if [[ "$purpose" == "Code Signing" ]]; then
        echo "   4. On a Microsoft CA, submit it with the 'Code Signing' template, otherwise"
        echo "      the CA may issue it without the codeSigning EKU."
        echo "   *  The keystore already holds a self-signed code signing cert (valid $validity days)."
        echo "      It can sign JARs right away for internal/testing use:"
        echo "        jarsigner -keystore \"$ks\" app.jar \"$alias\""
    fi
    echo
    echo "  ----- CSR -----"
    cat -- "$csr"
    unset KT_STOREPASS
}

# =============================================================================
# 2) Import CA-signed certificate (+ chain) into the keystore
# =============================================================================
import_signed_cert() {
    title "Import CA-signed Certificate"
    local ks stype
    ask_existing_file ks "Keystore that holds the private key"
    stype="$(detect_store_type "$ks")"
    [[ "$stype" == "UNKNOWN" ]] && { err "Not a recognised keystore: $ks"; return 1; }
    info "Keystore type: $stype"
    open_keystore "$ks" "$stype" KT_STOREPASS || return 1

    local keys=() a alias
    while IFS= read -r a; do [[ -n "$a" ]] && keys+=("$a"); done \
        < <(list_aliases "$ks" "$stype" KT_STOREPASS PrivateKeyEntry)
    if (( ${#keys[@]} == 0 )); then
        err "No private key found in this keystore - the certificate must go into the"
        err "keystore that was used to create the CSR."
        return 1
    fi
    pick_alias alias "Which key is this certificate for?" "${keys[@]}" || return 1

    # EKU that was requested when the key was generated (in the self-signed cert)
    local want_eku
    want_eku="$(get_eku "$ks" "$stype" KT_STOREPASS "$alias")"
    info "Purpose of '$alias' at generation: $(eku_label "$want_eku")"

    backup_file "$ks" || return 1

    # Root / intermediate certificates
    echo
    echo "  Import the CA chain first (Root, then Intermediate). Press Enter on an"
    echo "  empty line when done. Skip this if your file is a full chain (.p7b / bundle)."
    local n=1 cafile caalias
    while true; do
        IFS= read -r -p "  CA certificate file #$n (Enter to finish): " cafile || break
        cafile="$(clean_path "$cafile")"
        [[ -z "$cafile" ]] && break
        if [[ ! -r "$cafile" ]]; then warn "Cannot read: $cafile"; continue; fi
        ask caalias "Alias for this CA certificate" "$(safe_name "$(basename "${cafile%.*}")")"
        while alias_exists "$ks" "$stype" KT_STOREPASS "$caalias"; do
            warn "Alias '$caalias' already exists."
            ask caalias "Enter a different alias" "" yes
        done
        if kt -importcert -trustcacerts -noprompt -alias "$caalias" -file "$cafile" \
                -keystore "$ks" -storetype "$stype" "-storepass:env" KT_STOREPASS; then
            ok "Imported CA certificate as '$caalias'."
            n=$((n + 1))
        else
            kt_error "Could not import $cafile"
        fi
    done

    # Signed certificate
    echo
    local cert
    ask_existing_file cert "Signed certificate file from the CA (.crt/.cer/.pem/.p7b)"
    if kt -importcert -trustcacerts -noprompt -alias "$alias" -file "$cert" \
            -keystore "$ks" -storetype "$stype" \
            "-storepass:env" KT_STOREPASS "-keypass:env" KT_STOREPASS; then
        ok "Signed certificate installed for alias '$alias'."
        printf '%s\n' "$KT_OUT" | sed 's/^/    /'
        if kt -list -v -alias "$alias" -keystore "$ks" -storetype "$stype" "-storepass:env" KT_STOREPASS; then
            printf '%s\n' "$KT_OUT" | grep -E 'Certificate chain length|^Owner:|^Issuer:|^Valid from' | sed 's/^/    /'
        fi
        # Did the CA keep the requested purpose?
        local got_eku x missing=""
        got_eku="$(get_eku "$ks" "$stype" KT_STOREPASS "$alias")"
        if [[ -n "$want_eku" ]]; then
            IFS=, read -r -a _want <<< "$want_eku"
            for x in "${_want[@]}"; do
                [[ ",$got_eku," == *",$x,"* ]] || missing+="${missing:+,}$x"
            done
        fi
        if [[ -n "$missing" && -n "$got_eku" ]]; then
            warn "The CA-issued certificate does NOT include: $(eku_label "$missing")"
            warn "It is valid for: $(eku_label "$got_eku")"
            warn "Ask the CA to re-issue with the right template/profile (e.g. 'Code Signing')."
        else
            ok "Certificate purpose: $(eku_label "$got_eku")"
        fi
    else
        kt_error "Importing the signed certificate failed."
        unset KT_STOREPASS
        return 1
    fi
    unset KT_STOREPASS
}

# =============================================================================
# 3) Import PFX / P12 into a keystore
# =============================================================================
import_pfx() {
    title "Import PFX / P12"
    local pfx i
    ask_existing_file pfx "PFX / P12 file"
    if [[ "$(detect_store_type "$pfx")" != "PKCS12" ]]; then
        warn "This does not look like a PKCS12 file; trying anyway."
    fi

    # Source password
    local opened=no
    for i in 1 2 3; do
        ask_password KT_SRCPASS "PFX password" no
        if kt -list -keystore "$pfx" -storetype PKCS12 "-storepass:env" KT_SRCPASS; then
            opened=yes; break
        fi
        warn "Could not open the PFX - wrong password? (attempt $i of 3)"
    done
    if [[ "$opened" != yes ]]; then
        kt_error "Unable to open PFX."
        if [[ "$KT_OUT" == *"PBES2"* || "$KT_OUT" == *"Unsupported"* || "$KT_OUT" == *"1.2.840.113549"* ]]; then
            warn "The PFX may use an algorithm this Java version does not support."
            warn "Try a newer JDK (11.0.12+ / 17+) or re-export the PFX with legacy encryption."
        fi
        return 1
    fi

    local src=() a
    while IFS= read -r a; do [[ -n "$a" ]] && src+=("$a"); done \
        < <(list_aliases "$pfx" PKCS12 KT_SRCPASS PrivateKeyEntry)
    if (( ${#src[@]} == 0 )); then
        err "The PFX contains no private key entry."
        return 1
    fi
    info "Private key entries in PFX: ${src[*]}"

    local srcalias
    pick_alias srcalias "Which entry do you want to import?" "${src[@]}" || return 1

    # Show what's inside
    if kt -list -v -alias "$srcalias" -keystore "$pfx" -storetype PKCS12 "-storepass:env" KT_SRCPASS; then
        printf '%s\n' "$KT_OUT" | grep -E 'Certificate chain length|^Owner:|^Valid from' | head -3 | sed 's/^/    /'
    fi

    # Destination
    echo
    local dest dtype dalias
    local defdest; defdest="$(dirname "$pfx")/$(safe_name "$(basename "${pfx%.*}")").jks"
    ask dest "Destination keystore (new or existing)" "$defdest"
    dest="$(clean_path "$dest")"
    if [[ -d "$dest" ]]; then err "'$dest' is a folder, need a file name."; return 1; fi

    if [[ -f "$dest" ]]; then
        dtype="$(detect_store_type "$dest")"
        [[ "$dtype" == "UNKNOWN" ]] && { err "'$dest' exists but is not a keystore."; return 1; }
        info "Existing $dtype keystore - entry will be added."
        open_keystore "$dest" "$dtype" KT_DESTPASS || return 1
    else
        choose dtype "Destination keystore type" 1 "JKS" "PKCS12"
        local ddir; ddir="$(dirname "$dest")"
        [[ -d "$ddir" ]] || mkdir -p -- "$ddir" || { err "Cannot create $ddir"; return 1; }
        if ask_yn "Use the same password as the PFX for the new keystore?" y; then
            KT_DESTPASS="$KT_SRCPASS"; export KT_DESTPASS
        else
            ask_password KT_DESTPASS "New keystore password" yes
        fi
    fi

    local defalias="$srcalias"
    # Windows exports often have GUID-like or numeric aliases; suggest a nicer one
    if [[ "$srcalias" =~ ^[0-9]+$ || "$srcalias" =~ ^\{?[0-9a-fA-F-]{20,}\}?$ || "$srcalias" == *" "* ]]; then
        defalias="$(safe_name "$(basename "${pfx%.*}")")"
        info "PFX alias '$srcalias' is not friendly; suggesting '$defalias'."
    fi
    ask dalias "Alias in destination keystore" "$defalias"

    if [[ -f "$dest" ]]; then
        while alias_exists "$dest" "$dtype" KT_DESTPASS "$dalias"; do
            warn "Alias '$dalias' already exists in $dest."
            if ask_yn "Replace it?" n; then
                break
            fi
            ask dalias "Enter a different alias" "" yes
        done
        backup_file "$dest" || return 1
    fi

    title "Summary"
    printf '  %-14s %s\n' "Source PFX:" "$pfx" "Source alias:" "$srcalias" \
        "Destination:" "$dest ($dtype)" "Dest alias:" "$dalias"
    echo
    ask_yn "Proceed?" y || { info "Cancelled."; return 0; }

    if kt -importkeystore -noprompt \
            -srckeystore "$pfx" -srcstoretype PKCS12 "-srcstorepass:env" KT_SRCPASS \
            -srcalias "$srcalias" "-srckeypass:env" KT_SRCPASS \
            -destkeystore "$dest" -deststoretype "$dtype" "-deststorepass:env" KT_DESTPASS \
            -destalias "$dalias" "-destkeypass:env" KT_DESTPASS; then
        chmod 600 -- "$dest" 2>/dev/null || true
        ok "Imported '$srcalias' from PFX into '$dest' as '$dalias'."
        printf '%s\n' "$KT_OUT" | grep -v '^$' | sed 's/^/    /'
        if kt -list -v -alias "$dalias" -keystore "$dest" -storetype "$dtype" "-storepass:env" KT_DESTPASS; then
            printf '%s\n' "$KT_OUT" | grep -E 'Entry type|Certificate chain length|^Owner:|^Valid from' | head -4 | sed 's/^/    /'
        fi
        if [[ "$dtype" == "JKS" ]]; then
            echo
            info "Note: JKS is a legacy format; PKCS12 is recommended for Java 9+."
        fi
    else
        kt_error "Import failed."
        unset KT_SRCPASS KT_DESTPASS
        return 1
    fi
    unset KT_SRCPASS KT_DESTPASS
}

# =============================================================================
# 5) Export a key entry (private key + full certificate chain) to PFX
# =============================================================================
# openssl wrapper that retries with -legacy (OpenSSL 3 cannot read RC2/3DES
# PFX files without it)
pfx_openssl() {
    openssl pkcs12 "$@" 2>/dev/null || openssl pkcs12 -legacy "$@" 2>/dev/null
}

# export_pfx [keystore alias]  - with arguments, KT_SRCPASS must already be set
export_pfx() {
    title "Export to PFX (private key + certificate chain)"
    local ks stype alias
    if [[ $# -ge 2 ]]; then
        ks="$1"; alias="$2"
        stype="$(detect_store_type "$ks")"
        info "Keystore: $ks ($stype), alias '$alias'"
    else
        ask_existing_file ks "Keystore to export from"
        stype="$(detect_store_type "$ks")"
        [[ "$stype" == "UNKNOWN" ]] && { err "Not a recognised keystore: $ks"; return 1; }
        info "Keystore type: $stype"
        open_keystore "$ks" "$stype" KT_SRCPASS || return 1

        local keys=() a
        while IFS= read -r a; do [[ -n "$a" ]] && keys+=("$a"); done \
            < <(list_aliases "$ks" "$stype" KT_SRCPASS PrivateKeyEntry)
        if (( ${#keys[@]} == 0 )); then
            err "No private key in this keystore - a PFX needs a private key."
            return 1
        fi
        pick_alias alias "Which key do you want to export?" "${keys[@]}" || return 1
    fi

    # ---- Check the chain before exporting ----
    kt -list -v -alias "$alias" -keystore "$ks" -storetype "$stype" "-storepass:env" KT_SRCPASS || {
        kt_error "Could not read entry '$alias'."; return 1; }
    local chain_len owner1 issuer1
    chain_len="$(printf '%s\n' "$KT_OUT" | awk -F': ' '/^Certificate chain length:/ {print $2; exit}')"
    owner1="$(printf '%s\n'  "$KT_OUT" | awk '/^Owner: /  {print substr($0, 8);  exit}')"
    issuer1="$(printf '%s\n' "$KT_OUT" | awk '/^Issuer: / {print substr($0, 9); exit}')"
    echo
    echo "  Chain stored with '$alias':"
    printf '%s\n' "$KT_OUT" | awk '
        /^Certificate\[[0-9]+\]:/ { n = $0; next }
        /^Owner: /  { printf "    %s  %s\n", n, substr($0, 8) }
        /^Valid from: / { printf "        %s\n", $0 }'
    echo

    local cur_eku
    cur_eku="$(get_eku "$ks" "$stype" KT_SRCPASS "$alias")"
    info "Certificate purpose (EKU): $(eku_label "$cur_eku")"

    if [[ "${chain_len:-1}" == "1" ]]; then
        if [[ "$owner1" == "$issuer1" ]]; then
            warn "Only a SELF-SIGNED certificate is stored for '$alias'."
            if [[ ",$cur_eku," == *",codeSigning,"* || $# -ge 2 ]]; then
                info "That is fine for internal/self-signed use. For a CA-issued"
                info "certificate, import it with option 2 first."
            else
                warn "The CA-signed certificate has not been imported yet (use option 2 first)."
            fi
        else
            warn "Chain length is 1: the CA certificates are NOT included with this key."
            warn "Issuer: $issuer1"
            warn "Re-import the signed cert with option 2, adding the Root/Intermediate files."
        fi
        if [[ "$owner1" == "$issuer1" && ( ",$cur_eku," == *",codeSigning,"* || $# -ge 2 ) ]]; then
            ask_yn "Export the self-signed certificate?" y || return 1
        else
            ask_yn "Export anyway (without the chain)?" n || return 1
        fi
    else
        ok "Full chain present ($chain_len certificates) - it will be included in the PFX."
    fi

    # ---- Output file ----
    local pfx defpfx
    defpfx="$(dirname "$ks")/$(safe_name "$alias").pfx"
    ask pfx "Output PFX file" "$defpfx"
    pfx="$(clean_path "$pfx")"
    [[ "$pfx" == */* ]] || pfx="$(dirname "$ks")/$pfx"
    [[ "$pfx" == *.* ]] || pfx="$pfx.pfx"
    if [[ "$(cd "$(dirname "$pfx")" 2>/dev/null && pwd)/$(basename "$pfx")" == \
          "$(cd "$(dirname "$ks")" && pwd)/$(basename "$ks")" ]]; then
        err "Output cannot be the same file as the source keystore."
        return 1
    fi
    local pdir; pdir="$(dirname "$pfx")"
    [[ -d "$pdir" ]] || mkdir -p -- "$pdir" || { err "Cannot create $pdir"; return 1; }
    if [[ -e "$pfx" ]]; then
        # keytool would ADD to an existing file, so move the old one away
        ask_yn "'$pfx' already exists. Replace it (old one kept as backup)?" n || return 1
        mv -- "$pfx" "${pfx}.bak_${TIMESTAMP}" || { err "Cannot move old file."; return 1; }
        ok "Old file moved to ${pfx}.bak_${TIMESTAMP}"
    fi

    # ---- Password ----
    if ask_yn "Use the keystore password for the PFX too?" y; then
        KT_DESTPASS="$KT_SRCPASS"; export KT_DESTPASS
    else
        ask_password KT_DESTPASS "New PFX password" yes
    fi

    # ---- Compatibility ----
    local compat jflag=()
    echo
    choose compat "Who will import this PFX?" 1 \
        "Modern (AES-256) - Java 11.0.12+/17+, OpenSSL 3, Windows Server 2019+/Win 10 1709+" \
        "Legacy (3DES/SHA1) - Windows Server 2012/2016, old Java 8, OpenSSL 1.0, old appliances"
    [[ "$compat" == Legacy* ]] && jflag=(-J-Dkeystore.pkcs12.legacy)

    # ---- Friendly name inside the PFX ----
    local fname
    ask fname "Friendly name (alias) inside the PFX" "$alias"

    title "Summary"
    printf '  %-14s %s\n' "Source:" "$ks ($stype)" "Alias:" "$alias" \
        "Purpose:" "$(eku_label "$cur_eku")" \
        "Chain length:" "${chain_len:-1}" "Output PFX:" "$pfx" \
        "Friendly name:" "$fname" "Encryption:" "${compat%% -*}"
    echo
    ask_yn "Proceed?" y || { info "Cancelled."; unset KT_SRCPASS KT_DESTPASS; return 0; }

    # ---- Export (retry with a separate key password if needed) ----
    export KT_KEYPASS="$KT_SRCPASS"
    local attempt
    for attempt in 1 2 3 4; do
        if kt "${jflag[@]}" -importkeystore -noprompt \
                -srckeystore "$ks" -srcstoretype "$stype" "-srcstorepass:env" KT_SRCPASS \
                -srcalias "$alias" "-srckeypass:env" KT_KEYPASS \
                -destkeystore "$pfx" -deststoretype PKCS12 "-deststorepass:env" KT_DESTPASS \
                -destalias "$fname" "-destkeypass:env" KT_DESTPASS; then
            break
        fi
        rm -f -- "$pfx" 2>/dev/null
        if [[ "$KT_OUT" == *"ecover key"* || "$KT_OUT" == *"padded"* || "$KT_OUT" == *"Get Key failed"* ]] && (( attempt < 4 )); then
            warn "The private key has its own password (different from the keystore password)."
            ask_password KT_KEYPASS "Private key password for '$alias'" no
            continue
        fi
        kt_error "Export failed."
        unset KT_SRCPASS KT_DESTPASS KT_KEYPASS
        return 1
    done
    chmod 600 -- "$pfx" 2>/dev/null || true
    ok "PFX created: $pfx"

    # ---- Verify the PFX ----
    if kt -list -v -keystore "$pfx" -storetype PKCS12 "-storepass:env" KT_DESTPASS; then
        printf '%s\n' "$KT_OUT" | grep -E '^(Alias name|Entry type|Certificate chain length)' | sed 's/^/    /'
    fi
    if command -v openssl >/dev/null 2>&1; then
        local ncerts
        ncerts="$(pfx_openssl -in "$pfx" -nokeys -passin env:KT_DESTPASS | grep -c 'BEGIN CERTIFICATE')"
        if (( ncerts > 0 )); then
            ok "openssl reads the PFX: $ncerts certificate(s) + private key."
        else
            warn "openssl could not read the PFX (Java side is fine)."
        fi

        # ---- Optional PEM files for Apache / Nginx / HAProxy ----
        echo
        if ask_yn "Also create PEM files (cert, chain, fullchain, key) for Apache/Nginx?" n; then
            local base="${pfx%.*}"
            if pfx_openssl -in "$pfx" -passin env:KT_DESTPASS -clcerts -nokeys -out "${base}_cert.pem" \
               && pfx_openssl -in "$pfx" -passin env:KT_DESTPASS -cacerts -nokeys -out "${base}_chain.pem" \
               && pfx_openssl -in "$pfx" -passin env:KT_DESTPASS -nocerts -nodes  -out "${base}_key.pem"; then
                # strip "Bag Attributes" header lines so every server accepts the files
                local f
                for f in "${base}_cert.pem" "${base}_chain.pem" "${base}_key.pem"; do
                    sed -i -n '/-----BEGIN/,/-----END/p' "$f"
                done
                cat "${base}_cert.pem" "${base}_chain.pem" > "${base}_fullchain.pem"
                chmod 600 "${base}_key.pem"
                ok "Created:"
                printf '    %s\n' "${base}_cert.pem" "${base}_chain.pem" \
                    "${base}_fullchain.pem" "${base}_key.pem  (UNENCRYPTED private key, mode 600)"
            else
                err "Could not create PEM files."
            fi
        fi
    fi

    # ---- Optional public certificate (.cer) - no private key ----
    echo
    local cer_def=n
    [[ "${chain_len:-1}" == "1" && "$owner1" == "$issuer1" ]] && cer_def=y
    if ask_yn "Also export the public certificate (.cer, no private key) to share/trust?" "$cer_def"; then
        local cer="${pfx%.*}.cer"
        if kt -exportcert -rfc -alias "$alias" -file "$cer" \
                -keystore "$ks" -storetype "$stype" "-storepass:env" KT_SRCPASS; then
            ok "Public certificate: $cer"
        else
            kt_error "Could not export the public certificate."
        fi
    fi

    # ---- How to use it ----
    if [[ ",$cur_eku," == *",codeSigning,"* ]]; then
        echo
        echo "  ${C_BLD}Using this code signing PFX:${C_RST}"
        echo "    Windows : signtool sign /f \"$(basename "$pfx")\" /p <password> /fd SHA256 \\"
        echo "                /tr http://timestamp.digicert.com /td SHA256 app.exe"
        echo "    Java    : jarsigner -keystore \"$(basename "$pfx")\" -storetype PKCS12 \\"
        echo "                -tsa http://timestamp.digicert.com app.jar \"$fname\""
        echo "    Always timestamp, so signatures stay valid after the certificate expires."
        if [[ "${chain_len:-1}" == "1" && "$owner1" == "$issuer1" ]]; then
            echo "    Self-signed: install the .cer as trusted on the machines that run the code."
        fi
    fi
    unset KT_SRCPASS KT_DESTPASS KT_KEYPASS
}

# =============================================================================
# 4) View keystore or CSR
# =============================================================================
view_items() {
    title "View"
    local what f t
    choose what "What do you want to view?" 1 "Keystore contents" "CSR file"
    if [[ "$what" == "CSR file" ]]; then
        ask_existing_file f "CSR file"
        if kt -printcertreq -v -file "$f"; then
            printf '%s\n' "$KT_OUT"
        else
            kt_error "Not a valid CSR."
        fi
        return
    fi
    ask_existing_file f "Keystore / PFX file"
    t="$(detect_store_type "$f")"
    [[ "$t" == "UNKNOWN" ]] && { err "Not a recognised keystore."; return 1; }
    open_keystore "$f" "$t" KT_STOREPASS || return 1
    kt -list -v -keystore "$f" -storetype "$t" "-storepass:env" KT_STOREPASS
    printf '%s\n' "$KT_OUT" | grep -E '^(Keystore type|Your keystore contains|Alias name|Entry type|Owner|Issuer|Valid from|Certificate chain length|\*{10})' \
        | sed 's/^\*\{10,\}.*/  ----------------------------------------/' | uniq
    echo
    echo "  Purpose (Extended Key Usage) of each key:"
    local a
    while IFS= read -r a; do
        [[ -n "$a" ]] && printf '    %-24s %s\n' "$a" "$(eku_label "$(get_eku "$f" "$t" KT_STOREPASS "$a")")"
    done < <(list_aliases "$f" "$t" KT_STOREPASS PrivateKeyEntry)
    unset KT_STOREPASS
}

# =============================================================================
# Main
# =============================================================================
main() {
    if [[ ! -t 0 ]]; then
        echo "This script is interactive - run it from a terminal." >&2
        exit 1
    fi
    : > "$LOG_FILE" 2>/dev/null || LOG_FILE="/tmp/keytool_helper_${TIMESTAMP}.log"
    chmod 600 "$LOG_FILE" 2>/dev/null || true
    find_keytool

    local jv
    jv="$("$KEYTOOL" -J-version 2>&1 | grep -i 'version' | head -1)"
    printf '\n%s Java keytool CSR / PFX helper %s\n' "$C_BLD" "$C_RST"
    echo "  keytool : $KEYTOOL"
    echo "  java    : ${jv:-unknown}"
    echo "  log     : $LOG_FILE  (passwords are never logged)"

    local choice
    while true; do
        title "Main Menu"
        echo "   1) Generate new key pair (CSR for a CA, or self-signed)"
        echo "   2) Import CA-signed certificate (after CSR is signed)"
        echo "   3) Import PFX / P12 into a keystore"
        echo "   4) View keystore or CSR"
        echo "   5) Export key + chain to PFX"
        echo "   6) Exit"
        IFS= read -r -p "  Choose [1-6]: " choice || { echo; break; }
        choice="$(clean_text "$choice")"
        case "$choice" in
            1) generate_csr       || warn "Operation did not complete." ;;
            2) import_signed_cert || warn "Operation did not complete." ;;
            3) import_pfx         || warn "Operation did not complete." ;;
            4) view_items         || warn "Operation did not complete." ;;
            5) export_pfx         || warn "Operation did not complete." ;;
            6|q|Q|exit) break ;;
            *) warn "Please choose 1-6." ; continue ;;
        esac
        echo
        pause
    done
    echo "  Bye."
}

main "$@"
