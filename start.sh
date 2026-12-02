#!/bin/bash
# CyberPatriot hardening script for Debian (works on Ubuntu and Mint too).
#   sudo bash start.sh [--audit | --help]
# Asks before every change, backs up what it edits and logs everything.

# ===== settings =====

LOGIN_DEFS=(PASS_MAX_DAYS=90 PASS_MIN_DAYS=7 PASS_WARN_AGE=14 LOGIN_RETRIES=3 LOGIN_TIMEOUT=60)
PW_MIN_LEN=12
PW_HISTORY=5
PWQUALITY=("minlen=$PW_MIN_LEN" dcredit=-1 ucredit=-1 lcredit=-1 ocredit=-1 maxrepeat=3 difok=3
  usercheck=1 dictcheck=1 retry=3 enforce_for_root=)
FAILLOCK=(deny=5 unlock_time=900 fail_interval=900)

# PasswordAuthentication left alone, README users might need it
SSHD=(PermitRootLogin=no PermitEmptyPasswords=no HostbasedAuthentication=no IgnoreRhosts=yes
  PermitUserEnvironment=no X11Forwarding=no AllowAgentForwarding=no AllowTcpForwarding=no
  MaxAuthTries=4 LoginGraceTime=60 ClientAliveInterval=300 ClientAliveCountMax=2 StrictModes=yes
  UsePAM=yes LogLevel=VERBOSE)

# php.ini settings, only when apache/nginx is critical
PHP_INI=(expose_php=Off display_errors=Off display_startup_errors=Off log_errors=On allow_url_fopen=Off
  allow_url_include=Off session.cookie_httponly=1 session.use_strict_mode=1 session.use_only_cookies=1)
PHP_DISABLE_FUNCTIONS=exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec
APACHE_RISKY_MODS=(autoindex status info userdir cgi cgid dav dav_fs)

SYSCTL=(
  net.ipv4.ip_forward=0 net.ipv4.tcp_syncookies=1 net.ipv4.tcp_rfc1337=1
  net.ipv4.conf.all.accept_redirects=0 net.ipv4.conf.default.accept_redirects=0
  net.ipv4.conf.all.secure_redirects=0 net.ipv4.conf.default.secure_redirects=0
  net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0
  net.ipv4.conf.all.accept_source_route=0 net.ipv4.conf.default.accept_source_route=0
  net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.default.rp_filter=1
  net.ipv4.conf.all.log_martians=1 net.ipv4.conf.default.log_martians=1
  net.ipv4.icmp_echo_ignore_broadcasts=1 net.ipv4.icmp_ignore_bogus_error_responses=1
  net.ipv6.conf.all.accept_redirects=0 net.ipv6.conf.default.accept_redirects=0
  net.ipv6.conf.all.accept_source_route=0 net.ipv6.conf.default.accept_source_route=0
  net.ipv6.conf.all.forwarding=0
  kernel.randomize_va_space=2 kernel.kptr_restrict=2 kernel.dmesg_restrict=1
  kernel.yama.ptrace_scope=1 kernel.sysrq=0
  fs.suid_dumpable=0 fs.protected_hardlinks=1 fs.protected_symlinks=1
)

# path mode owner:group (only ever tightened)
FILE_PERMS=(
  "/etc/passwd 644 root:root"    "/etc/passwd- 644 root:root"
  "/etc/group 644 root:root"     "/etc/group- 644 root:root"
  "/etc/shadow 640 root:shadow"  "/etc/shadow- 640 root:shadow"
  "/etc/gshadow 640 root:shadow" "/etc/gshadow- 640 root:shadow"
  "/etc/sudoers 440 root:root"   "/etc/crontab 600 root:root"
  "/etc/ssh/sshd_config 600 root:root" "/boot/grub/grub.cfg 400 root:root"
  "/etc/security/opasswd 600 root:root"
)

# services module: installed and not critical = offered for removal
# name | units | packages | ports (opened when critical)
SERVICES='
ssh        | ssh                        | openssh-server                           | 22/tcp
ftp        | vsftpd pure-ftpd proftpd   | vsftpd pure-ftpd proftpd-core proftpd-basic | 21/tcp
tftp       | tftpd-hpa atftpd           | tftpd-hpa atftpd tftpd                   | 69/udp
telnet     | inetd openbsd-inetd xinetd | telnetd inetutils-telnetd openbsd-inetd inetutils-inetd xinetd | 23/tcp
rsh        |                            | rsh-server rsh-redone-server             |
apache2    | apache2                    | apache2                                  | 80/tcp 443/tcp
nginx      | nginx                      | nginx nginx-core nginx-full nginx-light  | 80/tcp 443/tcp
lighttpd   | lighttpd                   | lighttpd                                 | 80/tcp 443/tcp
samba      | smbd nmbd samba-ad-dc      | samba                                    | 139/tcp 445/tcp 137/udp 138/udp
nfs        | nfs-server rpcbind         | nfs-kernel-server rpcbind                | 2049/tcp 111/tcp 111/udp
mysql      | mysql mariadb              | mysql-server mariadb-server              | 3306/tcp
postgresql | postgresql                 | postgresql                               | 5432/tcp
dns        | named bind9 dnsmasq        | bind9 dnsmasq                            | 53/tcp 53/udp
dhcp       | isc-dhcp-server            | isc-dhcp-server                          | 67/udp
mail       | postfix exim4 dovecot      | postfix exim4-base exim4-daemon-light exim4-daemon-heavy dovecot-core | 25/tcp 143/tcp 993/tcp 110/tcp 995/tcp
snmp       | snmpd                      | snmpd                                    | 161/udp
ldap       | slapd                      | slapd                                    | 389/tcp 636/tcp
squid      | squid                      | squid                                    | 3128/tcp
vnc        | x11vnc                     | x11vnc tightvncserver tigervnc-standalone-server | 5900/tcp
rdp        | xrdp                       | xrdp                                     | 3389/tcp
rsync      | rsync                      | rsync                                    | 873/tcp
nis        | nis ypbind ypserv          | nis                                      |
cups       | cups cups-browsed          | cups cups-daemon                         | 631/tcp
avahi      | avahi-daemon               | avahi-daemon                             |
irc        | ngircd inspircd            | ngircd inspircd ircd-hybrid              | 6667/tcp
'
# only flagged when running
SOFT_SERVICES=(rsync cups avahi)
# --readme auto: README words for each service (only suggestions)
declare -A README_SERVICE_RE=(
  [ssh]='openssh|\bsshd?\b'                  [ftp]='\bftps?\b|vsftpd|pure-?ftpd|proftpd'
  [tftp]='\btftp'                            [telnet]='\btelnet'
  [apache2]='\bapache'                       [nginx]='\bnginx'
  [lighttpd]='\blighttpd'                    [samba]='\bsamba\b|\bsmb\b|\bcifs\b'
  [nfs]='\bnfs\b'                            [mysql]='\bmysql|\bmariadb'
  [postgresql]='\bpostgres'                  [dns]='\bdns\b|\bbind9?\b'
  [dhcp]='\bdhcp'                            [mail]='\bpostfix|\bdovecot|\bexim|\bsmtp\b|\bimaps?\b|\bpop3|mail server'
  [snmp]='\bsnmp'                            [ldap]='\bldap|\bslapd'
  [squid]='\bsquid\b'                        [vnc]='\bvnc\b'
  [rdp]='\bxrdp|remote desktop'              [cups]='\bcups\b|print(ing|er)? (server|service)'
  [irc]='\birc\b'
)
# --score: max seconds to wait for the report to refresh after a module
SCORE_WAIT=150
SCORE_REPORT_DEFAULT=/opt/CyberPatriot/ScoringReport.html

MEDIA_EXT='mp3|mp4|m4a|m4v|wav|flac|ogg|oga|ogv|opus|aac|wma|wmv|avi|mkv|mka|mov|flv|webm|mpe?g|3gp|aiff?|midi?|amr|ape|ra|rm'
MEDIA_RE="\.($MEDIA_EXT)$"
ARCHIVE_RE='\.(zip|rar|7z|tar|tgz|gz|bz2|xz|tbz2|iso|img|cab)$'
SUSPICIOUS_NAME_RE='crack|hack|keylog|backdoor|exploit|payload|rootkit|brute|sniff|phish|wordlist|rockyou|passw|creds|credential|\.pcap$|\.kdbx$|id_rsa$'
# package descriptions with these words get a ! in the software list
SOFTWARE_REVIEW_RE='netcat|sniff|crack|scanner|mapper|analy[sz]er|packet|brute|exploit|penetration|pentest|keylog|spoof|intercept|torrent|peer-to-peer|remote (access|desktop|control)|vnc|backdoor|hack|forensic|wireless|game|solitaire|puzzle|chess|card game|emulator'
# scoring client, never touched
PROTECTED_RE='^/opt/cyberpatriot(/|$)|/ccsclient(\.service)?$'
# reverse shells / downloaders
BAD_CMD_RE='(/dev/tcp/|/dev/udp/|\bnc(at)?\b.*-[elc]|\bnetcat\b|\bsocat\b|bash -i|sh -i|python[0-9.]* -c|perl -e|base64 -d|curl[^|]*\|[[:space:]]*(ba)?sh|wget[^|]*\|[[:space:]]*(ba)?sh|mkfifo|/tmp/|/dev/shm/)'
# shouldn't be listening on a port
SHELL_LISTENER_RE='^(nc|ncat|netcat|nc\.traditional|nc\.openbsd|socat|bash|sh|dash|zsh|python[0-9.]*|perl|ruby|php[0-9.]*|lua|busybox|telnet|cryptcat|pwncat)$'
# checked with dpkg --verify
VERIFY_PKGS=(coreutils util-linux login passwd sudo bash dash findutils grep sed procps iproute2
  net-tools openssh-server openssh-client libpam-modules libpam-modules-bin libpam-runtime cron
  systemd adduser apt dpkg libc-bin)

# ===== state and helpers =====

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
AUDIT_ONLY=0
ASSUME_YES=0
RUN_ID=$(date +%Y%m%d-%H%M%S)
STATE_DIR=/root/cyberpatriot-script
BACKUP_DIR=$STATE_DIR/backups/$RUN_ID
LOG_FILE=$STATE_DIR/logs/$RUN_ID.log
OPERATOR=${SUDO_USER:-}       # you: never deleted or re-passworded
WORK_DIR=""                   # scan cache
CURRENT_MODULE=""
FINDINGS=()
CHANGES=()
CRITICAL_SERVICES=()
AUTH_ADMINS=()
AUTH_USERS=()
EXPIRE_USERS=()
README_FILE=""
README_TEXT=""                # --readme auto
GROUP_SPEC=""                 # --groups "group:user1,user2 ..."
SCORE_REPORT=""               # --score
SCORE_FIRST=""                # score at the start
HAS_SYSTEMD=0
[[ -d /run/systemd/system ]] && HAS_SYSTEMD=1

# --- look and feel
# colors only on a real terminal, NO_COLOR=1 turns them off
FANCY=0
[[ -t 1 && -z ${NO_COLOR:-} && ${TERM:-dumb} != dumb ]] && FANCY=1
UTF8=0
[[ $(locale charmap 2>/dev/null) == UTF-8 ]] && UTF8=1

if (( FANCY )); then
  C_RED=$'\e[1;31m' C_GRN=$'\e[1;32m' C_YEL=$'\e[1;33m' C_BLU=$'\e[1;34m' C_MAG=$'\e[1;35m'
  C_CYN=$'\e[1;36m' C_DIM=$'\e[2m' C_BLD=$'\e[1m' C_INV=$'\e[7m' C_RST=$'\e[0m'
else
  C_RED='' C_GRN='' C_YEL='' C_BLU='' C_MAG='' C_CYN='' C_DIM='' C_BLD='' C_INV='' C_RST=''
fi
if (( UTF8 )); then
  S_INFO='•' S_OK='✓' S_WARN='!' S_ERR='✘' S_FIX='★' S_ASK='➜' S_RULE='━' S_BAR='█' S_GAP='░' SPIN_FRAMES='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
else
  # shellcheck disable=SC1003  # the backslash is a spinner frame
  S_INFO='[*]' S_OK='[+]' S_WARN='[!]' S_ERR='[x]' S_FIX='[+]' S_ASK='>' S_RULE='=' S_BAR='#' S_GAP='.' SPIN_FRAMES='|/-\'
fi
WIDTH=$(stty size 2>/dev/null </dev/tty | cut -d' ' -f2)
(( WIDTH >= 40 )) || WIDTH=80
(( WIDTH > 100 )) && WIDTH=100


rule()    { local line; printf -v line '%*s' "$WIDTH" ''; printf '%s%s%s\n' "${1:-$C_MAG}" "${line// /$S_RULE}" "$C_RST"; }
header()  { echo; rule; printf ' %s%s%s\n' "$C_BLD" "$*" "$C_RST"; rule; }
info()    { printf '%s%s%s %s\n' "$C_CYN" "$S_INFO" "$C_RST" "$*"; }
ok()      { printf '%s%s%s %s\n' "$C_GRN" "$S_OK" "$C_RST" "$*"; }
err()     { printf '%s%s %s%s\n' "$C_RED" "$S_ERR" "$*" "$C_RST" >&2; }
# issue = warn that the next prompt can fix; changed() takes it off the open list
PENDING=""
FIXED=0
warn()    { printf '%s%s%s %s\n' "$C_YEL" "$S_WARN" "$C_RST" "$*"; FINDINGS+=("[${CURRENT_MODULE:-main}] $*"); PENDING=""; }
issue()   { local idx; warn "$@"; idx=("${!FINDINGS[@]}"); PENDING=${idx[-1]}; }
changed() {
  printf '%s%s %s%s\n' "$C_GRN" "$S_FIX" "$*" "$C_RST"
  CHANGES+=("[${CURRENT_MODULE:-main}] $*")
  if [[ -n $PENDING ]]; then
    unset "FINDINGS[$PENDING]"
    FIXED=$((FIXED + 1))
  fi
  PENDING=""
}

# spin MSG CMD...: spinner while a slow command runs (stderr, callers pipe stdout)
SPIN_PID=""
spin() {
  local msg=$1 i=0 rc
  shift
  if (( ! FANCY )); then
    info "$msg..." >&2
    "$@"
    return
  fi
  "$@" &
  SPIN_PID=$!
  while kill -0 "$SPIN_PID" 2>/dev/null; do
    printf '\r%s%s%s %s... ' "$C_CYN" "${SPIN_FRAMES:i++%${#SPIN_FRAMES}:1}" "$C_RST" "$msg" >/dev/tty
    sleep 0.1
  done
  wait "$SPIN_PID"
  rc=$?
  SPIN_PID=""
  printf '\r\e[K' >/dev/tty
  ok "$msg" >&2
  return $rc
}
have()    { command -v "$1" >/dev/null 2>&1; }
indent()  { sed 's/^/      /'; }

in_list() {
  local needle=$1 item
  shift
  for item in "$@"; do [[ $item == "$needle" ]] && return 0; done
  return 1
}

valid_username() { [[ $1 =~ ^[a-z_][a-z0-9_.-]*\$?$ ]]; }

# --- prompts
# read /dev/tty since stdout goes through tee

flush_tty() {   # so a stray Enter can't answer the next question
  local _
  while read -r -t 0 </dev/tty 2>/dev/null; do read -r -t 1 _ </dev/tty || break; done
}

ask_yn() {
  local reply
  flush_tty
  while true; do
    read -r -p "${C_CYN}${S_ASK}${C_RST} $1 ${C_DIM}[${C_RST}${C_GRN}y${C_RST}${C_DIM}/${C_RST}${C_RED}n${C_RST}${C_DIM}]${C_RST} " reply </dev/tty || return 1
    case ${reply,,} in y|yes) return 0 ;; n|no) return 1 ;; esac
  done
}

# low risk, --yes says yes
confirm() {
  (( AUDIT_ONLY )) && { PENDING=""; return 1; }
  (( ASSUME_YES )) && { info "$1 -> yes"; return 0; }
  ask_yn "$1" || { PENDING=""; return 1; }
}

# destructive, always asked
confirm_risky() {
  (( AUDIT_ONLY )) && { PENDING=""; return 1; }
  ask_yn "${C_YEL}${S_WARN} $1${C_RST}" || { PENDING=""; return 1; }
}

# ctrl-c: print the summary before exiting
on_interrupt() {
  [[ -n $SPIN_PID ]] && kill "$SPIN_PID" 2>/dev/null
  echo
  warn "Interrupted with Ctrl-C."
  (( APT_BUSY )) && warn "apt was interrupted - run 'sudo dpkg --configure -a' before installing anything."
  print_summary
  exit 130
}

# slow scan that ctrl-c skips without quitting
INTERRUPTED=0
interruptible() {
  local rc
  INTERRUPTED=0
  trap 'INTERRUPTED=1' INT
  "$@"
  rc=$?
  trap on_interrupt INT
  if (( INTERRUPTED )); then
    echo
    info "Stopped with Ctrl-C; continuing."
    return 130
  fi
  return $rc
}

ask()        { local reply; read -r -p "${C_CYN}${S_ASK}${C_RST} $1 " reply </dev/tty; printf '%s' "$reply"; }
ask_secret() { local reply; read -r -s -p "${C_CYN}${S_ASK}${C_RST} $1 " reply </dev/tty; echo >/dev/tty; printf '%s' "$reply"; }

# --- files

backup_file() {   # once per run, same path layout under BACKUP_DIR
  [[ -e $1 && ! -e $BACKUP_DIR$1 ]] || return 0
  mkdir -p "$(dirname "$BACKUP_DIR$1")"
  # -L so symlinked configs get their content backed up, not a dangling link
  cp -aL "$1" "$BACKUP_DIR$1"
}

restore_file() { [[ -e $BACKUP_DIR$1 ]] && cp -a "$BACKUP_DIR$1" "$1"; }

# .created and .modes in the backup dir let --restore delete new files and undo chmods
record_created() { mkdir -p "$BACKUP_DIR"; echo "$1" >>"$BACKUP_DIR/.created"; }

# chmod/chown, old values saved for --restore
set_perms() {
  mkdir -p "$BACKUP_DIR"
  stat -c '%a %U:%G %n' "$1" >>"$BACKUP_DIR/.modes"
  # chown clears suid bits so it goes first
  { [[ -z ${3:-} ]] || chown "$3" "$1"; } && chmod "$2" "$1"
}

# install_file DEST TMP: replace DEST if different, keeping owner/mode (0 = changed)
install_file() {
  local dest=$1 tmp=$2
  if [[ -f $dest ]] && cmp -s "$dest" "$tmp"; then rm -f "$tmp"; return 1; fi
  backup_file "$dest"
  if [[ -f $dest ]]; then
    cat "$tmp" >"$dest"
    rm -f "$tmp"
  else
    mkdir -p "$(dirname "$dest")"
    mv "$tmp" "$dest"
    chmod 644 "$dest"
    record_created "$dest"
  fi
}

# write_file DEST [MODE] <content
write_file() {
  local tmp
  (( AUDIT_ONLY )) && { cat >/dev/null; return 1; }
  tmp=$(mktemp)
  cat >"$tmp"
  install_file "$1" "$tmp" && chmod "${2:-644}" "$1"
}

# get_kv FILE KEY: value of the first active "KEY value" or "KEY=value" line
get_kv() {
  [[ -f $1 ]] || return 1
  awk -v key="$2" '
    /^[ \t]*#/ { next }
    {
      t = $0; sub(/^[ \t]+/, "", t); n = length(key)
      if (tolower(substr(t, 1, n)) == tolower(key) && substr(t, n + 1, 1) ~ /[ \t=]/) {
        t = substr(t, n + 1); sub(/^[ \t]*=?[ \t]*/, "", t); sub(/[ \t]+$/, "", t); print t; exit
      }
    }' "$1"
}

# key/value config editor (sshd_config, login.defs, sysctl, php.ini). Two passes over the file.
#   set:   fix or add each key, comment out duplicates, add missing ones before `stop` (sshd Match)
#   strip: comment out lines that disagree (drop-in dirs)
# wanted pairs come in ENVIRON["KV_PAIRS"], KV_COMMENT=';' for php.ini
# shellcheck disable=SC2016  # awk program, not shell
KV_AWK='
function keyof(s,   t) { t = s; sub("^[ \t]*[" cmt "]?[ \t]*", "", t); match(t, /^[^ \t=]+/); return tolower(substr(t, 1, RLENGTH)) }
function valof(s,   t) { t = s; sub(/^[ \t]*[^ \t=]+[ \t]*=?[ \t]*/, "", t); sub(/[ \t]+$/, "", t); return t }
function line(k) { return want[k] == "" ? name[k] : name[k] sep want[k] }
function flush(   i, k) { for (i = 1; i <= n; i++) { k = order[i]; if (!(k in done)) { print line(k) > dest; done[k] = 1 } } }
BEGIN {
  m = split(ENVIRON["KV_PAIRS"], pairs, "\n")
  for (i = 1; i <= m; i++) {
    if ((eq = index(pairs[i], "=")) == 0) continue
    k = tolower(substr(pairs[i], 1, eq - 1))
    name[k] = substr(pairs[i], 1, eq - 1); want[k] = substr(pairs[i], eq + 1); order[++n] = k
  }
}
FNR == 1 { pass++; stopped = 0 }
stop != "" && !stopped && $0 ~ stop { stopped = 1; if (pass == 2 && mode == "set") flush() }
pass == 1 {
  if (!stopped && (k = keyof($0)) != "" && k in want) {
    if ($0 !~ ("^[ \t]*[" cmt "]")) { if (!(k in act)) act[k] = FNR } else if (!(k in com)) com[k] = FNR
  }
  next
}
!stopped {
  k = keyof($0)
  if (k != "" && k in want) {
    active = $0 !~ ("^[ \t]*[" cmt "]")
    v = valof($0)
    if (active) { seen[k] = 1; if (tolower(v) != tolower(want[k])) bad[k] = v }
    if (mode == "set") {
      if (FNR == (k in act ? act[k] : com[k])) { print line(k) > dest; done[k] = 1; next }
      if (active) { print substr(cmt, 1, 1) " " $0 > dest; next }   # duplicate
    } else if (active && tolower(v) != tolower(want[k])) {
      print substr(cmt, 1, 1) " " $0 > dest; next
    }
  }
}
{ print > dest }
END {
  if (mode == "set" && !stopped) flush()
  for (i = 1; i <= n; i++) {
    k = order[i]
    if (k in bad) print name[k] ": " bad[k] " -> " (mode == "set" ? want[k] : "(disabled)")
    else if (mode == "set" && !(k in seen)) print name[k] ": (not set) -> " (want[k] == "" ? "on" : want[k])
  }
}'

# kv_edit MODE FILE SEP STOP KEY=VALUE...: report, fix if confirmed (0 = changed)
kv_edit() {
  local mode=$1 file=$2 sep=$3 stop=$4 tmp diffs src=/dev/null
  shift 4
  [[ -f $file ]] && src=$file
  [[ $mode == strip && $src == /dev/null ]] && return 1
  tmp=$(mktemp)
  diffs=$(KV_PAIRS=$(printf '%s\n' "$@") awk -v mode="$mode" -v sep="$sep" -v stop="$stop" -v cmt="${KV_COMMENT:-#}" \
           -v dest="$tmp" "$KV_AWK" "$src" "$src")
  if [[ -z $diffs ]]; then
    rm -f "$tmp"
    return 1
  fi
  diffs=${diffs//$'\n'/; }
  issue "$file: $diffs"
  if confirm "Fix $file?" && install_file "$file" "$tmp"; then
    changed "$file: $diffs"
    return 0
  fi
  rm -f "$tmp"
  return 1
}
harden_kv()         { kv_edit set "$@"; }
disable_conflicts() { local f=$1; shift; kv_edit strip "$f" "" "" "$@"; }

# set_ini FILE SECTION KEY VALUE: key=value inside [SECTION] (section created if missing)
set_ini() {
  local file=$1 tmp src=/dev/null
  (( AUDIT_ONLY )) && return 1
  [[ -f $file ]] && src=$file
  tmp=$(mktemp)
  awk -v sec="[$2]" -v key="$3" -v newline="$3=$4" '
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    function is_key(s) { s = trim(s); sub(/^#[ \t]*/, "", s); return index(s, key) == 1 && substr(s, length(key) + 1) ~ /^[ \t]*=/ }
    /^[ \t]*\[/ {
      if (insec && !done) { print newline; done = 1 }
      insec = (trim($0) == sec); if (insec) found = 1
      print; next
    }
    insec && is_key($0) {
      if (!done) { print newline; done = 1; next }
      if ($0 !~ /^[ \t]*#/) { print "#" $0; next }
    }
    { print }
    END { if (!done) { if (!found) print "\n" sec; print newline } }
  ' "$src" >"$tmp"
  install_file "$file" "$tmp"
}

# comment_out_matching FILE ERE: offer to comment out matching lines
comment_out_matching() {
  local file=$1 tmp lines nums
  # grep for the line numbers, awk reads \b as a backspace
  lines=$(grep -nE "$2" "$file" | grep -vE '^[0-9]+:[[:space:]]*#') || return 1
  nums=" $(cut -d: -f1 <<<"$lines" | tr '\n' ' ')"
  cut -d: -f2- <<<"$lines" | indent
  confirm "Comment out these line(s) in $file?" || return 1
  tmp=$(mktemp)
  NUMS=$nums awk 'index(ENVIRON["NUMS"], " " FNR " ") { print "# " $0 "   # disabled by hardening script"; next } { print }' "$file" >"$tmp"
  install_file "$file" "$tmp" && changed "$file: commented out $(wc -l <<<"$lines") line(s)"
}

# --- packages

declare -A PKG_INSTALLED=()
PKG_CACHE_OK=0

pkg_installed() {   # one dpkg-query call, cached until apt changes something
  local p
  if (( ! PKG_CACHE_OK )); then
    PKG_INSTALLED=()
    while read -r p; do PKG_INSTALLED[$p]=1; done < <(dpkg-query -W -f='${db:Status-Status} ${Package}\n' | awk '$1 == "installed" { print $2 }')
    PKG_CACHE_OK=1
  fi
  [[ -n ${PKG_INSTALLED[$1]:-} ]]
}

# APT_BUSY lets the ctrl-c handler warn about a half-finished dpkg
APT_BUSY=0
apt_run() {
  local rc
  APT_BUSY=1
  DEBIAN_FRONTEND=noninteractive apt-get -y -q "$@" </dev/null
  rc=$?
  APT_BUSY=0
  return $rc
}

APT_UPDATED=0
apt_get_update() { apt-get update -qq </dev/null; }
apt_update_once() {
  (( APT_UPDATED )) && return 0
  spin "Refreshing package lists" apt_get_update && APT_UPDATED=1
}

apt_install() {
  (( AUDIT_ONLY )) && return 1
  apt_update_once
  PKG_CACHE_OK=0
  apt_run install --no-install-recommends "$@"   # recommends can pull in a mail server etc.
}

# ensure_pkg PKG WHAT: true if installed, otherwise offers to install it
ensure_pkg() {
  pkg_installed "$1" && return 0
  issue "$1 ($2) is not installed."
  confirm "Install $1?" && apt_install "$1" && changed "Installed $1"
}

# purge, and ask again if apt wants to take other packages with it
apt_purge_checked() {
  local extra
  (( AUDIT_ONLY )) && return 1
  extra=$(apt-get -s purge "$@" 2>/dev/null | awk '/^(Purg|Remv) / { print $2 }' | grep -vxF -f <(printf '%s\n' "$@"))
  if [[ -n $extra ]]; then
    warn "Removing $* would also remove: $(tr '\n' ' ' <<<"$extra")"
    confirm_risky "Remove all of these anyway?" || return 1
  fi
  PKG_CACHE_OK=0
  if apt_run purge "$@"; then
    changed "Removed package(s): $*"
  else
    err "apt-get purge $* failed"
    return 1
  fi
}

# not_packaged: paths on stdin that no package owns (usrmerge aware, skips the scoring client)
OWNED_INDEX=""
not_packaged() {
  if [[ -z $OWNED_INDEX ]]; then
    OWNED_INDEX=$WORK_DIR/owned
    cat /var/lib/dpkg/info/*.list | sed -E 's#^/usr/(s?bin|lib[^/]*)/#/\1/#' >"$OWNED_INDEX"
  fi
  PROTECTED=$PROTECTED_RE awk '
       function norm(p) { if (p ~ /^\/usr\/(s?bin|lib[^\/]*)\//) p = substr(p, 5); return p }
       NR == FNR { own[$0]; next }
       !(norm($0) in own) && tolower($0) !~ ENVIRON["PROTECTED"]' "$OWNED_INDEX" -
}

# --- services

unit_active()  { (( HAS_SYSTEMD )) && systemctl is-active --quiet "$1"; }
unit_enabled() { (( HAS_SYSTEMD )) && systemctl is-enabled --quiet "$1" 2>/dev/null; }

restart_if_active() {
  if (( AUDIT_ONLY )) || ! unit_active "$1"; then return 0; fi
  if systemctl restart "$1"; then ok "Restarted $1"; else err "Failed to restart $1"; fi
}

is_critical() {
  local name
  for name in "$@"; do in_list "$name" "${CRITICAL_SERVICES[@]}" && return 0; done
  return 1
}

service_table() { sed -E '/^[[:space:]]*(#|$)/d; s/[[:space:]]*\|[[:space:]]*/|/g' <<<"$SERVICES"; }

# --- users and scans

human_users() { awk -F: '$3 >= 1000 && $3 < 60000 { print $1 }' /etc/passwd; }

group_members() {   # includes users whose primary group it is
  local entry
  entry=$(getent group "$1") || return 0
  { tr ',' '\n' <<<"${entry##*:}"; awk -F: -v g="$(cut -d: -f3 <<<"$entry")" '$4 == g { print $1 }' /etc/passwd; } | grep -v '^$' | sort -u
}

# one find over the whole disk for malware/system/files: mode<TAB>type<TAB>owner<TAB>path
fs_scan() {
  local out=$WORK_DIR/fs_scan
  [[ -f $out ]] || spin "Scanning the whole filesystem" fs_scan_find "$out"
  cat "$out"
}
fs_scan_find() {
  find / -regextype posix-extended \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap \
    -o -path "$STATE_DIR" -o -ipath /opt/cyberpatriot \) -prune -o ! -type l \
    \( -perm -4000 -o -perm -2000 -o -perm -0002 -o -nouser -o -nogroup -o -iregex ".*\.($MEDIA_EXT)" \) \
    -printf '%m\t%y\t%u\t%p\n' 2>/dev/null >"$1"
}

# user folders for files/software: mode<TAB>size<TAB>path
USER_ROOTS=(/home /root /srv /opt /var/www /tmp /var/tmp /usr/local /media /mnt)
user_files() {
  local out=$WORK_DIR/user_files
  [[ -f $out ]] || spin "Scanning user folders" user_files_find "$out"
  cat "$out"
}
user_files_find() {
  local d
  local -a roots=()
  for d in "${USER_ROOTS[@]}"; do [[ -d $d ]] && roots+=("$d"); done
  find "${roots[@]}" \( -path "$STATE_DIR" -o -path "$SCRIPT_DIR" -o -ipath /opt/cyberpatriot -o -name .cache -o -name .mozilla \
    -o -name .thunderbird -o -path '*/.config/chromium' -o -path '*/.config/google-chrome' \
    -o -path '*/.local/share/Trash' -o -name .icons -o -name .themes -o -name .vscode \
    -o -name node_modules -o -name site-packages \) -prune -o -type f -printf '%m\t%s\t%p\n' 2>/dev/null >"$1"
}

# --- README and scoring report
# both come from desktop shortcuts, the README link changes every image:
#   Name=CyberPatriot README           Exec=xdg-open "https://www.uscyberpatriot.org/..."
#   Name=CyberPatriot Scoring Report   Exec=xdg-open "file:///opt/CyberPatriot/ScoringReport.html"

shortcut_target() {   # URL of the desktop shortcut whose Name matches $1
  local f home
  home=$(getent passwd "${OPERATOR:-root}" | cut -d: -f6)
  for f in "$home"/Desktop/*.desktop /home/*/Desktop/*.desktop /root/Desktop/*.desktop; do
    if [[ ! -f $f ]] || ! grep -qiE "^Name=.*$1" "$f"; then continue; fi
    grep -m1 -oE '(https?|file)://[^"'\'' ]+' "$f" && return 0
  done
  return 1
}

html_to_text() {
  perl -0777 -pe '
    s/<(script|style)\b.*?<\/\1\s*>//gis; s/<!--.*?-->//gs;
    s/<\/?(br|p|div|li|ul|ol|dt|dd|h[1-6]|tr|table|pre|section|article)\b[^>]*>/\n/gi;
    s/<[^>]*>//g;
    s/&nbsp;|&#160;/ /g; s/&lt;/</g; s/&gt;/>/g; s/&quot;/"/g; s/&#0*39;|&apos;/\x27/g; s/&amp;/&/g;
    s/[ \t\r]+$//mg; s/\n{3,}/\n\n/g'
}

# --readme auto: download the README from the desktop shortcut
readme_fetch() {
  local url raw=$WORK_DIR/readme.html text=$STATE_DIR/readme-$RUN_ID.txt
  url=$(shortcut_target readme) || { err "No CyberPatriot README shortcut on the desktop."; return 1; }
  info "README: $url"
  case $url in
    file://*) cp "${url#file://}" "$raw" ;;
    *) if have curl; then curl -fsSL -m 30 -o "$raw" "$url"
       elif have wget; then wget -q -T 30 -O "$raw" "$url"
       else err "Neither curl nor wget is installed."; false
       fi ;;
  esac || { err "Could not download the README (is the network up?)."; return 1; }
  html_to_text <"$raw" >"$text"
  grep -qi '^[[:space:]]*authorized administrators' "$text" ||
    warn "The README has no 'Authorized Administrators' list; you will be asked for the users."
  README_TEXT=$text
  README_FILE=$text
  ok "README saved as text: $text"
}

readme_sentences() { sed -E 's/([.!?])[[:space:]]+/\1\n/g; s/^[[:space:]]+//' "$README_TEXT" | awk 'NF && !seen[$0]++'; }

# README sentences matching ERE, shown before a prompt
readme_lines() {
  [[ -n $README_TEXT ]] || return 1
  local quote='|'
  (( UTF8 )) && quote='│'
  readme_sentences | grep -iE "$1" | head -12 | fold -s -w $((WIDTH - 8)) | sed "s/^/    $C_DIM$quote$C_RST /" | grep .
}

# services the README mentions, skipping sentences like "FTP is not needed"
readme_services() {
  local name positive
  positive=$(readme_sentences | grep -viE "\b(not|no|never|don'?t|nor|remove[ds]?|disabled?|uninstall(ed)?|unauthori[sz]ed|prohibited|unnecessary)\b")
  for name in "${!README_SERVICE_RE[@]}"; do
    grep -qiE "${README_SERVICE_RE[$name]}" <<<"$positive" && printf '%s ' "$name"
  done
}

# score_parse: report html -> points / gain / penalty lines. The report looks like:
#   45 out of 100 points received
#   1 penalties assessed, for a loss of 5 points:
#   Firewall disabled - 5 pts
#   9 out of 27 scored security issues fixed, for a gain of 50 points:
#   Removed unauthorized user jdoe - 5 pts
score_parse() {
  html_to_text | awk '
    { sub(/^[ \t]+/, ""); l = tolower($0) }
    kind != "" && match($0, /[ \t]+-[ \t]*-?[0-9]+[ \t]*pts?$/) {
      pts = substr($0, RSTART); gsub(/[^0-9]/, "", pts)
      printf "%s\t%s\t%s\n", kind, pts, substr($0, 1, RSTART - 1); next
    }
    match(l, /[0-9]+ out of [0-9]+ points received/) {
      split(substr(l, RSTART), w, " "); printf "points\t%s\t%s\n", w[1], w[4]; next
    }
    l ~ /penalt|loss of/       { kind = "penalty"; next }
    l ~ /issues fixed|gain of/ { kind = "gain" }'
}

score_find() {
  local url
  SCORE_REPORT=$SCORE_REPORT_DEFAULT
  url=$(shortcut_target 'scoring report') && [[ $url == file://* ]] && SCORE_REPORT=${url#file://}
  [[ -r $SCORE_REPORT ]] && return
  err "Scoring report not found ($SCORE_REPORT); --score is off."
  SCORE_REPORT=""
  return 1
}

# score_check SECS: wait for the report to refresh (Enter skips), print what changed
SCORE_MARK=0
score_check() {
  local last=$WORK_DIR/score.last now=$WORK_DIR/score.now mtime waited=0 change kind pts desc
  local points="" max="" before="" bad=0 color i
  [[ -n $SCORE_REPORT ]] || return 0
  if (( $1 )); then
    mtime=$(stat -c %Y "$SCORE_REPORT" 2>/dev/null)
    flush_tty
    (( FANCY )) || info "Waiting up to ${1}s for the scoring report to update (Enter skips)..."
    while (( waited < $1 )) && [[ $(stat -c %Y "$SCORE_REPORT" 2>/dev/null) == "$mtime" ]]; do
      (( FANCY )) && printf '\r%s%s%s Waiting for the scoring report to update... %3ds %s(Enter skips)%s ' \
        "$C_CYN" "${SPIN_FRAMES:waited%${#SPIN_FRAMES}:1}" "$C_RST" $(($1 - waited)) "$C_DIM" "$C_RST" >/dev/tty
      read -r -s -t 1 _ </dev/tty && break
      waited=$((waited + 1))
    done
    (( FANCY )) && printf '\r\e[K' >/dev/tty
    (( waited < $1 )) && sleep 1   # let the client finish writing
  fi
  score_parse <"$SCORE_REPORT" 2>/dev/null | sort -u >"$now"
  IFS=$'\t' read -r _ points max < <(grep '^points' "$now")
  if [[ -z $points ]]; then
    info "The scoring report shows no score yet."
    return
  fi
  if [[ ! -f $last ]]; then
    SCORE_FIRST=$points
    printf '  %sScore %s/%s%s  %s%d issues scored, %d penalties%s\n' "$C_BLD" "$points" "$max" "$C_RST" \
      "$C_DIM" "$(grep -c '^gain' "$now")" "$(grep -c '^penalty' "$now")" "$C_RST"
    while IFS=$'\t' read -r _ pts desc; do warn "PENALTY -$pts: $desc"; done < <(grep '^penalty' "$now")
  else
    IFS=$'\t' read -r _ before _ < <(grep '^points' "$last")
    while IFS=$'\t' read -r change kind pts desc; do
      case $change$kind in
        newgain)     printf '  %s+%-3s%s %s\n' "$C_GRN" "$pts" "$C_RST" "$desc" ;;
        newpenalty)  warn "PENALTY -$pts: $desc"; bad=1 ;;
        gonegain)    warn "LOST -$pts (was scored, now is not): $desc"; bad=1 ;;
        gonepenalty) printf '  %s+%-3s%s penalty gone: %s\n' "$C_GRN" "$pts" "$C_RST" "$desc"
                     for i in "${!FINDINGS[@]}"; do
                       [[ ${FINDINGS[i]} == *"] PENALTY -$pts: $desc" ]] && unset 'FINDINGS[i]'
                     done ;;
      esac
    done < <(awk -F'\t' '
      NR == FNR { if ($1 != "points") old[$1 FS $3] = $2; next }
      $1 == "points" { next }
      ($1 FS $3) in old { delete old[$1 FS $3]; next }
      { print "new" FS $0 }
      END { for (k in old) { split(k, a, FS); print "gone" FS a[1] FS old[k] FS a[2] } }' "$last" "$now")
    if (( bad )); then
      if (( SCORE_MARK < ${#CHANGES[@]} )); then
        info "Changes since the last check (one of these probably caused it):"
        print_tagged "${CHANGES[@]:SCORE_MARK}"
      fi
      info "Undo: copy the file back from $BACKUP_DIR, or: sudo bash start.sh --restore $RUN_ID"
    fi
    if (( points == before )); then
      printf '  %sScore %s/%s (no change)%s\n' "$C_DIM" "$points" "$max" "$C_RST"
    else
      color=$C_GRN
      (( points < before )) && color=$C_RED
      printf '  %sScore %s -> %s/%s%s (%s%+d%s)\n' "$C_BLD" "$before" "$points" "$max" "$C_RST" \
        "$color" $((points - before)) "$C_RST"
    fi
  fi
  SCORE_MARK=${#CHANGES[@]}
  mv "$now" "$last"
}

# ===== users =====

ADMIN_GROUPS=(sudo admin wheel)
PRIVILEGED_GROUPS=(root adm disk shadow docker lxd libvirt)

# README user list on stdin:
#   Authorized Administrators:
#   pparker (you)
#       password: ...
#   Authorized Users:
#   bbanner
# stops at the first line after the users that isn't a name
parse_authorized_list() {
  local line name section="" u not_name='^[[:space:]]*[^[:space:](]'   # text after a name, except "(you)"
  local -a users=()
  AUTH_ADMINS=()
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    line=${line#"${line%%[![:space:]]*}"}
    case ${line,,} in
      authorized\ administrators*) section=admins; continue ;;
      authorized\ users*)          section=users;  continue ;;
    esac
    [[ -n $section ]] || continue
    [[ -z $line || ${line,,} == password* ]] && continue
    name=${line%%[[:space:]\(:]*}
    if ! valid_username "$name" || [[ ${line#"$name"} =~ $not_name ]]; then
      [[ $section == users ]] && (( ${#users[@]} )) && break
      continue
    fi
    if [[ $section == admins ]]; then
      in_list "$name" "${AUTH_ADMINS[@]}" || AUTH_ADMINS+=("$name")
    else
      users+=("$name")
    fi
  done
  AUTH_USERS=()
  for u in "${users[@]}"; do
    in_list "$u" "${AUTH_ADMINS[@]}" "${AUTH_USERS[@]}" || AUTH_USERS+=("$u")
  done
}

load_authorized_users() {
  local text="" reply
  (( ${#AUTH_ADMINS[@]} )) && return 0
  if [[ -n $README_FILE ]]; then
    parse_authorized_list <"$README_FILE"
  else
    info "Paste the README from 'Authorized Administrators:' to the end of the 'Authorized Users:'"
    info "list, then type END on its own line. (Type just END to enter names by hand.)"
    info "${C_DIM}(--readme auto reads it from the desktop README shortcut instead.)${C_RST}"
    while IFS= read -r reply </dev/tty && [[ $reply != END ]]; do text+=$reply$'\n'; done
    parse_authorized_list <<<"$text"
  fi
  if (( ${#AUTH_ADMINS[@]} == 0 )); then
    read -r -a AUTH_ADMINS <<<"$(ask "Authorized ADMINISTRATORS, space separated (blank = skip):")"
    (( ${#AUTH_ADMINS[@]} )) || return 1
    read -r -a AUTH_USERS <<<"$(ask "Authorized standard USERS, space separated:")"
  fi
  if [[ -n $OPERATOR ]] && ! in_list "$OPERATOR" "${AUTH_ADMINS[@]}"; then
    warn "Your account '$OPERATOR' is not in the admin list; treating it as an admin."
    AUTH_ADMINS+=("$OPERATOR")
  fi
  info "Administrators: ${AUTH_ADMINS[*]}"
  info "Users:          ${AUTH_USERS[*]:-(none)}"
  ask_yn "Is this list correct?" || { AUTH_ADMINS=(); AUTH_USERS=(); return 1; }
}

is_authorized()   { in_list "$1" "${AUTH_ADMINS[@]}" "${AUTH_USERS[@]}"; }
is_admin_member() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -qxE 'sudo|admin|wheel'; }

check_account_basics() {
  local u uid shell hash
  for u in $(awk -F: '$3 == 0 && $1 != "root" { print $1 }' /etc/passwd); do
    issue "'$u' has UID 0 (a second root account)."
    if confirm_risky "Delete account '$u'?"; then
      backup_file /etc/passwd
      backup_file /etc/shadow
      userdel -f "$u" && changed "Deleted UID-0 account $u"
    fi
  done
  # system accounts with a shell and a password
  while read -r u uid shell; do
    issue "System account '$u' (UID $uid) can log in: shell $shell and a password."
    confirm "Lock '$u' and set its shell to nologin?" && usermod -L -s /usr/sbin/nologin "$u" && changed "Locked system account $u"
  done < <(awk -F: 'NR == FNR { hash[$1] = $2; next }
    $3 < 1000 && $1 != "root" && $7 != "" && $7 !~ /(nologin|false|sync)$/ && hash[$1] != "" && hash[$1] !~ /^[!*]/ { print $1, $3, $7 }' /etc/shadow /etc/passwd)
  while IFS=: read -r u hash; do
    if [[ -z $hash ]]; then
      issue "'$u' has an EMPTY password."
      confirm "Lock '$u'?" && passwd -l "$u" >/dev/null && changed "Locked passwordless account $u"
    else
      warn "'$u' has a weak (MD5/DES) password hash - reset that password."
    fi
  done < <(awk -F: '$2 == "" || $2 ~ /^\$1\$/ || $2 !~ /^[$!*]/ { print $1 ":" $2 }' /etc/shadow)
}

remove_unauthorized_users() {
  local u i
  local -a extra=() flags=()
  for u in $(human_users); do
    [[ $u == "$OPERATOR" ]] || is_authorized "$u" || extra+=("$u")
  done
  (( ${#extra[@]} )) || { ok "No unauthorized accounts."; return; }
  if (( ! AUDIT_ONLY )) && ask_yn "Unauthorized: ${extra[*]}. Delete their home directories too? (no if forensics questions may need them)"; then
    flags=(-r)
  fi
  for u in "${extra[@]}"; do
    issue "Unauthorized user: $u"
    confirm_risky "Delete user '$u'?" || continue
    pkill -KILL -u "$u" 2>/dev/null
    # the kill is async and userdel fails while processes are left
    for i in 1 2 3 4 5; do pgrep -u "$u" >/dev/null 2>&1 || break; sleep 1; done
    userdel "${flags[@]}" "$u" 2>/dev/null
    if id "$u" >/dev/null 2>&1; then err "Failed to delete $u"; else changed "Deleted unauthorized user $u"; fi
  done
}

create_missing_users() {
  local u
  for u in "${AUTH_ADMINS[@]}" "${AUTH_USERS[@]}"; do
    id "$u" >/dev/null 2>&1 && continue
    issue "Authorized user '$u' does not exist."
    confirm "Create user '$u'?" || continue
    useradd -m -s /bin/bash "$u" && changed "Created user $u"
    ask_yn "Must '$u' change password at next login? (only if the README says so)" && EXPIRE_USERS+=("$u")
  done
}

fix_groups() {
  local g u
  for g in "${ADMIN_GROUPS[@]}"; do
    for u in $(group_members "$g"); do
      if [[ $u == root ]] || in_list "$u" "${AUTH_ADMINS[@]}"; then continue; fi
      issue "'$u' is in admin group '$g' but is not an authorized administrator."
      confirm "Remove '$u' from '$g'?" && gpasswd -d "$u" "$g" >/dev/null && changed "Removed $u from $g"
    done
  done
  for u in "${AUTH_ADMINS[@]}"; do
    if ! id "$u" >/dev/null 2>&1 || is_admin_member "$u"; then continue; fi
    issue "Administrator '$u' is not in the sudo group."
    confirm "Add '$u' to sudo?" && usermod -aG sudo "$u" && changed "Added $u to sudo"
  done
  for g in "${PRIVILEGED_GROUPS[@]}"; do
    for u in $(group_members "$g"); do
      in_list "$u" "${AUTH_ADMINS[@]}" root syslog && continue
      issue "Non-admin '$u' is in privileged group '$g'."
      confirm "Remove '$u' from '$g'?" && gpasswd -d "$u" "$g" >/dev/null && changed "Removed $u from $g"
    done
  done
}

# groups from --groups or the prompt: "group:user1,user2 group2:user3"
configure_groups() {
  local spec=$GROUP_SPEC entry group u
  local -a want
  if [[ -z $spec && -n $README_TEXT ]]; then
    info "README sentences about groups:"
    readme_lines '\bgroups?\b' || { info "The README does not mention groups."; spec=none; }
  fi
  if [[ -z $spec ]] && (( ! AUDIT_ONLY )); then
    info "Does the README ask for groups (e.g. 'create a group pirates with jsparrow and wturner')?"
    spec=$(ask "Groups as group:user1,user2 separated by spaces (blank = none):")
  fi
  [[ ${spec,,} == none ]] && return
  for entry in $spec; do
    group=${entry%%:*}
    want=()
    [[ $entry == *:* ]] && IFS=, read -r -a want <<<"${entry#*:}"
    valid_username "$group" || { err "Not a valid group name: $group"; continue; }
    if ! getent group "$group" >/dev/null; then
      issue "Group '$group' does not exist."
      confirm "Create group '$group'?" && groupadd "$group" && changed "Created group $group"
      getent group "$group" >/dev/null || continue
    fi
    if [[ ${entry#*:} == *:* ]]; then
      err "'$entry' looks like two groups - separate groups with spaces: \"g1:u1,u2 g2:u3\""
      continue
    fi
    for u in "${want[@]}"; do
      if ! id "$u" >/dev/null 2>&1; then warn "Cannot add '$u' to '$group': no such user."; continue; fi
      id -nG "$u" | tr ' ' '\n' | grep -qxF "$group" && continue
      issue "'$u' is not in group '$group'."
      confirm "Add '$u' to '$group'?" && gpasswd -a "$u" "$group" >/dev/null && changed "Added $u to $group"
    done
    for u in $(group_members "$group"); do
      in_list "$u" "${want[@]}" && continue
      issue "'$u' is in group '$group' but the README does not list them."
      confirm "Remove '$u' from '$group'?" && gpasswd -d "$u" "$group" >/dev/null && changed "Removed $u from $group"
    done
  done
}

# per-user sudo rules give admin without the sudo group
fix_sudoers() {
  local f line user touched=0
  local -a files=(/etc/sudoers /etc/sudoers.d/*)
  for f in "${files[@]}"; do
    [[ -f $f ]] || continue
    for user in $(grep -E '^[[:space:]]*[a-z_][a-z0-9_.-]*[[:space:]]+[^=]+=' "$f" |
                  grep -vE '^[[:space:]]*(Defaults|[A-Z][a-z]*_Alias)' | awk '{ print $1 }' | sort -u); do
      if [[ $user == root ]] || in_list "$user" "${AUTH_ADMINS[@]}"; then continue; fi
      issue "$f grants sudo to non-admin '$user'."
      comment_out_matching "$f" "^[[:space:]]*${user}[[:space:]]" && touched=1
    done
  done
  # NOPASSWD and !authenticate
  for f in "${files[@]}"; do
    grep -qsE '^[^#]*(NOPASSWD|!authenticate)' "$f" || continue
    issue "$f lets sudo run without a password:"
    grep -E '^[^#]*(NOPASSWD|!authenticate)' "$f" | indent
    if confirm "Require the password again (drop NOPASSWD, disable '!authenticate' lines)?"; then
      backup_file "$f"
      sed -i -E '/^[[:space:]]*#/! { /!authenticate/ s/^/# /; s/NOPASSWD:[[:space:]]*//g; }' "$f"
      changed "$f: sudo requires a password" && touched=1
    fi
  done
  if (( touched )) && ! visudo -c >/dev/null 2>&1; then
    err "sudoers no longer validates - restoring backups"
    for f in "${files[@]}"; do restore_file "$f"; done
  fi
}

set_passwords() {
  local pw pw2 u
  local -a targets=()
  for u in "${AUTH_ADMINS[@]}" "${AUTH_USERS[@]}"; do
    [[ $u != "$OPERATOR" ]] && id "$u" >/dev/null 2>&1 && targets+=("$u")
  done
  (( ${#targets[@]} )) || return
  info "Accounts that get a new password (yours is skipped): ${targets[*]}"
  confirm "Set one new strong password on all of them?" || return
  while true; do
    pw=$(ask_secret "New password (12+ chars with upper, lower, digit, symbol):")
    if (( ${#pw} < 12 )) || ! [[ $pw =~ [a-z] && $pw =~ [A-Z] && $pw =~ [0-9] && $pw =~ [^a-zA-Z0-9] ]]; then
      err "Too weak."
      continue
    fi
    pw2=$(ask_secret "Repeat:")
    [[ $pw == "$pw2" ]] && break
    err "Passwords do not match."
  done
  if for u in "${targets[@]}"; do printf '%s:%s\n' "$u" "$pw"; done | chpasswd; then
    changed "New password set for: ${targets[*]}"
    info "Write the new password down."
  else
    err "chpasswd failed"
  fi
}

apply_password_aging() {
  local u kv max=90 min=7 warn_age=14
  local -a users
  for kv in "${LOGIN_DEFS[@]}"; do   # same values as the login.defs settings at the top
    case ${kv%%=*} in
      PASS_MAX_DAYS) max=${kv#*=} ;;
      PASS_MIN_DAYS) min=${kv#*=} ;;
      PASS_WARN_AGE) warn_age=${kv#*=} ;;
    esac
  done
  mapfile -t users < <(human_users)
  (( ${#users[@]} )) || return
  info "login.defs only affects new accounts; chage applies the policy to existing ones."
  if confirm "Set max $max / min $min / warn $warn_age days password age on: ${users[*]}?"; then
    for u in "${users[@]}"; do chage -M "$max" -m "$min" -W "$warn_age" "$u"; done
    changed "Password aging set for ${users[*]}"
  fi
  for u in "${EXPIRE_USERS[@]}"; do chage -d 0 "$u" && changed "$u must change password at next login"; done
}

disable_guest_and_autologin() {
  local f
  if [[ -d /etc/lightdm ]] && confirm "LightDM: disable the guest account and automatic login?"; then
    set_ini /etc/lightdm/lightdm.conf 'Seat:*' allow-guest false
    set_ini /etc/lightdm/lightdm.conf 'Seat:*' greeter-allow-guest false
    [[ -n $(get_kv /etc/lightdm/lightdm.conf autologin-user) ]] && set_ini /etc/lightdm/lightdm.conf 'Seat:*' autologin-user ''
    for f in /etc/lightdm/lightdm.conf.d/*.conf /usr/share/lightdm/lightdm.conf.d/*.conf; do
      grep -qsE '^[[:space:]]*((greeter-)?allow-guest[[:space:]]*=[[:space:]]*true|autologin-user[[:space:]]*=[[:space:]]*[^[:space:]])' "$f" || continue
      backup_file "$f"
      sed -i -E 's/^([[:space:]]*(greeter-)?allow-guest[[:space:]]*=[[:space:]]*)true/\1false/; s/^([[:space:]]*autologin-user[[:space:]]*=)/#\1/' "$f"
    done
    changed "LightDM guest account and autologin disabled"
  fi
  for f in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf; do
    grep -qsiE '^[[:space:]]*(AutomaticLoginEnable|TimedLoginEnable)[[:space:]]*=[[:space:]]*true' "$f" || continue
    issue "$f enables automatic login."
    if confirm "Disable GDM automatic login?"; then
      set_ini "$f" daemon AutomaticLoginEnable false
      set_ini "$f" daemon TimedLoginEnable false
      changed "$f: automatic login disabled"
    fi
  done
  if id guest >/dev/null 2>&1 && ! is_authorized guest; then
    issue "A 'guest' account exists."
    confirm "Lock it?" && usermod -L -e 1 -s /usr/sbin/nologin guest && changed "Locked guest account"
  fi
}

lock_root() {
  [[ $(awk -F: '$1 == "root" { print $2 }' /etc/shadow) == [\!*]* ]] && return
  if [[ -z $OPERATOR ]] || ! is_admin_member "$OPERATOR"; then
    info "Not locking root: your own sudo access is not confirmed."
    return
  fi
  confirm "Lock the root password (use sudo instead)?" && passwd -l root >/dev/null && changed "Locked root password"
}

check_home_permissions() {
  local d
  local -a open=()
  for d in /home/*/; do
    d=${d%/}
    [[ -d $d ]] || continue
    (( 8#$(stat -c %a "$d") & 8#007 )) && open+=("$d")
  done
  (( ${#open[@]} )) || return
  issue "Home directories other users can read: ${open[*]}"
  if confirm "chmod 750 them?"; then
    for d in "${open[@]}"; do set_perms "$d" 750; done
    changed "chmod 750 ${open[*]}"
  fi
}

module_users() {
  EXPIRE_USERS=()
  check_account_basics
  if load_authorized_users; then
    remove_unauthorized_users
    create_missing_users
    fix_groups
    fix_sudoers
    set_passwords
  else
    warn "Skipped authorized-user checks (no user list)."
  fi
  configure_groups
  apply_password_aging
  disable_guest_and_autologin
  lock_root
  check_home_permissions
}

# ===== passwords =====

# faillock through pam-auth-update so the jumps in common-auth stay right (no pam_tally2 on 11+)
configure_faillock() {
  [[ -n $(find /lib /usr/lib -name pam_faillock.so -print -quit 2>/dev/null) ]] || return
  if ! grep -qE '^[^#]*pam_faillock\.so' /etc/pam.d/common-auth; then
    issue "No account lockout policy (pam_faillock)."
    confirm "Lock accounts for 15 minutes after 5 failed logins?" || return
    write_file /usr/share/pam-configs/faillock <<'EOF'
Name: Lock out accounts after repeated failed logins (pam_faillock)
Default: no
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
	sufficient	pam_faillock.so authsucc
EOF
    write_file /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Check the failed-login counter before authenticating (pam_faillock)
Default: no
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
EOF
    backup_file /etc/pam.d/common-auth
    backup_file /etc/pam.d/common-account
    if pam-auth-update --package --enable faillock faillock_notify; then
      changed "Enabled pam_faillock lockout"
    else
      err "pam-auth-update refused (common-auth has manual edits). Add pam_faillock by hand."
      return
    fi
  fi
  harden_kv /etc/security/faillock.conf " = " "" "${FAILLOCK[@]}"
}

# set_pam_unix_option FILE OPTION VALUE: add or replace OPTION=VALUE on the password pam_unix line
set_pam_unix_option() {
  local tmp
  tmp=$(mktemp)
  awk -v opt="$2" -v val="$3" '
    /^[ \t]*password.*pam_unix\.so/ {
      if ($0 ~ ("[ \t]" opt "=")) sub(opt "=[^ \t]*", opt "=" val); else $0 = $0 " " opt "=" val
    }
    { print }' "$1" >"$tmp"
  install_file "$1" "$tmp"
}

module_passwords() {
  local f line
  harden_kv /etc/login.defs " " "" "${LOGIN_DEFS[@]}"
  [[ $(get_kv /etc/login.defs ENCRYPT_METHOD) =~ ^(SHA512|YESCRYPT)$ ]] || harden_kv /etc/login.defs " " "" ENCRYPT_METHOD=SHA512

  if ensure_pkg libpam-pwquality "password complexity checks"; then
    harden_kv /etc/security/pwquality.conf " = " "" "${PWQUALITY[@]}"
    if ! grep -qE '^[^#]*pam_pwquality\.so' /etc/pam.d/common-password; then
      issue "pam_pwquality is not enabled in common-password."
      confirm "Enable it?" && pam-auth-update --package --enable pwquality && changed "Enabled pam_pwquality"
    fi
  fi

  configure_faillock   # before the manual edits below: pam-auth-update refuses edited files

  f=/etc/pam.d/common-password
  if ! grep -E '^[^#]*pam_unix\.so' "$f" | grep -q 'remember=' || ! grep -E '^[^#]*pam_unix\.so' "$f" | grep -q 'minlen='; then
    issue "$f: pam_unix is missing password history (remember=) or minimum length (minlen=)."
    if confirm "Set remember=$PW_HISTORY minlen=$PW_MIN_LEN on it?"; then
      set_pam_unix_option "$f" remember "$PW_HISTORY"
      set_pam_unix_option "$f" minlen "$PW_MIN_LEN"
      [[ -e /etc/security/opasswd ]] || install -m 600 /dev/null /etc/security/opasswd
      changed "$f: remember=$PW_HISTORY minlen=$PW_MIN_LEN"
    fi
  fi
  if grep -qE '^[^#]*pam_unix\.so.*\b(md5|bigcrypt|des)\b' "$f" && confirm "$f uses a weak hash. Switch to sha512?"; then
    backup_file "$f"
    sed -i -E '/pam_unix\.so/ s/\b(md5|bigcrypt|des)\b/sha512/' "$f" && changed "$f: sha512"
  fi

  for f in /etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/common-account; do
    grep -qsE '^[^#]*pam_unix\.so.*\bnullok' "$f" || continue
    issue "$f allows empty passwords (nullok)."
    if confirm "Remove nullok?"; then
      backup_file "$f"
      sed -i -E '/^[^#]*pam_unix\.so/ s/[[:space:]]+nullok(_secure)?\b//g' "$f" && changed "$f: removed nullok"
    fi
  done

  # PAM backdoors
  while IFS= read -r line; do warn "Suspicious PAM rule - $line"; done < <(grep -sHE \
    '^[[:space:]]*(auth|account)[[:space:]]+(sufficient|\[success=done[^]]*\])[[:space:]]+pam_permit\.so|^[^#]*pam_exec\.so' /etc/pam.d/*)
  while IFS= read -r line; do warn "PAM file differs from its package (reinstall it): $line"; done < <(
    dpkg --verify libpam-modules libpam-modules-bin libpam-runtime 2>/dev/null | awk '$1 ~ /5/ && $2 != "c" { print $NF }')
  info "PAM changes apply to new logins: test 'sudo -k; sudo true' in another terminal before closing this one."
}

# ===== ssh =====

module_ssh() {
  local f valid_before=1 edited=0 effective key value home user
  if ! pkg_installed openssh-server; then
    ok "OpenSSH server is not installed."
    is_critical ssh openssh-server && warn "The README says SSH is critical but openssh-server is missing!"
    return
  fi
  is_critical ssh openssh-server || warn "OpenSSH server is installed but SSH is not critical (the services module can remove it)."

  sshd -t >/dev/null 2>&1 || { valid_before=0; warn "sshd config is already invalid: $(sshd -t 2>&1 | head -1)"; }
  # keywords are case-insensitive
  harden_kv /etc/ssh/sshd_config " " '^[ \t]*[Mm][Aa][Tt][Cc][Hh][ \t]' "${SSHD[@]}" && edited=1
  # sshd_config.d is read first and the first value wins, so drop-ins override
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [[ -f $f ]] && disable_conflicts "$f" "${SSHD[@]}" && edited=1
  done
  if (( edited )); then
    if sshd -t 2>/dev/null; then
      restart_if_active ssh
    elif (( valid_before )); then
      err "sshd -t rejects the new config - restoring backups: $(sshd -t 2>&1 | head -1)"
      restore_file /etc/ssh/sshd_config
      for f in /etc/ssh/sshd_config.d/*.conf; do restore_file "$f"; done
    else
      # don't restart with a broken config, sshd would die
      warn "sshd config is still invalid, so ssh was NOT restarted: $(sshd -t 2>&1 | head -1)"
    fi
  fi
  if effective=$(sshd -T 2>/dev/null); then
    for key in permitrootlogin permitemptypasswords; do
      value=$(awk -v k="$key" '$1 == k { print $2 }' <<<"$effective")
      [[ $value == no ]] || warn "sshd still runs with $key $value - check Match blocks."
    done
  fi
  for f in /etc/ssh/ssh_host_*_key; do
    [[ -f $f && $(stat -c %a "$f") != 600 ]] && confirm "$f is not mode 600. Fix?" && set_perms "$f" 600 && changed "chmod 600 $f"
  done
  grep -qiE '^[[:space:]]*(Allow|Deny)(Users|Groups)' /etc/ssh/sshd_config &&
    warn "sshd_config restricts logins: $(grep -iE '^[[:space:]]*(Allow|Deny)(Users|Groups)' /etc/ssh/sshd_config | tr '\n' ' ')- compare with the README."
  while IFS=: read -r user _ _ _ _ home _; do
    for f in "$home"/.ssh/authorized_keys "$home"/.ssh/authorized_keys2; do
      [[ -s $f ]] && warn "$user has SSH key(s) in $f ($(awk '!/^#/ && NF { printf "%s%s", sep, $NF; sep = ", " }' "$f")) - remove any you do not expect."
    done
  done </etc/passwd
}

# ===== services =====

critical_service_ports() {
  local name units pkgs ports
  while IFS='|' read -r name units pkgs ports; do
    # shellcheck disable=SC2086  # space separated package list
    [[ -n $ports ]] && is_critical "$name" $pkgs $units && echo "$ports"
  done < <(service_table)
}

# self-signed cert if CERT or KEY is missing
ensure_cert() {
  [[ -s $1 && -s $2 ]] && return 0
  if [[ $1 == /etc/ssl/certs/ssl-cert-snakeoil.pem ]] && have make-ssl-cert; then
    make-ssl-cert generate-default-snakeoil --force-overwrite >/dev/null 2>&1
  else
    mkdir -p "$(dirname "$1")" "$(dirname "$2")"
    openssl req -x509 -nodes -newkey rsa:2048 -days 365 -subj "/CN=$(hostname)" -keyout "$2" -out "$1" >/dev/null 2>&1
    chmod 600 "$2"
  fi
  [[ -s $1 && -s $2 ]] && record_created "$1" && record_created "$2"
}

# fix_dir_perms DIR WHAT: served/shared dirs shouldn't be world-writable
fix_dir_perms() {
  [[ -d $1 ]] || return
  local mode
  mode=$(stat -c %a "$1")
  (( 8#$mode & 8#022 )) || return
  issue "$2 $1 is mode $mode (writable by group/others)."
  confirm "chmod go-w $1?" && set_perms "$1" go-w && changed "chmod go-w $1"
}

harden_vsftpd() {
  local f=/etc/vsftpd.conf cert key dir ssl
  harden_kv "$f" "=" "" anonymous_enable=NO anon_upload_enable=NO anon_mkdir_write_enable=NO \
    anon_other_write_enable=NO no_anon_password=NO local_enable=YES xferlog_enable=YES \
    ftpd_banner="Authorized users only" && restart_if_active vsftpd
  ssl=$(get_kv "$f" ssl_enable)
  if [[ ! ${ssl^^} =~ ^(YES|TRUE|1)$ ]]; then   # vsftpd booleans are case-insensitive
    issue "vsftpd does not offer SSL/TLS (ssl_enable)."
    if confirm "Enable FTPS (logins and data over SSL), creating a certificate if needed?"; then
      cert=$(get_kv "$f" rsa_cert_file); cert=${cert:-/etc/ssl/certs/ssl-cert-snakeoil.pem}
      key=$(get_kv "$f" rsa_private_key_file); key=${key:-/etc/ssl/private/ssl-cert-snakeoil.key}
      if ensure_cert "$cert" "$key"; then
        ASSUME_YES=1 harden_kv "$f" "=" "" ssl_enable=YES rsa_cert_file="$cert" rsa_private_key_file="$key" \
          allow_anon_ssl=NO force_local_logins_ssl=YES force_local_data_ssl=YES ssl_sslv2=NO ssl_sslv3=NO ssl_tlsv1=NO
        restart_if_active vsftpd
      else
        err "Could not create a certificate; FTPS not enabled."
      fi
    fi
  fi
  for dir in "$(get_kv "$f" anon_root)" "$(get_kv "$f" local_root)" "$(getent passwd ftp | cut -d: -f6)" /srv/ftp /var/ftp; do
    [[ -n $dir ]] && fix_dir_perms "$dir" "FTP root"
  done
}

harden_pureftpd() {
  local d=/etc/pure-ftpd/conf setting
  [[ -d $d ]] || return
  for setting in NoAnonymous=yes ChrootEveryone=yes ProhibitDotFilesWrite=yes; do
    [[ $(cat "$d/${setting%%=*}" 2>/dev/null) == "${setting#*=}" ]] && continue
    issue "pure-ftpd: ${setting%%=*} is not ${setting#*=}"
    confirm "Set it?" && write_file "$d/${setting%%=*}" <<<"${setting#*=}" && changed "pure-ftpd: $setting"
  done
  if [[ $(cat "$d/TLS" 2>/dev/null) != [12] ]]; then
    issue "pure-ftpd does not offer TLS."
    if confirm "Enable TLS for pure-ftpd (creating a certificate if needed)?" &&
       ensure_cert /etc/ssl/private/pure-ftpd.pem /etc/ssl/private/pure-ftpd.pem; then
      write_file "$d/TLS" <<<"1" && changed "pure-ftpd: TLS enabled"
    fi
  fi
  restart_if_active pure-ftpd
}

harden_proftpd() {
  local f=/etc/proftpd/proftpd.conf
  [[ -f $f ]] || return
  harden_kv "$f" " " "" ServerIdent=off RootLogin=off UseFtpUsers=on DefaultRoot="~" && {
    if proftpd -t >/dev/null 2>&1; then restart_if_active proftpd; else err "proftpd -t failed - restoring"; restore_file "$f"; fi
  }
  grep -qE '^[[:space:]]*<Anonymous' "$f" && warn "$f has an <Anonymous> block (anonymous FTP) - remove it unless the README needs it."
  grep -qsE '^[[:space:]]*TLSEngine[[:space:]]+on' "$f" /etc/proftpd/tls.conf || warn "proftpd does not use TLS (enable TLSEngine in /etc/proftpd/tls.conf)."
}

harden_ftp() {
  pkg_installed vsftpd && harden_vsftpd
  pkg_installed pure-ftpd && harden_pureftpd
  { pkg_installed proftpd-core || pkg_installed proftpd-basic; } && harden_proftpd
}

# every php.ini a web server uses
harden_php() {
  local ini edited=0 current missing fn
  for ini in /etc/php/*/apache2/php.ini /etc/php/*/fpm/php.ini /etc/php/*/cgi/php.ini; do
    [[ -f $ini ]] || continue
    KV_COMMENT=';' harden_kv "$ini" " = " "" "${PHP_INI[@]}" && edited=1
    current=$(get_kv "$ini" disable_functions)
    current=${current//[[:space:]]/}
    missing=""
    for fn in ${PHP_DISABLE_FUNCTIONS//,/ }; do [[ ",$current," == *",$fn,"* ]] || missing+=${missing:+,}$fn; done
    if [[ -n $missing ]]; then
      issue "$ini does not disable dangerous functions ($missing; disable_functions = ${current:-empty})."
      if confirm_risky "Disable $missing? (a web app that runs commands would break)"; then
        # append, debian already disables pcntl_*
        KV_COMMENT=';' ASSUME_YES=1 harden_kv "$ini" " = " "" disable_functions="${current:+$current,}$missing" && edited=1
      fi
    fi
  done
  (( edited )) || return
  restart_if_active apache2
  for ini in /lib/systemd/system/php*-fpm.service; do [[ -f $ini ]] && restart_if_active "$(basename "$ini" .service)"; done
}

harden_apache2() {
  local f tmp edited=0 m
  local -a risky=()
  [[ -f /etc/apache2/conf-available/security.conf ]] || return
  harden_kv /etc/apache2/conf-available/security.conf " " "" ServerTokens=Prod ServerSignature=Off TraceEnable=Off FileETag=None && edited=1
  # no directory listing
  for f in /etc/apache2/apache2.conf /etc/apache2/sites-enabled/*; do
    grep -qsE '^[[:space:]]*Options([[:space:]]+[^#]*)?[[:space:]]\+?Indexes' "$f" || continue
    issue "$f allows directory listing (Options Indexes)."
    confirm "Disable it?" || continue
    tmp=$(mktemp)
    awk '/^[ \t]*Options[ \t]/ {
           match($0, /^[ \t]*/); lead = substr($0, 1, RLENGTH); out = ""
           n = split($0, w, /[ \t]+/)
           for (i = 1; i <= n; i++) if (w[i] != "" && w[i] != "Options" && w[i] != "Indexes" && w[i] != "+Indexes") out = out " " w[i]
           print lead "Options" (out == "" ? " None" : out); next
         }
         { print }' "$f" >"$tmp"
    install_file "$f" "$tmp" && changed "$f: directory listing disabled" && edited=1
  done
  # risky modules
  for m in "${APACHE_RISKY_MODS[@]}"; do [[ -e /etc/apache2/mods-enabled/$m.load ]] && risky+=("$m"); done
  if (( ${#risky[@]} )); then
    issue "Risky Apache modules enabled: ${risky[*]}"
    if confirm "Disable ${risky[*]}? (say no if the website needs one)"; then
      for m in "${risky[@]}"; do backup_file "/etc/apache2/mods-enabled/$m.load"; done
      a2dismod -q -f "${risky[@]}" >/dev/null 2>&1 && changed "Disabled Apache modules: ${risky[*]}" && edited=1
    fi
  fi
  fix_dir_perms /var/www/html "Web root"
  if (( edited )); then
    a2enconf -q security >/dev/null 2>&1
    if apache2ctl configtest >/dev/null 2>&1; then
      restart_if_active apache2
    else
      err "apache2ctl configtest failed - restoring backups"
      for f in /etc/apache2/conf-available/security.conf /etc/apache2/apache2.conf /etc/apache2/sites-enabled/*; do restore_file "$f"; done
      for m in "${risky[@]}"; do a2enmod -q "$m" >/dev/null 2>&1; done
    fi
  fi
  harden_php
}

harden_nginx() {
  local f=/etc/nginx/nginx.conf
  [[ -f $f ]] || return
  if ! grep -qE '^[[:space:]]*server_tokens[[:space:]]+off' "$f" && grep -qE '^[[:space:]]*#?[[:space:]]*server_tokens' "$f" &&
     confirm "nginx: set server_tokens off?"; then
    backup_file "$f"
    sed -i -E 's/^([[:space:]]*)#?[[:space:]]*server_tokens.*/\1server_tokens off;/' "$f"
    if nginx -t >/dev/null 2>&1; then
      changed "nginx: server_tokens off"
      restart_if_active nginx
    else
      restore_file "$f"
      err "nginx -t failed - restored"
    fi
  fi
  while IFS= read -r f; do warn "nginx directory listing (autoindex on) in $f"; done < <(grep -rlsE '^[^#]*autoindex[[:space:]]+on' /etc/nginx)
  harden_php
}

harden_samba() {
  local f=/etc/samba/smb.conf tmp share
  [[ -f $f ]] || return
  if confirm "Samba: disable SMB1, require signing, refuse anonymous/guest access in [global]?"; then
    tmp=$(mktemp)
    # smb.conf keys have spaces, so no harden_kv
    awk 'BEGIN { set["server min protocol"] = "SMB2"; set["restrict anonymous"] = "2"; set["map to guest"] = "Never"
                 set["usershare allow guests"] = "no"; set["server signing"] = "mandatory"; set["smb encrypt"] = "desired" }
      function key(s) { s = tolower(s); sub(/^[ \t#;]+/, "", s); sub(/[ \t]*=.*/, "", s); gsub(/[ \t]+/, " ", s); return s }
      function flush(   k) { for (k in set) if (!(k in done)) print "   " k " = " set[k]; flushed = 1 }
      /^[ \t]*\[/ { if (g && !flushed) flush(); g = tolower($0) ~ /^[ \t]*\[global\]/; print; next }
      g && /=/ && (key($0) in set) { k = key($0); if (!(k in done)) { print "   " k " = " set[k]; done[k] = 1 } next }
      { print }
      END { if (!flushed) flush() }' "$f" >"$tmp"
    if install_file "$f" "$tmp"; then
      if have testparm && ! testparm -s "$f" >/dev/null 2>&1; then
        err "testparm rejects smb.conf - restoring"
        restore_file "$f"
      else
        changed "smb.conf: SMB1 off, signing required, no guest/anonymous access"
        restart_if_active smbd
      fi
    fi
  fi
  # shares: guest access, world-writable dirs
  while IFS=$'\t' read -r share what; do warn "Samba share [$share]: $what - check against the README"; done < <(awk '
    /^[ \t]*\[/ { s = $0; gsub(/[][ \t]/, "", s); next }
    s != "global" && tolower($0) ~ /^[ \t]*(guest ok|public)[ \t]*=[ \t]*yes/ { print s "\topen to guests" }
    s != "global" && tolower($0) ~ /^[ \t]*(writable|writeable|write ok)[ \t]*=[ \t]*yes|^[ \t]*read only[ \t]*=[ \t]*no/ { print s "\twritable" }
    s != "global" && tolower($0) ~ /^[ \t]*path[ \t]*=/ { sub(/^[^=]*=[ \t]*/, ""); print s "\tpath " $0 }' "$f" |
    while IFS=$'\t' read -r share what; do
      if [[ $what == path* ]]; then
        # sticky bit is fine (/var/tmp for [printers])
        [[ -d ${what#path } ]] && (( (8#$(stat -c %a "${what#path }") & 8#1002) == 8#002 )) && printf '%s\t%s\n' "$share" "folder ${what#path } is world-writable"
      else
        printf '%s\t%s\n' "$share" "$what"
      fi
    done)
}

# mysql_q SQL: run a query as the database root user through the local socket
mysql_q() { mysql -N -B -u root -e "$1" 2>/dev/null; }

harden_mysql() {
  local cnf opts u edited=0
  for cnf in /etc/mysql/mariadb.conf.d/50-server.cnf /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/my.cnf; do [[ -f $cnf ]] && break; done
  [[ -f $cnf ]] || return
  # effective options as --key=value
  opts=$(my_print_defaults --mysqld 2>/dev/null || my_print_defaults mysqld 2>/dev/null)
  opts=${opts//-/_}
  if [[ $opts != *"__local_infile=0"* ]]; then
    issue "MySQL allows LOAD DATA LOCAL (local_infile)."
    confirm "Set local-infile = 0 in $cnf?" && set_ini "$cnf" mysqld local-infile 0 && changed "$cnf: local-infile = 0" && edited=1
  fi
  if [[ $opts != *"__bind_address=127.0.0.1"* && $opts != *"__bind_address=localhost"* ]]; then
    issue "MySQL listens on all network interfaces (bind-address)."
    confirm "Listen on localhost only? (say no if other machines use this database)" &&
      set_ini "$cnf" mysqld bind-address 127.0.0.1 && changed "$cnf: bind-address = 127.0.0.1" && edited=1
  fi
  if ! mysql_q "SELECT 1" >/dev/null; then
    warn "Cannot log in to MySQL as root without a password, so accounts were not checked. Check by hand:"
    info "      anonymous users, root allowed from other hosts, accounts without a password, the 'test' database."
  else
    while IFS= read -r u; do
      issue "MySQL account $u (anonymous, or root from another host)."
      confirm "Drop account $u?" && mysql_q "DROP USER $u" && changed "MySQL: dropped $u"
    done < <(mysql_q "SELECT CONCAT(QUOTE(User),'@',QUOTE(Host)) FROM mysql.user WHERE User='' OR (User='root' AND Host NOT IN ('localhost','127.0.0.1','::1'))")
    while IFS= read -r u; do warn "MySQL account without a password: $u"; done < <(mysql_q \
      "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE plugin IN ('','mysql_native_password') AND (authentication_string='' OR authentication_string IS NULL) AND User NOT IN ('mariadb.sys','mysql.sys','mysql.session','mysql.infoschema')")
    while IFS= read -r u; do warn "MySQL account with full admin rights (SUPER): $u - check it is allowed"; done < <(mysql_q \
      "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE Super_priv='Y' AND User NOT IN ('root','mysql','mariadb.sys','debian-sys-maint','mysql.session')")
    if [[ -n $(mysql_q "SHOW DATABASES LIKE 'test'") ]]; then
      issue "MySQL has the default 'test' database."
      confirm_risky "Drop database 'test'?" && mysql_q "DROP DATABASE test" && changed "MySQL: dropped database test"
    fi
    mysql_q "FLUSH PRIVILEGES" >/dev/null
  fi
  # restart only if the config changed
  (( edited )) || return 0
  for u in mariadb mysql; do
    unit_active "$u" || continue
    if systemctl restart "$u"; then
      ok "Restarted $u"
    else
      err "$u failed to restart - restoring $cnf"
      restore_file "$cnf"
      systemctl restart "$u"
    fi
    break
  done
}

harden_postgresql() {
  local conf hba edited
  for conf in /etc/postgresql/*/main/postgresql.conf; do
    [[ -f $conf ]] || continue
    hba=${conf%/*}/pg_hba.conf
    edited=0
    harden_kv "$conf" " = " "" password_encryption=scram-sha-256 log_connections=on log_disconnections=on ssl=on && edited=1
    [[ $(get_kv "$conf" listen_addresses) == *"*"* ]] && warn "$conf: listen_addresses = '*' (every interface) - fine only if other machines need it."
    if grep -qE '^[[:space:]]*(local|host)[^#]*[[:space:]](trust|password)[[:space:]]*$' "$hba"; then
      issue "$hba lets clients in without a password (trust) or sends passwords in clear text."
      grep -E '^[[:space:]]*(local|host)[^#]*[[:space:]](trust|password)[[:space:]]*$' "$hba" | indent
      if confirm_risky "Use peer for local and scram-sha-256 for network logins instead?"; then
        backup_file "$hba"
        sed -i -E '/^[[:space:]]*local/ s/[[:space:]](trust|password)[[:space:]]*$/ peer/; /^[[:space:]]*host/ s/[[:space:]](trust|password)[[:space:]]*$/ scram-sha-256/' "$hba"
        changed "$hba: no trust/password logins" && edited=1
      fi
    fi
    (( edited )) && restart_if_active postgresql
  done
}

harden_mail() {
  local v f
  if have postconf; then
    # shellcheck disable=SC2016  # $myhostname is Postfix syntax
    for v in disable_vrfy_command=yes smtpd_helo_required=yes 'smtpd_banner=$myhostname ESMTP'; do
      [[ $(postconf -h "${v%%=*}" 2>/dev/null) == "${v#*=}" ]] && continue
      issue "Postfix: ${v%%=*} = $(postconf -h "${v%%=*}" 2>/dev/null) (want ${v#*=})"
      if confirm "Set it?"; then
        backup_file /etc/postfix/main.cf
        postconf -e "$v" && changed "Postfix: $v"
      fi
    done
    [[ $(postconf -h mynetworks) == *0.0.0.0/0* ]] && warn "Postfix mynetworks includes 0.0.0.0/0: it relays mail for anyone (open relay)."
    [[ $(postconf -h smtpd_relay_restrictions) =~ (reject|defer)_unauth_destination ]] ||
      warn "Postfix smtpd_relay_restrictions does not refuse relaying (possible open relay)."
    postfix check >/dev/null 2>&1 && restart_if_active postfix
  fi
  if have doveconf; then
    if [[ $(doveconf -h dovecot_config_version 2>/dev/null) == 2.4* ]]; then
      harden_kv /etc/dovecot/conf.d/10-auth.conf " = " "" auth_allow_cleartext=no
    else
      harden_kv /etc/dovecot/conf.d/10-auth.conf " = " "" disable_plaintext_auth=yes
    fi
    harden_kv /etc/dovecot/conf.d/10-ssl.conf " = " "" ssl=required
    if doveconf -n >/dev/null 2>&1; then restart_if_active dovecot; else
      err "doveconf rejects the config - restoring"
      for f in /etc/dovecot/conf.d/10-auth.conf /etc/dovecot/conf.d/10-ssl.conf; do restore_file "$f"; done
    fi
  fi
}

harden_dns() {
  local f=/etc/bind/named.conf.options add="" tmp
  [[ -f $f ]] || return
  grep -qE '^[[:space:]]*version[[:space:]]' "$f" || add+=$'\tversion "not disclosed";\n'
  grep -qE '^[[:space:]]*allow-transfer' "$f" || add+=$'\tallow-transfer { none; };\n'
  grep -qE 'allow-transfer[[:space:]]*\{[[:space:]]*any' "$f" && warn "$f allows zone transfers to anyone (allow-transfer { any; })."
  grep -qE '^[[:space:]]*recursion[[:space:]]+yes' "$f" && ! grep -qE 'allow-recursion' "$f" &&
    warn "$f: recursion is on with no allow-recursion limit (open resolver)."
  [[ -n $add ]] || return
  issue "BIND: version is disclosed and/or zone transfers are not restricted."
  confirm "Add 'version \"not disclosed\"' / 'allow-transfer { none; }' to the options block?" || return
  tmp=$(mktemp)
  ADD=$add awk '{ print } !done && /^[ \t]*options[ \t]*\{/ { printf "%s", ENVIRON["ADD"]; done = 1 }' "$f" >"$tmp"
  install_file "$f" "$tmp"
  if named-checkconf >/dev/null 2>&1; then
    changed "BIND: version hidden, zone transfers restricted"
    restart_if_active named
  else
    err "named-checkconf failed - restoring"
    restore_file "$f"
  fi
}

module_services() {
  local name units pkgs ports p u
  local -a installed running
  while IFS='|' read -r name units pkgs ports; do
    installed=() running=()
    for p in $pkgs; do pkg_installed "$p" && installed+=("$p"); done
    (( ${#installed[@]} )) || continue
    for u in $units; do
      if unit_active "$u" || unit_enabled "$u"; then running+=("$u"); fi
    done
    # shellcheck disable=SC2086  # the README may name the service, a package or a unit
    if is_critical "$name" $pkgs $units; then
      ok "$name is critical - keeping it."
      if declare -F "harden_$name" >/dev/null; then "harden_$name"; fi
      continue
    fi
    if (( ${#running[@]} )); then
      issue "$name is running or enabled (${running[*]}) but is not critical."
      confirm "Stop and disable ${running[*]}?" && systemctl disable --now "${running[@]}" </dev/null >/dev/null 2>&1 &&
        changed "Stopped and disabled ${running[*]}"
    elif in_list "$name" "${SOFT_SERVICES[@]}"; then
      continue
    else
      issue "$name is installed (${installed[*]}) but not critical."
    fi
    confirm_risky "Remove ${installed[*]} completely?" && apt_purge_checked "${installed[@]}"
  done < <(service_table)
  if have ss; then
    info "Listening ports (each should belong to a critical service):"
    ss -tulpnH 2>/dev/null | awk '{ printf "%-5s %-28s %s\n", $1, $5, $7 }' | indent
  fi
}

# ===== firewall =====

module_firewall() {
  local port ssh_port
  local -a ports=()
  ensure_pkg ufw "firewall" || return
  if unit_active firewalld; then
    issue "firewalld is running and conflicts with UFW."
    confirm "Disable firewalld?" && systemctl disable --now firewalld && changed "Disabled firewalld"
  fi
  read -r -a ports <<<"$(critical_service_ports | tr '\n' ' ')"
  ssh_port=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }')
  [[ -n $ssh_port && $ssh_port != 22 ]] && ports=("${ports[@]/#22\/tcp/$ssh_port/tcp}")

  ufw status verbose 2>&1 | indent
  ufw status 2>/dev/null | grep -q 'Status: active' || issue "UFW is not active."
  confirm "Set UFW to deny incoming, allow outgoing${ports[*]:+, allow ${ports[*]}}, logging on, and enable it?" || return
  [[ -f /etc/default/ufw && $(get_kv /etc/default/ufw IPV6) != *yes* ]] && sed -i -E 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw default deny routed >/dev/null 2>&1
  for port in "${ports[@]}"; do ufw allow "$port" >/dev/null; done
  ufw logging on >/dev/null
  if ufw --force enable >/dev/null; then
    changed "UFW enabled: deny incoming${ports[*]:+, allow ${ports[*]}}"
  else
    err "ufw enable failed"
  fi
  (( HAS_SYSTEMD )) && systemctl enable ufw >/dev/null 2>&1
  info "Allow rules (delete any no critical service needs with 'ufw delete <n>'):"
  ufw status numbered 2>/dev/null | grep ALLOW | indent
}

# ===== software =====
# every image has different junk, so list everything instead of using a blacklist

# date manual|auto priority section package version summary, newest first (dates from the dpkg logs)
build_inventory() {
  awk -F'\t' -v OFS='\t' '
    FILENAME == ARGV[1] { manual[$1]; next }
    FILENAME == ARGV[2] { if ($3 == "install") { split($4, a, ":"); t = $1 " " $2; if (!(a[1] in date) || t < date[a[1]]) date[a[1]] = t } next }
    $1 == "installed" { print ($2 in date ? date[$2] : "unknown"), ($2 in manual ? "manual" : "auto"), $3, $4, $2, $5, $6 }
  ' <(apt-mark showmanual 2>/dev/null) <(zcat -f /var/log/dpkg.log* 2>/dev/null | tr ' ' '\t') \
    <(dpkg-query -W -f='${db:Status-Status}\t${Package}\t${Priority}\t${Section}\t${Version}\t${binary:Summary}\n') |
    sort -r >"$1"
}

module_software() {
  local inv=$STATE_DIR/software-$RUN_ID.tsv reply p f
  local -a pkgs valid
  spin "Building the software inventory" build_inventory "$inv"
  info "$(wc -l <"$inv") packages installed. Full list: $inv"
  info "Installed ON PURPOSE (apt 'manual'), newest first; core OS packages hidden."
  info "Lines marked ! have a description worth a second look (scanner, sniffer, cracker, game...):"
  awk -F'\t' -v review="$SOFTWARE_REVIEW_RE" '$2 == "manual" && $3 != "required" && $3 != "important" {
    printf "%s %-16s %-32s %s\n", (tolower($7) ~ review ? "!" : " "), substr($1, 1, 16), $5, substr($7, 1, 70) }' "$inv" | indent
  p=$(awk -F'\t' '$4 ~ /games/ { printf "%s ", $5 }' "$inv")
  [[ -n $p ]] && warn "Games: $p"
  p=$(apt list --installed 2>/dev/null | awk -F/ '/,local\]/ { printf "%s ", $1 }')
  [[ -n $p ]] && warn "Not from any repository (installed from a .deb file?): $p"
  if have snap; then p=$(snap list 2>/dev/null | awk 'NR > 1 { printf "%s ", $1 }'); [[ -n $p ]] && info "Snaps: $p"; fi
  if have flatpak; then p=$(flatpak list --app --columns=application 2>/dev/null | tr '\n' ' '); [[ -n $p ]] && info "Flatpaks: $p"; fi
  while IFS= read -r f; do
    [[ -e $f && $f != "$SCRIPT_DIR"* ]] && warn "Installed outside apt: $f"
  done < <(printf '%s\n' /opt/* /usr/local/bin/* /usr/local/sbin/* /usr/local/games/* | not_packaged)
  # executables, AppImages and installers in home dirs
  while IFS= read -r f; do warn "Program in a home directory: $f"; done < <(user_files | awk -F'\t' '$3 ~ /^\/(home|root)\// &&
      (substr($1, length($1) - 2, 1) % 2 == 1 || tolower($3) ~ /\.(appimage|deb|run|jar|sh|py|elf|exe)$/) { print $3 }' | head -100)

  (( AUDIT_ONLY )) && return
  info "Type package names to remove, '/word' to search names and descriptions,"
  info "'less' to page through everything, or Enter when done."
  while reply=$(ask "remove>") && [[ -n $reply ]]; do
    case $reply in
      less) less -S "$inv" </dev/tty >/dev/tty ;;
      /*) awk -F'\t' -v q="${reply#/}" 'index(tolower($5 " " $7), tolower(q)) {
            printf "%-16s %-6s %-32s %s\n", substr($1, 1, 16), $2, $5, substr($7, 1, 60) }' "$inv" | indent ;;
      *)
        read -r -a pkgs <<<"$reply"
        valid=()
        for p in "${pkgs[@]}"; do
          if pkg_installed "$p"; then valid+=("$p"); else err "$p is not installed"; fi
        done
        (( ${#valid[@]} )) && confirm_risky "Remove ${valid[*]}?" && apt_purge_checked "${valid[@]}"
        ;;
    esac
  done
  p=$(apt-get -s autoremove 2>/dev/null | awk '/^Remv/ { printf "%s ", $2 }')
  if [[ -n $p ]]; then
    info "Unused dependencies: $p"
    if confirm "Remove them (apt-get autoremove --purge)?" &&
       apt_run autoremove --purge; then
      changed "Removed unused dependencies"
      PKG_CACHE_OK=0
    fi
  fi
}

# ===== files =====
# forensics questions often point at these files

# offer_delete LABEL FILE...: delete all, one by one, or none
offer_delete() {
  local label=$1 f
  shift
  (( $# && ! AUDIT_ONLY )) || return
  if confirm_risky "Delete ALL $# $label?"; then
    rm -f -- "$@"
    changed "Deleted $# $label: $*"
  elif ask_yn "Go through them one by one?"; then
    for f in "$@"; do confirm_risky "Delete $f?" && rm -f -- "$f" && changed "Deleted $f"; done
  fi
}

# show_and_offer LABEL FILE...
show_and_offer() {
  local label=$1
  shift
  (( $# )) || return
  issue "$# $label:"
  printf '%s\n' "$@" | indent
  offer_delete "$label" "$@"
}

# >100KB files in user folders that are audio/video, whatever the name
media_by_content() {
  have file || return 0
  user_files | awk -F'\t' '$2 > 102400 { print $3 }' | grep -viE "$MEDIA_RE" >"$WORK_DIR/big"
  [[ -s $WORK_DIR/big ]] || return 0
  file -N --mime-type -F $'\t' -f "$WORK_DIR/big" 2>/dev/null | awk -F'\t' '$2 ~ /^ ?(audio|video)\// { print $1 }'
}

module_files() {
  local f
  local -a media prog_media archives names secrets programs
  # all media on disk + renamed media in user folders; packaged files are listed by package
  fs_scan | awk -F'\t' '$2 == "f" { print $4 }' | grep -iE "$MEDIA_RE" | sort -u >"$WORK_DIR/all_media"
  { not_packaged <"$WORK_DIR/all_media"; media_by_content; } | sort -u >"$WORK_DIR/media"
  comm -23 "$WORK_DIR/all_media" "$WORK_DIR/media" >"$WORK_DIR/packaged_media"
  # /opt and /usr/local may be real programs, so one by one only
  mapfile -t media < <(grep -vE '^/(opt|usr/local)/' "$WORK_DIR/media")
  mapfile -t prog_media < <(grep -E '^/(opt|usr/local)/' "$WORK_DIR/media")
  user_files | cut -f3 | grep -vE '^/(opt|usr/local)/' >"$WORK_DIR/paths"
  mapfile -t archives < <(grep -iE "$ARCHIVE_RE" "$WORK_DIR/paths")
  mapfile -t names < <(grep -iE "$SUSPICIOUS_NAME_RE" "$WORK_DIR/paths" | grep -viE "$MEDIA_RE|$ARCHIVE_RE")
  mapfile -t programs < <(user_files | cut -f3 | grep -E '^/(opt|usr/local)/' | grep -iE "$ARCHIVE_RE|$SUSPICIOUS_NAME_RE")
  (( ${#media[@]} + ${#prog_media[@]} )) || ok "No media files outside installed packages."
  show_and_offer "media files" "${media[@]}"
  if [[ -s $WORK_DIR/packaged_media ]]; then
    info "$(wc -l <"$WORK_DIR/packaged_media") media file(s) came with installed packages (package: files)."
    info "If a package is a game or media app the README does not need, remove it in the software module:"
    grep -cFxf "$WORK_DIR/packaged_media" /var/lib/dpkg/info/*.list 2>/dev/null |
      sed -nE 's|^.*/([^/:]+)(:[^/]*)?\.list:([1-9][0-9]*)$|\1: \3|p' | indent
  fi
  if (( ${#prog_media[@]} )); then
    issue "${#prog_media[@]} media file(s) inside program folders that no package installed:"
    printf '%s\n' "${prog_media[@]}" | indent
    if (( ! AUDIT_ONLY )) && ask_yn "Decide on these one by one?"; then
      for f in "${prog_media[@]}"; do confirm_risky "Delete $f?" && rm -f -- "$f" && changed "Deleted $f"; done
    fi
  fi
  show_and_offer "archives / disk images" "${archives[@]}"
  show_and_offer "files with suspicious names" "${names[@]}"
  if (( ${#programs[@]} )); then
    warn "${#programs[@]} archive/suspicious file(s) inside program folders (not offered for deletion):"
    printf '%s\n' "${programs[@]:0:40}" | indent
    (( ${#programs[@]} > 40 )) && info "      ...and $(( ${#programs[@]} - 40 )) more"
  fi

  # passwords, SSNs, card numbers in text files (one by one)
  mapfile -t secrets < <(grep -rIlsiE --exclude-dir='.*' --exclude-dir=node_modules --exclude-dir=cyberpatriot-script \
    '(password|passwd|pwd)[[:space:]]*[:=]|\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b|\b[0-9]{4}([ -][0-9]{4}){3}\b' /home /root /srv /var/www | head -100)
  if (( ${#secrets[@]} )); then
    warn "Files that may hold passwords or personal data:"
    printf '%s\n' "${secrets[@]}" | indent
    if (( ! AUDIT_ONLY )) && ask_yn "Decide on these one by one?"; then
      for f in "${secrets[@]}"; do confirm_risky "Delete $f?" && rm -f -- "$f" && changed "Deleted $f"; done
    fi
  fi
  # shellcheck disable=SC2016  # literal PHP variables
  while IFS= read -r f; do warn "Possible web shell: $f"; done < <(grep -rlsE \
    '(eval|assert|system|shell_exec|passthru|popen|proc_open)[[:space:]]*\(.*\$_(GET|POST|REQUEST|COOKIE)|base64_decode[[:space:]]*\(' \
    --include='*.php*' --include='*.phtml' /var/www /srv)
}

# ===== malware =====

# unit_of_pid PID: the systemd service that started it, if no package owns it
unit_of_pid() {
  local unit path
  unit=$(grep -oE '[^/]+\.service' "/proc/$1/cgroup" 2>/dev/null | tail -1)
  [[ -n $unit ]] || return 1
  path=$(systemctl show -p FragmentPath --value "$unit" 2>/dev/null)
  [[ -n $path && -n $(not_packaged <<<"$path") ]] && echo "$unit"
}

# disable its service, kill it, delete the binary
stop_backdoor() {
  local pid=$1 name=$2 exe=$3 unit
  if unit=$(unit_of_pid "$pid") && confirm_risky "Stop and disable $unit (not from any package), which started it?"; then
    systemctl disable --now "$unit" >/dev/null 2>&1 && changed "Stopped and disabled $unit"
  fi
  if [[ -d /proc/$pid ]] && confirm_risky "Kill $name (pid $pid)?"; then
    kill -9 "$pid" && changed "Killed $name (pid $pid)"
  fi
  # not backed up, a copy would still be malware
  if [[ -f $exe && -n $(not_packaged <<<"$exe") ]] && confirm_risky "Delete its program $exe (no backup is kept)?"; then
    rm -f -- "$exe" && changed "Deleted $exe"
  fi
}

# listeners: unpackaged (renamed nc), deleted binary, or a shell/netcat
check_listeners() {
  local pid name addrs exe why row
  local -A unowned=()
  local -a rows=()
  if have ss; then
    mapfile -t rows < <(ss -tulpnH 2>/dev/null | awk '
      match($0, /users:\(\("[^"]+",pid=[0-9]+/) {
        split(substr($0, RSTART + 9, RLENGTH - 9), a, /",pid=/); p = a[2]; name[p] = a[1]
        sep = (p in addrs) ? ", " : ""; addrs[p] = addrs[p] sep $1 " " $5
      }
      END { for (p in name) print p "\t" name[p] "\t" addrs[p] }')
    while IFS= read -r exe; do unowned[$exe]=1; done < <(for row in "${rows[@]}"; do
      readlink "/proc/${row%%$'\t'*}/exe" 2>/dev/null; done | grep '^/' | sort -u | not_packaged)
    for row in "${rows[@]}"; do
      IFS=$'\t' read -r pid name addrs <<<"$row"
      exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
      if [[ $exe == *' (deleted)' ]]; then why="its program file was deleted"
      elif [[ -n $exe && -n ${unowned[$exe]:-} ]]; then why="$exe is not from any package"
      elif [[ $name =~ $SHELL_LISTENER_RE ]]; then why="$name should never be listening"
      else continue
      fi
      issue "Possible backdoor: $name (pid $pid) listening on $addrs - $why. Command: $(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)"
      stop_backdoor "$pid" "$name" "$exe"
    done
  fi
  # processes running from tmp/home or deleted binaries
  while IFS=$'\t' read -r pid exe; do
    pid=${pid#/proc/}
    pid=${pid%/exe}
    issue "Process $pid runs $exe: $(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null)"
    stop_backdoor "$pid" "${exe##*/}" "$exe"
  done < <(find /proc/[0-9]*/exe -maxdepth 0 -printf '%p\t%l\n' 2>/dev/null |
           awk -F'\t' '$2 ~ /^\/(tmp|var\/tmp|dev\/shm|home)\/|\(deleted\)$/')
}

# stop what FILE starts and delete it (backed up)
remove_startup_file() {
  local f=$1 name=${1##*/}
  case $f in
    /home/*/.config/systemd/user/*|/etc/systemd/user/*)
      find "$(dirname "$f")" -lname "*/$name" -delete 2>/dev/null ;;   # its "enabled" symlinks
    */systemd/system/*)
      (( HAS_SYSTEMD )) && systemctl disable --now "$name" >/dev/null 2>&1 ;;
    /etc/init.d/*)
      (( HAS_SYSTEMD )) && systemctl disable --now "$name" >/dev/null 2>&1
      update-rc.d -f "$name" remove >/dev/null 2>&1 ;;
  esac
  backup_file "$f"
  rm -f -- "$f"
  (( HAS_SYSTEMD )) && systemctl daemon-reload
  changed "Stopped and removed $f"
}

check_persistence() {
  local f name
  local -a startup=()
  info "Cron jobs:"
  for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /etc/anacrontab; do
    [[ -f $f ]] || continue
    grep -vE '^[[:space:]]*(#|$)|^[A-Z_]+=' "$f" | sed "s|^|$f: |" | indent
    if grep -vE '^[[:space:]]*#' "$f" | grep -qE "$BAD_CMD_RE"; then
      issue "Suspicious command in $f"
      comment_out_matching "$f" "$BAD_CMD_RE"
    fi
  done
  # personal crontabs
  for f in /var/spool/cron/crontabs/*; do
    [[ -f $f ]] || continue
    issue "User '${f##*/}' has a personal crontab (shown above)."
    if confirm_risky "Delete ${f##*/}'s crontab?"; then
      backup_file "$f"
      crontab -r -u "${f##*/}" 2>/dev/null || rm -f -- "$f"
      changed "Deleted ${f##*/}'s crontab"
    fi
  done
  have atq && [[ -n $(atq 2>/dev/null) ]] && warn "Pending 'at' jobs (remove with atrm): $(atq | tr '\n' ' ')"
  [[ -s /etc/ld.so.preload ]] && warn "/etc/ld.so.preload is set (rootkit technique): $(cat /etc/ld.so.preload)"
  [[ -f /etc/rc.local ]] && grep -qvE '^[[:space:]]*(#|exit 0|$)' /etc/rc.local &&
    warn "/etc/rc.local runs: $(grep -vE '^[[:space:]]*(#|exit 0|$)' /etc/rc.local | tr '\n' ';')"

  # unpackaged cron/init/systemd/autostart entries
  for f in /etc/cron.{hourly,daily,weekly,monthly}/* /etc/init.d/* /etc/systemd/system/*.{service,timer} \
           /etc/systemd/system/*/*.service /lib/systemd/system/*.service /usr/lib/systemd/system/*.service \
           /etc/systemd/user/*.service /home/*/.config/systemd/user/*.service /etc/xdg/autostart/*.desktop \
           /home/*/.config/autostart/*.desktop; do
    [[ -f $f && ! -L $f ]] && startup+=("$f")
  done
  while IFS= read -r f; do
    issue "Startup file not from any package: $f $(grep -hm1 -E '^Exec(Start)?=' "$f" 2>/dev/null)"
    confirm_risky "Stop it and delete $f?" && remove_startup_file "$f"
  done < <(printf '%s\n' "${startup[@]}" | not_packaged)

  # reverse shells and hijacked aliases in rc files and cron
  for f in /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/environment /root/.bashrc /root/.profile \
           /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_login /home/*/.bash_logout \
           /home/*/.zshrc /etc/cron.{hourly,daily,weekly,monthly}/*; do
    [[ -f $f ]] || continue
    if grep -vE '^[[:space:]]*#' "$f" | grep -qE "$BAD_CMD_RE"; then
      issue "Suspicious command in $f"
      comment_out_matching "$f" "$BAD_CMD_RE"
    fi
    # alias ls='ls --color=auto' is normal; alias sudo='/tmp/x' is not.
    while IFS= read -r name; do
      issue "$f: alias '$name' runs a different program"
      comment_out_matching "$f" "^[[:space:]]*alias[[:space:]]+$name="
    done < <(sed -nE "s/^[[:space:]]*alias[[:space:]]+(sudo|su|ls|cd|cat|passwd|ssh|apt|apt-get|systemctl|ps|netstat|ss)=['\"]?([^'\" ]*).*/\1 \2/p" "$f" |
             awk '$1 != $2 { print $1 }')
  done
}

check_binaries() {
  local f
  local -a bad modified
  # unpackaged SUID/SGID, plus tools that should never be SUID
  fs_scan | awk -F'\t' '$2 == "f" && length($1) == 4 && substr($1, 1, 1) ~ /[234567]/ { print $4 }' >"$WORK_DIR/suid"
  mapfile -t bad < <({
    not_packaged <"$WORK_DIR/suid"
    grep -E '/(bash|dash|sh|zsh|find|vim[^/]*|nano|less|more|python[0-9.]*|perl|awk|gawk|mawk|cp|mv|tar|zip|env|nmap|tee|xxd|base64|wget|curl|socat|nc[^/]*|chmod|chown)$' "$WORK_DIR/suid"
  } | sort -u)
  (( ${#bad[@]} )) || ok "No unexpected SUID/SGID files."
  for f in "${bad[@]}"; do
    issue "Unexpected SUID/SGID: $(ls -l "$f")"
    confirm "Remove the SUID/SGID bit from $f?" && set_perms "$f" u-s,g-s && changed "chmod u-s,g-s $f"
  done
  # modified package binaries
  mapfile -t modified < <(for f in "${VERIFY_PKGS[@]}"; do pkg_installed "$f" && echo "$f"; done |
    xargs -r dpkg --verify 2>/dev/null | awk '$1 ~ /5/ && $2 != "c" { print $NF }')
  (( ${#modified[@]} )) || ok "Core system binaries match their packages."
  for f in "${modified[@]}"; do
    warn "Modified since install (trojan?): $f - fix: apt-get install --reinstall $(dpkg -S "$f" 2>/dev/null | cut -d: -f1)"
  done
}

module_malware() {
  local hosts f
  check_listeners
  check_persistence
  check_binaries
  hosts=$(grep -vE '^[[:space:]]*(#|$)|^(127\.0\.[01]\.1|::1|fe00::0|ff0[0-2]::[0-9]+)[[:space:]]' /etc/hosts)
  [[ -n $hosts ]] && warn "/etc/hosts has custom entries (redirects?): $(tr '\n' ';' <<<"$hosts")"
  # one line per folder, so a deleted user's home is one finding
  while IFS= read -r f; do warn "Owned by a deleted user: $f"; done < <(fs_scan | awk -F'\t' '$3 ~ /^[0-9]+$/ { print $4 }' |
    sort | awk 'top == "" || index($0, top "/") != 1 { print; top = $0 }' | head -30)

  (( AUDIT_ONLY )) && return
  if ! pkg_installed clamav && confirm "Install ClamAV antivirus (a defensive countermeasure)?"; then
    apt_install clamav && changed "Installed ClamAV"
  fi
  if pkg_installed clamav && ask_yn "Scan /home /tmp /var/www /opt /srv with ClamAV now (5+ minutes, Ctrl-C skips)?"; then
    interruptible run_clamscan
  fi
  if ask_yn "Run rkhunter (rootkit scanner, 3-10 minutes, Ctrl-C skips)?"; then
    pkg_installed rkhunter || apt_install rkhunter
    pkg_installed rkhunter && interruptible run_rkhunter
  fi
}

run_clamscan() {
  local found
  if ! compgen -G '/var/lib/clamav/*.c[vl]d' >/dev/null; then
    info "Downloading virus definitions first (freshclam, a few minutes)..."
    (( HAS_SYSTEMD )) && systemctl stop clamav-freshclam 2>/dev/null   # it holds the update lock
    freshclam --quiet
    (( HAS_SYSTEMD )) && systemctl start clamav-freshclam 2>/dev/null
    compgen -G '/var/lib/clamav/*.c[vl]d' >/dev/null || { err "No virus definitions (no internet?) - skipping the scan."; return 1; }
  fi
  info "Scanning; only infected files are printed..."
  found=$(clamscan -r -i --no-summary /home /root /tmp /var/tmp /var/www /opt /srv 2>/dev/null)
  if [[ -n $found ]]; then warn "ClamAV found:"; indent <<<"$found"; else ok "ClamAV found nothing."; fi
}

run_rkhunter() {
  info "rkhunter prints nothing until it finishes; only warnings are shown."
  rkhunter --check --sk --rwo --nocolors 2>&1 | indent
  info "rkhunter often flags harmless Debian files. Full report: /var/log/rkhunter.log"
}

# ===== system =====

configure_sysctl() {
  local target=/etc/sysctl.conf pair path f edited=0
  local -a pairs=() bad=()
  # Debian 12 still reads /etc/sysctl.conf; Debian 13 dropped it.
  [[ -f $target ]] || target=/etc/sysctl.d/99-hardening.conf
  for pair in "${SYSCTL[@]}"; do
    path=${pair%%=*}
    [[ -r /proc/sys/${path//.//} ]] && pairs+=("$pair")   # skip keys this kernel lacks
  done
  harden_kv "$target" " = " "" "${pairs[@]}" && edited=1
  for f in /etc/sysctl.d/*.conf; do
    [[ -f $f && $(readlink -f "$f") != "$(readlink -f "$target")" ]] && disable_conflicts "$f" "${pairs[@]}" && edited=1
  done
  (( edited )) && sysctl --system >/dev/null 2>&1
  for pair in "${pairs[@]}"; do
    path=${pair%%=*}
    path=/proc/sys/${path//.//}
    [[ $(<"$path") == "${pair#*=}" ]] || bad+=("${pair%%=*}=$(<"$path")")
  done
  if (( ${#bad[@]} )); then warn "Running kernel settings not hardened: ${bad[*]}"; else ok "Kernel settings hardened."; fi
}

fix_permissions() {
  local entry path mode owner cur f
  for entry in "${FILE_PERMS[@]}"; do
    read -r path mode owner <<<"$entry"
    [[ -e $path ]] || continue
    getent group "${owner#*:}" >/dev/null || owner=${owner%:*}:root
    cur=$(stat -c '%a %U:%G' "$path")
    (( (8#${cur% *} & ~8#$mode) == 0 )) && [[ ${cur#* } == "$owner" ]] && continue
    issue "$path is $cur (want $mode $owner)"
    confirm "Fix $path?" && set_perms "$path" "$mode" "$owner" && changed "$path -> $mode $owner"
  done
  for f in /etc/sudoers.d/*; do
    [[ -f $f && $(stat -c %a "$f") != 440 ]] && confirm "$f is not mode 440. Fix?" && set_perms "$f" 440 && changed "chmod 440 $f"
  done
  # world-writable files, and dirs without the sticky bit
  while IFS= read -r f; do
    issue "World-writable: $f"
    confirm "Remove world-write from $f?" && set_perms "$f" o-w && changed "chmod o-w $f"
  done < <(fs_scan | awk -F'\t' '{ other = substr($1, length($1), 1); sticky = length($1) == 4 && substr($1, 1, 1) ~ /[1357]/ }
    other ~ /[2367]/ && ($2 == "f" || ($2 == "d" && !sticky)) { print $4 }')
}

configure_screen_lock() {
  have dconf || return
  [[ -f /etc/dconf/db/local.d/00-screensaver ]] && return
  confirm "Lock the screen after 5 idle minutes for all users (GNOME/Cinnamon/MATE)?" || return
  if ! grep -qs 'system-db:local' /etc/dconf/profile/user; then
    backup_file /etc/dconf/profile/user
    mkdir -p /etc/dconf/profile
    [[ -s /etc/dconf/profile/user ]] || echo 'user-db:user' >/etc/dconf/profile/user
    echo 'system-db:local' >>/etc/dconf/profile/user
  fi
  write_file /etc/dconf/db/local.d/00-screensaver <<'EOF'
[org/gnome/desktop/session]
idle-delay=uint32 300

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/cinnamon/desktop/session]
idle-delay=uint32 300

[org/cinnamon/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0

[org/mate/screensaver]
idle-activation-enabled=true
lock-enabled=true

[org/mate/session]
idle-delay=5
EOF
  dconf update && changed "Screen lock enforced via dconf"
}

configure_auditd() {
  ensure_pkg auditd "system auditing" || return
  if (( HAS_SYSTEMD )) && ! unit_active auditd && confirm "Start auditd?"; then
    systemctl enable --now auditd >/dev/null 2>&1 && changed "auditd enabled"
  fi
  [[ -f /etc/audit/rules.d/hardening.rules ]] && return
  confirm "Add audit rules for account files, sudoers, logins and time changes?" || return
  write_file /etc/audit/rules.d/hardening.rules 640 <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /etc/ssh/sshd_config -p wa -k sshd
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
EOF
  have augenrules && augenrules --load >/dev/null 2>&1
  changed "Audit rules installed"
}

module_system() {
  local exports
  configure_sysctl
  fix_permissions
  if (( HAS_SYSTEMD )) && [[ $(systemctl is-enabled ctrl-alt-del.target 2>/dev/null) != masked ]] &&
     confirm "Disable reboot on Ctrl-Alt-Del?"; then
    systemctl mask ctrl-alt-del.target >/dev/null 2>&1 && changed "Masked ctrl-alt-del.target"
  fi
  if ! grep -qsE '^[[:space:]]*\*[[:space:]]+hard[[:space:]]+core[[:space:]]+0' /etc/security/limits.conf /etc/security/limits.d/*.conf &&
     confirm "Disable core dumps?"; then
    write_file /etc/security/limits.d/10-no-core-dumps.conf <<<'*  hard  core  0' && changed "Core dumps disabled"
  fi
  configure_screen_lock
  configure_auditd
  if ! have aa-status; then
    warn "AppArmor is not installed."
  elif ! aa-status --enabled 2>/dev/null; then
    issue "AppArmor is not enabled."
    confirm "Enable AppArmor?" && systemctl enable --now apparmor >/dev/null 2>&1 && changed "AppArmor enabled"
  fi
  exports=$(grep -vsE '^[[:space:]]*(#|$)' /etc/exports)
  [[ -n $exports ]] && warn "NFS exports (remove any the README does not need): $(tr '\n' ';' <<<"$exports")"
}

# ===== browsers =====
# enterprise policies apply to every user

CHROMIUM_POLICY='{ "DefaultPopupsSetting": 2, "SafeBrowsingProtectionLevel": 1, "DownloadRestrictions": 1,
  "AbusiveExperienceInterventionEnforce": true, "BlockExternalExtensions": true }'
FIREFOX_POLICY='{ "policies": {
  "PopupBlocking": { "Default": true },
  "DisableTelemetry": true,
  "EnableTrackingProtection": { "Value": true, "Cryptomining": true, "Fingerprinting": true },
  "HttpsOnlyMode": "enabled",
  "Preferences": {
    "dom.disable_open_during_load": { "Value": true, "Status": "default" },
    "browser.safebrowsing.malware.enabled": { "Value": true, "Status": "default" },
    "browser.safebrowsing.phishing.enabled": { "Value": true, "Status": "default" },
    "browser.safebrowsing.downloads.enabled": { "Value": true, "Status": "default" },
    "xpinstall.whitelist.required": { "Value": true, "Status": "default" } } } }'
# prefs that turn protections off
FIREFOX_BAD_PREFS='"(dom\.disable_open_during_load|browser\.safebrowsing\.[a-z.]*enabled|xpinstall\.whitelist\.required)", *false'

# merge_json FILE JSON: deep-merge JSON into FILE (created if missing)
merge_json() {
  local tmp
  (( AUDIT_ONLY )) && return 1
  tmp=$(mktemp)
  if [[ -f $1 ]]; then
    have python3 || { rm -f "$tmp"; warn "python3 is needed to merge into $1"; return 1; }
    NEW=$2 python3 -I -c '
import json, os, sys
def merge(a, b):
    for k, v in b.items():
        a[k] = merge(a[k], v) if isinstance(v, dict) and isinstance(a.get(k), dict) else v
    return a
try:
    cur = json.load(open(sys.argv[1]))
except ValueError:
    cur = {}
json.dump(merge(cur, json.loads(os.environ["NEW"])), sys.stdout, indent=2)' "$1" >"$tmp" || { rm -f "$tmp"; return 1; }
  else
    printf '%s\n' "$2" >"$tmp"
  fi
  install_file "$1" "$tmp"
}

module_browsers() {
  local dir f found=0
  if pkg_installed firefox-esr || pkg_installed firefox || [[ -d /usr/lib/firefox ]]; then
    found=1
    confirm "Firefox: enforce pop-up blocker, Safe Browsing, tracking protection, HTTPS-only?" &&
      merge_json /etc/firefox/policies/policies.json "$FIREFOX_POLICY" && changed "Firefox policy: /etc/firefox/policies/policies.json"
    for f in /home/*/.mozilla/firefox/*/{prefs,user}.js /root/.mozilla/firefox/*/{prefs,user}.js; do
      grep -qsE "$FIREFOX_BAD_PREFS" "$f" || continue
      issue "$f switches protections off: $(grep -oE "$FIREFOX_BAD_PREFS" "$f" | tr '\n' ' ')"
      if confirm "Remove those prefs (close Firefox first)?"; then
        backup_file "$f"
        sed -i -E "/$FIREFOX_BAD_PREFS/d" "$f" && changed "Cleaned $f"
      fi
    done
  fi
  for dir in /etc/chromium/policies/managed /etc/opt/chrome/policies/managed /etc/brave/policies/managed; do
    case $dir in
      /etc/chromium/*)   pkg_installed chromium || continue ;;
      /etc/opt/chrome/*) [[ -d /opt/google/chrome ]] || continue ;;
      /etc/brave/*)      [[ -d /opt/brave.com ]] || continue ;;
    esac
    found=1
    for f in "$dir"/*.json; do
      [[ $f != "$dir/cyberpatriot.json" ]] && grep -qsE '"(DefaultPopupsSetting|SafeBrowsing[A-Za-z]*)"' "$f" &&
        warn "$f also sets pop-up/Safe Browsing policy; conflicting values cancel each other."
    done
    confirm "Apply browser policy in $dir (block pop-ups and redirects, Safe Browsing)?" &&
      merge_json "$dir/cyberpatriot.json" "$CHROMIUM_POLICY" && changed "Browser policy: $dir/cyberpatriot.json"
  done
  (( found )) || info "No Firefox or Chromium-family browser found."
  info "Also check each browser for unknown extensions and a hijacked home page or search engine."
}

# ===== updates =====

apt_source_files() { ls -1 /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null; }

security_repo_line() {
  local free="main contrib non-free"
  case $OS_ID:$OS_CODENAME in
    debian:buster|debian:stretch) echo "deb http://security.debian.org/debian-security $OS_CODENAME/updates $free" ;;
    debian:bullseye) echo "deb http://security.debian.org/debian-security $OS_CODENAME-security $free" ;;
    debian:*) echo "deb http://security.debian.org/debian-security $OS_CODENAME-security $free non-free-firmware" ;;
    *) echo "deb http://security.ubuntu.com/ubuntu ${OS_UBUNTU_CODENAME:-$OS_CODENAME}-security main restricted universe multiverse" ;;
  esac
}

# set_apt_periodic FILE KEY VALUE
set_apt_periodic() {
  local tmp src=/dev/null
  (( AUDIT_ONLY )) && return 1
  [[ -f $1 ]] && src=$1
  tmp=$(mktemp)
  awk -v key="APT::Periodic::$2" -v line="APT::Periodic::$2 \"$3\";" '
    index($0, key " ") == 1 || index($0, key "\"") == 1 { if (!done) print line; done = 1; next }
    { print }
    END { if (!done) print line }' "$src" >"$tmp"
  install_file "$1" "$tmp" && changed "$1: $2 \"$3\""
}

module_updates() {
  local sources line f held key
  sources=$(apt_source_files | xargs -r grep -HvE '^[[:space:]]*(#|$)')
  info "Active package sources:"
  indent <<<"$sources"
  if grep -qE 'security\.debian\.org|debian-security|-security|/updates' <<<"$sources"; then
    ok "Security updates repository is enabled."
  else
    issue "The security updates repository is not enabled."
    f=$(apt_source_files | xargs -r grep -lE '^[[:space:]]*#[[:space:]]*deb[[:space:]].*(security\.debian\.org|debian-security|-security)' | head -1)
    line=$(security_repo_line)
    if [[ -n $f ]] && confirm "Uncomment the security repository in $f?"; then
      backup_file "$f"
      sed -i -E 's/^[[:space:]]*#[[:space:]]*(deb[[:space:]].*(security\.debian\.org|debian-security|-security))/\1/' "$f"
      changed "Enabled the security repository in $f"
    elif confirm "Add '$line' to /etc/apt/sources.list?"; then
      backup_file /etc/apt/sources.list
      echo "$line" >>/etc/apt/sources.list
      changed "Added: $line"
    fi
  fi
  if [[ $OS_ID == debian && -n $OS_CODENAME ]] && ! grep -q -- "$OS_CODENAME-updates" <<<"$sources"; then
    warn "The $OS_CODENAME-updates repository is not enabled (recommended)."
  fi
  while IFS= read -r line; do warn "apt config weakens or blocks updates: $line"; done < <(
    grep -E 'trusted=yes|allow-insecure|allow-weak' <<<"$sources"
    grep -rsE 'AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecure' /etc/apt/apt.conf /etc/apt/apt.conf.d
    grep -rsE '^Pin-Priority:[[:space:]]*-' /etc/apt/preferences /etc/apt/preferences.d)

  held=$(apt-mark showhold 2>/dev/null | tr '\n' ' ')
  if [[ -n $held ]]; then
    issue "Held back from updates: $held"
    # shellcheck disable=SC2086
    confirm "Release the holds?" && apt-mark unhold $held >/dev/null && changed "Unheld: $held"
  fi

  ensure_pkg unattended-upgrades "automatic security updates"
  if confirm "Check for updates daily and install security updates automatically?"; then
    set_apt_periodic /etc/apt/apt.conf.d/20auto-upgrades Update-Package-Lists 1
    set_apt_periodic /etc/apt/apt.conf.d/20auto-upgrades Unattended-Upgrade 1
    if [[ -f /etc/apt/apt.conf.d/10periodic || $OS_ID != debian ]]; then
      set_apt_periodic /etc/apt/apt.conf.d/10periodic Update-Package-Lists 1
      set_apt_periodic /etc/apt/apt.conf.d/10periodic Download-Upgradeable-Packages 1
      set_apt_periodic /etc/apt/apt.conf.d/10periodic AutocleanInterval 7
    fi
    # later files win, so switch back on anything turning updates off
    for f in /etc/apt/apt.conf.d/*; do
      for key in Update-Package-Lists Unattended-Upgrade; do
        grep -qsE "APT::Periodic::${key}[[:space:]]+\"0\"" "$f" && set_apt_periodic "$f" "$key" 1
      done
    done
    (( HAS_SYSTEMD )) && systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1
  fi
  # mint's update manager has its own switch
  if have mintupdate-automation && [[ ! -e /var/lib/linuxmint/mintupdate-automatic-upgrades.enabled ]]; then
    issue "Mint Update Manager does not install updates automatically."
    confirm "Turn on automatic updates in Update Manager?" &&
      mintupdate-automation upgrade enable && changed "Mint Update Manager: automatic updates on"
  fi

  info "A full upgrade updates everything scored as 'has been updated' (sudo, OpenSSH, systemd,"
  info "browsers...). It can take 10-30 minutes; keep working in another terminal meanwhile."
  if confirm "Run apt-get update && apt-get full-upgrade now?"; then
    APT_UPDATED=0
    if apt_update_once && apt_run -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade; then
      changed "System fully upgraded"
      PKG_CACHE_OK=0
    else
      err "Upgrade failed (see above)."
    fi
    have snap && confirm "Refresh snaps too?" && snap refresh && changed "Snaps refreshed"
    have flatpak && confirm "Update flatpaks too?" && flatpak update -y </dev/null && changed "Flatpaks updated"
  fi
  [[ -f /var/run/reboot-required ]] && warn "Reboot needed to finish updates."
}

# ===== restore =====
# puts back edited/deleted files and modes and deletes created files; the restore is backed up too

restore_run() {
  local run=$1 root=$STATE_DIR/backups dir f mode owner path choice i
  local -a runs=() files=() picked=() created=() services=()
  if [[ -z $run ]]; then
    for dir in "$root"/*/; do   # run ids are timestamps: prepend so the newest comes first
      dir=${dir%/}
      [[ -n $(ls -A "$dir" 2>/dev/null) ]] && runs=("${dir##*/}" "${runs[@]}")
    done
    (( ${#runs[@]} )) || { info "No backups found in $root."; return; }
    info "Runs with backups (newest first):"
    for i in "${!runs[@]}"; do
      printf '  %2d) %s  %s file(s)\n' $((i + 1)) "${runs[i]}" "$(find "$root/${runs[i]}" -type f ! -name '.created' ! -name '.modes' | wc -l)"
    done
    choice=$(ask "Restore which run (number)?")
    if ! [[ $choice =~ ^[0-9]+$ ]] || (( choice < 1 || choice > ${#runs[@]} )); then
      err "No such run."
      return 1
    fi
    run=${runs[choice - 1]}
  fi
  dir=$root/$run
  [[ -d $dir ]] || { err "No backups for run '$run' in $root."; return 1; }

  mapfile -t files < <(cd "$dir" && find . -type f ! -path ./.created ! -path ./.modes | sed 's|^\.||' | sort)
  if (( ${#files[@]} )); then
    info "Files backed up by run $run:"
    printf '%s\n' "${files[@]}" | indent
    if confirm_risky "Put all ${#files[@]} back?"; then
      picked=("${files[@]}")
    elif ask_yn "Choose one by one?"; then
      for f in "${files[@]}"; do confirm_risky "Restore $f?" && picked+=("$f"); done
    fi
    for f in "${picked[@]}"; do
      if [[ -e $f ]]; then backup_file "$f"; else mkdir -p "$(dirname "$f")"; record_created "$f"; fi
      cp -a "$dir$f" "$f" && changed "Restored $f"
      case $f in
        /etc/ssh/*) services+=(ssh) ;;
        /etc/apache2/*) services+=(apache2) ;;
        /etc/nginx/*) services+=(nginx) ;;
        /etc/samba/*) services+=(smbd) ;;
        /etc/vsftpd.conf) services+=(vsftpd) ;;
        /etc/systemd/*|/lib/systemd/*|/usr/lib/systemd/*) (( HAS_SYSTEMD )) && systemctl daemon-reload ;;
        /etc/sysctl*) sysctl --system >/dev/null 2>&1 ;;
      esac
    done
  fi

  if [[ -s $dir/.modes ]]; then
    info "Permission changes made by run $run (old values):"
    indent <"$dir/.modes"
    if confirm_risky "Revert them?"; then
      # newest first so the oldest saved mode ends up applied
      while read -r mode owner path; do
        [[ -e $path ]] && set_perms "$path" "$mode" "$owner"
      done < <(tac "$dir/.modes")
      changed "Reverted permission changes of run $run"
    fi
  fi

  if [[ -s $dir/.created ]]; then
    mapfile -t created < <(sort -u "$dir/.created" | while IFS= read -r f; do [[ -f $f ]] && echo "$f"; done)
    if (( ${#created[@]} )); then
      info "Files run $run created:"
      printf '%s\n' "${created[@]}" | indent
      if confirm_risky "Delete them?"; then
        for f in "${created[@]}"; do backup_file "$f"; rm -f -- "$f"; done
        changed "Deleted ${#created[@]} file(s) created by run $run"
      fi
    fi
  fi

  for f in $(printf '%s\n' "${services[@]}" | sort -u); do restart_if_active "$f"; done
  info "Not undone by --restore: deleted users and files, removed packages, group and password"
  info "changes, stopped services, UFW. The log of run $run lists them: $STATE_DIR/logs/$run.log"
}

# ===== main =====

# id | function | description, in run order
MODULES=(
  "users|module_users|User auditing: unauthorized users, admins, passwords, guest, root"
  "passwords|module_passwords|Account policies: password age/length/complexity/history, lockout"
  "ssh|module_ssh|SSH server hardening"
  "services|module_services|Service auditing: remove services the README does not need"
  "firewall|module_firewall|UFW firewall"
  "software|module_software|Unwanted software: everything installed, pick what to remove"
  "files|module_files|Prohibited files: media, archives, password lists, web shells"
  "malware|module_malware|Backdoors: listeners, cron, startup files, SUID, modified binaries"
  "system|module_system|OS settings: sysctl, permissions, screen lock, auditd, AppArmor"
  "browsers|module_browsers|Firefox / Chromium security policies"
  "updates|module_updates|Update sources, automatic updates, full upgrade"
)

usage() {
  cat <<'EOF'
Usage: sudo bash start.sh [options]

  -a, --audit            Report only; change nothing.
  -y, --yes              Auto-accept low-risk changes. Deleting users/files and removing
                         packages are always confirmed.
  -r, --readme FILE      File with the README's "Authorized Administrators" / "Authorized
                         Users" section pasted in. "auto": download the README the desktop
                         shortcut opens; users, critical services and groups are taken from
                         it (you confirm each).
      --score            Read the scoring report after each module that changed something:
                         points gained and lost, new penalties and what probably caused them.
  -s, --services LIST    Critical services from the README, comma separated
                         (e.g. ssh,apache2). "none" if there are none.
  -g, --groups SPEC      Groups the README asks for: "group:user1,user2 group2:user3".
  -m, --modules LIST     Run only these modules (comma separated), then exit.
      --restore [RUN]    Undo the file and permission changes of an earlier run
                         (asks which run if none is given).
  -l, --list             List modules.
  -h, --help             This help.

Backups: /root/cyberpatriot-script/backups/<run>   Logs: /root/cyberpatriot-script/logs/
EOF
}

list_modules() {
  local entry id desc
  for entry in "${MODULES[@]}"; do
    IFS='|' read -r id _ desc <<<"$entry"
    printf '  %-10s %s\n' "$id" "$desc"
  done
}

# run_module ID [POSITION TOTAL]
run_module() {
  local entry id fn desc
  for entry in "${MODULES[@]}"; do
    IFS='|' read -r id fn desc <<<"$entry"
    [[ $id == "$1" ]] || continue
    CURRENT_MODULE=$id
    header "$desc${3:+  ${C_DIM}[$2/$3]${C_RST}}"
    "$fn"
    (( SCORE_MARK < ${#CHANGES[@]} )) && score_check "$SCORE_WAIT"
    CURRENT_MODULE=""
    return
  done
  err "Unknown module: $1"
}

detect_os() {
  # shellcheck source=/dev/null
  . /etc/os-release
  OS_ID=${ID:-unknown}
  OS_NAME=${PRETTY_NAME:-$OS_ID}
  OS_CODENAME=${VERSION_CODENAME:-}
  OS_UBUNTU_CODENAME=${UBUNTU_CODENAME:-}
  if [[ $OS_ID != debian && ${ID_LIKE:-} != *debian* && ${ID_LIKE:-} != *ubuntu* ]]; then
    err "Only Debian-based systems are supported (found $OS_NAME)."
    exit 1
  fi
}

banner() {
  local -a colors=("$C_BLU" "$C_CYN" "$C_GRN" "$C_YEL" "$C_MAG" "$C_RED")
  local i=0 line
  if (( WIDTH < 64 )); then
    header "CyberPatriot hardening helper"
  else
    echo
    while IFS= read -r line; do printf '%s%s%s\n' "${colors[i++ % 6]}" "$line" "$C_RST"; done <<'EOF'
   ______      __              ____        __       _       __
  / ____/_  __/ /_  ___  _____/ __ \____ _/ /______(_)___  / /_
 / /   / / / / __ \/ _ \/ ___/ /_/ / __ `/ __/ ___/ / __ \/ __/
/ /___/ /_/ / /_/ /  __/ /  / ____/ /_/ / /_/ /  / / /_/ / /_
\____/\__, /_.___/\___/_/  /_/    \__,_/\__/_/  /_/\____/\__/
     /____/
EOF
  fi
  printf '  %sLinux hardening helper  %s  %s%s\n\n' "$C_DIM" "$S_INFO" "$OS_NAME" "$C_RST"
  printf '  %sTip:%s %s\n' "$C_YEL" "$C_RST" "${TIPS[RANDOM % ${#TIPS[@]}]}"
}

TIPS=(
  "Answer the Forensics Questions before deleting anything."
  "Read the README twice: it lists critical services and users that must stay."
  "Run with --score to see the points each module gained or lost, and catch penalties early."
  "--readme auto reads the users and critical services straight from the desktop README."
  "Start the full upgrade early - it is the slowest step."
  "Run with --audit first to see everything without changing anything."
  "A penalty means something you changed broke a requirement: --restore can undo files."
  "Check /etc/sudoers.d, cron and systemd for backdoors the script lists but you have not removed."
  "Critical services get hardened, not removed - name them all at the prompt."
)

show_menu() {
  local i=1 entry id desc
  header "Menu"
  printf '  %s%2s%s  %-10s %s\n' "$C_CYN" 0 "$C_RST" all "Every module in the recommended order"
  for entry in "${MODULES[@]}"; do
    IFS='|' read -r id _ desc <<<"$entry"
    printf '  %s%2d%s  %-10s %s%s%s\n' "$C_CYN" "$i" "$C_RST" "$id" "$C_DIM" "$desc" "$C_RST"
    i=$((i + 1))
  done
  printf '  %s%2s%s  %-10s %s\n' "$C_CYN" q "$C_RST" quit "Show the summary and exit"
}

# "[module] text" lines with the tag colored, cut to the terminal width
print_tagged() {
  local line max=$((WIDTH - 5))
  for line in "$@"; do
    (( ${#line} > max )) && line="${line:0:max-3}..."
    printf '    %s%s]%s %s\n' "$C_MAG" "${line%%]*}" "$C_RST" "${line#*] }"
  done
}

print_summary() {   # $1 = restore: no scoreboard or to-do list
  local n_open=${#FINDINGS[@]} total fill bar gap
  header "Summary"
  printf '  %s%s %d change(s) made%s     %s%s %d still open%s\n' \
    "$C_GRN" "$S_FIX" "${#CHANGES[@]}" "$C_RST" "$C_YEL" "$S_WARN" "$n_open" "$C_RST"
  total=$((FIXED + n_open))
  if (( total )) && [[ $1 != restore ]]; then
    fill=$((30 * FIXED / total))
    printf -v bar '%*s' "$fill" ''
    printf -v gap '%*s' $((30 - fill)) ''
    printf '  Fixed %d of %d problems found  %s%s%s%s%s %d%%\n' "$FIXED" "$total" \
      "$C_GRN" "${bar// /$S_BAR}" "$C_DIM" "${gap// /$S_GAP}" "$C_RST" $((100 * FIXED / total))
  fi
  if (( ${#CHANGES[@]} )); then
    printf '\n  %sChanges%s\n' "$C_BLD" "$C_RST"
    print_tagged "${CHANGES[@]}"
  fi
  if (( n_open )); then
    printf '\n  %sStill open%s %s(fix by hand or re-run the module)%s\n' "$C_BLD" "$C_RST" "$C_DIM" "$C_RST"
    print_tagged "${FINDINGS[@]}"
  fi
  [[ -n $SCORE_FIRST && -f $WORK_DIR/score.last ]] &&
    printf '\n  %sScore%s  %s at the start, %s at the last check\n' "$C_BLD" "$C_RST" "$SCORE_FIRST" \
      "$(awk -F'\t' '$1 == "points" { print $2 "/" $3 }' "$WORK_DIR/score.last")"
  echo
  [[ -d $BACKUP_DIR ]] && info "Backups: $BACKUP_DIR ${C_DIM}(undo: sudo bash start.sh --restore $RUN_ID)${C_RST}"
  info "Log: $LOG_FILE"
  [[ $1 == restore ]] && return
  printf '\n  %sStill to do by hand%s\n' "$C_BLD" "$C_RST"
  printf '    %s%s%s %s\n' "$C_CYN" "$S_INFO" "$C_RST" "Forensics questions (before deleting anything)." \
    "$C_CYN" "$S_INFO" "$C_RST" "README-specific requirements: required software, groups, shares, things not to change." \
    "$C_CYN" "$S_INFO" "$C_RST" "Software installed outside apt (snap/flatpak/AppImage, /opt)." \
    "$C_CYN" "$S_INFO" "$C_RST" "Check the scoring report after changes."
  echo
  if (( n_open == 0 && FIXED > 0 )); then
    printf '  %sNothing left open. Go check that scoreboard!%s\n' "$C_GRN" "$C_RST"
  else
    printf '  %sNext: check the scoring report, then work through the open list.%s\n' "$C_CYN" "$C_RST"
  fi
}

main() {
  local modules="" choice id i reply suggested restore=0 restore_id="" score=0
  while (( $# )); do
    case $1 in
      -a|--audit)    AUDIT_ONLY=1 ;;
      -y|--yes)      ASSUME_YES=1 ;;
      -r|--readme)   README_FILE=$2; shift ;;
      -s|--services) read -r -a CRITICAL_SERVICES <<<"${2//,/ }"; shift ;;
      -m|--modules)  modules=$2; shift ;;
      -g|--groups)   GROUP_SPEC=$2; shift ;;
      --score)       score=1 ;;
      --restore)     restore=1; [[ -n ${2:-} && $2 != -* ]] && { restore_id=$2; shift; } ;;
      -l|--list)     list_modules; exit 0 ;;
      -h|--help)     usage; exit 0 ;;
      *) err "Unknown option: $1"; usage; exit 1 ;;
    esac
    shift
  done
  (( EUID == 0 )) || { err "Run as root: sudo bash $0"; exit 1; }
  { : </dev/tty; } 2>/dev/null || { err "Run this from an interactive terminal (it asks before every change)."; exit 1; }
  [[ -z $README_FILE || $README_FILE == auto || -r $README_FILE ]] || { err "Cannot read $README_FILE"; exit 1; }

  detect_os
  umask 022
  mkdir -p "$(dirname "$LOG_FILE")"
  chmod 700 "$STATE_DIR"
  WORK_DIR=$(mktemp -d)
  trap 'rm -rf "$WORK_DIR"' EXIT
  # colors on the terminal, plain text in the log; tee ignores ctrl-c so the log survives
  exec > >(trap '' INT; exec tee >(sed -u 's/\x1b\[[0-9;]*[A-Za-z]//g' >>"$LOG_FILE")) 2>&1
  trap on_interrupt INT

  if (( restore )); then
    CURRENT_MODULE=restore
    header "Restore"
    restore_run "$restore_id"
    CURRENT_MODULE=""
    print_summary restore
    exit
  fi

  banner
  echo
  (( AUDIT_ONLY )) && printf '  %s%s AUDIT MODE %s nothing will be changed\n' "$C_INV" "$C_CYN" "$C_RST"
  (( ASSUME_YES )) && printf '  %s%s --yes %s low-risk changes are applied without asking\n' "$C_INV" "$C_YEL" "$C_RST"
  if [[ -n $OPERATOR ]]; then
    info "Your account (never removed or re-passworded): ${C_BLD}$OPERATOR${C_RST}"
  else
    warn "Run with sudo from your own account so the script knows which user is you."
  fi
  printf '\n  %s%s Answer the Forensics Questions first%s - deleting files, users or software can\n' "$C_YEL" "$S_WARN" "$C_RST"
  printf '    destroy their evidence. Take critical services and users from the README.\n\n'
  (( AUDIT_ONLY )) || ask_yn "Forensics questions done and ready to continue?" || exit 0

  if (( score )) && score_find; then
    info "Watching the scoring report: $SCORE_REPORT"
    score_check 0
  fi
  if [[ $README_FILE == auto ]]; then
    README_FILE=""
    readme_fetch || info "Falling back to asking."
  fi

  if (( ${#CRITICAL_SERVICES[@]} == 0 )); then
    if [[ -n $README_TEXT ]]; then
      info "README sentences that name services ${C_DIM}(some may say a service is NOT needed)${C_RST}:"
      readme_lines "$(IFS='|'; echo "${README_SERVICE_RE[*]}")" || info "None."
      suggested=$(readme_services)
      info "Suggested critical services: ${C_BLD}${suggested:-none}${C_RST}"
      reply=$(ask "Critical services (Enter = suggested, or type the list; none = none):")
      reply=${reply:-${suggested:-none}}
    else
      info "Critical services from the README? Names: ssh ftp apache2 nginx samba nfs mysql postgresql dns cups ..."
      reply=$(ask "Critical services, space or comma separated (blank = none):")
    fi
    read -r -a CRITICAL_SERVICES <<<"${reply//,/ }"
    (( ${#CRITICAL_SERVICES[@]} )) || CRITICAL_SERVICES=(none)
  fi
  info "Critical services: ${C_BLD}${CRITICAL_SERVICES[*]}${C_RST}"

  if [[ -n $modules ]]; then
    local -a picked
    read -r -a picked <<<"${modules//,/ }"
    for i in "${!picked[@]}"; do run_module "${picked[i]}" $((i + 1)) ${#picked[@]}; done
  else
    while true; do
      show_menu
      choice=$(ask "Pick a number or name:")
      case $choice in
        q|quit|exit) break ;;
        0|all)
          for i in "${!MODULES[@]}"; do run_module "${MODULES[i]%%|*}" $((i + 1)) ${#MODULES[@]}; done ;;
        '') ;;
        *)
          if [[ $choice =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#MODULES[@]} )); then
            run_module "${MODULES[choice - 1]%%|*}"
          else
            run_module "$choice"
          fi ;;
      esac
    done
  fi
  print_summary
}

main "$@"
