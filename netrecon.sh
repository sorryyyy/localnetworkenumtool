#!/usr/bin/env bash
#
#  netrecon.sh  -  drop-in recon for cloud VMs: where am I, who can I see, what can I reach
#  Azure + AWS · stock Ubuntu only (bash, iproute2, iputils-ping, coreutils, mawk; curl/openssl if present)
#  Nothing to install and no internet needed. Run as root for full coverage:   sudo bash netrecon.sh -h
#  Also writes a JSON copy of the results for netrecon2csv.py (report table).
#
VERSION="1.1"
NR_ARGV="$*"

# ═══════════════════════════════════════════════════════════════════════════════ sanity
[ -n "${BASH_VERSION:-}" ] || { echo "Run with bash:  sudo bash $0" >&2; exit 1; }
if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 3) )); then
  echo "bash 4.3+ required (found $BASH_VERSION)" >&2; exit 1
fi
shopt -s extglob
umask 077
if locale -a 2>/dev/null | grep -qiE '^c\.utf-?8$'; then export LC_ALL=C.UTF-8; else export LC_ALL=C; fi
export PATH="$PATH:/usr/sbin:/sbin"

# ═══════════════════════════════════════════════════════════════════════════════ settings
MAX_PREFIX=24; TCP_TIMEOUT=1; PAR=200; PORT_SPEC=default; DO_SCAN=1; DO_DUMP=1
OUTFILE=""; JSON_FILE=""; TOKEN_DIR=""; EGRESS_HOST=""; USE_COLOR=1
declare -a TARGETS=() BLACKHOLES=() AZ_CLIENT_IDS=()

IMDS=${NR_IMDS:-169.254.169.254}
ARM_BASE=${NR_ARM_BASE:-https://management.azure.com}     # e.g. https://management.usgovcloudapi.net
ARM_RES=${NR_ARM_RES:-https://management.azure.com/}
GRAPH_RES=${NR_GRAPH_RES:-https://graph.microsoft.com/}
AWS_EP=${NR_AWS_EP:-}                                     # test hook: send every AWS API call to this base URL

TOP100="7 9 13 21 22 23 25 26 37 53 79 80 81 88 106 110 111 113 119 135 139 143 144 179 199 389 427 443 444 445 465 513 514 515 543 544 548 554 587 631 646 873 990 993 995 1025 1026 1027 1028 1029 1110 1433 1720 1723 1755 1900 2000 2001 2049 2121 2717 3000 3128 3306 3389 3986 4899 5000 5009 5051 5060 5101 5190 5357 5432 5631 5666 5800 5900 6000 6001 6646 7070 8000 8008 8009 8080 8081 8443 8888 9100 9999 10000 32768 49152 49153 49154 49155 49156 49157"
CLOUDX="1521 2375 2376 2379 5672 5985 5986 6379 6443 8200 9090 9092 9200 10250 11211 27017"
DISC_PORTS=${NR_DISC_PORTS:-"22 80 443 445 3389 135 139 5985 8080 8443 21 25 53 1433 3306 5432 6443"}
EG_PORTS="21 23 25 110 143 445 1194 1433 3306 3389 4444 5900 6667 8080 8443 9001 31337"
BH_PORTS="22 53 80 443 445 3389 8080 47821"
HTTP_PORTS=" 80 81 591 2375 3000 5000 5601 7001 8000 8008 8080 8081 8088 8888 9000 9090 9200 10000 15672 "
TLS_PORTS=" 443 444 465 636 853 990 993 995 2376 4443 5986 6443 8443 9443 10250 "
PUBLIC_CA_RE='digicert|sectigo|comodo|usertrust|encrypt|isrg|google trust|globalsign|amazon|microsoft|entrust|godaddy|go daddy|starfield|baltimore|cybertrust|identrust|certum|ssl\.com|buypass|actalis|quovadis|harica|zerossl|cloudflare|thawte|geotrust|rapidssl|verisign|symantec|apple|trustwave|secom|swisssign|telia|emsign|certigna'
INSPECT_RE='zscaler|palo ?alto|fortinet|fortigate|netskope|umbrella|blue ?coat|symantec web|forcepoint|websense|sophos|check ?point|barracuda|mcafee|skyhigh|squid|untangle|smoothwall|iboss|menlo|cato networks|lightspeed|contentkeeper'

usage() {
  cat <<'EOF'
netrecon.sh - drop-in recon for cloud VMs (Azure + AWS, stock Ubuntu, nothing to install)

  sudo bash netrecon.sh [options]

  -t CIDR[,CIDR]  extra range(s) to sweep + port scan, e.g. the scope row's destination subnet
  -b CIDR[,CIDR]  prefix(es) the scope says are blackholed; verified to answer nothing at all
  -p PORTS        default (nmap top-100 + 16 cloud/infra) | top100 | 22,80,8000-8100
  -m PREFIX       largest range to sweep, default 24 (= /24); bigger ranges are skipped
  -T SECONDS      TCP connect timeout, default 1 (use 2-3 for slow cross-cloud links)
  -P N            parallel probes, default 200 (drop to ~64 on tiny VMs)
  -c CLIENT_ID    Azure user-assigned managed identity client ID to test too (repeatable)
  -E HOST         your own all-ports listener (e.g. a VPS) for an extra raw egress test
  -k DIR          save captured cloud tokens/keys to DIR (chmod 600) - never printed
  -o FILE         also write a colour-free copy of the output to FILE
  -j FILE         where to write the JSON results (default: next to -o FILE as .json,
                  else ./netrecon-<host>-<time>.json) - feed these to netrecon2csv.py
  -M              skip the full IMDS metadata dump
  -S              skip the port scan
  --no-color      plain output

  Examples
    sudo bash netrecon.sh
    sudo bash netrecon.sh -t 10.20.1.0/24,10.30.0.0/24 -b 10.99.0.0/16 -o /tmp/vm07.txt
EOF
}

# ═══════════════════════════════════════════════════════════════════════════════ arguments
_args=()
for _a in "$@"; do
  case $_a in
    --no-color|--no-colour) USE_COLOR=0 ;;
    --help) _args+=(-h) ;;
    *) _args+=("$_a") ;;
  esac
done
set -- "${_args[@]}"
while getopts ':t:b:p:m:T:P:c:E:k:o:j:MSh' _o; do
  case $_o in
    t) IFS=, read -r -a _x <<<"$OPTARG"; TARGETS+=("${_x[@]}") ;;
    b) IFS=, read -r -a _x <<<"$OPTARG"; BLACKHOLES+=("${_x[@]}") ;;
    p) PORT_SPEC=$OPTARG ;;
    m) MAX_PREFIX=$OPTARG ;;
    T) TCP_TIMEOUT=$OPTARG ;;
    P) PAR=$OPTARG ;;
    c) AZ_CLIENT_IDS+=("$OPTARG") ;;
    E) EGRESS_HOST=$OPTARG ;;
    k) TOKEN_DIR=$OPTARG ;;
    o) OUTFILE=$OPTARG ;;
    j) JSON_FILE=$OPTARG ;;
    M) DO_DUMP=0 ;;
    S) DO_SCAN=0 ;;
    h) usage; exit 0 ;;
    :) echo "Option -$OPTARG needs a value (see -h)" >&2; exit 2 ;;
    *) echo "Unknown option -$OPTARG (see -h)" >&2; exit 2 ;;
  esac
done

if (( USE_COLOR )) && [[ -z ${NO_COLOR:-} ]]; then
  C_R=$'\e[0m' C_B=$'\e[1m' C_RED=$'\e[31m' C_GRN=$'\e[32m' C_YEL=$'\e[33m' C_BLU=$'\e[34m'
  C_MAG=$'\e[35m' C_CYN=$'\e[36m' C_GRY=$'\e[90m'
  C_HBAR=$'\e[1;97;44m' C_SBAR=$'\e[1;97;45m' C_OKBG=$'\e[1;97;42m' C_BADBG=$'\e[1;97;41m'
else
  C_R='' C_B='' C_RED='' C_GRN='' C_YEL='' C_BLU='' C_MAG='' C_CYN='' C_GRY=''
  C_HBAR='' C_SBAR='' C_OKBG='' C_BADBG=''
fi

# ═══════════════════════════════════════════════════════════════════════════════ small utilities
have()     { command -v "$1" >/dev/null 2>&1; }
now_ms_v() { if [[ -n ${EPOCHREALTIME:-} ]]; then local t=${EPOCHREALTIME//[.,]/}; NOW_MS=$(( t / 1000 )); else NOW_MS=$(( SECONDS * 1000 )); fi; }
fmt_ms()   {
  local ms=$1
  if (( ms < 1000 )); then echo "${ms}ms"
  elif (( ms < 60000 )); then printf '%d.%ds\n' $(( ms / 1000 )) $(( ms % 1000 / 100 ))
  else printf '%dm%02ds\n' $(( ms / 60000 )) $(( ms % 60000 / 1000 )); fi
}
mask()     { local s=$1; if (( ${#s} > 12 )); then printf '%s...%s' "${s:0:4}" "${s: -4}"; elif [[ -n $s ]]; then printf '****'; fi; }
join_by()  { local d=$1 out="" x; shift; for x in "$@"; do out+="${out:+$d}$x"; done; printf '%s' "$out"; }
uri_enc()  {
  local s=$1 o="" c i hx
  for (( i = 0; i < ${#s}; i++ )); do
    c=${s:i:1}
    case $c in [A-Za-z0-9._~-]) o+=$c ;; *) printf -v hx '%%%02X' "'$c"; o+=$hx ;; esac
  done
  printf '%s' "$o"
}
redact_url() { sed -E 's#(://)[^/@]+@#\1****@#' <<<"$1"; }
fmt_mac()  { local m=${1,,}; [[ $m == *:* ]] && { echo "$m"; return; }; sed 's/../&:/g; s/:$//' <<<"$m"; }
rcode_name() { case $1 in 0) echo NOERROR ;; 1) echo FORMERR ;; 2) echo SERVFAIL ;; 3) echo NXDOMAIN ;; 5) echo REFUSED ;; *) echo "rcode $1" ;; esac; }
short_dn() {
  local s=$1 o="" cn=""
  [[ $s =~ (^|[^A-Z])O[[:space:]]*=[[:space:]]*([^;,/]+) ]] && o=${BASH_REMATCH[2]}
  [[ $s =~ CN[[:space:]]*=[[:space:]]*([^;,/]+) ]] && cn=${BASH_REMATCH[1]}
  o=${o%% }; cn=${cn%% }
  printf '%s' "${o:-?}${cn:+ / $cn}"
}

# ═══════════════════════════════════════════════════════════════════════════════ output helpers
term_cols() {
  local c
  c=$( { stty size </dev/tty; } 2>/dev/null ); c=${c##* }
  [[ $c =~ ^[0-9]+$ ]] || c=${COLUMNS:-}
  [[ $c =~ ^[0-9]+$ ]] || c=120
  (( c < 80 )) && c=80
  (( c > 150 )) && c=150
  echo "$c"
}
W=$(term_cols)
KVW=20
SEC_N=0; SEC_TOTAL=9; SEC_T0=0
declare -a FINDINGS=() HINTS=()
# JSON capture (written at the end by write_json; never printed)
declare -a J_AZNIC=() J_AWSENI=() J_IF=() J_DNS=() J_DISC=() J_BH=() J_RT=() J_RULES=() J_AZID=() J_AWSROLE=() J_DISK=() \
           J_LISTEN=() J_EST=() J_MOUNTS=() KBH_LINES=() UD_SECRETS=() UD_SOURCES=() EG_OPEN_STRONG=() EG_OPEN_SOFT=() \
           EG_OPEN_CLOUD=() EG_CAV=() AWSR_MANAGED=() AWSR_INLINE=()
declare -A HOST_RANGE=()
jesc() { # JESC <- $1 escaped for a JSON string (colour codes and control characters dropped)
  local s=${1//$'\e['*([0-9;])m/}
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\r'/}; s=${s//$'\t'/ }
  JESC=${s//[$'\001'-$'\037'$'\177']/}
}
jo() { # jo KEY TYPE VALUE ... -> JSON object (TYPE: s string, n number, b bool, r raw JSON)
  local out="{" sep="" k t v
  while (( $# >= 3 )); do
    k=$1 t=$2 v=$3; shift 3
    out+="$sep\"$k\":"; sep=","
    case $t in
      s) jesc "$v"; out+="\"$JESC\"" ;;
      n) if [[ $v =~ ^-?[0-9]+(\.[0-9]+)?$ ]]; then out+=$v; else out+=null; fi ;;
      b) if [[ $v == 1 || $v == true ]]; then out+=true; else out+=false; fi ;;
      r) out+=${v:-null} ;;
    esac
  done
  printf '%s}' "$out"
}
ja() { # ja TYPE VALUE... -> JSON array (s strings, n numbers, r raw JSON); empty values skipped for n/r
  local t=$1 out="[" sep="" v; shift
  for v in "$@"; do
    case $t in
      s) jesc "$v"; out+="$sep\"$JESC\"" ;;
      n) [[ $v =~ ^-?[0-9]+$ ]] || continue; out+="$sep$v" ;;
      r) [[ -n $v ]] || continue; out+="$sep$v" ;;
    esac
    sep=","
  done
  printf '%s]' "$out"
}
PROG=0; { : >/dev/tty; } 2>/dev/null && PROG=1

prog()       { (( PROG )) && printf '\r\e[K   %s%s ...%s' "$C_GRY" "$1" "$C_R" >/dev/tty 2>/dev/null; return 0; }
prog_clear() { (( PROG )) && printf '\r\e[K' >/dev/tty 2>/dev/null; return 0; }

hdr() {
  SEC_N=$(( SEC_N + 1 ))
  local t f; printf -v t ' %d/%d   %s ' "$SEC_N" "$SEC_TOTAL" "$1"
  if [[ -n $C_HBAR ]]; then
    printf '\n\n%s%s%*s%s\n' "$C_HBAR" "$t" $(( W > ${#t} ? W - ${#t} : 0 )) '' "$C_R"
  else
    printf -v f '%*s' $(( W > ${#t} + 2 ? W - ${#t} - 2 : 0 )) ''
    printf '\n\n==%s%s\n' "$t" "${f// /=}"
  fi
  now_ms_v; SEC_T0=$NOW_MS
}
sec_done() { prog_clear; now_ms_v; printf '\n   %s└─ done in %s%s\n' "$C_GRY" "$(fmt_ms $(( NOW_MS - SEC_T0 )))" "$C_R"; }
sub()  { printf '\n %s▸ %s%s%s\n' "$C_CYN$C_B" "$1" "$C_R" "${2:+ $C_GRY$2$C_R}"; }
good() { printf '   %s[+]%s %s\n' "$C_GRN$C_B" "$C_R" "$*"; }
bad()  { printf '   %s[x]%s %s\n' "$C_RED$C_B" "$C_R" "$*"; }
warn() { printf '   %s[!]%s %s\n' "$C_YEL$C_B" "$C_R" "$*"; }
info() { printf '   %s[*]%s %s\n' "$C_BLU$C_B" "$C_R" "$*"; }
none() { printf '   %s[-]%s %s\n' "$C_GRY" "$C_R" "$*"; }
note() { printf '       %s%s%s\n' "$C_GRY" "$*" "$C_R"; }
finding() { local f; for f in "${FINDINGS[@]}"; do [[ $f == "$1|$2" ]] && return 0; done; FINDINGS+=("$1|$2"); }

# wrap_lines WIDTH TEXT -> TEXT split into lines of <= WIDTH, breaking after a space , / ; | - . : where possible
wrap_lines() {
  local w=$1 s=$2 chunk cut i
  (( w < 8 )) && w=8
  while (( ${#s} > w )); do
    chunk=${s:0:w}; cut=0
    for (( i = w - 1; i >= w * 4 / 10; i-- )); do [[ ${chunk:i:1} == ' ' ]] && { cut=$(( i + 1 )); break; }; done
    if (( cut == 0 )); then
      for (( i = w - 1; i >= w * 4 / 10; i-- )); do
        case ${chunk:i:1} in ','|'/'|';'|'|'|'-'|'.'|':') cut=$(( i + 1 )); break ;; esac
      done
    fi
    (( cut == 0 )) && cut=$w
    printf '%s\n' "${s:0:cut}"
    s=${s:cut}; s=${s##+( )}
  done
  printf '%s\n' "$s"
}
# put_wrapped INDENT_COLS ROOM TEXT -> first line printed inline, continuation lines start at INDENT_COLS
put_wrapped() {
  local ind=$1 room=$2 txt=$3 vis pad first=1 l
  vis=${txt//$'\e['*([0-9;])m/}
  if (( ${#vis} <= room )); then printf '%s\n' "$txt"; return; fi
  printf -v pad '%*s' "$ind" ''
  while IFS= read -r l; do
    if (( first )); then printf '%s\n' "$l"; first=0; else printf '%s%s\n' "$pad" "$l"; fi
  done < <(wrap_lines "$room" "$vis")
}

# kv LABEL VALUE  ->  "Label:<spaces>value"; the value always starts KVW columns after the label starts
KV_IND=3
kv() {
  local pad=$(( KVW - ${#1} - 1 )); (( pad < 1 )) && pad=1
  printf '%*s%s%s:%s%*s' "$KV_IND" '' "$C_GRY" "$1" "$C_R" "$pad" ''
  put_wrapped $(( KV_IND + ${#1} + 1 + pad )) $(( W - KV_IND - 1 - ${#1} - 1 - pad )) "$2"
}

# mdump: stdin "field<TAB>value" -> "field:<pad>value", every value starting in the same column,
#        long values wrapped so continuation lines start in that column too
mdump() {
  local -a f=() v=(); local k val w=0 i pad room
  while IFS=$'\t' read -r k val; do
    [[ -n $k ]] || continue
    f+=("$k"); v+=("$val"); (( ${#k} > w )) && w=${#k}
  done
  (( ${#f[@]} )) || { none "nothing returned"; return; }
  local col=$(( w + 3 ))
  room=$(( W - 4 - col )); (( room < 30 )) && room=30
  for i in "${!f[@]}"; do
    val=${v[i]}
    (( ${#val} > 420 )) && val="${val:0:380} ... (+$(( ${#val} - 380 )) chars)"
    pad=$(( col - ${#f[i]} - 1 ))
    printf '   %s%s:%s%*s' "$C_GRY" "${f[i]}" "$C_R" "$pad" ''
    if [[ -z $val ]]; then printf '%s(empty)%s\n' "$C_GRY" "$C_R"; continue; fi
    put_wrapped $(( 3 + col )) "$room" "$val"
  done
}

# tbl ROW...  -> aligned table. Cells separated by \x1f (see row). Row 1 is the header.
#              Column widths come from the visible text (colour codes ignored); the last column is
#              trimmed to the terminal width so nothing wraps and every column lines up.
US=$'\x1f'
row() { local IFS=$US; printf '%s' "$*"; }
tbl() {
  (( $# > 1 )) || return 0
  local -a w=() c; local r i n=0 v pad line last used room first=1 cell ind="   " gut="   " lastcell
  for r in "$@"; do
    IFS=$US read -r -a c <<<"$r"
    (( ${#c[@]} > n )) && n=${#c[@]}
    for i in "${!c[@]}"; do v=${c[i]//$'\e['*([0-9;])m/}; (( ${#v} > ${w[i]:-0} )) && w[i]=${#v}; done
  done
  last=$(( n - 1 )); used=${#ind}
  for (( i = 0; i < last; i++ )); do used=$(( used + ${w[i]:-0} + ${#gut} )); done
  room=$(( W - used - 1 )); (( room < 12 )) && room=12
  (( ${w[last]:-0} > room )) && w[last]=$room
  for r in "$@"; do
    IFS=$US read -r -a c <<<"$r"
    line=$ind
    for (( i = 0; i < n; i++ )); do
      cell=${c[i]:-}; v=${cell//$'\e['*([0-9;])m/}
      if (( i == last )); then
        lastcell=$cell
      else
        printf -v pad '%*s' $(( ${w[i]:-0} - ${#v} )) ''
        line+="$cell$pad$gut"
      fi
    done
    if (( first )); then
      v=${lastcell//$'\e['*([0-9;])m/}
      printf '%s%s%s%s\n' "$C_B" "$line" "${v:0:${w[last]}}" "$C_R"
      line=$ind
      for (( i = 0; i < n; i++ )); do
        printf -v pad '%*s' "${w[i]:-0}" ''; line+="${pad// /─}"; (( i < last )) && line+=$gut
      done
      printf '%s%s%s\n' "$C_GRY" "$line" "$C_R"
      first=0
    else
      printf '%s' "$line"
      put_wrapped "$used" "${w[last]}" "$lastcell"
    fi
  done
}

# ═══════════════════════════════════════════════════════════════════════════════ IPv4 maths
ip2int_v() { local IFS=.; local -a o; read -r -a o <<<"$1"; INT=$(( (o[0] << 24) + (o[1] << 16) + (o[2] << 8) + o[3] )); }
int2ip()   { printf '%d.%d.%d.%d\n' $(( ($1 >> 24) & 255 )) $(( ($1 >> 16) & 255 )) $(( ($1 >> 8) & 255 )) $(( $1 & 255 )); }
valid_ip() {
  [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  (( 10#${BASH_REMATCH[1]} < 256 && 10#${BASH_REMATCH[2]} < 256 && 10#${BASH_REMATCH[3]} < 256 && 10#${BASH_REMATCH[4]} < 256 ))
}
valid_cidr() { local p=32; [[ $1 == */* ]] && p=${1#*/}; valid_ip "${1%/*}" && [[ $p =~ ^[0-9]{1,2}$ ]] && (( p <= 32 )); }
pmask()    { local p=$1; echo $(( p == 0 ? 0 : (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF )); }
norm_cidr() {
  local p=32; [[ $1 == */* ]] && p=${1#*/}
  ip2int_v "${1%/*}"; printf '%s/%d\n' "$(int2ip $(( INT & $(pmask "$p") )))" "$p"
}
cidr_hosts() {
  local p=32 n s a b i; [[ $1 == */* ]] && p=${1#*/}
  ip2int_v "${1%/*}"; n=$(( INT & $(pmask "$p") )); s=$(( 1 << (32 - p) ))
  if (( p >= 31 )); then a=$n; b=$(( n + s - 1 )); else a=$(( n + 1 )); b=$(( n + s - 2 )); fi
  for (( i = a; i <= b; i++ )); do printf '%d.%d.%d.%d\n' $(( (i >> 24) & 255 )) $(( (i >> 16) & 255 )) $(( (i >> 8) & 255 )) $(( i & 255 )); done
}
first_host() { local p=32; [[ $1 == */* ]] && p=${1#*/}; ip2int_v "${1%/*}"; local n=$(( INT & $(pmask "$p") )); (( p < 31 )) && n=$(( n + 1 )); int2ip "$n"; }
in_cidr()  {
  local p=32 m n; [[ $2 == */* ]] && p=${2#*/}
  m=$(( p == 0 ? 0 : (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF ))
  ip2int_v "${2%/*}"; n=$INT; ip2int_v "$1"
  (( (INT & m) == (n & m) ))
}
is_private() { valid_ip "$1" && { in_cidr "$1" 10.0.0.0/8 || in_cidr "$1" 172.16.0.0/12 || in_cidr "$1" 192.168.0.0/16 || in_cidr "$1" 100.64.0.0/10; }; }
in_local()   { local c; valid_ip "$1" || return 1; for c in "${LOCAL_NETS[@]}"; do in_cidr "$1" "$c" && return 0; done; return 1; }

# ═══════════════════════════════════════════════════════════════════════════════ probe engine
# Probes run as background jobs in batches of $PAR. reap_batch waits for the batch, then SIGKILLs
# anything still blocked in connect() once the time limit (ms) is up.
BATCH=()
reap_batch() {
  local lim=$1 start p; local -a alive
  now_ms_v; start=$NOW_MS
  while :; do
    alive=()
    for p in "${BATCH[@]}"; do kill -0 "$p" 2>/dev/null && alive+=("$p"); done
    (( ${#alive[@]} == 0 )) && break
    now_ms_v
    if (( NOW_MS - start >= lim )); then kill -9 "${alive[@]}" 2>/dev/null; break; fi
    sleep 0.05
  done
  wait "${BATCH[@]}" 2>/dev/null
  BATCH=()
}

# tcp_sweep: stdin "ip port" lines -> stdout "ip port state"
#   open | closed (RST) | unreach (no route / ICMP) | blackhole (local blackhole route) | prohibit | filtered (no answer)
tcp_sweep() {
  local out=$TMPD/tcp.$BASHPID.$RANDOM ip port; local -a all=()
  : > "$out"; BATCH=()
  while read -r ip port; do
    [[ -n $ip ]] || continue
    all+=("$ip $port")
    ( exec 2>&1; exec 3<>"/dev/tcp/$ip/$port" && echo "OPEN $ip $port" ) >>"$out" &
    BATCH+=($!)
    (( ${#BATCH[@]} >= PAR )) && reap_batch "$TCP_MS"
  done
  (( ${#BATCH[@]} )) && reap_batch "$TCP_MS"
  (( ${#all[@]} )) || return 0
  printf '%s\n' "${all[@]}" > "$out.all"
  awk 'FNR == NR { k[++n] = $1 " " $2; next }
       /^OPEN / { st[$2 " " $3] = "open"; next }
       match($0, /\/dev\/tcp\/[^\/]+\/[0-9]+: /) {
         s = substr($0, RSTART + 9, RLENGTH - 11); split(s, a, "/"); key = a[1] " " a[2]; m = substr($0, RSTART + RLENGTH)
         if (m ~ /refused/) st[key] = "closed"
         else if (m ~ /No route|nreachable/) st[key] = "unreach"
         else if (m ~ /Invalid argument/) st[key] = "blackhole"
         else if (m ~ /Permission denied|not permitted/) st[key] = "prohibit"
         else if (!(key in st)) st[key] = "error"
       }
       END { for (i = 1; i <= n; i++) print k[i], ((k[i] in st) ? st[k[i]] : "filtered") }' "$out.all" "$out"
}

icmp_sweep() { # args: IPs -> "ip ttl" for every echo reply
  local out=$TMPD/icmp.$BASHPID.$RANDOM ip; : > "$out"; BATCH=()
  for ip in "$@"; do
    ping -c 1 -W 1 -n "$ip" >>"$out" 2>/dev/null &
    BATCH+=($!)
    (( ${#BATCH[@]} >= PAR )) && reap_batch 2500
  done
  (( ${#BATCH[@]} )) && reap_batch 2500
  sed -n 's/^[0-9]\{1,\} bytes from \([0-9.]\{7,15\}\): .*ttl=\([0-9]\{1,3\}\).*/\1 \2/p' "$out" | sort -u
}

ptr_sweep() { # args: IPs -> "ip name" for every reverse DNS answer
  local out=$TMPD/ptr.$BASHPID.$RANDOM ip; : > "$out"; BATCH=()
  for ip in "$@"; do
    getent hosts "$ip" >>"$out" 2>/dev/null &
    BATCH+=($!)
    (( ${#BATCH[@]} >= PAR )) && reap_batch 3000
  done
  (( ${#BATCH[@]} )) && reap_batch 3000
  awk 'NF >= 2 { print $1, $2 }' "$out" | sort -u
}

banner_one() { # ip port -> "ip port<TAB>banner"
  local ip=$1 port=$2 l="" s st="" sv="" line
  if [[ $TLS_PORTS == *" $port "* ]] && have openssl; then
    s=$(timeout 4 openssl s_client -connect "$ip:$port" -servername "$ip" </dev/null 2>/dev/null | openssl x509 -noout -subject 2>/dev/null)
    s=${s#subject=}; s=${s# }
    [[ -n $s ]] && l="TLS cert: $s"
  elif [[ $HTTP_PORTS == *" $port "* ]]; then
    exec 3<>"/dev/tcp/$ip/$port" || return
    printf 'HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n' "$ip" >&3
    IFS= read -r -t 3 st <&3
    while IFS= read -r -t 2 line <&3; do
      line=${line%$'\r'}; [[ -z $line ]] && break
      [[ ${line,,} == server:* ]] && sv=${line#*:}
    done
    l="${st%$'\r'}${sv:+  |  Server:${sv}}"
  else
    exec 3<>"/dev/tcp/$ip/$port" || return
    l=$(timeout 3 dd bs=512 count=1 <&3 2>/dev/null | tr -d '\r' | tr -c '[:print:]\n' '.' | tr -s '.' | grep -m1 -v '^[.[:space:]]*$')
  fi
  l=${l//$'\r'/}; l=${l//[^[:print:]]/.}
  [[ -n $l ]] && printf '%s %s\t%s\n' "$ip" "$port" "${l:0:96}"
}
banner_sweep() { # stdin "ip port" -> "ip port<TAB>banner"
  local out=$TMPD/ban.$BASHPID.$RANDOM ip port; : > "$out"; BATCH=()
  while read -r ip port; do
    [[ -n $ip ]] || continue
    ( banner_one "$ip" "$port" ) >>"$out" 2>/dev/null &
    BATCH+=($!)
    (( ${#BATCH[@]} >= PAR )) && reap_batch 5000
  done
  (( ${#BATCH[@]} )) && reap_batch 5000
  cat "$out"
}

svc() {
  case $1 in
    7) echo echo ;; 9) echo discard ;; 13) echo daytime ;; 21) echo ftp ;; 22) echo ssh ;; 23) echo telnet ;;
    25) echo smtp ;; 26) echo rsftp ;; 37) echo time ;; 53) echo dns ;; 79) echo finger ;; 80) echo http ;;
    81) echo http-alt ;; 88) echo kerberos ;; 106) echo pop3pw ;; 110) echo pop3 ;; 111) echo rpcbind ;;
    113) echo ident ;; 119) echo nntp ;; 135) echo msrpc ;; 139) echo netbios-ssn ;; 143) echo imap ;;
    144) echo news ;; 179) echo bgp ;; 199) echo smux ;; 389) echo ldap ;; 427) echo svrloc ;; 443) echo https ;;
    444) echo snpp ;; 445) echo smb ;; 465) echo smtps ;; 513) echo rlogin ;; 514) echo rsh ;; 515) echo printer ;;
    543) echo klogin ;; 544) echo kshell ;; 548) echo afp ;; 554) echo rtsp ;; 587) echo submission ;; 631) echo ipp ;;
    636) echo ldaps ;; 646) echo ldp ;; 873) echo rsync ;; 990) echo ftps ;; 993) echo imaps ;; 995) echo pop3s ;;
    1025|1026|1027|1028|1029) echo msrpc-dyn ;; 1110) echo nfsd-status ;; 1433) echo mssql ;; 1521) echo oracle ;;
    1720) echo h323 ;; 1723) echo pptp ;; 1755) echo wms ;; 1900) echo upnp ;; 2000) echo cisco-sccp ;; 2001) echo dc ;;
    2049) echo nfs ;; 2121) echo ftp-alt ;; 2375) echo docker ;; 2376) echo docker-tls ;; 2379) echo etcd ;;
    2717) echo pn-requester ;; 3000) echo http-dev ;; 3128) echo squid ;; 3306) echo mysql ;; 3389) echo rdp ;;
    3986) echo mapper-ws ;; 4899) echo radmin ;; 5000) echo upnp/http ;; 5009) echo airport-admin ;; 5051) echo ida-agent ;;
    5060) echo sip ;; 5101) echo admdog ;; 5190) echo aol ;; 5357) echo wsdapi ;; 5432) echo postgres ;;
    5631) echo pcanywhere ;; 5666) echo nrpe ;; 5672) echo amqp ;; 5800) echo vnc-http ;; 5900) echo vnc ;;
    5985) echo winrm ;; 5986) echo winrm-tls ;; 6000|6001) echo x11 ;; 6379) echo redis ;; 6443) echo k8s-api ;;
    6646) echo unknown ;; 7070) echo realserver ;; 8000|8008|8888) echo http-alt ;; 8009) echo ajp13 ;;
    8080|8081) echo http-proxy ;; 8200) echo vault ;; 8443) echo https-alt ;; 9090) echo prometheus ;; 9092) echo kafka ;;
    9100) echo jetdirect ;; 9200) echo elasticsearch ;; 9999) echo abyss ;; 10000) echo webmin ;; 10250) echo kubelet ;;
    11211) echo memcached ;; 27017) echo mongodb ;; 32768) echo filenet ;;
    49152|49153|49154|49155|49156|49157) echo msrpc-dyn ;; *) echo "?" ;;
  esac
}

# ═══════════════════════════════════════════════════════════════════════════════ HTTP + JSON
# req OUTFILE METHOD URL [-H 'Header: v']...  -> prints the HTTP status (000 = no response). Direct, never proxied.
req() {
  local out=$1 m=$2 url=$3; shift 3
  if have curl; then
    curl -s -g --noproxy '*' --connect-timeout "${REQ_CT:-3}" -m "${REQ_MT:-8}" -X "$m" -o "$out" -w '%{http_code}' "$@" "$url" 2>/dev/null
    return 0
  fi
  raw_req "$out" "$m" "$url" "$@"
}
raw_req() { # curl-less fallback: plain HTTP via /dev/tcp, HTTPS via openssl s_client
  local out=$1 m=$2 url=$3; shift 3
  local proto=${url%%://*} rest=${url#*://} hp path host port hdrs="" request resp code
  hp=${rest%%/*}; path="/${rest#*/}"; [[ $rest == */* ]] || path=/
  host=${hp%:*}; port=${hp##*:}; [[ $hp == *:* ]] || { [[ $proto == https ]] && port=443 || port=80; }
  while (( $# )); do [[ $1 == -H ]] && { hdrs+="$2"$'\r\n'; shift; }; shift; done
  request="$m $path HTTP/1.0"$'\r\n'"Host: $hp"$'\r\n'"${hdrs}Connection: close"$'\r\n\r\n'
  if [[ $proto == https ]]; then
    have openssl || { echo 000; return; }
    resp=$(printf '%s' "$request" | timeout "${REQ_MT:-8}" openssl s_client -quiet -connect "$host:$port" -servername "$host" 2>/dev/null)
  else
    resp=$(timeout "${REQ_MT:-8}" bash -c 'exec 3<>"/dev/tcp/$1/$2" || exit 1; printf "%s" "$3" >&3; cat <&3' _ "$host" "$port" "$request" 2>/dev/null)
  fi
  [[ -n $resp ]] || { echo 000; return; }
  code=$(head -n1 <<<"$resp" | awk '{print $2}')
  printf '%s' "${resp%%$'\r\n\r\n'*}" > "$out.h" 2>/dev/null
  printf '%s' "${resp#*$'\r\n\r\n'}" > "$out"
  echo "${code:-000}"
}

# JSON -> "path<TAB>value" lines (mawk-safe; no jq/python needed). Empty containers print [] / {}.
JFLAT_AWK='
{ s = s $0 "\n" }
function pth(maxd,   d, p) { p = ""; for (d = 1; d <= maxd; d++) { if (ty[d] == "o") { if (ky[d] != "") p = p (p == "" ? "" : ".") ky[d] } else p = p "[" ix[d] "]" } return p }
function emit(v) { had[dp] = 1; gsub(/\\\//, "/", v); gsub(/\\"/, "\"", v); gsub(/\t/, " ", v); print pth(dp) "\t" v }
END {
  n = length(s); i = 1; dp = 0; ek = 0
  while (i <= n) {
    c = substr(s, i, 1)
    if (c == "{" || c == "[") { if (dp > 0) had[dp] = 1; dp++; ty[dp] = (c == "{") ? "o" : "a"; ky[dp] = ""; ix[dp] = 0; had[dp] = 0; ek = (c == "{"); i++; continue }
    if (c == "}" || c == "]") { if (!had[dp] && dp > 1) print pth(dp - 1) "\t" (ty[dp] == "a" ? "[]" : "{}"); dp--; i++; continue }
    if (c == ",") { if (ty[dp] == "a") ix[dp]++; else ek = 1; i++; continue }
    if (c == ":") { ek = 0; i++; continue }
    if (c == " " || c == "\t" || c == "\n" || c == "\r") { i++; continue }
    if (c == "\"") {
      j = i + 1; st = ""
      while (j <= n) { ch = substr(s, j, 1); if (ch == "\\") { st = st substr(s, j, 2); j += 2; continue } if (ch == "\"") break; st = st ch; j++ }
      i = j + 1
      if (ty[dp] == "o" && ek) { ky[dp] = st; continue }
      emit(st); continue
    }
    j = i; while (j <= n && index(",}] \t\r\n", substr(s, j, 1)) == 0) j++
    emit(substr(s, i, j - i)); i = j
  }
}'
jflat() { awk "$JFLAT_AWK" "$@"; }
jget()  { jflat | awk -F'\t' -v k="$1" '$1 == k { print $2; exit }'; }
jarr()  { jflat | awk -F'\t' -v k="$1" 'substr($1, 1, length(k) + 1) == k "[" && substr($1, length(k) + 2) ~ /^[0-9]+\]$/ { print $2 }'; }
xml_vals() { grep -oE "<$1>[^<]*</$1>" "$2" 2>/dev/null | sed -E "s#</?$1>##g"; }
xml_val()  { xml_vals "$1" "$2" | head -n1; }

save_secret() { # name content  (only with -k)
  [[ -n $TOKEN_DIR ]] || return 0
  mkdir -p "$TOKEN_DIR" 2>/dev/null && chmod 700 "$TOKEN_DIR"
  local f; f="$TOKEN_DIR/$(hostname)_$1"
  printf '%s\n' "$2" > "$f" && chmod 600 "$f" && note "saved to $f"
}

# ═══════════════════════════════════════════════════════════════════════════════ DNS (raw packets)
# dns_q SERVER NAME [udp|tcp] -> "rcode first-A-record"; exit 0 only for a genuine reply (ID + QR bit match)
dns_q() {
  local srv=$1 name=$2 proto=${3:-udp} id=$(( (RANDOM << 1 ^ RANDOM) & 0xFFFF )) f=$TMPD/dq.$BASHPID.$RANDOM ih il hx l len out rc i ip=""
  local -a labels b
  IFS=. read -r -a labels <<<"$name"
  printf -v ih '%02x' $(( id >> 8 )); printf -v il '%02x' $(( id & 255 ))
  { printf "\\x$ih\\x$il\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00"
    for l in "${labels[@]}"; do printf -v hx '%02x' "${#l}"; printf "\\x$hx%s" "$l"; done
    printf '\x00\x00\x01\x00\x01'; } > "$f"
  if [[ $proto == tcp ]]; then
    len=$(wc -c < "$f"); printf -v hx '\\x%02x\\x%02x' $(( len >> 8 )) $(( len & 255 ))
    { printf "$hx"; cat "$f"; } > "$f.t"; cat "$f.t" > "$f"
  fi
  out=$(timeout 4 bash -c 'exec 3<>"/dev/$1/$2/53" || exit 1; cat "$3" >&3; dd bs=4096 count=1 <&3 2>/dev/null' _ "$proto" "$srv" "$f" 2>/dev/null | od -An -v -tx1)
  read -r -a b <<<"$(tr '\n' ' ' <<<"$out")"
  [[ $proto == tcp ]] && b=("${b[@]:2}")
  (( ${#b[@]} >= 12 )) || return 1
  [[ ${b[0]}${b[1]} == "$ih$il" ]] || return 1
  (( 16#${b[2]} & 128 )) || return 1
  rc=$(( 16#${b[3]} & 15 ))
  for (( i = 12; i + 13 < ${#b[@]}; i++ )); do
    if [[ ${b[i]}${b[i+1]}${b[i+2]}${b[i+3]} == 00010001 && ${b[i+8]}${b[i+9]} == 0004 ]]; then
      ip="$(( 16#${b[i+10]} )).$(( 16#${b[i+11]} )).$(( 16#${b[i+12]} )).$(( 16#${b[i+13]} ))"; break
    fi
  done
  echo "$rc $ip"
}
# rslv NAME -> IPv4 via the system resolver, falling back to a public resolver if direct DNS works
rslv() {
  local n=$1 ip r
  valid_ip "$n" && { echo "$n"; return 0; }
  ip=$(timeout 4 getent ahostsv4 "$n" 2>/dev/null | awk 'NR == 1 { print $1 }')
  if [[ -z $ip && -n ${DNS_DIRECT:-} ]]; then r=$(dns_q "$DNS_DIRECT" "$n" udp) && ip=${r#* }; fi
  [[ -n $ip ]] && { echo "$ip"; return 0; }
  return 1
}

# ═══════════════════════════════════════════════════════════════════════════════ metadata service
imds_get() { # PATH [HEADER] -> body, exit 0 only on HTTP 200
  local f=$TMPD/imds.$BASHPID.$RANDOM code; local -a h=()
  [[ -n ${2:-} ]] && h=(-H "$2")
  code=$(REQ_CT=2 REQ_MT=6 req "$f" GET "http://$IMDS$1" "${h[@]}")
  [[ $code == 200 ]] || return 1
  cat "$f"
}
azmd()  { imds_get "/metadata/instance/$1?api-version=2021-02-01&format=text" "Metadata: true"; }
awsmd() { if [[ -n ${AWS_IMDS_TOKEN:-} ]]; then imds_get "/latest/$1" "X-aws-ec2-metadata-token: $AWS_IMDS_TOKEN"; else imds_get "/latest/$1"; fi; }
aws_token() {
  local f=$TMPD/tok.$RANDOM code
  code=$(REQ_CT=2 REQ_MT=4 req "$f" PUT "http://$IMDS/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
  [[ $code == 200 ]] && cat "$f"
}
az_token() { # RESOURCE [CLIENT_ID] -> token JSON (or the error JSON)
  local f=$TMPD/azt.$BASHPID.$RANDOM q
  q="/metadata/identity/oauth2/token?api-version=2018-02-01&resource=$(uri_enc "$1")${2:+&client_id=$2}"
  REQ_CT=2 REQ_MT=15 req "$f" GET "http://$IMDS$q" -H "Metadata: true" >/dev/null
  cat "$f" 2>/dev/null
}
jwt_payload() {
  local p=${1#*.}; p=${p%%.*}; p=${p//-/+}; p=${p//_//}
  case $(( ${#p} % 4 )) in 2) p+='==' ;; 3) p+='=' ;; esac
  printf '%s' "$p" | base64 -d 2>/dev/null
}

# ═══════════════════════════════════════════════════════════════════════════════ AWS SigV4 (openssl)
hmac_hex()   { printf '%s' "$2" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$1" -r 2>/dev/null | awk '{print $1}'; }
sha256_hex() { printf '%s' "$1" | openssl dgst -sha256 -r 2>/dev/null | awk '{print $1}'; }
# aws_call SERVICE REGION HOST CANONICAL_QUERY OUTFILE  -> sets AWS_CODE (query params must already be sorted+encoded)
aws_call() {
  local svc=$1 reg=$2 host=$3 qs=$4 out=$5 amzdate day sh ch creq scope sts k sig url
  amzdate=$(date -u +%Y%m%dT%H%M%SZ); day=${amzdate%%T*}
  sh="host;x-amz-date"; ch="host:$host"$'\n'"x-amz-date:$amzdate"$'\n'
  if [[ -n ${AWS_TOK:-} ]]; then sh+=";x-amz-security-token"; ch+="x-amz-security-token:$AWS_TOK"$'\n'; fi
  creq="GET"$'\n'"/"$'\n'"$qs"$'\n'"$ch"$'\n'"$sh"$'\n'"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  scope="$day/$reg/$svc/aws4_request"
  sts="AWS4-HMAC-SHA256"$'\n'"$amzdate"$'\n'"$scope"$'\n'"$(sha256_hex "$creq")"
  k=$(printf '%s' "AWS4$AWS_SK" | od -An -v -tx1 | tr -d ' \n')
  k=$(hmac_hex "$k" "$day"); k=$(hmac_hex "$k" "$reg"); k=$(hmac_hex "$k" "$svc"); k=$(hmac_hex "$k" aws4_request)
  sig=$(hmac_hex "$k" "$sts")
  local -a h=(-H "X-Amz-Date: $amzdate" -H "Authorization: AWS4-HMAC-SHA256 Credential=$AWS_AK/$scope, SignedHeaders=$sh, Signature=$sig")
  [[ -n ${AWS_TOK:-} ]] && h+=(-H "X-Amz-Security-Token: $AWS_TOK")
  url="${AWS_EP:-https://$host}/?$qs"
  AWS_CODE=$(REQ_CT=4 REQ_MT=10 req "$out" GET "$url" "${h[@]}")
}

# ═══════════════════════════════════════════════════════════════════════════════ 1. who & where
detect_cloud() {
  CLOUD=none; AWS_IMDS_TOKEN=""
  DMI_VENDOR=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)
  local bios hv
  bios=$(cat /sys/class/dmi/id/bios_vendor 2>/dev/null); hv=$(cat /sys/hypervisor/uuid 2>/dev/null)
  [[ $(REQ_CT=2 REQ_MT=3 req /dev/null GET "http://$IMDS/") == 000 ]] && return
  if [[ $DMI_VENDOR == *Amazon* || $bios == *Amazon* || $hv == ec2* ]]; then aws_detect || azure_detect
  else azure_detect || aws_detect; fi
}
azure_detect() { [[ -n $(azmd compute/vmId) ]] && CLOUD=azure; }
aws_detect() {
  AWS_IMDS_TOKEN=$(aws_token)
  if [[ -n $AWS_IMDS_TOKEN || -n $(imds_get /latest/meta-data/instance-id) ]]; then CLOUD=aws; return 0; fi
  return 1
}

azure_meta() {
  local tags offer sku idinfo i j mac addr pfx p; local -a priv pub
  AZ_SUB=$(azmd compute/subscriptionId);  AZ_RG=$(azmd compute/resourceGroupName); AZ_VM=$(azmd compute/name)
  AZ_LOC=$(azmd compute/location);        AZ_SIZE=$(azmd compute/vmSize);          AZ_ZONE=$(azmd compute/zone)
  AZ_VMID=$(azmd compute/vmId);           AZ_ENV=$(azmd compute/azEnvironment);    AZ_VMSS=$(azmd compute/vmScaleSetName)
  tags=$(azmd compute/tags); offer=$(azmd compute/storageProfile/imageReference/offer); sku=$(azmd compute/storageProfile/imageReference/sku)
  idinfo=$(imds_get "/metadata/identity/info?api-version=2018-02-01" "Metadata: true")
  AZ_TENANT=$(jget tenantId <<<"$idinfo")
  KVW=20
  kv "Platform"       "${C_B}Microsoft Azure${C_R} (${AZ_ENV:-AzurePublicCloud})"
  kv "Tenant"         "${AZ_TENANT:-${C_GRY}not exposed yet (needs a managed identity) - retried in the identities section${C_R}}"
  kv "Subscription"   "$AZ_SUB"
  kv "Resource group" "$AZ_RG"
  kv "VM"             "$AZ_VM ${C_GRY}($AZ_SIZE · $AZ_LOC${AZ_ZONE:+ · zone $AZ_ZONE}${AZ_VMSS:+ · scale set $AZ_VMSS})${C_R}"
  kv "Image"          "${offer:-custom/unknown}${sku:+ / $sku}"
  kv "VM ID"          "$AZ_VMID"
  [[ -n $tags ]] && kv "Tags" "${tags//;/, }"
  AZ_TAGS=$tags; AZ_IMAGE="${offer}${sku:+ / $sku}"
  for (( i = 0; i < 8; i++ )); do
    mac=$(azmd "network/interface/$i/macAddress") || break
    priv=(); pub=()
    for (( j = 0; j < 32; j++ )); do
      addr=$(azmd "network/interface/$i/ipv4/ipAddress/$j/privateIpAddress") || break
      priv+=("$addr"); p=$(azmd "network/interface/$i/ipv4/ipAddress/$j/publicIpAddress"); [[ -n $p ]] && pub+=("$p")
    done
    addr=$(azmd "network/interface/$i/ipv4/subnet/0/address"); pfx=$(azmd "network/interface/$i/ipv4/subnet/0/prefix")
    (( i == 0 )) && AZ_SUBNET="$addr/$pfx"
    if (( ${#pub[@]} )); then AZ_PUBIP+="${pub[*]} "; finding INFO "Public IP on Azure NIC $i: ${pub[*]}"; fi
    kv "NIC $i" "$(join_by ', ' "${priv[@]}") in ${C_B}$addr/$pfx${C_R} · MAC $(fmt_mac "$mac") · public IP: ${pub[*]:-none}"
    J_AZNIC+=("$(jo index n "$i" mac s "$(fmt_mac "$mac")" private_ips r "$(ja s "${priv[@]}")" public_ips r "$(ja s "${pub[@]}")" subnet s "$addr/$pfx")")
  done
  printf '\n   %sScope row (source):%s  %stenant %s / subscription %s / subnet %s%s\n' "$C_B" "$C_R" "$C_CYN" "${AZ_TENANT:-?}" "$AZ_SUB" "${AZ_SUBNET:-?}" "$C_R"
}

aws_meta() {
  local doc parn macs mac b dev eni vpc sid scidr vcidr sgs sgids ips; local -a _vc _sg _sgi _ip
  AWS_V1=0; imds_get /latest/meta-data/instance-id >/dev/null && AWS_V1=1
  AWS_IID=$(awsmd meta-data/instance-id); AWS_TYPE=$(awsmd meta-data/instance-type); AWS_AMI=$(awsmd meta-data/ami-id)
  AWS_AZ=$(awsmd meta-data/placement/availability-zone); AWS_REGION=$(awsmd meta-data/placement/region)
  [[ -z $AWS_REGION && -n $AWS_AZ ]] && AWS_REGION=${AWS_AZ%[a-z]}
  doc=$(awsmd dynamic/instance-identity/document); AWS_ACCOUNT=$(jget accountId <<<"$doc")
  [[ -z $AWS_REGION ]] && AWS_REGION=$(jget region <<<"$doc")
  AWS_PUBIP=$(awsmd meta-data/public-ipv4)
  parn=$(awsmd meta-data/iam/info | jget InstanceProfileArn)
  AWS_PROFILE_ARN=$parn; AWS_NAME=$(awsmd meta-data/tags/instance/Name 2>/dev/null)
  KVW=20
  kv "Platform"    "${C_B}Amazon Web Services${C_R}"
  kv "Account"     "$AWS_ACCOUNT"
  kv "Region / AZ" "$AWS_REGION / $AWS_AZ"
  kv "Instance"    "$AWS_IID ${C_GRY}($AWS_TYPE · $AWS_AMI)${C_R}"
  macs=$(awsmd meta-data/network/interfaces/macs/)
  for mac in $macs; do
    mac=${mac%/}; b="meta-data/network/interfaces/macs/$mac"
    dev=$(awsmd "$b/device-number"); eni=$(awsmd "$b/interface-id"); vpc=$(awsmd "$b/vpc-id"); sid=$(awsmd "$b/subnet-id")
    scidr=$(awsmd "$b/subnet-ipv4-cidr-block")
    mapfile -t _vc < <(awsmd "$b/vpc-ipv4-cidr-blocks"); mapfile -t _sg < <(awsmd "$b/security-groups")
    mapfile -t _sgi < <(awsmd "$b/security-group-ids"); mapfile -t _ip < <(awsmd "$b/local-ipv4s")
    vcidr=$(join_by , "${_vc[@]}"); sgs=$(join_by , "${_sg[@]}"); sgids=$(join_by , "${_sgi[@]}"); ips=$(join_by , "${_ip[@]}")
    if [[ ${dev:-0} == 0 || -z ${AWS_VPC:-} ]]; then AWS_VPC=$vpc; AWS_SUBNET=$sid; AWS_SUBNET_CIDR=$scidr; AWS_VPC_CIDRS=$vcidr; fi
    kv "ENI ${dev:-?}" "$eni · ${ips//,/, } in ${C_B}$scidr${C_R} ($sid) · $vpc (${vcidr//,/, })"
    kv "  security groups" "${sgs//,/, } ${C_GRY}(${sgids//,/, })${C_R}"
    J_AWSENI+=("$(jo device s "$dev" eni s "$eni" ips r "$(ja s "${_ip[@]}")" subnet_id s "$sid" subnet_cidr s "$scidr" vpc_id s "$vpc" \
                  vpc_cidrs r "$(ja s "${_vc[@]}")" security_groups r "$(ja s "${_sg[@]}")" security_group_ids r "$(ja s "${_sgi[@]}")")")
  done
  kv "Public IP"   "${AWS_PUBIP:-none}"
  kv "IAM profile" "${parn:-none}"
  if (( AWS_V1 )); then
    kv "IMDS" "${C_RED}IMDSv1 ENABLED${C_R} - token-less metadata requests are answered (SSRF -> credential theft)"
    finding MED "AWS IMDSv1 enabled on $AWS_IID (token-less metadata access)"
  else kv "IMDS" "${C_GRN}IMDSv2 enforced${C_R}"; fi
  [[ -n $AWS_PUBIP ]] && finding INFO "Public IPv4 attached to $AWS_IID: $AWS_PUBIP"
  printf '\n   %sScope row (source):%s  %saccount %s / %s / subnet %s (%s)%s\n' "$C_B" "$C_R" "$C_CYN" "$AWS_ACCOUNT" "${AWS_VPC:-?}" "${AWS_SUBNET_CIDR:-?}" "${AWS_SUBNET:-?}" "$C_R"
}

sec_where() {
  hdr "WHO & WHERE AM I"
  sub "Host"
  local os fq
  os=$( . /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-unknown}" )
  fq=$(timeout 2 hostname -f 2>/dev/null)
  KVW=20
  [[ $fq == "$(hostname)" ]] && fq=""
  RUN_OS=$os; RUN_KERNEL=$(uname -r); RUN_FQDN=$fq
  kv "Hostname" "$(hostname)${fq:+  ${C_GRY}(fqdn $fq)${C_R}}"
  kv "OS"       "$os · kernel $(uname -r) · $(uname -m)"
  kv "Uptime"   "$(uptime -p 2>/dev/null | sed 's/^up //')"
  kv "User"     "$(id -un) (uid $(id -u)) · groups: $(id -Gn 2>/dev/null | tr ' ' ',')"
  if (( EUID == 0 )); then kv "Privilege" "${C_GRN}root${C_R}"
  elif sudo -n true 2>/dev/null; then kv "Privilege" "${C_YEL}not root, but passwordless sudo works${C_R} - re-run with sudo for full coverage"
  else kv "Privilege" "${C_YEL}unprivileged${C_R} - firewall rules, other users' creds and process names will be partial"; fi
  sub "Cloud platform"
  prog "Querying the instance metadata service"
  detect_cloud
  prog_clear
  case $CLOUD in
    azure) azure_meta ;;
    aws)   aws_meta ;;
    *)     none "No Azure/AWS metadata service answered on $IMDS (DMI vendor: ${DMI_VENDOR:-unknown})" ;;
  esac
  sec_done
}

# ═══════════════════════════════════════════════════════════════════════════════ 2. full metadata dump
aws_leaf() {
  local p=$1 v fl
  case $p in
    iam/security-credentials/*|identity-credentials/*/security-credentials/*)
      v=$(awsmd "meta-data/$p")
      printf '%s\t%s\n' "$p" "<credentials masked · AccessKeyId $(mask "$(jget AccessKeyId <<<"$v")") · expires $(jget Expiration <<<"$v")>"
      return ;;
  esac
  v=$(awsmd "meta-data/$p" | tr -d '\0\r')
  if [[ $v == \{* || $v == \[* ]]; then
    fl=$(jflat <<<"$v")
    if [[ -n $fl ]]; then sed "s|^|$p.|" <<<"$fl"; else printf '%s\t%s\n' "$p" "$(tr -s ' \n\t' ' ' <<<"$v" | sed 's/ *$//')"; fi
    return
  fi
  [[ $v == *$'\n'* ]] && v=$(paste -sd, <<<"$v" | sed 's/,/, /g')
  printf '%s\t%s\n' "$p" "$v"
}
aws_walk() { # depth-first walk of /latest/meta-data/
  local p=$1 list item
  AW_N=$(( AW_N + 1 )); (( AW_N < 800 )) || return 0
  list=$(awsmd "meta-data/$p") || return 0
  while IFS= read -r item; do
    [[ -n $item ]] || continue
    if [[ $p == public-keys/ && $item =~ ^([0-9]+)=(.*)$ ]]; then
      printf '%s\t%s\n' "public-keys/${BASH_REMATCH[1]}/key-name" "${BASH_REMATCH[2]}"
      aws_walk "public-keys/${BASH_REMATCH[1]}/"
      continue
    fi
    if [[ $item == */ ]]; then aws_walk "$p$item"; else aws_leaf "$p$item"; fi
  done <<<"$list"
}
aws_dump() {
  local doc x ud=$TMPD/aws_ud
  AW_N=0
  aws_walk ""
  doc=$(awsmd dynamic/instance-identity/document) && jflat <<<"$doc" | sed 's/^/identity-document./'
  for x in pkcs7 signature rsa2048; do awsmd "dynamic/instance-identity/$x" >/dev/null && printf 'identity-document/%s\t%s\n' "$x" "<signed blob - omitted>"; done
  x=$(awsmd dynamic/fws/instance-monitoring) && printf 'dynamic/fws/instance-monitoring\t%s\n' "$x"
  awsmd user-data > "$ud" 2>/dev/null
  if [[ -s $ud ]]; then printf 'user-data\t<%s bytes - scanned in the identities section>\n' "$(wc -c < "$ud")"; else printf 'user-data\t(none)\n'; fi
}
azure_dump() {
  local vers v f=$TMPD/azinst.json lb idi
  vers=$(imds_get "/metadata/versions" "Metadata: true" | jarr apiVersions | grep -vi preview | sort)
  v=$(tail -n1 <<<"$vers"); [[ -n $v ]] || v=2021-02-01
  if ! imds_get "/metadata/instance?api-version=$v" "Metadata: true" > "$f"; then
    v=2021-02-01; imds_get "/metadata/instance?api-version=$v" "Metadata: true" > "$f"
  fi
  printf 'imds.apiVersion\t%s\n' "$v"
  jflat < "$f" | awk -F'\t' 'BEGIN { OFS = "\t" } $1 == "compute.userData" && $2 != "" { $2 = "<" length($2) " chars of base64 - decoded + scanned in the identities section>" } { print }'
  lb=$(imds_get "/metadata/loadbalancer?api-version=2020-10-01" "Metadata: true") && jflat <<<"$lb" | sed 's/^/loadbalancer./'
  idi=$(imds_get "/metadata/identity/info?api-version=2018-02-01" "Metadata: true") && jflat <<<"$idi" | sed 's/^/identity./'
  [[ -n $vers ]] && printf 'imds.supportedVersions\t%s\n' "$(paste -sd, <<<"$vers" | sed 's/,/, /g')"
}
sec_metadata() {
  hdr "INSTANCE METADATA (IMDS)"
  if (( ! DO_DUMP )); then none "Skipped (-M)"; sec_done; return; fi
  local f=$TMPD/md.tsv; : > "$f"
  case $CLOUD in
    azure) prog "Pulling every Azure IMDS document"; azure_dump > "$f" ;;
    aws)   prog "Walking the AWS meta-data tree"; aws_dump > "$f" ;;
    *)     none "No metadata service - nothing to dump"; sec_done; return ;;
  esac
  prog_clear
  info "$(grep -c . "$f") fields · credential leaves are masked (handled in the identities section)"
  printf '\n'
  mdump < "$f"
  sec_done
}

# ═══════════════════════════════════════════════════════════════════════════════ 3. network config
dns_label() {
  local s=$1 b
  case $s in
    168.63.129.16)   echo "Azure-provided DNS (WireServer)"; return ;;
    169.254.169.253) echo "AWS Route 53 Resolver (link-local)"; return ;;
    127.0.0.53)      echo "systemd-resolved stub"; return ;;
    127.*|::1)       echo "local resolver"; return ;;
  esac
  if [[ $CLOUD == aws && -n ${AWS_VPC_CIDRS:-} ]]; then
    b=${AWS_VPC_CIDRS%%,*}; ip2int_v "${b%/*}"
    [[ $s == "$(int2ip $(( INT + 2 )))" ]] && { echo "AWS Route 53 Resolver (VPC base +2)"; return; }
  fi
  if is_private "$s"; then echo "custom private DNS server"; else echo "public resolver - direct internet DNS"; fi
}
sec_network() {
  hdr "NETWORK CONFIGURATION"
  local idx name rest state mtu mac v4 v6 note d l dev cidr
  local -a rows=("$(row INTERFACE STATE MAC MTU IPv4 'IPv6 (global)' NOTE)")
  LOCAL_NETS=(); SELF_IPS=" "
  while read -r _ dev _ cidr _; do
    SELF_IPS+="${cidr%/*} "
    [[ ${dev%@*} == lo ]] || LOCAL_NETS+=("$(norm_cidr "$cidr")")
  done < <(ip -o -4 addr show 2>/dev/null)
  sub "Interfaces"
  while read -r idx name rest; do
    name=${name%:}; name=${name%@*}
    [[ $name == lo ]] && continue
    state="?"; mtu="?"; mac="-"; note=""
    [[ $rest =~ mtu\ ([0-9]+) ]] && mtu=${BASH_REMATCH[1]}
    [[ $rest =~ state\ ([A-Z]+) ]] && state=${BASH_REMATCH[1]}
    [[ $rest =~ link/ether\ ([0-9a-f:]+) ]] && mac=${BASH_REMATCH[1]}
    [[ $rest == *SLAVE* ]] && note="VF/bond member (Azure accelerated networking?)"
    [[ $name =~ ^(docker|br-|veth|virbr|cni|flannel|cali|vxlan|lxc|lxd|kube|cilium|weave) ]] && note="container/virtual"
    v4=$(ip -o -4 addr show dev "$name" 2>/dev/null | awk '{print $4}' | paste -sd, -)
    v6=$(ip -o -6 addr show dev "$name" scope global 2>/dev/null | awk '{print $4}' | paste -sd, -)
    J_IF+=("$(jo name s "$name" state s "$state" mac s "$mac" mtu n "$mtu" ipv4 r "$(ja s ${v4//,/ })" ipv6 r "$(ja s ${v6//,/ })" note s "$note")")
    case $state in UP) state="${C_GRN}UP${C_R}" ;; DOWN) state="${C_RED}DOWN${C_R}" ;; esac
    rows+=("$(row "$name" "$state" "$mac" "$mtu" "${v4:--}" "${v6:--}" "$note")")
  done < <(ip -o link show 2>/dev/null)
  tbl "${rows[@]}"

  sub "Default routes"
  KVW=10
  d=$(ip -4 route show default 2>/dev/null)
  if [[ -n $d ]]; then while read -r l; do kv "IPv4" "$l"; done <<<"$d"
  else warn "No IPv4 default route - only explicitly routed prefixes are reachable"; fi
  d=$(ip -6 route show default 2>/dev/null)
  [[ -n $d ]] && while read -r l; do kv "IPv6" "$l"; done <<<"$d"
  DEF_GW=$(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit } }')
  DEF_DEV=$(ip -4 route show default 2>/dev/null | awk '{ for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')

  sub "DNS"
  KVW=16
  local -a ns=(); local stub search s lab resp
  stub=$(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf 2>/dev/null | paste -sd, -)
  [[ -r /run/systemd/resolve/resolv.conf ]] && mapfile -t ns < <(awk '$1 == "nameserver" { print $2 }' /run/systemd/resolve/resolv.conf)
  (( ${#ns[@]} )) || mapfile -t ns < <(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf 2>/dev/null)
  kv "resolv.conf" "${stub:-none}$( [[ $stub == 127.0.0.53 ]] && printf ' %s(systemd-resolved stub)%s' "$C_GRY" "$C_R")"
  search=$(awk '$1 == "search" || $1 == "domain" { for (i = 2; i <= NF; i++) print $i }' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null | sort -u | paste -sd' ' -)
  [[ -n $search ]] && kv "Search domains" "$search"
  NET_SEARCH=$search
  for s in "${ns[@]}"; do
    [[ $s == 127.0.0.53 ]] && continue
    lab=$(dns_label "$s")
    local ans=0 rcn=""
    if valid_ip "$s"; then
      if resp=$(dns_q "$s" example.com udp); then ans=1; rcn=$(rcode_name "${resp%% *}"); resp="${C_GRN}answers${C_R} ($rcn for example.com)"; else resp="${C_RED}no answer${C_R}"; fi
    else resp="${C_GRY}IPv6, not probed${C_R}"; fi
    kv "Upstream" "$s ${C_GRY}$lab${C_R} · $resp"
    J_DNS+=("$(jo ip s "$s" type s "$lab" answers b "$ans" rcode s "$rcn")")
    [[ $lab == custom* ]] && ! in_local "$s" && HINTS+=("$s|custom DNS server")
  done

  local hosts
  hosts=$(grep -vE '^[[:space:]]*(#|$)' /etc/hosts 2>/dev/null | grep -vE '^[[:space:]]*(127\.|::1|fe00:|ff0[0-9]:)')
  if [[ -n $hosts ]]; then
    sub "/etc/hosts" "(non-loopback entries)"
    while read -r l; do
      printf '   %s\n' "$l"
      s=${l%%[[:space:]]*}; valid_ip "$s" && ! in_local "$s" && [[ $SELF_IPS != *" $s "* ]] && HINTS+=("$s|/etc/hosts entry")
    done <<<"$hosts"
  fi

  sub "Proxy configuration"
  local v val found=0 x
  PROXY_URL=""
  for v in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY; do
    val=${!v:-}; [[ -n $val ]] || continue
    kv "env $v" "$(redact_url "$val")"; found=1
    [[ $v != [nN][oO]_* && -z $PROXY_URL ]] && PROXY_URL=$val
  done
  while read -r l; do
    [[ -n $l ]] || continue
    kv "/etc/environment" "$(redact_url "$l")"; found=1
    [[ $l != [nN][oO]_* && -z $PROXY_URL ]] && PROXY_URL=${l#*=} && PROXY_URL=${PROXY_URL//[\"\']/}
  done < <(grep -iE '^[[:space:]]*(https?|all|no)_proxy=' /etc/environment 2>/dev/null)
  while read -r l; do
    [[ -n $l ]] || continue
    kv "apt" "$(redact_url "$l")"; found=1
    x=$(grep -oE 'https?://[^";[:space:]]+' <<<"$l" | head -n1)
    [[ -z $PROXY_URL && -n $x ]] && PROXY_URL=$x
  done < <(grep -rhiE '^[^#]*Acquire::(https?|ftp)::Proxy' /etc/apt/apt.conf /etc/apt/apt.conf.d/ 2>/dev/null)
  x=$(grep -lisE '(https?|all)_proxy' /etc/profile.d/* 2>/dev/null | paste -sd' ' -)
  [[ -n $x ]] && { kv "profile.d" "proxy set in $x"; found=1; }
  for x in wpad ${search:+$(printf 'wpad.%s ' $search)}; do
    s=$(timeout 2 getent ahostsv4 "$x" 2>/dev/null | awk 'NR == 1 { print $1 }')
    [[ -n $s ]] && { warn "WPAD name resolves: $x -> $s (auto-proxy discovery is live)"; found=1; }
  done
  (( found )) || none "No proxy configured (env, /etc/environment, apt, profile.d, WPAD)"
  (( EUID == 0 )) && [[ -n ${SUDO_USER:-} ]] && note "sudo drops your shell's proxy env vars - system-wide settings above are what services use"

  sub "Other"
  KVW=16
  local fwd v6g
  fwd=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)
  if [[ $fwd == 1 ]]; then
    kv "IP forwarding" "${C_YEL}ENABLED${C_R} - this host will route packets for others"
    finding LOW "IPv4 forwarding enabled (host can route/pivot traffic)"
  else kv "IP forwarding" "disabled"; fi
  v6g=$(ip -o -6 addr show scope global 2>/dev/null | awk '{print $2 " " $4}' | paste -sd, -)
  kv "IPv6" "${v6g:-no global IPv6 address}"
  HAS_V6=0; [[ -n $v6g && -n $(ip -6 route show default 2>/dev/null) ]] && HAS_V6=1
  NET_FWD=$fwd; NET_V6=$v6g
  sec_done
}

# ═══════════════════════════════════════════════════════════════════════════════ 4. host discovery
declare -A EVID=() TTL=() PTR=() MAC=() DOPEN=() DRST=() SCANSEEN=()
declare -a SCAN_HOSTS=() RANGES=() RANGE_DESC=() RANGE_DEV=() RANGE_LOCAL=() SKIPPED=() R_SUM=()

build_ranges() {
  local -A seen=(); local dev cidr net p c d dv cd
  while read -r _ dev _ cidr _; do
    dev=${dev%@*}
    [[ $dev == lo || $dev =~ ^(docker|br-|veth|virbr|cni|flannel|cali|vxlan|lxc|lxd|kube|cilium|weave) ]] && continue
    net=$(norm_cidr "$cidr"); p=${net#*/}
    [[ -n ${seen[$net]:-} ]] && continue
    seen[$net]=1
    if (( p < MAX_PREFIX )); then SKIPPED+=("$net|local subnet on $dev is /$p, bigger than /$MAX_PREFIX (force with -m $p, or -t a /24 slice)"); continue; fi
    RANGES+=("$net"); RANGE_DESC+=("$dev · local subnet"); RANGE_DEV+=("$dev"); RANGE_LOCAL+=(1)
  done < <(ip -o -4 addr show scope global 2>/dev/null)
  for c in "${TARGETS[@]}"; do
    net=$(norm_cidr "$c"); p=${net#*/}
    [[ -n ${seen[$net]:-} ]] && continue
    seen[$net]=1
    if (( p < MAX_PREFIX )); then SKIPPED+=("$net|target is /$p, bigger than /$MAX_PREFIX (force with -m $p)"); continue; fi
    d=""
    while read -r _ dv _ cd _; do in_cidr "${net%/*}" "$(norm_cidr "$cd")" && d=${dv%@*}; done < <(ip -o -4 addr show scope global 2>/dev/null)
    RANGES+=("$net"); RANGE_DESC+=("-t target"); RANGE_DEV+=("$d"); RANGE_LOCAL+=(0)
  done
}

fmt_evid() {
  local e=" $1 " out=""
  if [[ $e == *" ICMP "* ]]; then out+="${C_GRN}ICMP${C_R} "; else out+="${C_GRY}·${C_R}    "; fi
  if [[ $e == *" TCP "* ]];  then out+="${C_CYN}TCP${C_R}  ";  else out+="${C_GRY}·${C_R}    "; fi
  if [[ $e == *" ARP "* ]];  then out+="${C_MAG}ARP${C_R}  ";  else out+="${C_GRY}·${C_R}    "; fi
  if [[ $e == *" DNS "* ]];  then out+="${C_BLU}DNS${C_R}";    else out+="${C_GRY}·${C_R}  "; fi
  printf '%s' "$out"
}
cap_list() { local -a a=("$@"); if (( ${#a[@]} > 8 )); then printf '%s +%d' "$(join_by , "${a[@]:0:8}")" $(( ${#a[@]} - 8 )); else join_by , "${a[@]}"; fi; }
host_details() {
  local ip=$1 t o; local -a out=()
  [[ -n ${2:-} ]] && out+=("cloud-reserved (gateway/DNS)")
  [[ -n ${PTR[$ip]:-} ]] && out+=("${PTR[$ip]}")
  if [[ -n ${TTL[$ip]:-} ]]; then
    t=${TTL[$ip]}
    if (( t <= 64 )); then out+=("ttl $t (Linux?)"); elif (( t <= 128 )); then out+=("ttl $t (Windows?)"); else out+=("ttl $t (network kit?)"); fi
  fi
  o=${DOPEN[$ip]:-}; [[ -n $o ]] && out+=("open $(cap_list $o)")
  o=${DRST[$ip]:-};  [[ -n $o ]] && out+=("rst $(cap_list $o)")
  [[ -n ${MAC[$ip]:-} ]] && out+=("mac ${MAC[$ip]}")
  join_by "  ·  " "${out[@]}"
}

discover_range() {
  local cidr=$1 desc=$2 dev=$3 islocal=$4
  local -a all=() ips=() live=(); local ip t p st m name base k dashed
  local n_icmp=0 n_tcp=0 n_arp=0 n_dns=0 n_syn=0 arp_note=""
  mapfile -t all < <(cidr_hosts "$cidr")
  for ip in "${all[@]}"; do [[ $SELF_IPS == *" $ip "* ]] || ips+=("$ip"); done
  sub "$cidr" "($desc · ${#ips[@]} addresses)"
  if (( ${#ips[@]} == 0 )); then
    none "Nothing to probe besides this host"
    J_DISC+=("$(jo range s "$cidr" kind s "$( (( islocal )) && echo local || echo target)" device s "$dev" probed n 0 live n 0 hosts r "[]")")
    return
  fi
  local -A reserved=()
  if (( islocal )) && [[ $CLOUD == azure || $CLOUD == aws ]]; then
    ip2int_v "${cidr%/*}"; base=$INT
    for k in 1 2 3; do reserved[$(int2ip $(( base + k )))]=1; done
  fi
  # 1. ICMP echo
  if (( PING_OK )); then
    prog "ICMP sweep of $cidr"
    while read -r ip t; do [[ -n $ip ]] || continue; EVID[$ip]+=" ICMP"; TTL[$ip]=$t; [[ -n ${reserved[$ip]:-} ]] || n_icmp=$(( n_icmp + 1 )); done < <(icmp_sweep "${ips[@]}")
  fi
  # 2. TCP SYN-ACK / RST on the discovery ports
  prog "TCP probe sweep of $cidr (${#ips[@]} hosts x $(wc -w <<<"$DISC_PORTS") ports)"
  while read -r ip p st; do
    case $st in open) DOPEN[$ip]+="$p " ;; closed) DRST[$ip]+="$p " ;; esac
  done < <(for ip in "${ips[@]}"; do for p in $DISC_PORTS; do printf '%s %s\n' "$ip" "$p"; done; done | tcp_sweep 2>/dev/null)
  for ip in "${ips[@]}"; do [[ -n ${DOPEN[$ip]:-}${DRST[$ip]:-} ]] && { EVID[$ip]+=" TCP"; [[ -n ${reserved[$ip]:-} ]] || n_tcp=$(( n_tcp + 1 )); }; done
  # 3. ARP / neighbour table (only meaningful on-link, and only if the fabric isn't faking replies)
  if [[ -n $dev ]]; then
    local -A nm=() cnt=(); local total=0 maxc=0 maxm=""
    while read -r ip m st; do
      in_cidr "$ip" "$cidr" || continue
      [[ $SELF_IPS == *" $ip "* ]] && continue
      nm[$ip]=$m; cnt[$m]=$(( ${cnt[$m]:-0} + 1 )); total=$(( total + 1 ))
    done < <(ip -4 neigh show dev "$dev" 2>/dev/null | awk '$2 == "lladdr" && $NF != "FAILED" && $NF != "INCOMPLETE" { print $1, $3, $NF }')
    for m in "${!cnt[@]}"; do (( cnt[$m] > maxc )) && { maxc=${cnt[$m]}; maxm=$m; }; done
    if (( total >= 4 && maxc > 3 && maxc * 2 > total )); then
      for ip in "${!nm[@]}"; do [[ ${nm[$ip]} == "$maxm" ]] && continue; MAC[$ip]=${nm[$ip]}; EVID[$ip]+=" ARP"; n_arp=$(( n_arp + 1 )); done
      arp_note="${C_YEL}ignored${C_R} - $maxc of $total IPs answered with one MAC ($maxm): the cloud fabric fakes ARP replies"
      (( n_arp )) && arp_note+=" ($n_arp other real MACs kept)"
    else
      for ip in "${!nm[@]}"; do MAC[$ip]=${nm[$ip]}; EVID[$ip]+=" ARP"; [[ -n ${reserved[$ip]:-} ]] || n_arp=$(( n_arp + 1 )); done
      arp_note="$n_arp entries with a real MAC$( (( ${#nm[@]} > n_arp )) && printf ' (+%d cloud-reserved)' $(( ${#nm[@]} - n_arp )))"
      [[ $CLOUD == aws ]] && (( n_arp )) && arp_note+=" ${C_GRY}(answered by the VPC fabric - normally means the IP is assigned, even behind SGs)${C_R}"
    fi
  else arp_note="${C_GRY}n/a - not on-link (ARP only works inside your own subnet)${C_R}"; fi
  # 4. Reverse DNS (Azure-provided DNS knows VM names inside the VNet; ip-a-b-c-d style names are synthetic)
  prog "Reverse DNS sweep of $cidr"
  while read -r ip name; do
    [[ -n $name && $name != "$ip" ]] || continue
    [[ $SELF_IPS == *" $ip "* ]] && continue
    dashed=${ip//./-}
    if [[ $name == *"$dashed"* ]]; then n_syn=$(( n_syn + 1 )); continue; fi
    PTR[$ip]=${name%.}; EVID[$ip]+=" DNS"; n_dns=$(( n_dns + 1 ))
  done < <(ptr_sweep "${ips[@]}")
  prog_clear
  KVW=18
  if (( PING_OK )); then kv "ICMP echo" "$n_icmp replied"; else kv "ICMP echo" "skipped (ping unusable)"; fi
  kv "TCP probe" "$n_tcp answered with SYN-ACK or RST"
  kv "ARP / neighbour" "$arp_note"
  kv "Reverse DNS" "$n_dns real PTR names$( (( n_syn )) && printf ' %s(+%d synthetic ip-a-b-c-d names ignored)%s' "$C_GRY" "$n_syn" "$C_R")"
  local -a rows=("$(row ADDRESS EVIDENCE DETAILS)"); local nlive=0
  for ip in "${ips[@]}"; do [[ -n ${EVID[$ip]:-} ]] && live+=("$ip"); done
  for ip in "${live[@]}"; do
    rows+=("$(row "$ip" "$(fmt_evid "${EVID[$ip]}")" "$(host_details "$ip" "${reserved[$ip]:-}")")")
    if [[ -z ${reserved[$ip]:-} ]]; then
      nlive=$(( nlive + 1 ))
      [[ -n ${SCANSEEN[$ip]:-} ]] || { SCAN_HOSTS+=("$ip"); SCANSEEN[$ip]=1; }
    fi
  done
  printf '\n'
  if (( ${#live[@]} )); then tbl "${rows[@]}"; else none "No live hosts found in $cidr"; fi
  R_SUM+=("$cidr|$nlive|$n_icmp|$n_tcp|$n_arp|$n_dns|$desc")
  local -a hj=()
  for ip in "${live[@]}"; do
    HOST_RANGE[$ip]=$cidr
    hj+=("$(jo ip s "$ip" evidence r "$(ja s ${EVID[$ip]})" reserved b "${reserved[$ip]:-0}" ptr s "${PTR[$ip]:-}" ttl n "${TTL[$ip]:-}" \
              mac s "${MAC[$ip]:-}" open r "$(ja n ${DOPEN[$ip]:-})" rst r "$(ja n ${DRST[$ip]:-})")")
  done
  J_DISC+=("$(jo range s "$cidr" kind s "$( (( islocal )) && echo local || echo target)" device s "$dev" probed n "${#ips[@]}" live n "$nlive" \
                 icmp n "$n_icmp" tcp n "$n_tcp" arp n "$n_arp" dns n "$n_dns" arp_note s "$arp_note" hosts r "$(ja r "${hj[@]}")")")
}

sec_discovery() {
  hdr "HOST DISCOVERY"
  PING_OK=0; have ping && ping -c 1 -W 1 -n 127.0.0.1 >/dev/null 2>&1 && PING_OK=1
  (( PING_OK )) || warn "ping is unusable as this user - ICMP sweep skipped"
  printf '   %sEvidence: ICMP = echo reply · TCP = SYN-ACK/RST on any of %d probe ports · ARP = neighbour entry with a real MAC · DNS = real PTR name%s\n' \
    "$C_GRY" "$(wc -w <<<"$DISC_PORTS")" "$C_R"
  build_ranges
  local s i
  for s in "${SKIPPED[@]}"; do warn "Skipped ${s%%|*}: ${s#*|}"; done
  if (( ${#RANGES[@]} == 0 )); then none "No ranges to sweep"; sec_done; return; fi
  for i in "${!RANGES[@]}"; do discover_range "${RANGES[i]}" "${RANGE_DESC[i]}" "${RANGE_DEV[i]}" "${RANGE_LOCAL[i]}"; done
  sec_done
}

# ═══════════════════════════════════════════════════════════════════════════════ 5. port scan
declare -A SOPEN=() SRST=() SFILT=() BANNER=()
sec_portscan() {
  hdr "PORT SCAN"
  if (( ! DO_SCAN )); then none "Skipped (-S)"; sec_done; return; fi
  if (( ${#SCAN_HOSTS[@]} == 0 )); then none "No live hosts to scan"; SCAN_SUM="no live hosts"; sec_done; return; fi
  local nh=${#SCAN_HOSTS[@]} np=${#PORTS[@]} total est ip p st k b o r w first lbl
  local -a quiet=() ol; local nopen=0 nhopen=0 nhrst=0
  total=$(( nh * np )); est=$(( (total + PAR - 1) / PAR * TCP_MS / 1000 + 1 ))
  info "$nh host(s) x $np ports ($PORT_DESC) = $total connects · worst case ~${est}s"
  prog "Scanning $total ports"
  while read -r ip p st; do
    case $st in
      open)   SOPEN[$ip]+="$p " ;;
      closed) SRST[$ip]+="$p " ;;
      *)      SFILT[$ip]=$(( ${SFILT[$ip]:-0} + 1 )) ;;
    esac
  done < <(for ip in "${SCAN_HOSTS[@]}"; do for p in "${PORTS[@]}"; do printf '%s %s\n' "$ip" "$p"; done; done | tcp_sweep 2>/dev/null)
  SCAN_DONE=1
  prog "Grabbing banners"
  while IFS=$'\t' read -r k b; do [[ -n $k ]] && BANNER[$k]=$b; done < <(for ip in "${!SOPEN[@]}"; do for p in ${SOPEN[$ip]}; do printf '%s %s\n' "$ip" "$p"; done; done | banner_sweep 2>/dev/null)
  prog_clear
  for ip in "${SCAN_HOSTS[@]}"; do
    if [[ -z ${SOPEN[$ip]:-}${SRST[$ip]:-} ]]; then quiet+=("$ip"); continue; fi
    sub "$ip" "${PTR[$ip]:-}"
    if [[ -n ${SOPEN[$ip]:-} ]]; then
      nhopen=$(( nhopen + 1 )); ol=(); w=0
      for p in ${SOPEN[$ip]}; do o="$p/$(svc "$p")"; ol+=("$o"); (( ${#o} > w )) && w=${#o}; done
      first=1
      for o in "${ol[@]}"; do
        p=${o%%/*}; nopen=$(( nopen + 1 ))
        if (( first )); then lbl="${C_GRN}${C_B}OPEN    ${C_R}"; first=0; else lbl="        "; fi
        printf '     %s  %-*s  %s%s%s\n' "$lbl" "$w" "$o" "$C_GRY" "${BANNER[$ip $p]:-}" "$C_R"
      done
    fi
    if [[ -n ${SRST[$ip]:-} ]]; then
      nhrst=$(( nhrst + 1 )); r=${SRST[$ip]% }
      local -a rl; read -r -a rl <<<"$r"
      if (( ${#rl[@]} > 14 )); then r="$(join_by ', ' "${rl[@]:0:14}") +$(( ${#rl[@]} - 14 )) more"; else r=$(join_by ', ' "${rl[@]}"); fi
      printf '     %s%sRST     %s  %s  %s(port reachable through the network, nothing listening)%s\n' "$C_YEL" "$C_B" "$C_R" "$r" "$C_GRY" "$C_R"
    fi
    printf '     %sFILTERED%s  %s ports (no answer)\n' "$C_GRY" "$C_R" "${SFILT[$ip]:-0}"
  done
  if (( ${#quiet[@]} )); then
    sub "No TCP answer on any of the $np ports"
    printf '%s\n' "$(join_by ', ' "${quiet[@]}")" | fold -s -w $(( W - 8 )) | sed 's/^/     /'
  fi
  printf '\n'
  info "$nopen open port(s) on $nhopen host(s) · $nhrst host(s) answered with RST (network path open) · ${#quiet[@]} silent"
  SCAN_SUM="$nopen open port(s) on $nhopen host(s) · $nhrst host(s) sent RST · ${#quiet[@]} silent"
  sec_done
}

# ═══════════════════════════════════════════════════════════════════════════════ 6. identities & creds
declare -a ID_SUMMARY=()
declare -A AZ_SEEN=() ROLE_CACHE=(
  [8e3af657-a8ff-443c-a75c-2fe8c4bcb635]="Owner" [b24988ac-6180-42a0-ab88-20f7382dd24c]="Contributor"
  [acdd72a7-3385-48ef-bd42-f606fba81ae7]="Reader" [18d7d88d-d35e-4fb5-a5c3-7773c20a72d9]="User Access Administrator"
  [f58310d9-a9f6-439a-9e8d-f62e7b41a168]="Role Based Access Control Administrator"
  [9980e02c-c2be-4d73-94e8-173b1dc7cf3c]="Virtual Machine Contributor" [4d97b98b-1d4f-4787-a291-c67834d212e7]="Network Contributor"
  [00482a5a-887f-4fb3-b363-3b7fe8e74483]="Key Vault Administrator" [4633458b-17de-408a-b874-0445c86b69e6]="Key Vault Secrets User"
  [b86a8fe4-44ce-4948-aee5-eccb2c155cd7]="Key Vault Secrets Officer" [17d1049b-9a84-46fb-8f53-869881c3d3ab]="Storage Account Contributor"
  [ba92f5b4-2d11-453d-a403-e96b0029c9fe]="Storage Blob Data Contributor" [b7e6dc6d-f1e8-4753-8033-0f276bb0955b]="Storage Blob Data Owner"
  [2a2b9908-6ea1-4ae2-8e65-a410df84e7d1]="Storage Blob Data Reader" [1c0163c0-47e6-4577-8991-ea5c82e286e4]="Virtual Machine Administrator Login"
  [fb879df8-f326-4884-b1cf-06f3ad86be52]="Virtual Machine User Login" [f1a07417-d97a-45cb-824c-7a7467783830]="Managed Identity Operator"
  [e40ec5ca-96e0-45a2-b4ff-59039f2c2b59]="Managed Identity Contributor" [7f951dda-4ed3-4680-a7ca-43fe172d538d]="AcrPull"
  [8311e382-0749-4cb8-b61a-304f252e45ec]="AcrPush"
)
declare -A ENTRA_ROLES=(
  [62e90394-69f5-4237-9190-012177145e10]="Global Administrator" [e8611ab8-c189-46e8-94e1-60213ab1f814]="Privileged Role Administrator"
  [7be44c8a-adaf-4e2a-84d6-ab2649e08a13]="Privileged Authentication Administrator" [9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3]="Application Administrator"
  [158c047a-c907-4556-b7ef-446551a6b5f7]="Cloud Application Administrator" [fe930be7-5e62-47db-91af-98c3a49a38b1]="User Administrator"
  [194ae4cb-b126-40b2-bd5b-6091b380977d]="Security Administrator" [f2ef992c-3afb-46b9-b7cf-a126ee74c451]="Global Reader"
  [88d8e3e3-8f55-4a1e-953a-9b9898b8876b]="Directory Readers" [9360feb5-f418-4baa-8175-e2a00bac4301]="Directory Writers"
  [29232cdf-9323-42fd-ade2-1d097af3e4de]="Exchange Administrator" [f28a1f50-f6e7-4571-818b-6a12f2af6b6c]="SharePoint Administrator"
  [3a2c62db-5318-420d-8d74-23affee5d9d5]="Intune Administrator" [b1be1c3e-b65d-4f19-8427-f6fa0d97feb9]="Conditional Access Administrator"
  [729827e3-9c14-49f7-bb1b-9608f156bbb8]="Helpdesk Administrator" [c4e39bd9-1100-46d3-8c65-fb160da0071f]="Authentication Administrator"
  [8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2]="Hybrid Identity Administrator" [fdd7a751-b60b-444a-984c-02652fe8fa1c]="Groups Administrator"
  [5d6b6bb7-de71-4623-b4af-96380a352509]="Security Reader" [7698a772-787b-4ac8-901f-60d6b08affd2]="Cloud Device Administrator"
  [966707d0-3269-4727-9be2-8c3a10f19b9d]="Password Administrator" [d29b2b05-8046-44ba-8758-1e26182fcf32]="Directory Synchronization Accounts"
)

arm_get() { ARM_CODE=$(REQ_CT=4 REQ_MT=12 req "$3" GET "$ARM_BASE$2" -H "Authorization: Bearer $1"); }
role_name_v() { # TOKEN ROLE_DEFINITION_ID -> RN
  local g=${2##*/} f=$TMPD/rd.$RANDOM
  if [[ -z ${ROLE_CACHE[$g]:-} ]]; then
    arm_get "$1" "$2?api-version=2022-04-01" "$f"
    [[ $ARM_CODE == 200 ]] && ROLE_CACHE[$g]=$(jget properties.roleName < "$f")
  fi
  RN=${ROLE_CACHE[$g]:-custom role $g}
}
fmt_actions() { # colour-code ARM actions; caps the list
  local -a out=(); local a n=0
  for a in "$@"; do
    n=$(( n + 1 )); (( n > 12 )) && { out+=("+$(( $# - 12 )) more"); break; }
    case $a in
      '*') out+=("${C_RED}${C_B}* (everything)${C_R}") ;;
      '*/read') out+=("${C_YEL}*/read (read everything)${C_R}") ;;
      Microsoft.Authorization/*/[Ww]rite|Microsoft.Authorization/\*|*roleAssignments/write|*roleAssignments/\*) out+=("${C_RED}$a${C_R}") ;;
      */runCommand/action|*/listKeys/action|*/listkeys/action|*/secrets/*|*/extensions/write|Microsoft.Compute/\*|Microsoft.KeyVault/\*) out+=("${C_YEL}$a${C_R}") ;;
      *) out+=("$a") ;;
    esac
  done
  join_by ', ' "${out[@]}"
}
fmt_graph_roles() {
  local -a out=(); local r
  for r in "$@"; do
    case $r in
      *ReadWrite*|*FullControl*|*.Send|*.Send.*|*ManageAsApp*|*Impersonat*) out+=("${C_RED}$r${C_R}") ;;
      *Read.All*|*ReadBasic*) out+=("${C_YEL}$r${C_R}") ;;
      *) out+=("$r") ;;
    esac
  done
  join_by ', ' "${out[@]}"
}

az_rbac() { # TOKEN OID LABEL -> prints RBAC; sets RBAC_SUM
  local tok=$1 oid=$2 label=$3 f=$TMPD/arm.$RANDOM s i scope; local -a subs=() snames=() rdids=() scopes=() acts nacts dacts roles=()
  RBAC_SUM=""
  arm_get "$tok" "/subscriptions?api-version=2022-12-01" "$f"
  if [[ $ARM_CODE == 000 ]]; then
    ARM_OK=0
    kv "Azure RBAC" "${C_GRY}management.azure.com unreachable from this VM - can't enumerate from here${C_R}"
    note "From your box:  az role assignment list --assignee $oid --all -o table"
    RBAC_SUM="RBAC not enumerable from VM (ARM unreachable)"
    return
  fi
  ARM_OK=1; ARM_TOK_FIRST=${ARM_TOK_FIRST:-$tok}
  if [[ $ARM_CODE != 200 ]]; then kv "Azure RBAC" "ARM answered HTTP $ARM_CODE: $(jget error.message < "$f")"; RBAC_SUM="ARM HTTP $ARM_CODE"; return; fi
  mapfile -t subs   < <(jflat < "$f" | awk -F'\t' '$1 ~ /^value\[[0-9]+\]\.subscriptionId$/ { print $2 }')
  mapfile -t snames < <(jflat < "$f" | awk -F'\t' '$1 ~ /^value\[[0-9]+\]\.displayName$/ { print $2 }')
  kv "Subscriptions" "${#subs[@]} visible to this identity"
  local si=-1
  for s in "${subs[@]:0:8}"; do
    si=$(( si + 1 ))
    printf '     %s◦ %s%s  %s%s%s\n' "$C_B" "${snames[si]:-?}" "$C_R" "$C_GRY" "$s" "$C_R"
    KV_IND=7; KVW=19
    arm_get "$tok" "/subscriptions/$s/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&\$filter=principalId%20eq%20'$oid'" "$f"
    if [[ $ARM_CODE == 200 ]]; then
      mapfile -t rdids  < <(jflat < "$f" | awk -F'\t' '$1 ~ /^value\[[0-9]+\]\.properties\.roleDefinitionId$/ { print $2 }')
      mapfile -t scopes < <(jflat < "$f" | awk -F'\t' '$1 ~ /^value\[[0-9]+\]\.properties\.scope$/ { print $2 }')
      for i in "${!rdids[@]}"; do
        role_name_v "$tok" "${rdids[i]}"; scope=${scopes[i]:-?}
        [[ ${scope,,} == "/subscriptions/${s,,}"* ]] && { scope=${scope:$(( 15 + ${#s} ))}; scope=${scope#/}; scope=${scope:-whole subscription}; }
        case $RN in
          Owner|Contributor|"User Access Administrator"|"Role Based Access Control Administrator")
            kv "Role" "${C_RED}${C_B}$RN${C_R} @ $scope"; finding HIGH "Managed identity '$label' holds $RN at $scope" ;;
          *) kv "Role" "${C_B}$RN${C_R} @ $scope" ;;
        esac
        roles+=("$RN")
      done
      (( ${#rdids[@]} )) || kv "Role" "${C_GRY}none assigned directly here${C_R}"
    else
      kv "Role" "${C_GRY}can't list role assignments here (HTTP $ARM_CODE)${C_R}"
    fi
    arm_get "$tok" "/subscriptions/$s/providers/Microsoft.Authorization/permissions?api-version=2022-04-01" "$f"
    if [[ $ARM_CODE == 200 ]]; then
      local fl; fl=$(jflat < "$f")
      for i in 0 1 2 3; do
        mapfile -t acts  < <(awk -F'\t' -v p="value[$i].actions[" 'index($1, p) == 1 { print $2 }' <<<"$fl")
        mapfile -t nacts < <(awk -F'\t' -v p="value[$i].notActions[" 'index($1, p) == 1 { print $2 }' <<<"$fl")
        mapfile -t dacts < <(awk -F'\t' -v p="value[$i].dataActions[" 'index($1, p) == 1 { print $2 }' <<<"$fl")
        (( ${#acts[@]} + ${#dacts[@]} )) || continue
        (( ${#acts[@]} )) && kv "Effective actions" "$(fmt_actions "${acts[@]}")${nacts[0]:+ ${C_GRY}except $(join_by ', ' "${nacts[@]:0:4}")${C_R}}"
        (( ${#dacts[@]} )) && kv "Data actions" "$(fmt_actions "${dacts[@]}")"
      done
    fi
  done
  if [[ -n ${AZ_SUB:-} && -n ${AZ_RG:-} ]]; then
    KV_IND=7; KVW=19
    arm_get "$tok" "/subscriptions/$AZ_SUB/resourceGroups/$AZ_RG/providers/Microsoft.Authorization/permissions?api-version=2022-04-01" "$f"
    if [[ $ARM_CODE == 200 ]]; then
      mapfile -t acts < <(jflat < "$f" | awk -F'\t' '$1 ~ /^value\[[0-9]+\]\.actions\[[0-9]+\]$/ { print $2 }' | sort -u)
      (( ${#acts[@]} )) && { printf '     %s◦ VM resource group%s  %s%s%s\n' "$C_B" "$C_R" "$C_GRY" "$AZ_RG" "$C_R"; KV_IND=7; KVW=19; kv "Effective actions" "$(fmt_actions "${acts[@]}")"; }
    fi
  fi
  KV_IND=3; KVW=23
  RBAC_SUM="${#subs[@]} sub(s) visible${roles[0]:+ · roles: $(printf '%s\n' "${roles[@]}" | sort -u | paste -sd, - | sed 's/,/, /g')}"
}

az_identity_one() { # [CLIENT_ID]
  local cid=$1 resp tok err p oid appid tid mirid kind name exp gresp gtok gp
  local -a roles=() wids=() wn=()
  resp=$(az_token "$ARM_RES" "$cid"); tok=$(jget access_token <<<"$resp")
  if [[ -z $tok ]]; then
    err=$(jget error_description <<<"$resp"); [[ -z $err ]] && err=$(jget error <<<"$resp")
    if [[ -z $cid ]]; then
      case ${err,,} in
        *"identity not found"*|*"no managed identity"*) none "No managed identity on this VM (IMDS: \"$err\")"; ID_SUMMARY+=("Azure: no managed identity") ;;
        *multiple*) warn "Several user-assigned identities and no system-assigned one - IMDS won't choose for you"
                    note "Re-run with -c <client_id> per identity (portal: VM > Identity > User assigned)"
                    ID_SUMMARY+=("Azure: multiple user-assigned identities (re-run with -c <client_id>)") ;;
        "") none "Managed identity endpoint gave nothing usable${resp:+: ${resp:0:100}}"; ID_SUMMARY+=("Azure: no token from IMDS") ;;
        *) warn "Token request failed: $err"; ID_SUMMARY+=("Azure: token request failed ($err)") ;;
      esac
    else
      warn "Client ID $cid: ${err:-no token returned}"
    fi
    return 1
  fi
  p=$(jwt_payload "$tok")
  oid=$(jget oid <<<"$p"); appid=$(jget appid <<<"$p"); tid=$(jget tid <<<"$p"); mirid=$(jget xms_mirid <<<"$p")
  [[ -z $appid ]] && appid=$(jget azp <<<"$p")
  exp=$(jget exp <<<"$p")
  [[ -n $appid ]] && AZ_SEEN[$appid]=1
  [[ -n $cid ]] && AZ_SEEN[$cid]=1
  [[ -z ${AZ_TENANT:-} && -n $tid ]] && AZ_TENANT=$tid
  case ${mirid,,} in
    */microsoft.managedidentity/userassignedidentities/*) kind="user-assigned" ;;
    */microsoft.compute/virtualmachinescalesets/*)       kind="system-assigned (scale set)" ;;
    */microsoft.compute/virtualmachines/*)               kind="system-assigned" ;;
    *)                                                   kind="managed identity" ;;
  esac
  name=${mirid##*/}; [[ -n $name ]] || name=${appid:-unknown}
  AZ_NID=$(( ${AZ_NID:-0} + 1 ))
  printf '\n   %s● Identity %d: %s "%s"%s\n' "$C_B" "$AZ_NID" "$kind" "$name" "$C_R"
  KVW=23
  kv "Client ID" "$appid"
  kv "Object ID" "$oid"
  kv "Tenant" "$tid"
  kv "Resource ID" "$mirid"
  kv "ARM token" "${C_GRN}obtained${C_R}${exp:+ (expires $(date -d "@$exp" '+%Y-%m-%d %H:%M %Z' 2>/dev/null))}"
  save_secret "azure_${name}_arm.jwt" "$tok"
  gresp=$(az_token "$GRAPH_RES" "$cid"); gtok=$(jget access_token <<<"$gresp")
  local gsum="Graph: no app roles"
  if [[ -n $gtok ]]; then
    save_secret "azure_${name}_graph.jwt" "$gtok"
    gp=$(jwt_payload "$gtok")
    mapfile -t roles < <(jarr roles <<<"$gp")
    mapfile -t wids  < <(jarr wids <<<"$gp")
    if (( ${#roles[@]} )); then
      kv "Graph app roles" "${#roles[@]}: $(fmt_graph_roles "${roles[@]}")"
      gsum="Graph: $(join_by ', ' "${roles[@]}")"
      local r
      for r in "${roles[@]}"; do
        case $r in *ReadWrite*|*FullControl*|*.Send|*.Send.*) finding HIGH "Managed identity '$name' has Microsoft Graph $r"; break ;; esac
      done
    else
      kv "Graph app roles" "${C_GRY}none (no Microsoft Graph application permissions)${C_R}"
    fi
    if (( ${#wids[@]} )); then
      for r in "${wids[@]}"; do wn+=("${ENTRA_ROLES[$r]:-$r}"); done
      kv "Entra dir roles" "$(join_by ', ' "${wn[@]}")"
      for r in "${wids[@]}"; do [[ -n ${ENTRA_ROLES[$r]:-} && ${ENTRA_ROLES[$r]} == *Administrator* ]] && finding HIGH "Managed identity '$name' holds Entra role ${ENTRA_ROLES[$r]}"; done
    fi
    note "(Graph roles are decoded from the token itself - no network path to Graph needed)"
  else
    kv "Graph token" "${C_YEL}not issued${C_R} ($(jget error_description <<<"$gresp"))"
  fi
  az_rbac "$tok" "$oid" "$name"
  ID_SUMMARY+=("Azure $kind '$name' · $gsum · $RBAC_SUM")
  J_AZID+=("$(jo kind s "$kind" name s "$name" client_id s "$appid" object_id s "$oid" tenant_id s "$tid" resource_id s "$mirid" \
                 graph_roles r "$(ja s "${roles[@]}")" entra_roles r "$(ja s "${wn[@]}")" rbac s "$RBAC_SUM")")
  return 0
}

azure_identity() {
  sub "Azure managed identities" "(tokens come from IMDS, so this works with zero egress)"
  local cid any=0 name f=$TMPD/vm.json hd
  for cid in "" "${AZ_CLIENT_IDS[@]}"; do az_identity_one "$cid" && any=1; done
  if (( any )) && [[ ${ARM_OK:-0} == 1 && -z ${AZ_VMSS:-} ]]; then
    arm_get "$ARM_TOK_FIRST" "/subscriptions/$AZ_SUB/resourceGroups/$AZ_RG/providers/Microsoft.Compute/virtualMachines/$AZ_VM?api-version=2023-03-01" "$f"
    if [[ $ARM_CODE == 200 ]]; then
      while IFS=$'\t' read -r name cid; do
        [[ -n $cid && -z ${AZ_SEEN[$cid]:-} ]] || continue
        info "ARM lists another user-assigned identity on this VM: ${name##*/} ($cid)"
        az_identity_one "$cid"
      done < <(jflat < "$f" | awk -F'\t' 'tolower($1) ~ /^identity\.userassignedidentities\..*\.clientid$/ { k = $1; sub(/^identity\.userAssignedIdentities\./, "", k); sub(/\.clientId$/, "", k); print k "\t" $2 }')
    fi
  fi
  if [[ -z ${AZ_TENANT:-} && -n ${AZ_SUB:-} ]]; then   # tenant from the unauthenticated ARM 401 challenge
    hd=$(curl -s -g --noproxy '*' --connect-timeout 4 -m 8 -o /dev/null -D - "$ARM_BASE/subscriptions/$AZ_SUB?api-version=2022-12-01" 2>/dev/null)
    AZ_TENANT=$(grep -ioE 'authorization_uri="https://login\.[a-z.]+/[0-9a-f-]{36}' <<<"$hd" | grep -oE '[0-9a-f-]{36}$')
    [[ -n $AZ_TENANT ]] && info "Tenant ID (from ARM's 401 challenge): $AZ_TENANT"
  fi
}

policy_lines() { # stdin policy JSON (raw or URL-encoded) -> "Effect|Actions|Resources" lines
  local doc; doc=$(cat)
  [[ $doc == %* ]] && doc=$(printf '%b' "${doc//%/\\x}")
  if have python3; then
    python3 -c '
import json, sys
try: d = json.loads(sys.stdin.read())
except Exception: print("?|unparseable policy document|"); sys.exit()
st = d.get("Statement", [])
st = [st] if isinstance(st, dict) else st
for s in st:
    na = "NotAction" in s
    a = s.get("NotAction" if na else "Action", ""); a = [a] if isinstance(a, str) else a
    r = s.get("Resource", s.get("NotResource", "")); r = [r] if isinstance(r, str) else r
    print("%s|%s%s|%s%s" % (s.get("Effect", "?"), "NOT " if na else "", ",".join(a)[:160], ",".join(r)[:90], " +condition" if "Condition" in s else ""))
' <<<"$doc"
  else
    printf '?|%s|\n' "$(tr -d '\n' <<<"$doc" | tr -s ' ' | cut -c1-240)"
  fi
}
print_policy() { # NAME DOC
  local l e a r
  while IFS='|' read -r e a r; do
    [[ -n $e ]] || continue
    if [[ $e == Allow && ( ",$a," == *",*,"* || ",$a," == *",*:*,"* ) ]]; then
      printf '       %s%-5s %s%s  ->  %s\n' "$C_RED$C_B" "$e" "$a" "$C_R" "$r"; finding HIGH "Instance role allows Action \"*\" ($1)"
    elif [[ $e == Allow && $a =~ iam:(\*|Pass|Create|Put|Attach|Update|Add) ]]; then
      printf '       %s%-5s %s%s  ->  %s\n' "$C_RED" "$e" "$a" "$C_R" "$r"; finding HIGH "Instance role has IAM write/PassRole ($1)"
    else
      printf '       %-5s %s  ->  %s\n' "$e" "$a" "$r"
    fi
  done < <(policy_lines <<<"$2")
}

aws_enum_role() { # ROLE
  local role=$1 f=$TMPD/aws.$RANDOM pn pa i ver doc
  local -a names=() arns=() inl=()
  AWSR_CALLER=""; AWSR_MANAGED=(); AWSR_INLINE=()
  if ! have openssl; then kv "Privileges" "can't sign AWS API calls without openssl"; ID_SUMMARY+=("AWS role '$role'"); return; fi
  aws_call sts "$AWS_REGION" "sts.$AWS_REGION.amazonaws.com" "Action=GetCallerIdentity&Version=2011-06-15" "$f"
  [[ $AWS_CODE == 000 ]] && aws_call sts us-east-1 sts.amazonaws.com "Action=GetCallerIdentity&Version=2011-06-15" "$f"
  if [[ $AWS_CODE == 000 ]]; then
    AWS_API_OK=0
    kv "AWS API" "${C_GRY}STS/IAM endpoints unreachable from this VM - can't enumerate from here${C_R}"
    note "From your box:  aws iam list-attached-role-policies --role-name $role ; aws iam list-role-policies --role-name $role"
    note "(using instance creds outside AWS can trip GuardDuty InstanceCredentialExfiltration.OutsideAWS)"
    ID_SUMMARY+=("AWS role '$role' · privileges not enumerable from VM (AWS API unreachable)")
    return
  fi
  AWS_API_OK=1
  if [[ $AWS_CODE == 200 ]]; then AWSR_CALLER=$(xml_val Arn "$f"); kv "Caller (STS)" "$AWSR_CALLER"; else kv "Caller (STS)" "HTTP $AWS_CODE: $(xml_val Message "$f")"; fi
  aws_call iam us-east-1 iam.amazonaws.com "Action=ListAttachedRolePolicies&RoleName=$(uri_enc "$role")&Version=2010-05-08" "$f"
  local msum="managed: ?" isum="inline: ?"
  case $AWS_CODE in
    200)
      mapfile -t names < <(xml_vals PolicyName "$f"); mapfile -t arns < <(xml_vals PolicyArn "$f")
      AWSR_MANAGED=("${names[@]}")
      msum="managed: ${names[*]:-none}"
      if (( ${#names[@]} == 0 )); then kv "Managed policies" "none"; fi
      for i in "${!names[@]}"; do
        pn=${names[i]}; pa=${arns[i]:-}
        case $pn in
          AdministratorAccess|PowerUserAccess|IAMFullAccess) kv "Managed policy" "${C_RED}${C_B}$pn${C_R}"; finding HIGH "Instance role '$role' has $pn" ;;
          *FullAccess*|ReadOnlyAccess|SecretsManagerReadWrite) kv "Managed policy" "${C_YEL}$pn${C_R}"; finding MED "Instance role '$role' has broad policy $pn" ;;
          *) kv "Managed policy" "$pn" ;;
        esac
        if [[ $pa == arn:aws*:iam::[0-9]*:policy/* ]]; then   # customer managed: pull the document
          aws_call iam us-east-1 iam.amazonaws.com "Action=GetPolicy&PolicyArn=$(uri_enc "$pa")&Version=2010-05-08" "$f"
          ver=$(xml_val DefaultVersionId "$f")
          if [[ -n $ver ]]; then
            aws_call iam us-east-1 iam.amazonaws.com "Action=GetPolicyVersion&PolicyArn=$(uri_enc "$pa")&Version=2010-05-08&VersionId=$ver" "$f"
            doc=$(xml_val Document "$f"); [[ -n $doc ]] && print_policy "$pn" "$doc"
          fi
        fi
      done ;;
    403) kv "Managed policies" "${C_GRY}AccessDenied - the role can't read its own IAM config${C_R}" ;;
    *)   kv "Managed policies" "IAM answered HTTP $AWS_CODE" ;;
  esac
  aws_call iam us-east-1 iam.amazonaws.com "Action=ListRolePolicies&RoleName=$(uri_enc "$role")&Version=2010-05-08" "$f"
  if [[ $AWS_CODE == 200 ]]; then
    mapfile -t inl < <(xml_vals member "$f")
    AWSR_INLINE=("${inl[@]}")
    isum="inline: ${inl[*]:-none}"
    (( ${#inl[@]} )) || kv "Inline policies" "none"
    for pn in "${inl[@]}"; do
      kv "Inline policy" "$pn"
      aws_call iam us-east-1 iam.amazonaws.com "Action=GetRolePolicy&PolicyName=$(uri_enc "$pn")&RoleName=$(uri_enc "$role")&Version=2010-05-08" "$f"
      doc=$(xml_val PolicyDocument "$f"); [[ -n $doc ]] && print_policy "$pn" "$doc"
    done
  fi
  ID_SUMMARY+=("AWS role '$role' · $msum · $isum")
}

aws_identity() {
  sub "AWS instance role" "(credentials come from IMDS, so this works with zero egress)"
  local info parn cj exp role; local -a roles=()
  info=$(awsmd meta-data/iam/info)
  KVW=21
  if [[ -z $info ]]; then none "No IAM instance profile attached"; ID_SUMMARY+=("AWS: no instance role"); return; fi
  parn=$(jget InstanceProfileArn <<<"$info")
  mapfile -t roles < <(awsmd meta-data/iam/security-credentials/ | grep -v '^$')
  kv "Instance profile" "$parn"
  kv "Roles" "${#roles[@]} (an instance profile holds at most one)"
  for role in "${roles[@]}"; do
    cj=$(awsmd "meta-data/iam/security-credentials/$role")
    AWS_AK=$(jget AccessKeyId <<<"$cj"); AWS_SK=$(jget SecretAccessKey <<<"$cj"); AWS_TOK=$(jget Token <<<"$cj"); exp=$(jget Expiration <<<"$cj")
    printf '\n   %s● Role: %s%s\n' "$C_B" "$role" "$C_R"
    kv "Access key ID" "$(mask "$AWS_AK") ${C_GRY}(temporary STS creds, expire $exp; secret + token not shown)${C_R}"
    save_secret "aws_${role}.credentials" "[$role]"$'\n'"aws_access_key_id = $AWS_AK"$'\n'"aws_secret_access_key = $AWS_SK"$'\n'"aws_session_token = $AWS_TOK"
    aws_enum_role "$role"
    J_AWSROLE+=("$(jo name s "$role" access_key_id s "$(mask "$AWS_AK")" caller s "${AWSR_CALLER:-}" api_reachable b "${AWS_API_OK:-0}" \
                     managed_policies r "$(ja s "${AWSR_MANAGED[@]}")" inline_policies r "$(ja s "${AWSR_INLINE[@]}")")")
  done
}

secret_scan() { # stdin text -> up to 8 masked "line N: ..." hits
  grep -niE '(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|connection[_-]?string|accountkey|sharedaccesssignature|sig=|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY)' | head -n 8 |
    sed -E 's/((pass(word|wd)?|secret|token|key|string|sig)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"']?)[^"'"'"' ,;&]{2,}/\1****/Ig; s/AKIA[0-9A-Z]{12}([0-9A-Z]{4})/AKIA************\1/g' | cut -c1-120
}
ud_report() { # LABEL FILE
  local label=$1 f=$2 size first hits
  [[ -s $f ]] || return 0
  if grep -qvE '^[A-Za-z0-9+/=]*$' "$f" 2>/dev/null; then :; else base64 -d "$f" > "$f.b64" 2>/dev/null && [[ -s $f.b64 ]] && f=$f.b64; fi
  if gzip -t "$f" 2>/dev/null; then gzip -dc "$f" > "$f.gz.txt" 2>/dev/null && f=$f.gz.txt; fi
  size=$(wc -c < "$f"); UD_FOUND=1; UD_SOURCES+=("$label ($size bytes)")
  first=$(head -n1 "$f" | tr -d '\0\r' | cut -c1-60)
  kv "$label" "$size bytes · first line: $first"
  hits=$(tr -d '\0' < "$f" | secret_scan)
  if [[ -n $hits ]]; then
    warn "Possible secrets in $label (values masked):"
    while read -r l; do note "$l"; done <<<"$hits"
    finding HIGH "Possible secrets in $label"; UD_SECRETS+=("$label")
  else note "no obvious secrets (keyword scan)"; fi
}
userdata_check() {
  sub "User-data / custom-data" "(classic place to find bootstrap secrets)"
  local f
  UD_FOUND=0; KVW=40
  if [[ $CLOUD == aws ]]; then f=$TMPD/ud_aws; awsmd user-data > "$f" 2>/dev/null; ud_report "IMDS user-data" "$f"; fi
  if [[ $CLOUD == azure ]]; then
    f=$TMPD/ud_az; imds_get "/metadata/instance/compute/userData?api-version=2021-01-01&format=text" "Metadata: true" > "$f" 2>/dev/null
    ud_report "IMDS userData" "$f"
  fi
  for f in /var/lib/cloud/instance/user-data.txt /var/lib/waagent/CustomData; do
    [[ -r $f ]] && { cp "$f" "$TMPD/udc.$RANDOM" 2>/dev/null; ud_report "$f" "$(ls -t "$TMPD"/udc.* | head -n1)"; }
  done
  (( UD_FOUND )) || none "No user-data / custom-data found (or not readable as this user)"
}

is_mine() { # PID -> true if it is this script or one of its descendants
  local p=$1 n=0 st
  while (( n++ < 12 )) && [[ -n $p && $p != 0 && $p != 1 ]]; do
    [[ $p == "$$" ]] && return 0
    st=$(cat "/proc/$p/stat" 2>/dev/null) || return 1
    st=${st##*) }; read -r _ p _ <<<"$st"
  done
  return 1
}
disk_creds() {
  sub "Credentials on disk & in the environment" "(values never printed)"
  local -a homes=() rows=("$(row LOCATION TYPE DETAILS)"); local u uid d h f x n k unread=0
  local -A hs=()
  while IFS=: read -r u _ uid _ _ d _; do
    [[ -d $d && $d != / ]] || continue
    (( uid == 0 || uid >= 1000 )) || continue
    [[ -n ${hs[$d]:-} ]] && continue
    hs[$d]=1; homes+=("$d")
  done < /etc/passwd
  for h in "${homes[@]}"; do
    if [[ ! -r $h || ! -x $h ]]; then unread=$(( unread + 1 )); continue; fi
    f=$h/.aws/credentials
    if [[ -r $f ]]; then
      x=$(awk '/^\[/ { p = $0 } /aws_access_key_id/ { split($0, a, "="); gsub(/[ \t]/, "", a[2]); print p ":" a[2] }' "$f" |
          while IFS=: read -r p k; do printf '%s %s, ' "$p" "$(mask "$k")"; done)
      rows+=("$(row "$f" "${C_RED}AWS keys${C_R}" "${x%, }")"); finding HIGH "AWS access keys on disk: $f"
    fi
    f=$h/.aws/config; [[ -r $f ]] && rows+=("$(row "$f" "AWS config" "profiles: $(grep -oE '^\[[^]]+\]' "$f" | paste -sd' ' -)$(grep -q role_arn "$f" && echo ' · role_arn present')$(grep -q sso_ "$f" && echo ' · SSO')")")
    for f in "$h"/.aws/sso/cache/*.json "$h"/.aws/cli/cache/*.json; do [[ -r $f ]] && rows+=("$(row "$f" "${C_YEL}AWS cached token${C_R}" "$(grep -oE '"(expiresAt|Expiration)"[^,}]*' "$f" | head -n1)")"); done
    f=$h/.azure/msal_token_cache.json
    if [[ -r $f ]]; then
      n=$(grep -oE '"credential_type"[[:space:]]*:[[:space:]]*"RefreshToken"' "$f" | wc -l)
      x=$(grep -oE '"username"[[:space:]]*:[[:space:]]*"[^"]*"' "$f" | sed -E 's/.*"([^"]*)"$/\1/' | sort -u | paste -sd' ' -)
      rows+=("$(row "$f" "${C_RED}Azure CLI token cache${C_R}" "$n refresh token(s) · ${x:-no usernames}")"); (( n )) && finding HIGH "Azure CLI refresh tokens on disk: $f"
    fi
    f=$h/.azure/service_principal_entries.json
    if [[ -r $f ]]; then
      x=$(grep -oE '"client_id"[[:space:]]*:[[:space:]]*"[^"]*"' "$f" | sed -E 's/.*"([^"]*)"$/\1/' | paste -sd' ' -)
      rows+=("$(row "$f" "${C_RED}Azure SP secrets${C_R}" "client IDs: ${x:-?}")"); finding HIGH "Azure service principal secrets on disk: $f"
    fi
    f=$h/.azure/accessTokens.json; [[ -r $f ]] && { rows+=("$(row "$f" "${C_RED}Azure CLI (legacy) tokens${C_R}" "$(grep -oc accessToken "$f") token entr(ies)")"); finding HIGH "Legacy Azure CLI tokens on disk: $f"; }
    f=$h/.azure/azureProfile.json; [[ -r $f ]] && rows+=("$(row "$f" "Azure CLI profile" "$(grep -oE '"name"[[:space:]]*:[[:space:]]*"[^"]*@[^"]*"' "$f" | sed -E 's/.*"([^"]*)"$/\1/' | sort -u | paste -sd' ' -)")")
    for f in "$h"/.Azure/AzureRmContext.json "$h"/.local/.IdentityService/msal.cache; do [[ -r $f ]] && rows+=("$(row "$f" "${C_YEL}Az PowerShell context${C_R}" "$(wc -c < "$f") bytes")"); done
    for f in "$h"/.config/gcloud/credentials.db "$h"/.config/gcloud/application_default_credentials.json; do [[ -r $f ]] && { rows+=("$(row "$f" "${C_RED}GCP credentials${C_R}" "$(grep -oE '"(client_email|type)"[^,]*' "$f" 2>/dev/null | head -n2 | paste -sd' ' -)")"); finding HIGH "GCP credentials on disk: $f"; }; done
    f=$h/.kube/config; [[ -r $f ]] && rows+=("$(row "$f" "${C_YEL}kubeconfig${C_R}" "$(grep -c '^- context:' "$f") context(s) · $(grep -cE '^[[:space:]]+(token|client-key-data|exec|auth-provider):' "$f") credential entr(ies)")")
    f=$h/.docker/config.json; [[ -r $f ]] && rows+=("$(row "$f" "${C_YEL}Docker registry auth${C_R}" "$(grep -c '"auth"' "$f") stored auth(s)")")
    f=$h/.git-credentials; [[ -r $f ]] && { rows+=("$(row "$f" "${C_RED}Git credentials${C_R}" "hosts: $(sed -E 's#.*@##; s#/.*##' "$f" | sort -u | paste -sd' ' -)")"); finding HIGH "Plaintext git credentials: $f"; }
    f=$h/.netrc; [[ -r $f ]] && rows+=("$(row "$f" "${C_RED}.netrc${C_R}" "machines: $(grep -oE 'machine[[:space:]]+[^[:space:]]+' "$f" | awk '{print $2}' | paste -sd' ' -)")")
    for f in "$h"/.pgpass "$h"/.my.cnf; do [[ -r $f ]] && rows+=("$(row "$f" "${C_YEL}DB credentials${C_R}" "$(wc -l < "$f") line(s)")"); done
    for f in "$h"/.ssh/*; do
      [[ -f $f && -r $f ]] || continue
      head -c 64 "$f" 2>/dev/null | grep -q 'PRIVATE KEY' || continue
      if grep -q ENCRYPTED "$f" || { sed -n '2,4p' "$f" | tr -d '\n' | base64 -d 2>/dev/null | head -c 64 | grep -aq 'aes'; }; then x="passphrase-protected"
      else x="${C_RED}no passphrase${C_R}"; finding MED "Unprotected SSH private key: $f"; fi
      rows+=("$(row "$f" "SSH private key" "$x")")
    done
    for f in "$h"/.bash_history "$h"/.zsh_history; do
      [[ -r $f ]] || continue
      n=$(grep -cE 'AKIA[0-9A-Z]{16}|aws_secret_access_key|AZURE_CLIENT_SECRET|client[-_]secret|--password[ =]|-p[[:space:]]+[^[:space:]-]|sshpass|az login .*(-p|--password)' "$f")
      (( n )) && rows+=("$(row "$f" "${C_YEL}shell history${C_R}" "$n line(s) that look like they contain secrets")")
    done
    while IFS= read -r f; do rows+=("$(row "$f" "${C_YEL}Terraform state${C_R}" "$(wc -c < "$f") bytes (often holds secrets)")"); done < <(find "$h" -maxdepth 4 -name '*.tfstate*' -size -50M 2>/dev/null | head -n 5)
  done
  for k in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE AZURE_CLIENT_ID AZURE_CLIENT_SECRET AZURE_TENANT_ID \
           AZURE_CLIENT_CERTIFICATE_PATH AZURE_FEDERATED_TOKEN_FILE ARM_CLIENT_ID ARM_CLIENT_SECRET ARM_ACCESS_KEY GOOGLE_APPLICATION_CREDENTIALS; do
    [[ -n ${!k:-} ]] && rows+=("$(row "env \$$k" "environment" "$(mask "${!k}")")")
  done
  if (( EUID == 0 )); then
    local e pid comm vars key; local -A pe=() pp=()
    for e in /proc/[0-9]*/environ; do
      pid=${e#/proc/}; pid=${pid%%/*}
      [[ -r $e ]] || continue
      is_mine "$pid" && continue
      vars=$(tr '\0' '\n' 2>/dev/null < "$e" | grep -oE '^(AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AZURE_CLIENT_SECRET|ARM_CLIENT_SECRET|ARM_ACCESS_KEY|GOOGLE_APPLICATION_CREDENTIALS|[A-Z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY))=' | cut -d= -f1 | sort -u | paste -sd' ' -)
      [[ -n $vars ]] || continue
      comm=$(cat "/proc/$pid/comm" 2>/dev/null)
      key="$comm|$vars"; pe[$key]=$(( ${pe[$key]:-0} + 1 )); pp[$key]+="${pp[$key]:+,}$pid"
    done
    for key in "${!pe[@]}"; do
      rows+=("$(row "${key%%|*} (pid ${pp[$key]:0:40})" "${C_YEL}process env${C_R}" "${key#*|}")")
    done
  fi
  if (( ${#rows[@]} > 1 )); then tbl "${rows[@]}"; else none "Nothing found in readable homes, the environment or process environments"; fi
  local r a b c
  for r in "${rows[@]:1}"; do IFS=$US read -r a b c <<<"$r"; J_DISK+=("$(jo location s "$a" type s "$b" details s "$c")"); done
  (( unread )) && note "$unread home dir(s) not readable as $(id -un) - run as root to cover them"
  DISK_SUM=$(( ${#rows[@]} - 1 ))
}

sec_creds() {
  hdr "CLOUD IDENTITIES & CREDENTIALS"
  case $CLOUD in
    azure) azure_identity ;;
    aws)   aws_identity ;;
    *)     sub "Instance identity"; none "No metadata service - no instance identity to check"; ID_SUMMARY+=("no cloud instance identity") ;;
  esac
  disk_creds
  userdata_check
  sec_done
}

# ═══════════════════════════════════════════════════════════════════════════════ 7. egress
declare -a EG_IDS=()
declare -A EG_AREA=() EG_LABEL=() EG_TARGET=() EG_CLASS=() EG_RES=() EG_DET=()
eg_def() { EG_IDS+=("$1"); EG_AREA[$1]=$2; EG_LABEL[$1]=$3; EG_TARGET[$1]=$4; EG_CLASS[$1]=$5; }
eg_out() { printf '%s|%s\n' "$2" "$3" > "$TMPD/eg_$1"; }
eg_collect() {
  local id l
  for id in "$@"; do
    l=$(cat "$TMPD/eg_$id" 2>/dev/null); [[ -n $l ]] || l="BLOCKED|no result (test timed out)"
    EG_RES[$id]=${l%%|*}; EG_DET[$id]=${l#*|}
  done
}

# eg_curl ID URL EXPECT_CODE_REGEX BODY_REGEX [curl args]  - checks the answer is the real site, not a middlebox
eg_curl() {
  local id=$1 url=$2 exp=$3 bre=$4; shift 4
  local hp host port ip w rc code rip iss conn=0 via="" pnote=""
  local b=$TMPD/egb_$id h=$TMPD/egh_$id e=$TMPD/ege_$id
  local -a np=(--noproxy '*') ra=()
  [[ " $* " == *" -x "* ]] && { np=(); via=" via proxy"; }
  if ! have curl; then
    [[ -n $via || " $* " == *" -6 "* ]] && { eg_out "$id" NA "needs curl"; return; }
    local rf=$TMPD/egr_$id rcode
    rcode=$(REQ_CT=5 REQ_MT=10 raw_req "$rf" GET "$url" "$@")
    if [[ $rcode == 000 ]]; then eg_out "$id" BLOCKED "no response (raw fallback)"
    elif [[ $rcode =~ ^($exp)$ ]] && { [[ -z $bre ]] || grep -qiE "$bre" "$rf" "$rf.h" 2>/dev/null; }; then eg_out "$id" OPEN "HTTP $rcode (raw fallback, cert not verified)"
    else eg_out "$id" FILTERED "unexpected HTTP $rcode (raw fallback) - a middlebox answered"; fi
    return
  fi
  hp=${url#*://}; hp=${hp%%/*}
  if [[ $hp == \[* ]]; then host=${hp%%]*}]; port=${hp##*]:}; [[ $port == "$hp" ]] && port=""
  else host=${hp%%:*}; port=${hp#*:}; [[ $port == "$hp" ]] && port=""; fi
  [[ -n $port ]] || { [[ $url == https://* ]] && port=443 || port=80; }
  if [[ -z $via && $host != \[* ]] && ! valid_ip "$host"; then
    ip=$(rslv "$host") || { eg_out "$id" NODNS "$host did not resolve"; return; }
    ra=(--resolve "$host:$port:$ip")
  fi
  w=$(curl -sS -v -g "${np[@]}" --connect-timeout 5 -m 10 -o "$b" -D "$h" -w '%{http_code} %{remote_ip}' "${ra[@]}" "$@" "$url" 2>"$e"); rc=$?
  code=${w%% *}; rip=${w#* }
  grep -qE '^\* +Connected to' "$e" && conn=1
  iss=$(sed -n 's/^\*[[:space:]]*issuer: *//p' "$e" | head -n1)
  [[ -z $via ]] && is_private "$rip" && pnote=" (private IP: Private Link / VPC endpoint / sinkhole)"
  case $rc in
    0)
      if [[ $code =~ ^($exp)$ ]] && { [[ -z $bre ]] || grep -qiE "$bre" "$b" "$h" 2>/dev/null; }; then
        if [[ -n $iss ]] && { grep -qiE "$INSPECT_RE" <<<"$iss" || ! grep -qiE "$PUBLIC_CA_RE" <<<"$(short_dn "$iss")"; }; then
          eg_out "$id" INTERCEPT "HTTP $code$via - cert issued by $(short_dn "$iss"), not a public CA: TLS inspection"
        else eg_out "$id" OPEN "HTTP $code from ${rip:-?}$via$pnote${iss:+ · cert: $(short_dn "$iss")}"; fi
      elif [[ $code == 470 ]]; then eg_out "$id" FILTERED "HTTP 470 - denied by Azure Firewall"
      elif [[ -n $via ]]; then eg_out "$id" FILTERED "proxy refused it (HTTP $code)"
      else eg_out "$id" FILTERED "unexpected HTTP $code from ${rip:-?} - a middlebox answered$pnote"; fi ;;
    6)  eg_out "$id" NODNS "$host did not resolve$via" ;;
    5)  eg_out "$id" BLOCKED "proxy host did not resolve" ;;
    7)  if grep -qi refused "$e"; then eg_out "$id" BLOCKED "TCP reset (actively refused)$via"; else eg_out "$id" BLOCKED "no route / ICMP unreachable$via"; fi ;;
    28) if (( conn )); then eg_out "$id" FILTERED "connected, then stalled (L7 filtering?)$via"; else eg_out "$id" BLOCKED "timeout (silent drop)$via"; fi ;;
    35|52|56|16|92)
        if grep -qi 'CONNECT tunnel failed' "$e"; then eg_out "$id" FILTERED "proxy refused CONNECT ($(grep -oE 'response [0-9]+' "$e" | head -n1))"
        elif (( conn )); then eg_out "$id" FILTERED "reset after the TCP handshake (SNI/L7 filtering)$via"
        else eg_out "$id" BLOCKED "connection reset$via"; fi ;;
    60) [[ -z $iss ]] && have openssl && iss=$(timeout 6 openssl s_client -connect "${ip:-${host//[\[\]]/}}:$port" ${ip:+-servername "$host"} </dev/null 2>/dev/null | openssl x509 -noout -issuer 2>/dev/null)
        w=$(curl -s -k -g "${np[@]}" --connect-timeout 5 -m 10 -o /dev/null -w '%{http_code}' "${ra[@]}" "$@" "$url" 2>/dev/null)
        if [[ $w =~ ^($exp)$ ]]; then eg_out "$id" INTERCEPT "untrusted cert from $(short_dn "$iss") - TLS interception, content flows (HTTP $w)"
        else eg_out "$id" FILTERED "untrusted cert from $(short_dn "$iss") and no usable page"; fi ;;
    *)  eg_out "$id" BLOCKED "curl exit $rc$via" ;;
  esac
}
eg_banner() { # ID HOST PORT REGEX
  local id=$1 host=$2 port=$3 re=$4 ip l rc e
  e=$TMPD/ege_$id
  ip=$(rslv "$host") || { eg_out "$id" NODNS "$host did not resolve"; return; }
  l=$(timeout 8 bash -c 'exec 3<>"/dev/tcp/$1/$2" || exit 3; IFS= read -r -t 5 l <&3; printf "%s" "$l"' _ "$ip" "$port" 2>"$e"); rc=$?
  l=${l//$'\r'/}; l=${l//[^[:print:]]/.}
  if [[ -n $l && $l =~ $re ]]; then eg_out "$id" OPEN "banner from $ip: ${l:0:50}"
  elif [[ -n $l ]]; then eg_out "$id" FILTERED "unexpected banner from $ip: ${l:0:40}"
  elif (( rc == 0 )); then eg_out "$id" FILTERED "connected to $ip but no banner (proxy/L7 filter?)"
  elif (( rc == 124 )); then eg_out "$id" BLOCKED "timeout (silent drop)"
  elif grep -qi refused "$e"; then eg_out "$id" BLOCKED "TCP reset (actively refused)"
  else eg_out "$id" BLOCKED "$(grep -m1 -oiE 'no route to host|network is unreachable|invalid argument|permission denied' "$e" || echo 'no connection')"; fi
}
eg_dns_sys() {
  local id=$1 n ip
  for n in example.com www.wikipedia.org www.google.com; do
    ip=$(timeout 4 getent ahostsv4 "$n" 2>/dev/null | awk 'NR == 1 { print $1 }')
    [[ -n $ip ]] || continue
    if is_private "$ip" || [[ $ip == 0.0.0.0 ]]; then eg_out "$id" FILTERED "$n -> $ip (sinkholed / private answer)"; return; fi
    eg_out "$id" OPEN "$n -> $ip"; return
  done
  eg_out "$id" BLOCKED "no external names resolve"
}
eg_dns_direct() { # ID udp|tcp
  local id=$1 proto=$2 s r a seen=""
  for s in 8.8.8.8 1.1.1.1; do
    if r=$(dns_q "$s" example.com "$proto"); then
      a=${r#* }
      if [[ -n $a ]] && ! is_private "$a"; then
        eg_out "$id" OPEN "real answer from $s (example.com A $a)"
        [[ $proto == udp ]] && echo "$s" > "$TMPD/eg_dnsdirect"
        return
      fi
      seen="$s answered $(rcode_name "${r%% *}")${a:+ A $a}"
    fi
  done
  if [[ -n $seen ]]; then eg_out "$id" FILTERED "$seen for example.com - DNS is intercepted/sinkholed, not reaching the internet"
  else eg_out "$id" BLOCKED "no answer from 8.8.8.8 or 1.1.1.1"; fi
}
eg_dot() {
  local id=$1 o
  if have openssl; then
    o=$(timeout 7 openssl s_client -connect 1.1.1.1:853 -servername cloudflare-dns.com </dev/null 2>&1)
    if grep -q 'Verify return code: 0' <<<"$o"; then eg_out "$id" OPEN "TLS handshake with 1.1.1.1:853, cert verified"
    elif grep -q 'BEGIN CERTIFICATE' <<<"$o"; then eg_out "$id" INTERCEPT "untrusted cert on 853 ($(short_dn "$(grep -m1 '^issuer=' <<<"$o")"))"
    elif grep -q '^CONNECTED' <<<"$o"; then eg_out "$id" FILTERED "TCP connected, TLS handshake killed (L7 filtering)"
    else eg_out "$id" BLOCKED "$(grep -m1 -oiE 'connection refused|no route to host|network is unreachable' <<<"$o" || echo 'timeout (silent drop)')"; fi
  elif timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/853' 2>/dev/null; then eg_out "$id" OPEN "TCP connect to 1.1.1.1:853"
  else eg_out "$id" BLOCKED "no TCP connect"; fi
}
eg_icmp() {
  local id=$1 o t e=""
  have ping || { eg_out "$id" NA "ping not installed"; return; }
  for t in 1.1.1.1 8.8.8.8; do
    o=$(ping -c 2 -W 2 -n "$t" 2>&1)
    [[ $o == *" bytes from "* ]] && { eg_out "$id" OPEN "echo reply from $t"; return; }
    [[ -n $e ]] || e=$(grep -m1 -oE 'From [0-9.]+ .*' <<<"$o")
  done
  eg_out "$id" BLOCKED "${e:-no reply (silent drop)}"
}
eg_ntp() {
  local id=$1 s f=$TMPD/ntpq; local -a b
  { printf '\x1b'; head -c 47 /dev/zero; } > "$f"
  for s in 162.159.200.1 216.239.35.0; do
    read -r -a b <<<"$(timeout 4 bash -c 'exec 3<>"/dev/udp/$1/123" || exit 1; cat "$2" >&3; dd bs=512 count=1 <&3 2>/dev/null' _ "$s" "$f" 2>/dev/null | od -An -v -tx1 | tr '\n' ' ')"
    if (( ${#b[@]} >= 48 )) && (( (16#${b[0]} & 7) == 4 )); then eg_out "$id" OPEN "NTP reply from $s (stratum $(( 16#${b[1]} )))"; return; fi
  done
  eg_out "$id" BLOCKED "no NTP reply"
}
eg_ipv6() {
  local id=$1
  (( ${HAS_V6:-0} )) || { eg_out "$id" NA "no global IPv6 address + default route"; return; }
  eg_curl "$id" 'https://[2606:4700:4700::1111]/' '[1-5][0-9][0-9]' '' -6
}
eg_ports() {
  local id=$1 ip p n=0 d=$TMPD/pq; local -a open=()
  ip=$(rslv portquiz.net) || { eg_out "$id" NODNS "portquiz.net did not resolve"; return; }
  mkdir -p "$d"
  for p in 80 $EG_PORTS; do
    if have curl; then
      ( curl -s --noproxy '*' --connect-timeout 5 -m 7 --resolve "portquiz.net:$p:$ip" "http://portquiz.net:$p/" 2>/dev/null | grep -qi 'port test successful' && : > "$d/$p" ) &
    else
      ( REQ_MT=7 raw_req "$d/raw$p" GET "http://$ip:$p/" -H "Host: portquiz.net" >/dev/null; grep -qi 'port test successful' "$d/raw$p" 2>/dev/null && : > "$d/$p" ) &
    fi
  done
  wait
  [[ -e $d/80 ]] && : > "$TMPD/eg_pq80"
  for p in $EG_PORTS; do n=$(( n + 1 )); [[ -e $d/$p ]] && open+=("$p"); done
  echo "${#open[@]} $n" > "$TMPD/egports"
  if (( ${#open[@]} )); then eg_out "$id" OPEN "${#open[@]}/$n open: $(join_by ' ' "${open[@]}")"; else eg_out "$id" BLOCKED "0/$n open"; fi
}
eg_own() {
  local id=$1 ip p n=0 d=$TMPD/own; local -a open=()
  ip=$(rslv "$EGRESS_HOST") || { eg_out "$id" NODNS "$EGRESS_HOST did not resolve"; return; }
  mkdir -p "$d"
  for p in 22 53 80 443 $EG_PORTS 8888 50050; do ( timeout 6 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$ip" "$p" 2>/dev/null && : > "$d/$p" ) & done
  wait
  for p in 22 53 80 443 $EG_PORTS 8888 50050; do n=$(( n + 1 )); [[ -e $d/$p ]] && open+=("$p"); done
  if (( ${#open[@]} )); then eg_out "$id" OPEN "${#open[@]}/$n raw TCP connects: $(join_by ' ' "${open[@]}")"; else eg_out "$id" BLOCKED "0/$n raw TCP connects"; fi
}
apt_mirror() {
  local u
  u=$(grep -hoE '^[[:space:]]*deb[[:space:]]+(\[[^]]*\][[:space:]]+)?https?://[^/[:space:]]+' /etc/apt/sources.list 2>/dev/null | grep -oE 'https?://[^/[:space:]]+' | head -n1)
  [[ -n $u ]] || u=$(grep -hoE '^URIs:[[:space:]]*https?://[^/[:space:]]+' /etc/apt/sources.list.d/*.sources 2>/dev/null | grep -oE 'https?://[^/[:space:]]+' | head -n1)
  [[ -n $u ]] || u=$(grep -hoE '^[[:space:]]*deb[[:space:]].*https?://[^/[:space:]]+' /etc/apt/sources.list.d/*.list 2>/dev/null | grep -oE 'https?://[^/[:space:]]+' | head -n1)
  printf '%s' "$u"
}

sec_egress() {
  hdr "EGRESS"
  printf '   %sDirect tests (proxy settings ignored unless a row says "via proxy"). Every probe checks the answer is genuine:%s\n' "$C_GRY" "$C_R"
  printf '   %sDNS transaction IDs, SSH/SMTP banners, page content, TLS issuer - so a middlebox answering for everyone is not counted as open.%s\n' "$C_GRY" "$C_R"
  local id mirror
  # phase 1: no name resolution needed
  eg_def dns_sys  DNS    "External name via platform DNS"   "example.com"                  indirect
  eg_def dns_udp  DNS    "Direct DNS, UDP/53"               "8.8.8.8 / 1.1.1.1"            strong
  eg_def dns_tcp  DNS    "Direct DNS, TCP/53"               "8.8.8.8 / 1.1.1.1"            strong
  eg_def dot      DNS    "DNS-over-TLS, TCP/853"            "1.1.1.1"                      strong
  eg_def doh      DNS    "DNS-over-HTTPS"                   "https://1.1.1.1/dns-query"    strong
  eg_def http_ip  WEB    "HTTP/80 to a raw IP"              "http://1.1.1.1"               strong
  eg_def https_ip WEB    "HTTPS/443 to a raw IP"            "https://1.1.1.1"              strong
  eg_def icmp     OTHER  "ICMP echo"                        "1.1.1.1 / 8.8.8.8"            strong
  eg_def ntp      OTHER  "NTP, UDP/123"                     "time.cloudflare / time.google" strong
  eg_def ipv6     OTHER  "IPv6 HTTPS"                       "[2606:4700:4700::1111]:443"   strong
  prog "Egress phase 1: DNS + raw-IP tests"
  BATCH=()
  eg_dns_sys dns_sys &                                                         BATCH+=($!)
  eg_dns_direct dns_udp udp &                                                  BATCH+=($!)
  eg_dns_direct dns_tcp tcp &                                                  BATCH+=($!)
  eg_dot dot &                                                                 BATCH+=($!)
  eg_curl doh 'https://1.1.1.1/dns-query?name=example.com&type=A' 200 '"Status"' -H 'accept: application/dns-json' & BATCH+=($!)
  eg_curl http_ip 'http://1.1.1.1/' '[23][0-9][0-9]' 'cloudflare' &          BATCH+=($!)
  eg_curl https_ip 'https://1.1.1.1/' '[23][0-9][0-9]' '' &                    BATCH+=($!)
  eg_icmp icmp &                                                               BATCH+=($!)
  eg_ntp ntp &                                                                 BATCH+=($!)
  eg_ipv6 ipv6 &                                                               BATCH+=($!)
  reap_batch 30000
  eg_collect "${EG_IDS[@]}"
  DNS_DIRECT=$(cat "$TMPD/eg_dnsdirect" 2>/dev/null)
  # phase 2: name-based tests (system DNS first; falls back to a public resolver if direct DNS worked)
  local -a p2=()
  eg_def http_arb  WEB    "HTTP/80 to an uncategorised site"   "http://example.com"            strong; p2+=(http_arb)
  eg_def https_arb WEB    "HTTPS/443 to an uncategorised site" "https://example.com"           strong; p2+=(https_arb)
  eg_def https_ggl WEB    "HTTPS/443 to a major site"          "https://www.google.com"        soft;   p2+=(https_ggl)
  eg_def https_gh  WEB    "HTTPS/443 to code hosting"          "https://github.com"            soft;   p2+=(https_gh)
  eg_def ssh22     TUNNEL "SSH on 22"                          "github.com:22"                 strong; p2+=(ssh22)
  eg_def ssh443    TUNNEL "SSH over 443 (port-only filtering?)" "ssh.github.com:443"           strong; p2+=(ssh443)
  eg_def http22    TUNNEL "Non-SSH over 22 (HTTP on port 22)"  "portquiz.net:22"               strong; p2+=(http22)
  eg_def smtp25    TUNNEL "SMTP on 25"                         "gmail-smtp-in.l.google.com"    strong; p2+=(smtp25)
  eg_def smtp587   TUNNEL "SMTP submission on 587"             "smtp.gmail.com"                strong; p2+=(smtp587)
  eg_def ports     TUNNEL "Arbitrary TCP ports ($(wc -w <<<"$EG_PORTS"))" "portquiz.net"        strong; p2+=(ports)
  [[ -n $EGRESS_HOST ]] && { eg_def own TUNNEL "Raw TCP to your listener" "$EGRESS_HOST" strong; p2+=(own); }
  case $CLOUD in
    azure)
      eg_def az_login CLOUD "Entra ID sign-in"                    "login.microsoftonline.com"     cloud; p2+=(az_login)
      eg_def az_arm   CLOUD "Azure Resource Manager"              "management.azure.com"          cloud; p2+=(az_arm)
      eg_def az_blob  CLOUD "Azure Storage, Microsoft-owned acct" "azureopendatastorage.blob..."  cloud; p2+=(az_blob) ;;
    aws)
      eg_def aws_sts  CLOUD "AWS STS ($AWS_REGION)"               "sts.$AWS_REGION.amazonaws.com" cloud; p2+=(aws_sts)
      eg_def aws_s3   CLOUD "AWS S3 ($AWS_REGION)"                "s3.$AWS_REGION.amazonaws.com"  cloud; p2+=(aws_s3)
      eg_def aws_ssm  CLOUD "AWS SSM ($AWS_REGION)"               "ssm.$AWS_REGION.amazonaws.com" cloud; p2+=(aws_ssm) ;;
    *)
      eg_def az_login CLOUD "Entra ID sign-in"                    "login.microsoftonline.com"     cloud; p2+=(az_login)
      eg_def aws_sts  CLOUD "AWS STS (global)"                    "sts.amazonaws.com"             cloud; p2+=(aws_sts) ;;
  esac
  mirror=$(apt_mirror)
  [[ -n $mirror ]] && { eg_def apt CLOUD "Ubuntu package mirror" "${mirror#*://}" cloud; p2+=(apt); }
  if [[ -n ${PROXY_URL:-} ]]; then
    eg_def proxy_arb PROXY "Uncategorised site via proxy" "https://example.com" strong; p2+=(proxy_arb)
    eg_def proxy_ms  PROXY "Microsoft site via proxy"     "https://www.microsoft.com" soft; p2+=(proxy_ms)
  fi
  prog "Egress phase 2: name-based tests"
  BATCH=()
  eg_curl http_arb  'http://example.com/'     200 'Example Domain' &           BATCH+=($!)
  eg_curl https_arb 'https://example.com/'    200 'Example Domain' &           BATCH+=($!)
  eg_curl https_ggl 'https://www.google.com/' '[23][0-9][0-9]' '' &            BATCH+=($!)
  eg_curl https_gh  'https://github.com/'     '[23][0-9][0-9]' '' &            BATCH+=($!)
  eg_banner ssh22  github.com 22 '^SSH-' &                                     BATCH+=($!)
  eg_banner ssh443 ssh.github.com 443 '^SSH-' &                                BATCH+=($!)
  eg_curl http22 'http://portquiz.net:22/' 200 'port test successful' &        BATCH+=($!)
  eg_banner smtp25  gmail-smtp-in.l.google.com 25 '^220' &                     BATCH+=($!)
  eg_banner smtp587 smtp.gmail.com 587 '^220' &                                BATCH+=($!)
  eg_ports ports &                                                             BATCH+=($!)
  [[ -n $EGRESS_HOST ]] && { eg_own own & BATCH+=($!); }
  case $CLOUD in
    azure)
      eg_curl az_login 'https://login.microsoftonline.com/' '[1-5][0-9][0-9]' 'x-ms-request-id' &  BATCH+=($!)
      eg_curl az_arm "$ARM_BASE/" '[1-5][0-9][0-9]' 'x-ms-(request-id|correlation-request-id|failure-cause)' & BATCH+=($!)
      eg_curl az_blob 'https://azureopendatastorage.blob.core.windows.net/' '[1-5][0-9][0-9]' 'Windows-Azure-Blob|x-ms-request-id' & BATCH+=($!) ;;
    aws)
      eg_curl aws_sts "https://sts.$AWS_REGION.amazonaws.com/" '[1-5][0-9][0-9]' 'x-amzn?-request-?id' & BATCH+=($!)
      eg_curl aws_s3  "https://s3.$AWS_REGION.amazonaws.com/"  '[1-5][0-9][0-9]' 'x-amz-(request-id|id-2)' & BATCH+=($!)
      eg_curl aws_ssm "https://ssm.$AWS_REGION.amazonaws.com/" '[1-5][0-9][0-9]' 'x-amzn?-request-?id' & BATCH+=($!) ;;
    *)
      eg_curl az_login 'https://login.microsoftonline.com/' '[1-5][0-9][0-9]' 'x-ms-request-id' & BATCH+=($!)
      eg_curl aws_sts 'https://sts.amazonaws.com/' '[1-5][0-9][0-9]' 'x-amzn?-request-?id' &         BATCH+=($!) ;;
  esac
  [[ -n $mirror ]] && { eg_curl apt "$mirror/ubuntu/dists/" 200 'Index of|Release' & BATCH+=($!); }
  if [[ -n ${PROXY_URL:-} ]]; then
    eg_curl proxy_arb 'https://example.com/' 200 'Example Domain' -x "$PROXY_URL" & BATCH+=($!)
    eg_curl proxy_ms 'https://www.microsoft.com/' '[23][0-9][0-9]' '' -x "$PROXY_URL" & BATCH+=($!)
  fi
  reap_batch 40000
  eg_collect "${p2[@]}"
  prog_clear
  # portquiz can't vouch for arbitrary ports if it's unreachable while plain HTTP works
  if [[ ${EG_RES[ports]} == BLOCKED && ${EG_RES[http_arb]} == OPEN && ! -e $TMPD/eg_pq80 ]]; then EG_RES[ports]=INCONC; EG_DET[ports]="portquiz.net unreachable even on 80 - can't judge"; fi
  [[ ${EG_RES[http22]} == BLOCKED && ${EG_RES[ports]} == INCONC ]] && EG_RES[http22]=INCONC

  local -a rows=("$(row AREA TEST RESULT TARGET DETAIL)") ordered=(); local prev="" area res cls lbl a
  for a in DNS WEB TUNNEL OTHER CLOUD PROXY; do for id in "${EG_IDS[@]}"; do [[ ${EG_AREA[$id]} == "$a" ]] && ordered+=("$id"); done; done
  for id in "${ordered[@]}"; do
    area=${EG_AREA[$id]}; [[ $area == "$prev" ]] && area="" || prev=$area
    res=${EG_RES[$id]:-?}; cls=${EG_CLASS[$id]}
    case $res in
      OPEN) case $cls in strong) lbl="${C_RED}${C_B}OPEN${C_R}" ;; indirect|soft) lbl="${C_YEL}${C_B}OPEN${C_R}" ;; *) lbl="${C_BLU}${C_B}OPEN${C_R}" ;; esac ;;
      INTERCEPT) lbl="${C_YEL}${C_B}INTERCEPTED${C_R}" ;;
      BLOCKED)   lbl="${C_GRN}BLOCKED${C_R}" ;;
      FILTERED)  lbl="${C_GRN}FILTERED${C_R}" ;;
      NODNS)     lbl="${C_GRY}NO DNS${C_R}" ;;
      NA)        lbl="${C_GRY}N/A${C_R}" ;;
      INCONC)    lbl="${C_GRY}INCONCLUSIVE${C_R}" ;;
      *)         lbl="$res" ;;
    esac
    rows+=("$(row "${C_B}$area${C_R}" "${EG_LABEL[$id]}" "$lbl" "${EG_TARGET[$id]}" "${EG_DET[$id]}")")
  done
  printf '\n'; tbl "${rows[@]}"
  note "OPEN colours: red = genuine egress · yellow = acceptable-ish but worth noting · blue = cloud/platform endpoint"
  eg_verdict
  sec_done
}

eg_verdict() {
  local id res cls st=0 so=0 pr=0 pt=0 badge
  local -a strong=() soft=() cloud=() cav=()
  for id in "${EG_IDS[@]}"; do
    res=${EG_RES[$id]:-}; cls=${EG_CLASS[$id]}
    case $res in NA|INCONC|"") continue ;; esac
    [[ $cls == strong ]] && st=$(( st + 1 ))
    [[ $res == OPEN || $res == INTERCEPT ]] || continue
    case $cls in
      strong)   so=$(( so + 1 )); strong+=("${EG_LABEL[$id]}") ;;
      soft)     soft+=("${EG_LABEL[$id]}") ;;
      cloud)    cloud+=("${EG_LABEL[$id]}") ;;
      indirect) cav+=("External DNS resolves through the platform resolver -> a DNS tunnelling / exfil channel exists") ;;
    esac
  done
  [[ ${EG_RES[az_blob]:-} == OPEN ]] && cav+=("A Microsoft-owned storage account answers -> storage egress isn't pinned to your own accounts (exfil to attacker storage)")
  [[ ${EG_RES[aws_s3]:-} == OPEN ]] && cav+=("S3 regional endpoint answers -> confirm the endpoint / bucket policies limit it to org buckets")
  for id in "${EG_IDS[@]}"; do [[ ${EG_RES[$id]:-} == INTERCEPT ]] && { cav+=("TLS interception in the path (${EG_LABEL[$id]})"); break; }; done
  [[ -r $TMPD/egports ]] && read -r pr pt < "$TMPD/egports"
  if (( so == 0 )); then
    if (( ${#soft[@]} + ${#cloud[@]} )); then VERDICT="SOME EGRESS, LOCKED DOWN WELL"; VCLASS=good
    else VERDICT="NO EGRESS"; VCLASS=good; fi
  elif (( st > 0 && so * 100 / st >= 75 )) && (( pt == 0 || pr * 100 / pt >= 60 )); then VERDICT="FULL EGRESS"; VCLASS=verybad
  else VERDICT="EXCESSIVE EGRESS"; VCLASS=bad; fi
  case $VCLASS in
    good)    badge="${C_OKBG}  EGRESS VERDICT:  $VERDICT (good)  ${C_R}" ;;
    bad)     badge="${C_BADBG}  EGRESS VERDICT:  $VERDICT (bad)  ${C_R}" ;;
    verybad) badge="${C_BADBG}  EGRESS VERDICT:  $VERDICT (very bad)  ${C_R}" ;;
  esac
  [[ -z $C_OKBG ]] && badge="[ ${badge//  / } ]"
  printf '\n   %s\n' "$badge"
  (( ${#strong[@]} )) && { printf '\n   %sWhy:%s\n' "$C_B" "$C_R"; for id in "${strong[@]}"; do bad "$id"; done; }
  (( ${#soft[@]} + ${#cloud[@]} )) && { printf '\n   %sReachable, usually acceptable:%s\n' "$C_B" "$C_R"; for id in "${soft[@]}" "${cloud[@]}"; do info "$id"; done; }
  (( ${#cav[@]} )) && { printf '\n   %sCaveats:%s\n' "$C_B" "$C_R"; for id in "${cav[@]}"; do warn "$id"; done; }
  case $VCLASS in
    verybad) finding HIGH "Full outbound internet access ($so/$st egress tests open)" ;;
    bad)     finding HIGH "Excessive egress: $(join_by ', ' "${strong[@]}")" ;;
  esac
  [[ ${EG_RES[dns_sys]:-} == OPEN ]] && finding LOW "External DNS resolution via platform resolver (DNS exfil channel)"
  [[ ${EG_RES[az_blob]:-} == OPEN ]] && finding MED "Third-party Azure Storage reachable (storage exfil path)"
  EG_SUM="$VERDICT ($VCLASS)$( [[ ${EG_RES[dns_sys]:-} == OPEN ]] && echo ' · external DNS resolves (exfil channel)')"
  EG_OPEN_STRONG=("${strong[@]}"); EG_OPEN_SOFT=("${soft[@]}"); EG_OPEN_CLOUD=("${cloud[@]}"); EG_CAV=("${cav[@]}"); EG_PR=$pr; EG_PT=$pt
}

# ═══════════════════════════════════════════════════════════════════════════════ 8. routing & blackholes
fmt_route_get() {
  local o=$1 via dev
  case $o in
    *"Invalid argument"*)   printf '%s' "${C_RED}${C_B}BLACKHOLE route${C_R} - dropped by this kernel" ;;
    *"No route to host"*)   printf '%s' "${C_RED}${C_B}UNREACHABLE route${C_R} - rejected by this kernel" ;;
    *"Permission denied"*)  printf '%s' "${C_RED}${C_B}PROHIBIT route${C_R} - rejected by this kernel" ;;
    *"Network is unreachable"*) printf '%s' "${C_RED}no route at all${C_R}" ;;
    *)
      [[ $o =~ \ via\ ([^ ]+) ]] && via=${BASH_REMATCH[1]}
      [[ $o =~ \ dev\ ([^ ]+) ]] && dev=${BASH_REMATCH[1]}
      if [[ -n $via ]]; then printf 'via %s dev %s' "$via" "$dev"; else printf 'on-link, dev %s' "${dev:-?}"; fi ;;
  esac
}
trace_hops() { # IP -> "hop > hop > ..." via TTL-limited pings (1..6)
  local ip=$1 t h tf=$TMPD/tr.$RANDOM; local -a hops=()
  have ping || { printf 'n/a (no ping)'; return; }
  BATCH=()
  for t in 1 2 3 4 5 6; do
    ( r=$(ping -c 1 -W 2 -n -t "$t" "$ip" 2>&1)
      if [[ $r == *" bytes from "* ]]; then echo "DEST"
      else x=$(grep -m1 -oE 'From [0-9.]+' <<<"$r" | cut -d' ' -f2); echo "${x:-*}"; fi ) > "$tf.$t" &
    BATCH+=($!)
  done
  reap_batch 4000
  for t in 1 2 3 4 5 6; do h=$(cat "$tf.$t" 2>/dev/null); hops+=("${h:-*}"); [[ $h == DEST ]] && break; done
  join_by ' > ' "${hops[@]}"
}
bh_verify() { # CIDR
  local net p base size k a s o kd ip port st hops verdict mbox=0
  local -a smp=() icmp_ok=() icmp_err=() t_open=() t_rst=() t_unr=(); local -A seen=()
  net=$(norm_cidr "$1"); p=${net#*/}; ip2int_v "${net%/*}"; base=$INT; size=$(( 1 << (32 - p) ))
  if (( p >= 31 )); then for (( k = 0; k < size; k++ )); do smp+=("$(int2ip $(( base + k )))"); done
  else
    for k in 1 4 10 $(( size / 2 )) $(( size - 2 )); do
      (( k >= 1 && k <= size - 2 )) || continue
      a=$(int2ip $(( base + k ))); [[ -n ${seen[$a]:-} ]] && continue; seen[$a]=1; smp+=("$a")
    done
  fi
  kd=$(ip -4 route get "${smp[0]}" 2>&1 | head -n1)
  BATCH=()
  for s in "${smp[@]}"; do ping -c 1 -W 2 -n "$s" > "$TMPD/bh.$s" 2>&1 & BATCH+=($!); done
  reap_batch 4000
  for s in "${smp[@]}"; do
    o=$(cat "$TMPD/bh.$s" 2>/dev/null)
    [[ $o == *" bytes from "* ]] && icmp_ok+=("$s")
    a=$(grep -m1 -oE 'From [0-9.]+ .*(nreachable|filtered|rohibited)' <<<"$o"); [[ -n $a ]] && icmp_err+=("$a")
  done
  local save=$TCP_MS; (( TCP_MS < 2000 )) && TCP_MS=2000
  while read -r ip port st; do
    case $st in open) t_open+=("$ip:$port") ;; closed) t_rst+=("$ip:$port") ;; unreach|prohibit) t_unr+=("$ip:$port") ;; esac
  done < <(for s in "${smp[@]}"; do for port in $BH_PORTS; do printf '%s %s\n' "$s" "$port"; done; done | tcp_sweep 2>/dev/null)
  TCP_MS=$save
  if [[ $kd == *"Invalid argument"* || $kd == *"No route to host"* || $kd == *"Permission denied"* ]]; then hops="n/a - dropped locally before leaving the VM"
  else hops=$(trace_hops "${smp[0]}"); fi
  sub "$net" "(sampled ${smp[*]} · ICMP + TCP $BH_PORTS)"
  if (( ${#icmp_ok[@]} + ${#t_open[@]} + ${#t_rst[@]} )); then
    verdict="LEAKS"
    bad "${C_RED}${C_B}NOT blackholed${C_R} - got answers back:"
    (( ${#icmp_ok[@]} )) && note "ICMP echo from: ${icmp_ok[*]}"
    (( ${#t_open[@]} )) && note "TCP open: ${t_open[*]:0:10}"
    (( ${#t_rst[@]} )) && note "TCP RST (path open, nothing listening): ${t_rst[*]:0:10}"
    local -A sig=(); local sp; for s in "${smp[@]}"; do sp=""; for a in "${t_open[@]}"; do [[ ${a%:*} == "$s" ]] && sp+="o${a##*:}"; done; for a in "${t_rst[@]}"; do [[ ${a%:*} == "$s" ]] && sp+="r${a##*:}"; done; sig[${sp:-none}]=1; done
    (( ${#smp[@]} >= 3 && ${#sig[@]} == 1 )) && [[ -z ${sig[none]:-} ]] && { mbox=1; note "every sampled IP answered identically - probably a proxy/NVA answering for the whole range, not real hosts"; }
    local -a ev=("${icmp_ok[@]:0:2}" "${t_open[@]:0:3}" "${t_rst[@]:0:2}")
    finding HIGH "Prefix $net is meant to be blackholed but answered ($(join_by ', ' "${ev[@]}"))"
  elif [[ $kd == *"Invalid argument"* || $kd == *"No route to host"* || $kd == *"Permission denied"* ]]; then
    verdict="KERNEL"; good "Dropped by a ${C_B}local kernel route${C_R} on this VM ($(fmt_route_get "$kd"))"
  elif (( ${#icmp_err[@]} + ${#t_unr[@]} )); then
    verdict="REJECT"; warn "Blocked, but ${C_B}actively rejected${C_R} rather than silently blackholed:"
    (( ${#icmp_err[@]} )) && note "${icmp_err[0]}"
    (( ${#t_unr[@]} )) && note "TCP got ICMP unreachable/prohibited for ${t_unr[*]:0:6}"
  else
    verdict="SILENT"; good "Silent drop on every probe - consistent with a blackhole route"
    note "(an NSG/SG/firewall deny looks identical from inside the VM; confirm with the route table if it matters)"
  fi
  note "path: $hops"
  BH_SUM+=("$net: $verdict")
  J_BH+=("$(jo prefix s "$net" verdict s "$verdict" samples r "$(ja s "${smp[@]}")" icmp_replies r "$(ja s "${icmp_ok[@]}")" \
               tcp_open r "$(ja s "${t_open[@]}")" tcp_rst r "$(ja s "${t_rst[@]}")" rejected r "$(ja s "${icmp_err[@]}" "${t_unr[@]}")" \
               middlebox b "$mbox" path s "$hops")")
}

sec_routing() {
  hdr "ROUTING & BLACKHOLE CHECKS"
  printf '   %sA blackhole route silently drops traffic for a prefix instead of forwarding it: a Linux blackhole/unreachable/prohibit%s\n' "$C_GRY" "$C_R"
  printf '   %sroute, an Azure UDR with next hop "None", or an AWS VPC/TGW route in state "blackhole". From inside a VM the cloud%s\n' "$C_GRY" "$C_R"
  printf "   %sones look exactly like an NSG/SG drop (silent timeout), so pass the scope's prefixes with -b and they get verified.%s\n" "$C_GRY" "$C_R"
  local l typ dest via dev src met proto c d bh rules o; local -a w rows
  sub "Kernel routing table" "(IPv4, main)"
  rows=("$(row DESTINATION TYPE VIA DEV DETAILS)")
  while read -r l; do
    [[ -n $l ]] || continue
    read -r -a w <<<"$l"; typ=unicast
    case ${w[0]} in blackhole|unreachable|prohibit|throw|local|broadcast|multicast|nat) typ=${w[0]}; w=("${w[@]:1}") ;; esac
    dest=${w[0]}; via="-"; dev="-"; src=""; met=""; proto=""
    for (( c = 1; c < ${#w[@]}; c++ )); do
      case ${w[c]} in via) via=${w[c+1]} ;; dev) dev=${w[c+1]} ;; src) src=${w[c+1]} ;; metric) met=${w[c+1]} ;; proto) proto=${w[c+1]} ;; esac
    done
    case $typ in blackhole|unreachable|prohibit) typ="${C_RED}${C_B}$typ${C_R}" ;; esac
    local -a dl=(); [[ -n $proto ]] && dl+=("proto $proto"); [[ -n $src ]] && dl+=("src $src"); [[ -n $met ]] && dl+=("metric $met")
    rows+=("$(row "$dest" "$typ" "$via" "$dev" "$(join_by ' · ' "${dl[@]}")")")
  done < <(ip -4 route show table main 2>/dev/null)
  tbl "${rows[@]}"

  sub "Blackhole / unreachable / prohibit routes" "(every table, IPv4 + IPv6)"
  bh=$( { for typ in blackhole unreachable prohibit; do ip -4 route show table all type "$typ"; ip -6 route show table all type "$typ"; done; } 2>/dev/null | grep -v 'metric 4294967295' | sed 's/[[:space:]]*$//' | sort -u)
  if [[ -n $bh ]]; then
    while read -r l; do warn "$l"; done <<<"$bh"
    mapfile -t KBH_LINES <<<"$bh"
    KBH=$(grep -c . <<<"$bh"); finding INFO "Kernel null routes on this VM: $(paste -sd';' <<<"$bh" | sed 's/;/; /g')"
  else good "None - this kernel isn't null-routing anything"; KBH=0; fi

  sub "Policy routing rules"
  rules=$(ip rule show 2>/dev/null | grep -vE '^(0|32766|32767):')
  if [[ -n $rules ]]; then while read -r l; do info "$l"; done <<<"$rules"; else none "Default rules only (local, main, default)"; fi
  [[ -n $rules ]] && mapfile -t J_RULES <<<"$rules"

  sub "Kernel route lookup for key destinations"
  local -a dests=("1.1.1.1|internet")
  [[ $CLOUD == azure ]] && dests+=("168.63.129.16|Azure WireServer / DNS")
  dests+=("$IMDS|metadata service")
  for c in "${TARGETS[@]}"; do dests+=("$(first_host "$c")|-t $c"); done
  for c in "${BLACKHOLES[@]}"; do dests+=("$(first_host "$c")|-b $c"); done
  rows=("$(row DESTINATION ROLE 'KERNEL DECISION')")
  for d in "${dests[@]}"; do o=$(ip -4 route get "${d%%|*}" 2>&1 | head -n1); rows+=("$(row "${d%%|*}" "${d#*|}" "$(fmt_route_get "$o")")"); done
  tbl "${rows[@]}"

  sub "Cloud route table" "(the fabric's view)"
  if [[ $CLOUD == aws ]]; then
    if [[ -n ${AWS_AK:-} && ${AWS_API_OK:-0} == 1 ]]; then
      local f=$TMPD/rt.xml routes
      aws_call ec2 "$AWS_REGION" "ec2.$AWS_REGION.amazonaws.com" "Action=DescribeRouteTables&Filter.1.Name=association.subnet-id&Filter.1.Value.1=$AWS_SUBNET&Version=2016-11-15" "$f"
      if [[ $AWS_CODE == 200 ]] && ! grep -q '<routeTableId>' "$f"; then
        aws_call ec2 "$AWS_REGION" "ec2.$AWS_REGION.amazonaws.com" "Action=DescribeRouteTables&Filter.1.Name=association.main&Filter.1.Value.1=true&Filter.2.Name=vpc-id&Filter.2.Value.1=$AWS_VPC&Version=2016-11-15" "$f"
      fi
      case $AWS_CODE in
        200)
          routes=$(awk 'BEGIN { RS = "<item>" } /<destinationCidrBlock>|<destinationIpv6CidrBlock>|<destinationPrefixListId>/ {
                     d = ""; t = "-"; s = "?"
                     if (match($0, /<destinationCidrBlock>[^<]*/)) d = substr($0, RSTART + 22, RLENGTH - 22)
                     else if (match($0, /<destinationIpv6CidrBlock>[^<]*/)) d = substr($0, RSTART + 26, RLENGTH - 26)
                     else if (match($0, /<destinationPrefixListId>[^<]*/)) d = substr($0, RSTART + 25, RLENGTH - 25)
                     n = split("gatewayId natGatewayId transitGatewayId networkInterfaceId vpcPeeringConnectionId instanceId egressOnlyInternetGatewayId localGatewayId carrierGatewayId vpcEndpointId coreNetworkArn", T, " ")
                     for (i = 1; i <= n; i++) if (match($0, "<" T[i] ">[^<]*")) { t = substr($0, RSTART + length(T[i]) + 2, RLENGTH - length(T[i]) - 2); break }
                     if (match($0, /<state>[^<]*/)) s = substr($0, RSTART + 7, RLENGTH - 7)
                     print d "\t" t "\t" s }' "$f")
          rows=("$(row DESTINATION TARGET STATE)")
          while IFS=$'\t' read -r dest via st; do
            [[ -n $dest ]] || continue
            J_RT+=("$(jo dest s "$dest" target s "$via" state s "$st")")
            if [[ $st == blackhole ]]; then st="${C_RED}${C_B}blackhole${C_R}"; finding INFO "AWS route $dest -> $via is in state blackhole"; fi
            rows+=("$(row "$dest" "$via" "$st")")
          done <<<"$routes"
          J_RT_STATUS=ok; J_RT_ID=$(xml_val routeTableId "$f")
          info "Route table for $AWS_SUBNET ($J_RT_ID)"; tbl "${rows[@]}"
          note "Transit Gateway blackholes live in TGW route tables (ec2:SearchTransitGatewayRoutes), not here" ;;
        000) J_RT_STATUS="EC2 API unreachable"; none "EC2 API unreachable from this VM (no egress / no ec2 VPC endpoint)" ;;
        *)   J_RT_STATUS="denied (HTTP $AWS_CODE)"; none "EC2 API answered HTTP $AWS_CODE ($(xml_val Code "$f")) - the role can't read route tables" ;;
      esac
    else J_RT_STATUS="no instance-role creds / AWS API path"; none "No usable instance-role creds / AWS API path - can't read the VPC route table from here"; fi
  elif [[ $CLOUD == azure ]]; then
    J_RT_STATUS="not visible from inside an Azure VM"
    none "Azure UDRs aren't visible from inside the VM. To confirm a \"None\" next hop (= blackhole):"
    note "az network nic list -g $AZ_RG --query \"[?virtualMachine.id!=null && ends_with(virtualMachine.id, '/$AZ_VM')].name\" -o tsv"
    note "az network nic show-effective-route-table -g $AZ_RG -n <nic> -o table      (look for Next Hop Type = None)"
  else none "Not in Azure/AWS"; fi

  sub "Blackhole verification" "(-b prefixes)"
  if (( ${#BLACKHOLES[@]} )); then for c in "${BLACKHOLES[@]}"; do bh_verify "$c"; done
  else none "No -b prefixes given - pass the scope doc's blackholed prefixes (-b 10.99.0.0/16,...) and each one gets probed"; fi
  sec_done
}

# ═══════════════════════════════════════════════════════════════════════════════ 9. local exposure
where_is() { # IP -> label
  local ip=$1
  case $ip in
    169.254.169.254) echo "metadata service"; return ;;
    168.63.129.16)   echo "Azure WireServer/DNS"; return ;;
    127.*|::1)       echo "loopback"; return ;;
  esac
  if in_local "$ip"; then echo "local subnet"
  elif is_private "$ip"; then echo "${C_YEL}other private network${C_R}"
  elif valid_ip "$ip"; then echo "${C_RED}internet${C_R}"
  else echo "?"; fi
}
sec_local() {
  hdr "LOCAL EXPOSURE & LIVE CONNECTIONS"
  local proto st lq sq loc peer proc addr port exp who wl key ip
  local -a rows; local -A agg=()
  sub "Listening sockets"
  rows=("$(row PROTO ADDRESS PORT EXPOSURE PROCESS)")
  while read -r proto st lq sq loc peer proc; do
    [[ -n $loc ]] || continue
    addr=${loc%:*}; port=${loc##*:}; addr=${addr#[}; addr=${addr%]}; addr=${addr%%%*}
    case $addr in
      0.0.0.0|'*'|::|'[::]') exp="${C_YEL}all interfaces${C_R}" ;;
      127.*|::1)             exp="${C_GRY}localhost only${C_R}" ;;
      *)                     exp="this address" ;;
    esac
    who=$(grep -oE '\("[^"]+",pid=[0-9]+' <<<"$proc" | head -n1 | sed -E 's/\("([^"]+)",pid=([0-9]+)/\1 (pid \2)/')
    rows+=("$(row "$proto" "$addr" "$port" "$exp" "${who:--}")")
    J_LISTEN+=("$(jo proto s "$proto" address s "$addr" port n "$port" exposure s "$exp" process s "${who:-}")")
  done < <(ss -tulnp 2>/dev/null | tail -n +2)
  if (( ${#rows[@]} > 1 )); then tbl "${rows[@]}"; else none "No listening sockets visible"; fi
  (( EUID == 0 )) || note "process names for other users' sockets need root"

  sub "Established TCP connections" "(who this box is actually talking to)"
  while read -r lq sq loc peer proc; do
    [[ -n $peer ]] || continue
    ip=${peer%:*}; port=${peer##*:}; ip=${ip#[}; ip=${ip%]}; ip=${ip#::ffff:}
    who=$(grep -oE '\("[^"]+"' <<<"$proc" | head -n1 | tr -d '("')
    key="$ip|$port|${loc##*:}|${who:--}"
    agg[$key]=$(( ${agg[$key]:-0} + 1 ))
  done < <(ss -tnp state established 2>/dev/null | tail -n +2)
  rows=("$(row PEER 'PEER PORT' 'LOCAL PORT' PROCESS CONNS WHERE)")
  for key in "${!agg[@]}"; do
    IFS='|' read -r ip port loc who <<<"$key"
    wl=$(where_is "$ip")
    rows+=("$(row "$ip" "$port" "$loc" "$who" "${agg[$key]}" "$wl")")
    J_EST+=("$(jo peer s "$ip" port n "$port" local_port n "$loc" process s "$who" count n "${agg[$key]}" where s "$wl")")
    [[ $wl == *"other private"* ]] && HINTS+=("$ip|established TCP :$port")
    [[ $wl == *internet* ]] && finding INFO "Live connection to internet host $ip:$port (${who})"
  done
  if (( ${#rows[@]} > 1 )); then
    { printf '%s\n' "${rows[0]}"; printf '%s\n' "${rows[@]:1}" | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n | head -n 40; } > "$TMPD/est"
    mapfile -t rows < "$TMPD/est"; tbl "${rows[@]}"
  else none "No established TCP connections"; fi

  sub "Network / cloud file systems"
  local m; m=$(awk '$3 ~ /^(nfs|nfs4|cifs|smb3|smbfs|fuse\.blobfuse2?|fuse\.s3fs|fuse\.goofys|fuse\.mountpoint-s3|lustre|efs|9p)$/ { print $3 "  " $1 "  ->  " $2 }' /proc/mounts 2>/dev/null)
  [[ -n $m ]] && mapfile -t J_MOUNTS <<<"$m"
  if [[ -n $m ]]; then while read -r l; do info "$l"; done <<<"$m"; else none "None mounted"; fi

  sub "Host firewall"
  if (( EUID == 0 )); then
    if have iptables; then
      local pol cnt; pol=$(iptables -S 2>/dev/null | awk '$1 == "-P" { printf "%s=%s ", $2, $3 }'); cnt=$(iptables -S 2>/dev/null | grep -c '^-A')
      kv "iptables" "policies: ${pol:-?}· $cnt rule(s)"
    fi
    have nft && kv "nftables" "$(nft list ruleset 2>/dev/null | grep -cE '\b(drop|reject|accept)\b') verdict statement(s)"
    have ufw && kv "ufw" "$(ufw status 2>/dev/null | head -n1)"
  else none "needs root to read firewall rules"; fi

  sub "Misc"
  local found=0
  if [[ -S /var/run/docker.sock ]]; then
    if [[ -w /var/run/docker.sock ]]; then warn "Docker socket is writable by $(id -un) (root-equivalent)"; LOCAL_DOCKER=writable; (( EUID == 0 )) || finding MED "Writable docker.sock for $(id -un)"
    else info "Docker socket present (not writable by $(id -un))"; LOCAL_DOCKER=present; fi
    found=1
  fi
  for m in amazon-ssm-agent waagent azuremonitoragent omsagent himds; do pgrep -x "$m" >/dev/null 2>&1 && { info "Agent running: $m"; found=1; }; done
  (( found )) || none "Nothing notable"
  sec_done
}

# ═══════════════════════════════════════════════════════════════════════════════ summary
sline() { local pad=$(( 14 - ${#1} - 1 )); (( pad < 1 )) && pad=1; printf '   %s%s:%s%*s%s\n' "$C_B" "$1" "$C_R" "$pad" '' "$2"; }
sec_summary() {
  local t r cidr nl ni nt na nd desc loc net id s sev; local -a disc=() bh=()
  printf -v t ' SUMMARY   %s   %s ' "$(hostname)" "$(date '+%Y-%m-%d %H:%M %Z')"
  if [[ -n $C_SBAR ]]; then printf '\n\n%s%s%*s%s\n\n' "$C_SBAR" "$t" $(( W > ${#t} ? W - ${#t} : 0 )) '' "$C_R"
  else printf '\n\n####%s####\n\n' "$t"; fi
  case $CLOUD in
    azure) loc="Azure · tenant ${AZ_TENANT:-?} · sub $AZ_SUB · rg $AZ_RG · vm $AZ_VM ($AZ_LOC)" ;;
    aws)   loc="AWS · account $AWS_ACCOUNT · $AWS_REGION · $AWS_VPC · $AWS_SUBNET · $AWS_IID" ;;
    *)     loc="not Azure/AWS (no metadata service)" ;;
  esac
  net="$(join_by ', ' "${LOCAL_NETS[@]}") · gw ${DEF_GW:-none} (${DEF_DEV:-?})"
  case $CLOUD in azure) t=${AZ_PUBIP:-none}; net+=" · public IP: ${t% }" ;; aws) net+=" · public IP: ${AWS_PUBIP:-none}" ;; esac
  sline "Location" "$loc"
  sline "Source net" "$net"
  for s in "${ID_SUMMARY[@]}"; do sline "Identity" "$s"; done
  (( ${#ID_SUMMARY[@]} )) || sline "Identity" "n/a"
  sline "Disk creds" "$( (( ${DISK_SUM:-0} )) && printf '%s%d item(s) - see section 6%s' "$C_YEL" "$DISK_SUM" "$C_R" || echo "none found")"
  for r in "${R_SUM[@]}"; do
    IFS='|' read -r cidr nl ni nt na nd desc <<<"$r"
    disc+=("$cidr${desc:+ [$desc]}: ${C_B}$nl live${C_R} (icmp $ni · tcp $nt · arp $na · dns $nd)")
  done
  for s in "${SKIPPED[@]}"; do disc+=("${s%%|*}: skipped (too big)"); done
  if (( ${#disc[@]} )); then for s in "${disc[@]}"; do sline "Discovery" "$s"; done; else sline "Discovery" "nothing swept"; fi
  sline "Services" "${SCAN_SUM:-not scanned}"
  case ${VCLASS:-} in
    good) sline "Egress" "${C_GRN}${C_B}${EG_SUM}${C_R}" ;;
    *)    sline "Egress" "${C_RED}${C_B}${EG_SUM:-?}${C_R}" ;;
  esac
  bh=("kernel null routes: ${KBH:-0}")
  for s in "${BH_SUM[@]}"; do bh+=("$s"); done
  sline "Blackholes" "$(join_by ' · ' "${bh[@]}")"
  if (( ${#HINTS[@]} )); then
    local -A hs=(); local -a hl=()
    for s in "${HINTS[@]}"; do [[ -n ${hs[${s%%|*}]:-} ]] && continue; hs[${s%%|*}]=1; hl+=("${s%%|*} (${s#*|})"); done
    sline "Seen elsewhere" "$(join_by ', ' "${hl[@]:0:8}") ${C_GRY}<- candidate -t targets${C_R}"
  fi
  printf '\n'
  if (( ${#FINDINGS[@]} )); then
    printf '   %sFindings%s\n' "$C_B" "$C_R"
    for sev in HIGH MED LOW INFO; do
      for s in "${FINDINGS[@]}"; do
        [[ ${s%%|*} == "$sev" ]] || continue
        case $sev in
          HIGH) printf '   %s%-4s%s  %s\n' "$C_RED$C_B" "$sev" "$C_R" "${s#*|}" ;;
          MED)  printf '   %s%-4s%s  %s\n' "$C_YEL$C_B" "$sev" "$C_R" "${s#*|}" ;;
          LOW)  printf '   %s%-4s%s  %s\n' "$C_BLU$C_B" "$sev" "$C_R" "${s#*|}" ;;
          INFO) printf '   %s%-4s%s  %s\n' "$C_GRY" "$sev" "$C_R" "${s#*|}" ;;
        esac
      done
    done
  else good "No findings flagged"; fi
  now_ms_v
  printf '\n   %sruntime %s · netrecon v%s%s\n\n' "$C_GRY" "$(fmt_ms $(( NOW_MS - RUN_T0 )))" "$VERSION" "$C_R"
}

# ═══════════════════════════════════════════════════════════════════════════════ JSON output
# One file per run for netrecon2csv.py. "environment" starts as INSERT_HERE - set it to the
# subscription/tenancy/account name before parsing. Secrets are never written (keys masked).
json_doc() { # prints the document from write_json's locals (bash scoping is dynamic)
  printf '{\n  "environment": "INSERT_HERE",\n  "environment_hint": "%s",\n' "$JESC"
  printf '  "schema": "netrecon/1",\n  "script_version": "%s",\n' "$VERSION"
  printf '  "run": %s,\n  "cloud": %s,\n  "network": %s,\n  "discovery": %s,\n  "scan": %s,\n' "$run" "$cloud" "$network" "$discovery" "$scan"
  printf '  "egress": %s,\n  "routing": %s,\n  "identity": %s,\n  "local": %s,\n  "findings": %s\n}\n' "$egress" "$routing" "$identity" "$loc" "$(ja r "${fj[@]}")"
}
write_json() {
  local f=$JSON_FILE base hint s id ip p run cloud network discovery scan egress routing identity loc az="null" aws="null"
  local -a sk=() sh=() op=() et=() hn=() fj=(); local -A hseen=()
  if [[ -z $f ]]; then
    if [[ -n $OUTFILE ]]; then
      base=${OUTFILE##*/}
      if [[ $base == *.* ]]; then f="${OUTFILE%.*}.json"; else f="$OUTFILE.json"; fi
      [[ $f == "$OUTFILE" ]] && f="$OUTFILE.netrecon.json"
    else f="./netrecon-$(hostname)-$(date +%Y%m%d-%H%M%S).json"; fi
  fi
  case $CLOUD in
    azure) hint="Azure · subscription ${AZ_SUB:-?} · resource group ${AZ_RG:-?}" ;;
    aws)   hint="AWS · account ${AWS_ACCOUNT:-?} · ${AWS_VPC:-?}" ;;
    *)     hint="no cloud metadata · $(hostname)" ;;
  esac
  now_ms_v
  run=$(jo started s "${RUN_STARTED:-}" finished s "$(date -Iseconds)" runtime_s n "$(( (NOW_MS - RUN_T0) / 1000 ))" hostname s "$(hostname)" \
           fqdn s "${RUN_FQDN:-}" user s "$(id -un)" root b "$(( EUID == 0 ))" os s "${RUN_OS:-}" kernel s "${RUN_KERNEL:-}" args s "$NR_ARGV" \
           ports s "${PORT_DESC:-}" tcp_timeout_s s "$TCP_TIMEOUT" targets r "$(ja s "${TARGETS[@]}")" blackhole_prefixes r "$(ja s "${BLACKHOLES[@]}")")
  if [[ $CLOUD == azure ]]; then
    az=$(jo tenant_id s "${AZ_TENANT:-}" subscription_id s "${AZ_SUB:-}" resource_group s "${AZ_RG:-}" vm_name s "${AZ_VM:-}" vm_id s "${AZ_VMID:-}" \
            location s "${AZ_LOC:-}" zone s "${AZ_ZONE:-}" vm_size s "${AZ_SIZE:-}" scale_set s "${AZ_VMSS:-}" image s "${AZ_IMAGE:-}" \
            tags s "${AZ_TAGS:-}" cloud_environment s "${AZ_ENV:-}" nics r "$(ja r "${J_AZNIC[@]}")")
  elif [[ $CLOUD == aws ]]; then
    aws=$(jo account_id s "${AWS_ACCOUNT:-}" region s "${AWS_REGION:-}" az s "${AWS_AZ:-}" instance_id s "${AWS_IID:-}" name_tag s "${AWS_NAME:-}" \
             instance_type s "${AWS_TYPE:-}" ami s "${AWS_AMI:-}" public_ip s "${AWS_PUBIP:-}" imdsv1 b "${AWS_V1:-0}" \
             instance_profile s "${AWS_PROFILE_ARN:-}" vpc_id s "${AWS_VPC:-}" subnet_id s "${AWS_SUBNET:-}" subnet_cidr s "${AWS_SUBNET_CIDR:-}" \
             enis r "$(ja r "${J_AWSENI[@]}")")
  fi
  cloud=$(jo provider s "${CLOUD:-none}" azure r "$az" aws r "$aws")
  network=$(jo interfaces r "$(ja r "${J_IF[@]}")" local_subnets r "$(ja s "${LOCAL_NETS[@]}")" default_gateway s "${DEF_GW:-}" \
               default_dev s "${DEF_DEV:-}" dns_servers r "$(ja r "${J_DNS[@]}")" search_domains r "$(ja s ${NET_SEARCH:-})" \
               proxy s "$( [[ -n ${PROXY_URL:-} ]] && redact_url "$PROXY_URL")" ip_forwarding b "$( [[ ${NET_FWD:-0} == 1 ]] && echo 1)" ipv6 s "${NET_V6:-}")
  for s in "${SKIPPED[@]}"; do sk+=("$(jo range s "${s%%|*}" reason s "${s#*|}")"); done
  discovery=$(jo ranges r "$(ja r "${J_DISC[@]}")" skipped r "$(ja r "${sk[@]}")")
  for ip in "${SCAN_HOSTS[@]}"; do
    op=()
    for p in ${SOPEN[$ip]:-}; do op+=("$(jo port n "$p" service s "$(svc "$p")" banner s "${BANNER[$ip $p]:-}")"); done
    sh+=("$(jo ip s "$ip" range s "${HOST_RANGE[$ip]:-}" open r "$(ja r "${op[@]}")" rst r "$(ja n ${SRST[$ip]:-})" filtered n "${SFILT[$ip]:-0}")")
  done
  scan=$(jo performed b "${SCAN_DONE:-0}" ports s "${PORT_DESC:-}" port_count n "${#PORTS[@]}" hosts r "$(ja r "${sh[@]}")" summary s "${SCAN_SUM:-}")
  for id in "${EG_IDS[@]}"; do
    et+=("$(jo id s "$id" area s "${EG_AREA[$id]}" label s "${EG_LABEL[$id]}" target s "${EG_TARGET[$id]}" class s "${EG_CLASS[$id]}" \
               result s "${EG_RES[$id]:-}" detail s "${EG_DET[$id]:-}")")
  done
  egress=$(jo verdict s "${VERDICT:-}" verdict_class s "${VCLASS:-}" tests r "$(ja r "${et[@]}")" open_strong r "$(ja s "${EG_OPEN_STRONG[@]}")" \
              open_soft r "$(ja s "${EG_OPEN_SOFT[@]}")" open_cloud r "$(ja s "${EG_OPEN_CLOUD[@]}")" caveats r "$(ja s "${EG_CAV[@]}")" \
              ports_open n "${EG_PR:-0}" ports_tested n "${EG_PT:-0}")
  routing=$(jo kernel_null_routes r "$(ja s "${KBH_LINES[@]}")" policy_rules r "$(ja s "${J_RULES[@]}")" \
               cloud_route_table r "$(jo status s "${J_RT_STATUS:-n/a}" id s "${J_RT_ID:-}" routes r "$(ja r "${J_RT[@]}")")" \
               blackhole_checks r "$(ja r "${J_BH[@]}")")
  identity=$(jo summary r "$(ja s "${ID_SUMMARY[@]}")" azure_identities r "$(ja r "${J_AZID[@]}")" aws_roles r "$(ja r "${J_AWSROLE[@]}")" \
                disk_credentials r "$(ja r "${J_DISK[@]}")" userdata_sources r "$(ja s "${UD_SOURCES[@]}")" userdata_secrets r "$(ja s "${UD_SECRETS[@]}")")
  for s in "${HINTS[@]}"; do [[ -n ${hseen[${s%%|*}]:-} ]] && continue; hseen[${s%%|*}]=1; hn+=("$(jo ip s "${s%%|*}" why s "${s#*|}")"); done
  loc=$(jo listening r "$(ja r "${J_LISTEN[@]}")" established r "$(ja r "${J_EST[@]}")" mounts r "$(ja s "${J_MOUNTS[@]}")" \
           docker_socket s "${LOCAL_DOCKER:-}" seen_elsewhere r "$(ja r "${hn[@]}")")
  for s in "${FINDINGS[@]}"; do fj+=("$(jo severity s "${s%%|*}" text s "${s#*|}")"); done
  jesc "$hint"
  if ! { json_doc > "$f"; } 2>/dev/null; then
    warn "Couldn't write $f - saving the JSON to /tmp instead"
    f="/tmp/${f##*/}"
    { json_doc > "$f"; } 2>/dev/null || { warn "Couldn't write the JSON results anywhere"; return; }
  fi
  if (( EUID == 0 )) && [[ -n ${SUDO_USER:-} ]]; then   # so you can scp them off without sudo
    chown "$SUDO_USER" "$f" 2>/dev/null
    [[ -n $OUTFILE ]] && chown "$SUDO_USER" "$OUTFILE" 2>/dev/null
  fi
  printf '   %sJSON for the report table: %s  (set "environment" first)%s\n\n' "$C_GRY" "$f" "$C_R"
}

# ═══════════════════════════════════════════════════════════════════════════════ main
validate() {
  local c p a b; local -a out=()
  [[ $MAX_PREFIX =~ ^[0-9]+$ ]] && (( MAX_PREFIX >= 16 && MAX_PREFIX <= 32 )) || { echo "-m must be 16-32" >&2; exit 2; }
  [[ $TCP_TIMEOUT =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "-T must be a number of seconds" >&2; exit 2; }
  [[ $PAR =~ ^[0-9]+$ ]] && (( PAR >= 1 && PAR <= 1000 )) || { echo "-P must be 1-1000" >&2; exit 2; }
  TCP_MS=$(awk -v t="$TCP_TIMEOUT" 'BEGIN { printf "%d", t * 1000 }'); (( TCP_MS < 200 )) && TCP_MS=200
  for c in "${TARGETS[@]}" "${BLACKHOLES[@]}"; do valid_cidr "$c" || { echo "Not a valid IPv4 CIDR: $c" >&2; exit 2; }; done
  case $PORT_SPEC in
    default) read -r -a PORTS <<<"$TOP100 $CLOUDX"; PORT_DESC="nmap top-100 + 16 cloud/infra" ;;
    top100)  read -r -a PORTS <<<"$TOP100"; PORT_DESC="nmap top-100" ;;
    *)
      IFS=, read -r -a out <<<"$PORT_SPEC"; PORTS=()
      for c in "${out[@]}"; do
        if [[ $c =~ ^([0-9]+)-([0-9]+)$ ]]; then a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}; for (( p = a; p <= b && p <= 65535; p++ )); do PORTS+=("$p"); done
        elif [[ $c =~ ^[0-9]+$ ]] && (( c >= 1 && c <= 65535 )); then PORTS+=("$c")
        else echo "Bad port: $c" >&2; exit 2; fi
      done
      PORT_DESC="custom (${#PORTS[@]} ports)" ;;
  esac
  have ip || { echo "iproute2 (ip) is required" >&2; exit 1; }
}

main() {
  validate
  if [[ -n $OUTFILE ]]; then
    if ! : > "$OUTFILE" 2>/dev/null; then echo "Can't write $OUTFILE" >&2; exit 2; fi
    exec > >(tee >(sed -u 's/\x1b\[[0-9;]*m//g' >> "$OUTFILE")) 2>&1
    TEE_PID=$!
  fi
  now_ms_v; RUN_T0=$NOW_MS; RUN_STARTED=$(date -Iseconds)
  printf '\n %snetrecon v%s%s   %s%s%s   %s   %s\n' "$C_B$C_CYN" "$VERSION" "$C_R" "$C_B" "$(hostname)" "$C_R" "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$(id -un)$( (( EUID == 0 )) || printf ' %s(not root - partial coverage)%s' "$C_YEL" "$C_R")"
  printf ' %stargets: %s · blackhole checks: %s · ports: %s · timeout %ss · parallel %s%s\n' "$C_GRY" \
    "${TARGETS[*]:-local subnet only}" "${BLACKHOLES[*]:-none}" "$PORT_DESC" "$TCP_TIMEOUT" "$PAR" "$C_R"
  have curl || printf ' %scurl not found - using bash /dev/tcp + openssl fallbacks%s\n' "$C_YEL" "$C_R"
  sec_where
  sec_metadata
  sec_network
  sec_discovery
  sec_portscan
  sec_creds
  sec_egress
  sec_routing
  sec_local
  sec_summary
  write_json
}

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/netrecon.XXXXXX") || { echo "mktemp failed" >&2; exit 1; }
cleanup() {
  [[ -n ${TMPD:-} && $TMPD == */netrecon.* && -d $TMPD ]] && rm -rf -- "$TMPD"
  if [[ -n ${TEE_PID:-} ]]; then exec 1>&- 2>&-; wait "$TEE_PID" 2>/dev/null; fi
}
trap cleanup EXIT
trap 'prog_clear; printf "\n%s[!] Interrupted%s\n" "$C_YEL$C_B" "$C_R"; exit 130' INT TERM

main "$@"
