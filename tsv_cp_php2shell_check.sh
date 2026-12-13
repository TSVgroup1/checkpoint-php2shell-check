#!/bin/bash
# TSV-PHP2SHELL-CHECK-SELF   (marker: the script skips copies of itself when it searches for indicators)
#===================================================================================================
#  tsv_cp_php2shell_check.sh   v1.2 (2026-11-05)   TSV Group DFIR
#  Check Point Gaia - PHP2Shell (sk1000302, CVE-2026-109618 / CVE-2026-109619)
#
#  1) CHECK   looks for the TTPs and indicators of confirmed PHP2Shell intrusions and grades every
#             result HIGH (matches the intrusion), MED (review) or INFO (context).
#  2) COLLECT packs the state and logs an investigator needs into two archives in the output folder:
#               <name>_HUNT.tgz  findings, context, live state, file-system timeline, copies of suspicious files
#               <name>_LOGS.tgz  OS, portal, Web UI, DynamicCLI, Check Point daemon, audit and traffic logs,
#                                plus text exports of the traffic/audit logs
#
#  SAFETY  Read-only: nothing on the system is changed, restarted, rotated or deleted. Output is written
#          only under the output folder. Lowest CPU/disk priority, a timeout on every command, and a
#          free-space guard. NOT collected: /etc/shadow, the Gaia configuration database, private keys and
#          certificates. Password hashes, SNMP communities and shared secrets are removed from the
#          configuration output. The run itself leaves normal audit entries (Expert/clish logging).
#
#  RUN     Expert mode, on EVERY cluster member; for traffic logs also on the log/management server.
#            bash tsv_cp_php2shell_check.sh                  check + collect (asks before starting)
#            bash tsv_cp_php2shell_check.sh -y               same, no questions
#            bash tsv_cp_php2shell_check.sh --hunt-only -y   check only (fast, small archive)
#            nohup bash tsv_cp_php2shell_check.sh -y > /var/log/tsv_php2shell_run.txt 2>&1 &
#                                                            (keeps running if the SSH session drops)
#  OPTIONS
#    -o DIR            output parent folder (default /var/log/tsv_php2shell)
#    -s YYYY-MM-DD     start of the period of interest (default 2026-10-01)
#    -i FILE           extra indicators, one per line: IPv4 address or text string
#    --hunt-only       check only: no log archive, no traffic-log export
#    --no-memscan      skip the read-only memory scan of the portal / VPN / Web UI processes
#    --no-fwlogs       do not collect or export traffic/audit logs ($FWDIR/log/*.log, *.adtlog)
#    --fwlog-max-gb N  cap for traffic/audit logs, newest first (default 5)
#    --encrypt         encrypt both archives (openssl AES-256) with a passphrase typed at the start
#    --keep            keep the working folder next to the archives
#    -y                do not ask for confirmation
#
#  Send both archives and their .sha256 files to TSV over the agreed secure channel (not over chat).
#  A clean result is not proof that the system was not compromised.
#===================================================================================================

VERSION="1.2 (2026-11-05)"
SELF_TAG="TSV-PHP2SHELL-CHECK-SELF"
OUTPARENT=/var/log/tsv_php2shell; SINCE=2026-10-01; EXTRA_IOC=""; HUNT_ONLY=0; MEMSCAN=1; FWLOGS=1
FWLOG_MAX_GB=5; ENCRYPT=0; KEEP=0; YES=0; TAKE=""
PM_ALLOW=" cp-nano-watchdog gcopyd gexecd lb_configd lspmd sgm_lsp sgm_pmd clish clishd cloningd confd core_uploader dhclient dhcpd dhcpd6 dhcrelay dynamic_server frontstage httpd2 lldp_launcher lldpd login_notifier_server monitord ntpd radvd rconfd rest_api_docs rest_api_run routed searchd snmp_launcher snmpd snmpmonitor start_celery start_redis xinetd "

usage() { sed -n '4,38p' "$0" | sed -e 's/^#//'; exit "${1:-0}"; }
need_arg() { [ "$1" -ge 2 ] || { echo "option $2 needs a value"; usage 1; }; }
die() { echo "ERROR: $*" >&2; exit 1; }
avail_kb() { df -Pk "$1" 2>/dev/null | awk 'NR==2 {print $4+0}'; }

init() {  # options, checks, confirmation, working folder. Nothing is written before the run is confirmed.
  local ans d p1 p2
  umask 077
  export LC_ALL=C
  PATH="/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/bin:${PATH:-}"
  while [ $# -gt 0 ]; do
    case "$1" in
      -o) need_arg $# "$1"; OUTPARENT="${2%/}"; shift 2 ;;
      -s) need_arg $# "$1"; SINCE="$2"; shift 2 ;;
      -i) need_arg $# "$1"; EXTRA_IOC="$2"; shift 2 ;;
      --hunt-only) HUNT_ONLY=1; shift ;;
      --no-memscan) MEMSCAN=0; shift ;;
      --no-fwlogs) FWLOGS=0; shift ;;
      --fwlog-max-gb) need_arg $# "$1"; FWLOG_MAX_GB="$2"; shift 2 ;;
      --encrypt) ENCRYPT=1; shift ;;
      --keep) KEEP=1; shift ;;
      -y|--yes) YES=1; shift ;;
      -h|--help) usage 0 ;;
      *) echo "unknown option: $1"; usage 1 ;;
    esac
  done
  [ "$(id -u)" = 0 ] || die "run as root in Expert mode"
  case "$SINCE" in [0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]) ;; *) die "-s must be YYYY-MM-DD" ;; esac
  SINCE_EPOCH=$(date -u -d "$SINCE 00:00:00" +%s 2>/dev/null) || die "bad date: $SINCE"
  case "$FWLOG_MAX_GB" in ''|*[^0-9]*) die "--fwlog-max-gb must be a whole number" ;; esac
  case "$OUTPARENT" in /?*) ;; *) die "-o must be an absolute path" ;; esac
  [ -z "$EXTRA_IOC" ] || [ -r "$EXTRA_IOC" ] || die "cannot read $EXTRA_IOC"

  [ -r /etc/profile.d/CP.sh ] && . /etc/profile.d/CP.sh >/dev/null 2>&1
  command -v timeout >/dev/null 2>&1 || timeout() { shift; "$@"; }
  renice -n 19 -p $$ >/dev/null 2>&1
  command -v ionice >/dev/null 2>&1 && ionice -c2 -n7 -p $$ >/dev/null 2>&1

  RUN_EPOCH=$(date +%s)
  HOSTRAW=$(hostname 2>/dev/null); [ -n "$HOSTRAW" ] || HOSTRAW=unknown
  HOST=$(printf '%s' "$HOSTRAW" | tr -c 'A-Za-z0-9._-' '_')
  NAME="tsv_php2shell_${HOST}_$(date -u +%Y%m%dT%H%M%SZ)"
  CVPN="${CVPNDIR:-}"; [ -n "$CVPN" ] || CVPN=$(ls -d /opt/CPcvpn-* 2>/dev/null | tail -1)
  FWLOGDIR=""; [ -n "${FWDIR:-}" ] && FWLOGDIR=$(readlink -f "$FWDIR/log" 2>/dev/null)
  CPLOGDIR=""; [ -n "${CPDIR:-}" ] && CPLOGDIR=$(readlink -f "$CPDIR/log" 2>/dev/null)
  CVPNLOGDIR=""; [ -n "$CVPN" ] && CVPNLOGDIR=$(readlink -f "$CVPN/log" 2>/dev/null)
  NOBODY_UID=$(id -u nobody 2>/dev/null); [ -n "$NOBODY_UID" ] || NOBODY_UID=99

  d="$OUTPARENT"; while [ ! -d "$d" ] && [ "$d" != / ]; do d=$(dirname "$d"); done
  AVAIL_KB=$(avail_kb "$d")
  [ "${AVAIL_KB:-0}" -ge 2097152 ] || die "less than 2 GB free for $OUTPARENT ($(( ${AVAIL_KB:-0} / 1024 )) MB). Use -o <folder with more space>"
  [ -f /etc/cp-release ] || echo "WARNING: /etc/cp-release not found - this does not look like Check Point Gaia; most checks will be empty."

  if [ "$YES" != 1 ]; then
    [ -t 0 ] || die "no terminal to answer the confirmation: add -y (always needed with nohup)"
    echo "TSV PHP2Shell check v$VERSION on $HOSTRAW"
    echo "  period of interest from : $SINCE"
    echo "  output folder           : $OUTPARENT (free: $((AVAIL_KB / 1024)) MB)"
    if [ "$HUNT_ONLY" = 1 ]; then echo "  mode                    : check only"
    else echo "  mode                    : check + log collection (traffic/audit logs up to ${FWLOG_MAX_GB} GB)"; fi
    echo "Read-only: nothing on this system is changed. Typical run time 5-40 minutes."
    printf 'Continue? [y/N] '; read -r ans
    case "$ans" in y|Y|yes|YES) ;; *) echo "Aborted. Nothing was written."; exit 0 ;; esac
  fi
  if [ "$ENCRYPT" = 1 ] && [ -z "${TSV_PASS:-}" ]; then
    [ -t 0 ] || die "--encrypt needs a terminal for the passphrase (or TSV_PASS set in the environment)"
    printf 'Archive passphrase: '; read -r -s p1; echo
    printf 'Repeat passphrase : '; read -r -s p2; echo
    { [ -n "$p1" ] && [ "$p1" = "$p2" ]; } || die "passphrases empty or different"
    TSV_PASS="$p1"
  fi
  [ "$ENCRYPT" = 1 ] && export TSV_PASS

  mkdir -p "$OUTPARENT" 2>/dev/null || die "cannot create $OUTPARENT"
  OUTPARENT=$(cd "$OUTPARENT" && pwd -P) || die "cannot use $OUTPARENT"
  W="$OUTPARENT/$NAME"
  mkdir -p "$W/context" "$W/live" "$W/fs" "$W/hunt" "$W/copies" "$W/meta" || die "cannot create $W"
  RUNLOG="$W/meta/run.log"; FT="$W/hunt/findings.tsv"; : > "$FT"
  trap 'echo; echo "Interrupted. Partial output is in $W"; exit 130' INT TERM
}

#----------------------------------------------------------------------------------------- helpers
log()  { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$RUNLOG"; }
note() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >> "$RUNLOG"; }
finding() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$FT"; note "[$1] $2: $3"; }
cap() {  # cap <outfile> <timeout-seconds> <command> [args...]  - one command, no shell
  local out="$1" to="$2"; shift 2
  { printf '### %s :: %s\n' "$(date -u +%FT%TZ)" "$*"; timeout "$to" "$@" </dev/null 2>&1; printf '### rc=%s\n\n' "$?"; } >> "$out"
}
have() { command -v "$1" >/dev/null 2>&1; }
count() { local n; n=$(grep -c . "$1" 2>/dev/null); echo "${n:-0}"; }
not_ours() { awk -v o="$OUTPARENT/tsv_php2shell_" 'index($0, o) != 1'; }   # drop this and earlier runs' output
is_self() { head -c 600 "$1" 2>/dev/null | grep -a -q -F "$SELF_TAG"; }
looks_like_tool() { head -c 200000 "$1" 2>/dev/null | grep -a -q -i -E "$SELF_TAG|ioc[_ ]hunt"; }
redact() {
  sed -E -e 's/((password|passphrase|pass-phrase|secret|community|psk|pre-shared|key|hash)[A-Za-z0-9_-]*([[:space:]]*[:=][[:space:]]*|[[:space:]]+))[^[:space:]]+/\1<REDACTED>/Ig' \
         -e 's/\$(1|2[abxy]?|5|6|y)\$[^[:space:]:]+/<REDACTED-HASH>/g'
}
redact_cmd() {  # hide credentials that tools carry on their command line (Identity Awareness AD Query wmic, ldapsearch, curl -u ...)
  sed -E -e 's#((^|[[:space:]/|])(wmic|winexe|smbclient|rpcclient|sshpass|ldapsearch|ldapwhoami|mysql)([[:space:]]|$)).*#\1<REDACTED-ARGS>#' \
         -e 's#([[:space:]](-u|--user)[[:space:]=]*)[^[:space:]]+:[^[:space:]]+#\1<REDACTED>#g' \
         -e 's#((--?)([Pp]ass(word|wd|phrase)?|PASS(WORD)?|[Ss]ecret|[Tt]oken|pw)[[:space:]=]+)[^[:space:]]+#\1<REDACTED>#g'
}
expand_vars() {  # replace ${VAR} / $VAR for a fixed list of Check Point variables (never eval)
  local p="$1" v val
  for v in CVPNDIR CPDIR FWDIR MDSDIR SUROOT CPMDIR UEPMDIR; do
    val="${!v:-}"
    [ -z "$val" ] && [ "$v" = CVPNDIR ] && val="$CVPN"
    [ -n "$val" ] || continue
    p="${p//\$\{$v\}/$val}"
    p="${p//\$$v/$val}"
  done
  printf '%s\n' "$p"
}
since_filter() {  # keep Gaia syslog lines ("Mon DD HH:MM:SS YYYY host ...") dated on/after $SINCE
  awk -v S="$SINCE" 'BEGIN { M = "JanFebMarAprMayJunJulAugSepOctNovDec" }
    { m = index(M, $1)
      if (m > 0 && $4 ~ /^[0-9][0-9][0-9][0-9]$/) { k = sprintf("%04d-%02d-%02d", $4, (m + 2) / 3, $2); if (k < S) next }
      print }'
}
log_stream() {  # print a (possibly gzipped) log; for audit logs drop records written during this run
  case "$1" in
    /var/log/audit/*) timeout 900 zcat -f "$1" 2>/dev/null | awk -v t="$RUN_EPOCH" 'match($0, /audit\([0-9]+/) { if (substr($0, RSTART + 6, RLENGTH - 6) + 0 >= t) next } { print }' ;;
    *) timeout 900 zcat -f "$1" 2>/dev/null ;;
  esac
}
copy_file() {  # copy_file <path> <reason>: regular files only, 50 MB each, 500 MB in total
  local f="$1" why="$2" sz used h
  [ -f "$f" ] && [ ! -L "$f" ] || return 0
  case "$f" in "$OUTPARENT"/tsv_php2shell_*) return 0 ;; esac
  grep -q -F -x -- "$f" "$W/copies/.done" 2>/dev/null && return 0
  sz=$(stat -c %s "$f" 2>/dev/null) || return 0
  used=$(du -sb "$W/copies" 2>/dev/null | cut -f1)
  if [ "$sz" -gt 52428800 ] || [ $(( ${used:-0} + sz )) -gt 524288000 ]; then
    printf '%s\t%s\tNOT COPIED (size cap)\t\t%s\n' "$f" "$sz" "$why" >> "$W/copies/INDEX.tsv"; return 0
  fi
  mkdir -p "$W/copies/files$(dirname "$f")" 2>/dev/null
  if cp -p "$f" "$W/copies/files$f" 2>/dev/null; then
    h=$(sha256sum "$f" 2>/dev/null | cut -c1-64)
    printf '%s\t%s\t%s\t%s\t%s\n' "$f" "$sz" "$h" "$(stat -c 'mtime=%y ctime=%z owner=%U mode=%a' "$f" 2>/dev/null)" "$why" >> "$W/copies/INDEX.tsv"
    echo "$f" >> "$W/copies/.done"
  fi
}
proc_table() {  # pid|ppid|uid|comm|exe|cwd|cmdline
  local p pid exe cwd comm uid ppid cmd
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}
    [ "$pid" = "$$" ] && continue
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    cwd=$(readlink "$p/cwd" 2>/dev/null)
    comm=$(cat "$p/comm" 2>/dev/null)
    uid=$(awk '/^Uid:/ {print $2; exit}' "$p/status" 2>/dev/null)
    ppid=$(awk '/^PPid:/ {print $2; exit}' "$p/status" 2>/dev/null)
    cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-600)
    case "$cmd" in *tsv_cp_php2shell_check*) continue ;; esac
    printf '%s|%s|%s|%s|%s|%s|%s\n' "$pid" "$ppid" "$uid" "$comm" "$exe" "$cwd" "$cmd"
  done
}
SEEN_CONFS=""
parse_conf() {  # parse_conf <httpd.conf> <depth>: log, root, PHP and include directives -> conf_directives.tsv
  local conf="$1" depth="$2" sroot inc f out="$W/hunt/portals/conf_directives.tsv"
  [ -f "$conf" ] || return 0
  case " $SEEN_CONFS " in *" $conf "*) return 0 ;; esac
  SEEN_CONFS="$SEEN_CONFS $conf"
  mkdir -p "$W/context/portal_conf$(dirname "$conf")" && cp -p "$conf" "$W/context/portal_conf$conf" 2>/dev/null
  sroot=$(awk 'tolower($1) == "serverroot" { gsub(/"/, "", $2); print $2; exit }' "$conf")
  sroot=$(expand_vars "$sroot"); [ -n "$sroot" ] || sroot=$(dirname "$(dirname "$conf")")
  awk '/^[ \t]*#/ { next }
    { k = tolower($1) }
    k == "documentroot" || k == "errorlog" || k == "customlog" || k == "transferlog" || k == "phpinidir" {
      v = $2
      if (v ~ /^"?\|/) { v = ""; for (i = 3; i <= NF; i++) if ($i ~ /^\//) { v = $i; break } }
      print $1 "\t" v; next }
    k == "alias" || k == "scriptalias" { print $1 "\t" $3; next }
    (k == "php_value" || k == "php_admin_value" || k == "php_flag" || k == "php_admin_flag") && $2 ~ /^session\./ { print $2 "\t" $3; next }
    k == "include" || k == "includeoptional" { print "Include\t" $2; next }' "$conf" | tr -d '"' |
  while IFS="$(printf '\t')" read -r k v; do
    [ -n "$v" ] || continue
    case "$k" in session.*) printf '%s\t%s\t%s\n' "$k" "$v" "$conf"; continue ;; esac
    v=$(expand_vars "$v"); case "$v" in /*) ;; *) v="$sroot/$v" ;; esac
    printf '%s\t%s\t%s\n' "$k" "$v" "$conf"
  done >> "$out"
  [ "$depth" -lt 3 ] || return 0
  for inc in $(awk -F'\t' -v c="$conf" '$1 == "Include" && $3 == c { print $2 }' "$out"); do
    for f in $inc; do [ -f "$f" ] && parse_conf "$f" $((depth + 1)); done
  done
}

#----------------------------------------------------------------------------------------- indicators
write_iocs() {
  local M="$W/meta" x
  # Seen in confirmed PHP2Shell intrusions (Oct-Nov 2026)
  printf '%s\n' 130.94.19.204 130.94.20.20 > "$M/ioc_ip_high.txt"              # exploitation / post-exploitation (LightNode VPS, AS154177)
  printf '%s\n' 139.162.112.126 37.72.140.44 194.180.49.36 > "$M/ioc_ip_med.txt"  # exploit attempts on the CA service, scanners
  cat > "$M/ioc_strings.txt" <<'EOF'
upload_progress_pwn
zz2026
enoyMDI2
PD9waHAgJGs9YmFzZTY0X2RlY29kZSgn
challenge_render
$_POST['xb']
CPconfigdaemon
/tmp/.p_sock
/tmp/.s_log
/tmp/slogs
/tmp/.up.tpl
.cfg_collect
destory_v6
DREAM_ANNEXATION
EOF
  cat > "$M/ioc_sha256.txt" <<'EOF'
edb3e92eb7bda7413a09edcc4b1ba3cbed4bcdf42808a8abce63b6e4c3fda2b3 PHP web shell (key zz2026, portal .tpl)
97cae21b71c87d1245a30b5e562441846b739b5bc14b30352baba229d0e0ca27 base64 copy of the web shell (/tmp/.pb.*)
d7549671c7189979f0624ec52dad9ea6a707d23146e3585ab8f8c4720eca0c63 implant component (part of /tmp/CPconfigdaemon)
3b51080a909023f7d484e2443740b572307ce0054eb9e32d98f0a06bfcd2db90 gogo network scanner (UPX Go ELF)
c7d9477309fac6c638a1128442056a242de086996add8cb49cd6496c36003237 ESXi wiper destory_v6
EOF
  printf '%s\n' 'upload_progress_' > "$M/pat_upload_progress.txt"
  printf '%s\n' 'upload_progress_pwn' > "$M/pat_upload_progress_pwn.txt"
  cat > "$M/pat_history_strong.txt" <<'EOF'
(^|[ /;])gogo( |$)
destory_v6
\.cfg_collect
CPconfigdaemon
zz2026
\.p_sock
vpxuser@
EOF
  : > "$M/ioc_ip_extra.txt"; : > "$M/ioc_str_extra.txt"
  if [ -n "$EXTRA_IOC" ]; then
    tr -d '\r' < "$EXTRA_IOC" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | grep -v -E '^(#|$)' |
    while IFS= read -r x; do
      if printf '%s\n' "$x" | grep -q -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then echo "$x" >> "$M/ioc_ip_extra.txt"; else echo "$x" >> "$M/ioc_str_extra.txt"; fi
    done
  fi
  cat "$M/ioc_ip_high.txt" "$M/ioc_ip_med.txt" "$M/ioc_ip_extra.txt" | grep . | sort -u > "$M/ioc_ip_all.txt"
  cat "$M/ioc_strings.txt" "$M/ioc_str_extra.txt" | grep . | sort -u > "$M/ioc_str_all.txt"
}

#----------------------------------------------------------------------------------------- 1 context
step_context() {
  local C="$W/context" q f d u b pk
  log "[1/12] System context: version, hotfixes, blades, cluster, configuration"
  cap "$C/time.txt" 10 date -u
  cap "$C/time.txt" 10 date
  cap "$C/time.txt" 10 uptime
  cap "$C/time.txt" 10 cat /proc/uptime
  cap "$C/system.txt" 10 uname -a
  cap "$C/system.txt" 10 cat /etc/cp-release
  have fw && cap "$C/system.txt" 30 fw ver
  if have cpprod_util; then
    for q in FwIsFirewallModule FwIsFirewallMgmt FwIsLogServer FwIsVSX FwIsHighAvail; do cap "$C/system.txt" 30 cpprod_util "$q"; done
  fi
  have clish && cap "$C/system.txt" 60 clish -c "show version all"
  have cpinfo && cap "$C/hotfixes_cpinfo_y_all.txt" 300 cpinfo -y all
  have enabled_blades && cap "$C/enabled_blades.txt" 60 enabled_blades
  if have cphaprob; then cap "$C/cluster.txt" 30 cphaprob state; cap "$C/cluster.txt" 30 cphaprob -a if; cap "$C/cluster.txt" 30 cphaprob list; fi
  if have fw; then cap "$C/fw.txt" 30 fw stat; cap "$C/fw.txt" 30 fw ctl pstat; fi
  have cpwd_admin && cap "$C/cpwd_admin_list.txt" 30 cpwd_admin list
  cap "$C/network.txt" 20 ip addr
  cap "$C/network.txt" 20 ip route
  cap "$C/network.txt" 20 ip neigh
  cap "$C/disk.txt" 20 df -hP
  cap "$C/disk.txt" 20 cat /proc/mounts
  cap "$C/disk.txt" 20 free -m
  have rpm && cap "$C/rpm_qa_last.txt" 180 rpm -qa --last
  if have clish; then
    { echo "### clish -c 'show configuration' (passwords, hashes, secrets and communities redacted)"
      timeout 120 clish -c "show configuration" </dev/null 2>&1 | redact; } > "$C/gaia_configuration_redacted.txt"
  fi
  if [ -r /config/active ]; then
    grep -a -E '^process:' /config/active > "$C/pm_registry_config_active.txt" 2>/dev/null
    grep -a -E '^(syslog|backup|cron|ntp|dns|hostname|domainname|sshd|routed:instance:default:static)' /config/active 2>/dev/null | redact > "$C/config_active_selected_redacted.txt"
  fi
  [ -r /config/db/initial ] && grep -a -E '^process:' /config/db/initial > "$C/pm_registry_saved_config.txt" 2>/dev/null
  for f in /etc/passwd /etc/group /etc/hosts /etc/resolv.conf /etc/ssh/sshd_config /etc/rsyslog.conf /var/run/rsyslog.conf \
           /etc/sudoers /etc/ld.so.preload /etc/ld.so.conf /etc/rc.d/rc.local /etc/crontab /etc/profile /etc/bashrc; do
    [ -f "$f" ] && { mkdir -p "$C/files$(dirname "$f")"; cp -p "$f" "$C/files$f" 2>/dev/null; }
  done
  for d in /etc/pam.d /etc/sudoers.d /etc/cron.d /etc/cron.hourly /etc/cron.daily /var/spool/cron /etc/xinetd.d /etc/profile.d /etc/ld.so.conf.d; do
    [ -d "$d" ] && { mkdir -p "$C/files$d"; cp -pR "$d/." "$C/files$d/" 2>/dev/null; }
  done
  for u in $(cut -d: -f1 /etc/passwd 2>/dev/null); do echo "== $u"; crontab -l -u "$u" 2>/dev/null; done > "$C/crontabs.txt"
  for d in /root /home/*; do
    for f in "$d/.ssh/authorized_keys" "$d/.ssh/authorized_keys2" "$d/.ssh/known_hosts"; do
      [ -f "$f" ] && { echo "== $f"; ls -la --time-style=full-iso "$f"; cat "$f"; }
    done
  done > "$C/ssh_keys_and_known_hosts.txt" 2>/dev/null
  for b in /bin/bash /bin/sh /bin/login /bin/su /usr/bin/sudo /usr/sbin/sshd /usr/bin/ssh /bin/ps /bin/netstat /usr/sbin/ss \
           /bin/ls /usr/bin/find /usr/bin/top /lib64/security/*.so /lib/security/*.so; do
    [ -f "$b" ] && sha256sum "$b"
  done > "$C/key_binaries_sha256.txt" 2>/dev/null
  if have rpm; then
    pk=$(for b in /bin/bash /bin/login /bin/su /usr/bin/sudo /usr/sbin/sshd /bin/ps /bin/netstat /bin/ls /usr/bin/find /lib64/security/pam_unix.so; do
           [ -e "$b" ] && rpm -qf "$b" 2>/dev/null; done | grep -v 'not owned' | sort -u)
    [ -n "$pk" ] && { echo "### rpm -V $pk"; timeout 300 rpm -V $pk </dev/null 2>&1; } > "$C/rpm_verify_key_packages.txt"
  fi
  TAKE=$(grep -a -E 'JUMBO_HF|JHF' "$C/hotfixes_cpinfo_y_all.txt" 2>/dev/null | grep -o -E 'Take:[[:space:]]*[0-9]+' | grep -o -E '[0-9]+' | sort -n | tail -1)
}

#----------------------------------------------------------------------------------------- 2 live state
step_live() {
  local L="$W/live" f
  log "[2/12] Live state: processes, connections, sessions"
  cap "$L/ps_auxwwf.txt" 60 ps auxwwf
  cap "$L/ps_detail.txt" 60 ps -eo pid,ppid,uid,user,lstart,etime,stat,args -ww --sort=pid
  for f in "$L/ps_auxwwf.txt" "$L/ps_detail.txt"; do redact_cmd < "$f" > "$f.r" && mv -f "$f.r" "$f"; done
  proc_table 2>/dev/null | redact_cmd > "$L/proc_table.txt"
  have netstat && cap "$L/netstat_anp.txt" 60 netstat -anp
  have ss && cap "$L/ss_anp.txt" 60 ss -anp
  have netstat && cap "$L/unix_sockets.txt" 60 netstat -anxp
  have lsof && { timeout 180 lsof -nP </dev/null 2>/dev/null | gzip -1 > "$L/lsof.txt.gz"; }
  cap "$L/logins.txt" 20 who -a
  cap "$L/logins.txt" 20 w
  if have last; then
    { timeout 120 last -Fwx </dev/null 2>/dev/null || timeout 120 last -F </dev/null 2>/dev/null; } | head -50000 > "$L/last_wtmp.txt"
    for f in /var/log/wtmp.[0-9]* /var/log/wtmp-*; do
      [ -f "$f" ] && timeout 120 last -F -f "$f" </dev/null 2>/dev/null | head -50000 > "$L/last_$(basename "$f").txt"
    done
  fi
  have lastb && { timeout 120 lastb -F </dev/null 2>/dev/null | head -100000 | gzip -1 > "$L/lastb_btmp.txt.gz"; }
  have lastlog && cap "$L/lastlog.txt" 30 lastlog
  have vpn && cap "$L/vpn_remote_access.txt" 60 vpn show_tcpt
  if have fw; then
    cap "$L/fw_tables.txt" 60 fw tab -s
    cap "$L/fw_tables.txt" 60 fw tab -t connections -s
    { timeout 60 fw tab -t userc_users -f -u </dev/null 2>&1 | head -c 50000000; } > "$L/fw_tab_userc_users.txt"
    { timeout 60 fw tab -t om_assigned_ips -f -u </dev/null 2>&1 | head -c 50000000; } > "$L/fw_tab_om_assigned_ips.txt"
  fi
  cap "$L/kernel_modules.txt" 20 cat /proc/modules
  ls -laR --time-style=full-iso /tmp /var/tmp /dev/shm > "$L/ls_tempdirs.txt" 2>&1
  ls -laR --time-style=full-iso /etc/ppk.boot > "$L/ls_ppk_boot.txt" 2>&1
  [ -n "$CVPN" ] && { ls -la --time-style=full-iso "$CVPN/tmp" 2>&1 | head -20000; } > "$L/ls_cvpn_tmp.txt"
}

#----------------------------------------------------------------------------------------- 3 file system
step_fs() {
  local F="$W/fs" mp fstype f e
  log "[3/12] File-system timeline of all local file systems (can take a few minutes)"
  awk '{ print $2, $3 }' /proc/mounts | sort -u -k1,1 | while read -r mp fstype; do
    case "$fstype" in
      ext2|ext3|ext4|xfs) ;;
      tmpfs) case "$mp" in /dev/shm|/tmp|/var/tmp|/run) ;; *) continue ;; esac ;;
      *) continue ;;
    esac
    case "$mp" in /proc*|/sys*) continue ;; esac
    TZ=UTC timeout 3600 find "$mp" -xdev \( -path "$OUTPARENT/tsv_php2shell_*" -o -path /proc -o -path /sys \) -prune -o \
      -printf '%T@\t%C@\t%TY-%Tm-%Td %TT\t%CY-%Cm-%Cd %CT\t%s\t%M\t%U\t%G\t%i\t%A@\t%p\n' 2>/dev/null
  done > "$F/files.tsv.tmp"
  : > "$F/recent_changes.txt"; : > "$F/php_session_files.txt"; : > "$F/tempdirs.txt"; : > "$F/ppk_boot.txt"
  : > "$F/web_scripts_recent.txt"; : > "$F/persistence_paths_recent.txt"; : > "$F/suid_sgid.txt"; : > "$F/ioc_named_files.txt"
  awk -F'\t' -v S="$SINCE_EPOCH" -v D="$F" '
    function out(f) { print $3 " | " $4 " | " $5 " | " $6 " | " $7 " | " $11 >> (D "/" f) }
    NF >= 11 {
      m = $1; sub(/\..*/, "", m); c = $2; sub(/\..*/, "", c); a = $10; sub(/\..*/, "", a); p = $11
      rec = ((m + 0) >= S || (c + 0) >= S)
      print "0|" p "|" $9 "|" $6 "|" $7 "|" $8 "|" $5 "|" a "|" m "|" c "|0" >> (D "/bodyfile.txt")
      if (rec) out("recent_changes.txt")
      if (p ~ /\/sess_[^\/]*$/) print p >> (D "/php_session_files.txt")
      if (p ~ /^\/(tmp|var\/tmp|dev\/shm)\//) out("tempdirs.txt")
      if (p ~ /^\/etc\/ppk\.boot(\/|$)/) out("ppk_boot.txt")
      if (rec && p ~ /^\/(opt|web)\// && p ~ /\.(php[0-9]?|tpl|phtml|pht|phar|inc|jsp|cgi)$/) out("web_scripts_recent.txt")
      if (rec && p ~ /^\/(etc\/(rc\.d|init\.d|rc\.local|cron|crontab|anacrontab|profile|bashrc|ld\.so|ssh\/|sudoers|pam\.d|xinetd|systemd|passwd|group|shadow)|var\/spool\/cron|root\/\.|home\/[^\/]+\/\.)/ && (p ~ /\/\.(bash_history|viminfo|lesshst|clish_history|python_history|toprc)$/) == 0) out("persistence_paths_recent.txt")
      if ($6 ~ /^-..[sS]/ || $6 ~ /^-.....[sS]/) out("suid_sgid.txt")
      b = p; sub(/.*\//, "", b)
      if (b ~ /^(CPconfigdaemon.*|slot_CPconfigdaemon|\.p_sock|\.s_log|slogs|\.up\.tpl|\.cfg_collect.*|gogo|\.pb\.[0-9a-f]+|.+_s_ccidr\.dat|.+_s_jl\.dat|zz[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]\.tpl|challenge_render\.tpl|DREAM_ANNEXATION.*)$/) out("ioc_named_files.txt")
    }' "$F/files.tsv.tmp"
  gzip -1 -f "$F/bodyfile.txt" 2>/dev/null
  rm -f "$F/files.tsv.tmp"
  sort -o "$F/recent_changes.txt" "$F/recent_changes.txt" 2>/dev/null
  { find /tmp /var/tmp /dev/shm /home /root /etc/ppk.boot -xdev -type f -size -51M -print 2>/dev/null
    awk -F' [|] ' '{ print $NF }' "$F/web_scripts_recent.txt" "$F/ioc_named_files.txt" 2>/dev/null
  } | not_ours | sort -u > "$F/hash_candidates.txt"
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    e=""; head -c 4 "$f" 2>/dev/null | grep -a -q 'ELF' && e=ELF
    printf '%s\t%s\t%s\t%s\n' "$(sha256sum "$f" 2>/dev/null | cut -c1-64)" "$e" "$(stat -c '%s %y' "$f" 2>/dev/null)" "$f"
  done < "$F/hash_candidates.txt" > "$F/hashes.tsv"
}

#----------------------------------------------------------------------------------------- 4 portals / PHP2Shell
step_portals() {
  local P="$W/hunt/portals" names ma=0 conf f n top total peak newest ver up fixnote first last pwn d
  mkdir -p "$P"; : > "$P/conf_directives.tsv"
  log "[4/12] Web portals, PHP2Shell exposure and exploit traces"
  grep -o -E -- '-DPORTAL_NAME_[A-Za-z0-9_.-]+' "$W/live/ps_detail.txt" 2>/dev/null | sed 's/^-DPORTAL_NAME_//' | sort -u > "$P/running_portals.txt"
  awk -F'|' '$4 == "cvpnd"' "$W/live/proc_table.txt" | grep -q . && ma=1
  grep -q -x 'sslvpn' "$P/running_portals.txt" && ma=1
  names=$(tr '\n' ' ' < "$P/running_portals.txt" | sed 's/ $//')
  grep -E 'httpd' "$W/live/ps_detail.txt" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "-f") print $(i + 1) }' > "$P/httpd_conf_files.txt"
  [ -f /web/conf/httpd2.conf ] && echo /web/conf/httpd2.conf >> "$P/httpd_conf_files.txt"
  while IFS= read -r conf; do parse_conf "$conf" 0; done < <(sort -u "$P/httpd_conf_files.txt")

  # PHP configuration
  { find /opt /web /etc -xdev -maxdepth 8 -type f -name 'php*.ini' 2>/dev/null
    awk -F'\t' 'tolower($1) == "phpinidir" { print $2 "/php.ini" }' "$P/conf_directives.tsv"
  } | sort -u | while IFS= read -r f; do [ -f "$f" ] && echo "$f"; done > "$P/php_ini_files.txt"
  : > "$P/php_settings.txt"
  while IFS= read -r f; do
    mkdir -p "$W/context/portal_conf$(dirname "$f")"; cp -p "$f" "$W/context/portal_conf$f" 2>/dev/null
    grep -H -a -i -E '^[[:space:]]*(session\.(save_path|upload_progress\.[a-z_]+|serialize_handler|use_strict_mode)|upload_max_filesize|post_max_size|file_uploads|memory_limit|disable_functions|open_basedir)[[:space:]]*=' "$f" >> "$P/php_settings.txt"
  done < "$P/php_ini_files.txt"
  awk -F'\t' '$1 ~ /^session\./ { print "httpd.conf " $3 ": " $1 " " $2 }' "$P/conf_directives.tsv" >> "$P/php_settings.txt"
  if grep -a -i -q -E 'upload_progress\.enabled[[:space:]]*=?[[:space:]]*"?(0|off|false)' "$P/php_settings.txt"; then
    up="disabled in at least one PHP configuration (see php_settings.txt)"; else up="on (PHP default) in every PHP configuration found"; fi
  find /opt -xdev -maxdepth 5 -type f -name 'libphp*.so*' 2>/dev/null | while IFS= read -r f; do
    printf '%s\t%s\t%s\t%s\n' "$(stat -c '%y' "$f" | cut -c1-19)" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -c1-64)" "$f"
  done | sort > "$P/libphp.tsv"
  newest=$(tail -1 "$P/libphp.tsv" | cut -c1-10)
  grep -a -i -E 'php|sk1000302' "$W/context/hotfixes_cpinfo_y_all.txt" 2>/dev/null | grep -v '^###' | sort -u > "$P/php_fix_packages.txt"
  ver=$(grep -o -E 'R[0-9]+(\.[0-9]+)*' /etc/cp-release 2>/dev/null | head -1)
  fixnote="no PHP-fix package listed by 'cpinfo -y all'"
  [ -s "$P/php_fix_packages.txt" ] && fixnote="package(s) mentioning PHP: $(head -3 "$P/php_fix_packages.txt" | tr -s ' \t' ' ' | tr '\n' ';')"
  if [ -n "$names" ] || [ "$ma" = 1 ]; then
    if [ -n "$newest" ] && [ "$newest" \> "2026-10-22" ]; then
      finding INFO exposure "Web portal(s) running: ${names:-?}$([ "$ma" = 1 ] && echo ' (Mobile Access)'). PHP module dated $newest, after the 23 Oct 2026 sk1000302 hotfix: probably fixed, confirm with Check Point. $fixnote."
    else
      finding MED exposure "sk1000302 attack surface: web portal(s) running: ${names:-?}$([ "$ma" = 1 ] && echo ' (Mobile Access)'). PHP module dated ${newest:-unknown} (before the 23 Oct 2026 hotfix); $fixnote; session.upload_progress $up. Confirm the sk1000302 hotfix or a Check Point Live Patch."
    fi
  else
    finding INFO exposure "No web portal (multi-portal httpd) or Mobile Access process is running: no PHP2Shell attack surface active now (check whether portals were disabled recently)."
  fi
  if [ "$ma" = 1 ] && [ "$ver" = R81.20 ] && [ -n "$TAKE" ] && [ "$TAKE" -lt 166 ]; then
    finding MED exposure "R81.20 with Mobile Access on Jumbo Take $TAKE: sk1000302 requires Take 166 or higher for the Mobile Access fix."
  fi
  if [ -e /usr/local/bin/cplp ] || awk -F'|' '$7 ~ /cplp/' "$W/live/proc_table.txt" | grep -q .; then
    find /var/log /opt /usr/local -maxdepth 5 -iname '*cplp*' 2>/dev/null | not_ours > "$P/cplp_files.txt"
    finding INFO exposure "Check Point Live Patch (CPLP) is present; whether a live patch covers sk1000302 is not visible here (sk185114). Files: hunt/portals/cplp_files.txt"
  fi

  # PHP sessions holding upload-progress data (the PHP2Shell exploit writes them)
  { grep -a -v '^httpd.conf ' "$P/php_settings.txt" | sed -n -E 's/.*session\.save_path[[:space:]]*=[[:space:]]*"?([^"]*)"?.*/\1/p'
    awk -F'\t' '$1 == "session.save_path" { print $2 }' "$P/conf_directives.tsv"
    [ -n "$CVPN" ] && echo "$CVPN/tmp"
  } | sed -E -e 's/[[:space:]]+$//' -e 's/^[0-9]+;([0-9]+;)?//' | while IFS= read -r d; do expand_vars "$d"; done | grep '^/' | sort -u > "$P/session_dirs.txt"
  { cat "$W/fs/php_session_files.txt" 2>/dev/null
    while IFS= read -r d; do [ -d "$d" ] && find "$d" -maxdepth 1 -type f -name 'sess_*' 2>/dev/null; done < "$P/session_dirs.txt"
  } | not_ours | sort -u > "$P/session_files_all.txt"
  : > "$P/sessions_upload_progress.txt"
  [ "$(count "$P/session_files_all.txt")" -gt 0 ] && tr '\n' '\0' < "$P/session_files_all.txt" |
    xargs -0 -r grep -l -a -F -f "$W/meta/pat_upload_progress.txt" 2>/dev/null > "$P/sessions_upload_progress.txt"
  n=$(count "$P/sessions_upload_progress.txt")
  if [ "$n" -gt 0 ]; then
    while IFS= read -r f; do
      printf '== %s  mtime=%s size=%s\n' "$f" "$(stat -c %y "$f" 2>/dev/null)" "$(stat -c %s "$f" 2>/dev/null)"
      head -c 800 "$f" 2>/dev/null | tr -c '[:print:]\n' '.'; echo
      copy_file "$f" "PHP session with upload-progress data (PHP2Shell exploit trace)"
    done < "$P/sessions_upload_progress.txt" > "$P/sessions_upload_progress_detail.txt"
    first=$(xargs -d '\n' -r stat -c '%y' < "$P/sessions_upload_progress.txt" 2>/dev/null | sort | head -1 | cut -c1-19)
    last=$(xargs -d '\n' -r stat -c '%y' < "$P/sessions_upload_progress.txt" 2>/dev/null | sort | tail -1 | cut -c1-19)
    pwn=$(xargs -d '\n' -r grep -l -a -F -f "$W/meta/pat_upload_progress_pwn.txt" < "$P/sessions_upload_progress.txt" 2>/dev/null | wc -l | tr -d ' ')
    finding HIGH php2shell "$n PHP session file(s) contain upload-progress data (the PHP2Shell exploit trace), file times $first to $last (local); $pwn of them use the campaign key. Details: hunt/portals/sessions_upload_progress_detail.txt"
  else
    finding INFO php2shell "No PHP session file with upload-progress data ($(count "$P/session_files_all.txt") session files checked; folders: $(tr '\n' ' ' < "$P/session_dirs.txt"))."
  fi
  if [ "$(count "$P/session_files_all.txt")" -gt 0 ]; then
    xargs -d '\n' -r stat -c '%y' < "$P/session_files_all.txt" 2>/dev/null | cut -c1-16 | sort | uniq -c | sort -rn | head -20 > "$P/session_files_per_minute_top20.txt"
    top=$(head -1 "$P/session_files_per_minute_top20.txt" | awk '{ print $1 + 0 }')
    [ "${top:-0}" -ge 50 ] && finding MED php2shell "Burst of PHP session files: $(head -1 "$P/session_files_per_minute_top20.txt" | awk '{ print $1 " in the minute " $2 " " $3 }') (local). Exploitation creates many sessions within minutes; compare with the portal logs."
  fi

  # Portal / web server logs: crash bursts, PHP memory errors, shell output, web-shell style requests
  { awk -F'\t' 'tolower($1) ~ /^(errorlog|customlog|transferlog)$/ { print $2 }' "$P/conf_directives.tsv"
    for d in "$CVPNLOGDIR" "$CPLOGDIR" "$FWLOGDIR" /var/log /web/log; do
      [ -n "$d" ] && [ -d "$d" ] && find "$d" -maxdepth 2 -type f \( -iname '*httpd*' -o -iname '*error_log*' -o -iname '*access_log*' -o -iname '*apache*' -o -iname '*ssl_request*' \) 2>/dev/null
    done
  } | while IFS= read -r f; do for d in "$f" "$f".* "$f"[._-]*; do [ -f "$d" ] && echo "$d"; done; done | not_ours | sort -u > "$P/portal_log_files.txt"
  while IFS= read -r f; do
    zcat -f "$f" 2>/dev/null | grep -a -E 'exit signal Segmentation fault|exit signal Abort|segfault' | awk -v f="$f" '{ print f ": " $0 }'
  done < "$P/portal_log_files.txt" > "$P/portal_segfaults.txt"
  sed -n -E 's/^[^:]*: \[[A-Z][a-z]{2} ([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}:[0-9]{2}):[0-9.]+ ([0-9]{4})\].*/\4 \1 \2 \3/p' "$P/portal_segfaults.txt" |
    awk -v S="$SINCE" 'BEGIN { M = "JanFebMarAprMayJunJulAugSepOctNovDec" }
      { m = (index(M, $2) + 2) / 3; k = sprintf("%04d-%02d-%02d %s", $1, m, $3, $4); if (k >= S) print k }' |
    sort | uniq -c > "$P/portal_segfaults_per_minute.txt"
  total=$(awk '{ s += $1 } END { print s + 0 }' "$P/portal_segfaults_per_minute.txt")
  peak=$(sort -rn "$P/portal_segfaults_per_minute.txt" | head -1)
  if [ "$total" -gt 0 ]; then
    if [ "$(echo "$peak" | awk '{ print $1 + 0 }')" -ge 5 ]; then
      finding HIGH php2shell "Portal crash burst: $total portal worker crashes since $SINCE, peak $(echo "$peak" | awk '{ print $1 " in the minute " $2 " " $3 }') (local). PHP2Shell exploitation crashes portal workers in bursts. See hunt/portals/portal_segfaults*.txt"
    else
      finding MED php2shell "$total portal worker crash(es) since $SINCE (no burst). See hunt/portals/portal_segfaults_per_minute.txt"
    fi
  elif [ -s "$P/portal_segfaults.txt" ]; then
    finding MED php2shell "$(count "$P/portal_segfaults.txt") crash line(s) in portal/web logs with a time format this script does not parse: review hunt/portals/portal_segfaults.txt"
  else
    finding INFO php2shell "No portal worker crashes since $SINCE in $(count "$P/portal_log_files.txt") portal/web log files."
  fi
  while IFS= read -r f; do
    zcat -f "$f" 2>/dev/null | grep -a -E 'Allowed memory size of [0-9]+ bytes exhausted' | awk -v f="$f" '{ print f ": " $0 }'
  done < "$P/portal_log_files.txt" > "$P/php_memory_exhausted.txt"
  n=$(count "$P/php_memory_exhausted.txt")
  [ "$n" -gt 0 ] && finding MED php2shell "$n PHP 'Allowed memory size exhausted' error(s) in portal logs ($(grep -c 'Unknown on line 0' "$P/php_memory_exhausted.txt") 'in Unknown on line 0', typical of oversized upload-progress requests). See hunt/portals/php_memory_exhausted.txt"
  while IFS= read -r f; do
    zcat -f "$f" 2>/dev/null | grep -a -E '^(sh|bash|/bin/sh|/bin/bash|nohup|base64|chmod|cp|mv|rm|cat|id|uname|whoami)(: | -c: )|: command not found|^sh: line [0-9]+' | head -500 | awk -v f="$f" '{ print f ": " $0 }'
  done < "$P/portal_log_files.txt" > "$P/shell_output_in_portal_logs.txt"
  n=$(count "$P/shell_output_in_portal_logs.txt")
  [ "$n" -gt 0 ] && finding MED php2shell "$n line(s) of shell/command error output in portal/web logs (commands started by a web process write their errors there). See hunt/portals/shell_output_in_portal_logs.txt"
  while IFS= read -r f; do
    zcat -f "$f" 2>/dev/null | grep -a -E '\.tpl\?[^ "]*(key|cmd|exec|xb|action)=' | head -500 | awk -v f="$f" '{ print f ": " $0 }'
  done < "$P/portal_log_files.txt" > "$P/template_requests_with_parameters.txt"
  n=$(count "$P/template_requests_with_parameters.txt")
  [ "$n" -gt 0 ] && finding MED webshell "$n request(s) to .tpl templates with key/cmd/action parameters (how the web shells were called). See hunt/portals/template_requests_with_parameters.txt"
}

#----------------------------------------------------------------------------------------- 5 DynamicCLI
step_dynamiccli() {
  local D="$W/hunt/dynamiccli" m a n s x f
  mkdir -p "$D"
  log "[5/12] DynamicCLI (root command socket) use"
  { ls -la --time-style=full-iso /tmp/dynamic_socket 2>&1; stat -c 'mode=%a owner=%U:%G ctime=%z' /tmp/dynamic_socket 2>&1; } > "$D/dynamic_socket.txt"
  m=$(stat -c %a /tmp/dynamic_socket 2>/dev/null)
  case "$m" in *[2367]) finding INFO exposure "/tmp/dynamic_socket (root DynamicCLI) is writable by every local user (mode $m, stock Gaia): code running as 'nobody' after a portal exploit can run root commands through it." ;; esac
  ls -la --time-style=full-iso /var/log/dynamicCli.log* > "$D/log_files.txt" 2>&1
  zcat -f /var/log/dynamicCli.log* 2>/dev/null | grep -a -F 'Received = ' > "$D/received_all.txt"
  grep -a -E 'Received = [0-9]+#' "$D/received_all.txt" > "$D/received_raw_form.txt"
  grep -a -E 'Received = #[0-9]+#' "$D/received_all.txt" | grep -a -v -F '. /opt/CPshared/5.0/tmp/.CPprofile.sh' > "$D/received_nonstandard.txt"
  grep -a -i -E 'base64|printf [A-Za-z0-9+/=]{60}|/dev/shm|/dev/tcp|curl |wget |nohup |python[0-9.]* -c|perl -e|\.tpl|/tmp/\.' "$D/received_all.txt" > "$D/received_suspicious.txt"
  a=$(count "$D/received_raw_form.txt"); n=$(count "$D/received_all.txt"); s=$(count "$D/received_suspicious.txt"); x=$(count "$D/received_nonstandard.txt")
  if [ "$a" -gt 0 ]; then
    finding HIGH dynamiccli "$a root command(s) in /var/log/dynamicCli.log in the raw form 'Received = <n>#<command>' (the Web UI always sends '#<n># . /opt/CPshared/...'): commands pushed straight into /tmp/dynamic_socket, the root escalation used after PHP2Shell. First: $(head -1 "$D/received_raw_form.txt" | cut -c1-160)"
    for f in /var/log/dynamicCli.log*; do copy_file "$f" "DynamicCLI log with raw root commands"; done
  fi
  [ "$s" -gt 0 ] && [ "$a" -eq 0 ] && finding MED dynamiccli "$s DynamicCLI command(s) with suspicious content (base64/printf payloads, hidden /tmp files, download tools). Review hunt/dynamiccli/received_suspicious.txt"
  [ "$x" -gt 0 ] && finding MED dynamiccli "$x DynamicCLI command(s) without the standard Web UI prefix. Review hunt/dynamiccli/received_nonstandard.txt"
  [ "$n" -eq 0 ] && finding INFO dynamiccli "No DynamicCLI command in the logs (Web UI not used, or log rotated/cleared): $(tr '\n' ' ' < "$D/log_files.txt" | cut -c1-300)"
}

#----------------------------------------------------------------------------------------- 6 web shells / dropped files
step_webshells() {
  local S="$W/hunt/webshells" f b d mt ct m n t iso bulk
  mkdir -p "$S"
  log "[6/12] Web shells and dropped files"
  { timeout 1800 grep -r -l -a -F -f "$W/meta/ioc_str_all.txt" --include='*.php' --include='*.php[0-9]' --include='*.tpl' \
      --include='*.phtml' --include='*.pht' --include='*.phar' --include='*.inc' --include='*.htm' --include='*.html' /opt /web 2>/dev/null
    find /tmp /var/tmp /dev/shm /home /root /etc/ppk.boot -xdev -type f -size -10M -print0 2>/dev/null |
      xargs -0 -r timeout 900 grep -l -a -F -f "$W/meta/ioc_str_all.txt" 2>/dev/null
  } | not_ours | sort -u > "$S/files_with_campaign_strings.raw"
  : > "$S/files_with_campaign_strings.txt"
  while IFS= read -r f; do
    if is_self "$f" || looks_like_tool "$f"; then echo "TOOL  $f" >> "$S/files_with_campaign_strings.txt"; continue; fi
    m=$(grep -a -o -F -f "$W/meta/ioc_str_all.txt" "$f" 2>/dev/null | sort -u | tr '\n' ' ')
    echo "HIT   $f  [$m]" >> "$S/files_with_campaign_strings.txt"
    copy_file "$f" "contains campaign string(s): $m"
  done < "$S/files_with_campaign_strings.raw"
  n=$(grep -c '^HIT' "$S/files_with_campaign_strings.txt"); t=$(grep -c '^TOOL' "$S/files_with_campaign_strings.txt")
  [ "${n:-0}" -gt 0 ] && finding HIGH webshell "$n file(s) contain campaign strings (web-shell key, implant paths or exploit markers): $(grep '^HIT' "$S/files_with_campaign_strings.txt" | head -5 | cut -c7- | tr '\n' ';' | cut -c1-500)"
  [ "${t:-0}" -gt 0 ] && finding INFO webshell "$t file(s) with campaign strings are indicator lists / hunt tools or reports and were not counted: $(grep '^TOOL' "$S/files_with_campaign_strings.txt" | cut -c7- | head -5 | tr '\n' ' ')"

  awk 'NR == FNR { bad[$1] = $0; next } ($1 in bad) { print $0 "\t" bad[$1] }' "$W/meta/ioc_sha256.txt" FS='\t' "$W/fs/hashes.tsv" > "$S/known_bad_hashes.txt"
  n=$(count "$S/known_bad_hashes.txt")
  if [ "$n" -gt 0 ]; then
    cut -f4 "$S/known_bad_hashes.txt" | while IFS= read -r f; do copy_file "$f" "known malicious SHA-256"; done
    finding HIGH known_file "$n file(s) match known campaign SHA-256 hashes: $(cut -f4 "$S/known_bad_hashes.txt" | head -5 | tr '\n' ' ')"
  fi
  if [ -s "$W/fs/ioc_named_files.txt" ]; then
    awk -F' [|] ' '{ print $NF }' "$W/fs/ioc_named_files.txt" | not_ours | while IFS= read -r f; do copy_file "$f" "file name of a campaign artefact"; done
    finding HIGH dropped_files "$(count "$W/fs/ioc_named_files.txt") file(s)/socket(s) named like campaign artefacts (CPconfigdaemon, slot_CPconfigdaemon, .p_sock, .s_log, slogs, .up.tpl, .pb.*, .cfg_collect*, gogo, *_s_ccidr.dat, *_s_jl.dat, zz????????.tpl, challenge_render.tpl): $(awk -F' [|] ' '{ print $NF }' "$W/fs/ioc_named_files.txt" | head -8 | tr '\n' ' ')"
  fi
  : > "$S/generic_named_tmp_files.txt"
  for f in /tmp/x /tmp/p1 /tmp/.w /tmp/ws_* /tmp/.sd.log /tmp/.bd.* /tmp/des; do
    [ -e "$f" ] || continue
    ls -lad --time-style=full-iso "$f" >> "$S/generic_named_tmp_files.txt" 2>&1; copy_file "$f" "generic name the attacker used in /tmp"
  done
  [ -s "$S/generic_named_tmp_files.txt" ] && finding MED dropped_files "File(s) in /tmp with generic names the attacker used (check their content): $(awk '{ print $NF }' "$S/generic_named_tmp_files.txt" | tr '\n' ' ')"

  # minutes (UTC) in which 20+ web script files changed: installer / hotfix runs, not attacker activity
  awk -F' [|] ' '{ n[substr($1, 1, 16)]++ } END { for (k in n) if (n[k] >= 20) print k }' "$W/fs/web_scripts_recent.txt" 2>/dev/null > "$S/bulk_minutes_utc.txt"
  find /opt /web -xdev -type d -name templates 2>/dev/null | grep -i -E 'login|portal|htdocs|usercheck|connect' | not_ours > "$S/template_dirs.txt"
  : > "$S/templates_listing.txt"; : > "$S/templates_flagged.txt"
  while IFS= read -r d; do
    ls -la --time-style=full-iso "$d" >> "$S/templates_listing.txt" 2>&1
    for f in "$d"/* "$d"/.[^.]*; do
      [ -e "$f" ] || continue
      [ -d "$f" ] && continue
      b=${f##*/}
      case "$b" in
        zz[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].tpl|challenge_render.tpl)
          echo "HIGH $f" >> "$S/templates_flagged.txt"; copy_file "$f" "web-shell template name" ;;
        *_before_*) ;;
        *) mt=$(stat -c %Y "$f" 2>/dev/null); ct=$(stat -c %Z "$f" 2>/dev/null)
           if [ "${mt:-0}" -ge "$SINCE_EPOCH" ] || [ "${ct:-0}" -ge "$SINCE_EPOCH" ]; then
             if grep -q -x -F -- "$(TZ=UTC stat -c %y "$f" 2>/dev/null | cut -c1-16)" "$S/bulk_minutes_utc.txt"; then
               echo "bulk $f" >> "$S/templates_listing.txt"
             else
               echo "MED $f (mtime $(stat -c %y "$f" | cut -c1-19), ctime $(stat -c %z "$f" | cut -c1-19))" >> "$S/templates_flagged.txt"
               copy_file "$f" "portal template changed since $SINCE"
             fi
           fi ;;
      esac
    done
  done < "$S/template_dirs.txt"
  grep -q '^HIGH' "$S/templates_flagged.txt" && finding HIGH webshell "Web-shell template(s) in a portal templates folder: $(grep '^HIGH' "$S/templates_flagged.txt" | cut -c6- | tr '\n' ' ')"
  grep -q '^MED' "$S/templates_flagged.txt" && finding MED webshell "Portal template(s) created or changed since $SINCE: $(grep '^MED' "$S/templates_flagged.txt" | cut -c5- | head -5 | tr '\n' ';')"

  if [ -s "$W/fs/web_scripts_recent.txt" ]; then
    awk -F' [|] ' -v B="$S/.bulk" '{ k = substr($1, 1, 16); n[k]++; l[NR] = $0; key[NR] = k }
      END { b = 0; for (i = 1; i <= NR; i++) { if (n[key[i]] < 20) print l[i]; else b++ } print b > B }' \
      "$W/fs/web_scripts_recent.txt" > "$S/web_scripts_recent_isolated.txt"
    bulk=$(cat "$S/.bulk" 2>/dev/null); iso=$(count "$S/web_scripts_recent_isolated.txt")
    [ "${bulk:-0}" -gt 0 ] && finding INFO web_files "$bulk web script file(s) under /opt or /web changed since $SINCE in bulk (20+ in the same minute: installer/hotfix pattern). List: fs/web_scripts_recent.txt"
    if [ "$iso" -gt 0 ]; then
      finding MED web_files "$iso web script file(s) (php/tpl/phtml/inc) under /opt or /web created/changed since $SINCE outside bulk installs: $(awk -F' [|] ' '{ print $NF }' "$S/web_scripts_recent_isolated.txt" | head -6 | tr '\n' ' ')"
      awk -F' [|] ' '{ print $NF }' "$S/web_scripts_recent_isolated.txt" | head -200 | while IFS= read -r f; do copy_file "$f" "web script changed since $SINCE (not a bulk install)"; done
      awk -F' [|] ' '{ print $NF }' "$S/web_scripts_recent_isolated.txt" | tr '\n' '\0' |
        xargs -0 -r grep -l -a -E 'eval[[:space:]]*\(|assert[[:space:]]*\(|base64_decode[[:space:]]*\(|gzinflate|str_rot13|shell_exec|passthru|proc_open|popen[[:space:]]*\(|system[[:space:]]*\(|\$_(GET|POST|REQUEST|COOKIE)\[' 2>/dev/null > "$S/web_scripts_recent_exec_functions.txt"
      n=$(count "$S/web_scripts_recent_exec_functions.txt")
      [ "$n" -gt 0 ] && finding MED webshell "$n of those use exec/eval/decoder functions or raw request input: $(head -5 "$S/web_scripts_recent_exec_functions.txt" | tr '\n' ' ')"
    fi
  fi

  awk -F' [|] ' '{ b = $NF; sub(/.*\//, "", b); if (b ~ /^\./) print }' "$W/fs/tempdirs.txt" |
    grep -v -E ' [|] /tmp/(\.CPprofile\.sh|\.lock\.|\.com_ibm_tools_attach|\.nstat\.|\.rtacct\.u[0-9]+$|\.(X11|ICE|font|Test|XIM)-unix|\.s\.PGSQL\.)' > "$S/tempdirs_hidden.txt"
  n=$(count "$S/tempdirs_hidden.txt")
  [ "$n" -gt 0 ] && finding MED dropped_files "$n hidden file(s)/socket(s) in /tmp, /var/tmp or /dev/shm that are not known Check Point names: $(awk -F' [|] ' '{ print $NF }' "$S/tempdirs_hidden.txt" | head -8 | tr '\n' ' ')"
  awk -F'\t' '$2 == "ELF" && $4 ~ /^\/(tmp|var\/tmp|dev\/shm|home|root)\// { print }' "$W/fs/hashes.tsv" > "$S/elf_in_temp_home.txt"
  n=$(count "$S/elf_in_temp_home.txt")
  if [ "$n" -gt 0 ]; then
    finding MED dropped_files "$n ELF executable(s) in temp/home folders: $(cut -f4 "$S/elf_in_temp_home.txt" | head -8 | tr '\n' ' ')"
    cut -f4 "$S/elf_in_temp_home.txt" | while IFS= read -r f; do copy_file "$f" "ELF executable in a temp/home folder"; done
  fi
  # /etc/ppk.boot holds stock Check Point boot binaries (bin, CPinstall, SU ...); the implant launcher was kept in /etc/ppk.boot/etc
  awk -F'\t' '$2 == "ELF" && $4 ~ /^\/etc\/ppk\.boot\// { print }' "$W/fs/hashes.tsv" > "$S/elf_in_ppk_boot.txt"
  awk -F'\t' '$4 !~ /^\/etc\/ppk\.boot\/(bin|sbin|lib|lib64|usr|CPinstall|SU)\// && $4 !~ /^\/etc\/ppk\.boot\/etc\/original_drivers/' "$S/elf_in_ppk_boot.txt" > "$S/elf_in_ppk_boot_nonstock.txt"
  n=$(count "$S/elf_in_ppk_boot_nonstock.txt")
  if [ "$n" -gt 0 ]; then
    finding MED dropped_files "$n ELF executable(s) in /etc/ppk.boot outside the stock Check Point folders (the implant launcher was kept in /etc/ppk.boot/etc): $(cut -f4 "$S/elf_in_ppk_boot_nonstock.txt" | head -8 | tr '\n' ' ')"
    cut -f4 "$S/elf_in_ppk_boot_nonstock.txt" | while IFS= read -r f; do copy_file "$f" "ELF executable in /etc/ppk.boot (non-stock folder)"; done
  fi
  n=$(( $(count "$S/elf_in_ppk_boot.txt") - n ))
  [ "$n" -gt 0 ] && finding INFO dropped_files "$n stock ELF file(s) in /etc/ppk.boot (bin, CPinstall, SU ...), hashed for comparison: hunt/static/elf_in_ppk_boot.txt"
}

#----------------------------------------------------------------------------------------- 7 persistence
step_persistence() {
  local R="$W/hunt/persistence" src p pth n f
  mkdir -p "$R"
  log "[7/12] Persistence: pm services, startup files, accounts, keys"
  : > "$R/pm_flagged.txt"
  for src in /config/active /config/db/initial; do
    [ -r "$src" ] || continue
    grep -a -E '^process:' "$src" | sed -E 's/^process:([^: ]+).*/\1/' | sort -u | while IFS= read -r p; do
      pth=$(grep -a -F "process:${p}:path " "$src" | head -1 | cut -d' ' -f2-)
      case "$p" in slot_*) echo "HIGH $src $p path=$pth"; continue ;; esac
      case "$pth" in /tmp*|/var/tmp*|/dev/shm*|/home*|/root*|/etc/ppk.boot*) echo "HIGH $src $p path=$pth"; continue ;; esac
      case "$PM_ALLOW" in *" $p "*) ;; *) echo "MED $src $p path=$pth" ;; esac
    done >> "$R/pm_flagged.txt"
  done
  grep -q '^HIGH' "$R/pm_flagged.txt" && finding HIGH persistence "Gaia pm service(s) matching the implant pattern (slot_* name, or binary in a temp/home folder or /etc/ppk.boot): $(grep '^HIGH' "$R/pm_flagged.txt" | cut -c6- | tr '\n' ';')"
  grep -q '^MED' "$R/pm_flagged.txt" && finding MED persistence "Gaia pm service(s) not in the standard list (review): $(grep '^MED' "$R/pm_flagged.txt" | cut -c5- | head -8 | tr '\n' ';')"
  awk -F' [|] ' -v S="$SINCE" '($1 >= S || $2 >= S) && $NF ~ /^\/etc\/ppk\.boot\/etc\//' "$W/fs/ppk_boot.txt" 2>/dev/null |
    grep -v -E '/etc/ppk\.boot/etc/(dpdk_boot\.sh|dpdk_functions|fru_functions|init\.d|init\.d/.*|uppak_limitations_check\.sh|original_drivers.*)$' > "$R/ppk_boot_changed_nonstock.txt"
  n=$(count "$R/ppk_boot_changed_nonstock.txt")
  [ "$n" -gt 0 ] && finding MED persistence "$n entr(y/ies) under /etc/ppk.boot created/changed since $SINCE (the implant launcher was kept in /etc/ppk.boot/etc): $(awk -F' [|] ' '{ print $NF }' "$R/ppk_boot_changed_nonstock.txt" | head -6 | tr '\n' ' ')"
  n=$(count "$W/fs/persistence_paths_recent.txt")
  [ "$n" -gt 0 ] && finding MED persistence "$n file(s) in startup, account, cron, SSH or PAM locations or in home dot-files changed since $SINCE (review): fs/persistence_paths_recent.txt"
  if [ -s /etc/ld.so.preload ]; then
    finding HIGH persistence "/etc/ld.so.preload is not empty (library injected into every process): $(head -c 300 /etc/ld.so.preload | tr '\n' ' ')"
    copy_file /etc/ld.so.preload "ld.so.preload"
  fi
  grep -a -h -E '/tmp/|/var/tmp/|/dev/shm/|curl |wget |base64|/dev/tcp|nc -|python[0-9.]* -c|perl -e' "$W/context/crontabs.txt" "$W/context/files/etc/crontab" 2>/dev/null | grep -v '^#' > "$R/cron_suspicious.txt"
  find "$W/context/files/etc/cron.d" "$W/context/files/var/spool/cron" -type f -exec grep -a -H -E '/tmp/|/var/tmp/|/dev/shm/|curl |wget |base64|/dev/tcp|nc -|python[0-9.]* -c|perl -e' {} \; 2>/dev/null | grep -v ':#' >> "$R/cron_suspicious.txt"
  n=$(count "$R/cron_suspicious.txt")
  [ "$n" -gt 0 ] && finding MED persistence "$n cron entr(y/ies) use temp folders or download/decode tools (review): $(head -3 "$R/cron_suspicious.txt" | cut -c1-160 | tr '\n' ';')"
  for f in /root/.ssh/authorized_keys* /home/*/.ssh/authorized_keys*; do
    [ -f "$f" ] && echo "$f: $(grep -c -E '^(ssh-|ecdsa-|sk-)' "$f") key(s), mtime $(stat -c %y "$f" | cut -c1-19)"
  done > "$R/authorized_keys.txt"
  [ -s "$R/authorized_keys.txt" ] && finding MED persistence "SSH authorized_keys present (confirm every key is known): $(tr '\n' ';' < "$R/authorized_keys.txt")"
  awk -F: '$3 == 0 && $1 != "admin" && $1 != "root"' /etc/passwd > "$R/extra_uid0_accounts.txt" 2>/dev/null
  : > "$R/uid0_gaia_users.txt"; : > "$R/uid0_not_gaia_users.txt"
  gu=0; grep -a -q '^passwd:' /config/active 2>/dev/null && gu=1
  while IFS=: read -r u _ _ _ _ _ sh; do
    if [ "$gu" = 1 ] && ! awk -v k="passwd:$u:" 'index($0, k) == 1 { f = 1; exit } END { exit !f }' /config/active 2>/dev/null; then
      echo "$u (shell $sh)" >> "$R/uid0_not_gaia_users.txt"
    else
      echo "$u (shell $sh)" >> "$R/uid0_gaia_users.txt"
    fi
  done < "$R/extra_uid0_accounts.txt"
  [ -s "$R/uid0_not_gaia_users.txt" ] && finding HIGH persistence "uid-0 account(s) in /etc/passwd that are NOT Gaia users (added outside Gaia): $(tr '\n' ';' < "$R/uid0_not_gaia_users.txt")"
  if [ -s "$R/uid0_gaia_users.txt" ]; then
    if [ "$gu" = 1 ]; then
      finding MED accounts "Gaia user(s) with uid 0 besides admin (a common Gaia setup for administrators who need Expert/SCP; confirm each one is a known administrator): $(tr '\n' ';' < "$R/uid0_gaia_users.txt")"
    else
      finding MED accounts "uid-0 account(s) besides admin (could not compare with the Gaia user list; confirm each one is a known administrator): $(tr '\n' ';' < "$R/uid0_gaia_users.txt")"
    fi
  fi
  grep -E ' [|] /(tmp|var/tmp|dev/shm|home|root)/' "$W/fs/suid_sgid.txt" > "$R/suid_in_temp_home.txt"
  [ -s "$R/suid_in_temp_home.txt" ] && finding HIGH persistence "SUID/SGID file(s) in temp/home folders: $(awk -F' [|] ' '{ print $NF }' "$R/suid_in_temp_home.txt" | head -5 | tr '\n' ' ')"
  awk -F' [|] ' -v S="$SINCE" '($1 >= S || $2 >= S)' "$W/fs/suid_sgid.txt" > "$R/suid_changed_since.txt"
  [ -s "$R/suid_changed_since.txt" ] && finding MED persistence "$(count "$R/suid_changed_since.txt") SUID/SGID file(s) created/changed since $SINCE: $(awk -F' [|] ' '{ print $NF }' "$R/suid_changed_since.txt" | head -5 | tr '\n' ' ')"
  if [ -s "$W/context/rpm_verify_key_packages.txt" ]; then
    awk '$1 ~ /^..5/ && $2 ~ /^\//' "$W/context/rpm_verify_key_packages.txt" > "$R/rpm_changed_binaries.txt"
    [ -s "$R/rpm_changed_binaries.txt" ] && finding MED persistence "OS binaries whose content differs from the RPM database (may be Check Point changes; compare with a clean gateway of the same version): $(awk '{ print $2 }' "$R/rpm_changed_binaries.txt" | head -6 | tr '\n' ' ')"
  fi
}

#----------------------------------------------------------------------------------------- 8 processes
step_processes() {
  local X="$W/hunt/processes" pid ppid uid comm exe cwd cmd g why d sz n
  mkdir -p "$X"
  log "[8/12] Running processes, loaded libraries, local sockets"
  : > "$X/flagged.txt"
  while IFS='|' read -r pid ppid uid comm exe cwd cmd; do
    g=""; why=""
    case "$exe" in /tmp/*|/var/tmp/*|/dev/shm/*|/home/*|/root/*|/etc/ppk.boot/*) g=HIGH; why="binary in a temp/home folder or /etc/ppk.boot" ;; esac
    case "$exe" in *"(deleted)"*) [ -z "$g" ] && { g=MED; why="binary deleted from disk while running"; } ;; esac
    case "$comm" in gogo|CPconfigdaemo*) g=HIGH; why="campaign tool name" ;; esac
    case "$cmd" in *CPconfigdaemon*|*/tmp/gogo*|*_s_ccidr*) g=HIGH; why="campaign tool in the command line" ;; esac
    if [ "$uid" = "$NOBODY_UID" ]; then
      case "$comm" in
        httpd|httpd2|ci_http_server) ;;
        Pinger|IdlePinger) case "$exe" in /opt/CPcvpn-*/bin/*) ;; *) [ -z "$g" ] && { g=MED; why="unexpected process running as nobody"; } ;; esac ;;
        cp_file_convert*|watermark_cpfc*) case "$exe" in /opt/CPsuite-*/fw1/bin/cp_file_convert) ;; *) [ -z "$g" ] && { g=MED; why="unexpected process running as nobody"; } ;; esac ;;
        wmic) case "$exe" in /opt/CPsuite-*/fw1/bin/wmic) ;; *) [ -z "$g" ] && { g=MED; why="wmic outside the Check Point folder running as nobody"; } ;; esac ;;
        sh|bash|dash|ash|ksh|zsh|csh|tcsh|python*|perl*|php*|nc|ncat|socat|telnet|busybox) g=HIGH; why="shell/interpreter running as nobody (the web user)" ;;
        *) [ -z "$g" ] && { g=MED; why="unexpected process running as nobody"; } ;;
      esac
    fi
    case "$comm" in nc|ncat|socat) [ -z "$g" ] && { g=MED; why="network relay tool running"; } ;; esac
    case "$cwd" in /tmp*|/var/tmp*|/dev/shm*)
      case "$exe" in /opt/*|/bin/*|/sbin/*|/usr/*|/web/*) ;; *) [ -z "$g" ] && { g=MED; why="working directory in a temp folder"; } ;; esac ;;
    esac
    [ -n "$g" ] && printf '%s pid=%s ppid=%s uid=%s comm=%s exe=%s cwd=%s cmd=%s  [%s]\n' "$g" "$pid" "$ppid" "$uid" "$comm" "$exe" "$cwd" "$cmd" "$why" >> "$X/flagged.txt"
  done < "$W/live/proc_table.txt"
  grep -o -E '^(HIGH|MED) pid=[0-9]+' "$X/flagged.txt" | sed 's/.*pid=//' | sort -u | while read -r pid; do
    d="$X/pid_$pid"; mkdir -p "$d"
    for f in cmdline status maps limits environ_keys; do
      [ "$f" = cmdline ] && { tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | redact_cmd > "$d/cmdline.txt"; continue; }
      [ "$f" = environ_keys ] && { tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | cut -d= -f1 > "$d/environ_names"; continue; }
      cat "/proc/$pid/$f" > "$d/$f" 2>/dev/null
    done
    ls -la "/proc/$pid/fd/" > "$d/fd.txt" 2>&1
    sz=$(stat -L -c %s "/proc/$pid/exe" 2>/dev/null)
    [ "${sz:-0}" -gt 0 ] && [ "$sz" -le 52428800 ] && cp "/proc/$pid/exe" "$d/exe.bin" 2>/dev/null && sha256sum "$d/exe.bin" > "$d/exe.sha256"
  done
  n=$(grep -c '^HIGH' "$X/flagged.txt"); [ "${n:-0}" -gt 0 ] && finding HIGH process "$n suspicious running process(es): $(grep '^HIGH' "$X/flagged.txt" | head -4 | cut -c6-220 | tr '\n' ';')"
  n=$(grep -c '^MED' "$X/flagged.txt"); [ "${n:-0}" -gt 0 ] && finding MED process "$n process(es) to review: $(grep '^MED' "$X/flagged.txt" | head -4 | cut -c5-200 | tr '\n' ';')"
  for f in /proc/[0-9]*/maps; do
    pid=${f#/proc/}; pid=${pid%/maps}
    [ "$pid" = "$$" ] && continue
    awk -v p="$pid" -v c="$(cat "/proc/$pid/comm" 2>/dev/null)" '$2 ~ /x/ && ($6 ~ /^\/(tmp|var\/tmp|dev\/shm|home)\// || $0 ~ /\(deleted\)/) { print p " " c " " $0 }' "$f" 2>/dev/null
  done > "$X/executable_maps_all.txt"
  # Check Point maps its own shared memory (/dev/shm/opt/CPshrd-*/tmp/CKP_shmem_*) and SysV segments executable: not injection
  CPSHM=' /dev/shm/opt/CP[A-Za-z0-9._-]+/tmp/CKP_shmem_[^ ]*( \(deleted\))?$| /SYSV[0-9a-f]+ \(deleted\)$| /dev/zero \(deleted\)$'
  grep -E "$CPSHM" "$X/executable_maps_all.txt" > "$X/executable_maps_checkpoint_shm.txt"
  grep -v -E "$CPSHM" "$X/executable_maps_all.txt" > "$X/executable_maps_flagged.txt"
  n=$(count "$X/executable_maps_checkpoint_shm.txt")
  [ "$n" -gt 0 ] && finding INFO process "$n executable mapping(s) of Check Point shared memory (/dev/shm/opt/CPshrd-*/tmp/CKP_shmem_*) not counted as injection: hunt/processes/executable_maps_checkpoint_shm.txt"
  n=$(grep -c -E ' /(tmp|var/tmp|dev/shm|home)/' "$X/executable_maps_flagged.txt")
  [ "${n:-0}" -gt 0 ] && finding HIGH process "$n executable memory mapping(s) loaded from temp/home folders (injected library): $(grep -E ' /(tmp|var/tmp|dev/shm|home)/' "$X/executable_maps_flagged.txt" | awk '{ print $1 " " $2 " " $NF }' | sort -u | head -5 | tr '\n' ';')"
  n=$(grep -c '(deleted)' "$X/executable_maps_flagged.txt")
  [ "${n:-0}" -gt 0 ] && finding MED process "$n executable mapping(s) of deleted files (libraries replaced by an update while running, or removed by an attacker): $(grep '(deleted)' "$X/executable_maps_flagged.txt" | awk '{ p = ""; for (i = 8; i <= NF; i++) p = p " " $i; print $1 " " $2 p }' | sort -u | head -5 | tr '\n' ';')"
  grep -o -E '/(tmp|var/tmp|dev/shm)/\.[^ ]+' "$W/live/unix_sockets.txt" 2>/dev/null | sort -u |
    grep -v -E '^/tmp/\.(X11|ICE|font|Test|XIM)-unix|^/tmp/\.s\.PGSQL\.' > "$X/hidden_unix_sockets.txt"
  if grep -q -E '/\.(p_sock|s_log)$' "$X/hidden_unix_sockets.txt"; then
    finding HIGH process "Implant control socket(s) in use: $(tr '\n' ' ' < "$X/hidden_unix_sockets.txt")"
  elif [ -s "$X/hidden_unix_sockets.txt" ]; then
    finding MED process "Hidden unix socket(s) in temp folders: $(tr '\n' ' ' < "$X/hidden_unix_sockets.txt")"
  fi
}

#----------------------------------------------------------------------------------------- 9 network
step_network() {
  local N="$W/hunt/network" src
  mkdir -p "$N"
  log "[9/12] Network connections"
  src="$W/live/netstat_anp.txt"; [ -s "$src" ] || src="$W/live/ss_anp.txt"
  grep -a -F -w -f "$W/meta/ioc_ip_all.txt" "$src" 2>/dev/null > "$N/ioc_ip_live_connections.txt"
  if [ -s "$N/ioc_ip_live_connections.txt" ]; then
    if grep -a -F -w -q -f "$W/meta/ioc_ip_high.txt" "$N/ioc_ip_live_connections.txt"; then
      finding HIGH network "Live connection(s) with campaign exploitation IPs: $(head -3 "$N/ioc_ip_live_connections.txt" | tr -s ' ' | tr '\n' ';')"
    else
      finding MED network "Live connection(s) with other campaign IPs (scanners / extra indicators): $(head -3 "$N/ioc_ip_live_connections.txt" | tr -s ' ' | tr '\n' ';')"
    fi
  fi
  awk '$1 ~ /^tcp/ && $6 == "ESTABLISHED" { print $4, $5, $7 }' "$W/live/netstat_anp.txt" 2>/dev/null | awk '
    function pub(ip,   a) {
      if ((ip ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) == 0) return 0
      split(ip, a, ".")
      if (a[1] == 10 || a[1] == 127 || a[1] == 0 || a[1] >= 224) return 0
      if (a[1] == 172 && a[2] >= 16 && a[2] <= 31) return 0
      if (a[1] == 192 && a[2] == 168) return 0
      if (a[1] == 169 && a[2] == 254) return 0
      if (a[1] == 100 && a[2] >= 64 && a[2] <= 127) return 0
      return 1 }
    { l = $1; r = $2; lp = l; sub(/.*:/, "", lp); li = l; sub(/:[0-9]+$/, "", li); sub(/^::ffff:/, "", li)
      rp = r; sub(/.*:/, "", rp); ri = r; sub(/:[0-9]+$/, "", ri); sub(/^::ffff:/, "", ri)
      if (pub(ri) == 0) next
      if (lp + 0 < 32768) print "INBOUND  to " li ":" lp "  from " ri "  process " $3
      else print "OUTBOUND process " $3 "  to " ri ":" rp }' | sort | uniq -c | sort -rn > "$N/public_peers.txt"
  finding INFO network "Established TCP sessions with public addresses: $(grep -c INBOUND "$N/public_peers.txt") inbound, $(grep -c OUTBOUND "$N/public_peers.txt") outbound (hunt/network/public_peers.txt). Peers on the VPN/portal service (vpnd, port 443/444) are remote-access users or web clients: check who owns those addresses and match them to VPN logins."
}

#----------------------------------------------------------------------------------------- 10 system logs
step_syslogs() {
  local G="$W/hunt/syslog" files c u n m peak
  mkdir -p "$G"
  log "[10/12] System logs: Expert shells, pm changes, crashes, log loss, logins"
  files=$(ls -1 /var/log/messages* /var/log/secure* 2>/dev/null)
  if [ -z "$files" ]; then finding INFO syslog "No /var/log/messages or /var/log/secure files"; return 0; fi
  zcat -f $files 2>/dev/null | grep -a -E 'Console connection by|Expert Shell|expert:' > "$G/expert_shell_lines.txt"
  sed -n -E 's/.*Console connection by ([^ ]+) user.*/\1/p' "$G/expert_shell_lines.txt" | sort | uniq -c > "$G/expert_console_users.txt"
  : > "$G/expert_console_not_a_local_user.txt"
  while read -r c u; do
    [ -n "$u" ] || continue
    if [ "$(printf '%s' "$u" | tr 'A-Z' 'a-z')" = "$(printf '%s' "$HOSTRAW" | tr 'A-Z' 'a-z')" ] || ! awk -F: -v u="$u" '$1 == u { f = 1 } END { exit !f }' /etc/passwd; then
      grep -a -F "Console connection by $u user" "$G/expert_shell_lines.txt" >> "$G/expert_console_not_a_local_user.txt"
    fi
  done < "$G/expert_console_users.txt"
  n=$(count "$G/expert_console_not_a_local_user.txt")
  [ "$n" -gt 0 ] && finding HIGH expert_shell "$n Expert 'Console connection' by a name that is not a local account (e.g. the host name): the trace of a shell opened by an implant, not by a person. First: $(head -1 "$G/expert_console_not_a_local_user.txt" | cut -c1-200)"
  m=$(grep -c 'Console connection by' "$G/expert_shell_lines.txt")
  [ "${m:-0}" -gt 0 ] && finding INFO expert_shell "$m Expert 'Console connection' entr(y/ies) in total (hunt/syslog/expert_shell_lines.txt): match each one to a real console/SSH session of a known admin."
  zcat -f $files 2>/dev/null | grep -a -E '(pm\[[0-9]+\]|xpand\[[0-9]+\]|process:).*slot_[A-Za-z0-9_]+|CPconfigdaemon' > "$G/implant_service_lines.txt"
  n=$(count "$G/implant_service_lines.txt")
  [ "$n" -gt 0 ] && finding HIGH persistence "$n log line(s) mention a slot_* service or CPconfigdaemon (the implant's pm service). First: $(head -1 "$G/implant_service_lines.txt" | cut -c1-200)"
  zcat -f $files 2>/dev/null | grep -a -E 'xpand\[[0-9]+\]: .*process:' > "$G/pm_config_changes.txt"
  sed -n -E 's/.*[[:space:]][+-]?process:([^ :]+).*/\1/p' "$G/pm_config_changes.txt" | sort -u | while read -r m; do
    case "$PM_ALLOW" in *" $m "*) ;; *) echo "$m" ;; esac
  done > "$G/pm_config_changes_nonstandard_names.txt"
  [ -s "$G/pm_config_changes_nonstandard_names.txt" ] && finding MED persistence "pm (process manager) configuration changes for non-standard service name(s): $(tr '\n' ' ' < "$G/pm_config_changes_nonstandard_names.txt")(hunt/syslog/pm_config_changes.txt)"
  zcat -f $files 2>/dev/null | grep -a -E 'segfault at ' > "$G/segfaults.txt"
  grep -a -E '(httpd|php)[^ ]*\[[0-9]+\]: segfault|in libphp' "$G/segfaults.txt" | since_filter |
    awk '{ print $4 "-" $1 "-" $2 " " substr($3, 1, 5) }' | sort | uniq -c | sort -rn > "$G/web_segfaults_per_minute.txt"
  peak=$(head -1 "$G/web_segfaults_per_minute.txt" | awk '{ print $1 + 0 }')
  if [ "${peak:-0}" -ge 5 ]; then
    finding HIGH php2shell "Kernel log: burst of web/PHP process crashes since $SINCE, peak $(head -1 "$G/web_segfaults_per_minute.txt" | awk '{ print $1 " in the minute " $2 " " $3 }') (local)."
  elif [ "${peak:-0}" -gt 0 ]; then
    finding MED php2shell "Kernel log: $(awk '{ s += $1 } END { print s }' "$G/web_segfaults_per_minute.txt") web/PHP process crash(es) since $SINCE (no burst). See hunt/syslog/web_segfaults_per_minute.txt"
  fi
  grep -a -E '(fwd|fw_full|vpnd|fwk)[^ ]*\[[0-9]+\]: segfault' "$G/segfaults.txt" | since_filter > "$G/fw_daemon_segfaults.txt"
  n=$(count "$G/fw_daemon_segfaults.txt")
  [ "$n" -gt 0 ] && finding MED log_loss "$n crash(es) of fwd/fw_full/vpnd since $SINCE (a log daemon crash stops local traffic logging): $(head -2 "$G/fw_daemon_segfaults.txt" | cut -c1-150 | tr '\n' ';')"
  zcat -f $files 2>/dev/null | grep -a -E 'fwloghandle_send_log failed|[Ll]og buffer (is )?full|Log buffer for tsid|no running process, reporting pnote fwd' | since_filter > "$G/log_loss.txt"
  n=$(count "$G/log_loss.txt")
  [ "$n" -gt 0 ] && finding MED log_loss "$n log-loss message(s) since $SINCE (fwd not accepting logs / log buffer full), first $(head -1 "$G/log_loss.txt" | cut -c1-20), last $(tail -1 "$G/log_loss.txt" | cut -c1-20) (local): traffic logs for that time may be missing."
  zcat -f $files 2>/dev/null | grep -a -E 'User entry created|useradd' | since_filter > "$G/user_creation_since.txt"
  sed -n -E 's/.*User entry created for "([^"]+)".*/\1/p; s/.*useradd.*name=([^, ]+).*/\1/p' "$G/user_creation_since.txt" | sort -u > "$G/users_created_since.txt"
  : > "$G/users_created_graded.txt"
  while IFS= read -r u; do
    ent=$(awk -F: -v u="$u" '$1 == u' /etc/passwd 2>/dev/null | head -1)
    if [ -z "$ent" ]; then echo "MED $u (no longer in /etc/passwd)"
    elif [ "$(echo "$ent" | cut -d: -f3)" = 0 ]; then echo "HIGH $u (uid 0)"
    else
      case "$(echo "$ent" | cut -d: -f7)" in
        */nologin|*/false|"") echo "INFO $u (uid $(echo "$ent" | cut -d: -f3), no login shell: service account, e.g. created by a package/hotfix)" ;;
        *) echo "MED $u (uid $(echo "$ent" | cut -d: -f3), shell $(echo "$ent" | cut -d: -f7))" ;;
      esac
    fi
  done < "$G/users_created_since.txt" > "$G/users_created_graded.txt"
  grep -q '^HIGH' "$G/users_created_graded.txt" && finding HIGH accounts "uid-0 user(s) created since $SINCE: $(grep '^HIGH' "$G/users_created_graded.txt" | cut -c6- | tr '\n' ';')"
  grep -q '^MED' "$G/users_created_graded.txt" && finding MED accounts "Local user(s) created since $SINCE with a login shell or already removed (confirm with the administrators): $(grep '^MED' "$G/users_created_graded.txt" | cut -c5- | tr '\n' ';')"
  grep -q '^INFO' "$G/users_created_graded.txt" && finding INFO accounts "Service account(s) without a login shell created since $SINCE: $(grep '^INFO' "$G/users_created_graded.txt" | cut -c6- | tr '\n' ';')"
  [ -s "$G/user_creation_since.txt" ] && [ ! -s "$G/users_created_since.txt" ] && finding MED accounts "User-creation log line(s) since $SINCE (names not parsed): hunt/syslog/user_creation_since.txt"
  zcat -f $files 2>/dev/null | grep -a -E 'sshd\[[0-9]+\]: Accepted ' | since_filter |
    sed -n -E 's/.*Accepted ([a-z-]+) for ([^ ]+) from ([^ ]+) port.*/\2 \3 \1/p' | sort | uniq -c | sort -rn > "$G/ssh_logins_since.txt"
  awk '{ print $3 }' "$G/ssh_logins_since.txt" | awk -F. 'NF == 4 && !($1 == 10 || $1 == 127 || ($1 == 172 && $2 >= 16 && $2 <= 31) || ($1 == 192 && $2 == 168) || ($1 == 100 && $2 >= 64 && $2 <= 127))' | sort -u > "$G/ssh_logins_from_public_ips.txt"
  [ -s "$G/ssh_logins_from_public_ips.txt" ] && finding MED accounts "SSH logins from public addresses since $SINCE: $(tr '\n' ' ' < "$G/ssh_logins_from_public_ips.txt")(hunt/syslog/ssh_logins_since.txt)"
  [ -s "$G/ssh_logins_since.txt" ] && finding INFO accounts "SSH logins since $SINCE (user, source, method): $(head -8 "$G/ssh_logins_since.txt" | awk '{ print $2 "@" $3 "x" $1 }' | tr '\n' ' ')"
  zcat -f $files 2>/dev/null | grep -a -E 'sudo: .*COMMAND=(/tmp|/var/tmp|/dev/shm|/home)' > "$G/sudo_from_temp.txt"
  [ -s "$G/sudo_from_temp.txt" ] && finding HIGH accounts "sudo ran program(s) from temp/home folders: $(head -2 "$G/sudo_from_temp.txt" | cut -c1-180 | tr '\n' ';')"
  zcat -f $files 2>/dev/null | grep -a -E 'clish\[[0-9]+\]: User [^ ]+ logged in' | since_filter |
    sed -n -E 's/.*User ([^ ]+) logged in.*/\1/p' | sort | uniq -c | sort -rn > "$G/clish_logins_since.txt"
}

#----------------------------------------------------------------------------------------- 11 histories + memory
step_histories() {
  local H="$W/hunt/histories" f hist n
  mkdir -p "$H"
  log "[11/12] Shell histories and SSH known hosts"
  hist=$(ls -1 /root/.bash_history /root/.sh_history /root/.ash_history /root/.python_history /root/.clish_history \
               /home/*/.bash_history /home/*/.sh_history /home/*/.ash_history /home/*/.python_history /home/*/.clish_history 2>/dev/null)
  : > "$H/history_files.txt"; : > "$H/history_anomalies.txt"
  for f in $hist /root/.viminfo /home/*/.viminfo /root/.lesshst /home/*/.lesshst /root/.ssh/known_hosts /home/*/.ssh/known_hosts; do
    [ -e "$f" ] || continue
    ls -la --time-style=full-iso "$f" >> "$H/history_files.txt" 2>&1
    [ -L "$f" ] && echo "symlink: $f -> $(readlink "$f")" >> "$H/history_anomalies.txt"
    copy_file "$f" "shell history / editor history / SSH known_hosts"
  done
  for f in /root /home/*; do [ -d "$f" ] && [ ! -e "$f/.bash_history" ] && echo "no .bash_history in $f" >> "$H/history_anomalies.txt"; done
  if [ -n "$hist" ]; then
    grep -a -H -n -E -f "$W/meta/pat_history_strong.txt" $hist 2>/dev/null > "$H/history_campaign_terms.txt"
    grep -a -H -n -E '(^|[;&| ])(ssh|scp|sftp)[[:space:]][^|]*@|(curl|wget)[[:space:]]|base64[[:space:]]+-d|nohup[[:space:]]|chmod[[:space:]]+\+x|/dev/tcp/|nc[[:space:]]+-[a-z]*e|python[0-9.]*[[:space:]]+-c|perl[[:space:]]+-e|dynamic_socket' $hist 2>/dev/null > "$H/history_review.txt"
  fi
  n=$(count "$H/history_campaign_terms.txt")
  [ "$n" -gt 0 ] && finding HIGH history "$n shell-history line(s) with campaign tools/terms (gogo, destory_v6, .cfg_collect, CPconfigdaemon, zz2026, .p_sock, vpxuser@): $(head -3 "$H/history_campaign_terms.txt" | cut -c1-160 | tr '\n' ';')"
  n=$(count "$H/history_review.txt")
  [ "$n" -gt 0 ] && finding INFO history "$n shell-history line(s) with SSH/SCP to other hosts, downloads, decoding or DynamicCLI use: review hunt/histories/history_review.txt"
  grep -q symlink "$H/history_anomalies.txt" && finding MED history "Shell history redirected by a symlink (history suppression): $(grep symlink "$H/history_anomalies.txt" | tr '\n' ';')"
}
step_memscan() {
  local M="$W/hunt/memscan" pid comm range perms off dev inode path s e h n
  [ "$MEMSCAN" = 1 ] || { note "memory scan skipped (--no-memscan)"; return 0; }
  mkdir -p "$M"
  log "      Read-only memory scan of portal / VPN / Web UI processes for implant strings"
  grep -v -E '^(\$_POST|DREAM_ANNEXATION|destory_v6)' "$W/meta/ioc_str_all.txt" > "$M/markers.txt"
  : > "$M/hits.txt"; : > "$M/scanned.txt"
  awk -F'|' '$4 ~ /^(httpd|httpd2|vpnd|cvpnd|mpdaemon|usrchkd|ci_http_server|pdpd|pepd|fwd)$/ { print $1, $4 }' "$W/live/proc_table.txt" |
  while read -r pid comm; do
    [ -r "/proc/$pid/maps" ] || continue
    n=0
    while read -r range perms off dev inode path; do
      case "$perms" in r*) ;; *) continue ;; esac
      case "$path" in ""|"[heap]"|"[stack]"*|*"(deleted)"*|/tmp/*|/var/tmp/*|/dev/shm/*|/home/*) ;; *) continue ;; esac
      s=$((16#${range%-*})); e=$((16#${range#*-}))
      { [ "$s" -ge 0 ] && [ "$e" -gt "$s" ]; } 2>/dev/null || continue
      [ $((e - s)) -le 268435456 ] || continue
      h=$(timeout 120 dd if="/proc/$pid/mem" bs=1M iflag=skip_bytes,count_bytes skip="$s" count=$((e - s)) 2>/dev/null |
          grep -a -o -F -f "$M/markers.txt" | sort | uniq -c | tr -s ' ' | tr '\n' ';')
      [ -n "$h" ] && echo "pid=$pid comm=$comm region=$range path=${path:-anon} hits:$h" >> "$M/hits.txt"
      n=$((n + e - s))
    done < "/proc/$pid/maps"
    echo "pid=$pid comm=$comm bytes_scanned=$n" >> "$M/scanned.txt"
  done
  if [ -s "$M/hits.txt" ]; then
    finding HIGH memory "Campaign strings in the memory of $(cut -d' ' -f1 "$M/hits.txt" | sort -u | wc -l | tr -d ' ') portal/VPN/Web UI process(es) (implant hook, web-shell URL residue or exploit marker). Keep the system running: do not reboot before memory is preserved. $(head -3 "$M/hits.txt" | cut -c1-200 | tr '\n' ';')"
  else
    finding INFO memory "No campaign strings in the heap/anonymous memory of $(count "$M/scanned.txt") portal/VPN/Web UI process(es)."
  fi
}

#----------------------------------------------------------------------------------------- 12 logs
step_logs() {
  local G="$W/hunt/logs" LL="$W/meta/logs_filelist.txt" f sz total avail hi md s d
  mkdir -p "$G"
  if [ "$HUNT_ONLY" = 1 ]; then log "[12/12] Logs: indicator search"; else log "[12/12] Logs: indicator search and collection"; fi
  : > "$W/meta/logs_skipped.txt"
  {
    find /var/log -maxdepth 1 -type f 2>/dev/null
    for d in /var/log/audit /var/log/sa /var/log/CPda /var/log/CPInstLog; do [ -d "$d" ] && find "$d" -type f 2>/dev/null; done
    for d in "$CVPNLOGDIR" "$CPLOGDIR"; do [ -n "$d" ] && [ -d "$d" ] && find "$d" -maxdepth 3 -type f 2>/dev/null; done
    [ -n "$FWLOGDIR" ] && [ -d "$FWLOGDIR" ] && find "$FWLOGDIR" -maxdepth 1 -type f \( -name '*.elg*' -o -name '*.txt' -o -name '*.xml' -o -name '*.json' -o -name '*.csv' \) 2>/dev/null
    cat "$W/hunt/portals/portal_log_files.txt" 2>/dev/null
    for d in /opt/CPda/log /opt/CPInstLog /opt/AutoUpdater; do [ -d "$d" ] && find "$d" -maxdepth 4 -type f \( -name '*.log*' -o -name '*.elg*' -o -name '*.txt' \) 2>/dev/null; done
    find /var/log /opt /usr/local -maxdepth 5 -type f -iname '*cplp*' 2>/dev/null
    find /var/log -maxdepth 5 -type f -iname '*CPViewDB*' 2>/dev/null
    find /var/log/dump/usermode -maxdepth 1 -type f -newermt "$SINCE" 2>/dev/null
    [ -f /home/admin/last_dump.log ] && echo /home/admin/last_dump.log
  } | not_ours | sort -u | while IFS= read -r f; do
    { [ -f "$f" ] && [ ! -L "$f" ]; } || continue
    sz=$(stat -c %s "$f" 2>/dev/null) || continue
    if [ "$sz" -gt 2147483648 ]; then echo "$f $sz over 2 GB, not collected" >> "$W/meta/logs_skipped.txt"; continue; fi
    printf '%s\t%s\n' "$sz" "$f"
  done > "$W/meta/logs_sizes.tsv"
  total=$(awk -F'\t' '{ s += $1 } END { print s + 0 }' "$W/meta/logs_sizes.tsv")
  avail=$(( $(avail_kb "$OUTPARENT") * 1024 ))
  if [ "$HUNT_ONLY" = 0 ] && [ $((total / 2 + 1073741824)) -gt "$avail" ]; then
    awk -F'\t' '$2 ~ /\/dump\/usermode\// || $1 > 524288000 { print $2 " " $1 " dropped for disk space" }' "$W/meta/logs_sizes.tsv" >> "$W/meta/logs_skipped.txt"
    awk -F'\t' '!($2 ~ /\/dump\/usermode\// || $1 > 524288000)' "$W/meta/logs_sizes.tsv" > "$W/meta/logs_sizes.tsv.new" && mv "$W/meta/logs_sizes.tsv.new" "$W/meta/logs_sizes.tsv"
    finding INFO collection "Low disk space: core dumps and log files over 500 MB were not collected (meta/logs_skipped.txt)."
  fi
  cut -f2 "$W/meta/logs_sizes.tsv" > "$LL"
  grep -v -E '/(wtmp|btmp|lastlog)|/sa/sa[0-9]|/dump/usermode/|CPViewDB|\.(dat|db|bin|core)$' "$LL" > "$G/text_logs.txt"
  : > "$G/ioc_ip_hits.txt"; : > "$G/ioc_string_hits.txt"; : > "$G/skipped_tool_output.txt"
  while IFS= read -r f; do
    if looks_like_tool "$f"; then echo "$f" >> "$G/skipped_tool_output.txt"; continue; fi
    log_stream "$f" | grep -a -n -F -w -f "$W/meta/ioc_ip_all.txt" | head -2000 | awk -v f="$f" '{ print f ":" $0 }' >> "$G/ioc_ip_hits.txt"
    log_stream "$f" | grep -a -n -F -f "$W/meta/ioc_str_all.txt" | head -2000 | awk -v f="$f" '{ print f ":" $0 }' >> "$G/ioc_string_hits.txt"
  done < "$G/text_logs.txt"
  grep -a -F -w -f "$W/meta/ioc_ip_high.txt" "$G/ioc_ip_hits.txt" > "$G/ioc_ip_hits_exploitation_ips.txt"
  hi=$(count "$G/ioc_ip_hits_exploitation_ips.txt")
  md=$(( $(count "$G/ioc_ip_hits.txt") - hi ))
  # admin commands that only mention the IP (blocking with fw sam, searches) are not attacker activity
  grep -a -E 'cmd by [^ ]+: Processing|clish\[[0-9]+\]|fw sam|fw_sam|sam_requests|_history:' "$G/ioc_ip_hits_exploitation_ips.txt" > "$G/ioc_ip_hits_admin_commands.txt"
  grep -a -v -E 'cmd by [^ ]+: Processing|clish\[[0-9]+\]|fw sam|fw_sam|sam_requests|_history:' "$G/ioc_ip_hits_exploitation_ips.txt" > "$G/ioc_ip_hits_activity.txt"
  # only 404 (no such page, PHP never ran) counts as rejected: with session.upload_progress PHP writes the
  # session file before the page answers, so 200/302/400/403/500 can all follow a working exploit
  grep -a -E '" [0-9][0-9][0-9] ' "$G/ioc_ip_hits_activity.txt" | grep -a -v -E '" 404 ' > "$G/ioc_ip_hits_not_rejected.txt"
  n=$(count "$G/ioc_ip_hits_admin_commands.txt")
  [ "$n" -gt 0 ] && finding INFO ioc_ip "$n admin command line(s) mention the exploitation IPs (blocking / searching, not attacker activity): $(head -1 "$G/ioc_ip_hits_admin_commands.txt" | cut -c1-180)"
  n=$(count "$G/ioc_ip_hits_not_rejected.txt")
  [ "$n" -gt 0 ] && finding HIGH ioc_ip "$n web request(s) from the exploitation IPs 130.94.19.204 / 130.94.20.20 that reached a page (any HTTP status except 404: PHP ran). First: $(head -1 "$G/ioc_ip_hits_not_rejected.txt" | cut -c1-200)"
  n=$(( $(count "$G/ioc_ip_hits_activity.txt") - n ))
  [ "$n" -gt 0 ] && finding MED ioc_ip "EXPLOITATION ATTEMPT: $n log line(s) show the exploitation IPs 130.94.19.204 / 130.94.20.20 reached this system; every web request among them got 404 (page not found). First: $(grep -a -v -F -x -f "$G/ioc_ip_hits_not_rejected.txt" "$G/ioc_ip_hits_activity.txt" | head -1 | cut -c1-200)  Last: $(grep -a -v -F -x -f "$G/ioc_ip_hits_not_rejected.txt" "$G/ioc_ip_hits_activity.txt" | tail -1 | cut -c1-200)"
  [ "$md" -gt 0 ] && finding MED ioc_ip "$md log line(s) with other campaign IPs (scanners / extra indicators). See hunt/logs/ioc_ip_hits.txt"
  s=$(count "$G/ioc_string_hits.txt")
  [ "$s" -gt 0 ] && finding HIGH ioc_string "$s log line(s) contain campaign strings (implant, web-shell or exploit markers). First: $(head -1 "$G/ioc_string_hits.txt" | cut -c1-200)"
  [ "$hi" -eq 0 ] && [ "$md" -eq 0 ] && [ "$s" -eq 0 ] && finding INFO ioc_ip "No campaign IP or string in $(count "$G/text_logs.txt") text log files."
}
step_fwlogs() {
  local G="$W/hunt/logs" f b sz total=0 capb avail need doexp=1 hi md
  [ "$FWLOGS" = 1 ] && [ "$HUNT_ONLY" = 0 ] || return 0
  if [ -z "$FWLOGDIR" ] || [ ! -d "$FWLOGDIR" ]; then finding INFO fwlogs "No \$FWDIR/log folder: no local traffic logs."; return 0; fi
  log "      Traffic/audit logs since $SINCE (newest first, cap ${FWLOG_MAX_GB} GB) and their text export (can take a while)"
  capb=$((FWLOG_MAX_GB * 1073741824))
  find "$FWLOGDIR" -maxdepth 1 -type f \( -name '*.log' -o -name '*.adtlog' \) -newermt "$SINCE" -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2- > "$W/meta/fwlog_candidates.txt"
  : > "$W/meta/fwlog_selected.txt"; : > "$W/meta/fwlog_export_list.txt"
  while IFS= read -r f; do
    sz=$(du -cb "$f"* 2>/dev/null | tail -1 | cut -f1)
    if [ $((total + ${sz:-0})) -gt "$capb" ]; then echo "$f ${sz:-0} not collected (traffic-log cap ${FWLOG_MAX_GB} GB)" >> "$W/meta/logs_skipped.txt"; continue; fi
    total=$((total + ${sz:-0}))
    ls -1 "$f"* >> "$W/meta/fwlog_selected.txt" 2>/dev/null
    echo "$f" >> "$W/meta/fwlog_export_list.txt"
  done < "$W/meta/fwlog_candidates.txt"
  [ -s "$W/meta/fwlog_selected.txt" ] || { finding INFO fwlogs "No local traffic/audit log changed since $SINCE (the gateway logs to a log server: export those logs there)."; return 0; }
  sort -u "$W/meta/fwlog_selected.txt" >> "$W/meta/logs_filelist.txt"
  avail=$(( $(avail_kb "$OUTPARENT") * 1024 )); need=$(( total / 2 + total * 6 / 10 + 1073741824 ))
  if [ "$need" -gt "$avail" ]; then doexp=0; finding INFO fwlogs "Not enough free space to export the traffic logs to text (need about $((need / 1048576)) MB); raw logs collected only."; fi
  if [ "$doexp" = 1 ] && have fw; then
    mkdir -p "$W/fwlog_export"; : > "$G/fwlog_ioc_ip_hits.txt"
    while IFS= read -r f; do
      b=$(basename "$f"); note "export $b"
      timeout 7200 nice -n 19 fw log -n -l -p -z "$f" </dev/null 2>>"$RUNLOG" | gzip -1 > "$W/fwlog_export/$b.txt.gz"
      zcat "$W/fwlog_export/$b.txt.gz" 2>/dev/null | grep -a -F -w -f "$W/meta/ioc_ip_all.txt" | head -20000 | awk -v f="$b" '{ print f ": " $0 }' >> "$G/fwlog_ioc_ip_hits.txt"
    done < "$W/meta/fwlog_export_list.txt"
    hi=$(grep -a -F -w -f "$W/meta/ioc_ip_high.txt" "$G/fwlog_ioc_ip_hits.txt" | wc -l | tr -d ' ')
    md=$(( $(count "$G/fwlog_ioc_ip_hits.txt") - hi ))
    [ "$hi" -gt 0 ] && finding HIGH ioc_ip "$hi traffic-log line(s) with the exploitation IPs 130.94.19.204 / 130.94.20.20 (connections reached this gateway; check accepts on the portal/VPN port and their times). First: $(grep -a -F -w -f "$W/meta/ioc_ip_high.txt" "$G/fwlog_ioc_ip_hits.txt" | head -1 | cut -c1-220)"
    [ "$md" -gt 0 ] && finding MED ioc_ip "$md traffic-log line(s) with other campaign IPs (scanners / extra indicators). See hunt/logs/fwlog_ioc_ip_hits.txt"
    [ "$hi" -eq 0 ] && [ "$md" -eq 0 ] && finding INFO ioc_ip "No campaign IP in $(count "$W/meta/fwlog_export_list.txt") local traffic/audit log file(s) since $SINCE."
  fi
}

#----------------------------------------------------------------------------------------- report + archives
write_report() {
  local H M I verdict
  H=$(grep -c '^HIGH' "$FT"); M=$(grep -c '^MED' "$FT"); I=$(grep -c '^INFO' "$FT")
  if [ "${H:-0}" -gt 0 ]; then
    verdict="COMPROMISE INDICATORS FOUND ($H HIGH). Treat this system as compromised. Do not reboot, reimage or clean it up before the archives are reviewed: memory and /tmp evidence are lost on reboot."
  elif [ "${M:-0}" -gt 0 ]; then
    verdict="No high-confidence indicator of the PHP2Shell intrusion. $M item(s) need review (MED)."
    grep -q 'EXPLOITATION ATTEMPT' "$FT" && verdict="EXPLOITATION ATTEMPT SEEN, no high-confidence indicator of success. The campaign IPs reached this system; send the archives for review and keep the system as it is. $M item(s) need review (MED)."
  else
    verdict="No indicator of the PHP2Shell intrusion found."
  fi
  {
    echo "TSV Group DFIR - PHP2Shell compromise check v$VERSION"
    echo "Host: $HOSTRAW   Run (UTC): $(date -u -d "@$RUN_EPOCH" +%FT%TZ) to $(date -u +%FT%TZ)   Period of interest from: $SINCE"
    echo "System: $(head -1 /etc/cp-release 2>/dev/null)   Jumbo take: ${TAKE:-?}   Uptime: $(cut -d' ' -f1 /proc/uptime | awk '{ printf "%.1f days", $1 / 86400 }')"
    echo
    echo "VERDICT: $verdict"
    echo
    echo "Grades: HIGH = matches the PHP2Shell intrusion pattern; MED = needs review; INFO = context."
    echo "A clean result is not proof that the system was not compromised (logs rotate, attackers clean up)."
    echo "Times: file-system lists in fs/ are UTC; log lines and process start times keep the system's local clock."
    for g in HIGH MED INFO; do
      echo; echo "== $g"
      awk -F'\t' -v g="$g" '$1 == g { printf "[%s] %s\n", $2, $3 }' "$FT"
    done
  } > "$W/FINDINGS.txt"
  cat > "$W/README.txt" <<EOF
Produced by tsv_cp_php2shell_check.sh v$VERSION (TSV Group DFIR) on $HOSTRAW.

FINDINGS.txt        verdict and graded results - start here
hunt/findings.tsv   the same results, tab-separated
hunt/<check>/       details per check: portals, dynamiccli, webshells, persistence, processes, network,
                    syslog, histories, memscan, logs
context/            version, hotfixes (cpinfo -y all), blades, cluster, Gaia configuration (secrets redacted),
                    pm services, httpd.conf / php.ini of the portals, copies of startup/account/PAM/cron files
live/               processes (ps, /proc table), connections, unix sockets, lsof, logins (wtmp/btmp/lastlog),
                    remote-access VPN tables, listings of temp folders and /etc/ppk.boot
fs/                 bodyfile.txt.gz (MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime, epoch seconds),
                    files changed since $SINCE (UTC), SHA-256 of files in temp/home folders and of recent web scripts
copies/             copies of suspicious files; INDEX.tsv lists path, size, SHA-256, times and reason.
                    MAY CONTAIN LIVE MALWARE - handle with care.
meta/               run log, indicator lists, list of the log files in the LOGS archive and their SHA-256 at collection

The LOGS archive keeps the original paths (var/log/..., opt/...) plus fwlog_export/ (text exports of the traffic
and audit logs made with: fw log -n -l -p -z). Live logs keep changing while they are read: their hash in the
archive can differ from meta/logs_source_sha256.txt.
EOF
}
package() {
  local base="$OUTPARENT/$NAME" tw="" kdf a ok=1
  log "Packing archives"
  tar --help 2>/dev/null | grep -q -- '--warning' && tw="--warning=no-file-changed"
  if [ "$HUNT_ONLY" = 0 ] && [ -s "$W/meta/logs_filelist.txt" ]; then
    sort -u "$W/meta/logs_filelist.txt" -o "$W/meta/logs_filelist.txt"
    xargs -d '\n' -r sha256sum < "$W/meta/logs_filelist.txt" > "$W/meta/logs_source_sha256.txt" 2>/dev/null
  fi
  ( cd "$W" && find . -type f ! -name MANIFEST.sha256 ! -path './fwlog_export/*' -print0 | xargs -0 -r sha256sum ) > "$W/MANIFEST.sha256" 2>/dev/null
  cp -p "$W/FINDINGS.txt" "${base}_FINDINGS.txt" 2>/dev/null
  tar -czf "${base}_HUNT.tgz" -C "$OUTPARENT" --exclude="$NAME/fwlog_export" "$NAME" 2>>"$RUNLOG"
  tar -tzf "${base}_HUNT.tgz" >/dev/null 2>&1 || { ok=0; echo "WARNING: ${base}_HUNT.tgz failed verification"; }
  sha256sum "${base}_HUNT.tgz" > "${base}_HUNT.tgz.sha256"
  if [ "$HUNT_ONLY" = 0 ]; then
    if [ -d "$W/fwlog_export" ]; then
      ionice -c2 -n7 nice -n 19 tar -czSf "${base}_LOGS.tgz" --ignore-failed-read $tw -T "$W/meta/logs_filelist.txt" -C "$W" fwlog_export 2>>"$RUNLOG"
    else
      ionice -c2 -n7 nice -n 19 tar -czSf "${base}_LOGS.tgz" --ignore-failed-read $tw -T "$W/meta/logs_filelist.txt" 2>>"$RUNLOG"
    fi
    tar -tzf "${base}_LOGS.tgz" >/dev/null 2>&1 || { ok=0; echo "WARNING: ${base}_LOGS.tgz failed verification"; }
    sha256sum "${base}_LOGS.tgz" > "${base}_LOGS.tgz.sha256"
  fi
  if [ "$ENCRYPT" = 1 ]; then
    if openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -pass pass:test -in /dev/null -out /dev/null 2>/dev/null; then kdf="-pbkdf2 -iter 200000"; else kdf="-md sha256"; fi
    for a in "${base}_HUNT.tgz" "${base}_LOGS.tgz"; do
      [ -f "$a" ] || continue
      if openssl enc -aes-256-cbc -salt $kdf -in "$a" -out "$a.enc" -pass env:TSV_PASS 2>>"$RUNLOG"; then
        sha256sum "$a.enc" > "$a.enc.sha256"; rm -f -- "$a" "$a.sha256"
      else
        echo "WARNING: encryption of $a failed; the archive is left unencrypted"
      fi
    done
    echo "Decrypt with: openssl enc -d -aes-256-cbc $kdf -in <file>.tgz.enc -out <file>.tgz" > "${base}_DECRYPT_HOWTO.txt"
  fi
  if [ "$ok" = 1 ] && [ "$KEEP" = 0 ]; then
    case "$W" in "$OUTPARENT"/tsv_php2shell_*) rm -rf -- "$W" ;; esac
  fi
}

#----------------------------------------------------------------------------------------- main
main() {
  init "$@"
  log "$SELF_TAG v$VERSION start on $HOSTRAW, period from $SINCE, output $W"
  write_iocs
  step_context
  step_live
  step_fs
  step_portals
  step_dynamiccli
  step_webshells
  step_persistence
  step_processes
  step_network
  step_syslogs
  step_histories
  step_memscan
  step_logs
  step_fwlogs
  write_report
  echo
  sed -n '1,200p' "$W/FINDINGS.txt"
  package
  echo
  echo "=== Output in $OUTPARENT:"
  ls -la "$OUTPARENT" | grep -F "$NAME"
  echo
  echo "Send the _HUNT and _LOGS archives with their .sha256 files to TSV over the agreed secure channel."
  echo "${NAME}_FINDINGS.txt is a plain-text copy of the results."
}

# Runs only as a saved file:  bash /var/log/tsv_cp_php2shell_check.sh -y
# If this text is pasted into a terminal or sourced, nothing runs: it only prints how to run it.
if [ -n "${BASH_VERSION:-}" ] && [ -f "$0" ] && [ "${0#-}" = "$0" ] && [ "${0##*/}" != bash ] && [ "${0##*/}" != sh ] \
   && [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
  main "$@"
else
  echo "TSV PHP2Shell check: do not paste or source this script. Save it as a file on the gateway, then run in Expert mode:"
  echo "  bash /var/log/tsv_cp_php2shell_check.sh -y"
fi
