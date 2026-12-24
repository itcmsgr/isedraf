# =============================================================================
# ISEDRAF — Linux Host Assurance, State Delta & Evidence Engine
# =============================================================================
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Purpose: Turn the item register into a Bash collection script and a manual guide.
# Implements: D-136, D-137, OUT-013
#
# Both come from definitions.ITEMS and share one set of shell functions, so a person who pastes
# the guide's commands and the script produce the same bundle. The script uses Bash and coreutils
# only. It writes in one place: a directory it creates exclusively in the home directory of the
# account that runs it, and one file there. It keeps no temporary file; content that has to be
# reduced is held in memory and only the reduced form is written.
#
# The text is built here from constants. No value of the generating host enters it, so two
# generations by one version are byte-identical and an import can tell whether the script that ran
# is the one this version writes.
#
# meta:type="engine"
# meta:owner="Antonios Voulvoulis / ITCMS"
# meta:stability="EXPERIMENTAL"
# meta:privilege="unprivileged"
# meta:mutates="none"
# meta:binaries="none"
# =============================================================================
"""Generate the offline collection script and the manual guide."""
import hashlib
import re

from .. import ENGINE_VERSION, canonical, hostio
from ..accounts import model as accounts_model
from . import definitions, reduction

FORMAT = "ISEDRAF-EVIDENCE-BUNDLE"
MAGIC = FORMAT + " 1"
SCRIPTED, MANUAL = "OFFLINE_SCRIPTED", "OFFLINE_MANUAL"
METHODS = (SCRIPTED, MANUAL)
WIDTH = 79

_FUNCTIONS = r'''set +H
set -u -C
umask 077
shopt -s nullglob dotglob
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C LANG=C TZ=UTC0 IFS=$' \t\n'
export PATH LC_ALL LANG TZ

METHOD=@METHOD@
COLLECTOR_VERSION=@ENGINE_VERSION@
REGISTER_VERSION=@REGISTER_VERSION@
REGISTER_DIGEST=@REGISTER_DIGEST@
TIME_LIMIT=@TIMEOUT@
TOTAL_LIMIT=@TOTAL_LIMIT@
ITEM_IDS='@ITEM_IDS@'
# Both are empty in every script ISEDRAF hands out; only its own tests set them.
ROOT=@ROOT@
TOOLS=@TOOLS@

declare -A DONE TRUST COUNT
MANIFEST= MEMBERS=0 TOTAL=0 HOST_ID=null OWN= PROBLEMS=() PARTLY=0 SCRIPT_DIGEST=null

stop() {
  printf 'isedraf offline collection: %s\n' "$*" >&2
  exit 64
}
now() { printf '%(%Y-%m-%dT%H:%M:%SZ)T' -1; }
hex() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }

# --- what may leave this host ------------------------------------------------
# Each reads the content on its input and writes the reduced content. The line
# count never changes, so a finding still names the right line.
each_line() {
  local f=$1 L
  while IFS= read -r L; do "$f"; printf '%s\n' "$L"; done
  if [[ -n $L ]]; then LAST=1; "$f"; printf '%s' "$L"; fi
  return 0
}
# A line that is only a comment is emptied. A comment after a setting on the
# same line stays, and so does a sudoers line that starts with # and a number:
# sudo reads that as a user. The value of an option that carries a credential
# is replaced by a fixed marker; the option stays.
MARKER=@MARKER@
NAME='@CREDENTIAL_NAME@'
reduce_text() { # COMMENT-CHARACTERS JOINS-LINES STYLE
  local s='[:space:]' login
  MARKS=$1 JOINS=$2 STYLE=$3 OPEN= CARRY= DEFAULTS= COMMAND= BRACKET=
  QUOTES= IN_QUOTES="^(\\\\.|[^$s\"\\])*"
  login="//[^/$s:@]*:"
  WORD="^[^$s]*"
  SECRET="$NAME([[:blank:]]*\\\\?=[[:blank:]]*|[[:blank:]]+)|$login"
  case $STYLE in
    sudoers)
      WORD="^(\\\\.|[^$s,:\\])*"
      SECRET="$NAME(\\\\?=|[[:blank:]]+)|$login" ;;
    options)
      WORD="^(\\\\.|,,|[^$s,\\])*"
      SECRET="$NAME=|$login|@USER_NAME@=[^$s,:%]{0,200}[:%]" ;;
  esac
  QUOTED="^(\"(\\\\.|[^\"\\])*\"|'[^']*')${WORD#^}"
  LOGIN="^[^/$s]*@"
  each_line reduce_line
}
reduce_comments() { reduce_text '#' 0 plain; }
reduce_ini() { reduce_text '#;' 0 plain; }
reduce_chrony() { reduce_text '#!;%' 0 plain; }
reduce_pam() { reduce_text '#' 1 pam; }
reduce_sudoers() { reduce_text '#' 1 sudoers; }
reduce_fstab() { reduce_text '#' 0 options; }
reduce_mount_table() { reduce_text '' 0 options; }
reduce_line() {
  local s=${L#"${L%%[![:space:]]*}"} end= comment=
  local kept='^#(include(dir)?[[:blank:]]|[0-9])'
  if [[ $JOINS == 1 && $L == *\\ ]]; then end='\'; fi
  if [[ -z $OPEN ]]; then
    CARRY= COMMAND= DEFAULTS= QUOTES=
    if [[ $s == Defaults* ]]; then DEFAULTS=1; fi
    if [[ -n $s && $MARKS == *"${s:0:1}"* ]]; then comment=1; fi
    if [[ $STYLE == sudoers && $s =~ $kept ]]; then comment=; fi
  elif [[ $OPEN == comment ]]; then comment=1
  fi
  OPEN=
  if [[ -n $end ]]; then OPEN=setting; fi
  if [[ -n $comment ]]; then
    if [[ -n $end ]]; then OPEN=comment; fi
    L="#${end:+ $end}"
    return 0
  fi
  withhold
}
# Follow the bracket of a PAM argument, and the quotes and the command part of
# a sudoers line.
seen() {
  local a=${1##*[} b=${1##*]} q=${1//[!\"]/}
  if (( ${#q} % 2 )); then
    if [[ -n $QUOTES ]]; then QUOTES=; else QUOTES=1; fi
  fi
  if (( ${#a} < ${#b} )); then BRACKET=1
  elif (( ${#a} > ${#b} )); then BRACKET=; fi
  if [[ $1 == *:* ]]; then COMMAND=; fi
  if [[ ${1##*:} == */* ]]; then COMMAND=1; fi
}
withhold() {
  local rest=${L%"$end"} out= m p v
  BRACKET=
  if [[ -n $CARRY ]]; then carried; fi
  while [[ $rest =~ $SECRET ]]; do
    m=${BASH_REMATCH[0]}
    p=${rest%%"$m"*}
    rest=${rest#"$p$m"}
    out+=$p$m
    seen "$p"
    if [[ $m == //* ]]; then
      if [[ $rest =~ $LOGIN && ${BASH_REMATCH[0]} != @ ]]; then
        v=${BASH_REMATCH[0]%@}
        out+=$MARKER rest=${rest#"$v"}
      fi
    elif [[ $m != *=* ]]; then
      if [[ $m == --* && -z $rest && -n $end ]]; then CARRY=next
      elif [[ $m == --* && $rest != -* ]]; then replace_value; fi
    elif [[ $STYLE == sudoers && $m != *'\=' && -z $DEFAULTS$COMMAND ]]; then :
    elif [[ ${m,,} == *credential* && $rest == [/~]* ]]; then :
    else replace_value
    fi
    seen "$m"
  done
  seen "$rest"
  L=$out$rest$end
}
# WHOLE is the unquoted value at the start of $rest.
word() {
  local w=$WORD
  if [[ $STYLE == sudoers && -n $DEFAULTS && -n $QUOTES ]]; then w=$IN_QUOTES; fi
  [[ $rest =~ $w ]]
  WHOLE=${BASH_REMATCH[0]}
}
# The value at the start of $rest becomes the marker at the end of $out.
replace_value() {
  local v q= c= inside='^(\\.|[^]\])*'
  if [[ $STYLE == pam && -n $BRACKET ]]; then
    [[ $rest =~ $inside ]]
    v=${BASH_REMATCH[0]}
    if [[ $v == "$rest" && -n $end ]]; then CARRY=']'; fi
  elif [[ -z $QUOTES && $rest =~ $QUOTED ]]; then
    v=${BASH_REMATCH[0]} q=${rest:0:1} c=${rest:0:1}
  elif [[ -z $QUOTES && $rest == '"'* && -n $end ]]; then
    v=$rest q='"' CARRY='"'
  else
    word
    v=$WHOLE
    if [[ $v == "$rest" && -n $end && $STYLE == sudoers ]]; then CARRY=word; fi
  fi
  rest=${rest#"$v"}
  if [[ -n $v ]]; then out+=$q$MARKER$c; fi
}
# The rest of a value that the line before began.
carried() {
  local c=$CARRY p close='^(\\.|[^"\])*"'
  if [[ $c == ']' ]]; then close='^(\\.|[^]\])*]'; fi
  CARRY=
  if [[ $c == [']"'] ]]; then
    out=$MARKER
    if [[ $rest =~ $close ]]; then
      out+=$c rest=${rest#"${BASH_REMATCH[0]}"}
    else
      rest=
      if [[ -n $end ]]; then CARRY=$c; fi
    fi
    return 0
  fi
  p=${rest%%[![:space:]]*}
  out=$p rest=${rest#"$p"}
  if [[ -z $rest ]]; then
    if [[ -n $end ]]; then CARRY=$c; fi
  elif [[ $c == word ]]; then
    word
    p=$WHOLE
    if [[ $p == "$rest" && -n $end ]]; then CARRY=word; fi
    rest=${rest#"$p"}
    if [[ -n $p ]]; then out+=$MARKER; fi
  elif [[ $rest != -* ]]; then replace_value
  fi
}

# A password field becomes one of: empty, *, x, $method$ - after ! when locked.
field_state() {
  local b=$P m= r='^\$([0-9a-zA-Z-]+)\$'
  if [[ $b == '!'* ]]; then m='!'; b=${b#"${b%%[!\!]*}"}; fi
  if [[ -z $b ]]; then P=$m
  elif [[ $b == '*' ]]; then P=$m'*'
  elif [[ $b =~ $r ]]; then
    case ${BASH_REMATCH[1]} in
      @SCHEMES@) P=$m'$'${BASH_REMATCH[1]}'$' ;;
      *) P=$m'$other$' ;;
    esac
  else P=$m'x'
  fi
}
drop_secret() {
  local s c name rest tail part bad=MALFORMED digits='*[!0-9:+ -]*'
  s=${L#"${L%%[! $'\t\v\f\r']*}"}
  if [[ -z $s ]]; then L=; return 0; fi
  if [[ $s == '#'* && ! ( $WHICH == group && $s == *:* ) ]]; then L='#'; return 0; fi
  if [[ $s != "$L" && $LAST == 1 ]]; then L=$bad; return 0; fi
  c=${s//[!:]/}
  c=${#c}
  name=${s%%:*}
  if [[ $s == [+-]* ]]; then
    bad='+%'
    if [[ $c == 0 && $s != *'$'?* && $s != *[[:space:]]* ]]; then L=$s; return 0; fi
  fi
  if [[ $c != "$COLONS" || $name == *'$'?* ]]; then L=$bad; return 0; fi
  rest=${s#*:}
  P=${rest%%:*}
  tail=${rest#*:}
  case $WHICH in
    passwd) part=${tail#*:}; part=${tail%%:*}:${part%%:*} ;;
    group) part=${tail%%:*} ;;
    *) part=$tail ;;
  esac
  if [[ $part == $digits ]]; then L=$bad; return 0; fi
  field_state
  L=$name:$P:$tail
}
reduce_passwd() { WHICH=passwd COLONS=6 LAST= ; each_line drop_secret; }
reduce_group() { WHICH=group COLONS=3 LAST= ; each_line drop_secret; }
reduce_shadow() { WHICH=shadow COLONS=8 LAST= ; each_line drop_secret; }

keep_release() {
  case $L in
    ID=* | VERSION_ID=* | PRETTY_NAME=* | ID_LIKE=*) ;;
    *) L='#' ;;
  esac
}
reduce_os_release() { each_line keep_release; }
keep_own() {
  local s=${L%%#*} w
  L='#'
  for w in $s; do
    if [[ $w == "$OWN" || $w == "$OWN".* ]]; then L=$s; fi
  done
}
reduce_own_host() { [[ -n $OWN ]] || return 3; set -f; each_line keep_own; }
keep_server() {
  set -- ${L%%#*}
  L='#'
  if [[ ${1-} == nameserver && $# -ge 2 && $2 != *[!0-9A-Za-z.:%_-]* ]]; then
    L="nameserver $2"
  fi
}
reduce_nameservers() { set -f; each_line keep_server; }
keep_cpu() {
  case $L in
    '' | vendor_id* | 'model name'* | 'physical id'* | 'cpu cores'*) ;;
    flags*)
      if [[ " ${L#*:} " == *' hypervisor '* ]]; then L='flags : hypervisor'
      else L='flags :'; fi ;;
    *) L=- ;;
  esac
}
reduce_cpuinfo() { each_line keep_cpu; }
empty_address() {
  local k rest
  for k in '"address":"' '"broadcast":"' '"permaddr":"'; do
    if [[ $L == *"$k"* ]]; then
      rest=${L#*"$k"}
      L=${L%%"$k"*}$k${rest#"${rest%%\"*}"}
    fi
  done
}
reduce_link_layer() {
  tr '\n' ' ' | tr ',' '\n' | each_line empty_address | tr '\n' ','
}
reduce_host_id() {
  local m h
  m=$(cat; printf x)
  m=${m%x}
  m=${m%$'\n'}
  [[ ${#m} == 32 && $m != *[!0-9a-fA-F]* ]] || return 3
  m=${m,,}
  [[ $m != 00000000000000000000000000000000 ]] || return 3
  h=$({ printf '@HOST_ID_FRAME@'; printf '%s' "$m"; } | sha256sum)
  printf 'sha256:%s' "${h%% *}"
}

# --- reading -----------------------------------------------------------------
classify() {
  case $1 in
    *': No such file or directory') STATE=absent ;;
    *': Permission denied' | *': Operation not permitted') STATE=denied ;;
    *) STATE=failed REASON=IO_ERROR ;;
  esac
}
# STATE, TYPE and LSTAT of the object at a path; a link is not followed.
look() {
  local s mode
  STATE=present REASON= TYPE= LSTAT=null
  if ! s=$(stat -c '%f %u %g %s' -- "$1" 2>&1); then classify "$s"; return 0; fi
  set -- $s
  mode=$((16#$1))
  case $((mode & 61440)) in
    32768) TYPE=REGULAR ;;
    16384) TYPE=DIRECTORY ;;
    40960) TYPE=SYMLINK ;;
    *) TYPE=OTHER ;;
  esac
  LSTAT="{\"mode\":$mode,\"uid\":$2,\"gid\":$3,\"size\":$4}"
}
# As root, nothing is opened inside a directory another account could change.
trusted() {
  local d=${1%/*} at s r=0
  [[ $EUID == 0 ]] || return 0
  d=${d:-/}
  if [[ -n ${TRUST[$d]-} ]]; then return "${TRUST[$d]}"; fi
  at=$d
  while :; do
    s=$(stat -L -c '%u %a' -- "$at" 2>/dev/null) || { r=1; break; }
    if [[ ${s%% *} != 0 ]] || (( 8#${s##* } & 8#22 )); then r=1; break; fi
    [[ $at == / || $at == "$ROOT" ]] && break
    at=${at%/*}
    at=${at:-/}
  done
  TRUST[$d]=$r
  return "$r"
}
size_of() {
  SIZE=$(( ${#1} / 4 * 3 ))
  if [[ $1 == *== ]]; then SIZE=$((SIZE - 2))
  elif [[ $1 == *= ]]; then SIZE=$((SIZE - 1)); fi
}
# RAW (base64) becomes the reduced content, within every bound.
keep() {
  local limit=$1 reduction=$2 z
  size_of "$RAW"
  if (( SIZE > limit )); then STATE=truncated REASON=ITEM_LIMIT RAW=; return 0; fi
  if [[ $reduction != none ]]; then
    z=$(printf '%s' "$RAW" | base64 -d | tr -dc '\000' | wc -c)
    if [[ $z != 0 ]]; then STATE=failed REASON=NUL_BYTES RAW=; return 0; fi
    if ! RAW=$(printf '%s' "$RAW" | base64 -d | "reduce_$reduction" | base64 -w 0
               exit "${PIPESTATUS[2]}"); then
      STATE=failed REASON=SYNTAX_REJECTED RAW=
      return 0
    fi
    size_of "$RAW"
  fi
  if (( TOTAL + SIZE > TOTAL_LIMIT )); then
    STATE=truncated REASON=TOTAL_LIMIT RAW=
    return 0
  fi
  TOTAL=$((TOTAL + SIZE))
  STATE=collected
}
# The content of the object look() found: PATH LIMIT REDUCTION FOLLOW
take() {
  local p=$1 t f ok= err
  RAW=
  if [[ $TYPE == SYMLINK ]]; then
    STATE=not_followed REASON=SYMLINK
    if [[ $4 == dev/null && $(readlink -- "$p" 2>/dev/null) == /dev/null ]]; then
      REASON=MASKED
      return 0
    fi
    t=$(readlink -f -- "$p" 2>/dev/null) || return 0
    for f in $4; do
      if [[ $f == any && $t == "$ROOT"/* ]]; then ok=1; fi
      if [[ $f != any && $t == "$ROOT/$f"* ]]; then ok=1; fi
    done
    [[ -n $ok && -f $t ]] || return 0
    p=$t REASON=
  elif [[ $TYPE != REGULAR ]]; then
    STATE=failed REASON=NOT_REGULAR
    return 0
  fi
  if ! trusted "$p"; then STATE=failed REASON=DIRECTORY_NOT_TRUSTED; return 0; fi
  RAW=$(timeout -k 2 "$TIME_LIMIT" dd if="$p" bs=65536 count="$(($2 + 1))" \
          iflag=nofollow,nonblock,fullblock,count_bytes status=none 2>/dev/null |
          base64 -w 0
        exit "${PIPESTATUS[0]}")
  EXIT=$?
  case $EXIT in
    0) keep "$2" "$3" ;;
    124 | 137) STATE=timed_out RAW= ;;
    *) RAW=
      err=$(timeout -k 2 "$TIME_LIMIT" dd if="$p" bs=1 count=1 \
              iflag=nofollow,nonblock status=none 2>&1 >/dev/null)
      classify "$err" ;;
  esac
  return 0
}

# --- writing the bundle ------------------------------------------------------
put() {
  local d
  size_of "$2"
  d=$(printf '%s' "$2" | base64 -d | sha256sum) || stop 'a digest could not be made'
  printf 'MEMBER %s %s %s\n' "$1" "$SIZE" "${#2}" >&3 || stop 'the bundle is not writable'
  if [[ -n $2 ]]; then
    printf '%s\n' "$2" | fold -w 76 >&3 || stop 'the bundle is not writable'
  fi
  MANIFEST+="${MANIFEST:+,}{\"path\":\"$1\",\"sha256\":\"${d%% *}\",\"bytes\":$SIZE}"
  MEMBERS=$((MEMBERS + 1))
}
put_text() { put "$1" "$(printf '%s' "$2" | base64 -w 0)"; }
text_or_null() { if [[ -n $1 ]]; then printf '"%s"' "$1"; else printf null; fi; }
begin() {
  if [[ -n ${DONE[$1]-} ]]; then printf '  %s was already collected\n' "$1"; return 1; fi
  DONE[$1]=1
  STARTED=$(now) SINCE=$SECONDS
  STATE= REASON= EXIT=null LSTAT=null ENTRIES=null PROGRAM= RAW= DATA= BYTES=0
}
finish() {
  local id=$1 r
  if [[ -n $DATA ]]; then put "$DATA" "$RAW"; BYTES=$SIZE; fi
  r="{\"schema_version\":1,\"run_id\":\"$RUN_ID\",\"host_id\":$HOST_ID"
  r+=",\"item_id\":\"$id\",\"outcome\":\"$STATE\",\"reason\":$(text_or_null "$REASON")"
  r+=",\"exit_code\":$EXIT,\"started\":\"$STARTED\",\"seconds\":$((SECONDS - SINCE))"
  r+=",\"program\":$(text_or_null "$PROGRAM"),\"bytes\":$BYTES"
  r+=",\"data\":$(text_or_null "$DATA"),\"lstat\":$LSTAT,\"entries\":$ENTRIES}"
  put_text "items/$id.json" "$r"
  COUNT[$STATE]=$((${COUNT[$STATE]-0} + 1))
  printf '  %-20s %s%s\n' "$id" "$STATE" "${REASON:+ ($REASON)}"
  case $STATE$REASON in
    collected | absent* | not_followedMASKED) ;;
    *) PROBLEMS+=("$id $STATE") ;;
  esac
}
collect_file() { # ID PATH LIMIT REDUCTION FOLLOW
  local h
  begin "$1" || return 0
  look "$ROOT/$2"
  if [[ $STATE == present ]]; then take "$ROOT/$2" "$3" "$4" "$5"; fi
  if [[ $STATE == collected ]]; then
    DATA=items/$1.out
    if [[ $4 == host_id ]]; then
      HOST_ID="\"$(printf '%s' "$RAW" | base64 -d)\""
    elif [[ $2 == @HOSTNAME_PATH@ ]]; then
      h=$(printf '%s' "$RAW" | base64 -d | tr -d '\000')
      if [[ -n $h && $h != *[!0-9A-Za-z._-]* ]]; then OWN=$h; fi
    fi
  fi
  finish "$1"
}
wanted() { # NAME INCLUDE EXCLUDE
  local p r=1
  set -f
  for p in $2; do if [[ $1 == $p ]]; then r=0; fi; done
  for p in $3; do if [[ $1 == $p ]]; then r=1; fi; done
  set +f
  return "$r"
}
collect_directory() { # ID PATH LIMIT REDUCTION FOLLOW INCLUDE EXCLUDE ENTRIES
  local d=$ROOT/$2 own names e n=0 name list= data bytes lost=0 k
  begin "$1" || return 0
  look "$d"
  own=$LSTAT
  if [[ $STATE == present ]]; then
    names=("$d"/*)
    if [[ $TYPE == SYMLINK ]]; then STATE=not_followed REASON=SYMLINK
    elif [[ $TYPE != DIRECTORY ]]; then STATE=failed REASON=NOT_A_DIRECTORY
    elif [[ ! -r $d || ! -x $d ]]; then STATE=denied
    elif ! trusted "$d/x"; then STATE=failed REASON=DIRECTORY_NOT_TRUSTED
    elif (( ${#names[@]} > $8 )); then STATE=truncated REASON=ENTRY_LIMIT
    else
      for e in "${names[@]}"; do
        n=$((n + 1)) name=${e##*/} data= bytes=0 RAW=
        look "$e"
        if [[ $STATE == absent ]]; then STATE=failed REASON=DISAPPEARED; fi
        if [[ $STATE == present ]]; then
          if [[ $TYPE != DIRECTORY ]] && wanted "$name" "$6" "$7"; then
            take "$e" "$3" "$4" "$5"
          else STATE=listed
          fi
        fi
        if [[ $STATE == collected ]]; then
          printf -v k '%04d' "$n"
          data=items/$1.$k.out
          put "$data" "$RAW"
          bytes=$SIZE
        elif [[ $STATE != listed && $REASON != MASKED ]]; then lost=$((lost + 1))
        fi
        list+="${list:+,}{\"name\":\"$(hex "$name")\",\"outcome\":\"$STATE\""
        list+=",\"reason\":$(text_or_null "$REASON"),\"bytes\":$bytes"
        list+=",\"data\":$(text_or_null "$data"),\"lstat\":$LSTAT}"
      done
      STATE=collected REASON= RAW= EXIT=null ENTRIES="[$list]"
      if (( lost > 0 )); then
        PROBLEMS+=("$1 $lost of its files not collected") PARTLY=$((PARTLY + 1))
      fi
    fi
  fi
  LSTAT=$own
  finish "$1"
}
collect_presence() { # ID PATH
  begin "$1" || return 0
  look "$ROOT/$2"
  if [[ $STATE == present ]]; then STATE=collected; fi
  finish "$1"
}
collect_link() { # ID PATH
  local t
  begin "$1" || return 0
  look "$ROOT/$2"
  if [[ $STATE == present && $TYPE != SYMLINK ]]; then STATE=collected
  elif [[ $STATE == present ]]; then
    t=$(readlink -- "$ROOT/$2")
    STATE=failed REASON=LINK_NOT_RECOGNISED
    if [[ $t == *zoneinfo/* ]]; then
      t=${t#*zoneinfo/}
      if [[ -n $t && ${#t} -le 200 && $t != *[!0-9A-Za-z_+./-]* && $t != *..* ]]; then
        RAW=$(printf 'zoneinfo/%s' "$t" | base64 -w 0)
        STATE=collected REASON= DATA=items/$1.out
      fi
    fi
  fi
  finish "$1"
}
find_program() {
  local d
  for d in @SEARCH_DIRS@; do
    if [[ -e $TOOLS$d/$1 ]]; then PROGRAM=$d/$1; return 0; fi
  done
  STATE=absent REASON=NOT_INSTALLED
  return 1
}
collect_tool() { # ID NAME
  begin "$1" || return 0
  if find_program "$2"; then STATE=collected; fi
  finish "$1"
}
# STATUS=TEXT in ANSWER: that exit status with exactly that text is what the
# program normally says, and not a failure.
collect_command() { # ID LIMIT REDUCTION ANSWER NAME ARGUMENT...
  local id=$1 limit=$2 reduction=$3 answer=$4 name=$5 said=
  begin "$id" || return 0
  if find_program "$name"; then
    shift 5
    RAW=$(timeout -k 2 "$TIME_LIMIT" env -i PATH="$PATH" LC_ALL=C LANG=C \
            "$TOOLS$PROGRAM" "$@" </dev/null 2>/dev/null |
            head -c "$((limit + 1))" | base64 -w 0
          exit "${PIPESTATUS[0]}")
    EXIT=$?
    size_of "$RAW"
    if [[ -n $answer && $EXIT == "${answer%%=*}" ]]; then
      said=$(printf '%s' "$RAW" | base64 -d | tr -d '\000')
      if [[ $said == "${answer#*=}" ]]; then said=1; else said=; fi
    fi
    if (( SIZE > limit )); then STATE=truncated REASON=ITEM_LIMIT RAW=
    elif [[ $EXIT == 124 || $EXIT == 137 ]]; then STATE=timed_out RAW=
    elif [[ $EXIT != 0 && -z $said ]]; then STATE=failed REASON=EXIT_STATUS RAW=
    else keep "$limit" "$reduction"
    fi
    if [[ $STATE == collected ]]; then DATA=items/$id.out; fi
  fi
  finish "$id"
}

# --- start and end -----------------------------------------------------------
start_collection() {
  local t base s
  if (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < 402 )); then
    stop 'bash 4.2 or later is needed'
  fi
  for t in base64 cat dd env fold head mkdir od readlink sha256sum stat tail \
           timeout tr wc; do
    command -v "$t" >/dev/null || stop "$t is not installed"
  done
  if [[ $EUID == 0 ]]; then base=/root; else base=${HOME-}; fi
  if [[ $base != /* || ! -d $base || -L $base ]]; then
    stop 'the home directory is not a directory; nothing was collected'
  fi
  s=$(stat -c '%u %a' -- "$base") || stop 'the home directory cannot be examined'
  if [[ ${s%% *} != "$EUID" ]] || (( 8#${s##* } & 8#22 )); then
    stop "$base must be yours and writable by you only; nothing was collected"
  fi
  RUN_ID=$(od -An -v -N16 -tx1 /dev/urandom | tr -d ' \n')
  [[ ${#RUN_ID} == 32 ]] || stop 'no random identifier could be made'
  BEGUN=$(now)
  OUT=$base/isedraf-offline-${BEGUN//[:-]/}-${RUN_ID:0:16}
  mkdir -m 700 -- "$OUT" || stop 'the output directory could not be created'
  BUNDLE=$OUT/evidence.isedraf
  exec 3>"$BUNDLE" || stop 'the bundle could not be created'
  printf '@MAGIC@\n' >&3 || stop 'the bundle is not writable'
  printf 'ISEDRAF offline collection, %s items. Nothing on this host is changed.\n' \
    @ITEM_COUNT@
  printf 'Output: %s\n' "$OUT"
}
end_collection() {
  local id c list= b d p
  for id in $ITEM_IDS; do
    if [[ -z ${DONE[$id]-} ]]; then
      begin "$id"
      STATE=not_run REASON=NOT_RUN
      finish "$id"
    fi
  done
  for c in absent collected denied failed not_followed not_run timed_out truncated; do
    list+="${list:+,}\"$c\":${COUNT[$c]-0}"
  done
  b="{\"schema_version\":1,\"format\":\"@FORMAT@\""
  b+=",\"collector_version\":\"$COLLECTOR_VERSION\",\"collector_script\":$SCRIPT_DIGEST"
  b+=",\"collection_method\":\"$METHOD\",\"register_version\":$REGISTER_VERSION"
  b+=",\"register_digest\":\"$REGISTER_DIGEST\",\"run_id\":\"$RUN_ID\""
  b+=",\"host_id\":$HOST_ID,\"started\":\"$BEGUN\",\"finished\":\"$(now)\""
  if [[ $EUID == 0 ]]; then b+=',"collected_as_root":true'
  else b+=',"collected_as_root":false'; fi
  b+=",\"counts\":{$list}}"
  put_text BUNDLE.json "$b"
  put_text MANIFEST.json "{\"schema_version\":1,\"members\":[$MANIFEST]}"
  printf 'END %s\n' "$MEMBERS" >&3 || stop 'the bundle is not writable'
  exec 3>&-
  [[ $(tail -n 1 -- "$BUNDLE") == "END $MEMBERS" ]] || stop 'the bundle is incomplete'
  d=$(sha256sum -- "$BUNDLE") || stop 'the bundle cannot be read back'
  printf '\nBundle:  %s\nSHA-256: %s\n' "$BUNDLE" "${d%% *}"
  # Each item is in exactly one of the three numbers. A masked file is one that
  # was read for what it is.
  c=$((${#PROBLEMS[@]} - PARTLY))
  printf 'Collected %s (%s only in part), absent %s, not collected %s.\n' \
    "$((@ITEM_COUNT@ - ${COUNT[absent]-0} - c))" "$PARTLY" \
    "${COUNT[absent]-0}" "$c"
  printf 'Send the digest by another way than the bundle, so that it can be compared.\n'
  if (( ${#PROBLEMS[@]} > 0 )); then
    printf '\nINCOMPLETE: not collected, or only in part; shown later as not tested:\n'
    for p in "${PROBLEMS[@]}"; do printf '  %s\n' "$p"; done
    return 2
  fi
  printf '\nEvery item was collected or is absent on this host.\n'
  return 0
}
'''

_HEAD = """#!/bin/bash -p
# ISEDRAF %s offline evidence collection
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS <contact@itcms.gr>
#
# Run it on the host to be examined:   bash -p FILE
# As root it can read more; as another user the rest is recorded as denied.
#
# It reads the files and runs the commands named at the end of this file. It
# changes nothing on the host, uses no network and writes one file, into a new
# private directory in the home directory of the account that runs it.
# No password hash, private key or log content is written. The value of an
# option that carries a password or a similar credential is replaced by a fixed
# marker. Lines that are only a comment are emptied; a comment that follows a
# setting on the same line is kept with it.
#
# Exit status: 0 every item was collected or is absent; 2 some items were not
# collected, each one named; 64 nothing usable was produced.
"""

_GUARD = """
if [[ ! -o privileged ]]; then
  printf 'Start this script as: bash -p FILE\\n' >&2
  exit 64
fi
"""

_SAFE = re.compile(r"^[A-Za-z0-9_./:=,+-]+$")


def _quote(text):
    if _SAFE.match(text):
        return text
    if "'" in text or not all(" " <= c <= "~" for c in text):
        raise ValueError("not a value the collection script may carry: %r" % (text,))
    return "'%s'" % text


def _functions(method, root="", tools=""):
    frame = "%s%s" % (canonical.DOMAIN_HOST_ID,
                      "".join("\\%03o" % b for b in (32).to_bytes(8, "big")))
    values = {
        "METHOD": method, "ENGINE_VERSION": ENGINE_VERSION,
        "REGISTER_VERSION": str(definitions.REGISTER_VERSION),
        "REGISTER_DIGEST": definitions.register_digest(),
        "TIMEOUT": str(definitions.TIMEOUT), "TOTAL_LIMIT": str(definitions.TOTAL_LIMIT),
        "ITEM_IDS": "\n".join(i["item_id"] for i in definitions.ITEMS),
        "ITEM_COUNT": str(len(definitions.ITEMS)),
        "ROOT": _quote(root) if root else "", "TOOLS": _quote(tools) if tools else "",
        "SCHEMES": " | ".join(sorted(accounts_model.HASH_SCHEMES)),
        "SEARCH_DIRS": " ".join(hostio.SEARCH_DIRS),
        "HOSTNAME_PATH": definitions.inventory.HOSTNAME,
        "HOST_ID_FRAME": frame, "MAGIC": MAGIC, "FORMAT": FORMAT,
        "MARKER": reduction.MARKER, "CREDENTIAL_NAME": reduction.NAME,
        "USER_NAME": reduction.USER_NAME,
    }
    return re.sub(r"@([A-Z_]+)@", lambda m: values[m.group(1)], _FUNCTIONS)


def call(item):
    """The one shell command that collects an item."""
    follow = " ".join(f or "any" for f in item["follow"])
    kind, ident = item["kind"], item["item_id"]
    if kind == definitions.FILE:
        words = ["collect_file", ident, item["path"], str(item["max_bytes"]),
                 item["reduction"], follow]
    elif kind == definitions.DIRECTORY:
        words = ["collect_directory", ident, item["path"], str(item["max_bytes"]),
                 item["reduction"], follow, " ".join(item["include"]),
                 " ".join(item["exclude"]), str(item["max_entries"])]
    elif kind == definitions.PRESENCE:
        words = ["collect_presence", ident, item["path"]]
    elif kind == definitions.LINK:
        words = ["collect_link", ident, item["path"]]
    elif kind == definitions.TOOL:
        words = ["collect_tool", ident, item["argv"][0]]
    else:
        words = ["collect_command", ident, str(item["max_bytes"]),
                 item["reduction"],
                 "%d=%s" % tuple(item["answer"]) if item["answer"] else ""] + item["argv"]
    return " ".join(_quote(w) if w else "''" for w in words)


def script(root="", tools=""):
    """The collection script as text. `root` and `tools` are for tests only: the commands
    that hand a script out never pass them."""
    lines = [_HEAD % ENGINE_VERSION + _GUARD, _functions(SCRIPTED, root, tools),
             "exec </dev/null",
             "SCRIPT_DIGEST=$(sha256sum -- \"$0\" 2>/dev/null) || SCRIPT_DIGEST=",
             "if [[ -n $SCRIPT_DIGEST ]]; then SCRIPT_DIGEST=\"\\\"${SCRIPT_DIGEST%% *}\\\"\"",
             "else SCRIPT_DIGEST=null; fi",
             "trap 'stop \"interrupted; the bundle is incomplete and will be refused\"' "
             "HUP INT TERM",
             "start_collection", ""]
    lines.extend(call(item) for item in definitions.ITEMS)
    lines.extend(["", "end_collection", "exit \"$?\"", ""])
    return "\n".join(lines)


def script_digest():
    """The digest of the script this version hands out, as the script states it of itself."""
    return hashlib.sha256(script().encode("ascii")).hexdigest()


# --- the manual guide ------------------------------------------------------------------------

_CREDENTIALS = ("the value of an option that carries a credential (such as password= or bindpw=) "
                "is replaced by " + reduction.MARKER + ".")
_COMMENTS = ("Lines that are only a comment are emptied; settings are kept, with a comment that "
             "follows one on its line; " + _CREDENTIALS)
_REDUCTION_WORDS = {
    definitions.NONE: "Kept as it is.",
    definitions.HOST_ID: "Only an identifier derived from it is kept; the machine identity "
                         "itself is not.",
    definitions.COMMENTS: _COMMENTS, definitions.INI: _COMMENTS, definitions.CHRONY: _COMMENTS,
    definitions.PAM: _COMMENTS, definitions.FSTAB: _COMMENTS,
    definitions.MOUNT_TABLE: "Kept as it is, except that " + _CREDENTIALS,
    definitions.SUDOERS: _COMMENTS + " A line that starts with # and a number is kept: sudo "
                         "reads it as a user.",
    definitions.PASSWD: "The password field is replaced by its state; other fields are kept.",
    definitions.GROUP: "The password field is replaced by its state; other fields are kept.",
    definitions.SHADOW: "Every password hash is replaced by its state (empty, locked, disabled, "
                        "or the hash method). No hash is written.",
    definitions.OS_RELEASE: "Only the name and version fields are kept.",
    definitions.OWN_HOST: "Only the lines that name this host are kept.",
    definitions.NAMESERVERS: "Only the nameserver lines are kept.",
    definitions.CPUINFO: "Only processor vendor, model and counts are kept; no serial number.",
    definitions.LINK_LAYER: "Hardware (MAC) addresses are emptied.",
}


def describe(item):
    """(title, plain command, what is kept) of one item, for a person."""
    kind = item["kind"]
    path = None if item["path"] is None else "/" + item["path"]
    if kind == definitions.FILE:
        return path, "cat %s" % path, _REDUCTION_WORDS[item["reduction"]]
    if kind == definitions.DIRECTORY:
        content = ("The names and permissions of its entries, and the content of files named %s. "
                   "%s" % (" or ".join(item["include"]), _REDUCTION_WORDS[item["reduction"]])
                   if item["include"] else
                   "The names and permissions of its entries only.")
        return path + "/", "ls -la %s" % path, content
    if kind == definitions.PRESENCE:
        return path, "stat %s" % path, "Whether it exists, its owner and its mode."
    if kind == definitions.LINK:
        return path, "readlink %s" % path, "The time zone name only."
    if kind == definitions.TOOL:
        return "the program " + item["argv"][0], "command -v %s" % item["argv"][0], \
            "Whether it is installed. It is not run."
    text = " ".join(item["argv"])
    return text, text, _REDUCTION_WORDS[item["reduction"]]


def guide():
    """The manual guide: the same items, for a person who types the commands."""
    out = [
        "# ISEDRAF %s: manual offline collection" % ENGINE_VERSION, "",
        "This guide collects the same evidence as the generated script, one command at a time. "
        "Use it where a script may not be run. The result is one bundle file, which "
        "`isedraf import` reads on another machine.", "",
        "Nothing on the examined host is changed. No network is used. One new private directory "
        "is created in your home directory, and the bundle is written there.", "",
        "## 1. Before you start", "",
        "Decide which account you use. As root every item can be read. As another user some are "
        "denied, and the report shows them as not tested.", "",
        "Open a clean shell. It loads no personal settings:", "",
        "```", "bash --noprofile --norc -p", "```", "",
        "## 2. Prepare the shell", "",
        "Paste the whole block. It defines the functions the later steps use, and creates the "
        "output directory. If it reports a problem, the shell closes and nothing was collected.",
        "", "```", _functions(MANUAL).rstrip("\n"), "start_collection", "```", "",
        "## 3. Collect the items", "",
        "Run the commands in this order. Each prints what happened: collected, absent, denied, "
        "failed, timed_out, truncated or not_followed. You may leave an item out; the bundle "
        "then says that it was not run. \"To look at it yourself\" shows the plain command; it is "
        "not part of the collection, and its output can hold more than the bundle keeps.", ""]
    for item in definitions.ITEMS:
        title, plain, kept = describe(item)
        who = ("Usually readable by root only. "
               if item["required_access"] == definitions.ROOT_USUALLY else "")
        out.extend(["### %s: %s" % (item["item_id"], title), "",
                    "%sKept: %s" % (who, kept[0].lower() + kept[1:]), "",
                    "To look at it yourself: `%s`" % plain, "",
                    "```", call(item), "```", ""])
    out.extend([
        "## 4. Finish", "",
        "This writes the list of members and the end mark, and prints the digest and every item "
        "that was not collected. A bundle without this step is refused by the import.", "",
        "```", "end_collection", "```", "",
        "Then type `exit`. Copy the bundle to the machine with ISEDRAF. Send the printed digest "
        "by another way, so that the two can be compared.", "",
        "## 5. What is not collected offline", ""])
    for what, why, shown in definitions.LEFT_OUT:
        out.append("- **%s**: %s. In the imported run: %s."
                   % (what[0].upper() + what[1:], why, shown))
    out.append("")
    return "\n".join(out)
