#!/bin/bash
# Check that every KQL detection query on an endpoint table (Device*Events)
# returns the columns a Microsoft Defender XDR custom detection rule needs to
# link its alert to the event that raised it: DeviceId and ReportId in the
# query's final `project` or `summarize`. Without them an alert carries the
# device alone, no process or file evidence (see
# .claude/agents/sectest-detection-rules.md, "Required `project` columns").
#
# Usage:
#   ./utils/validate-kql-columns.sh <uuid>          # one test
#   ./utils/validate-kql-columns.sh <file.kql>...   # given files
#   ./utils/validate-kql-columns.sh                 # every test
# Exit code: 0 when every query passes, 1 when one is flagged.
#
# A query is the text between two `// ====` (or `// ----`) header lines, or a
# table/let/union line after a comment in it. Its output is its last top-level
# `project`/`summarize`; every union leg, the input before a `| union`, and each
# let a union reads must also return the columns (a join's right-hand subquery
# need not). A query that returns whole rows passes. A query that also
# reads a Sentinel-only table (SecurityEvent, Syslog, WindowsEvent) is not
# checked: its rows from that table have no ReportId to return. Flagged queries are
# listed with the line of their table; review each one (a Sentinel-only query
# on another table is not checked).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TESTS_SOURCE_DIR="$(dirname "$SCRIPT_DIR")/tests_source"

files=()
if [ $# -eq 0 ]; then
  while IFS= read -r f; do files+=("$f"); done < <(find "$TESTS_SOURCE_DIR" -name '*_detections.kql' | sort)
else
  for arg in "$@"; do
    if [ -f "$arg" ]; then
      files+=("$arg")
    else
      while IFS= read -r f; do files+=("$f"); done < <(find "$TESTS_SOURCE_DIR" -path "*/$arg/${arg}_detections.kql")
    fi
  done
fi

if [ ${#files[@]} -eq 0 ]; then
  echo "No _detections.kql file found for: $*" >&2
  exit 2
fi

flagged=0
for f in "${files[@]}"; do
  out="$(awk '
    function lacks(x) { return x !~ /DeviceId/ || x !~ /ReportId/ }
    function flush() {
      if (dev && !sentinel && (bad || (last != "" && lacks(last))))
        print FILENAME ":" start ": output lacks DeviceId or ReportId"
      dev = 0; last = ""; cur = ""; inp = 0; depth = 0; inunion = 0; sentinel = 0
      bad = 0; curlet = ""; split("", letout)
    }
    /^\/\/ (=+|-{8,})/ && body { flush(); body = 0 }
    /^[[:space:]]*\/\// { gap = 1; next }
    /^[[:space:]]*$/ { gap = 1; next }
    # A new query in the same section: a table, let or union line after a gap,
    # the previous statement not ended by ";" (a trailing comment aside).
    body && gap && depth == 0 && prev !~ /;[[:space:]]*$/ &&
      /^(Device[A-Za-z]*Events|let[[:space:]]|union([[:space:]]|$)|[A-Z][A-Za-z0-9_]*[[:space:]]*$)/ { flush() }
    { body = 1; gap = 0; prev = $0; sub(/[[:space:]]+\/\/[^"\047]*$/, "", prev); d0 = depth; t = $0; gsub(/"[^"]*"|\047[^\047]*\047/, "", t)
      depth += gsub(/\(/, "(", t) - gsub(/\)/, ")", t) }
    # let NAME = ...: its output is held apart, checked where a union or the
    # main statement reads it.
    d0 == 0 && match($0, /^let[[:space:]]+[A-Za-z_][A-Za-z0-9_]*/) {
      curlet = substr($0, RSTART + 4, RLENGTH - 4); gsub(/[[:space:]]/, "", curlet); last = "" }
    d0 == 0 && curlet == "" && match($0, /^[A-Za-z_][A-Za-z0-9_]*[[:space:]]*$/) {
      n = $0; gsub(/[[:space:]]/, "", n); if (n in letout) last = letout[n] }
    d0 == 0 && /(^|[^A-Za-z_])union([^A-Za-z_]|$)/ {
      inunion = 1
      if (/^[[:space:]]*\|/ && last != "" && lacks(last)) bad = 1
      line = $0; while (match(line, /[A-Za-z_][A-Za-z0-9_]*/)) {
        n = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH)
        if ((n in letout) && lacks(letout[n])) bad = 1 } }
    /(^|[^A-Za-z])Device[A-Za-z]*Events/ { if (!dev) start = FNR; dev = 1 }
    /(^|[^A-Za-z_])(SecurityEvent|Syslog|WindowsEvent)([^A-Za-z_]|$)/ { sentinel = 1 }
    # Any other top-level step ends the union: the subquery of a join is not a leg.
    d0 == 0 && /^[[:space:]]*\|/ && !/(^|[^A-Za-z_])union([^A-Za-z_]|$)/ { inunion = 0 }
    /^[[:space:]]*\| (project|summarize)/ && (d0 == 0 || (inunion && d0 == 1)) {
      inp = 1; cur = ""; capd = d0 }
    inp { cur = cur $0 " "
      if ($0 !~ /,[[:space:]]*$/ && $0 !~ /^[[:space:]]*\| *(project|summarize)[[:space:]]*$/) { inp = 0; if (capd == 1) { if (lacks(cur)) bad = 1 } else last = cur } }
    d0 == 0 && curlet != "" && /;[[:space:]]*$/ { letout[curlet] = last; last = ""; curlet = "" }
    END { flush() }
  ' "$f")"
  if [ -n "$out" ]; then
    echo "$out"
    flagged=$((flagged + $(printf '%s\n' "$out" | wc -l)))
  fi
done

if [ "$flagged" -gt 0 ]; then
  echo "$flagged quer$([ "$flagged" -eq 1 ] && echo y || echo ies) flagged in ${#files[@]} file(s)" >&2
  exit 1
fi
echo "OK: ${#files[@]} file(s), every endpoint query returns DeviceId and ReportId"
