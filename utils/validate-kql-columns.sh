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
# A query is the text between two `// ====` header lines. Flagged queries are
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
    function flush() {
      if (dev && last != "" && (last !~ /DeviceId/ || last !~ /ReportId/))
        print FILENAME ":" start ": final project/summarize lacks DeviceId or ReportId"
      dev = 0; last = ""; cur = ""; inp = 0
    }
    /^\/\/ =+/ && body { flush(); body = 0 }
    /^[[:space:]]*\/\// { next }
    /^[[:space:]]*$/ { next }
    { body = 1 }
    /(^|[^A-Za-z])Device[A-Za-z]*Events/ { if (!dev) start = FNR; dev = 1 }
    /^\| (project|summarize)/ { inp = 1; cur = "" }
    inp { cur = cur $0 " "; if ($0 !~ /,[[:space:]]*$/) { last = cur; inp = 0 } }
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
