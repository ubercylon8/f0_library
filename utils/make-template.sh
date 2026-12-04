#!/usr/bin/env bash
# Write the test library template: a starter repository an organization forks
# to write its own tests for ProjectAchilles.
#
# Usage: utils/make-template.sh <out-dir> [--ref <git-ref>] [--achilles-ref <tag>]
#
#   <out-dir>        must not exist or must be empty
#   --ref            the f0_library commit to read (default HEAD)
#   --achilles-ref   the ProjectAchilles tag the template's CI checks tests
#                    against (written to ACHILLES_REF in validate.yml; default:
#                    the value in utils/template/.github/workflows/validate.yml,
#                    with a warning). Never below v2.13.0, the first release
#                    whose CLI has the `tests` commands.
#
# Only committed content is read (git archive / git show at --ref), never the
# working tree: signing-certs/ holds real certificates and registries locally.
# The output has the layout described in utils/template/README.md. The kit's
# examples of an organization code are rewritten to "example" in the output
# only; every rewrite rule must match at least once or the run fails.

set -euo pipefail

die() { echo "make-template: $*" >&2; exit 1; }

# Physical path (pwd -P), as the output folder's is: the "outside the
# repository" check compares the two.
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUT=""
REF="HEAD"
ACHILLES_REF=""

while [ $# -gt 0 ]; do
    case "$1" in
        --ref)          [ $# -ge 2 ] || die "--ref needs a value";          REF="$2"; shift 2 ;;
        --achilles-ref) [ $# -ge 2 ] || die "--achilles-ref needs a value"; ACHILLES_REF="$2"; shift 2 ;;
        -h|--help)      sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*)             die "unknown option: $1" ;;
        *)              [ -z "$OUT" ] || die "only one output folder"; OUT="$1"; shift ;;
    esac
done
[ -n "$OUT" ] || die "usage: utils/make-template.sh <out-dir> [--ref <git-ref>] [--achilles-ref <tag>]"
if [ -n "$ACHILLES_REF" ] && ! [[ "$ACHILLES_REF" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    die "--achilles-ref '${ACHILLES_REF}' is not a plain tag name"
fi

git -C "$REPO" rev-parse --verify --quiet "${REF}^{commit}" >/dev/null || die "unknown git ref '${REF}'"
if [ -e "$OUT" ] && [ ! -d "$OUT" ]; then die "${OUT} exists and is not a folder"; fi
if [ -d "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then die "${OUT} is not empty"; fi
# Resolve the path (the folder may not exist yet) and refuse one inside the repository.
OUT_PARENT="$(cd "$(dirname "$OUT")" 2>/dev/null && pwd -P)" || die "the parent folder of ${OUT} does not exist"
OUT="${OUT_PARENT}/$(basename "$OUT")"
case "${OUT}/" in
    "${REPO}/"*) die "the output folder must be outside the repository (${REPO})" ;;
esac
CREATED=false
if [ ! -d "$OUT" ]; then mkdir "$OUT"; CREATED=true; fi
DONE=false
cleanup() {
    if ! $DONE && $CREATED; then rm -rf "$OUT"; fi
}
trap cleanup EXIT

CATEGORIES=(cyber-hygiene intel-driven mitre-top10 phase-aligned)
KIT_FILES=(org_resolver.go test_logger.go test_logger_windows.go test_logger_linux.go test_logger_darwin.go)

# Committed content only: "git archive <ref> <paths>" keeps the modes in git.
extract() {
    local p
    for p in "$@"; do
        git -C "$REPO" cat-file -e "${REF}:${p}" 2>/dev/null || die "${p} does not exist at ${REF}"
    done
    git -C "$REPO" archive "$REF" -- "$@" | tar -x -C "$OUT"
}

# ---- the kit, as committed ----------------------------------------------------
extract KIT_VERSION \
    preludeorg-libraries/LICENSE preludeorg-libraries/README.md \
    preludeorg-libraries/go/tests/endpoint preludeorg-libraries/go/tests/dropper \
    utils/codesign utils/resolve_org.sh utils/resolve_es.sh \
    tests_source/cyber-hygiene/shared

# ---- the template-only files (utils/template/ at the same ref) ----------------
git -C "$REPO" cat-file -e "${REF}:utils/template" 2>/dev/null || die "no utils/template at ${REF}"
git -C "$REPO" archive "${REF}:utils/template" | tar -x -C "$OUT"
[ -d "${OUT}/samples" ] || die "utils/template/samples is missing at ${REF}"

# Samples go to tests_source/<category>/<uuid>/.
for c in "${CATEGORIES[@]}"; do mkdir -p "${OUT}/tests_source/${c}"; done
if [ -n "$(ls -A "${OUT}/samples")" ]; then
    for catdir in "${OUT}/samples"/*/; do
        c="$(basename "$catdir")"
        [[ " ${CATEGORIES[*]} " == *" ${c} "* ]] || die "sample category '${c}' is not a known category"
        for t in "$catdir"*/; do
            [ -d "$t" ] || continue
            mv "$t" "${OUT}/tests_source/${c}/$(basename "$t")"
        done
    done
fi
rm -rf "${OUT}/samples"

# ---- refresh the kit files inside each sample from the multistage template ---
KIT_DIR="sample_tests/multistage_template"
refreshed=0
for t in "${OUT}"/tests_source/*/*/; do
    [ -f "${t}go.mod" ] || continue
    for f in "${KIT_FILES[@]}"; do
        [ -f "${t}${f}" ] || continue
        git -C "$REPO" show "${REF}:${KIT_DIR}/${f}" > "${t}${f}" || die "cannot read ${KIT_DIR}/${f} at ${REF}"
        [[ "$(head -n 1 "${t}${f}")" == '// achilles-kit: '* ]] || die "${KIT_DIR}/${f} carries no '// achilles-kit: ' marker"
        refreshed=$((refreshed + 1))
    done
done
[ "$refreshed" -gt 0 ] || die "no kit file was refreshed"

# ---- rewrites: the kit's examples of an organization code become "example" ----
# Output only. Each rule names its files and must match at least once.
python3 -I - "$OUT" <<'PY'
import os, re, sys

out = sys.argv[1]
UUID = r'[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}'
ZERO = '00000000-0000-4000-8000-000000000000'

def example(arg):
    return ZERO if re.fullmatch(UUID, arg) else 'example'

def call_site(m):  # prefix, quote, argument, quote
    return m.group(1) + m.group(2) + example(m.group(3)) + m.group(4)

def go_call(m):
    return m.group(1) + example(m.group(2)) + m.group(3)

def kit_files(name):
    for root, _, files in os.walk(os.path.join(out, 'tests_source')):
        if name in files:
            yield os.path.join(root, name)

# (rule name, files, compiled pattern, replacement function or string)
rules = [
    ('resolve_org.sh call sites', [os.path.join(out, 'utils/resolve_org.sh')],
     re.compile(r'(resolve_org_to_(?:cert|uuid) )(\\?")([A-Za-z0-9-]+)(\\?")'), call_site),
    ('resolve_es.sh call sites', [os.path.join(out, 'utils/resolve_es.sh')],
     re.compile(r'(resolve_es_to_(?:endpoint|index|apikey) )(\\?")([A-Za-z0-9-]+)(\\?")'), call_site),
    ('org_resolver.go ResolveOrganization examples', list(kit_files('org_resolver.go')),
     re.compile(r'(ResolveOrganization\(")([^"\s]+)("\))'), go_call),
    ('org_resolver.go Environment example', list(kit_files('org_resolver.go')),
     re.compile(r'(Environment:\s+")[A-Za-z]+(")'), r'\1example\2'),
    ('codesign example certificate names', [os.path.join(out, 'utils/codesign')],
     re.compile(r'(?<![A-Za-z0-9_])(?!example_cert)[A-Za-z0-9]+_cert\.pfx'), 'example_cert.pfx'),
    ('resolve_es.sh env var hint', [os.path.join(out, 'utils/resolve_es.sh')],
     re.compile(r"(export )[A-Z][A-Z0-9_]+(='your-api-key-here')"), r'\1ES_API_KEY_EXAMPLE\2'),
    ('test_logger.go comment', list(kit_files('test_logger.go')),
     re.compile(r'(UnDefend )lab( run)'), r'\1test\2'),
]
failed = False
for name, files, pat, repl in rules:
    total = 0
    for p in files:
        with open(p, encoding='utf-8') as fh:
            text = fh.read()
        new, n = pat.subn(repl, text)
        total += n
        if n:
            with open(p, 'w', encoding='utf-8', newline='') as fh:
                fh.write(new)
    print('make-template: rewrite %-48s %d match(es) in %d file(s)' % (name, total, len(files)))
    if total == 0:
        print('make-template: rewrite rule matched nothing: ' + name, file=sys.stderr)
        failed = True
sys.exit(1 if failed else 0)
PY

# ---- --achilles-ref ------------------------------------------------------------
WF="${OUT}/.github/workflows/validate.yml"
grep -qE '^[[:space:]]*ACHILLES_REF:' "$WF" || die "no ACHILLES_REF line in validate.yml"
if [ -n "$ACHILLES_REF" ]; then
    sed -i -E "s|^([[:space:]]*ACHILLES_REF:[[:space:]]*).*\$|\1${ACHILLES_REF}|" "$WF"
else
    default_ref="$(sed -n -E 's/^[[:space:]]*ACHILLES_REF:[[:space:]]*([^[:space:]#]*).*$/\1/p' "$WF" | head -n 1)"
    echo "make-template: warning: --achilles-ref not given: validate.yml keeps ACHILLES_REF ${default_ref}; pass the release you run (never below v2.13.0)" >&2
fi

# ---- empty category folders keep a .gitkeep -----------------------------------
for c in "${CATEGORIES[@]}"; do
    if [ -z "$(ls -A "${OUT}/tests_source/${c}")" ]; then : > "${OUT}/tests_source/${c}/.gitkeep"; fi
done

# ---- sanity: nothing but regular files and folders -----------------------------
other="$(find "$OUT" \( -type l -o \! \( -type f -o -type d \) \) -print -quit)"
[ -z "$other" ] || die "the output holds a link or special file: ${other#"$OUT"/}"

DONE=true
echo "make-template: wrote ${OUT} (from $(git -C "$REPO" rev-parse --short "${REF}^{commit}"))"
(cd "$OUT" && find . -type f | sed 's|^\./||' | LC_ALL=C sort) | sed 's/^/  /'
