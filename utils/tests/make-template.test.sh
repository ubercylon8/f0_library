#!/usr/bin/env bash
# Test for utils/make-template.sh. Runs the generator into a temporary folder
# and checks the output. Run from anywhere: utils/tests/make-template.test.sh
#
# This file is in a public repository: it never contains an organization code,
# name, UUID or host. The leak check reads them from the local, git-ignored
# signing-certs/ registries when they exist and prints only counts.
#
# Optional: ACHILLES_CLI="<command>" (for example "achilles") also runs
# `$ACHILLES_CLI tests validate <out>` and expects 2 tests, 0 findings.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
GEN="${REPO}/utils/make-template.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
OUT="${TMP}/out"

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad()  { FAIL=$((FAIL + 1)); echo "  FAIL $1"; shift; [ $# -eq 0 ] || printf '       %s\n' "$@"; }
check() { # check <name> <command...>
    local name="$1"; shift
    if "$@" >"${TMP}/last.out" 2>&1; then ok "$name"; else bad "$name" "$(head -n 20 "${TMP}/last.out")"; fi
}

echo "make-template.test.sh"

# ---- run the generator ---------------------------------------------------------
if [ ! -x "$GEN" ]; then
    bad "generator exists and is executable (utils/make-template.sh)"
    echo; echo "passed: ${PASS}  failed: ${FAIL}"; exit 1
fi
if "$GEN" "$OUT" >"${TMP}/gen.out" 2>&1; then ok "generator runs"; else
    bad "generator runs" "$(tail -n 20 "${TMP}/gen.out")"
    echo; echo "passed: ${PASS}  failed: ${FAIL}"; exit 1
fi

# (a) the exact layout
top="$(cd "$OUT" && ls -A | LC_ALL=C sort | tr '\n' ' ')"
want=".github .gitignore AGENTS.md CLAUDE.md KIT_VERSION README.md preludeorg-libraries scripts signing-certs tests_source utils "
[ "$top" = "$want" ] && ok "(a) top-level layout" || bad "(a) top-level layout" "got: $top"
sub() { (cd "$OUT/$1" && ls -A | LC_ALL=C sort | tr '\n' ' '); }
[ "$(sub tests_source)" = "cyber-hygiene intel-driven mitre-top10 phase-aligned " ] && ok "(a) tests_source categories" || bad "(a) tests_source categories" "$(sub tests_source)"
[ "$(sub utils)" = "codesign resolve_es.sh resolve_org.sh " ] && ok "(a) utils" || bad "(a) utils" "$(sub utils)"
[ "$(sub scripts)" = "new-test.sh " ] && ok "(a) scripts" || bad "(a) scripts" "$(sub scripts)"
[ "$(sub .github)" = "workflows " ] && [ "$(sub .github/workflows)" = "validate.yml " ] && ok "(a) .github" || bad "(a) .github"
[ "$(sub tests_source/cyber-hygiene)" = "shared " ] && ok "(a) cyber-hygiene holds shared/ only" || bad "(a) cyber-hygiene" "$(sub tests_source/cyber-hygiene)"
[ "$(sub tests_source/phase-aligned)" = ".gitkeep " ] && ok "(a) empty category has .gitkeep" || bad "(a) phase-aligned" "$(sub tests_source/phase-aligned)"
tests_found="$(find "$OUT/tests_source" -mindepth 2 -maxdepth 2 -type d -not -name shared | wc -l | tr -d ' ')"
[ "$tests_found" = "2" ] && ok "(a) two sample tests" || bad "(a) sample tests" "found $tests_found"
[ -x "$OUT/scripts/new-test.sh" ] && ok "scripts/new-test.sh is executable" || bad "scripts/new-test.sh is executable"

# (b) no certificate, key, registry or build output; signing-certs only the example
forbidden="$(cd "$OUT" && find . \( -name '*.pfx' -o -name '*.cer' -o -name '*.key' -o -name '*.p12' \
    -o -name 'organization-registry.json' -o -name 'elasticsearch-registry.json' \
    -o -name 'build' -o -name 'build-*' -o -name 'build_*' -not -name 'build_all.sh' \) -print)"
[ -z "$forbidden" ] && ok "(b) no certificate, key, registry or build path" || bad "(b) forbidden paths" "$forbidden"
sc="$(cd "$OUT" && find signing-certs | LC_ALL=C sort | tr '\n' ' ')"
[ "$sc" = "signing-certs signing-certs/organization-registry.example.json " ] && ok "(b) signing-certs holds only the example" || bad "(b) signing-certs" "$sc"

# (c) the kit's organization-code examples are gone (rules in the generator)
leftover="$(python3 -I - "$OUT" <<'PY'
import os, re, sys
out = sys.argv[1]
ZERO = '00000000-0000-4000-8000-000000000000'
pats = [
    re.compile(r'resolve_(?:org|es)_to_[a-z]+ \\?"([A-Za-z0-9-]+)\\?"'),
    re.compile(r'ResolveOrganization\("([^"\s]+)"\)'),
    re.compile(r'^\s*//.*Environment:\s+"([A-Za-z]+)"'),
    re.compile(r'(?<![A-Za-z0-9_])((?!example_cert)[a-z]{2,5})_cert\.pfx'),
]
for root, _, files in os.walk(out):
    for f in files:
        p = os.path.join(root, f)
        try:
            text = open(p, encoding='utf-8').read()
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for pat in pats:
                for m in pat.finditer(line):
                    if m.group(1) not in ('example', ZERO):
                        print('%s:%d: an example argument that is not "example"' % (os.path.relpath(p, out), i))
            if re.search(r'UnDefend lab run', line):
                print('%s:%d: kit comment not rewritten' % (os.path.relpath(p, out), i))
PY
)"
[ -z "$leftover" ] && ok "(c) kit examples use only \"example\"" || bad "(c) kit examples" "$leftover"
grep -q 'resolve_org_to_cert "example"' "$OUT/utils/resolve_org.sh" && ok "(c) rewrite applied in resolve_org.sh" || bad "(c) rewrite applied in resolve_org.sh"

# (d) KIT_VERSION
cmp -s "$OUT/KIT_VERSION" "$REPO/KIT_VERSION" && ok "(d) KIT_VERSION equals the repository's" || bad "(d) KIT_VERSION"

# (e) kit files start with the marker
miss=""
while IFS= read -r f; do
    head -n 1 "$f" | grep -q '^// achilles-kit: ' || miss+="${f#"$OUT"/} "
done < <(find "$OUT/tests_source" \( -name 'test_logger*.go' -o -name org_resolver.go \) -type f)
[ -z "$miss" ] && ok "(e) kit files carry '// achilles-kit: '" || bad "(e) kit marker" "$miss"
# refreshed: byte-equal to the kit after the rewrites, so the marker line matches
for f in test_logger.go org_resolver.go; do
    src_marker="$(git -C "$REPO" show "HEAD:sample_tests/multistage_template/${f}" | head -n 1)"
    for d in "$OUT"/tests_source/*/*/; do
        [ -f "${d}${f}" ] || continue
        [ "$(head -n 1 "${d}${f}")" = "$src_marker" ] || bad "(e) ${f} in ${d#"$OUT"/} is not the kit's current marker"
    done
done

# (f) preludeorg-libraries holds only the allowed entries
pl="$(cd "$OUT/preludeorg-libraries" && ls -A | LC_ALL=C sort | tr '\n' ' ')"
[ "$pl" = "LICENSE README.md go " ] && [ "$(cd "$OUT/preludeorg-libraries/go" && ls -A | tr '\n' ' ')" = "tests " ] \
    && [ "$(cd "$OUT/preludeorg-libraries/go/tests" && ls -A | LC_ALL=C sort | tr '\n' ' ')" = "dropper endpoint " ] \
    && ok "(f) preludeorg-libraries limited to LICENSE, README.md, go/tests/{endpoint,dropper}" || bad "(f) preludeorg-libraries" "$pl"

# (g) every sample compiles (go vet for its target OS), inside the output
GO=""
if command -v go >/dev/null 2>&1; then GO="$(command -v go)"; elif [ -x /usr/bin/go ]; then GO=/usr/bin/go; fi
target_os() { # the rule of the console and of the template's CI
    local dir="$1" uuid main tag
    uuid="$(basename "$dir")"
    main="${dir}/${uuid}.go"
    [ -f "$main" ] || { echo windows; return; }
    tag="$(head -n 20 "$main" | sed -n -E 's#^[[:space:]]*//go:build[[:space:]]+(windows|linux|darwin)\b.*#\1#p' | head -n 1)"
    if [ -n "$tag" ]; then echo "$tag"; return; fi
    local all
    all="$(for f in "$dir"/*.go; do head -n 20 "$f" | sed -n -E 's#^[[:space:]]*//go:build[[:space:]]+(windows|linux|darwin)\b.*#\1#p' | head -n 1; done | sort -u)"
    if [ "$(printf '%s\n' "$all" | grep -c .)" = "1" ]; then echo "$all"; else echo windows; fi
}
if [ -z "$GO" ]; then
    echo "  skip (g) go is not installed"
else
    for d in "$OUT"/tests_source/*/*/; do
        d="${d%/}"; [ -f "$d/go.mod" ] || continue
        os="$(target_os "$d")"
        # Stage binaries are build outputs that are not committed: give each
        # //go:embed pattern that matches nothing an empty placeholder, then remove it.
        placeholders=()
        while IFS= read -r pat; do
            [ -e "$d/$pat" ] || { : > "$d/$pat"; placeholders+=("$d/$pat"); }
        done < <(sed -n -E 's#^//go:embed[[:space:]]+([^[:space:]*?]+)[[:space:]]*$#\1#p' "$d"/*.go)
        # What build_all.sh compiles: each stage-*.go, and the orchestrator
        # (<uuid>.go + stage_launch.go), each with the kit files; otherwise the folder.
        sets=(".")
        if [ -f "$d/build_all.sh" ]; then
            kit="test_logger.go test_logger_${os}.go org_resolver.go"
            sets=("$(basename "$d").go stage_launch.go ${kit}")
            for st in "$d"/stage-*.go; do sets+=("$(basename "$st") ${kit}"); done
        fi
        vetted=true; : > "${TMP}/vet.out"
        for set in "${sets[@]}"; do
            # shellcheck disable=SC2086
            (cd "$d" && env -u GOROOT GOOS="$os" GOARCH=amd64 GOFLAGS=-mod=mod "$GO" vet $set) >>"${TMP}/vet.out" 2>&1 || vetted=false
        done
        if $vetted; then
            ok "(g) go vet (${os}) ${d#"$OUT"/tests_source/}"
        else
            bad "(g) go vet (${os}) ${d#"$OUT"/tests_source/}" "$(head -n 15 "${TMP}/vet.out")"
        fi
        rm -f ${placeholders[@]+"${placeholders[@]}"}
    done
fi

# (h) scripts/new-test.sh inside the output
single="$(find "$OUT/tests_source" -mindepth 2 -maxdepth 2 -type d -not -name shared | while read -r d; do
    [ -f "$d/build_all.sh" ] || { basename "$d"; break; }; done)"
if [ -z "$single" ]; then bad "(h) found a single-binary sample"; else
    if (cd "$OUT" && ./scripts/new-test.sh mitre-top10 "$single" "Copy" </dev/null) >"${TMP}/new.out" 2>&1; then
        newdir="$(sed -n 's/^Created //p' "${TMP}/new.out" | head -n 1)"
        newid="$(basename "$newdir")"
        if [ -d "$newdir" ] && [ "$newid" != "$single" ] && [ -f "$newdir/${newid}.go" ] \
            && ! grep -rqi -- "$single" "$newdir" && ! find "$newdir" -iname "*${single}*" | grep -q . \
            && grep -q "^NAME: Copy\|^[[:space:]]*NAME: Copy" "$newdir/${newid}.go"; then
            ok "(h) new-test.sh copies a sample under a new UUID"
        else bad "(h) new-test.sh result" "$(cat "${TMP}/new.out")"; fi
        rm -rf "$newdir"
    else bad "(h) new-test.sh ran" "$(cat "${TMP}/new.out")"; fi
fi

# (i) the generator refuses a non-empty folder
if "$GEN" "$OUT" >"${TMP}/again.out" 2>&1; then bad "(i) refuses a non-empty out dir"; else
    grep -q 'not empty' "${TMP}/again.out" && ok "(i) refuses a non-empty out dir" || bad "(i) refuses a non-empty out dir" "$(cat "${TMP}/again.out")"
fi
# ... and a failed run writes nothing new into a folder it refused
[ -f "$OUT/KIT_VERSION" ] && ok "(i) refused run leaves the output as it was" || bad "(i) refused run changed the output"

# --achilles-ref and --ref
OUT2="${TMP}/out2"
if "$GEN" "$OUT2" --achilles-ref v9.9.9 >"${TMP}/gen2.out" 2>&1 && grep -qE '^[[:space:]]*ACHILLES_REF:[[:space:]]*v9\.9\.9[[:space:]]*$' "$OUT2/.github/workflows/validate.yml"; then
    ok "--achilles-ref is written to validate.yml"; else bad "--achilles-ref is written to validate.yml"; fi
grep -q 'warning: --achilles-ref not given' "${TMP}/gen.out" && ! grep -q 'warning: --achilles-ref' "${TMP}/gen2.out" \
    && ok "a run without --achilles-ref warns, one with it does not" || bad "--achilles-ref warning" "$(grep -h warning "${TMP}/gen.out" "${TMP}/gen2.out")"
check "--ref HEAD gives the same files" diff -r -x validate.yml "$OUT" "$OUT2"
"$GEN" "${TMP}/out3" --achilles-ref 'x;y' >/dev/null 2>&1 && bad "--achilles-ref rejects odd values" || ok "--achilles-ref rejects odd values"
"$GEN" "${TMP}/out4" --ref no-such-ref >/dev/null 2>&1 && bad "unknown --ref is refused" || ok "unknown --ref is refused"

# (ii) no organization code, name, UUID or host of the local registries in any output file
REG_DIR="${REPO}/signing-certs"
if [ -f "${REG_DIR}/organization-registry.json" ] || [ -f "${REG_DIR}/elasticsearch-registry.json" ]; then
    res="$(python3 -I - "$OUT" "$REG_DIR" <<'PY'
import json, os, re, sys
from urllib.parse import urlparse
out, reg = sys.argv[1:3]
KEYS = ('uuid', 'shortName', 'fullName', 'limaCharlieOrg', 'index', 'endpoint',
        'apiKeyEnvVar', 'certificateFile', 'passwordFile')
vals = set()
for name in ('organization-registry.json', 'elasticsearch-registry.json'):
    p = os.path.join(reg, name)
    if not os.path.isfile(p):
        continue
    data = json.load(open(p))
    top = data.get('defaultOrganization')
    if isinstance(top, str):
        vals.add(top)
    for group in ('organizations', 'profiles'):
        for o in data.get(group, []):
            for k in KEYS:
                v = o.get(k)
                if isinstance(v, str):
                    vals.add(v)
                    if k == 'endpoint':
                        host = urlparse(v).hostname
                        if host:
                            vals.add(host)
vals = {v for v in vals if len(v) >= 2 and v.lower() != 'example'}
patterns = []
for v in vals:
    esc = re.escape(v.lower())
    patterns.append(re.compile(r'(?<![a-z0-9])%s(?![a-z0-9])' % esc) if len(v) <= 4 else re.compile(esc))
hits = files = binary = 0
found = []
for root, _, names in os.walk(out):
    for f in names:
        files += 1
        raw = open(os.path.join(root, f), 'rb').read()
        if b'\0' in raw[:8192]:
            binary += 1  # a compiled public dropper: not text, matches by chance
            continue
        text = raw.decode('latin1').lower()
        # path names count too
        text += '\n' + os.path.join(root, f)[len(out):].lower()
        n = sum(1 for pat in patterns if pat.search(text))
        if n:
            hits += n
            found.append('%s: %d value(s)' % (os.path.relpath(os.path.join(root, f), out), n))
print('%d values checked, %d text files scanned (%d binary skipped), %d hits' % (len(vals), files - binary, binary, hits))
for line in found:
    print('  ' + line)
sys.exit(1 if hits else 0)
PY
)"
    rc=$?
    [ $rc -eq 0 ] && ok "(ii) no registry value in the output ($res)" || bad "(ii) registry values found in the output" "$res"
else
    echo "  skip (ii) signing-certs registries are not present (CI)"
fi

# (iii) paths: nothing a build or signing step leaves behind
badpaths="$(cd "$OUT" && find . -type f | grep -E '\.(pfx|cer|key|p12|b64)$|/(organization|elasticsearch)-registry\.json$|(^|/)build[^/]*/' | grep -v 'build_all.sh' || true)"
[ -z "$badpaths" ] && ok "(iii) no certificate, registry or build path" || bad "(iii) forbidden paths" "$badpaths"

# (k) the multi-stage sample builds and signs with a self-signed certificate, as
# the console makes them (osslsigncode verify exits 1 on those: the script must
# not read that as "no signature"). In a copy of the output, with a throwaway
# certificate made here. Needs go, openssl and a working osslsigncode.
multi="$(find "$OUT/tests_source" -mindepth 3 -maxdepth 3 -name build_all.sh -print -quit)"
if [ -z "$GO" ]; then
    echo "  skip (k) signed build: go is not installed"
elif ! command -v openssl >/dev/null 2>&1; then
    echo "  skip (k) signed build: openssl is not installed"
elif ! osslsigncode --version >/dev/null 2>&1; then
    echo "  skip (k) signed build: osslsigncode is missing or does not run"
elif [ -z "$multi" ]; then
    bad "(k) found a multi-stage sample (a test with build_all.sh)"
else
    SIGN="${TMP}/sign"
    mkdir -p "$SIGN"
    cp -R "$OUT" "${SIGN}/out"
    muuid="$(basename "$(dirname "$multi")")"
    mrel="${multi#"$OUT"/}"
    # The console's certificate: self-signed, end-entity, code signing.
    (umask 077 && openssl rand -hex 16 > "${SIGN}/pass.txt")
    if openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=make-template throwaway signing test" \
            -keyout "${SIGN}/key.pem" -out "${SIGN}/cert.pem" \
            -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=codeSigning' \
            -addext 'keyUsage=digitalSignature' >"${SIGN}/openssl.out" 2>&1 \
        && { openssl pkcs12 -export -legacy -inkey "${SIGN}/key.pem" -in "${SIGN}/cert.pem" \
                -out "${SIGN}/cert.pfx" -passout "file:${SIGN}/pass.txt" >>"${SIGN}/openssl.out" 2>&1 \
             || openssl pkcs12 -export -inkey "${SIGN}/key.pem" -in "${SIGN}/cert.pem" \
                -out "${SIGN}/cert.pfx" -passout "file:${SIGN}/pass.txt" >>"${SIGN}/openssl.out" 2>&1; }; then
        if (cd "${SIGN}/out" && env -u GOROOT PATH="$(dirname "$GO"):${PATH}" \
                F0_SIGN_CERT_PATH="${SIGN}/cert.pfx" F0_SIGN_CERT_PASS_FILE="${SIGN}/pass.txt" \
                GOOS=windows GOARCH=amd64 CGO_ENABLED=0 bash "$mrel" </dev/null) >"${SIGN}/build.out" 2>&1; then
            exe="$(dirname "${SIGN}/out/${mrel}")/build/${muuid}/${muuid}.exe"
            stages="$(grep -c '^  signed: .*-T[0-9.]*\.exe$' "${SIGN}/build.out")"
            verify="$( (osslsigncode verify -in "$exe" 2>&1 || true) )"
            if [ -f "$exe" ] && printf '%s\n' "$verify" | grep -q 'Calculated message digest' \
                && printf '%s\n' "$verify" | grep -q 'make-template throwaway signing test' \
                && [ "$stages" -ge 1 ]; then
                ok "(k) multi-stage sample builds and signs with a self-signed certificate (${stages} stage(s) + orchestrator)"
            else
                bad "(k) signed build: no signature on the orchestrator or its stages" "$(tail -n 10 "${SIGN}/build.out")" "$(printf '%s\n' "$verify" | head -n 10)"
            fi
        else
            bad "(k) multi-stage sample builds with a self-signed certificate" "$(tail -n 15 "${SIGN}/build.out")"
        fi
    else
        bad "(k) make a throwaway certificate" "$(tail -n 10 "${SIGN}/openssl.out")"
    fi
    rm -rf "$SIGN"
fi

# (j) fingerprint guard, opt-in (TEMPLATE_FINGERPRINT_GUARD=1): the change under
# review must touch no input of the test version fingerprints. A change that
# legitimately does (utils/codesign, a kit update) must not fail every run, so
# this is for the review that promises it touches none. With the opt-in, a
# missing base ref is a failure.
if [ "${TEMPLATE_FINGERPRINT_GUARD:-}" = "1" ]; then
    base=""
    if git -C "$REPO" rev-parse --verify --quiet origin/main >/dev/null; then base=origin/main
    elif git -C "$REPO" rev-parse --verify --quiet main >/dev/null; then base=main; fi
    if [ -z "$base" ]; then
        bad "(j) neither origin/main nor main exists (fetch the base branch)"
    else
        # A git error (no merge base in a shallow clone, ...) fails the check:
        # empty output from a failed diff would read as "no change".
        if touched="$(git -C "$REPO" diff --name-only "${base}...HEAD" -- tests_source preludeorg-libraries utils/resolve_org.sh utils/codesign 2>"${TMP}/guard.err")"; then
            [ -z "$touched" ] && ok "(j) no fingerprint input changed against ${base}" || bad "(j) fingerprint inputs changed against ${base}" "$touched"
        else
            bad "(j) git diff against ${base} failed (fetch the full history)" "$(head -n 5 "${TMP}/guard.err")"
        fi
    fi
else
    echo "  skip (j) fingerprint guard (set TEMPLATE_FINGERPRINT_GUARD=1)"
fi

# optional: the ProjectAchilles offline check
if [ -n "${ACHILLES_CLI:-}" ]; then
    # shellcheck disable=SC2086
    if res="$(cd "$TMP" && $ACHILLES_CLI tests validate "$OUT" 2>&1)"; then
        echo "$res" | grep -q '2 tests\? checked' && ok "achilles tests validate: 2 tests, no finding" || bad "achilles tests validate output" "$res"
    else bad "achilles tests validate exits 0" "$res"; fi
else
    echo "  skip achilles tests validate (ACHILLES_CLI not set)"
fi

echo
echo "passed: ${PASS}  failed: ${FAIL}"
[ "$FAIL" -eq 0 ]
