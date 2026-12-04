#!/usr/bin/env bash
# Create a new test by copying an existing one under a fresh UUID.
#
# Usage: scripts/new-test.sh [--root <repo>] <category> <from-uuid> ["Test name"]
#
#   <category>   cyber-hygiene, intel-driven, mitre-top10 or phase-aligned
#   <from-uuid>  the test to copy (any category)
#   "Test name"  optional: written to the NAME: line of the metadata header
#                and to the first "# " heading of README.md
#   --root       the repository root, the folder holding tests_source/
#                (default: the folder above this script's folder)
#
# Same rules as `achilles tests new <category> --from <uuid> [--name ...]`
# (ProjectAchilles CLI). Keep the two identical:
#   1. the category must be a known one; the source must be a UUID and a test
#      folder of tests_source/; a flat library (tests directly in
#      tests_source/, no category folder) is refused;
#   2. the new UUID is random; tests_source/<category>/<new-uuid> must not exist;
#   3. only regular files and folders are copied; a symbolic link (or any other
#      special file) anywhere in the source, a skipped build/ folder included,
#      stops the command before anything is written; build outputs are skipped
#      and listed: a file named
#      <from-uuid> or <from-uuid>.exe, any build/ folder, any file with a NUL
#      byte in its first 8 KB;
#   4. every path segment and every file's text has <from-uuid> (any case)
#      replaced by the new UUID; a name may not contain a line break or "*/"
#      (checked before surrounding white space is trimmed); the NAME: label
#      keeps its spelling and spacing, only its value is replaced;
#   5. tests_source/ and tests_source/<category> must be real folders when they
#      exist (a link or a file is refused before anything is written; a missing
#      category folder is created); the copy is written to a temporary
#      folder beside the target, then renamed into place, so a failure leaves
#      no half-written test; the new folder gets the source folder's
#      permissions; the UUID replacement is byte-safe on text that is not
#      UTF-8;
#   6. prints the new folder, then runs `achilles tests validate` on it when
#      the CLI is installed (its warnings do not fail this command).

set -euo pipefail

CATEGORIES=(cyber-hygiene intel-driven mitre-top10 phase-aligned)
UUID_RE='^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$'

die() {
    echo "new-test: $*" >&2
    exit 1
}

usage() {
    sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
}

ROOT=""
ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --root)
            [ $# -ge 2 ] || die "--root needs a value"
            ROOT="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            ARGS+=("$@")
            break
            ;;
        -*)
            die "unknown option: $1"
            ;;
        *)
            ARGS+=("$1")
            shift
            ;;
    esac
done

if [ ${#ARGS[@]} -lt 2 ] || [ ${#ARGS[@]} -gt 3 ]; then
    usage >&2
    exit 2
fi
CATEGORY="${ARGS[0]}"
FROM="${ARGS[1]}"
NAME=""
HAS_NAME=false
if [ ${#ARGS[@]} -eq 3 ]; then
    NAME="${ARGS[2]}"
    HAS_NAME=true
fi

if [ -z "$ROOT" ]; then
    ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fi

# ---- Rule 1: category, source UUID, name ------------------------------------
known=false
for c in "${CATEGORIES[@]}"; do
    [ "$CATEGORY" = "$c" ] && known=true
done
$known || die "unknown category '$CATEGORY' (one of: ${CATEGORIES[*]})"

[[ "$FROM" =~ $UUID_RE ]] || die "'$FROM' is not a test UUID"
FROM_LC="$(printf '%s' "$FROM" | tr 'A-F' 'a-f')"

if $HAS_NAME; then
    # Same as the CLI: a line break or "*/" is refused as given (before the
    # trim, so "Name<newline>" is refused too), then surrounding white space
    # is trimmed and a blank name is refused.
    case "$NAME" in
        *$'\n'*|*$'\r'*) die "the test name may not contain a line break" ;;
        *'*/'*) die "the test name may not contain '*/' (it would end the metadata header comment)" ;;
    esac
    NAME="${NAME#"${NAME%%[![:space:]]*}"}"
    NAME="${NAME%"${NAME##*[![:space:]]}"}"
    [ -n "$NAME" ] || die "the test name is empty (a blank name is refused)"
fi

SOURCE_ROOT="${ROOT}/tests_source"
[ -L "$SOURCE_ROOT" ] && die "${SOURCE_ROOT} is a symbolic link, not a real folder"
[ -d "$SOURCE_ROOT" ] || die "no tests_source/ folder in ${ROOT}"

is_real_dir() {
    [ -d "$1" ] && [ ! -L "$1" ]
}

lower() {
    printf '%s' "$1" | tr 'A-Z' 'a-z'
}

# The console lists tests from the category folders when at least one of
# them is a real folder, else from tests_source/ itself (a flat library).
categorical=false
for c in "${CATEGORIES[@]}"; do
    if is_real_dir "${SOURCE_ROOT}/${c}"; then categorical=true; fi
done
$categorical || die "tests_source/ has no category folder (a flat library): creating one would hide the tests that sit directly in tests_source/ from the console. Move them into category folders first."

SOURCE_DIR=""
for c in "${CATEGORIES[@]}"; do
    is_real_dir "${SOURCE_ROOT}/${c}" || continue
    for entry in "${SOURCE_ROOT}/${c}"/*; do
        name="$(basename "$entry")"
        [[ "$name" =~ $UUID_RE ]] || continue
        is_real_dir "$entry" || continue
        if [ "$(lower "$name")" = "$FROM_LC" ]; then
            SOURCE_DIR="$entry"
            break 2
        fi
    done
done
[ -n "$SOURCE_DIR" ] || die "no test $FROM in ${SOURCE_ROOT}"

# ---- Rule 2: new UUID, free target -------------------------------------------
if [ -r /proc/sys/kernel/random/uuid ]; then
    NEW="$(cat /proc/sys/kernel/random/uuid)"
elif command -v uuidgen >/dev/null 2>&1; then
    NEW="$(uuidgen)"
else
    die "cannot make a UUID: neither /proc/sys/kernel/random/uuid nor uuidgen is available"
fi
NEW="$(lower "$NEW")"
[[ "$NEW" =~ $UUID_RE ]] || die "generated value is not a UUID: $NEW"

CATEGORY_DIR="${SOURCE_ROOT}/${CATEGORY}"
if [ -e "$CATEGORY_DIR" ] || [ -L "$CATEGORY_DIR" ]; then
    is_real_dir "$CATEGORY_DIR" || die "${CATEGORY_DIR} is not a real folder (a link or a file)"
fi
TARGET="${CATEGORY_DIR}/${NEW}"
if [ -e "$TARGET" ] || [ -L "$TARGET" ]; then
    die "${TARGET} already exists"
fi

# ---- Rule 3: refuse links and special files, list what is skipped ------------
special="$(find "$SOURCE_DIR" -mindepth 1 \( -type l -o \! \( -type f -o -type d \) \) -print -quit)"
[ -z "$special" ] || die "${special#"$SOURCE_DIR"/} is a symbolic link or special file: nothing copied"

# A case-insensitive pattern for the source UUID (hex digits and hyphens only,
# so it needs no escaping), usable with any sed.
PATTERN=""
for ((i = 0; i < ${#FROM_LC}; i++)); do
    ch="${FROM_LC:i:1}"
    case "$ch" in
        [a-f]) PATTERN+="[${ch}$(printf '%s' "$ch" | tr 'a-f' 'A-F')]" ;;
        *) PATTERN+="$ch" ;;
    esac
done

has_nul() {
    local all clean
    all="$(head -c 8192 "$1" | wc -c)"
    clean="$(head -c 8192 "$1" | tr -d '\000' | wc -c)"
    [ "$all" -ne "$clean" ]
}

SKIPPED=()
FILES=()
DIRS=()
while IFS= read -r -d '' path; do
    rel="${path#"$SOURCE_DIR"/}"
    base="$(basename "$rel")"
    # Inside a skipped build/ folder: already listed with the folder.
    case "/$(dirname "$rel")/" in
        */build/*) continue ;;
    esac
    if [ -d "$path" ]; then
        if [ "$base" = "build" ]; then
            SKIPPED+=("${rel}/")
        else
            DIRS+=("$rel")
        fi
        continue
    fi
    base_lc="$(lower "$base")"
    if [ "$base_lc" = "$FROM_LC" ] || [ "$base_lc" = "${FROM_LC}.exe" ] || has_nul "$path"; then
        SKIPPED+=("$rel")
        continue
    fi
    FILES+=("$rel")
done < <(find "$SOURCE_DIR" -mindepth 1 -print0 | LC_ALL=C sort -z)

# ---- Rules 4 and 5: copy into a temporary folder, rewrite, rename -----------
mkdir -p "$CATEGORY_DIR"
TMP="$(mktemp -d "${CATEGORY_DIR}/.new-test.XXXXXX")"
cleanup_tmp() {
    if [ -n "${TMP:-}" ] && [ -d "$TMP" ]; then
        rm -rf "$TMP"
    fi
}
trap cleanup_tmp EXIT

rename_path() {
    printf '%s\n' "$1" | LC_ALL=C sed "s/${PATTERN}/${NEW}/g"
}

for rel in ${DIRS[@]+"${DIRS[@]}"}; do
    mkdir -p "${TMP}/$(rename_path "$rel")"
done
for rel in ${FILES[@]+"${FILES[@]}"}; do
    dest="${TMP}/$(rename_path "$rel")"
    mkdir -p "$(dirname "$dest")"
    # LC_ALL=C: byte-safe on text that is not UTF-8.
    LC_ALL=C sed "s/${PATTERN}/${NEW}/g" "${SOURCE_DIR}/${rel}" > "$dest"
    # Keep the source's permissions (an executable build_all.sh stays executable).
    if [ -x "${SOURCE_DIR}/${rel}" ]; then chmod +x "$dest"; fi
done

if $HAS_NAME; then
    main_go="${TMP}/${NEW}.go"
    if [ -f "$main_go" ]; then
        # The first NAME: line inside the first /* ... */ comment.
        TEST_NAME="$NAME" LC_ALL=C awk '
            BEGIN { name = ENVIRON["TEST_NAME"]; state = 0; done = 0 }
            {
                line = $0
                if (state == 0 && index(line, "/*") > 0) state = 1
                # Keep the label as written (indent, case, spacing after the
                # colon) and replace only the value, as the CLI does.
                if (state == 1 && !done && match(line, /^[ \t]*[Nn][Aa][Mm][Ee]:[ \t]*/)) {
                    line = substr(line, 1, RLENGTH) name
                    done = 1
                }
                if (state == 1 && index($0, "*/") > 0) state = 2
                print line
            }
            END { if (!done) exit 3 }
        ' "$main_go" > "${main_go}.tmp" && mv "${main_go}.tmp" "$main_go" \
            || { rm -f "${main_go}.tmp"; echo "new-test: warning: no NAME: line in the metadata header of ${NEW}.go" >&2; }
    else
        echo "new-test: warning: no ${NEW}.go: name not written to a metadata header" >&2
    fi
    readme="${TMP}/README.md"
    if [ -f "$readme" ]; then
        TEST_NAME="$NAME" LC_ALL=C awk '
            BEGIN { name = ENVIRON["TEST_NAME"]; done = 0 }
            { if (!done && /^# /) { print "# " name; done = 1 } else print }
            END { if (!done) exit 3 }
        ' "$readme" > "${readme}.tmp" && mv "${readme}.tmp" "$readme" \
            || { rm -f "${readme}.tmp"; echo "new-test: warning: no '# ' heading in README.md" >&2; }
    fi
fi

# The new folder gets the source folder's mode, not mktemp's private 0700.
if mode="$(stat -c '%a' "$SOURCE_DIR" 2>/dev/null)" || mode="$(stat -f '%Lp' "$SOURCE_DIR" 2>/dev/null)"; then
    chmod "$mode" "$TMP"
else
    die "cannot read the mode of ${SOURCE_DIR}"
fi

if [ -e "$TARGET" ] || [ -L "$TARGET" ]; then
    die "${TARGET} appeared while copying: nothing written"
fi
mv "$TMP" "$TARGET"
TMP=""

# ---- Rule 6: report -----------------------------------------------------------
echo "Created ${TARGET}"
echo "  from  ${SOURCE_DIR}"
if [ ${#SKIPPED[@]} -gt 0 ]; then
    echo "Skipped (build outputs, not copied):"
    for s in "${SKIPPED[@]}"; do echo "  $s"; done
fi
if command -v achilles >/dev/null 2>&1; then
    achilles tests validate "$TARGET" || true
else
    echo "Check it with: achilles tests validate \"${TARGET}\""
fi
