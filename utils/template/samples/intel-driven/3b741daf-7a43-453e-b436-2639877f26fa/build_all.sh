#!/usr/bin/env bash
# Build script of the multi-stage sample test.
#
# Sequence: build each stage -> sign it -> gzip it -> build the orchestrator
# (which embeds the .exe.gz files) -> sign the orchestrator -> remove the
# temporary stage files.
#
# Output: build/<uuid>/<uuid>.exe inside this test folder (ignored by git).
# ProjectAchilles runs this script from the repository root and picks the
# binary up from there.
#
# Signing, in this order:
#   1. F0_SIGN_CERT_PATH + F0_SIGN_CERT_PASS_FILE are set: sign with that
#      PFX. ProjectAchilles sets both to its active signing certificate when
#      it builds the test. Set them yourself to sign a local build.
#   2. signing-certs/organization-registry.json exists at the repository
#      root: sign with the certificate of the organization named by --org
#      (short name or UUID; default: the registry's default organization),
#      password read from signing-certs/.<certificateFile>.txt.
#   3. Neither: build UNSIGNED, with a warning. Fine for a compile check (CI),
#      not for real runs: unsigned stage binaries are easy targets for
#      generic antivirus signatures.
# Once a certificate is chosen, any signing failure stops the build: an
# unsigned stage is never embedded in a signed orchestrator.
#
# Usage: ./build_all.sh [--org <short-name|uuid>]

set -euo pipefail

TEST_UUID="3b741daf-7a43-453e-b436-2639877f26fa"

# "<technique>:<source file without .go>", in chain order.
STAGES=(
    "T1082:stage-T1082"
    "T1083:stage-T1083"
)

ORG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --org)
            [ $# -ge 2 ] || { echo "ERROR: --org needs a value" >&2; exit 2; }
            ORG="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "ERROR: unknown option: $1" >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEST_DIR="${SCRIPT_DIR}"
# tests_source/<category>/<uuid>/ is three levels below the repository root.
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
BUILD_DIR="${TEST_DIR}/build/${TEST_UUID}"

GOOS="${GOOS:-windows}"
GOARCH="${GOARCH:-amd64}"
export GOOS GOARCH
export CGO_ENABLED="${CGO_ENABLED:-0}"

if [ "$GOOS" != "windows" ]; then
    echo "ERROR: this test targets Windows (GOOS=windows), not ${GOOS}" >&2
    exit 1
fi
EXT=".exe"

# ------------------------------------------------------------------------------
# Signing configuration
# ------------------------------------------------------------------------------
SIGN_MODE="none"
SIGN_CERT=""
SIGN_PASS_FILE=""

if [ -n "${F0_SIGN_CERT_PATH:-}" ]; then
    SIGN_MODE="console"
    SIGN_CERT="${F0_SIGN_CERT_PATH}"
    SIGN_PASS_FILE="${F0_SIGN_CERT_PASS_FILE:-}"
elif [ -f "${PROJECT_ROOT}/signing-certs/organization-registry.json" ]; then
    if [ ! -f "${PROJECT_ROOT}/utils/resolve_org.sh" ]; then
        echo "ERROR: utils/resolve_org.sh not found: cannot read the organization registry" >&2
        exit 1
    fi
    # shellcheck source=/dev/null
    source "${PROJECT_ROOT}/utils/resolve_org.sh"
    if ! CERT_FILE="$(resolve_org_to_cert "${ORG}")" || [ -z "${CERT_FILE}" ]; then
        echo "ERROR: no certificate for organization '${ORG:-<default>}' in the registry" >&2
        exit 1
    fi
    SIGN_MODE="registry"
    SIGN_CERT="${PROJECT_ROOT}/signing-certs/${CERT_FILE}"
    SIGN_PASS_FILE="${PROJECT_ROOT}/signing-certs/.${CERT_FILE}.txt"
fi

if [ "$SIGN_MODE" != "none" ]; then
    if ! command -v osslsigncode >/dev/null 2>&1; then
        echo "ERROR: osslsigncode is not installed, but signing is configured (${SIGN_MODE})" >&2
        exit 1
    fi
    if [ ! -f "$SIGN_CERT" ]; then
        echo "ERROR: signing certificate not found: ${SIGN_CERT}" >&2
        exit 1
    fi
    if [ -z "$SIGN_PASS_FILE" ] || [ ! -f "$SIGN_PASS_FILE" ]; then
        echo "ERROR: certificate password file not found: ${SIGN_PASS_FILE:-<unset>}" >&2
        exit 1
    fi
fi

sign_binary() {
    local binary="$1"
    if [ "$SIGN_MODE" = "none" ]; then
        return 0
    fi
    local signed="${binary}.signed"
    rm -f "$signed"
    # -readpass: the password never appears on a command line.
    if ! osslsigncode sign -pkcs12 "$SIGN_CERT" -readpass "$SIGN_PASS_FILE" \
            -in "$binary" -out "$signed" >/dev/null; then
        echo "ERROR: signing $(basename "$binary") failed" >&2
        exit 1
    fi
    mv -f "$signed" "$binary"
    # `osslsigncode verify` exits 1 when the chain does not reach a trusted
    # root, as with the console's self-signed certificates: its exit status
    # is ignored, and the digest line proves the signature is there. Read
    # into a variable, not piped: under pipefail, grep -q closing the pipe
    # early could fail the check.
    local verify_out
    verify_out="$(osslsigncode verify -in "$binary" 2>&1 || true)"
    if ! grep -q "Calculated message digest" <<< "$verify_out"; then
        echo "ERROR: $(basename "$binary") has no signature after signing" >&2
        exit 1
    fi
    echo "  signed: $(basename "$binary")"
}

# Temporary stage files are removed however the script ends.
cleanup_temp() {
    local stage technique
    for stage in "${STAGES[@]}"; do
        technique="${stage%%:*}"
        rm -f "${TEST_DIR}/${TEST_UUID}-${technique}${EXT}" \
              "${TEST_DIR}/${TEST_UUID}-${technique}${EXT}.gz" \
              "${TEST_DIR}/${TEST_UUID}-${technique}${EXT}.signed"
    done
}
trap cleanup_temp EXIT

# ------------------------------------------------------------------------------
# Build
# ------------------------------------------------------------------------------
command -v go >/dev/null 2>&1 || { echo "ERROR: go is not installed" >&2; exit 1; }

echo "Building ${TEST_UUID} for ${GOOS}/${GOARCH} (signing: ${SIGN_MODE})"
if [ "$SIGN_MODE" = "none" ]; then
    echo "WARNING: no signing configured: the orchestrator and its stages are UNSIGNED" >&2
fi

cd "${TEST_DIR}"
go mod download

KIT_FILES=(test_logger.go "test_logger_${GOOS}.go" org_resolver.go)

echo "[1/4] Building, signing and compressing stages"
for stage in "${STAGES[@]}"; do
    technique="${stage%%:*}"
    source_file="${stage#*:}.go"
    binary="${TEST_UUID}-${technique}${EXT}"
    go build -trimpath -o "${binary}" "${source_file}" "${KIT_FILES[@]}"
    sign_binary "${TEST_DIR}/${binary}"
    gzip -9 -n -f -k "${binary}"
    echo "  built: ${binary}.gz"
done

echo "[2/4] Building the orchestrator"
mkdir -p "${BUILD_DIR}"
main_binary="${BUILD_DIR}/${TEST_UUID}${EXT}"
go build -trimpath -o "${main_binary}" "${TEST_UUID}.go" stage_launch.go "${KIT_FILES[@]}"

echo "[3/4] Signing the orchestrator"
sign_binary "${main_binary}"

echo "[4/4] Done"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${main_binary}"
else
    shasum -a 256 "${main_binary}"
fi
