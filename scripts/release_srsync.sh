#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

VERSION="${SRSYNC_VERSION:-$(awk -F '"' '/^version = / { print $2; exit }' Cargo.toml)}"
TARGET="${SRSYNC_TARGET:-$(rustc -vV | awk '/^host:/ { print $2 }')}"
STAGE="srsync-${VERSION}-${TARGET}"
STAGE_DIR="dist/${STAGE}"
ARCHIVE="dist/${STAGE}.tar.gz"
CHECKSUM="${ARCHIVE}.sha256"

require_command() {
    command -v "$1" >/dev/null 2>&1 || {
        printf 'required command is missing: %s\n' "$1" >&2
        exit 1
    }
}

for command in cargo rustc awk install tar; do
    require_command "${command}"
done
for command in cargo-deny cargo-audit cargo-auditable cargo-llvm-cov; do
    require_command "${command}"
done

if [[ -e "${STAGE_DIR}" || -e "${ARCHIVE}" || -e "${CHECKSUM}" ]]; then
    printf 'release artifact already exists; choose a new version/target or move it manually: %s\n' "${STAGE}" >&2
    exit 1
fi

cargo fmt --all --check
cargo deny --config scripts/deny.toml check
cargo audit
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release --locked
cargo llvm-cov --workspace --all-targets --fail-under-lines 80

# `cargo-auditable` embeds a machine-readable dependency inventory in the binary.
cargo auditable build --release --locked --target "${TARGET}"
BINARY="target/${TARGET}/release/srsync"
"${BINARY}" --version

if [[ "$(uname -s)" == "Darwin" && -n "${APPLE_CODESIGN_IDENTITY:-}" ]]; then
    require_command codesign
    codesign --force --options runtime --timestamp --sign "${APPLE_CODESIGN_IDENTITY}" "${BINARY}"
    codesign --verify --strict "${BINARY}"
fi

mkdir -p "dist"
mkdir "${STAGE_DIR}"
mkdir "${STAGE_DIR}/contrib"
install -m 0755 "${BINARY}" "${STAGE_DIR}/srsync"
cp LICENSE README.md "${STAGE_DIR}/"
cp -R contrib/systemd contrib/launchd "${STAGE_DIR}/contrib/"
tar -C dist -czf "${ARCHIVE}" "${STAGE}"

if [[ "$(uname -s)" == "Darwin" ]]; then
    require_command shasum
    (cd dist && shasum -a 256 "${STAGE}.tar.gz" > "${STAGE}.tar.gz.sha256")
else
    require_command sha256sum
    (cd dist && sha256sum "${STAGE}.tar.gz" > "${STAGE}.tar.gz.sha256")
fi

if [[ -n "${MINISIGN_SECRET_KEY:-}" ]]; then
    require_command minisign
    minisign -S -s "${MINISIGN_SECRET_KEY}" -m "${ARCHIVE}" -x "${ARCHIVE}.minisig"
    minisign -S -s "${MINISIGN_SECRET_KEY}" -m "${CHECKSUM}" -x "${CHECKSUM}.minisig"
elif [[ -n "${GPG_SIGNING_KEY:-}" ]]; then
    require_command gpg
    gpg --batch --yes --armor --detach-sign --local-user "${GPG_SIGNING_KEY}" "${ARCHIVE}"
    gpg --batch --yes --armor --detach-sign --local-user "${GPG_SIGNING_KEY}" "${CHECKSUM}"
else
    printf 'set MINISIGN_SECRET_KEY or GPG_SIGNING_KEY to sign release artifacts\n' >&2
    exit 1
fi

if [[ "$(uname -s)" == "Darwin" && -n "${APPLE_NOTARY_PROFILE:-}" ]]; then
    require_command xcrun
    ZIP="dist/${STAGE}.zip"
    ditto -c -k --keepParent "${STAGE_DIR}" "${ZIP}"
    xcrun notarytool submit "${ZIP}" --keychain-profile "${APPLE_NOTARY_PROFILE}" --wait
fi

if [[ "${CREATE_SIGNED_TAG:-0}" == "1" ]]; then
    require_command git
    git tag -s "v${VERSION}" -m "srsync ${VERSION}"
fi

printf 'release artifacts created in dist/%s (no commit or push was performed)\n' "${STAGE}"