#!/bin/bash

cd ..

# Step 1 — Bump the version
# Update version under [workspace.package] in Cargo.toml (all six crates inherit it via version.workspace = true), then refresh Cargo.lock:
cargo check --workspace

# Step 2 — Run the pre-release verification gate
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --release --locked

# Step 3 — Build and package the release archive
# Run the following on each target platform (or CI matrix job). Installing cargo-auditable (cargo install cargo-auditable --locked) is recommended so the released binary embeds a machine-readable dependency list (SBOM):

cargo-auditable
cargo install cargo-auditable --locked

VERSION="1.0.0"
TARGET="$(rustc -vV | awk '/^host:/ { print $2 }')"
STAGE="srsync-${VERSION}-${TARGET}"

# Build the release binary (use `cargo auditable build` if cargo-auditable is installed)
cargo build --release --locked --target "${TARGET}"
# cargo auditable build --release --locked --target "${TARGET}"

# Optional: strip debug line tables to reduce binary size
# strip "target/${TARGET}/release/srsync"

# Verify the binary runs and reports the expected version
"target/${TARGET}/release/srsync" --version

# Stage the executable, docs and service definitions
rm -rf "dist/${STAGE}"
mkdir -p "dist/${STAGE}/contrib"
install -m 0755 "target/${TARGET}/release/srsync" "dist/${STAGE}/srsync"
cp LICENSE README.md "dist/${STAGE}/"
cp -R contrib/systemd contrib/launchd "dist/${STAGE}/contrib/"

# Create the tarball and SHA-256 checksum
tar -C dist -czf "dist/${STAGE}.tar.gz" "${STAGE}"
(cd dist && sha256sum "${STAGE}.tar.gz" > "${STAGE}.tar.gz.sha256")
# On macOS (where sha256sum may not be installed):
# (cd dist && shasum -a 256 "${STAGE}.tar.gz" > "${STAGE}.tar.gz.sha256")


# Step 5 — Tag and publish
# Commit the version bump (Cargo.toml and Cargo.lock), create an annotated tag matching the release version, and push it:

git tag -a "v${VERSION}" -m "srsync ${VERSION}"
git push origin "v${VERSION}"