#!/bin/bash

# Coverage: cargo-llvm-cov needs rustup's LLVM tools component
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --locked


# Supply-chain checks
cargo install cargo-deny --locked
cargo install cargo-audit --locked
cargo install cargo-auditable --locked
