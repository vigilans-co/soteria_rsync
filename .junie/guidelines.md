# Junie Guidelines — srsync (Rust)

## Language and spelling
- Use **American English spelling only** in all output: code, identifiers, comments, doc comments,
  commit messages, documentation, log/error messages, and replies.
  - Examples: `color` (not colour), `behavior`, `initialize`, `authorization`, `analyze`,
    `prioritized`, `canceled`, `license` (noun and verb), `center`, `defense`, `catalog`, `gray`.
- When editing existing text that uses British spelling, convert it to American spelling,
  and update any Markdown anchors/links that depend on the changed headings.

## Project layout
- Cargo workspace with crates under `crates/`: `srsync-proto`, `srsync-delta`, `srsync-fs`,
  `srsync-net`, `srsync-engine`, `srsync-cli` (produces the single `srsync` binary).
- Design reference: `docs/ARCHITECTURE.md`; threat model: `docs/THREAT_MODEL_STRIDE.md`;
  user docs: `README.md`. Keep them consistent with code changes.
- Do not change the wire protocol (`srsync-proto`) without noting client/server compatibility.

## Build, lint, test
- Zero warnings: `cargo clippy --workspace --all-targets -- -D warnings` must pass.
- Format with `cargo fmt --all`.
- Tests: `cargo test --workspace`. Keep line coverage at or above 80% (`cargo llvm-cov`).
- Add or update tests with every behavior change; write a failing reproduction test for bugs.

## Rust coding conventions
- Edition and toolchain per `Cargo.toml`; follow `rustfmt` defaults and idiomatic Rust API guidelines.
- No `unsafe` outside `srsync-fs` (`unsafe_code` is denied elsewhere); every `unsafe` block needs a
  `// SAFETY:` comment.
- No `unwrap()`/`expect()` outside tests; propagate errors with `?`.
- Errors: `thiserror` for library crates, `anyhow` with `.context(...)` in the CLI. Error messages
  are lowercase, without trailing punctuation.
- Prefer borrowing (`&str`, `&[u8]`, `&Path`) over owned arguments; avoid needless `clone()`.
- Keep functions small and focused; prefer enums and newtypes over boolean flags and raw integers.
- Async code uses `tokio`; never block inside async tasks (use `spawn_blocking` or dedicated
  threads); make long-running loops cancellable via the cancellation token.
- Use `tracing` for logging, never `println!` for diagnostics; do not log secrets or key material.
- Treat all peer-supplied data as hostile: validate names and paths, and keep all filesystem access
  fd-relative through `SafeRoot`.
- Public items get `///` doc comments; match the surrounding comment density.
- Add dependencies sparingly; keep `Cargo.lock` committed; do not introduce `ring`.

## Platforms
- Code must build on Linux and macOS; isolate platform-specific code with `#[cfg(target_os = ...)]`.

## Git
- Never commit or push unless explicitly asked. Do not stage `.idea/` or `target/`.
