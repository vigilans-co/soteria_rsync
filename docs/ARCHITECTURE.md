# soteria_rsync — Architecture

| | |
|---|---|
| **Status** | Implemented reference architecture; deployment behavior and deferred items are tracked in §19 and `THREAT_MODEL_STRIDE.md`. |
| **Binary** | `srsync` (one executable: client, daemon and key tooling) |
| **Platforms** | Linux (x86_64, aarch64) and macOS (Apple Silicon, Intel) |
| **Input** | [`INITIAL_ANALYSIS.md`](INITIAL_ANALYSIS.md) |
| **Audience** | Maintainers and implementers. Sections 18–19 record the original milestone plan and current verification limits. |

`srsync` is a file synchronizer in the spirit of `rsync`: it makes a destination tree equal to a
source tree while sending as little data as possible. It is **not** a clone. It keeps the handful of
`rsync` flags people actually type, drops SSH and the 1996 wire protocol, and replaces them with
QUIC, hybrid post-quantum TLS 1.3, content-defined chunking and BLAKE3.

---

## 0. How to read this document

* **Normative words.** MUST / MUST NOT / SHOULD are used in the RFC 2119 sense. Anything stated
  with MUST is part of the contract and has (or needs) a test.
* **Code snippets** come in two kinds, and each one is labeled:
  * **`[verified]`** — compiled and executed on 2026-12-09 against the exact crate versions in
    §4.2 (Linux x86_64, rustc 1.100.1). Copy these; their API usage is known to be correct.
  * **`[sketch]`** — shows the intended shape (types, signatures, control flow). Names and
    signatures are normative; bodies are illustrative and were not compiled.
* **Decisions** are numbered `D1…` in §2 and referenced from the text. Do not silently reverse one:
  if implementation shows a decision is wrong, change the decision record first.
* **Appendix A** collects every default and limit in one table. If a number in the prose and the
  appendix ever disagree, the appendix wins.

---

## 1. Goals, non-goals and principles

### 1.1 Goals

1. **Correct first.** After a successful run the destination is byte-identical to the source for
   every transferred file, proven by a 256-bit hash, and files are replaced atomically.
2. **Fast where rsync is slow.** Millions of small files, high-latency or lossy WAN links, and
   large files with small changes.
3. **Quantum-safe by default.** Confidentiality always uses hybrid `X25519MLKEM768`; identities
   default to ML-DSA-65. No dependency on OpenSSH or any external binary.
4. **One self-contained binary, two platforms.** Same protocol and feature set on Linux and
   macOS, including syncing *between* them (case folding, Unicode normalization, uid/gid mapping).
5. **Observable.** A progress display that is on by default, a verbose/debug mode that explains
   every decision, and an end-of-run statistics report that quantifies the gain and names the
   bottleneck.
6. **Operable.** Runs as a `systemd` or `launchd` service with a small TOML file, SSH-like key
   files, reload on `SIGHUP`, and conventional exit codes.

### 1.2 Non-goals (v1)

* Flag-for-flag or wire compatibility with GNU rsync. `srsync` cannot talk to `rsync`.
* Windows.
* Remote-to-remote copies (third-party transfer), NAT hole punching, relay servers.
* ACLs, device nodes, FIFOs, sockets, sparse-file preservation, `--inplace`, `--backup`,
  `--link-dest`, batch files. These are detected and reported, never silently mangled.
* A persistent chunk store or cross-file deduplication (the design leaves room for it, §19).
* `io_uring`. The I/O layer is built so it can be added behind a trait (§9.5).

### 1.3 Principles

* **Sync code does the work, async code moves bytes.** Hashing, chunking, compression and file
  I/O run on ordinary threads with ordinary `Read`/`Write`. Tokio tasks only pump bytes between
  QUIC streams and bounded channels. This keeps the hot path testable without a runtime.
* **Everything is bounded.** Every queue has a capacity, every frame a maximum size, every count
  from the peer a limit. Backpressure propagates from the slowest stage to the source.
* **The peer is untrusted input**, even after authentication. Paths, lengths and counts received
  from the network are validated before use.
* **One mechanism per concern.** One event stream feeds progress, verbose output and statistics.
  One delta mechanism serves changed files, `--checksum` and resume.
* **Platform differences live in one crate** (`srsync-fs`). Protocol and engine are portable.

---

## 2. Decision log

| # | Decision | Rationale | Alternatives rejected |
|---|---|---|---|
| D1 | QUIC via **`quinn` 0.11** on tokio. | Most mature pure-Rust QUIC; `quinn-udp` already abstracts GSO/GRO (Linux) and batching (macOS). | `s2n-quic` (heavier build, smaller ecosystem). |
| D2 | TLS via **`rustls` 0.23 + `aws-lc-rs`**, TLS 1.3 only, key exchange restricted to **`X25519MLKEM768`**. No classical fallback. | Both ends are ours, so there is nobody to be backward compatible with. Restricting the group list makes "was this session PQ-protected?" true by construction. | Offering `X25519` as fallback (downgrade surface, weaker claim). |
| D3 | **Identity = one signing key per party**, default **ML-DSA-65**, alternative **Ed25519**. Presented in a throw-away self-signed X.509 certificate; trust is by **SHA-256 fingerprint of the SubjectPublicKeyInfo**. | SSH-like mental model (`known_hosts`, `authorized_keys`), no CA, no expiry to manage. Fingerprint pinning makes trust files short regardless of key size. ML-DSA-65 verified working end-to-end with the pinned crates. | PAKE bootstrap (extra protocol), CA-signed certs (operational burden), raw public keys RFC 7250 (immature support through quinn). |
| D4 | **Mutual authentication is mandatory.** The server rejects unknown client keys inside the TLS handshake. | Smallest pre-auth attack surface; unauthenticated peers never reach the protocol parser. | App-layer auth after the handshake. |
| D5 | **No 0-RTT.** | 0-RTT data is replayable; a sync request is not idempotent enough (`--delete`). Resumption with 1-RTT is still allowed. | 0-RTT for read-only pulls (later, maybe). |
| D6 | **Receiver-driven transfers.** The sender streams the file list; the receiver decides and *requests* each file on its own bidirectional stream. | Maps one file to one QUIC stream: no head-of-line blocking, natural concurrency limit, per-file cancellation. Same flow whether the receiver is the client or the server. | Sender-driven push (needs an extra negotiation round trip per file). |
| D7 | **FastCDC (v2020) + BLAKE3** replaces rsync's rolling checksum. Chunk identity = BLAKE3 truncated to 128 bit; file integrity = full BLAKE3-256 of the content. | Insert/delete resilient, single pass, SIMD speed, cryptographic integrity. Verified in a reference implementation (§8.6). | Rolling Adler-32 + MD5 (weak, two passes), fixed-size blocks (no shift resistance). |
| D8 | **Always rebuild into a temp file, verify, then `rename`.** Reflink-and-patch is an optimization added later behind the same verification. | A reader of the destination never sees a half-written file; a crash never corrupts the old version. | In-place update by default. |
| D9 | **Small files are batched**: many files per stream. | Removes the per-file round trip that dominates rsync on small-file trees. | One stream per file for everything. |
| D10 | **Module-rooted remote paths** (`host:module/path`), as in rsync daemon mode. The first component of every remote path is the name of a directory the daemon's administrator exported; the rest is relative to it. Fully specified in §3.3. | There is no login shell and no remote user, so nothing else would bound what a key can reach. A key is granted access to named directory roots; confinement is enforced with fd-relative, no-follow path resolution. | Arbitrary absolute remote paths (`host:/any/path`): they would need per-key Unix accounts or a path ACL language to be safe. |
| D11 | **Sensible defaults instead of rsync's.** A bare `srsync src/ dst/` is recursive and preserves symlinks, permissions and mtimes (`-rlpt`). `-a` adds owner and group. | rsync without `-a` silently produces a destination that re-transfers on the next run. | Mirroring rsync's bare defaults. |
| D12 | **rsync-style filter rules** (`--exclude`/`--include`, ordered, first match wins). | The muscle memory worth keeping. | gitignore semantics (last match wins) as the primary model. |
| D13 | **`postcard` for message bodies, hand-written length-prefixed framing, raw bytes for file data.** | Compact varint encoding with a stable 1.0 wire format; file data never passes through serde. | protobuf (build step), bincode (format churn across majors). |
| D14 | **Blocking file I/O on threads** (`pread`/`pwrite`), no `mmap`, no `io_uring` in v1. | Identical on both platforms; `mmap` turns a concurrent truncate into `SIGBUS`; `tokio-uring` has been unmaintained since 2024. | `mmap` reads, `tokio-uring`. |
| D15 | **Events are data.** Engine code emits serializable `Event`s; the remote side forwards them. Progress, verbose output and statistics are three consumers of the same stream. | The UI is identical for push and pull even though decisions are made on different machines. | Separate ad-hoc progress messages per direction. |
| D16 | Default port **UDP 8730**, ALPN **`srsync/1`**. | 873 is rsync's TCP port; 8730 is unprivileged and easy to remember. | 873/udp (privileged), 4433 (collides with QUIC demos). |
| D17 | Congestion control **CUBIC** by default, **BBR** selectable. | quinn's BBR is still marked experimental; make it one flag away and decide the default with benchmarks (§17). | BBR by default without data. |

---

## 3. System overview

### 3.1 Processes and roles

There is one executable. `srsync SRC… DEST` is the **client**; `srsync serve` is the **daemon**.
The client always initiates the connection. Independently of who connected, each session has a
**sender** (owns the source tree) and a **receiver** (owns the destination tree):

| Command | Client role | Daemon role |
|---|---|---|
| `srsync local/ host:mod/dir/` (push) | sender | receiver |
| `srsync host:mod/dir/ local/` (pull) | receiver | sender |
| `srsync a/ b/` (local) | both, in one process, connected by an in-memory link | — |

Engine code is written against roles, never against "client" or "server". The only
client-specific code is connection setup, the terminal UI and the final report; the only
daemon-specific code is the accept loop, authorization and service integration.

```
                 client host                                         daemon host
 ┌───────────────────────────────────────┐          ┌───────────────────────────────────────┐
 │ srsync (CLI)                          │          │ srsync serve                          │
 │  ┌────────────┐   ┌────────────────┐  │          │  ┌────────────────┐  ┌────────────┐   │
 │  │ Reporters  │◄──│   Event hub    │◄─┼── E ─────┼──│  Event sink    │  │ Authorizer │   │
 │  │ progress   │   └───────▲────────┘  │          │  └───────▲────────┘  │ modules    │   │
 │  │ verbose    │           │           │          │          │           └─────┬──────┘   │
 │  │ stats      │   ┌───────┴────────┐  │          │  ┌───────┴────────┐        │          │
 │  └────────────┘   │  Role engine   │  │◄── C ───►│  │  Role engine   │◄───────┘          │
 │                   │ (sender or     │  │─── L ───►│  │ (receiver or   │                   │
 │                   │  receiver)     │  │◄══ T×N ═►│  │  sender)       │                   │
 │                   └───────┬────────┘  │          │  └───────┬────────┘                   │
 │                   ┌───────┴────────┐  │   QUIC   │  ┌───────┴────────┐                   │
 │                   │  srsync-fs     │  │  TLS 1.3 │  │  srsync-fs     │                   │
 │                   └───────┬────────┘  │  ML-KEM  │  └───────┬────────┘                   │
 └───────────────────────────┼───────────┘          └──────────┼────────────────────────────┘
                        source tree                       destination tree

   C  control stream (bidirectional, opened by the client)
   L  file-list stream (unidirectional, opened by the sender; drawn here for a push)
   E  event stream (unidirectional, daemon → client)
   T  transfer streams (bidirectional, opened by the receiver, one per large file or batch)
```

### 3.2 Life of a session

```
client                                                    daemon
  │ ── QUIC Initial (ClientHello, X25519MLKEM768 share) ──► │   address validation (Retry) if enabled
  │ ◄─ ServerHello, cert(host key), CertificateVerify ───── │   client checks fingerprint (known_hosts / TOFU)
  │ ── cert(client key), CertificateVerify, Finished ─────► │   daemon checks fingerprint (authorized_keys)
  │                                                         │
  │ ══ C: Hello{direction, module, path, options} ════════► │   authorize module, apply policy
  │ ◄═ C: HelloAck{caps, session_id, limits} ══════════════ │
  │                                                         │
  │      sender ── L: Dir, Dir, Dir, … End ──► receiver     │   list is streamed while it is being walked
  │      receiver compares each directory as it arrives     │
  │      receiver ── T: Request ──► sender                  │   up to --jobs streams in flight
  │      receiver ◄── T: Header, Data/Copy…, End ── sender  │
  │      receiver: verify hash, rename, set metadata        │
  │ ◄═ E: Progress / Itemize / Log (daemon → client) ══════ │
  │                                                         │
  │      receiver ── C: Finished{stats} ──► sender          │   after deletes and directory metadata
  │      receiver ◄── C: FinishedAck{stats} ── sender       │
  │ ── CONNECTION_CLOSE(0) ───────────────────────────────► │
  ▼ print report, exit                                      ▼ log session summary
```

### 3.3 Modules and module-rooted remote paths

This section explains decision D10 from end to end: what a module is, why remote paths start
with one, and what happens to such a path between the command line and the system call. The
sections it points to (3.3.7) hold the code and the exact tables.

#### 3.3.1 Definitions

* A **module** is a directory on the daemon's host that the administrator has exported under a
  name, together with the list of keys that may use it and a small policy (`read_only`,
  `allow_delete`). Modules exist only in the daemon's configuration file (§13.2).
* A **module-rooted remote path** is a remote path whose first component is a module name and
  whose remainder is interpreted relative to that module's directory. It is the *only* kind of
  remote path `srsync` has.

```
   nas.example.net:backup/photos/2026/
   └──────┬──────┘ └─┬──┘ └────┬─────┘
        host       module     path inside the module (may be empty)

   /etc/srsync/srsyncd.toml on nas.example.net        what the daemon opens
   ┌──────────────────────────────────────────┐
   │ [[module]]                               │
   │ name  = "backup"                         │       /srv/backup/photos/2026/
   │ path  = "/srv/backup"                    │ ───►  └────┬────┘ └────┬─────┘
   │ allow = ["alice@laptop", "ci-runner"]    │        module.path   client's path, resolved
   └──────────────────────────────────────────┘        (trusted)     one component at a time,
                                                                     never following a symlink
```

The client knows the name `backup` and nothing else. It never learns `/srv/backup`, and there is
no syntax with which it could name `/etc` or `/srv/other`.

#### 3.3.2 Why modules

| | rsync over SSH | rsync daemon | `srsync` |
|---|---|---|---|
| The client is | a Unix user on the server | anonymous, or a name in a secrets file | a key, identified by fingerprint, labeled with a name |
| A remote path names | any path that user can reach | `module/path` | `module/path` |
| What bounds the client | the Unix permissions of that user | the module directory (optionally `chroot`) | the module directory, the module's `allow` list and policy, and the permissions of the daemon's account |

`srsync` has no SSH underneath it, so there is no login, no shell and no remote user whose
permissions could bound a client. A client is only a key. Something has to state what each key
may touch, and the module is that statement: a short, auditable list in one file, written by the
administrator, that no protocol message can change.

#### 3.3.3 The layers a request passes

| # | Layer | Question | Decided by | When | On failure |
|---|---|---|---|---|---|
| 1 | Authentication | Is this key known at all? | `authorized_keys` | inside the TLS handshake (§5.7) | handshake rejected, exit 5 |
| 2 | Authorization | May this key use this module? | the module's `allow` list | on `Hello` (§13.3) | `module not available`, exit 5 — the same answer whether the module is missing or forbidden |
| 3 | Policy | May it do *this* in the module? | `read_only`, `allow_delete` | on `Hello` (§13.3) | `module is read-only` / `--delete is not allowed on this module`, exit 5 |
| 4 | Confinement | Does every path stay inside the module? | `SafeRoot` (§9.2) | on every filesystem access of the session | the offending path fails; nothing outside the module is opened |
| 5 | Operating system | May the daemon's account do it? | Unix permissions, the service sandbox (§13.4) | on every system call | ordinary I/O error for that entry |

Layers 1–3 are evaluated before the session touches the filesystem. Layer 4 is not a check that
runs once; it is the only way the session can reach the filesystem at all.

#### 3.3.4 One request, end to end

`alice@laptop` runs `srsync -a --delete ~/photos/ nas:backup/photos/2026/`:

1. **Parse (client, §12.2).** `~/photos/` contains a `/` before any `:` → local.
   `nas:backup/photos/2026/` → remote: host `nas`, module `backup`, path `photos/2026`,
   trailing slash. The path is normalized lexically (`//` and `.` removed); a `..` component, a
   leading `/`, or a missing module name is a usage error (exit 1) before any packet is sent.
2. **Connect (§5, §6).** `nas` is looked up in `config.toml`, then in DNS. Mutual authentication
   completes; the daemon now knows the session belongs to the key named `alice@laptop`.
3. **Ask (§7.3).** The client sends
   `Hello { direction: Push, module: "backup", paths: [{ path: b"photos/2026", trailing_slash: true }], options: { delete: true, … } }`.
4. **Authorize (daemon, §13.3).** The daemon re-validates the syntax of the module name and the
   path (it does not trust the client's normalization), finds the module, finds `alice@laptop`
   in its `allow` list, and checks the policy: a push needs `read_only = false`, `--delete`
   needs `allow_delete = true`.
5. **Open the root (§9.2).** The daemon opens `/srv/backup` once and keeps the directory file
   descriptor in a `SafeRoot` for the lifetime of the session.
6. **Resolve the path (§9.2, §13.3).** Starting from that descriptor:
   `openat("photos", O_NOFOLLOW)`, then `fstatat("2026", AT_SYMLINK_NOFOLLOW)`; `2026` is
   created if it is missing. A symlink in the way is an error, not a redirect.
7. **Run (§8).** `HelloAck` is sent and the engine starts as the receiver with a `DestSpec` made
   of that root and that relative path. Every name that later arrives in the file list is a
   single path component, resolved relative to a directory descriptor below the root.
8. **Report.** Everything the daemon tells the client names paths as `backup/photos/2026/…`.
   Only the daemon's own log shows `/srv/backup`.

A pull (`srsync nas:backup/photos/2026/ ~/photos/`) is the same up to step 6; the daemon then
runs as the sender with one `SourceSpec` per requested path, and step 4 requires neither
`read_only = false` nor `allow_delete`.

#### 3.3.5 Rules (normative)

1. Every remote operand names exactly one module. A session is bound to one module from `Hello`
   until it ends; there is no message that changes it. Several remote sources of one command
   MUST name the same host, port and module.
2. A module name matches `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` and is compared byte for byte
   (case-sensitive).
3. The path inside a module is relative, `/`-separated, and consists of components that each
   satisfy §7.7 (not empty, not `.`, not `..`, no NUL, at most 1,024 bytes). The empty path is
   the module's root directory. The client normalizes what the user typed; the daemon accepts
   only the normal form and answers anything else with `Abort{Protocol}`.
4. The daemon MUST NOT follow a symlink on behalf of a client: not in an intermediate component
   of a path, not in its last component, not while walking a tree. This holds even when the
   link's target is inside the module (see 3.3.6).
5. All filesystem access of a session MUST go through its `SafeRoot`. No code path may build an
   absolute path from bytes received from the peer.
6. The daemon MUST NOT disclose a module's `path`, nor whether a module that the key may not
   use exists. `srsync ls host:` lists exactly the modules whose `allow` list admits the key.
7. The module's root directory belongs to the administrator: a client can fill it, but cannot
   delete, rename or replace it, and cannot set its mode, owner, timestamps or extended
   attributes (§13.3).
8. Authorization and policy are evaluated before the first filesystem access of the session,
   and again for every running session when the configuration is reloaded (§13.3, "Reload").

#### 3.3.6 Consequences and limits

* **No arbitrary remote paths.** A directory must be exported before anyone can synchronize
  with it. The closest thing to `host:/absolute/path` is a module whose `path` is `/`; the
  daemon accepts it and logs a warning at start-up, because confinement then means nothing.
* **Symlinked directories cannot be traversed in a remote path.** If `current` is a symlink to
  `releases/42`, then `nas:www/current/` fails with
  `www/current: not a directory (symbolic links are not followed)`; the client has to name
  `nas:www/releases/42/`. This follows from rule 4 and is deliberate: deciding whether a link
  "stays inside" requires resolving it, and a link can be swapped between the check and the
  use. Symlinks *inside* a transferred tree are unaffected — they are copied as symlinks.
* **A module is not a sandbox.** The daemon process can reach whatever its account can reach;
  the module boundary is enforced by how paths are resolved, not by the kernel. The service
  sandbox of §13.4 (`ProtectSystem=strict`, one `ReadWritePaths=` per writable module) is the
  second, independent layer and SHOULD be used.
* **A module is not a user.** Every key in `allow` sees the same tree with the same rights, and
  files are written as the daemon's account (unless it runs as root and the client preserves
  owners). To separate clients, give each its own module.
* **Policy is per module, not per key.** To give one key read-write and everyone else read-only
  access to the same directory, export it twice:

  ```toml
  [[module]]
  name = "media"
  path = "/srv/media"
  read_only = true
  allow = ["*"]

  [[module]]
  name = "media-upload"
  path = "/srv/media"
  allow = ["editor@studio"]
  ```

* **Symlink targets are data.** A client with write access can store a symlink that points to
  `/etc/shadow`. `srsync` never follows it, on either side, but other software that reads the
  module's tree on the server (a web server, a backup job) might. This is the administrator's
  concern, exactly as with rsync without `munge symlinks`.
* **Mount points below a module's directory are part of the module.** Confinement is about
  paths, not devices.
* **Hard links** (`-H`) are only ever created between entries of the same transfer, with
  `linkat` relative to directory descriptors below the root; a client cannot link to a file
  outside the module.
* **A daemon running as root** lets a writing client create files with any owner and with
  set-uid bits inside the module (that is what `-a` means there). Mount such module directories
  `nosuid,nodev`, or run the daemon as a dedicated account (§13.4).
* **Not in v1:** per-key policy inside one module, write-only (drop box) modules, symlink
  munging, following links that provably stay inside the module, per-module accounts (§19).

#### 3.3.7 Where each part is specified

| Aspect | Section |
|---|---|
| Operand syntax, the client-side parser and its errors | §12.2 |
| `Hello.module`, `RemotePath`, `ListModules` on the wire | §7.3 |
| Name and path limits | §7.7 |
| `SafeRoot`: opening the root, the no-follow walk, `locate` | §9.2 |
| How a relative path becomes the source or destination of a transfer | §8.3, §13.3 |
| `[[module]]` configuration, defaults and validation | §13.2 |
| Authorization order, messages, listing, reload | §13.3, §13.5 |
| Running the daemon so that the operating system backs the module boundary | §13.4 |
| Tests that hold all of the above in place | §15 |

---

## 4. Workspace and dependencies

### 4.1 Layout

```
soteria_rsync/
├── Cargo.toml                  # [workspace], shared dependency versions, profiles
├── rust-toolchain.toml         # stable; MSRV 1.88, edition 2024
├── crates/
│   ├── srsync-proto/           # wire types, framing, limits, Link trait   (no fs, no network)
│   ├── srsync-delta/           # chunking, signatures, delta, apply        (pure, sync)
│   ├── srsync-fs/              # PlatformFs, SafeRoot, metadata, names     (all OS-specific code)
│   ├── srsync-engine/          # sender + receiver, filters, events, stats (roles over a Link)
│   ├── srsync-net/             # identity, trust stores, rustls + quinn, QuicLink
│   └── srsync-cli/             # bin `srsync`: clap, config, reporters, daemon
├── contrib/
│   ├── systemd/srsync.service
│   └── launchd/com.vigilans.srsync.plist
├── benches/                    # criterion micro-benchmarks + end-to-end scripts
└── docs/
```

Dependency direction (an arrow means "depends on"); no cycles, and the three leaf crates do not
know about each other:

```
srsync-cli ──► srsync-engine ──► srsync-proto
     │               ├─────────► srsync-delta
     │               └─────────► srsync-fs
     └───────► srsync-net ─────► srsync-proto
```

`srsync-engine` MUST NOT depend on `quinn` or `rustls`. It sees the network only through the
`Link` trait (§6.1), which is what makes local copies and in-memory integration tests possible.

### 4.2 Crate stack

Versions are the ones the `[verified]` snippets were run against. Pin them in the workspace
`Cargo.toml` and commit `Cargo.lock`.

| Purpose | Crate | Version | Features / notes |
|---|---|---|---|
| QUIC | `quinn` | 0.11.12 | `default-features = false`, `runtime-tokio`, `rustls-aws-lc-rs`, `log` |
| TLS | `rustls` | 0.23.48 | `default-features = false`, `aws_lc_rs`, `std`, `logging`, `prefer-post-quantum` |
| Crypto | `aws-lc-rs` | 1.19 | Needs a C compiler; on macOS the Xcode Command Line Tools |
| Key and cert generation | `rcgen` | 0.14.12 | `default-features = false`, `aws_lc_rs`, `aws_lc_rs_unstable` (ML-DSA), `pem` |
| Cert parsing (SPKI) | `x509-parser` | 0.18 | Only to extract the SubjectPublicKeyInfo |
| Async runtime | `tokio` | 1.54 | `rt-multi-thread`, `net`, `time`, `sync`, `signal`, `io-util`, `macros` |
| Chunking | `fastcdc` | 5.0 | `v2020` module; sizes are `usize` in 5.x |
| Hashing | `blake3` | 1.8 | `rayon` feature for `update_rayon` on large buffers |
| Data parallelism | `rayon` | 1.12 | Signature hashing |
| Compression | `zstd` | 0.14 | Synchronous streaming API |
| Serialization | `serde` 1, `postcard` 1.2 | | `postcard` with `use-std` |
| CLI | `clap` | 4.6 | `derive` |
| Progress | `indicatif` | 0.18 | |
| Logging | `tracing` 0.1, `tracing-subscriber` 0.3 | | `env-filter`, `json` |
| Syscalls | `rustix` 1.1, `libc` 0.2 | | `rustix` for the portable set, `libc` for `clonefile`, `getattrlistbulk` |
| Sockets | `socket2` | 0.6 | UDP buffer sizes, dual-stack |
| Filters | `globset` | 0.4 | Pattern compilation for rsync-style rules |
| Names | `unicode-normalization` | 0.1 | NFC keys on normalization-insensitive filesystems |
| Extended attributes | `xattr` | 1.7 | |
| Config | `toml` | 1.2 | |
| Errors | `thiserror` 2 (libraries), `anyhow` 1 (binary) | | |
| Misc | `bytes` 1, `base64` 0.23, `crossbeam-channel` 0.5, `zeroize` 1, `sd-notify` 0.5 | | |
| Tests | `proptest`, `assert_cmd`, `tempfile`, `criterion` | | dev-dependencies |

```toml
# Cargo.toml (workspace root)
# [verified] for the quinn / rustls / rcgen / blake3 / fastcdc / zstd / postcard / clap / indicatif /
# tracing lines: these exact versions and features resolve, build and run together.
# [sketch] for the workspace table and the release profile.
[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
edition = "2024"
rust-version = "1.88"
license = "MIT"

[workspace.dependencies]
quinn  = { version = "0.11.12", default-features = false, features = ["runtime-tokio", "rustls-aws-lc-rs", "log"] }
rustls = { version = "0.23.48", default-features = false, features = ["aws_lc_rs", "std", "logging", "prefer-post-quantum"] }
rcgen  = { version = "0.14.12", default-features = false, features = ["aws_lc_rs", "aws_lc_rs_unstable", "pem"] }
aws-lc-rs = "1.19"
x509-parser = "0.18"
tokio  = { version = "1.54", features = ["rt-multi-thread", "net", "time", "sync", "signal", "io-util", "macros"] }
blake3 = { version = "1.8.9", features = ["rayon"] }
fastcdc = "5.0.0"
zstd = "0.14.5"
postcard = { version = "1.2", features = ["use-std"] }
serde = { version = "1", features = ["derive"] }
clap = { version = "4.6", features = ["derive"] }
indicatif = "0.18.6"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }

[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
panic = "abort"          # a panic is a bug; never unwind through half-written state
debug = "line-tables-only"
```

**Three traps found while verifying the stack** — each cost a failed build or a runtime panic:

1. `quinn` MUST be built with `rustls-aws-lc-rs` and **without** default features. The default
   pulls in `ring`, which has no post-quantum support, and two providers in one process make
   `CryptoProvider` selection ambiguous. Always pass the provider explicitly
   (`builder_with_provider`), never rely on the process default.
2. **Do not remove `TLS13_AES_128_GCM_SHA256` from the provider's cipher-suite list.** QUIC
   protects Initial packets with AES-128-GCM regardless of what is negotiated, and `quinn-proto`
   0.11.19 panics at connection time
   (`a QUIC-compatible TLS13_AES_128_GCM_SHA256 is required for initial packets`) if the suite is
   missing — even when using `QuicClientConfig::with_initial`. Reorder the list; do not shrink it.
3. `quinn`'s public `HandshakeData` exposes the ALPN protocol but **not** the negotiated key
   exchange group or cipher suite. The statistics report can therefore state the group only
   because D2 leaves exactly one group to negotiate.

On macOS, `quinn-udp`'s batched datapath (`sendmsg_x`/`recvmsg_x`) is behind the
`fast-apple-datapath` cargo feature because those syscalls are private API. `srsync-net` exposes
it as its own opt-in feature of the same name; whether release builds enable it is decided by the
benchmark in §17.


---

## 5. Security architecture

### 5.1 Threat model

| Adversary | Capability | Defence |
|---|---|---|
| Passive network observer, today | Records all traffic | TLS 1.3 AEAD |
| Passive observer with a future quantum computer ("harvest now, decrypt later") | Breaks X25519 retroactively | Hybrid `X25519MLKEM768`: the session key is safe unless **both** X25519 and ML-KEM-768 fall (D2) |
| Active man-in-the-middle | Intercepts, modifies, impersonates | Mutual authentication against pinned fingerprints (D3, D4). With ML-DSA-65 identities this also holds against a quantum-capable active attacker; with Ed25519 identities it holds against classical attackers only |
| Unauthenticated internet host | Sends arbitrary UDP to the daemon port | Stateless Retry before any expensive work (§6.8), client certificate checked inside the handshake, connection limits |
| Authenticated but malicious client | Speaks the protocol with hostile values | Module confinement with no-follow path resolution (§9.2), limits on every length and count (§7.7), per-key session limits, read-only modules |
| Malicious or compromised daemon | Sends hostile file lists to a pulling client | The same receiver-side validation: names are single path components, never `..`, never absolute; the receiver never writes outside the destination root |
| Local unprivileged user on either host | Races symlinks into the tree during a sync | All receiver writes are fd-relative with `O_NOFOLLOW`; temp files are created `O_EXCL` with mode `0600` |

Out of scope: a compromised endpoint (malware as the same user), traffic analysis (file sizes
and counts are visible as packet timing and volume), and denial of service by an authorized key
beyond the configured limits.

### 5.2 Identities and key files

An **identity** is one signature key pair. Clients and daemons both have one. There are no
usernames or passwords anywhere in the protocol.

| Algorithm | CLI name | Public key (SPKI) | Self-signed cert | Use |
|---|---|---|---|---|
| ML-DSA-65 (FIPS 204) | `ml-dsa-65` | 1,974 bytes | 5,476 bytes | **Default.** Quantum-safe authentication |
| Ed25519 | `ed25519` | 44 bytes | 286 bytes | Smaller handshake; classical security only |

(Sizes measured with the pinned crates.)

**Private key file** (`identity.key`, `host.key`): PKCS#8 in PEM (`-----BEGIN PRIVATE KEY-----`),
exactly what `rcgen::KeyPair::serialize_pem()` produces. The file MUST be created with mode
`0600` using `O_CREAT|O_EXCL`, and loading MUST fail with a clear message if the file is readable
or writable by group or others. Passphrase protection is out of scope for v1 (§19).

**Public identity file** (`identity.pub`, `host.pub`): one line, three space-separated fields.

```
srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ alice@laptop
└── algorithm ─┘ └────────────── fingerprint ──────────────────────┘ └─ name ──┘
```

* **Fingerprint** = `"SHA256:"` + unpadded standard base64 of SHA-256 over the DER-encoded
  SubjectPublicKeyInfo. This is the only thing trust decisions are based on. Because the peer
  presents its full public key in the handshake and proves possession of the private key, pinning
  the hash is as strong as pinning the key, and the line stays short for 2 KB ML-DSA keys.
* **Name** matches `[A-Za-z0-9._@+-]{1,64}`. It defaults to `user@hostname` at generation time.
  It is a label, not a credential: in `authorized_keys` it is what module ACLs and logs refer to.

The certificate sent on the wire is **generated in memory at start-up** from the private key and
never stored. Its subject, SANs and validity dates are ignored by both sides.

```rust
// srsync-net/src/identity.rs [verified]
use anyhow::{Context, Result};
use base64::Engine;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    MlDsa65,
    Ed25519,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    pub fn of_spki(spki_der: &[u8]) -> Self {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, spki_der);
        Self(d.as_ref().try_into().unwrap())
    }

    pub fn of_cert(cert: &CertificateDer<'_>) -> Result<Self, rustls::Error> {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        Ok(Self::of_spki(parsed.public_key().raw))
    }
}

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(self.0))
    }
}

pub struct Identity {
    pub algorithm: KeyAlgorithm,
    pub cert: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
    pub spki_der: Vec<u8>,
    pub pkcs8_pem: String, // zeroize on drop in the real implementation
}

impl Identity {
    pub fn generate(algorithm: KeyAlgorithm) -> Result<Self> {
        let alg = match algorithm {
            KeyAlgorithm::Ed25519 => &rcgen::PKCS_ED25519,
            KeyAlgorithm::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
        };
        Self::from_key_pair(algorithm, rcgen::KeyPair::generate_for(alg)?)
    }

    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        let key_pair = rcgen::KeyPair::from_pem(pem)?; // detects the algorithm
        let algorithm = if key_pair.algorithm() == &rcgen::PKCS_ED25519 {
            KeyAlgorithm::Ed25519
        } else if key_pair.algorithm() == &rcgen::PKCS_ML_DSA_65 {
            KeyAlgorithm::MlDsa65
        } else {
            anyhow::bail!("unsupported identity key algorithm");
        };
        Self::from_key_pair(algorithm, key_pair)
    }

    fn from_key_pair(algorithm: KeyAlgorithm, key_pair: rcgen::KeyPair) -> Result<Self> {
        // The certificate is only a container for the public key; names and dates are never checked.
        let params = rcgen::CertificateParams::new(vec!["srsync".to_string()])?;
        let cert = params.self_signed(&key_pair)?.der().clone();
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).context("self-signed cert")?;
        let spki_der = parsed.public_key().raw.to_vec();
        Ok(Self {
            algorithm,
            cert: cert.clone(),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
            spki_der,
            pkcs8_pem: key_pair.serialize_pem(),
        })
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_spki(&self.spki_der)
    }
}
```

The algorithm of a *peer's* key is read from the SPKI algorithm OID of the presented certificate
(`1.3.101.112` = Ed25519, `2.16.840.1.101.3.4.3.18` = ML-DSA-65). Any other OID is rejected.

### 5.3 Trust stores

Both files are line-oriented, UTF-8, `#` starts a comment, blank lines are ignored, fields are
separated by runs of spaces or tabs. A malformed line is a **hard error** naming file and line
number — a trust file that is half-understood is worse than one that fails loudly.

**`authorized_keys`** (daemon side) — who may connect. The format is identical to the `.pub`
file, so authorizing a client is `cat identity.pub >> authorized_keys`:

```
# /etc/srsync/authorized_keys
srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ alice@laptop
srsync-ed25519   SHA256:D6sEyTsj3JLouVijguPrvPo3K0GWv+TL1O64LKEYGiM  ci-runner
```

Rules: names MUST be unique; fingerprints MUST be unique; the algorithm column MUST match the
key actually presented. The file is re-read on `SIGHUP` and swapped atomically
(`Arc<ArcSwap<AuthorizedKeys>>` or `RwLock<Arc<…>>`); established sessions keep running.

**`known_hosts`** (client side) — which daemon key is expected at which address:

```
# ~/.config/srsync/known_hosts
nas.example.net:8730   srsync-ml-dsa-65 SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4
[2001:db8::10]:8730    srsync-ml-dsa-65 SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4
```

The key is the `host:port` string exactly as the user (or the host alias in `config.toml`)
specified it, lower-cased; IPv6 literals are bracketed. Several lines for one host are allowed so
that a host key can be rotated. Updates are written to a temp file and renamed.

### 5.4 TLS configuration

```rust
// srsync-net/src/tls.rs [verified]
use std::sync::Arc;
use rustls::crypto::CryptoProvider;

pub const ALPN: &[u8] = b"srsync/1";

/// TLS 1.3 only. Hybrid post-quantum key exchange only. AES-256-GCM preferred.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs::cipher_suite::*;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Exactly one group: there is nothing to downgrade to.
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    // Reorder, never remove: quinn needs TLS13_AES_128_GCM_SHA256 for Initial packets (§4.2).
    provider.cipher_suites =
        vec![TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256, TLS13_AES_128_GCM_SHA256];
    Arc::new(provider)
}

pub fn server_config<P: TrustPolicy>(id: &Identity, authorized: Arc<P>) -> anyhow::Result<quinn::ServerConfig> {
    let provider = crypto_provider();
    let verifier = PinnedVerifier::new(authorized, &provider);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier) // client certificate is mandatory
        .with_single_cert(vec![id.cert.clone()], id.key.clone_key())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0; // D5: no 0-RTT
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(transport_config(&TransportTuning::default()));
    Ok(cfg)
}

pub fn client_config<P: TrustPolicy>(id: &Identity, known_hosts: Arc<P>) -> anyhow::Result<quinn::ClientConfig> {
    let provider = crypto_provider();
    let verifier = PinnedVerifier::new(known_hosts, &provider);
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous() // "dangerous" = we replace WebPKI chain validation with fingerprint pinning
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![id.cert.clone()], id.key.clone_key())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false; // D5
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(transport_config(&TransportTuning::default()));
    Ok(cfg)
}

/// The authenticated peer, available on both sides once the handshake has completed.
pub fn peer_fingerprint(conn: &quinn::Connection) -> anyhow::Result<Fingerprint> {
    use anyhow::Context;
    let identity = conn.peer_identity().context("peer presented no identity")?;
    let certs = identity
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .map_err(|_| anyhow::anyhow!("unexpected peer identity type"))?;
    Ok(Fingerprint::of_cert(certs.first().context("empty certificate chain")?)?)
}
```

The SNI value passed to `Endpoint::connect` is the constant string `"srsync"`. It is not used for
trust, and a constant avoids both leaking host names and rejecting unusual ones.

### 5.5 The pinned verifier

One generic verifier serves both directions. It replaces chain building, name checks and expiry
with a fingerprint lookup, and it **delegates the handshake signature check to rustls unchanged**
— that check is the proof that the peer holds the private key, and skipping it would make the
fingerprint meaningless.

```rust
// srsync-net/src/verify.rs [verified]
use std::sync::{Arc, Mutex};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

pub trait TrustPolicy: Send + Sync + std::fmt::Debug + 'static {
    fn is_trusted(&self, fp: &Fingerprint) -> bool;
}

/// Strict pinning: `authorized_keys` on the daemon, a `known_hosts` hit on the client.
#[derive(Debug)]
pub struct PinSet(pub Vec<[u8; 32]>);
impl TrustPolicy for PinSet {
    fn is_trusted(&self, fp: &Fingerprint) -> bool {
        self.0.iter().any(|p| p == &fp.0)
    }
}

/// Trust on first use: accept any key during the handshake but record it. The caller MUST read
/// `seen` and obtain the user's consent before sending a single byte of application data.
#[derive(Debug, Default)]
pub struct Tofu {
    pub seen: Mutex<Option<[u8; 32]>>,
}
impl TrustPolicy for Tofu {
    fn is_trusted(&self, fp: &Fingerprint) -> bool {
        *self.seen.lock().unwrap() = Some(fp.0);
        true
    }
}

#[derive(Debug)]
pub struct PinnedVerifier<P> {
    policy: Arc<P>,
    algs: WebPkiSupportedAlgorithms,
}

impl<P: TrustPolicy> PinnedVerifier<P> {
    pub fn new(policy: Arc<P>, provider: &CryptoProvider) -> Arc<Self> {
        Arc::new(Self { policy, algs: provider.signature_verification_algorithms })
    }

    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let fp = Fingerprint::of_cert(cert)?;
        if self.policy.is_trusted(&fp) {
            Ok(())
        } else {
            // Sent to the peer as TLS alert 49 (access_denied); see §5.7.
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
        }
    }
}

impl<P: TrustPolicy> ServerCertVerifier for PinnedVerifier<P> {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs) // proof of possession: never skip
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

impl<P: TrustPolicy> ClientCertVerifier for PinnedVerifier<P> {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
```

The production `TrustPolicy` implementations extend the two shown here:

* **Daemon:** `AuthorizedKeys` holds `HashMap<[u8; 32], KeyEntry { name, algorithm }>` behind an
  atomically swappable pointer, additionally enforces `min_identity` (§13.2) by inspecting the
  SPKI algorithm OID, and is what `SIGHUP` replaces.
* **Client:** `HostTrust` is `Pinned(Vec<fingerprint>)` when `known_hosts` or `--host-fingerprint`
  has an entry for the target, otherwise `Tofu`. In both modes it records the fingerprint the
  server presented, so that a mismatch can be reported as *expected X, received Y*.

### 5.6 Client-side trust flow

```
entry in known_hosts or --host-fingerprint?
 ├─ yes ─► PinSet ─► handshake ─► fingerprint differs ─► FAIL "HOST KEY MISMATCH" (exit 5), never prompt
 └─ no  ─► Tofu   ─► handshake completes, no application data sent yet
            ├─ stdin and stderr are a TTY ─────► show fingerprint, ask "Trust this host? [y/N]"
            │                                     y: append to known_hosts, continue · n: close, exit 5
            └─ otherwise (cron, CI) ───────────► FAIL "unknown host key" + the exact command to pin it (exit 5)
```

A changed host key is never auto-accepted; the user must run `srsync key forget HOST` first. While
the prompt is open the QUIC keep-alive (§6.3)
holds the connection.

`srsync key scan HOST` uses the same `Tofu` policy with a freshly generated, throw-away client
identity. The server rejects that identity, but in TLS 1.3 the client has verified and recorded
the server's certificate before the rejection arrives, which is all `scan` needs. It therefore
works from a machine that is not authorized, and doubles as a reachability check.

### 5.7 Daemon-side authentication and authorization

1. **Authentication** happens in `verify_client_cert`: unknown fingerprint → the handshake fails.
   In TLS 1.3 the client considers the handshake complete *before* the server has judged the
   client certificate, so the client observes the rejection on its first read, as

   ```
   ConnectionError::ConnectionClosed { error_code: 0x131, reason: "invalid peer certificate: …" }
   ```

   `0x131` is QUIC's `CRYPTO_ERROR` base `0x100` plus TLS alert 49 `access_denied` (observed with
   the pinned crates). The client MUST map exactly this code to: *"the server does not authorize
   this key — add the following line to its authorized_keys: …"* and exit with code 5.
2. **Identification:** after the handshake the daemon calls `peer_fingerprint(&conn)`, looks up
   the `KeyEntry`, and attaches `key.name` to the session's log span.
3. **Authorization** happens on `Hello`: the requested module must exist, list the key's name (or
   `*`) in `allow`, and permit the requested direction and options (`read_only`, `allow_delete`).
   Failure → `Abort{code: PermissionDenied}`. The message for "no such module" and "not allowed"
   is deliberately identical so module names cannot be probed. The module model is explained in
   §3.3; the exact order of checks and their answers is in §13.3.

### 5.8 Handshake cost

Loopback measurements with the pinned crates (unoptimized build, one stream with a 5-byte echo):

| Identity | Client → server | Server → client | Notes |
|---|---|---|---|
| Ed25519 | ≈ 6.5 KB in 7–8 datagrams | ≈ 4.1 KB in 6 datagrams | |
| ML-DSA-65 | 16–17 KB in 15–16 datagrams | 12–14 KB in 13–15 datagrams | certificate 5.5 KB + signature 3.3 KB per side; varies slightly between runs |

Two consequences, both to be measured rather than assumed (§17):

* QUIC limits a server to three times the bytes it has received until the client's address is
  validated. An ML-KEM ClientHello spans two Initial packets (≈ 2.4 KB), so an unvalidated server
  may send ≈ 7.2 KB, which is less than an ML-DSA-65 server flight (≈ 9 KB). Without Retry the
  server is therefore expected to pause for one extra round trip. With Retry (§6.8, the default)
  the address is already validated and the limit does not apply; the cost is the Retry round
  trip instead. Either way an ML-DSA handshake costs about one round trip more than the
  theoretical minimum — irrelevant for a file transfer, and the reason Ed25519 stays available.
* The handshake MUST be tested under packet loss and reordering (§15): multi-datagram handshake
  flights are a part of QUIC that small-certificate deployments rarely exercise.

### 5.9 Key hygiene

* Private key material is held in `zeroize`-on-drop buffers and never logged, not even at trace
  level. Fingerprints are public and are logged freely.
* `srsync keygen` refuses to overwrite an existing key without `--force`.
* The daemon refuses to start if `host.key` or `authorized_keys` is writable by group or others.

---

## 6. Transport

### 6.1 The `Link` abstraction

The engine needs four operations: open a stream, accept a stream, read counters, close. That is
the whole interface between `srsync-engine` and the network.

```rust
// srsync-proto/src/link.rs [sketch]
use std::{future::Future, io, pin::Pin};
use tokio::io::{AsyncRead, AsyncWrite};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait StreamWrite: AsyncWrite + Send + Unpin {
    /// Abort the stream: the peer's read fails instead of seeing end-of-stream.
    fn reset(&mut self, code: u32);
}
pub trait StreamRead: AsyncRead + Send + Unpin {
    /// Tell the peer to stop sending; its next write fails. Used to cancel one transfer.
    fn stop(&mut self, code: u32);
}
pub type BoxWrite = Box<dyn StreamWrite>;
pub type BoxRead = Box<dyn StreamRead>;

pub trait Link: Send + Sync + 'static {
    fn open_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>>;
    fn accept_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>>;
    fn open_uni(&self) -> BoxFuture<'_, io::Result<BoxWrite>>;
    fn accept_uni(&self) -> BoxFuture<'_, io::Result<BoxRead>>;
    /// Snapshot of transport counters; `None` for the in-memory link.
    fn net_stats(&self) -> Option<NetStats>;
    fn close(&self, code: u32, reason: &str);
}
```

Two implementations:

* **`QuicLink`** (`srsync-net`) wraps a `quinn::Connection`. `quinn::SendStream` and `RecvStream`
  implement tokio's `AsyncWrite`/`AsyncRead`; `AsyncWriteExt::shutdown` maps to `finish()`
  (verified), `reset`/`stop` map to the methods of the same name.
* **`MemLink`** (`srsync-engine`, also used by tests) is a pair of endpoints connected by
  channels that hand out `tokio::io::duplex` pipes. `srsync a/ b/` runs a sender and a receiver
  over a `MemLink` in one process: no sockets, no encryption, same engine code.

> **Trap: end-of-stream is not a success signal.** In quinn 0.11 *dropping* a `SendStream`
> finishes it cleanly — a task that dies with `?` produces a normal FIN, not a reset (read from
> `impl Drop for SendStream` in quinn 0.11.12). Therefore:
>
> 1. Every stream is **self-delimiting**: it ends with an explicit terminal frame (`End`,
>    `StreamEnd`, `Finished`). End-of-stream before the terminal frame MUST be treated as
>    `UnexpectedEof`, never as completion.
> 2. Error paths SHOULD call `reset(code)` explicitly so the peer fails fast, but correctness
>    MUST NOT depend on it.
> 3. `MemLink` MUST mimic this (drop = clean EOF) so tests exercise the same hazard.

### 6.2 Endpoint and socket

```rust
// srsync-net/src/endpoint.rs [verified, including an IPv4 client reaching a `[::]` listener]
pub fn bind(addr: std::net::SocketAddr, server: Option<quinn::ServerConfig>) -> anyhow::Result<quinn::Endpoint> {
    let sock = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, None)?;
    if addr.is_ipv6() {
        sock.set_only_v6(false)?; // dual-stack: one socket serves IPv4 and IPv6
    }
    // Best effort. Kernels clamp to net.core.{r,w}mem_max / kern.ipc.maxsockbuf.
    let _ = sock.set_recv_buffer_size(UDP_BUFFER_BYTES);
    let _ = sock.set_send_buffer_size(UDP_BUFFER_BYTES);
    sock.bind(&addr.into())?;
    // The implementation records granted send/receive sizes and emits one warning per process
    // if either is below half the request; stats also report Linux /proc UDP drops.
    Ok(quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        server,
        sock.into(),
        std::sync::Arc::new(quinn::TokioRuntime),
    )?)
}
```

The client resolves the host name itself, tries each address in order (IPv6 first) with the
connect timeout, and reports every failed attempt at `-vv`.

### 6.3 Transport parameters

```rust
// srsync-net/src/transport.rs [verified]
use std::{sync::Arc, time::Duration};

pub const UDP_BUFFER_BYTES: usize = 8 << 20;

pub struct TransportTuning {
    pub max_peer_bidi_streams: u32,   // how many transfer streams the *peer* may have open
    pub stream_window: u32,           // per-stream receive window
    pub connection_window: u32,       // per-connection receive window
    pub idle_timeout: Duration,
    pub keep_alive: Duration,
    pub congestion: Congestion,
}

pub enum Congestion { Cubic, Bbr }

impl Default for TransportTuning {
    fn default() -> Self {
        Self {
            max_peer_bidi_streams: 64,
            stream_window: 16 << 20,
            connection_window: 64 << 20,
            idle_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(5),
            congestion: Congestion::Cubic,
        }
    }
}

pub fn transport_config(t: &TransportTuning) -> Arc<quinn::TransportConfig> {
    let mut c = quinn::TransportConfig::default();
    c.max_concurrent_bidi_streams(t.max_peer_bidi_streams.into());
    c.max_concurrent_uni_streams(8u32.into());
    c.stream_receive_window(t.stream_window.into());
    let connection_window = t.connection_window.max(t.stream_window);
    c.receive_window(connection_window.into());
    c.send_window(connection_window as u64);
    c.datagram_receive_buffer_size(None); // QUIC datagrams are not used
    c.keep_alive_interval(Some(t.keep_alive));
    c.max_idle_timeout(Some(t.idle_timeout.try_into().expect("idle timeout in range")));
    match t.congestion {
        Congestion::Cubic => c.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default())),
        Congestion::Bbr => c.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default())),
    };
    Arc::new(c)
}
```

| Parameter | Default | Why |
|---|---|---|
| `max_peer_bidi_streams` | 64 | The sender's hard cap on concurrent transfer streams. The receiver's `--jobs` (default 8) must stay below it; the value is advertised in `HelloAck`. |
| `stream_window` | 16 MiB | Client/daemon configurable 8–256 MiB. The client can adapt from a prior host RTT/rate sample using `clamp(2 × rate × RTT, 16 MiB, 256 MiB)`; an explicit `--stream-window` or config value wins. |
| `connection_window` | 64 MiB | Bounds receive memory per connection and is raised to at least `stream_window`. |
| `keep_alive` | 5 s | Keeps NAT bindings and the idle timer alive during long local phases (hashing, prompts). |
| `idle_timeout` | 30 s | Detects a dead peer. `--timeout` overrides it. |
| MTU discovery | quinn default (on) | Do not disable; a detected black hole is surfaced in the statistics. |

### 6.4 Stream types

Every stream starts with a one-byte **kind** so the acceptor can dispatch it, followed for some
kinds by a one-byte **codec** chosen by the writer:

| Kind | Byte | Opened by | Shape | Codec byte | Content |
|---|---|---|---|---|---|
| Control | `0x01` | client | bidirectional, exactly one, first stream of the connection | no | `Control` frames |
| List | `0x02` | sender | unidirectional, exactly one | yes | `ListFrame`s |
| Events | `0x03` | daemon | unidirectional, at most one | yes | `EventFrame`s |
| Transfer | `0x04` | receiver | bidirectional, many | request: no · response: yes | `TransferRequest` → `TransferFrame`s |

Codec `0x00` = frames written directly; `0x01` = the rest of that stream direction is one zstd
stream containing the frames. An unknown kind or codec is a protocol error (`Abort`, exit 12).

### 6.5 Flow control is the backpressure

No application-level windowing exists. A slow receiver disk fills the apply worker's channel,
the pump task stops reading the QUIC stream, the stream window closes, the sender's `write`
suspends, its channel fills and its file reader blocks. The same chain throttles the file list
when the receiver cannot compare fast enough. Each link of the chain is instrumented (§11.5),
which is how the statistics report can say *which* stage was the bottleneck.

### 6.6 Congestion control and rate limiting

* `--congestion cubic|bbr` selects the controller (D17).
* `--bwlimit RATE` is a token bucket in the sender's pump task, applied to bytes written to
  transfer streams (list and control traffic are exempt). Burst = max(64 KiB, rate × 100 ms).
  The daemon can impose its own cap per session; the lower value wins.
* `--stream-window SIZE` chooses the local QUIC receive window (8–256 MiB). Without an explicit
  client/config value, the client uses the last RTT and rate sample for that host and clamps
  `2 × rate × RTT` to 16–256 MiB; `--bwlimit` supplies the rate estimate when set.

### 6.7 Connection lifetime, migration and retries

* **Migration.** A client whose address changes (Wi-Fi → cellular, NAT rebinding, wake from
  sleep within the idle timeout) keeps its session: quinn migrates the path automatically and the
  daemon leaves migration enabled (the `quinn::ServerConfig` default).
* **Connect timeout** `--connect-timeout` (default 10 s per address) → exit 35.
* **Idle timeout** → the session fails with exit 30. Partial files are kept (§8.9).
* **`--retries N`** (default 0): on exit conditions 10, 30 or 35 the client waits
  (1 s, 2 s, 4 s … capped at 30 s) and runs the whole sync again. Because a sync is idempotent and
  partial files are reused as delta bases, a retry resumes where the previous attempt stopped.
  The statistics report covers all attempts and lists each one.

### 6.8 Address validation and admission control

```rust
// srsync-cli/src/daemon/server.rs [control-flow sketch matching the implementation]
while let Some(incoming) = endpoint.accept().await {
    if !incoming.remote_address_validated() {
        let _ = incoming.retry(); // stateless: the client must echo a token from its real address
        continue;
    }
    let cfg = state.current_config()?;
    if !state.allow_ip(incoming.remote_address().ip(), cfg.per_ip_rate, cfg.per_ip_burst) {
        audit_handshake_failure("per-IP rate limit exceeded");
        continue;
    }
    let permit = state.handshake_slots.try_acquire_owned()?;
    tokio::spawn(handle_connection(incoming, ctx.clone(), permit));
}
```

Retry costs one round trip per connection and prevents unauthenticated source-address spoofing.
It is unconditional and cannot be disabled by configuration. The semaphore limits concurrent
QUIC handshakes; the bounded per-IP token bucket applies after address validation. After the
handshake authenticates a key, the daemon counts the session against `max_sessions` and
`max_sessions_per_key` before reading the opening control request, so `ListModules` is counted too.
The opening `Hello` deadline is 15 seconds. The handshake semaphore, IP buckets and key counters
are process-local; they are not shared across multiple daemon processes.

### 6.9 Reserved: several connections per session

One QUIC connection encrypts on roughly one core. Above ≈ 3–5 Gbit/s that core is the limit.
The protocol reserves `Control::Join{session_id, token}` so that a later version can attach
additional connections to a session and spread transfer streams across them. v1 MUST reject
`Join` with `Abort{Unsupported}`; `Link` already hides how many connections sit underneath.


---

## 7. Wire protocol

Protocol version **1**. All integers in frame headers are little-endian. Message bodies are
`postcard` (varint integers, length-prefixed byte strings, enum variant index as varint). File
names and paths are **raw bytes**, never `String`: Linux file names are not necessarily UTF-8.

### 7.1 Framing

```
frame      = body_len:u32le  body:[u8; body_len]          body = postcard(message)
data frame = frame whose message is Data{len}, immediately followed by len raw bytes
```

```rust
// srsync-proto/src/frame.rs [verified]
use std::io::{self, Read, Write};
use serde::{Serialize, de::DeserializeOwned};

pub const MAX_FRAME: usize = 1 << 20; // body of any frame
pub const MAX_DATA: usize = 1 << 20;  // raw payload following one Data frame

fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let body = postcard::to_stdvec(msg).map_err(invalid)?;
    if body.len() > MAX_FRAME {
        return Err(invalid("frame too large"));
    }
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)
}

/// `Ok(None)` only for a clean end of stream *between* frames. Callers that expect a terminal
/// frame MUST turn `None` into `UnexpectedEof` (§6.1).
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R, scratch: &mut Vec<u8>) -> io::Result<Option<T>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(invalid("frame too large")); // checked before allocating
    }
    scratch.resize(len, 0);
    r.read_exact(scratch)?;
    postcard::from_bytes(scratch).map(Some).map_err(invalid)
}
```

The control stream is handled by async code and uses `read_frame_async` / `write_frame_async`,
identical logic over `AsyncRead`/`AsyncWrite`. Everything else goes through the sync functions
above on worker threads (§10.2).

### 7.2 Shared types

```rust
// srsync-proto/src/types.rs [sketch]
pub const PROTOCOL_VERSION: u16 = 1;

/// Identifies one entry of the file list for the lifetime of a session. Assigned by the sender.
/// `FileId(0)` is the transfer root (the destination directory itself).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId(pub u64);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp { pub secs: i64, pub nanos: u32 }

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind { File, Dir, Symlink, Special } // Special = device, FIFO, socket: listed, never transferred

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkParams { pub min: u32, pub avg: u32, pub max: u32 }

pub mod caps {
    pub const ZSTD: u64 = 1 << 0;
    pub const XATTRS: u64 = 1 << 1;
    pub const HARD_LINKS: u64 = 1 << 2;
    pub const ID_NAMES: u64 = 1 << 3;   // uid/gid are mapped by name
    pub const MULTI_BASIS: u64 = 1 << 4; // delta requests may carry more than one basis
}
```

### 7.3 Control stream

```rust
// srsync-proto/src/control.rs [sketch]
#[derive(Serialize, Deserialize, Debug)]
pub enum Control {
    Hello(Box<Hello>),              // client → daemon, first frame
    HelloAck(HelloAck),             // daemon → client
    Finished(Box<SideStats>),       // receiver → sender: all work done on the receiving side
    FinishedAck(Box<SideStats>),    // sender → receiver: terminal frame of the control stream
    Abort(Abort),                   // either direction, any time; terminal
    Join { session_id: [u8; 16], token: [u8; 32] }, // reserved (§6.9); v1 answers Abort{Unsupported}
    ListModules,                    // client → daemon instead of Hello (`srsync ls host:`)
    Modules(Vec<ModuleInfo>),       // daemon → client: only the modules this key may use; terminal
}

/// Deliberately without the module's directory: clients never learn server paths (§3.3.5).
#[derive(Serialize, Deserialize, Debug)]
pub struct ModuleInfo { pub name: String, pub comment: String, pub read_only: bool }

#[derive(Serialize, Deserialize, Debug)]
pub struct Hello {
    pub protocol: u16,              // highest version the client speaks
    pub min_protocol: u16,          // lowest version the client accepts
    pub software: String,           // "srsync 0.1.0 linux/x86_64", informational
    pub caps: u64,
    pub direction: Direction,       // Push: client is the sender. Pull: client is the receiver.
    /// The module every path of this session is rooted in (§3.3). One per session.
    pub module: String,
    /// Push: exactly one destination. Pull: one or more sources.
    /// Paths are relative to the module root, '/'-separated, without a leading '/'.
    pub paths: Vec<RemotePath>,
    pub options: SessionOptions,
    pub event_level: EventLevel,    // what the daemon should forward on the event stream
}

/// A path inside the module, in normal form: components joined by single '/', no leading or
/// trailing '/', every component valid per §7.7. Empty = the module root.
/// `trailing_slash` carries what the '/' at the end of the operand meant (§8.3); it is ignored
/// (treated as true) for the empty path.
#[derive(Serialize, Deserialize, Debug)]
pub struct RemotePath { pub path: Vec<u8>, pub trailing_slash: bool }

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub enum Direction { Push, Pull }

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventLevel { Errors, Progress, Itemize, Debug }

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SessionOptions {
    pub recursive: bool,
    pub preserve: Preserve,             // links, perms, times, owner, group, xattrs, hard_links
    pub compare: CompareMode,           // QuickCheck | SizeOnly | Checksum
    pub modify_window_ns: u64,
    pub update_only: bool,              // -u
    pub ignore_existing: bool,
    pub existing_only: bool,
    pub whole_file: bool,               // never use delta
    pub compress_level: Option<i8>,     // None = off
    pub skip_compress: Vec<String>,     // extra suffixes the sender must not compress
    pub jobs: u16,                      // concurrent transfer streams the receiver should use
    pub delete: bool,
    pub delete_excluded: bool,
    pub max_delete: Option<u64>,
    pub dry_run: bool,
    pub partial: bool,
    pub fsync: bool,
    pub one_file_system: bool,
    pub numeric_ids: bool,
    pub mkpath: bool,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub filters: Vec<FilterRule>,       // ordered; both sides evaluate them (§8.11)
    pub bwlimit: Option<u64>,           // bytes per second
}

#[derive(Serialize, Deserialize, Debug)]
pub struct HelloAck {
    pub protocol: u16,                  // min(client.protocol, daemon.protocol)
    pub software: String,
    pub caps: u64,                      // intersection; only these may be used
    pub session_id: [u8; 16],           // random; appears in logs on both sides
    pub max_transfer_streams: u16,      // the daemon's cap on concurrent transfer streams
    pub bwlimit: Option<u64>,           // the daemon's cap, if any; the lower one applies
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Abort { pub code: AbortCode, pub message: String }

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortCode {
    Protocol,          // malformed or unexpected frame               → exit 12
    Version,           // no common protocol version                  → exit 2
    Unsupported,       // option or capability not available          → exit 2
    PermissionDenied,  // module / direction / option not allowed     → exit 5
    NotFound,          // source or destination path does not exist   → exit 3
    Io,                // fatal I/O error on the aborting side        → exit 11
    Limit,             // a limit of §7.7 was exceeded                → exit 12
    Cancelled,         // user interrupt or daemon shutdown           → exit 20
    Internal,          // bug                                         → exit 12
}
```

**Module and paths.** The module name and the paths are the only location information a client
ever sends; there is no field for an absolute path and none for a user (§3.3). The wire carries
the *normal form* only, and the two sides treat it differently on purpose:

| | Client (§12.2) | Daemon (§13.3) |
|---|---|---|
| Module name | checks `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`; usage error otherwise | checks the same pattern again; `Abort{Protocol}` otherwise |
| `//`, `/./`, trailing `/` in what the user typed | removed; the trailing `/` becomes `trailing_slash` | never present; an empty or `.` component is `Abort{Protocol}` |
| `..` | usage error — not resolved textually | `Abort{Protocol}` |
| Leading `/` | usage error ("remote paths start with a module name") | cannot be expressed; an empty first component is `Abort{Protocol}` |
| Number of paths | one destination, or 1–1,024 sources | push: exactly 1; pull: 1–1,024; else `Abort{Protocol}` |
| Bytes of a component | passed through unchanged, UTF-8 or not | validated per §7.7, then used as they are |

A conforming client can therefore never trigger the `Abort{Protocol}` answers; they exist for
hostile and broken peers. The daemon splits the path with `split_relative` (§9.2), which
repairs nothing.

`ListModules` is sent as the first frame of the control stream, *instead of* `Hello`. The daemon
answers with one `Modules` frame — the modules whose `allow` list admits the session's key,
sorted by name — and the stream ends. An empty list is a valid answer.

**Negotiation.** The daemon aborts with `Version` if `hello.min_protocol > PROTOCOL_VERSION` or
`hello.protocol < MIN_PROTOCOL`. It never silently drops an option: an option it cannot honour is
`Abort{Unsupported}` naming the option. The session then runs with `hello.options` exactly as
sent, restricted to `ack.caps`. Two values are clamped rather than refused, and the clamp is
visible in `HelloAck`: the receiver opens at most `min(options.jobs, ack.max_transfer_streams)`
transfer streams, and the sender paces at `min(options.bwlimit, ack.bwlimit)`.

**Completion.** The receiver sends `Finished` only after every transfer stream has completed,
deletions are done and directory metadata is applied. The sender answers `FinishedAck`. The
client then closes the connection with code 0; the daemon waits for the close (5 s at most).
Both sides end up holding both `SideStats`.

**Abort.** `Abort` may be sent at any time by either side. The receiver keeps eligible partial
files (§8.9), removes other temp files, and both sides close. If the connection dies without an
`Abort`, the same cleanup runs.

### 7.4 List stream (sender → receiver)

```rust
// srsync-proto/src/list.rs [sketch]
#[derive(Serialize, Deserialize, Debug)]
pub enum ListFrame {
    /// First frame. `root` carries the metadata of the source directory when the transfer root
    /// is a single directory (so its mode and mtime can be applied to the destination root).
    Begin { root: Option<Entry> },
    IdMap { users: Vec<(u32, String)>, groups: Vec<(u32, String)> }, // before the first use of an id
    Dir(DirListing),
    SourceError { dir: FileId, name: Vec<u8>, message: String }, // could not stat / open / read
    End(ListEnd), // terminal
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DirListing {
    pub dir: FileId,          // the directory these entries live in
    pub first: FileId,        // entries[i] has id first + i
    pub entries: Vec<Entry>,  // sorted by name bytes
    pub last: bool,           // false: more frames follow for the same directory
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Entry {
    pub name: Vec<u8>,        // one path component
    pub kind: EntryKind,
    pub size: u64,            // files only
    pub mtime: Timestamp,
    pub mode: u32,            // permission bits (07777)
    pub uid: u32,
    pub gid: u32,
    pub extra: Option<Box<EntryExtra>>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct EntryExtra {
    pub link_target: Option<Vec<u8>>,       // symlinks
    pub hard_link_to: Option<FileId>,       // an earlier entry with the same (dev, inode)
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,    // when xattrs are preserved
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ListEnd { pub dirs: u64, pub files: u64, pub bytes: u64, pub io_errors: u32 }
```

Ordering rules the sender MUST obey and the receiver MUST enforce:

1. `Begin` first, `End` last, exactly once each.
2. A `DirListing` for directory `D` appears only **after** the listing that contained `D`'s own
   entry (the root has no entry). Listings of different directories may interleave freely.
3. File ids are unique and never reused. They need not be dense or ordered across listings.
4. `hard_link_to` refers to an id already sent.

The list stream uses codec zstd (level 1) whenever both sides have `caps::ZSTD`, independent of
`-z`: file names and repetitive metadata compress very well and the CPU cost is negligible next
to the `stat` calls that produced them.

### 7.5 Transfer streams (receiver ⇄ sender)

One stream carries one request and its response.

```rust
// srsync-proto/src/transfer.rs [sketch]
/// Receiver → sender. A request is: one of Full | Batch | Delta, then (Delta only) SigPart…,
/// then RequestEnd.
#[derive(Serialize, Deserialize, Debug)]
pub enum RequestFrame {
    Full { file: FileId },
    Batch { files: Vec<BatchItem> },
    Delta { file: FileId, params: ChunkParams, bases: u8 },
    SigPart { basis: u8, chunks: Vec<ChunkSig> }, // in basis order, then chunk order
    RequestEnd, // terminal
}

#[derive(Serialize, Deserialize, Debug)]
pub struct BatchItem {
    pub file: FileId,
    pub have: Option<[u8; 32]>, // BLAKE3 of the receiver's copy; only with --checksum
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub struct ChunkSig { pub len: u32, pub hash: [u8; 16] }

/// Sender → receiver. Response = per requested file one of
///   FileHeader (Data | Copy)* FileEnd      content follows
///   Unchanged                              batch item whose `have` hash matched
///   FileError                              may also interrupt a file after its FileHeader
/// and finally StreamEnd.
#[derive(Serialize, Deserialize, Debug)]
pub enum TransferFrame {
    FileHeader { file: FileId, size: u64, mtime: Timestamp }, // as found when the sender opened it
    Data { len: u32 },                            // followed by `len` raw bytes, len ≤ MAX_DATA
    Copy { basis: u8, first: u32, count: u32 },   // chunks first..first+count of that basis, in order
    FileEnd { len: u64, hash: [u8; 32], changed_during_read: bool },
    Unchanged { file: FileId },
    FileError { file: FileId, kind: FileErrorKind, message: String },
    StreamEnd, // terminal
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub enum FileErrorKind { Vanished, PermissionDenied, Io, NotAFile }
```

* `FileHeader.size`/`mtime` are authoritative for the transfer: the file may have changed since
  it was listed. The receiver applies *these* values to the destination.
* `FileEnd.hash` is BLAKE3-256 over exactly the bytes the receiver must end up with; `len` is
  their count. `changed_during_read` is set when the sender's `fstat` after reading differs from
  the one before (§8.13).
* `Copy` never appears in responses to `Full` or `Batch`.
* The response codec is zstd when compression was negotiated and the sender does not consider
  the content incompressible (§8.5); otherwise none.
* **Cancelling one transfer:** the receiver calls `stop()` on the response stream. The sender's
  write fails, it abandons the file and releases the worker. No other stream is affected.

### 7.6 Event stream (daemon → client)

```rust
// srsync-proto/src/event.rs [sketch] — `Event` and `ProgressSnapshot` are defined in §11.1
#[derive(Serialize, Deserialize, Debug)]
pub enum EventFrame {
    Event(Event),
    Progress(ProgressSnapshot),   // coalesced counters, at most every 200 ms
    Log { level: u8, target: String, message: String }, // only at EventLevel::Debug
    End, // terminal
}
```

The daemon writes `EventFrame::End` after its last event and **before** it writes its
`Finished` or `FinishedAck` on the control stream. The client drains the event stream up to
`End` before printing the final report, so no late item can appear below the summary.

The daemon filters by `hello.event_level` before sending. If the event stream's send buffer is
full the daemon **drops `Log` frames and coalesces `Progress`**; it never blocks the transfer on
the UI. `Event`s that carry errors are never dropped.

### 7.7 Limits

Violations are answered with `Abort{Limit}` (or `Protocol`). All are enforced before allocation.

| Limit | Value |
|---|---|
| Frame body | 1 MiB |
| `Data` payload | 1 MiB |
| Name (one path component) | 1,024 bytes; not empty; not `.` or `..`; no `/`; no NUL |
| Module name | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` |
| `Hello.paths` | exactly 1 for a push; 1–1,024 for a pull; each at most 1,024 components |
| Directory depth | 1,024 |
| Entries per `DirListing` frame | 4,096 (a directory may span many frames) |
| Symlink target | 4,096 bytes |
| xattrs per entry | 64 KiB total, 256 names |
| Chunks per `SigPart` | 8,192 |
| Chunks per basis | 16,777,216 |
| Bases per delta request | 4 |
| Files per `Batch` | 1,024 |
| `ChunkParams` | 1 KiB ≤ min ≤ avg ≤ max ≤ 16 MiB |
| Filter rules | 4,096 rules, 4 KiB per pattern |
| Concurrent transfer streams | `HelloAck.max_transfer_streams` |
| Time from handshake to `Hello` | 15 s |

The client pauses progress output while waiting for TOFU consent and reconnects if this deadline
expires before `Hello`; unauthenticated connections are still bounded by handshake admission.

### 7.8 Evolution rules

* New message variants are **appended** to enums (postcard encodes the variant index); existing
  variants and field orders never change within a protocol version.
* A new optional behavior gets a capability bit and is used only if present in `HelloAck.caps`.
* A change that an old peer cannot ignore bumps `PROTOCOL_VERSION`; peers keep supporting
  `MIN_PROTOCOL..=PROTOCOL_VERSION`. The ALPN token changes only if framing itself changes.
* An unknown enum variant is a protocol error. There is no "skip unknown frame" mechanism;
  capabilities make it unnecessary.


---

## 8. Sync engine

`srsync-engine` exposes two entry points. Everything else in this section is their internals.

```rust
// srsync-engine/src/lib.rs [sketch]
pub struct SessionCtx {
    pub link: Arc<dyn Link>,
    pub options: Arc<SessionOptions>,
    pub receive_policy: Arc<ReceivePolicy>,
    pub sig_cache: Option<Arc<SigCache>>, // local receiver-only cache; never sent on wire
    pub local: Option<Arc<LocalBridge>>,  // fast source lookup for local sync only
    pub caps: u64,
    pub fs: Arc<dyn PlatformFs>,
    pub events: EventSink,          // §11.1
    pub stats: StatsCollector,      // §11.5
    pub cancel: CancellationToken,  // first Ctrl-C, SIGTERM, Abort from the peer
    pub tuning: EngineTuning,       // jobs, io_threads, thresholds (Appendix A)
}

pub struct ReceivePolicy {
    pub allow_suid: bool,
    pub xattr_namespaces: Option<Vec<String>>,
    pub force_uid: Option<u32>,
    pub force_gid: Option<u32>,
    pub symlinks: SymlinkPolicy,
    pub append_only: bool,
    pub max_file_size: Option<u64>,
    pub max_partial_age: Option<Duration>,
}

/// Walk `sources`, stream the list, serve transfer requests until `Finished` arrives.
pub async fn run_sender(ctx: SessionCtx, sources: Vec<SourceSpec>) -> Result<SideStats, EngineError>;

/// Consume the list, decide, request, apply, delete, and finalize; then send `Finished`.
pub async fn run_receiver(ctx: SessionCtx, dest: DestSpec) -> Result<SideStats, EngineError>;
```

### 8.1 Sender pipeline

```
 sources ─► [walk pool]  io_threads × : bounded waves of open/read/filter, sort, assign ids, record in FileTable
               │ DirListing                                        (bounded queue: 64 listings)
               ▼
            [list encoder]  1 thread: frames ─► zstd ─► ChannelWriter ──► (pump task) ──► L stream

 T stream ─► (accept task) ─► read request ─► [read worker]  1 thread per active request:
                                               open via FileTable, read, chunk, hash, (compress),
                                               frames ─► ChannelWriter ──► (pump task) ──► T stream
```

**FileTable.** The sender must turn a `FileId` back into a path for as long as the session
lives. It stores each name once:

```rust
// srsync-engine/src/sender/table.rs [sketch]
pub struct FileTable {
    dirs: RwLock<HashMap<FileId, DirRecord>>,      // every directory seen so far
    listings: RwLock<Vec<ListingRecord>>,          // sorted by `first`; append-mostly
}
struct DirRecord { parent: FileId, name: Box<[u8]>, source_root: u32 }
struct ListingRecord {
    first: FileId,
    dir: FileId,
    kinds: Box<[EntryKind]>,
    name_ends: Box<[u32]>,   // prefix sums into `names`
    names: Box<[u8]>,        // all names of this listing, concatenated
}
impl FileTable {
    /// Binary search `listings` for the record containing `id`, then walk `dirs` up to the root.
    pub fn resolve(&self, id: FileId) -> Option<ResolvedSource>; // root fd + relative components
}
```

Cost ≈ name length + 5 bytes per entry (about 250 MB for ten million files). The walk assigns
ids by reserving a contiguous range per listing from an `AtomicU64`.

**Walk order.** The current walk uses bounded waves: directory opens, `readdir`, filtering and
sorting run in parallel, then listings are emitted in queue order and IDs are allocated
sequentially. A listing is emitted before its children enter a later wave, preserving rule 2 of
§7.4 and deterministic IDs. At most `io_threads` directory fds are open per wave. Symlinks are never followed.
With `--one-file-system`, a sub-directory whose `st_dev` differs from its source root is listed
as an empty directory and not descended.

**Serving a request.** The accept task reads the whole request (bounded by §7.7), validates every
`FileId` (must exist, must be `EntryKind::File`), and hands it to a read worker. The worker opens
the file with `O_RDONLY|O_NOFOLLOW` relative to the source root's directory fd, `fstat`s it,
sends `FileHeader`, streams the content, `fstat`s again, sends `FileEnd`. Any failure after
validation is a `FileError` for that file — never a session abort.

### 8.2 Receiver pipeline

```
 L stream ─► (pump) ─► [list decoder] 1 thread: zstd ─► frames ─► validate ─► DirTable.register
                           │ DirListing, gated: a directory is released only after its parent
                           ▼                     has been compared              (queue: 64)
                       [compare task] 1 async task: ensure dest dir, match names, decide (§8.4)
                           │ destination readdir + stat use bounded io_threads metadata pool
                           ▼ jobs (bounded channel: 128)
                       [streaming scheduler] spawned before list loop; transfers overlap compare
                         ├─ small files ─► batcher (256 files | 4 MiB | 50 ms) ─┐
                         ├─ whole file ─────────────────────────────────────────┤
                         └─ delta ─► [signature workers] chunk + hash the basis ┤
                                                                                ▼
                       (transfer task) × jobs: open T, send request, pump response
                           ▼ bytes                                              (queue: 4 slabs)
                       [apply worker] 1 thread per active transfer: (zstd) ─► frames ─► temp file,
                           │           verify, set metadata, rename (§8.7)
                           ▼
                       [dir finalizer] bottom-up: owner, mode, mtime of completed directories
                       [deleter]       after End and all transfers (§8.10)
                           ▼
                       Control::Finished
```

Parenthesized stages are tokio tasks; bracketed stages are pools or workers. The **gate** in the
list decoder exists because a child listing can arrive before the compare task has created (or
type-converted) the parent on disk; children wait in a map keyed by parent id. Compare remains
sequential; only destination name/metadata lookup is parallel. The transfer scheduler starts
before the list ends, and its bounded queue backpressures compare when the receiver is saturated.
Hard links, deletion and bottom-up directory finalization still wait for all transfers.

**Local-copy bypass.** A local sync installs an optional `LocalBridge` in both `SessionCtx`
values. `run_sender` publishes its append-only `FileTable` through a `OnceLock`; for eligible
whole-file regular-file jobs, the receiver resolves the source `FileId`, opens the source through
`SafeRoot`, clones or copies into a temporary destination file, then re-stats the source. If
identity, size or mtime changed, the temporary file is discarded and the ordinary in-memory
transfer proceeds. `--no-whole-file` keeps the delta stream path. Installation still uses the
shared metadata/atomic-rename path. Small-file batches are not bypassed.

**Signature cache.** The receiver may receive an optional `SigCache` in `SessionCtx`; it is never
part of the protocol. Entries are keyed by `(device, inode, size, mtime, ChunkParams)` and contain
bounded chunk lengths and hashes. Cache files are mode `0600`, opened with `O_NOFOLLOW`, validated
before use, and written through an atomic temporary file. A missing, corrupt, stale or
parameter-mismatched entry rebuilds the signature from the file. The final file BLAKE3 verification
remains mandatory after any delta operation.

### 8.3 Source and destination semantics

`srsync` keeps rsync's trailing-slash rule because users rely on it:

| Command | Result |
|---|---|
| `srsync src/ dst/` | The *contents* of `src` end up directly in `dst` |
| `srsync src dst/` | `dst/src/…` |
| `srsync a b c/ dst/` | `dst/a`, `dst/b`, and the contents of `c` merged into `dst` |
| `srsync file dst/` or `srsync file dst` where `dst` is a directory | `dst/file` |
| `srsync file newname` (one file source, `newname` not a directory) | The file is written as `newname` |

The sender presents all sources as one virtual root (`FileId(0)`): a source with a trailing
slash contributes its entries to the root listing; one without contributes a single entry (the
directory or file itself). If two sources contribute the same name to the root, the later one
wins and a warning is emitted. `ListFrame::Begin.root` is populated only when there is exactly
one source and it is a directory with a trailing slash.

The destination directory is created if missing (one level; all levels with `--mkpath`). The
rename case is handled on the receiver by a root-level name override; nothing else in the
pipeline knows about it.

These rules are the same for a local operand and for a path inside a module (§3.3): in both
cases the engine is handed a `SafeRoot` and a relative path (`SourceSpec`, `DestSpec`, §9.2).
For a remote operand, "`src`" and "`dst`" in the table are the path *inside the module*; the
module name itself never becomes a directory level, and the module root always behaves as if
it had a trailing slash. §13.3 lists every case as the daemon sees it, including the two things
that differ for a module root: its own metadata is never changed, and nothing is ever followed
or created outside it.

### 8.4 Comparison and decisions

For each source entry `S` and the destination entry `D` with the matching name (§9.3):

| `S` | `D` | Condition | Action |
|---|---|---|---|
| file | absent | | **Create** — batch if `S.size ≤ 64 KiB`, else whole; delta if a partial file exists (§8.9) |
| file | file | same size and mtime (within `--modify-window`) | **Up to date** — metadata only if mode/owner/xattrs differ |
| file | file | otherwise | **Update** — batch if small; delta if `S.size ≥ 256 KiB` and not `--whole-file`; else whole |
| file | dir, symlink, special | | **Replace** — remove `D`, then Create. A non-empty directory is removed only with `--delete`; otherwise this entry fails (exit 23) |
| dir | absent | | `mkdir` with mode `S.mode \| 0700`; final mode at directory finalization |
| dir | dir | | keep; metadata at directory finalization |
| dir | not a dir | | unlink `D`, then `mkdir` |
| symlink | symlink, same target | | up to date (mtime via `utimensat(AT_SYMLINK_NOFOLLOW)`) |
| symlink | anything else | | create under a temp name, `rename` over `D` |
| special | any | | skipped; one `SkippedSpecial` event per entry; not an error |

Modifiers, applied before the table:

* `--ignore-existing`: `D` present → skip. `--existing`: `D` absent → skip.
* `-u/--update`: `D` is a file with `D.mtime > S.mtime` → skip.
* `--size-only`: "same size" is enough for *up to date*.
* `--checksum`: "same size" files are never up to date by quick check. Small ones go into a
  batch with `have = BLAKE3(D)`, large ones through delta, where an all-matching result is
  detected without rewriting the file (§8.7, lazy materialization).
* `--min-size` / `--max-size`: files outside the range are skipped (and are not deletion
  candidates).
* A local copy (`srsync a/ b/`) implies `--whole-file` unless `--no-whole-file` is given.

Every decision emits an `Event::Decision` carrying the reason (`New`, `SizeDiffers`,
`MtimeDiffers`, `ChecksumRequested`, `KindDiffers`, `UpToDate`, …). That is what `-vv` prints and
what `--dry-run` reports.

### 8.5 Transfer modes

| Mode | When | Stream contents |
|---|---|---|
| **Batch** | file ≤ 64 KiB | Up to 256 files or 4 MiB per stream; flushed after 50 ms without a new item |
| **Whole** | larger file without a usable basis, or `--whole-file` | `FileHeader`, `Data`…, `FileEnd` |
| **Delta** | file ≥ 256 KiB with a basis (the old destination file and/or a partial file) | request carries the basis signature; response mixes `Copy` and `Data` |

A literal chunk larger than `MAX_DATA` is split across consecutive `Data` frames.

**Compression** (`-z`): the response stream is zstd-compressed unless the file name has a suffix
from the built-in incompressible list (`7z bz2 gz jpg jpeg mkv mov mp3 mp4 png webp xz zip zst` …,
extendable with `--skip-compress`). Batches are always compressed when `-z` is on. One zstd
context per stream; the encoder is flushed at each file boundary inside a batch.

### 8.6 Delta: content-defined chunks

**Parameters** are a pure function of the *source* file size, computed by the receiver (it knows
the size from the list) and sent in the request:

| Source size | avg chunk | min | max | chunks | signature |
|---|---|---|---|---|---|
| ≤ 128 MiB | 16 KiB | 4 KiB | 64 KiB | ≈ size / 16 KiB (at most ≈ 8,000) | up to ≈ 160 KiB |
| 1 GiB | 128 KiB | 32 KiB | 512 KiB | ≈ 8,000 | ≈ 160 KiB |
| ≥ 8 GiB | 1 MiB | 256 KiB | 4 MiB | ≈ size / 1 MiB | ≈ 20 bytes per chunk |

There is no size cliff between runs: the receiver chunks the old file with the parameters derived
from the *new* size and the sender reuses exactly those parameters, so both files are always
chunked identically, even when the file crossed a power-of-two size between runs. An optional
receiver signature cache can avoid the pre-transfer basis read; cache refresh after install
currently rereads and hashes the new file (see `PERFORMANCE.md` §15.5).

**Signature.** For each basis the receiver sends `(len, BLAKE3-128)` per chunk in file order.
Offsets are implied by the lengths. Chunk hashing is parallelized with rayon across the chunks of
one window.

**The reference implementation below was run against these scenarios** (24 MiB basis of random
data, parameters from `for_size`):

| Scenario | Ops | Literal bytes sent | Matched |
|---|---|---|---|
| identical file | 1 | 0 | 100% |
| 1,000 bytes inserted at offset 5,000,000 | 3 | 8,196 | 99.97% |
| 100,000 bytes deleted | 3 | 27,050 | 99.9% |
| 3 MiB appended | 160 | 3,147,591 | 88.9% |
| two 100-byte overwrites, far apart | 4 | 54,837 | 99.8% |
| unrelated 8 MiB file | 431 | 8,388,608 | 0% |
| empty file | 0 | 0 | — |
| resume: new 24 MiB file, first 15 MiB present as a partial (second basis) | 471 | 9,451,913 | 62.4% |

The windowed chunker was checked to produce exactly the cut points of whole-buffer
`FastCDC::new` for inputs from 0 bytes to 33 MiB with read sizes of 4 KiB, ≈ 1 MB and unlimited.

```rust
// srsync-delta/src/lib.rs [verified]
use std::collections::HashMap;
use std::io::{self, Read};
use fastcdc::v2020::FastCDC;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkParams { pub min: u32, pub avg: u32, pub max: u32 }

impl ChunkParams {
    pub fn for_size(size: u64) -> Self {
        let avg = (size / 8192).next_power_of_two().clamp(16 << 10, 1 << 20) as u32;
        Self { min: avg / 4, avg, max: avg * 4 }
    }
}

pub type ChunkHash = [u8; 16];

pub fn chunk_hash(data: &[u8]) -> ChunkHash {
    blake3::hash(data).as_bytes()[..16].try_into().unwrap()
}

/// Calls `f(offset, chunk)` for every content-defined chunk of `r`, in order, holding one window
/// in memory. Cut points are identical to `FastCDC::new` over the whole input.
pub fn for_each_chunk<R: Read>(
    mut r: R,
    p: ChunkParams,
    mut f: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut buf = vec![0u8; (p.max as usize * 4).max(4 << 20)];
    let (mut filled, mut base, mut eof) = (0usize, 0u64, false);
    loop {
        while !eof && filled < buf.len() {
            match r.read(&mut buf[filled..]) {
                Ok(0) => eof = true,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let mut consumed = 0usize;
        for c in FastCDC::new(&buf[..filled], p.min as usize, p.avg as usize, p.max as usize) {
            // A cut point is final only if the chunker saw `max` bytes ahead, or the input ended.
            if !eof && filled - c.offset < p.max as usize {
                break;
            }
            f(base + c.offset as u64, &buf[c.offset..c.offset + c.length])?;
            consumed = c.offset + c.length;
        }
        buf.copy_within(consumed..filled, 0);
        filled -= consumed;
        base += consumed as u64;
        if eof && filled == 0 {
            return Ok(base);
        }
    }
}

/// Built by the sender from the receiver's signature frames.
#[derive(Default)]
pub struct BasisIndex {
    /// layout[basis][chunk] = (offset, len); the receiver builds the same table for itself.
    pub layout: Vec<Vec<(u64, u32)>>,
    map: HashMap<ChunkHash, (u8, u32)>,
}

impl BasisIndex {
    pub fn add_basis(&mut self, sig: impl IntoIterator<Item = (u32, ChunkHash)>) -> u8 {
        let basis = self.layout.len() as u8;
        let mut chunks = Vec::new();
        let mut off = 0u64;
        for (i, (len, hash)) in sig.into_iter().enumerate() {
            self.map.entry(hash).or_insert((basis, i as u32)); // first occurrence wins
            chunks.push((off, len));
            off += len as u64;
        }
        self.layout.push(chunks);
        basis
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeltaOp {
    Copy { basis: u8, first: u32, count: u32 },
    Data(Vec<u8>),
}

#[derive(Debug)]
pub struct DeltaSummary { pub len: u64, pub hash: blake3::Hash, pub matched: u64, pub literal: u64 }

/// Sender side. One pass over the source: chunk, look up, coalesce adjacent copies, hash the file.
pub fn compute_delta<R: Read>(
    src: R,
    p: ChunkParams,
    index: &BasisIndex,
    mut emit: impl FnMut(DeltaOp) -> io::Result<()>,
) -> io::Result<DeltaSummary> {
    let mut hasher = blake3::Hasher::new();
    let (mut matched, mut literal) = (0u64, 0u64);
    let mut run: Option<(u8, u32, u32)> = None; // pending Copy{basis, first, count}
    let len = for_each_chunk(src, p, |_, data| {
        hasher.update(data);
        match index.map.get(&chunk_hash(data)) {
            // The length check makes a 128-bit collision between chunks of different size harmless.
            Some(&(basis, idx)) if index.layout[basis as usize][idx as usize].1 as usize == data.len() => {
                matched += data.len() as u64;
                match &mut run {
                    Some((b, first, count)) if *b == basis && *first + *count == idx => *count += 1,
                    _ => {
                        if let Some((basis, first, count)) = run.replace((basis, idx, 1)) {
                            emit(DeltaOp::Copy { basis, first, count })?;
                        }
                    }
                }
            }
            _ => {
                literal += data.len() as u64;
                if let Some((basis, first, count)) = run.take() {
                    emit(DeltaOp::Copy { basis, first, count })?;
                }
                emit(DeltaOp::Data(data.to_vec()))?;
            }
        }
        Ok(())
    })?;
    if let Some((basis, first, count)) = run.take() {
        emit(DeltaOp::Copy { basis, first, count })?;
    }
    Ok(DeltaSummary { len, hash: hasher.finalize(), matched, literal })
}
```

Production notes on top of the reference code:

* `emit` writes `TransferFrame`s straight into the stream writer; `Data` borrows the chunk
  instead of copying it into a `Vec`.
* For whole and batch transfers the sender skips chunking: it reads 1 MiB slabs, updates the file
  hasher (`update_rayon` for slabs ≥ 1 MiB) and emits `Data`.
* **Integrity does not rest on the 128-bit chunk hashes.** They only select which bytes to reuse.
  The receiver recomputes BLAKE3-256 over everything it writes and compares it with
  `FileEnd.hash`; a wrong match, a basis modified mid-transfer or a bug all surface there.

### 8.7 Applying a transfer

```rust
// srsync-engine/src/receiver/apply.rs [sketch]
fn apply_file(job: &FileJob, frames: &mut FrameReader, fs: &dyn PlatformFs) -> Result<Outcome, FileError> {
    let TransferFrame::FileHeader { size, mtime, .. } = frames.next()? else { return Err(protocol()) };
    let mut out = LazyOutput::new(job, size);     // creates the temp file on first real write
    let mut hasher = blake3::Hasher::new();
    loop {
        match frames.next()? {
            TransferFrame::Data { len } => {
                let data = frames.read_payload(len)?;          // ≤ MAX_DATA, reused buffer
                out.materialise(&mut hasher)?;
                hasher.update(data);
                out.write_all(data)?;
            }
            TransferFrame::Copy { basis, first, count } => {
                let (off, len) = job.bases.range(basis, first, count)?;   // bounds-checked
                if out.is_identity_so_far(basis, off) {
                    out.extend_identity(len);                  // nothing written yet (see below)
                } else {
                    out.materialise(&mut hasher)?;
                    copy_hashing(job.bases.file(basis), off, len, &mut out, &mut hasher)?;
                }
            }
            TransferFrame::FileEnd { len, hash, changed_during_read } => {
                if out.is_pure_identity(len) {
                    return Ok(Outcome::Unchanged { mtime });   // destination already has this content
                }
                out.materialise(&mut hasher)?;
                if out.written() != len || hasher.finalize().as_bytes() != &hash {
                    out.discard();
                    return Err(FileError::VerifyFailed);
                }
                out.install(job, mtime, fs)?;                  // metadata, rename (below)
                return Ok(Outcome::Installed { changed_during_read });
            }
            TransferFrame::FileError { kind, message, .. } => {
                out.discard();
                return Err(FileError::Source(kind, message));
            }
            _ => return Err(protocol()),
        }
    }
}
```

**Lazy materialization.** As long as the operations received so far are `Copy` operations that
reproduce basis 0 (the existing destination file) from offset 0 without a gap, nothing is
written. If the stream ends in that state with the full length, the file is *unchanged* and only
metadata is fixed up — this is how `--checksum` and "mtime changed, content did not" avoid
rewriting gigabytes. On the first operation that breaks the pattern, the prefix is copied from
the basis into the temp file (feeding the hasher) and normal processing continues.

**Install sequence** (all by file descriptor or relative to the directory fd, never by path):

1. Temp file `.<name>.<8 random chars>.srsync-tmp`, opened
   `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, mode `0600`. Space is preallocated to
   `FileHeader.size` (best effort).
2. Write and hash. Verify length and hash.
3. `fchown` (if preserving owner/group and permitted), then `fchmod` — in this order, because
   `chown` clears set-uid bits. Then xattrs. Then `futimens`.
4. `fsync` when `--fsync`.
5. `renameat` over the final name. The old content stays intact until this instant.
6. Unlink the partial file if one was used. Emit `Event::Item`.

Hard links (`-H`): an entry with `hard_link_to` is not transferred; once the target is
installed, `linkat` to a temp name and `renameat`.

**Directory finalization.** A directory's owner, mode and mtime are applied when its listing is
complete and all its children (including sub-directories) are finished — bottom-up, because
creating a child changes the parent's mtime. With `--fsync`, the directory is `fsync`ed then.

### 8.8 Metadata

| Attribute | Flag | Notes |
|---|---|---|
| mtime | `-t` (default on) | Nanoseconds end to end. If the destination filesystem stores coarser timestamps the quick check would never match; the receiver probes this once per session (write, read back) and compares at the coarser granularity |
| mode | `-p` (default on) | Bits `07777`. Without `-p`, new files get `S.mode & ~umask` |
| symlinks | `-l` (default on) | Target bytes are stored verbatim. Never followed on either side |
| owner, group | `-o`, `-g` (in `-a`) | Mapped by **name** (`caps::ID_NAMES`): the sender announces `uid → name` in `IdMap`; the receiver resolves names with `getpwnam_r`/`getgrnam_r` (cached) and falls back to the number. `--numeric-ids` disables mapping. `EPERM` on `chown` when not root is ignored, as in rsync |
| xattrs | `-X` | Inline in the list. Linux: `user.*` (plus `security.*`, `trusted.*` as root). macOS: all except `com.apple.quarantine` and `com.apple.provenance`. Names are passed through unchanged between platforms |
| hard links | `-H` | Sender tracks `(dev, ino)` for files with `nlink > 1` |
| devices, FIFOs, sockets | — | Listed as `Special`, skipped, reported |
| ACLs, sparse layout, creation time, BSD flags | — | Not preserved in v1 |

### 8.9 Partial files and resume

When a transfer is interrupted (connection lost, abort, cancel) and `--partial` is on (default):

* a temp file with at least 1 MiB written is renamed to `.<name>.srsync-partial`
  (replacing an older one); smaller ones are removed;
* a temp file that **failed verification** is always removed.

On the next run the compare stage sees the partial file next to (or instead of) the destination
file and issues a delta request whose bases are `[destination (if any), partial]`. The chunks
already received match and are copied locally; only the remainder crosses the network. No
resume offsets, no protocol state: resume is just delta with a second basis (verified, §8.6).

Names matching `.*.srsync-tmp` and `.*.srsync-partial` are reserved: the sender never lists
them, the receiver never treats them as extraneous, a temp file older than 24 h is removed when
encountered, and a partial file whose source entry no longer exists is removed when `--delete`
is active (otherwise counted in the statistics as stale).

### 8.10 Deletion (`--delete`)

* Candidates are destination entries with no matching source entry, collected per directory
  during comparison, plus whole destination directories absent from the source.
* Deletion runs **after** all transfers (rsync's `--delete-after`): a failed run never leaves
  the destination with less data than before.
* Entries excluded by the filter rules are protected unless `--delete-excluded`.
* **If the sender reported any I/O error (`ListEnd.io_errors > 0`) nothing is deleted** and a
  warning explains why — an unreadable source directory must not look like an empty one.
* `--max-delete N`: if more than `N` entries would be deleted, none are, and the run exits 25.
* Directories are removed depth-first with fd-relative `unlinkat`; mount points are not crossed.
* The daemon refuses `delete` unless the module has `allow_delete = true`.

### 8.11 Filter rules

```rust
// srsync-proto/src/filter.rs [sketch]
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FilterRule { pub action: FilterAction, pub pattern: Vec<u8> }
#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub enum FilterAction { Include, Exclude }
```

Semantics (the commonly used subset of rsync's):

* Rules are evaluated in command-line order; **the first match decides**; no match = included.
* A pattern without `/` matches the last path component at any depth (`*.o`).
* A leading `/` anchors the pattern at the transfer root (`/build`).
* A trailing `/` matches directories only (`cache/`).
* `*` matches within a component, `**` across components, `?` one character, `[…]` a class.
* An excluded directory is not descended into.
* `--exclude-from` / `--include-from FILE` read one pattern per line (`#` comments).

Rules compile to `globset` matchers with `literal_separator(true)`. The **sender** applies them
while walking (excluded entries are never listed). The **receiver** applies them to destination
names for deletion protection. Both use the same crate code, so the two sides cannot disagree.

### 8.12 Dry run (`-n`)

The sender behaves normally. The receiver compares and decides but performs no mutation: no
`mkdir`, no transfer requests, no deletes. Children of a directory that would be created are
reported as new without touching the filesystem. Events are emitted as usual with
`dry_run = true`; the report states what *would* be transferred (sizes from the list; delta
savings are unknown and shown as such).

### 8.13 Files that change, vanish or fail

| Situation | Detected by | Handling |
|---|---|---|
| Source file disappears after listing | sender `open` → `ENOENT` | `FileError{Vanished}`; warning; exit 24 if nothing worse happened |
| Source unreadable | sender `open`/`read` error | `FileError`; error event; exit 23 |
| Source modified while being read | sender `fstat` before ≠ after | The content sent is installed (it is self-consistent with its hash). The receiver re-requests the file once at the end of the run; if it changed again: warning `still changing` |
| Verification fails | receiver hash ≠ `FileEnd.hash` | Temp discarded; retried as a **whole** transfer, at most twice; then error, exit 23 |
| Destination entry cannot be written | receiver I/O error | Error event for that entry; others continue; exit 23 |
| Out of space | `ENOSPC` on the receiver | Fatal: `Abort{Io}`, exit 11. Partial files are kept |
| Name not representable on the destination | §9.3 | Error event for that entry; exit 23 |

Per-file problems never abort the session. Fatal conditions are: protocol violations, loss of
the connection, `ENOSPC`, an unusable destination root, and cancellation.


---

## 9. Filesystem layer (`srsync-fs`)

All `cfg(target_os)` code lives here. The engine calls a trait; nothing outside this crate names
a syscall.

### 9.1 `PlatformFs`

```rust
// srsync-fs/src/lib.rs [sketch]
use std::os::fd::{BorrowedFd, OwnedFd};

pub struct RawEntry {
    pub name: Vec<u8>,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime: Timestamp,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct FsCaps {
    pub case_sensitive: bool,
    pub normalization_sensitive: bool, // false: "é" (NFC) and "e"+"´" (NFD) name the same file
    pub reflink: bool,
    pub mtime_granularity_ns: u32,
    pub xattrs: bool,
}

pub trait PlatformFs: Send + Sync + 'static {
    /// One pass over a directory: names plus `lstat` data, "." and ".." removed, unsorted.
    fn read_dir(&self, dir: BorrowedFd<'_>, out: &mut Vec<RawEntry>) -> io::Result<()>;
    /// Parallel no-follow metadata lookup, bounded by `threads`.
    fn read_dir_parallel(&self, dir: BorrowedFd<'_>, out: &mut Vec<RawEntry>, threads: usize)
        -> io::Result<()>;
    /// Empirical probe of the filesystem holding `dir` (creates and removes probe files).
    fn probe(&self, dir: BorrowedFd<'_>) -> io::Result<FsCaps>;
    /// Copy `len` bytes between files, in the kernel where possible. Returns bytes copied.
    fn copy_range(&self, src: BorrowedFd<'_>, src_off: u64, dst: BorrowedFd<'_>, dst_off: u64, len: u64)
        -> io::Result<u64>;
    /// Copy-on-write clone of a whole file to a new name. `Ok(false)` = not supported here.
    fn reflink(&self, src: BorrowedFd<'_>, dst_dir: BorrowedFd<'_>, dst_name: &[u8]) -> io::Result<bool>;
    fn preallocate(&self, file: BorrowedFd<'_>, len: u64) -> io::Result<()>;
    fn advise_sequential(&self, file: BorrowedFd<'_>);
    /// Durable flush. Linux: fsync. macOS: fcntl(F_FULLFSYNC) — plain fsync does not flush the drive cache.
    fn sync(&self, fd: BorrowedFd<'_>) -> io::Result<()>;
    fn list_xattrs(&self, file: BorrowedFd<'_>) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>>;
    fn set_xattrs(&self, file: BorrowedFd<'_>, xattrs: &[(Vec<u8>, Vec<u8>)]) -> io::Result<()>;
}

pub fn platform() -> Arc<dyn PlatformFs>; // LinuxFs or MacFs
```

Operations that are identical on both systems (`openat`, `mkdirat`, `renameat`, `unlinkat`,
`symlinkat`, `linkat`, `fchmod`, `fchown`, `futimens`, `utimensat`, `fstat`) are plain functions
over `rustix` in the same crate, not trait methods.

| Operation | Linux | macOS |
|---|---|---|
| `read_dir` / `read_dir_parallel` | `getdents64` + bounded parallel `statx`/`fstatat(AT_SYMLINK_NOFOLLOW)` per entry | `readdir` + bounded parallel `fstatat`; a bulk `getattrlistbulk` path remains future work |
| `copy_range` | `copy_file_range` (falls back to read/write on `EXDEV`/`ENOSYS`/`EINVAL`) | `pread`/`pwrite` loop |
| `reflink` | `ioctl(FICLONE)` where supported | `fclonefileat` (APFS) |
| `preallocate` | `fallocate(FALLOC_FL_KEEP_SIZE)` | `fcntl(F_PREALLOCATE)` |
| `advise_sequential` | `posix_fadvise(SEQUENTIAL)` | `fcntl(F_RDAHEAD, 1)` |
| `sync` | `fsync` | `fcntl(F_FULLFSYNC)` |
| xattrs | `flistxattr`/`fgetxattr`/`fsetxattr` | same names, Darwin signatures (the `xattr` crate hides this) |

### 9.2 `SafeRoot`: confined path resolution

Every path that originates from the peer — the module-relative path in `Hello`, every entry
name — is resolved by walking **one component at a time from a trusted directory fd, never
following symlinks**. No string concatenation, no `canonicalize`, no check-then-use.

This is layer 4 of §3.3.3: the mechanism that keeps a client inside its module, and equally a
pulling client's receiver inside its destination directory.

```rust
// srsync-fs/src/safe_root.rs [verified on Linux with rustix 1.1: the checks listed below the code]
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RawMode};
use rustix::io::Errno;

pub const MAX_NAME: usize = 1024;
pub const MAX_DEPTH: usize = 1024;
// `EntryKind { File, Dir, Symlink, Special }` is the enum of §7.2.

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what)
}

/// One path component as it may appear on the wire (§7.7).
pub fn validate_name(name: &[u8]) -> io::Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name != b"."
        && name != b".."
        && !name.contains(&b'/')
        && !name.contains(&0);
    if ok { Ok(()) } else { Err(invalid("invalid path component")) }
}

/// Strict split of a relative path received from the peer. Nothing is repaired here: an empty
/// component (leading, trailing or doubled '/'), "." or ".." is an error. Empty input = the root.
pub fn split_relative(path: &[u8]) -> io::Result<Vec<&[u8]>> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let comps: Vec<&[u8]> = path.split(|&c| c == b'/').collect();
    if comps.len() > MAX_DEPTH {
        return Err(invalid("path too deep"));
    }
    for c in &comps {
        validate_name(c)?;
    }
    Ok(comps)
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

pub struct SafeRoot {
    root: OwnedFd,
}

/// Where a peer-supplied path leads, without having followed any symlink.
pub enum Located {
    /// The path was empty: the root directory itself.
    Root,
    /// `parent` is an open directory at or below the root; `name` is the last component.
    /// `kind` is `None` when nothing with that name exists.
    Entry { parent: OwnedFd, name: Vec<u8>, kind: Option<EntryKind> },
}

impl SafeRoot {
    /// `path` is the *local, trusted* module or operand path. Symlinks in it are followed:
    /// the administrator (or the local user) chose it.
    pub fn open(path: &Path) -> io::Result<Self> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        Ok(Self { root: rustix::fs::open(path, flags, Mode::empty())? })
    }

    /// Open the directory `rel` below the root. With `create`, missing levels are made with that mode.
    pub fn open_dir(&self, rel: &[&[u8]], create: Option<u32>) -> io::Result<OwnedFd> {
        let mut cur = self.root.try_clone()?;
        for name in rel {
            validate_name(name)?;
            cur = match rustix::fs::openat(&cur, *name, dir_flags(), Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) if create.is_some() => {
                    let mode = Mode::from_raw_mode(create.unwrap_or(0o700) as RawMode);
                    match rustix::fs::mkdirat(&cur, *name, mode) {
                        Ok(()) | Err(Errno::EXIST) => {}
                        Err(e) => return Err(e.into()),
                    }
                    rustix::fs::openat(&cur, *name, dir_flags(), Mode::empty())?
                }
                // ENOTDIR / ELOOP: a symlink or a file is in the way. Never a redirect.
                Err(e) => return Err(e.into()),
            };
        }
        Ok(cur)
    }

    /// Resolve a relative path from the peer. The parents are walked with `open_dir`;
    /// the last component is only `lstat`ed, so a symlink there is reported, not followed.
    pub fn locate(&self, rel: &[u8], create_parents: Option<u32>) -> io::Result<Located> {
        let comps = split_relative(rel)?;
        let Some((name, parents)) = comps.split_last() else {
            return Ok(Located::Root);
        };
        let parent = self.open_dir(parents, create_parents)?;
        let kind = match rustix::fs::statat(&parent, *name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Some(match FileType::from_raw_mode(st.st_mode as RawMode) {
                FileType::RegularFile => EntryKind::File,
                FileType::Directory => EntryKind::Dir,
                FileType::Symlink => EntryKind::Symlink,
                _ => EntryKind::Special,
            }),
            Err(Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Located::Entry { parent, name: name.to_vec(), kind })
    }
}
```

What was run against this code (a module directory containing `a/b/file.txt`, an absolute and a
relative symlink leaving the module, a symlink `inside -> a`, and a symlink *to* the module):

| Input | Result |
|---|---|
| `""`, `a/b`, `a/b/file.txt`, `a/b/missing` | `Root`, `Dir`, `File`, `None` |
| `escape`, `inside` as the **last** component | `Symlink` — reported, not followed |
| `escape/secret`, `escape-rel/secret`, `inside/b` (symlink as an **intermediate** component) | error `ENOTDIR`; nothing outside is opened. The link that stays inside the module is refused as well |
| `open_dir(["escape", "made"], create)` | error; nothing is created outside |
| `a/b/file.txt/x` (a file in the way) | error `ENOTDIR` |
| `..`, `a/../..`, `/etc`, `a//b`, `a/`, `./a`, a name containing NUL | `InvalidInput` before any system call |
| `open_dir(["new", "sub"], create)`, `locate("p/q/leaf", create)` | directories created inside the root |
| `SafeRoot::open` on a symlink to the module directory | works: the configured path is trusted |
| Rename the module directory after `open`, create a new one under the old name | the open root keeps addressing the original directory |

* A symlink where a directory is expected is an error, not a redirect. This is what makes
  module confinement hold even if a client first uploads a symlink pointing outside the module
  and then tries to write "through" it. Linux reports it as `ENOTDIR` (observed; `O_DIRECTORY`
  takes precedence over `O_NOFOLLOW`), macOS is expected to report `ELOOP` (not yet run there).
  Both MUST be handled identically. Because `ENOTDIR` does not say whether a link or a file was
  in the way, the code that builds the user-facing message does one `fstatat(AT_SYMLINK_NOFOLLOW)`
  on the failing component to choose between "not a directory" and "not a directory (symbolic
  links are not followed)". That call only words the message; it grants nothing.
* The walk refuses links that stay inside the root just as it refuses links that leave it
  (§3.3.6). There is no "safe link" test: any such test resolves the link and can be raced.
* The root is addressed by descriptor from `open` on. Renaming or replacing the module directory
  during a session does not redirect the session, and the root itself cannot be removed or
  replaced through the session, because no operation ever names it relative to a parent.
* `validate_name` and `split_relative` are the only functions that turn peer bytes into path
  components, on both sides and for every message. `split_relative` is strict by design; the
  lenient normalizer lives in the client's operand parser (§12.2) and nowhere else.
* The receiver keeps an LRU cache of open directory fds keyed by directory `FileId`, so each
  entry costs one `openat`, not one per path component. Capacity 256; raise `RLIMIT_NOFILE` to
  the hard limit at start-up.
* On Linux, each component open first uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
  RESOLVE_NO_MAGICLINKS)`. On `ENOSYS`, `EPERM`, `EINVAL` or `E2BIG` it falls back to the existing
  fd-relative `openat(O_NOFOLLOW)` component walk. macOS uses the component walk directly. Other
  errors (including a symlink/beneath violation) are not retried through a weaker path.
* The same code is used for the *source* tree on the sender: a file id resolves to
  (root fd, components), then `openat(…, O_NOFOLLOW)`.
* **Every other operation follows the same shape:** obtain the parent directory descriptor
  through `open_dir`/`locate` (or the cache), then act on a single validated name relative to it
  with the no-follow variant — `openat(O_NOFOLLOW)`, `fstatat(AT_SYMLINK_NOFOLLOW)`, `unlinkat`,
  `renameat`, `symlinkat`, `linkat` without `AT_SYMLINK_FOLLOW`, `utimensat(AT_SYMLINK_NOFOLLOW)`.
  A function in `srsync-engine` that takes a `&Path` built from peer data is a bug; the type
  that crosses the crate boundary is (directory fd, name).

**The two kinds of root.** A session has exactly one `SafeRoot` per source or destination, and
it is created from a *trusted* path in one of two ways. After that the engine cannot tell them
apart, which is why module confinement needs no special cases in the engine.

| | Root opened from | Relative path comes from |
|---|---|---|
| Daemon | `module.path` of the authorized module (§13.3) | `Hello.paths`, split with `split_relative` |
| Client or local copy | the operand itself when it ends in `/`, otherwise its parent directory — both opened normally, following symlinks, because the local user typed them | nothing, or the operand's last component |

```rust
// srsync-engine/src/lib.rs [sketch]
/// One source of a transfer. `path` empty = the root directory itself.
pub struct SourceSpec { pub root: Arc<SafeRoot>, pub path: Vec<u8>, pub trailing_slash: bool }
/// The destination of a transfer.
pub struct DestSpec {
    pub root: Arc<SafeRoot>,
    pub path: Vec<u8>,
    pub trailing_slash: bool,
    /// True on a daemon. The directory behind `root` (the module root) never has its mode, owner
    /// or times set, even when it is the destination directory itself (`path` empty). §13.3
    pub protect_root: bool,
}
```

### 9.3 Names

File names are byte strings on the wire and in memory.

| Issue | Rule |
|---|---|
| Validation | §7.7. Violations by the peer are protocol errors; violations found on the local disk cannot happen |
| Non-UTF-8 names | Fine Linux → Linux. On a macOS destination the filesystem rejects them (`EILSEQ`): per-entry error "name not representable", exit 23 |
| Case-insensitive destination (APFS default) | See matching below |
| Normalization-insensitive destination (APFS, HFS+) | See matching below |
| Reserved names | `.*.srsync-tmp`, `.*.srsync-partial` (§8.9) |

**Matching source names to destination names.** The receiver probes the destination root once
(`FsCaps`) by creating a probe file and looking it up under a case variant and an NFD variant.
It then derives a **match key** for every name:

| Destination filesystem | Key |
|---|---|
| case-sensitive, normalization-sensitive (ext4, XFS, Btrfs, case-sensitive APFS) | the bytes |
| normalization-insensitive | NFC of the name (bytes if not valid UTF-8) |
| case-insensitive | lower-cased NFC of the name |

For one directory the receiver builds `key → destination entry` from its own `read_dir`, then
looks up each source entry by key.

* Equal keys with different bytes (`Makefile` vs `makefile`, NFC vs NFD) are **the same file**.
  It is compared and updated in place; no delete-and-recreate loop on the next run.
* **Collision:** two *source* entries of one directory with the same key cannot both exist on
  that destination. The first in byte order is synchronized; each further one produces
  `Event::Error{NameCollision}` naming both, is skipped, and the run exits 23. Nothing is
  silently overwritten.
* The probe result is assumed to hold for the whole destination tree. (Per-directory `casefold`
  on ext4 and mixed mounts below the destination are not detected in v1.)

### 9.4 Reflink and clone-and-patch

When `PlatformFs::reflink` is supported, the receiver clones basis 0 to its generated temporary
name before applying a delta. A `Copy` from basis 0 at the identical output offset is already
present in the clone, so the receiver hashes that source range without writing it. Other `Copy`
operations read from the original basis and write at the current output offset; `Data` writes
literal bytes. The output is truncated to the verified new size and still passes the normal
whole-file BLAKE3 check before atomic installation. If clone creation is unsupported, the receiver
uses the original materialize-and-copy path.

Linux uses `FICLONE` where available; macOS uses `fclonefileat` on APFS and falls back on
`ENOTSUP`, `EXDEV`, `EINVAL` or `ENOSYS`. Local regular-file transfers use the same clone attempt
before falling back to `copy_range`. The macOS path is implemented but has not been executed on the
Linux development host.

### 9.5 I/O backends

All file I/O is positional and blocking (`pread`/`pwrite` via `std::os::unix::fs::FileExt`) on
worker threads (D14). Read buffer 1 MiB; `advise_sequential` on every file opened for transfer.
`mmap` MUST NOT be used for file contents.

`io_uring` is deliberately absent. Should profiling (§17) show `stat`/`open` syscall overhead
dominating small-file workloads on Linux, the place to add it is behind `PlatformFs::read_dir`
and a batch `open+read+close` helper for the small-file path — both are already narrow, purely
synchronous interfaces, so a ring can be driven from the calling worker thread without touching
the engine.

---

## 10. Concurrency and memory

### 10.1 Thread and task inventory

| Name | Kind | Count | Does |
|---|---|---|---|
| tokio runtime | worker threads | min(4, cores) | QUIC, pumps, planner, control stream, timers, signals |
| `srsync-io-N` | threads, fixed pool | `--io-threads` (default min(2 × cores, 16)) | sender walk; receiver compare, finish, delete |
| `srsync-sig-N` | threads, fixed pool | min(cores, 4) | basis signatures (each uses rayon for chunk hashes) |
| transfer workers | `tokio::task::spawn_blocking` | ≤ `--jobs` (receiver), ≤ `max_transfer_streams` (sender) | one per active transfer stream: read or apply |
| list encoder / decoder | thread | 1 | zstd + framing of the list stream |
| rayon global pool | threads | cores | BLAKE3 `update_rayon`, signature hashing |
| reporter | tokio task | 1 | drains the event hub at 10 Hz, draws |

The fixed pools pull from bounded `crossbeam-channel` queues. Tokio's blocking pool is used only
for transfer workers, whose number is bounded by a semaphore, so it can never grow unbounded.

### 10.2 The bridge between threads and streams

Worker threads see `std::io::Read`/`Write`; tasks see slabs of `Bytes`. This pair of adapters is
the only place where the two worlds meet.

```rust
// srsync-engine/src/bridge.rs [verified: 3 MB payload, frames → zstd → ChannelWriter → pump →
// duplex pipe → pump → ChannelReader → zstd → frames, hash checked]
use std::io::{self, Read, Write};
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Sync `Write` whose output is handed to an async pump in slabs.
pub struct ChannelWriter {
    tx: mpsc::Sender<Bytes>,
    buf: BytesMut,
    slab: usize,
}

impl ChannelWriter {
    pub fn new(tx: mpsc::Sender<Bytes>, slab: usize) -> Self {
        Self { tx, buf: BytesMut::with_capacity(slab), slab }
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= self.slab {
            self.flush()?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let slab = self.buf.split().freeze();
        // Blocks while the pump (hence the network) is slower than this thread: backpressure.
        self.tx.blocking_send(slab).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

/// Sync `Read` over slabs delivered by an async pump. A closed channel is end-of-stream.
pub struct ChannelReader {
    rx: mpsc::Receiver<Bytes>,
    cur: Bytes,
}

impl ChannelReader {
    pub fn new(rx: mpsc::Receiver<Bytes>) -> Self {
        Self { rx, cur: Bytes::new() }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.cur.is_empty() {
            match self.rx.blocking_recv() {
                Some(b) => self.cur = b,
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.cur.len());
        out[..n].copy_from_slice(&self.cur.split_to(n));
        Ok(n)
    }
}

/// channel → stream. The caller finishes the stream (`shutdown`) only after the producer
/// reported success; otherwise it resets it.
pub async fn pump_out<W: AsyncWrite + Unpin>(mut rx: mpsc::Receiver<Bytes>, w: &mut W) -> io::Result<u64> {
    let mut total = 0u64;
    while let Some(slab) = rx.recv().await {
        w.write_all(&slab).await?;
        total += slab.len() as u64;
    }
    Ok(total)
}

/// stream → channel. Ends at end-of-stream or when the consumer went away.
pub async fn pump_in<R: AsyncRead + Unpin>(r: &mut R, tx: mpsc::Sender<Bytes>, slab: usize) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let mut buf = BytesMut::with_capacity(slab);
        let n = r.read_buf(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        total += n as u64;
        if tx.send(buf.freeze()).await.is_err() {
            return Ok(total); // consumer stopped early; the caller decides whether to `stop` the stream
        }
    }
}
```

Usage on the sending side, with compression:

```rust
// [verified]
let mut w = zstd::stream::write::Encoder::new(ChannelWriter::new(tx, 256 << 10), level)?;
write_frame(&mut w, &TransferFrame::FileHeader { /* … */ })?;
// … Data frames followed by their payload via w.write_all(chunk) …
write_frame(&mut w, &TransferFrame::StreamEnd)?;
w.finish()?.flush()?; // end the zstd stream, then push the last slab; dropping `tx` ends the pump
```

`blocking_send`/`blocking_recv` panic if called on a runtime worker thread. That is a feature:
it turns "blocking code accidentally running in a task" into an immediate, loud failure in tests.

### 10.3 Queues and memory budget

| Queue | Capacity | Item |
|---|---|---|
| walk → list encoder | 64 | `DirListing` (≤ 4,096 entries) |
| list decoder → compare | 64 | `DirListing` |
| compare → planner | 4,096 | `Action` |
| planner → signature pool | 2 × signature threads | job |
| planner → transfer tasks | `jobs` | request |
| worker ⇄ pump (each direction) | 4 | 256 KiB slab |
| event hub | 8,192 | `Event`; overflow drops non-error events and counts them |

Steady-state memory per active transfer and side: chunk window (4–16 MiB) + zstd context
(≈ 1–8 MiB) + 2 MiB of slabs. With `--jobs 8`: roughly 60–200 MiB, plus the QUIC receive window
(64 MiB), plus the file table (§8.1). Nothing grows with file size, and only the file table and
the deletion candidate lists grow with file count.

### 10.4 Cancellation and shutdown

A single `CancellationToken` per session is triggered by: the first `SIGINT`/`SIGTERM`, an
`Abort` from the peer, loss of the connection, or a fatal local error.

1. Tasks `select!` on the token and stop issuing new work.
2. Worker threads check an `AtomicBool` mirror of the token between files and between frames;
   blocked `blocking_send`/`blocking_recv` calls return because the other end is dropped.
3. The receiver converts in-flight temp files to partial files or removes them (§8.9).
4. If the connection is still alive, `Abort{Cancelled}` is sent and the connection closed.
5. The client prints the statistics gathered so far, marked **interrupted**, and exits 20.

A second `SIGINT` exits immediately. Temp files may remain; a later run removes them once they
are older than 24 h (§8.9).

### 10.5 Rules

* No file-system call and no hashing in an `async fn`. `tokio::fs` is not used.
* No unbounded channel anywhere.
* No lock held across `.await`; no lock held while calling into the file system.
* Atomics (`Relaxed`) for hot counters; events for discrete facts.
* Every `spawn`ed task and thread is joined; its error is propagated, not logged and forgotten.


---

## 11. Observability: progress, verbose output, statistics

The three user-facing reports are three consumers of one data source (D15).

```
 engine (local role) ──► Counters (atomics) ───────────────┐
        │                                                  ├──► ProgressReporter   stderr, on by default
        └──► EventSink ──► Event hub ◄── E stream ◄── remote role's EventSink
                              │                            ├──► VerboseReporter    stdout, -v / -i
 tracing (all crates) ────────┼────────────────────────────┼──► log layers         stderr, --log-file
                              └────────────────────────────┴──► StatsCollector ──► final report
```

### 11.1 Event model

```rust
// srsync-proto/src/event.rs [sketch]
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Event {
    Phase(Phase),                    // Connecting, Handshake, Scanning, Transferring, Deleting, Finalizing, Done
    Connected(Box<ConnInfo>),        // peer address, fingerprints, identity algorithm, handshake time, RTT
    Decision(Box<Decision>),         // one per source entry; built only at EventLevel::Debug
    Item(Box<Item>),                 // one per entry that was created, updated, or had metadata changed
    Deleted { path: Vec<u8>, kind: EntryKind },
    Warning { path: Option<Vec<u8>>, code: WarnCode, message: String },
    Error { path: Option<Vec<u8>>, code: ErrorCode, message: String },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Decision {
    pub path: Vec<u8>,
    pub kind: EntryKind,
    pub size: u64,
    pub action: Action,   // UpToDate, MetaOnly, Batch, Whole, Delta, Mkdir, Symlink, HardLink, Skip
    pub reason: Reason,   // New, SizeDiffers, MtimeDiffers, ChecksumRequested, KindDiffers, Same, Filtered, …
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Item {
    pub path: Vec<u8>,
    pub kind: EntryKind,
    pub change: ItemChange,          // the itemize flags of §11.3, as a bitset
    pub link_target: Option<Vec<u8>>,
    pub mode: Option<TransferMode>,  // Batch | Whole | Delta, for files that were transferred
    pub logical: u64,                // size of the new file
    pub matched: u64,                // bytes reused from a basis
    pub literal: u64,                // bytes received as Data (before compression)
    pub elapsed_us: u64,
    pub dry_run: bool,
}

/// Coalesced counters, cheap to produce and to send.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ProgressSnapshot {
    // sender role
    pub scan_done: bool,
    pub scanned_entries: u64,
    pub scanned_bytes: u64,
    // receiver role
    pub examined_entries: u64,
    pub up_to_date_files: u64,
    pub up_to_date_bytes: u64,
    pub transferred_files: u64,
    pub transferred_bytes: u64,     // logical bytes written or verified, including files in flight
    pub matched_bytes: u64,
    pub literal_bytes: u64,
    pub deleted: u64,
    pub warnings: u64,
    pub errors: u64,
    pub active: Vec<ActiveTransfer>, // at most 4, largest first
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ActiveTransfer { pub path: Vec<u8>, pub size: u64, pub done: u64, pub mode: TransferMode, pub files: u32 }
```

```rust
// srsync-engine/src/events.rs [sketch]
#[derive(Clone)]
pub struct EventSink {
    level: EventLevel,
    tx: mpsc::Sender<Event>,          // bounded; see overflow rule in §10.3
    pub counters: Arc<Counters>,      // AtomicU64 fields mirroring ProgressSnapshot
}

impl EventSink {
    /// Hot paths call this before building an event, so `-vv` costs nothing when it is off.
    pub fn wants(&self, level: EventLevel) -> bool { level <= self.level }
    pub fn emit(&self, event: Event);
}
```

* On the **client**, the sink feeds the local hub directly.
* On the **daemon**, a forwarder task drains the sink, writes `EventFrame`s to the event stream
  and samples `Counters` into an `EventFrame::Progress` every 200 ms.
* The client's hub merges both: sender-role fields come from whichever side is the sender,
  receiver-role fields from whichever side is the receiver. Reporters never ask "am I pushing or
  pulling?".

### 11.2 Progress report (on by default)

| `--progress=` | Behavior | Chosen by `auto` when |
|---|---|---|
| `bar` | Live multi-line display on stderr, 10 Hz | stderr is a terminal |
| `plain` | One summary line every `--progress-interval` (default 5 s) plus a final line | — (opt-in for logs and CI) |
| `json` | One JSON object per line on stderr, same cadence as `plain`, plus every `Item` | — |
| `off` | Nothing | stderr is not a terminal, or `-q` |

`--no-progress` is `--progress=off`. `auto` is the default, so an interactive run always shows
progress and a cron job never fills its mail with control characters.

**Layout (`bar`)**

```
 Scanning   1,204,331 entries · 412.6 GiB                                        [source, 4.1 s]
 Syncing    ━━━━━━━━━━━━━━━━━━╸─────────  63%  260.1 / 412.6 GiB   1.21 GiB/s   eta 02:07
            758,112 / 1,204,331 files · 5,870 sent · 21 deleted · wire 11.6 MiB/s ↑ · 0 errors
   ⠹ vm/images/build-07.qcow2              3.1 / 8.0 GiB   38%   delta 92% matched
   ⠼ photos/2026/12/IMG_8841.CR3          18.2 / 31.0 MiB  58%
   ⠴ 212 small files                       1.9 / 3.7 MiB   51%
```

**What the numbers mean** — this is the contract; a progress bar that lies is worse than none.

| Field | Definition |
|---|---|
| Total | `scanned_bytes`. Grows while the source is still being walked; until `scan_done` the percentage and ETA are replaced by `scanning…` |
| Done | `up_to_date_bytes + transferred_bytes` — bytes of the source tree now known to be identical on the destination, whether they were skipped, matched or sent |
| Rate (large) | Done bytes per second, exponentially smoothed over ≈ 3 s. This is the *effective* speed the user experiences |
| `wire` | UDP payload bytes per second on the connection, from `Link::net_stats()`; arrow shows the dominant direction. Absent for local copies |
| ETA | `(Total − Done) / rate`, where rate is the Done rate over the last 10 s; shown only after `scan_done` and once 3 s of samples exist |
| Per-file lines | Up to four active transfers, largest first; a batch is shown as one line |

**Implementation**

```rust
// srsync-cli/src/report/progress.rs [verified: indicatif 0.18 API and rendering]
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};

let multi = MultiProgress::with_draw_target(ProgressDrawTarget::stderr_with_hz(10));
let total = multi.add(ProgressBar::new(0));
total.set_style(
    ProgressStyle::with_template(
        "{prefix:>9.bold} {bar:28.cyan/blue} {percent:>3}%  {bytes}/{total_bytes}  {bytes_per_sec}  eta {eta}  {msg}",
    )
    .unwrap()
    .progress_chars("━╸ "),
);
total.set_prefix("Syncing");
let file = multi.insert_after(&total, ProgressBar::new(size));
file.set_style(ProgressStyle::with_template("  {spinner} {wide_msg} {bytes:>10}/{total_bytes:<10} {percent:>3}%").unwrap());
file.set_message(display_path);

// Every 100 ms, from the reporter task:
total.set_length(snapshot.scanned_bytes);
total.set_position(snapshot.up_to_date_bytes + snapshot.transferred_bytes);

// Anything else that prints while bars are visible must go through the MultiProgress:
multi.println(itemized_line)?;                 // -v / -i lines
multi.suspend(|| eprintln!("{log_line}"));     // log output, prompts
```

Rules:

* The reporter is the **only** writer to the terminal while bars are active. `tracing` output is
  routed through `MultiProgress::suspend` (§11.3). The TOFU prompt suspends the bars.
* `{bytes_per_sec}` and `{eta}` from indicatif are acceptable for the first milestone; the
  definitions in the table above are normative and are implemented with custom template keys
  (`ProgressStyle::with_key`) when they diverge.
* File names are rendered lossily (`String::from_utf8_lossy`) and control characters are
  escaped; a hostile file name must not be able to move the cursor.
* `plain` line format:
  `[00:01:35] 63% 260.1/412.6 GiB  1.21 GiB/s  wire 11.6 MiB/s  758112/1204331 files  eta 00:02:07`
* `json` records: `{"t":95.2,"type":"progress", …ProgressSnapshot fields…}` and
  `{"t":95.3,"type":"item", …Item fields…}`; paths that are not UTF-8 are emitted as
  `{"path_b64": "…"}`.

### 11.3 Verbose and debug output

**Levels** (terminal output; stdout for itemised lines and the summary, stderr for the rest):

| Flag | Adds | Remote `EventLevel` |
|---|---|---|
| `-q` | Errors only. No progress, no summary | `Errors` |
| *(none)* | Progress, warnings, errors, two-line summary | `Progress` |
| `-i` | One itemised line per changed entry | `Itemize` |
| `-v` | `-i`, plus the connection line and phase timings | `Itemize` |
| `-vv` | Every decision with its reason (including up-to-date entries); per-file transfer details; negotiated parameters; address resolution attempts; remote info logs | `Debug` |
| `-vvv` | Protocol frames (stream, type, size), stream open/close, queue depths and QUIC path statistics once per second, remote debug logs | `Debug` |

**Itemised lines** use rsync's `-i` layout, because existing scripts and eyes can parse it:

```
YXcstpoguax path
││││││││││└─ x  extended attributes changed
│││││││││└── a  (reserved: ACL)
││││││││└─── u  (reserved)
│││││││└──── g  group changed
││││││└───── o  owner changed
│││││└────── p  permissions changed
││││└─────── t  modification time changed
│││└──────── s  size changed
││└───────── c  content differs (checksum)
│└────────── X  f file · d directory · L symlink · S special
└─────────── Y  < sent · > received · c created locally (dir, symlink) · h hard link · . attributes only
```

A new entry shows `+` in all attribute columns; deletions are `*deleting   path`.

```
$ srsync -v photos/ nas:backup/photos/
connected nas.example.net:8730 [2001:db8::10]  TLS 1.3 · X25519MLKEM768 · host ml-dsa-65 SHA256:X32wA+Mo…  handshake 212 ms · rtt 41 ms
<f+++++++++ 2026/12/IMG_8841.CR3
<f.st...... albums/index.db
.d..t...... 2026/12/
cL+++++++++ latest -> 2026/12
*deleting   tmp/export.log
```

```
$ srsync -vv …
decide  2026/12/IMG_8841.CR3   new, 31.0 MiB                         → whole
decide  albums/index.db        mtime differs (dest older by 3d 2h)   → delta (avg chunk 16 KiB, basis 5,112 chunks)
decide  albums/cover.jpg       up to date
xfer    albums/index.db        delta: 80.1 MiB matched (97.4%) · 2.1 MiB literal → 0.6 MiB zstd · 0.41 s
```

**Logging** uses `tracing` everywhere. Conventions:

* Targets are `srsync::<area>` with areas
  `auth net proto scan compare delta xfer fs filter delete stats daemon`.
* Spans: `session{id, peer, key}` → `file{id, path}` → `stream{id}`. Every log line of a session
  carries the 8-hex-digit prefix of `session_id` **on both hosts**, so client and daemon logs can
  be joined.
* `--debug=LIST` (comma-separated areas, or `all`) raises the listed targets to `TRACE` on the
  terminal independently of `-v`. `SRSYNC_LOG` has the same syntax and also applies to the daemon.
* `--log-file PATH` writes a complete log (default level `DEBUG`, honouring `--debug`) with
  timestamps; `--log-format text|json`. The terminal is unaffected.
* Levels: `ERROR` user-visible failure · `WARN` degraded but continuing · `INFO` session
  milestones · `DEBUG` per-file facts · `TRACE` per-frame and per-syscall facts. Hot loops guard
  trace output with `tracing::enabled!`.
* Secrets (private keys) are never logged. Paths are logged with control characters escaped.

```rust
// srsync-cli/src/report/logging.rs [verified]
use tracing_subscriber::prelude::*;

/// Lets log lines and progress bars share stderr without tearing.
struct BarWriter(indicatif::MultiProgress);
impl std::io::Write for BarWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.suspend(|| std::io::Write::write_all(&mut std::io::stderr(), buf))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// -v count → default level; --debug=delta → TRACE for that target only.
let filter = tracing_subscriber::filter::Targets::new()
    .with_default(tracing::Level::INFO)
    .with_target("srsync::delta", tracing::Level::TRACE);
let m = multi.clone();
tracing_subscriber::registry()
    .with(tracing_subscriber::fmt::layer().with_writer(move || BarWriter(m.clone())).with_filter(filter))
    // .with(file_layer)            --log-file
    // .with(flight_recorder_layer) see below
    .init();

tracing::info!(target: "srsync::net", rtt_ms = 12, "connected");
tracing::trace!(target: "srsync::delta", chunks = 5, "signature built");
```

**Remote logs.** At `EventLevel::Debug` the daemon forwards this session's log records (level
≥ `INFO` for `-vv`, ≥ `DEBUG` for `-vvv`) as `EventFrame::Log`; the client prints them prefixed
with `remote:`. The daemon's `forward_logs` setting caps what a client may request (§13.2).

**Flight recorder.** A `tracing` layer keeps the last 4,096 records at `DEBUG` in a ring buffer,
whatever the terminal verbosity. On an eligible failure the client writes a random exclusive
`0600` file beneath `$XDG_STATE_HOME/srsync` (Linux), `~/Library/Logs/srsync` (macOS), or a
per-UID temporary fallback. Explicit `--log-file` paths are opened without following symlinks.
The path is printed when a dump is written.

### 11.4 Statistics report

Each side fills a `SideStats`; they are exchanged in `Finished` / `FinishedAck` (§7.3).

```rust
// srsync-proto/src/stats.rs [sketch] — durations are microseconds on the wire
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct SideStats {
    pub role: Option<Role>,            // Sender | Receiver
    pub host: HostInfo,                // version, os, arch, cpu count
    pub phases: PhaseTimes,            // connect, handshake, scan, compare, transfer, delete, finalise, total
    pub scan: ScanStats,               // dirs, files, symlinks, specials, bytes, excluded, io_errors
    pub decisions: DecisionStats,      // new, changed, up_to_date (files+bytes), meta_only, skipped by rule
    pub transfer: TransferStats,
    pub disk: DiskStats,               // read/write bytes, ops and time; fsync time; mkdir/rename/unlink counts
    pub cpu: CpuStats,                 // user, system (getrusage), peak RSS, hash/chunk/compress time and bytes
    pub net: Option<NetStats>,         // None for local copies
    pub pipeline: Vec<StageStats>,     // §11.5
    pub deleted_files: u64,
    pub deleted_dirs: u64,
    pub warnings: u64,
    pub errors: u64,
    pub first_errors: Vec<String>,     // at most 20, for the report
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct TransferStats {
    pub files: u64,
    pub batch_files: u64,
    pub whole_files: u64,
    pub delta_files: u64,
    pub unchanged_after_check: u64,    // delta/--checksum proved the content identical
    pub logical_bytes: u64,            // total size of transferred files
    pub matched_bytes: u64,
    pub literal_bytes: u64,
    pub compressed_bytes: u64,         // literal bytes after zstd (== literal_bytes when off)
    pub signature_bytes: u64,
    pub list_bytes: u64,               // file list on the wire
    pub retries: u64,
    pub verify_failures: u64,
    pub partials_used: u64,
    pub partials_left: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct NetStats {                  // from quinn::Connection::stats() [field names verified]
    pub handshake_us: u64,
    pub rtt_us: u64,
    pub min_rtt_us: u64,               // path.min_rtt
    pub cwnd: u64,
    pub mtu: u16,                      // path.current_mtu
    pub udp_tx_datagrams: u64,
    pub udp_tx_bytes: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_bytes: u64,
    pub udp_tx_ios: u64,               // syscalls; datagrams / ios shows how well GSO / batching works
    pub udp_rx_ios: u64,
    pub sent_packets: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub congestion_events: u64,
    pub black_holes_detected: u64,
    pub flow_blocked_frames: u64,      // frame_tx.data_blocked + frame_tx.stream_data_blocked
    pub streams_opened: u64,
    pub max_concurrent_streams: u32,
    pub congestion: String,            // "cubic" | "bbr"
    pub identity_local: String,        // "ml-dsa-65 SHA256:…"
    pub identity_peer: String,
}
```

**Derived figures** (computed by the client from both `SideStats`; these definitions are
normative and are printed in `--stats=json` under `derived`):

| Figure | Formula | Meaning |
|---|---|---|
| `total_size` | sender `scan.bytes` | Size of the source tree |
| `wire_bytes` | client `udp_tx_bytes + udp_rx_bytes` | Everything that crossed the network, including handshake, list and QUIC overhead |
| **`speedup`** | `total_size / wire_bytes` | rsync's classic "speedup": gain over copying the whole tree |
| **`transfer_speedup`** | `transfer.logical_bytes / wire_bytes` | Gain over copying only the files that needed work — isolates delta + compression from the quick check |
| `delta_ratio` | `matched_bytes / (matched_bytes + literal_bytes)` | Share of transferred content found on the destination |
| `compression_ratio` | `literal_bytes / compressed_bytes` | |
| `wire_rate` | `wire_bytes / phases.transfer` | Network throughput actually achieved |
| `effective_rate` | `total_size / phases.total` | Bytes brought into sync per second of wall time |
| `naive_time` | `total_size / wire_rate` | How long a plain copy of everything would have taken at the measured wire rate |
| **`time_saved`** | `naive_time − phases.total` | Shown only when `phases.transfer ≥ 1 s` and `wire_bytes ≥ 1 MiB`; otherwise "n/a" |
| `loss_rate` | `lost_packets / sent_packets` | |
| `overhead` | `(wire_bytes − compressed_bytes) / wire_bytes` | Protocol cost: list, signatures, framing, QUIC/TLS |

For local copies there is no wire: `speedup` uses bytes written instead, and network rows are
omitted.

**Output.** Without `--stats`, two lines (stdout), deliberately similar to rsync's:

```
sent 2.19 GiB · received 14.3 MiB · 12.2 MiB/s on the wire · 6,102 files transferred · 25 deleted · 0 errors
total size 412.6 GiB · speedup 187.5× · 3m 12s
```

With `--stats`:

```
════════════════════════════════ srsync statistics ════════════════════════════════
Result        completed · 0 errors · 0 warnings                              exit 0
Session       3f9a1c07 · push · laptop → nas.example.net:8730 [backup/photos]
Elapsed       3m 12.4s   connect 0.21s · scan 4.1s · transfer 3m 05s · delete 0.2s · finalize 2.9s

Files
  scanned              1,204,331 files · 88,112 dirs · 412.6 GiB
  up to date           1,198,229 files · 401.2 GiB      skipped by size+mtime (312 needed metadata only)
  transferred              6,102 files ·  11.4 GiB      new 5,880 · changed 222
      as batch             5,610 files ·  96.3 MiB      in 23 streams
      whole                  270 files ·   2.9 GiB
      delta                  222 files ·   8.4 GiB      14 proved identical and were not rewritten
  deleted                     25 files · 0 dirs

Data reduction                                                      ── performance gain ──
  changed files          11.4 GiB   what a copy of the changed files would send
  matched by delta        7.9 GiB   69.3% reused from the destination
  literal                 3.5 GiB
  after zstd              2.1 GiB   ratio 1.67×
  on the wire             2.2 GiB   sent 2.19 GiB · received 14.3 MiB · overhead 4.7%
  speedup                187.5×     vs. copying the whole tree
  transfer speedup         5.2×     vs. copying only the changed files
  time saved             9h 34m     a full copy at 12.2 MiB/s would take 9h 37m

Throughput
  wire                   12.2 MiB/s average · 14.2 MiB/s peak
  effective               2.14 GiB/s (source bytes synchronized per second)
  files                  6,260 examined/s · 33 transferred/s

Network (QUIC)
  security       TLS 1.3 · X25519MLKEM768 (hybrid PQ) · AES-256-GCM preferred
  identities     local ml-dsa-65 SHA256:La9YBln9… · peer ml-dsa-65 SHA256:X32wA+Mo…
  handshake      212 ms
  path           rtt 41.2 ms (min 39.8) · cwnd 1.9 MiB · mtu 1452 · cubic
  packets        1,712,004 sent · 1,204 lost (0.07%) · 37 congestion events · 0 black holes
  datagrams      tx 1,698,220 in 121,301 syscalls (14.0 per call) · rx 402,118 in 55,846 syscalls
  flow control   0 blocked frames
  streams        6,354 opened · 8 concurrent (limit 64)

Pipeline                      busy    wait-in  wait-out   items
  scan (local)                 71%       0%       29%    1,292,443
  compare (remote)             64%      36%        0%    1,292,443
  signature (remote)           12%      88%        0%          222
  read+delta (local)           17%       2%       81%        6,102
  apply (remote)               22%      78%        0%        6,102
  Bottleneck     NETWORK — senders spent 81% of the transfer blocked on the link while the
                 receiver was idle 78% of the time. Loss is low (0.07%), so the path itself is the
                 limit. Try: -z (if not already), --congestion bbr.

Resources                      local                     remote
  cpu            user 61.2s · sys 40.3s        user 48.0s · sys 22.1s
  peak memory    212 MiB                       301 MiB
  disk           read 11.6 GiB in 28.1s        wrote 11.4 GiB in 41.7s
  hashing        11.4 GiB in 6.2s              8.4 GiB in 4.9s (signatures)
════════════════════════════════════════════════════════════════════════════════════
```

* The numbers above are an illustration of the layout, not a measurement.
* Phases overlap (the transfer starts while the scan is still running), so phase times need not
  add up to the elapsed time. `phases.transfer` runs from the first request to the last install.
* `--stats=json` prints `{ "client": SideStats, "server": SideStats, "derived": {…}, "attempts": […] }`
  on stdout instead; `--stats-file PATH` writes the same JSON to a file regardless of what is
  shown. This file is the input of the benchmark harness (§17).
* The "AES-256-GCM preferred" wording is deliberate: the negotiated suite is not observable
  through quinn (§4.2), so the report states the configured preference rather than claiming a
  measurement.
* An interrupted or failed run prints the same report with what was gathered, headed
  `Result  INTERRUPTED` or `FAILED: <reason>`. Remote statistics are `unavailable` if the
  connection was lost before `Finished`.
* The daemon logs a one-line summary per session at `INFO` and the full JSON at `DEBUG`.

### 11.5 Pipeline instrumentation and bottleneck attribution

Every stage of §8.1/§8.2 is a loop of *receive → work → send*. Each queue endpoint is wrapped:

```rust
// srsync-engine/src/metered.rs [sketch]
pub struct StageMeter {
    pub name: &'static str,
    pub items: AtomicU64,
    pub wait_in_ns: AtomicU64,    // blocked on an empty input: upstream is slower than this stage
    pub wait_out_ns: AtomicU64,   // blocked on a full output: downstream is slower than this stage
    pub started: Instant,
    pub workers: u32,
}

impl<T> MeteredSender<T> {
    pub fn send(&self, item: T) -> Result<(), Closed> {
        match self.inner.try_send(item) {
            Ok(()) => Ok(()),                           // fast path: no clock read
            Err(TrySendError::Full(item)) => {
                let t = Instant::now();
                let r = self.inner.send(item);          // blocking
                self.meter.wait_out_ns.fetch_add(t.elapsed().as_nanos() as u64, Relaxed);
                r.map_err(|_| Closed)
            }
            Err(TrySendError::Disconnected(_)) => Err(Closed),
        }
    }
}
// MeteredReceiver::recv is symmetric and accounts wait_in_ns.
```

`busy = workers × wall − wait_in − wait_out`, reported as a percentage of `workers × wall` during
the transfer phase. For transfer workers the "output" of a sender is its `ChannelWriter` (blocked
= the network is not taking data) and the "input" of a receiver is its `ChannelReader` (blocked =
no data arriving).

**Attribution.** The first matching row wins:

| Evidence | Verdict | Suggested action |
|---|---|---|
| sender read `wait-out` ≥ 50% and receiver apply `wait-in` ≥ 50%, `loss_rate` ≥ 1% | **Lossy network** | `--congestion bbr`; check the path |
| same, `flow_blocked_frames` high | **Flow-control window** | raise `stream_window` / `connection_window` |
| same, otherwise | **Network capacity** | `-z`, `--congestion bbr`; nothing local will help |
| sender read `wait-out` ≥ 50% and receiver apply `busy` ≥ 70% | **Receiver** — disk if `disk.write_time` dominates its busy time, else CPU (hash, decompress) | faster destination storage; lower compression level; more `--jobs` if the disk scales |
| receiver apply `wait-in` ≥ 50% and sender read `busy` ≥ 70% | **Sender** — disk if `disk.read_time` dominates, else CPU (chunk, hash, compress) | lower `--compress-level`; `--whole-file` on fast links; more `--jobs` |
| transfer stages mostly `wait-in`, compare `busy` ≥ 70% | **Destination metadata** (stat, readdir) | more `--io-threads` |
| transfer and compare mostly `wait-in`, scan `busy` ≥ 70% | **Source scan** | more `--io-threads` on the source side |
| `transfer.batch_files` dominate, all stages below 50% busy, `max_concurrent_streams == jobs` | **Request latency** (round trips) | more `--jobs` |
| none of the above | **Balanced** | — |

The thresholds are starting points; they are tuned against the benchmark matrix (§17), and the
JSON report always carries the raw numbers so a human can disagree with the verdict.


---

## 12. Command line and configuration

### 12.1 Shape

```
srsync [OPTIONS] SRC... DEST            synchronize (the default command)
srsync ls HOST:[MODULE[/PATH]]          list modules, or a remote directory
srsync serve [--config FILE] [--check]  run the daemon (§13)
srsync keygen [--type T] [-f FILE] [--name NAME] [--force]
srsync key show [-f FILE]               print the public identity line
srsync key scan HOST[:PORT]             print a daemon's public identity line (no trust decision)
srsync key trust HOST[:PORT] FPR        pin a daemon fingerprint in known_hosts
srsync key forget HOST[:PORT]           remove a daemon from known_hosts
srsync key authorize [--file FILE] LINE append a client to authorized_keys (validated)
srsync completions SHELL
```

The sync command has no sub-command name, as with rsync. The words `serve`, `keygen`, `key`,
`ls`, `completions` and `help` are reserved as the first argument; a local source with one of
those names is written `./serve`.

```rust
// srsync-cli/src/cli.rs [verified: parses `-av --delete --exclude '*.o' src/ host:mod/dst`,
// `serve`, `keygen --type ed25519`, `./serve dst`, `--progress=json a b c`, `--progress a b`;
// rejects a single path]
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(name = "srsync", version, args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    sync: SyncArgs,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the daemon
    Serve {
        #[arg(long, default_value = "/etc/srsync/srsyncd.toml")]
        config: std::path::PathBuf,
    },
    /// Generate an identity key
    Keygen {
        #[arg(long = "type", value_enum, default_value_t = KeyType::MlDsa65)]
        key_type: KeyType,
    },
    // Key { … }, Ls { … }, Completions { … }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum KeyType {
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    Ed25519,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
enum ProgressMode { Auto, Bar, Plain, Json, Off }

#[derive(Args, Debug)]
struct SyncArgs {
    /// SRC... DEST
    #[arg(required = true, num_args = 2.., value_name = "SRC... DEST")]
    paths: Vec<String>,
    #[arg(short = 'a', long)]
    archive: bool,
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    verbose: u8,
    #[arg(long, value_enum, default_value_t = ProgressMode::Auto, num_args = 0..=1,
          default_missing_value = "bar", require_equals = true)]
    progress: ProgressMode,
    #[arg(long, conflicts_with = "progress")]
    no_progress: bool,
    #[arg(long)]
    delete: bool,
    #[arg(long, value_name = "PATTERN")]
    exclude: Vec<String>,
    // … the remaining options of §12.3
}
```

`--include`/`--exclude` order matters across the two flags. clap keeps per-flag vectors, so the
relative order is recovered with `ArgMatches::indices_of` and merged into one `Vec<FilterRule>`.

### 12.2 Locations

| What | Default | Override |
|---|---|---|
| Client directory | `$XDG_CONFIG_HOME/srsync`, else `~/.config/srsync` (Linux **and** macOS) | `SRSYNC_CONFIG_DIR` |
| Client identity | `<dir>/identity.key`, `<dir>/identity.pub` | `-I/--identity`, `SRSYNC_IDENTITY`, host section |
| Known hosts | `<dir>/known_hosts` | `--known-hosts` |
| Client config | `<dir>/config.toml` | `--config` |
| Daemon config | `/etc/srsync/srsyncd.toml` | `srsync serve --config` |
| Daemon identity | `/etc/srsync/host.key`, `host.pub` | `server.host_key` |
| Authorized keys | `/etc/srsync/authorized_keys` | `server.authorized_keys` |

**Remote operand syntax**

| Form | Meaning |
|---|---|
| `host:module/path` | Remote. `host` is a DNS name, an IPv4 address, or an alias from `config.toml` |
| `[2001:db8::1]:module/path` | Remote, IPv6 literal |
| `host::module/path` | Accepted as a synonym (rsync daemon habit) |
| `srsync://host[:port]/module/path` | Remote, URL form; the only form that carries a port inline |
| anything with a `/` before the first `:`, or without `:` | Local path (`./a:b` is local) |
| `host:` | Remote, no module. Valid only for `srsync ls` (lists the modules this key may use) |
| `user@host:…` | Error: "srsync has no remote users; access is granted to keys" |
| `host:/path` | Error: remote paths are module-rooted (§3.3); there is no absolute form |

Grammar (bytes; `module` and `host` are ASCII, `path` is arbitrary bytes without NUL):

```
operand  = url | scp-like | local
url      = "srsync://" authority [ "/" [ module [ "/" path ] ] ]
scp-like = ( host | "[" ipv6 "]" ) ":" [ ":" ] [ module [ "/" path ] ]
authority= ( host | "[" ipv6 "]" ) [ ":" port ]
host     = 1*253( ALPHA / DIGIT / "." / "_" / "-" )       ; DNS name, IPv4 literal or config alias
module   = ( ALPHA / DIGIT ) 0*63( ALPHA / DIGIT / "." / "_" / "-" )
path     = anything; normalized as described below
local    = everything else
```

An operand is **scp-like** only if a `:` occurs before the first `/` and at least one character
precedes it; an operand starting with `[` is remote only if it has the shape `[…]:`. Everything
else is local, so `./a:b`, `dir/a:b`, `:x` and `[draft].txt` are local files. The URL form does
no percent-decoding: bytes are taken literally.

**Normalizing the path inside the module.** The client turns what the user typed into the
normal form that goes on the wire (§7.3). The transformation is purely lexical — the client
cannot see the server's filesystem:

| Typed after `host:module` | `path` on the wire | `trailing_slash` | Meaning |
|---|---|---|---|
| nothing, `/`, `/.` | empty | true | the module root (always "the contents of") |
| `/photos` | `photos` | false | the entry `photos` itself |
| `/photos/`, `/photos/.` | `photos` | true | the contents of `photos` |
| `//a/./b//` | `a/b` | true | repeated `/` and `.` components are dropped |
| `/a:b/c` | `a:b/c` | false | only the first `:` of the operand is special |
| `/caf\xE9/x` (not UTF-8) | the same bytes | false | names are bytes end to end |
| `/../etc`, `/a/..` | — | — | usage error: `..` is refused, never resolved |

`..` is refused instead of being resolved textually because `a/link/..` means different things
lexically and on a filesystem; refusing it keeps the client's idea of the path and the daemon's
identical.

```rust
// srsync-cli/src/operand.rs [verified: 45 operands covering the tables in this section,
// the IPv6 and URL forms, a 1,025-byte component, 1,025 components, a non-UTF-8 path]
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

pub const MAX_NAME: usize = 1024;
pub const MAX_DEPTH: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Operand {
    Local(PathBuf),
    Remote(RemoteOperand),
}

#[derive(Debug, PartialEq, Eq)]
pub struct RemoteOperand {
    /// DNS name, IPv4 literal, IPv6 literal without brackets, or an alias from `config.toml`.
    pub host: String,
    /// Only the URL form carries a port.
    pub port: Option<u16>,
    /// `None` only for `host:` — valid for `srsync ls`, an error for a sync.
    pub module: Option<String>,
    /// Module-relative, '/'-separated, normalized: no leading or trailing '/', no empty
    /// component, no "." and no "..". Empty = the module root.
    pub path: Vec<u8>,
    /// "The contents of". Always true for the module root.
    pub trailing_slash: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OperandError {
    RemoteUser,         // user@host:…
    InvalidHost,        // empty, or characters outside [A-Za-z0-9._-]; malformed IPv6 literal
    InvalidPort,        // URL form only
    AbsoluteRemotePath, // host:/etc/…
    MissingModule,      // srsync://host//…
    InvalidModuleName,  // not [A-Za-z0-9][A-Za-z0-9._-]{0,63}
    DotDot,             // a ".." component
    NameTooLong,        // a component longer than MAX_NAME
    TooDeep,            // more than MAX_DEPTH components
}

pub fn parse_operand(arg: &OsStr) -> Result<Operand, OperandError> {
    let b = arg.as_bytes();
    let local = || Ok(Operand::Local(PathBuf::from(arg)));

    if let Some(rest) = b.strip_prefix(b"srsync://") {
        let (authority, tail) = match rest.iter().position(|&c| c == b'/') {
            Some(i) => (&rest[..i], Some(&rest[i + 1..])),
            None => (rest, None),
        };
        let (host, port) = split_authority(authority)?;
        return remote(host, port, tail.unwrap_or(b""), true);
    }
    if b.first() == Some(&b'[') {
        // `[v6]:module/path`. Anything else that starts with '[' is a local name.
        return match b.iter().position(|&c| c == b']') {
            Some(end) if b.get(end + 1) == Some(&b':') => {
                let rest = &b[end + 2..];
                remote(ipv6(&b[1..end])?, None, rest.strip_prefix(b":").unwrap_or(rest), false)
            }
            _ => local(),
        };
    }
    // Remote only if a ':' comes before the first '/', and something precedes it.
    match b.iter().position(|&c| c == b':' || c == b'/') {
        Some(i) if i > 0 && b[i] == b':' => {
            let rest = &b[i + 1..];
            remote(hostname(&b[..i])?, None, rest.strip_prefix(b":").unwrap_or(rest), false)
        }
        _ => local(),
    }
}

fn remote(host: String, port: Option<u16>, rest: &[u8], url: bool) -> Result<Operand, OperandError> {
    if rest.first() == Some(&b'/') {
        // `host:/etc` asks for a server path; `srsync://host//x` has an empty module.
        return Err(if url { OperandError::MissingModule } else { OperandError::AbsoluteRemotePath });
    }
    let (module, raw) = match rest.iter().position(|&c| c == b'/') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, &b""[..]),
    };
    if module.is_empty() {
        // Reached only with an empty `rest`: "host:" or "srsync://host[/]".
        return Ok(Operand::Remote(RemoteOperand { host, port, module: None, path: Vec::new(), trailing_slash: true }));
    }
    let (path, trailing_slash) = normalize_remote_path(raw)?;
    Ok(Operand::Remote(RemoteOperand { host, port, module: Some(module_name(module)?), path, trailing_slash }))
}

/// Lexical only: nothing here touches a filesystem, and ".." is refused rather than resolved,
/// because resolving it textually would disagree with the server as soon as a symlink is involved.
pub fn normalize_remote_path(raw: &[u8]) -> Result<(Vec<u8>, bool), OperandError> {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut depth = 0usize;
    let mut last = &b""[..];
    for comp in raw.split(|&c| c == b'/') {
        last = comp;
        match comp {
            b"" | b"." => continue,
            b".." => return Err(OperandError::DotDot),
            _ if comp.len() > MAX_NAME => return Err(OperandError::NameTooLong),
            _ => {}
        }
        depth += 1;
        if depth > MAX_DEPTH {
            return Err(OperandError::TooDeep);
        }
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(comp);
    }
    // "dir/", "dir/." and the module root itself all mean "the contents of".
    let trailing_slash = out.is_empty() || last.is_empty() || last == b".";
    Ok((out, trailing_slash))
}

pub fn module_name(b: &[u8]) -> Result<String, OperandError> {
    let ok = (1..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    if !ok {
        return Err(OperandError::InvalidModuleName);
    }
    Ok(String::from_utf8(b.to_vec()).expect("ASCII"))
}

fn hostname(b: &[u8]) -> Result<String, OperandError> {
    if b.contains(&b'@') {
        return Err(OperandError::RemoteUser);
    }
    let ok = !b.is_empty()
        && b.len() <= 253
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    if !ok {
        return Err(OperandError::InvalidHost);
    }
    Ok(String::from_utf8(b.to_vec()).expect("ASCII"))
}

fn ipv6(b: &[u8]) -> Result<String, OperandError> {
    let s = std::str::from_utf8(b).map_err(|_| OperandError::InvalidHost)?;
    s.parse::<std::net::Ipv6Addr>().map_err(|_| OperandError::InvalidHost)?;
    Ok(s.to_owned())
}

/// `host`, `host:port`, `[v6]`, `[v6]:port`
fn split_authority(a: &[u8]) -> Result<(String, Option<u16>), OperandError> {
    let (host, port) = if a.first() == Some(&b'[') {
        let end = a.iter().position(|&c| c == b']').ok_or(OperandError::InvalidHost)?;
        let port = match &a[end + 1..] {
            b"" => None,
            [b':', p @ ..] => Some(p),
            _ => return Err(OperandError::InvalidHost),
        };
        (ipv6(&a[1..end])?, port)
    } else {
        match a.iter().rposition(|&c| c == b':') {
            Some(i) => (hostname(&a[..i])?, Some(&a[i + 1..])),
            None => (hostname(a)?, None),
        }
    };
    let port = match port {
        None => None,
        Some(p) => Some(
            std::str::from_utf8(p)
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|&n| n != 0)
                .ok_or(OperandError::InvalidPort)?,
        ),
    };
    Ok((host, port))
}
```

`module_name` is shared with the daemon (it validates `[[module]] name` and `Hello.module` with
the same function); it belongs in `srsync-proto`, as do `MAX_NAME` and `MAX_DEPTH`.

Operand errors are usage errors: exit 1, before any network activity.

| Error | Example | Message |
|---|---|---|
| `RemoteUser` | `alice@nas:backup/x` | `srsync has no remote users; access is granted to keys (write "nas:backup/x")` |
| `AbsoluteRemotePath` | `nas:/etc/passwd` | `remote paths start with a module name, not "/": HOST:MODULE/PATH — "srsync ls nas:" lists the modules you may use` |
| `MissingModule` | `srsync://nas//etc`, or `nas:` given to a sync | `missing module name: HOST:MODULE/PATH — "srsync ls nas:" lists the modules you may use` |
| `InvalidModuleName` | `nas:../etc`, `nas:.cfg/x` | `invalid module name ".."` |
| `DotDot` | `nas:backup/../etc` | `".." is not allowed in a remote path` |
| `NameTooLong`, `TooDeep` | | `remote path component longer than 1024 bytes` / `remote path deeper than 1024 components` |
| `InvalidHost`, `InvalidPort` | `na$:x`, `srsync://nas:0/x` | `invalid host name "na$"` / `invalid port "0"` |

Rules applied to the operand list as a whole, after each operand has been parsed:

* Exactly one of source and destination may be remote (two remote sides: "remote-to-remote
  copies are not supported"; none: a local copy).
* Several remote sources MUST name the same host, port and module — one session is bound to one
  module (§3.3.5). Their paths become `Hello.paths` in command-line order.
* A remote operand without a module is accepted by `srsync ls` only.
* `host` is looked up in the `[host.X]` sections of `config.toml` first; if there is no such
  alias it is resolved as an address or DNS name. The port comes from the URL, `--port`,
  `SRSYNC_PORT`, the host alias, or 8730, in that order (the precedence stated below).
* In all output the remote side is written back as `host:module/path`, never as a server path.

**`srsync ls`.** `ls HOST:` sends `ListModules` (§7.3) and prints name, access (`ro`/`rw`) and
comment of each module. `ls HOST:MODULE[/PATH]` is a pull with `recursive = false` and
`dry_run = true` in which the client prints the entries of the root listing and requests
nothing; it needs no protocol support of its own and passes through exactly the authorization
and confinement of any other pull. As with rsync, `ls nas:backup/photos` shows the entry
`photos` and `ls nas:backup/photos/` shows what is in it.

**Client `config.toml`** — precedence: command line > environment > `[host.X]` > `[defaults]` >
built-in.

```toml
[defaults]
jobs = 8
progress = "auto"
compress = false
congestion = "cubic"

[host.nas]                     # use as:  srsync src/ nas:backup/
address = "nas.example.net"
port = 8730
identity = "~/.config/srsync/work.key"
fingerprint = "SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4"   # strict pin; no TOFU for this host
compress = true
```

### 12.3 Options (normative)

| Option | Default | Effect |
|---|---|---|
| **Selection and comparison** | | |
| `-r, --recursive` / `--no-recursive` | on | Descend into directories |
| `-c, --checksum` | off | Compare by content hash instead of size+mtime |
| `--size-only` | off | Compare by size only |
| `--modify-window NS` | 0 | Treat mtimes within NS nanoseconds as equal |
| `-u, --update` | off | Skip files that are newer on the destination |
| `--ignore-existing` / `--existing` | off | Only create / only update |
| `--min-size`, `--max-size SIZE` | — | Skip files outside the range |
| `--exclude`, `--include PATTERN` | — | Filter rules, first match wins (§8.11) |
| `--exclude-from`, `--include-from FILE` | — | Rules from a file |
| `-x, --one-file-system` | off | Do not cross mount points on the source |
| **Preservation** | | |
| `-a, --archive` | off | `-rlptgo` (recursion, links, perms, times are already on by default; `-a` adds group and owner) |
| `-l, --links` / `--no-links` | on | Copy symlinks as symlinks; with `--no-links` they are skipped |
| `-p, --perms` / `--no-perms` | on | Preserve permission bits |
| `-t, --times` / `--no-times` | on | Preserve modification times |
| `-o, --owner`, `-g, --group` | off | Preserve owner / group (by name) |
| `--numeric-ids` | off | Do not map uid/gid by name |
| `-X, --xattrs` | off | Preserve extended attributes |
| `-H, --hard-links` | off | Preserve hard links |
| **Transfer** | | |
| `-z, --compress` | off | zstd-compress file data |
| `--compress-level N` | 3 | zstd level 1–19 |
| `--skip-compress LIST` | built-in | Suffixes never compressed |
| `-W, --whole-file` / `--no-whole-file` | off (on for local copies) | Disable / force the delta algorithm |
| `-j, --jobs N` | 8 | Concurrent transfer streams (1–64) |
| `--io-threads N` | min(2 × cores, 16) | Threads for scanning and comparing |
| `--bwlimit RATE` | — | Limit transfer rate (`10M`, `500K`; bytes per second) |
| `--partial` / `--no-partial` | on | Keep interrupted files for resume |
| `--signature-cache PATH` | disabled | Optional private receiver cache; misses rebuild signatures and cache refresh reads are counted |
| `--fsync` | off | Flush files and directories to stable storage before reporting success |
| `--mkpath` | off | Create missing parent directories of the destination |
| `-n, --dry-run` | off | Show what would be done |
| **Deletion** | | |
| `--delete` | off | Delete destination entries that are not in the source (after the transfer) |
| `--delete-excluded` | off | Also delete entries matched by exclude rules |
| `--max-delete N` | — | Refuse to delete more than N entries (exit 25) |
| **Connection** | | |
| `--port N` | 8730 | Daemon UDP port |
| `-I, --identity FILE` | client identity | Private key to authenticate with |
| `--known-hosts FILE` | client file | Alternative trust store |
| `--host-fingerprint FPR` | — | Require exactly this daemon key (no TOFU, no known_hosts lookup) |
| First-contact host key | interactive `yes/no` | Unknown hosts are prompted; changed keys are rejected |
| `--connect-timeout SECS` | 10 | Per address |
| `--timeout SECS` | 30 | Idle timeout |
| `--retries N` | 0 | Re-run after connection failures |
| `--congestion cubic\|bbr` | cubic | Congestion controller |
| `--stream-window SIZE` | adaptive | Per-stream receive window, 8–256 MiB |
| `-4`, `-6` | — | Restrict address family |
| **Reporting** | | |
| `--progress[=auto\|bar\|plain\|json\|off]`, `--no-progress` | auto | §11.2 |
| `--progress-interval SECS` | 5 | Cadence of `plain` and `json` |
| `-v` (repeatable), `-q` | — | §11.3 |
| `-i, --itemize-changes` | off | One line per changed entry |
| `--stats[=text\|json]` | off | Full statistics report (§11.4) |
| `--stats-file FILE` | — | Write the JSON statistics to FILE |
| `--debug LIST` | — | Trace the listed areas |
| `--log-file FILE`, `--log-format text\|json` | — | Complete log to a file |
| `--color auto\|always\|never` | auto | Honors `NO_COLOR` |

Sizes accept `K`, `M`, `G`, `T` (binary multiples). Unknown options are errors (exit 1); in
particular, rsync options that `srsync` does not implement are rejected, never ignored.

---

## 13. Daemon

### 13.1 Lifecycle

```
srsync serve
 1. parse config; --check stops here with exit 0 or a precise error
 2. load host key (permission check), authorized_keys, modules (each path must exist)
 3. raise RLIMIT_NOFILE; bind UDP socket(s); build quinn::Endpoint (§6.2)
 4. sd_notify(READY=1) under systemd; log "listening on … as <host fingerprint>"
 5. accept loop (§6.8) ─► per connection:
       Retry/rate limit/semaphore ─► handshake ─► identify and count authenticated key
       accept control stream ─► read Hello (15 s) ─► authorize (§13.3)
       open event stream ─► HelloAck ─► run_receiver (push) or run_sender (pull)
       Finished / FinishedAck ─► wait for close ─► log session summary
 6. SIGHUP   reload authorized_keys, modules and limits (not listen addresses, not the host key)
    SIGTERM  stop accepting; drain for 30 s, then cancel remaining sessions; exit 0
```

One daemon process serves all sessions on one tokio runtime. Each session owns its thread pools
(sized by `limits`), its `SafeRoot`, and a `tracing` span.

### 13.2 Configuration reference

This reference matches the strict parser in `srsync-cli/src/daemon/config.rs`. Unknown fields are
errors; older sample settings such as `max_connections`, array-valued `listen`,
`require_address_validation`, and `shutdown_grace` are not accepted. The config must be owned by
root or the service account and must not be group/other-writable. `authorized_keys` must also be
owned by root or the service account and not group/other-writable unless the explicit
`server.check_key_permissions = false` escape hatch is used (not recommended).

```toml
# /etc/srsync/srsyncd.toml
[server]
listen = "[::]:8730"                   # UDP address; [::] also accepts IPv4
host_key = "/etc/srsync/host.key"
authorized_keys = "/etc/srsync/authorized_keys"
min_identity = "ml-dsa-65"             # default; use "any" only for Ed25519 client keys
congestion = "cubic"                    # cubic | bbr
log_level = "info"                     # error | warn | info | debug | trace
log_format = "text"                    # text | json
stream_window = "16M"                  # 8M..256M per-stream receive window

[limits]
max_sessions = 64
max_sessions_per_key = 8
max_streams_per_session = 32
idle_timeout = "60s"
max_bw_per_session = "50M"             # optional bytes/second cap
max_handshakes = 32                     # concurrent QUIC handshakes
per_ip_rate = 10                        # validated new connections per second
per_ip_burst = 20                       # token-bucket burst

[[module]]
name = "backup"
path = "/srv/backup"
comment = "Nightly backups"
read_only = false                      # default true
allow_delete = false                   # default false
max_delete = 1000                      # optional server-enforced per-session deletion cap
owner = "daemon"                       # force receiving UID/GID to the daemon account
allow_suid = false
xattr_namespaces = ["user"]
symlinks = "safe"                      # keep | safe | refuse
append_only = false
max_file_size = "1T"
max_partial_age = "720h"
signature_cache = "/var/cache/srsync/backup" # optional; must be writable by the daemon
max_bw = "20M"                         # optional per-module bytes/second cap
allow = ["alice@laptop", "ci-runner"]
```

`limits.max_bw_total` is rejected explicitly until a shared cross-session bandwidth bucket exists.
The handshake limiter is applied before the QUIC handshake; per-IP token buckets are bounded and
expire idle entries. The post-authentication key session count includes `ListModules` requests,
not only transfers. The hello deadline is 15 seconds.

**`[[module]]` reference**

| Key | Required | Default | Meaning |
|---|---|---|---|
| `name`, `path` | yes | — | Module name follows the grammar in §12.2; path is absolute and must be an existing directory |
| `comment` | no | empty | Free text shown by `srsync ls host:` |
| `read_only` | no | `true` | Refuse pushes; pulls and `ls` remain available |
| `allow` | yes | — | Non-empty key-name list or `"*"`; wildcard startup/check warnings list the resolved authorized key names |
| `allow_delete` | no | `false` | Permit client deletion on pushes; irrelevant to pulls |
| `max_delete` | no | unlimited | Server-side cap combined with the client cap using the smaller value |
| `append_only` | no | `false` | Skip existing non-directory entries, allow adding children to existing directories, and refuse `--delete` |
| `max_file_size` | no | unlimited | Reject oversized listed/incoming files |
| `max_partial_age` | no | no expiry | Remove older partial-resume files discovered during a scan |
| `signature_cache` | no | disabled | Absolute, private directory for receiver-side cached basis signatures; cache errors disable the cache and fall back to reading the basis |
| `owner` | no | `"daemon"` | `"daemon"` forces receiving IDs to the service account; `"keep"` preserves sender IDs where OS permissions allow |
| `force_uid`, `force_gid` | no | owner-derived | Override the receiving IDs set by `owner` |
| `allow_suid` | no | `false` | Allow setuid/setgid mode bits; otherwise they are stripped |
| `xattr_namespaces` | no | `["user"]` | Namespaces accepted for xattrs; on macOS, `user` represents all xattrs |
| `symlinks` | no | `"safe"` for writable, `"keep"` for read-only | Keep all links, accept only non-escaping relative targets, or refuse every link |
| `max_bw` | no | unlimited | Per-module bytes/second cap |

Durations accept `ms`, `s`, `m`, and `h`. A name in `allow` that is absent from `authorized_keys`
is a warning; an empty `allow` list is an error. A failed reload keeps the previous configuration
and logs the error; a failed start exits nonzero.

### 13.3 Authorization

This is where a key, a module name and a relative path become the right to touch one directory
tree (layers 2 and 3 of §3.3.3). Key authentication and per-key session counting happen before
the control request; this module policy runs on `Hello` before filesystem access. The policy
half can be re-run on reload without reopening the root.

```rust
// srsync-cli/src/daemon/authorize.rs [sketch]
fn abort(code: AbortCode, message: &str) -> Abort { Abort { code, message: message.into() } }

/// Pure: looks at the request and the configuration, never at the filesystem.
fn check_policy<'a>(key: &KeyEntry, hello: &Hello, cfg: &'a DaemonConfig) -> Result<&'a ModuleSection, Abort> {
    use AbortCode::*;
    // 1. Syntax. A conforming client never fails these (§7.3).
    module_name(hello.module.as_bytes()).map_err(|_| abort(Protocol, "malformed module name"))?;
    let count_ok = match hello.direction {
        Direction::Push => hello.paths.len() == 1,
        Direction::Pull => (1..=1024).contains(&hello.paths.len()),
    };
    if !count_ok {
        return Err(abort(Protocol, "wrong number of paths"));
    }
    for p in &hello.paths {
        split_relative(&p.path).map_err(|_| abort(Protocol, "malformed path"))?;
    }
    // 2. Authorization. One answer for "no such module" and "not for you": names cannot be probed.
    let module = cfg
        .modules
        .iter()
        .find(|m| m.name == hello.module && m.allow.iter().any(|a| a == "*" || a == &key.name))
        .ok_or_else(|| abort(PermissionDenied, "module not available"))?;
    // 3. Policy. The key is known to be allowed here, so these answers may be specific.
    if matches!(hello.direction, Direction::Push) {
        if module.read_only {
            return Err(abort(PermissionDenied, "module is read-only"));
        }
        if hello.options.delete && !module.allow_delete {
            return Err(abort(PermissionDenied, "--delete is not allowed on this module"));
        }
        if hello.options.delete && module.append_only {
            return Err(abort(PermissionDenied, "--delete is not allowed on an append-only module"));
        }
    }
    Ok(module)
}

/// What a session holds for its whole life. The only link between a client and a directory.
pub struct Grant {
    pub module: String,          // for logs and for paths shown to the client
    pub path: PathBuf,           // module.path as it was when the grant was made; never sent
    pub root: Arc<SafeRoot>,     // opened once, here
    pub receive_policy: ReceivePolicy,
    pub max_delete: Option<u64>, // min(client limit, module cap)
}

fn authorize(key: &KeyEntry, hello: &Hello, cfg: &DaemonConfig) -> Result<Grant, Abort> {
    let module = check_policy(key, hello, cfg)?;
    // 4. Open the root. The errno goes to the daemon log, not to the client.
    let root = SafeRoot::open(&module.path).map_err(|e| {
        tracing::error!(module = %module.name, path = %module.path.display(), error = %e, "cannot open module root");
        abort(AbortCode::Io, "module is not accessible")
    })?;
    Ok(Grant {
        module: module.name.clone(),
        path: module.path.clone(),
        root: Arc::new(root),
        receive_policy: module.receive_policy.clone(),
        max_delete: effective_max_delete(hello.options.max_delete, module.max_delete),
    })
}
```

**Order and answers.** The order is part of the contract, because it decides what a client can
learn:

| # | Check | Answer to the client | Client exit | Daemon log |
|---|---|---|---|---|
| 1 | Module name and paths are well-formed (§7.3) | `Abort{Protocol}` | 12 | Not currently audit-logged per request |
| 2 | Module exists **and** its `allow` admits the key | `Abort{PermissionDenied, "module not available"}` — identical for both causes | 5 | No per-request policy-denial record yet |
| 3a | Push to a `read_only` module | `Abort{PermissionDenied, "module is read-only"}` | 5 | No per-request policy-denial record yet |
| 3b | Push with `delete` where `allow_delete = false` | `Abort{PermissionDenied, "--delete is not allowed on this module"}` | 5 | No per-request policy-denial record yet |
| 3c | Push with `delete` to an append-only module | `Abort{PermissionDenied, "--delete is not allowed on an append-only module"}` | 5 | No per-request policy-denial record yet |
| 4 | Module directory can be opened | `Abort{Io, "module is not accessible"}` | 11 | Root-open failures include path and errno |
| 5 | Each path resolves (table below) | `Abort{NotFound, …}` naming the path as `module/relative/path` | 3 | `INFO` |
| — | All passed | `HelloAck` | — | `INFO` audit event with key, module, session ID and direction |

The client cannot distinguish the two causes of check 2; per-request denial details are not yet
written to the audit log. A dry run is authorized exactly like the real run it stands for: `-n` does not get a
push past `read_only`.

**Resolving the paths (check 5).** With the root open, each `RemotePath` is passed to
`SafeRoot::locate` (§9.2). What the result means depends on the direction; the rules are those
of §8.3, restated for a root that is a module. All paths of a pull must resolve; one bad path
refuses the request. The check is made before `HelloAck` so that a bad path costs one round
trip and is reported as a refusal. The engine resolves the path again when it starts, through
the same function; a path that changed in between fails there exactly as a local operand would.

*Pull — the daemon is the sender; one `SourceSpec` per path:*

| `locate` returns | `trailing_slash` | Result |
|---|---|---|
| `Root` | (always true) | the contents of the module's directory |
| `Dir` | true | the contents of that directory |
| `Dir` | false | the directory itself, as one entry of the transfer root |
| `File` | false | that file |
| `Symlink` | false | the link itself, as a link; it is not followed |
| `Special` | false | listed and skipped (§8.4) |
| `File`, `Symlink`, `Special` | true | `Abort{NotFound, "backup/x: not a directory"}`, with "(symbolic links are not followed)" appended for a link |
| nothing there | — | `Abort{NotFound, "backup/x: no such file or directory"}` |
| error while walking the parents (`ENOTDIR`, `ELOOP`, `ENOENT`, `EACCES`) | — | `Abort{NotFound}` with the corresponding text; `EACCES` reads "permission denied for the server account" |

*Push — the daemon is the receiver; exactly one path, which becomes the `DestSpec`:*

| Situation | Result |
|---|---|
| Empty path | the destination directory is the module's directory |
| A parent directory is missing | created when the client sent `mkpath`; otherwise `Abort{NotFound, "backup/a/b: parent directory does not exist (use --mkpath)"}` |
| A parent is a symlink or a file | `Abort{NotFound, "backup/a: not a directory …"}` — never followed, never replaced |
| Last component is a directory | it is the destination directory |
| Last component does not exist | the receiver creates it as a directory, or uses it as the new file name, exactly as §8.3 prescribes for a local destination |
| Last component is a file, symlink or special file, with `trailing_slash` | `Abort{NotFound, "…: not a directory"}` |
| Last component is a file or symlink, without `trailing_slash` | the single-file rename case of §8.3: the entry itself is replaced (a symlink is replaced, not written through) |

Directories created on the way get mode `0777 & ~umask` of the daemon, like any `mkdir`.

**What the engine receives.** `run_sender(ctx, sources)` or `run_receiver(ctx, dest)` with
specs built from `grant.root` and the client's relative paths (§9.2). The engine never sees the
module name, the module's `path`, or any absolute path; it could not leave the module if it
tried. On a daemon `DestSpec.protect_root` is true:

* the directory the root descriptor refers to never has its mode, owner, timestamps or xattrs
  set from client data, even when the client pushes `src/` straight into `host:module/` and the
  list carries the source directory's metadata in `ListFrame::Begin.root` (its mtime still
  moves when entries are added, as for any directory);
* it is never a deletion candidate and never replaced by a non-directory.

Everything below it is the client's to manage, within the policy.

**Paths in messages.** Events, errors and `Abort` messages sent to a client name paths as
`module/relative/path`. The helper that formats them takes `grant.module` and the relative
path; `grant.path` is used by the daemon's own log only. I/O errors are reported with their
`strerror` text but without the path the operating system might include.

**Listing modules.** `ListModules` skips checks 1 and 3–5: the daemon returns, sorted by name,
a `ModuleInfo` for every module whose `allow` admits the key. It does not open any module
directory to answer.

**Reload.** `SIGHUP` builds a new `DaemonConfig`, validates it (§13.2) and swaps it in
atomically. New sessions see only the new configuration. For every running session the daemon
re-runs `check_policy` with the session's stored `Hello` and current key entry:

| After the reload | Running session |
|---|---|
| `check_policy` passes and the module's `path` is unchanged | continues undisturbed, on the root it already holds |
| Key removed from `authorized_keys` or from the module's `allow`; module removed or renamed; module became `read_only` during a push; `allow_delete` withdrawn during a push with `--delete` | `Abort{PermissionDenied, "access withdrawn by the server"}`; partial files are kept (§8.9) |
| The module's `path` changed | `Abort{Cancelled, "module was reconfigured"}`; the next run uses the new directory |

### 13.4 Privileges and hardening

The daemon performs all file access as the user it runs as. There is no per-client user
switching in v1.

| Deployment | Runs as | Use when |
|---|---|---|
| Dedicated account (recommended) | user `srsync`, owning the module directories | Backups and mirrors; default `owner = "daemon"` forces incoming ownership to this account |
| Per-user | the user, as a `systemd --user` unit or LaunchAgent | Personal machines |

`contrib/systemd/srsync.service` (dedicated account):

```ini
[Unit]
Description=srsync daemon (QUIC + post-quantum file synchronization)
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/local/bin/srsync serve --config /etc/srsync/srsyncd.toml
ExecReload=/bin/kill -HUP $MAINPID
User=srsync
Group=srsync
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=yes
RestrictSUIDSGID=yes
LimitCORE=0
UMask=0077
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectProc=invisible
ProcSubset=pid
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
# One line per writable module path:
ReadWritePaths=/srv/backup

[Install]
WantedBy=multi-user.target
```

Do not run the daemon as root to preserve client owners. Use `owner`, `force_uid`, or `force_gid`
in a module policy; use `owner = "keep"` only when the daemon's OS permissions permit the
requested ownership. Mount backup module filesystems `nosuid,nodev` where practical.

`contrib/launchd/com.vigilans.srsync.plist` (macOS, system daemon):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.vigilans.srsync</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/srsync</string>
    <string>serve</string>
    <string>--config</string>
    <string>/etc/srsync/srsyncd.toml</string>
  </array>
  <key>UserName</key><string>_srsync</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/srsync.log</string>
  <key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>65536</integer></dict>
</dict>
</plist>
```

`sd_notify` is a no-op when `NOTIFY_SOCKET` is unset, so the same binary runs under launchd and
in the foreground. On macOS a daemon needs **Full Disk Access** for module paths in protected
locations (`~/Documents`, external volumes, …); this is an operator step documented in the
README, not something the binary can grant itself.

### 13.5 Operations

* **Logs** go to stderr (journald / the launchd log file). The audit target records authenticated
  session start/end, successful module authorization, module-list requests, and rate-limited
  generic handshake/identity rejections. It does not yet log peer addresses, requested paths,
  transfer totals/outcomes, or every policy-denial reason. The daemon's root-open error log is
  the only place where a module's real `path` appears.
* **Reload** with `systemctl reload srsync` or `kill -HUP`. Revoking a key takes effect for new
  connections immediately; sessions of that key that are already running are aborted
  (`Abort{PermissionDenied}`) on reload. Changes to modules are applied the same way: new
  sessions use the new definitions, and running sessions are re-checked against them (§13.3,
  "Reload"). Adding a module or a key never disturbs a running session.
* **Health check:** `srsync key scan HOST` succeeds if the daemon answers a handshake.

---

## 14. Errors and exit codes

Library crates define `thiserror` enums; only `srsync-cli` uses `anyhow`. Every error is
classified at the point where it is created:

```rust
// srsync-engine/src/error.rs [sketch]
pub enum Severity {
    PerFile,   // record, report, continue with the next entry
    Fatal,     // abort the session
}

#[derive(thiserror::Error, Debug)]
pub enum EngineError {
    #[error("protocol violation: {0}")]            Protocol(String),
    #[error("connection lost: {0}")]               Link(#[source] io::Error),
    #[error("timed out")]                          Timeout,
    #[error("aborted by peer: {message}")]         Peer { code: AbortCode, message: String },
    #[error("{op} {path}: {source}")]              Io { op: &'static str, path: String, #[source] source: io::Error },
    #[error("interrupted")]                        Canceled,
}
```

| Exit | Meaning |
|---|---|
| 0 | Success |
| 1 | Usage error (bad option, bad operand) |
| 2 | Protocol or feature incompatibility |
| 3 | Source or destination cannot be used (missing, not a directory, not permitted locally) |
| 5 | Authentication or authorization failed (host key mismatch, unknown host declined, key not authorized, module denied) |
| 10 | Network error (resolve, connect, connection lost) |
| 11 | Fatal file I/O error (e.g. destination full) |
| 12 | Protocol data error |
| 20 | Interrupted by a signal |
| 23 | Partial transfer: some entries failed |
| 24 | Partial transfer: some source files vanished (and nothing worse happened) |
| 25 | `--max-delete` stopped the deletion |
| 30 | Timeout while transferring |
| 35 | Timeout while connecting |

The numbers follow rsync's where an equivalent exists, so wrapper scripts keep working. When
several conditions apply, a fatal code wins over 23, 23 over 25, 25 over 24. Every error message
names the path or peer it concerns and, where there is one, the fix (for example the exact
`authorized_keys` line to add).


---

## 15. Testing strategy

| Layer | What | How |
|---|---|---|
| Unit | Framing round trips and limit rejections; filter rule matching against a table of rsync-documented cases; remote operand parsing; trust file parsing (including every malformed line); `ChunkParams::for_size`; name validation and match keys | `cargo test`, table-driven |
| Property | `apply(compute_delta(basis, new)) == new` for arbitrary byte strings and arbitrary edit scripts; windowed chunker == whole-buffer chunker for arbitrary read sizes; frame decoder never panics and never allocates more than `MAX_FRAME` on arbitrary input | `proptest` |
| Fuzz | `read_frame` + every message type; list decoder state machine; `apply_file` frame sequences; trust file parsers | `cargo fuzz`, corpus committed; run in CI for a fixed budget |
| Engine integration | Sender + receiver over `MemLink` on temp directories. Assertion helper `assert_trees_equal(src, dst, what)` compares names, kinds, content hashes, modes, mtimes (and owners/xattrs when requested) | `tempfile`, no network |
| Fault injection | A `Link` wrapper that truncates, delays, resets or closes streams at the Nth frame; a `PlatformFs` wrapper that returns `ENOSPC`/`EIO`/`EACCES` at the Nth call | Engine integration |
| End to end | The real binary: `srsync serve` on loopback with generated keys and config; push, pull, auth failures, exit codes, report formats | `assert_cmd` |
| Network conditions | Loss, delay, reordering, MTU 1280, address change mid-transfer | Linux network namespaces + `tc netem`; CI job marked slow |
| Cross-platform | Linux → macOS and macOS → Linux with case collisions, NFC/NFD names, non-UTF-8 names, xattrs, uid/gid names | Two CI runners talking over a tunnel, or a nightly job on real hardware |
| Security | Symlink escape attempts (upload a symlink, then write through it; `..` and absolute names in a hand-built list; racing a directory into a symlink), oversized frames, unauthorized keys, changed host key | Dedicated test module with a malicious peer built on `srsync-proto` |
| Modules (§3.3) | See the list below | Unit tests for the parser and `check_policy`; `SafeRoot` tests on a temp directory; end-to-end against `srsync serve` with two keys and three modules |

Module tests (each is one named test; together they are the executable form of §3.3.5):

1. **Operand parsing:** the table of §12.2 — every accepted form, every normalization row, every
   error with its message; a sync given `host:` and an `ls` given `host:` behave differently.
2. **Wire strictness:** a hand-built `Hello` with each of: module name `..`, path `/etc`, path
   `a//b`, path `a/../b`, path `a/`, zero paths, two paths for a push → `Abort{Protocol}`, and
   no filesystem call is made (asserted with the fault-injecting `PlatformFs`).
3. **Indistinguishable denial:** an unknown module and a module that exists but does not list
   the key produce byte-identical `Abort` frames; the daemon log differs.
4. **Listing:** `ListModules` returns exactly the modules that admit the key, sorted, without
   paths; a key that is admitted nowhere gets an empty list, not an error.
5. **Policy:** push to `read_only` → refused, pull and `ls` → allowed; push with `--delete` and
   with `--delete-excluded` to `allow_delete = false` → refused, the same push without → allowed,
   pull with `--delete` → allowed; `-n` changes none of these answers.
6. **Confinement:** the checks of §9.2, plus end to end: a module containing a symlink to a
   directory outside it — pulling `host:mod/link/` fails with the "symbolic links are not
   followed" message and exit 3, pulling `host:mod/` returns the link as a link, pushing into
   `host:mod/link/` creates nothing outside; the same with a link that points inside the module.
7. **Root protection:** after `srsync -a src/ host:mod/` (source directory with a different
   mode and an old mtime) and after `--delete` with an empty source, the module directory still
   exists, with its original mode and owner, and without the source directory's mtime.
8. **No path disclosure:** in every refusal and per-file error produced by tests 2–7, the bytes
   sent to the client do not contain the module's `path`.
9. **Reload:** each row of the reload table in §13.3, with a transfer held open by a
   rate-limited link.
10. **Configuration:** each row of the validation table in §13.2 (`srsync serve --check`).
11. **Two policies, one directory:** the `media` / `media-upload` pair of §3.3.6 — one key can
    write, the other can only read, both see the same files.

Scenarios every transfer-related change must keep green (each as push, pull and local):

1. Empty source; single file; file → new name; several sources; trailing-slash variants.
2. Initial copy, then an immediate second run that transfers **zero** bytes of file data.
3. Change one byte in a large file; insert at the front; truncate; append; replace by an
   unrelated file; replace a file by a directory and vice versa; symlink retargeting.
4. One million empty files in ten thousand directories (ignored by default, run nightly).
5. `--delete` with and without excludes; `--delete` when the sender reports an I/O error
   (nothing is deleted); `--max-delete`.
6. `--dry-run` changes nothing (the destination tree hash is identical before and after).
7. Interrupt at a random point (kill the client, kill the daemon, drop the link) and rerun: the
   final tree is correct and the rerun sends less than the first attempt would have.
8. Source file modified during transfer; source file deleted after listing.
9. Destination read-only directory; destination full (fault-injected).
10. `-z` on compressible and incompressible data; `--checksum` with identical content and
    different mtimes rewrites nothing.

The invariants asserted after every scenario: trees equal (or exactly the expected difference),
no `*.srsync-tmp` left behind, exit code as specified, statistics self-consistent
(`matched + literal == logical` for transferred files; file counts add up to the scanned total).

---

## 16. Build, packaging and CI

* **Toolchain:** stable Rust ≥ 1.88 (required by `rcgen` 0.14 and `quinn-udp` 0.6), edition 2024.
* **Native prerequisites:** a C compiler for `aws-lc-sys` and `zstd-sys` (and CMake where
  `aws-lc-sys` asks for it). Linux: `build-essential cmake`. macOS: Xcode Command Line Tools —
  Apple clang, not Homebrew GCC.
* **Targets:** `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`,
  `x86_64-apple-darwin`. A fully static `*-linux-musl` build is a release goal; it has to be
  proven in CI (AWS-LC and zstd both build C code) before it is promised to users.
* **CI on every push:** `cargo fmt --check`; `cargo clippy --workspace --all-targets -- -D warnings`;
  `cargo test --workspace` on Ubuntu and macOS; `cargo deny --config scripts/deny.toml check`
  (licenses, advisories, duplicate crypto providers — `ring` must not appear in the tree for the
  supported Linux and macOS targets); `cargo audit`; and
  `cargo llvm-cov --workspace --all-targets --fail-under-lines 80`.
* **Lints** set at the workspace level: `unsafe_code = "deny"` everywhere except `srsync-fs`,
  where each `unsafe` block carries a `// SAFETY:` comment; `clippy::unwrap_used` and
  `clippy::expect_used` denied outside tests.
* **Release artifacts:** one binary per target, `contrib/` files, SHA-256 sums, and an SBOM
  (`cargo auditable`).

---

## 17. Performance plan

Nothing in this section is a measured result. These are the hypotheses the design is built on
and the experiments that confirm or refute them. Each run records `--stats-file` JSON; the
harness (`benches/e2e/`) aggregates them.

**Hypotheses**

| # | Claim | Experiment |
|---|---|---|
| H1 | Small-file trees transfer several times faster than rsync-over-SSH on links with ≥ 20 ms RTT, because batching removes per-file round trips | D1, D2 × WAN profiles, initial copy |
| H2 | A no-change re-run is limited by `stat` throughput on both sides and scales with `--io-threads` on NVMe | D2, no-op run, 1–32 threads |
| H3 | For a large file with scattered small changes, wire bytes ≈ changed chunks + signature (≈ 20 bytes per chunk) | D4, incremental run |
| H4 | Under 1% packet loss, throughput degrades far less than a single TCP stream | D3 × lossy profile, both congestion controllers |
| H5 | A single QUIC connection is CPU-bound on one core well before 10 Gbit/s; Linux (GSO/GRO) is ahead of macOS | D3 on 10 GbE/loopback; `perf`; datagrams per syscall from the report |
| H6 | The ML-DSA handshake costs about one round trip more than Ed25519 and nothing afterwards | handshake timing × RTT × Retry on/off |

**Datasets:** D1 a real source tree (≈ 90 k files, ≈ 1.5 GB) · D2 one million 4 KiB files in ten
thousand directories · D3 one 20 GiB incompressible file · D4 a 20 GiB disk image with 1% of its
blocks rewritten at random offsets · D5 a mixed home directory.

**Network profiles** (`tc netem` between namespaces): LAN (no shaping) · WAN 100 Mbit/s, 50 ms RTT
· lossy 100 Mbit/s, 100 ms, 1% loss · mobile 20 Mbit/s, 150 ms, 2% loss, address change mid-run.

**Scenarios:** initial copy · no-op · incremental (1% of files changed) — each against
`rsync -a` and `rsync -az` over SSH on the same hosts, on Linux ↔ Linux, macOS → Linux and
Linux → macOS.

**Decisions waiting for data**

| Decision | Default until measured |
|---|---|
| BBR as default congestion controller (D17) | CUBIC |
| `fast-apple-datapath` in macOS release builds | off |
| `--jobs`, batch size, small-file threshold, delta minimum size | 8 · 256 files / 4 MiB · 64 KiB · 256 KiB |
| Stream / connection windows | 16 MiB default / 64 MiB; 8–256 MiB stream window configurable |
| `getattrlistbulk` on macOS; `openat2` and `io_uring` on Linux | not used |
| Several connections per session (§6.9) | one |
| Clone-and-patch (§9.4) | enabled where reflink is supported |

---

## 18. Implementation roadmap

This is the original implementation plan, retained for traceability rather than as an active
checklist. M0–M8 have been implemented in the workspace; performance benchmarking, macOS
execution, CI/release publishing, and parts of fuzzing remain incomplete as noted in §19 and
`THREAT_MODEL_STRIDE.md`.

| # | Milestone | Scope | Accepted when |
|---|---|---|---|
| M0 | Skeleton | Workspace, six crates, lint and CI configuration, `srsync --version` | CI green on both platforms |
| M1 | Protocol and delta | `srsync-proto`: every type of §7, framing, limits. `srsync-delta`: §8.6 | Round-trip, property and fuzz tests of §15 pass; the scenario table of §8.6 is reproduced by a test |
| M2 | Filesystem | `srsync-fs`: `PlatformFs` for both systems, `SafeRoot`, metadata helpers, `probe` | Symlink-escape tests fail closed (the table of §9.2, on Linux **and** macOS); `read_dir` agrees with `std::fs` on a generated tree; probe reports case-insensitivity on default APFS |
| M3 | Local sync | `MemLink`; sender walk and list; receiver compare, batch and whole transfers, install, directory finalization; quick check; basic progress bar and two-line summary | `srsync a/ b/` passes scenarios 1–2 of §15 locally; second run sends nothing |
| M4 | Network | Identity, `keygen`, `key …`, trust stores, TLS + QUIC (§5, §6), `QuicLink`, remote operand parser (§12.2), minimal `serve` with modules and authorization (§13.2, §13.3), TOFU flow | Loopback push and pull pass scenarios 1–2 with both key types; unauthorized key, wrong host key and denied module produce exit 5 with the documented messages; module tests 1–3, 6, 8, 10 and 11 of §15 |
| M5 | Observability | Event model, event stream, full progress, `-i`/`-v`/`-vv`/`-vvv`, `--debug`, `--log-file`, flight recorder, `SideStats`, `--stats` text and JSON, pipeline meters and attribution | Push and pull show identical progress and itemised output for the same change set; statistics invariants of §15 hold; JSON validates against a committed schema |
| M6 | Delta, resume, compression | Signature pool, delta requests, lazy materialization, partial files, `-z`, `--checksum`, `--whole-file` | Scenarios 3, 7, 10; an interrupted 1 GiB transfer resumes sending < 10% more than the missing part |
| M7 | Deletion, filters, metadata | `--delete` family, filter rules, `--dry-run`, owner/group with name mapping, xattrs, hard links, case/normalization matching | Scenarios 5–6, 8–9; module tests 5 and 7 of §15; Linux ↔ macOS name tests |
| M8 | Daemon operations | Limits, `SIGHUP` reload, graceful shutdown, `sd_notify`, `contrib/` units, `--bwlimit`, `--retries`, `ls`, shell completions | Reload revokes a key without restart; module tests 4 and 9 of §15; unit files pass `systemd-analyze verify` and `plutil -lint` |
| M9 | Performance | Benchmark harness, the experiments of §17, tuning, optional fast paths that the data justifies | A written benchmark report; defaults in Appendix A updated from it |
| M10 | Release | Packaging, user documentation review against the implementation, external security review, fuzzing budget | Tagged release |

Maintenance guidance:

* Start every milestone by writing the acceptance tests; they are the definition of done.
* Copy `[verified]` snippets as they are. Treat `[sketch]` signatures as the interface and
  design the bodies.
* When a crate API has moved on from what is pinned here, upgrade deliberately, re-run the
  verification checks of Appendix B, and update this document in the same change.
* If something in this document turns out to be wrong or impossible, stop and record the
  correction in §2 rather than working around it silently.

---

## 19. Future work

* **Several QUIC connections per session** for multi-core throughput (§6.9).
* **Incremental signature-cache population** — compute chunk signatures while applying writes so
  cache refresh does not reread the entire installed file (§8.6).
* **Cross-file deduplication** — a per-session chunk index so renamed or duplicated files are
  matched against each other, not only against their own old version.
* **Encrypted private keys and OS keychains**, hardware-backed keys, `mlock`, and zeroization of
  all private-key DER copies.
* **Per-client user mapping** in the daemon (each key acts as a local account).
* **Additional module policy:** `backup_dir` versioning, per-key rights within one module,
  write-only modules, symlink munging, and path traversal through links proven to remain inside
  the module (the current receiver never follows peer-provided symlinks).
* **NAT traversal** (QUIC hole punching) and relay support.
* **0-RTT** for read-only, idempotent pulls.
* **`--link-dest` / `--compare-dest`** — additional bases are already expressible in the delta
  request (`MULTI_BASIS`).
* **ACLs, sparse files, device nodes**, creation times and BSD flags.
* **`io_uring`** for metadata-heavy workloads on Linux (§9.5).
* **A metrics endpoint** for the daemon.
* **Security verification:** add sustained cargo-fuzz targets/CI, Linux/macOS system tests,
  adversarial-load tests, full audit records, and publish the release signing public key.

---

## Appendix A — Defaults and limits

| Constant | Value | Where |
|---|---|---|
| Protocol version / ALPN | 1 / `srsync/1` | §7 |
| Default port | UDP 8730 | D16 |
| Key exchange | `X25519MLKEM768` only | D2 |
| Cipher suite order | AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM | §5.4 |
| Default identity algorithm | ML-DSA-65 | D3 |
| `MAX_FRAME` / `MAX_DATA` | 1 MiB / 1 MiB | §7.1 |
| Pump slab | 256 KiB | §10.2 |
| Worker ⇄ pump queue | 4 slabs | §10.3 |
| File read buffer | 1 MiB | §9.5 |
| Chunk window | max(4 MiB, 4 × max chunk) | §8.6 |
| Chunk parameters | avg = clamp(next_pow2(size / 8192), 16 KiB, 1 MiB); min = avg / 4; max = avg × 4 | §8.6 |
| Chunk hash / file hash | BLAKE3 truncated to 128 bit / BLAKE3-256 | D7 |
| Small-file (batch) threshold | ≤ 64 KiB | §8.5 |
| Batch flush | 256 files or 4 MiB or 50 ms idle | §8.5 |
| Delta minimum size | 256 KiB | §8.5 |
| Partial file minimum | 1 MiB | §8.9 |
| Stale temp file age | 24 h | §8.9 |
| Verification retries per file | 2 (as whole transfers) | §8.13 |
| `--jobs` | 8 (max 64) | §12.3 |
| `--io-threads` | min(2 × cores, 16) | §10.1 |
| Signature threads | min(cores, 4) | §10.1 |
| Daemon sessions / sessions per key | 64 / 8 | §13.2 |
| Daemon transfer streams per session | 32 | §13.2 |
| Concurrent handshakes / per-IP rate / burst | 32 / 10 s⁻¹ / 20 | §13.2 |
| Daemon hello deadline | 15 s | §6.8 |
| Maximum zstd window log | 24 | §13.2 |
| Stream / connection receive window | 16 MiB / 64 MiB default; stream configurable 8–256 MiB | §6.3 |
| List encoder flush interval | 10 ms | §8.1 |
| UDP socket buffers requested | 8 MiB | §6.2 |
| Keep-alive / idle timeout | 5 s / 30 s | §6.3 |
| Connect timeout | 10 s per address | §6.7 |
| `Hello` deadline | 15 s | §6.8 |
| Close wait after `FinishedAck` | 5 s | §7.3 |
| Remote progress snapshot interval | 200 ms | §7.6 |
| Progress redraw | 10 Hz | §11.2 |
| Event hub capacity | 8,192 | §10.3 |
| Flight recorder | 4,096 records at DEBUG | §11.3 |
| Directory fd cache | 256 | §9.2 |
| Module name | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, case-sensitive | §3.3.5 |
| Module defaults | `read_only = true`, `allow_delete = false`, `owner = "daemon"`, `allow_suid = false`, `xattr_namespaces = ["user"]`, `comment = ""` | §13.2 |
| Paths per `Hello` | 1 (push) / 1–1,024 (pull) | §7.7 |
| Path component / depth | 1,024 bytes / 1,024 components | §7.7 |
| zstd level (file data / file list) | 3 / 1 | §8.5, §7.4 |
| Module `max_delete` | unlimited, then clamped against the client's limit | §13.2 |
| Module max file size / partial age | unlimited / no expiry | §13.2 |

## Appendix B — What was verified, and how to repeat it

The `[verified]` snippets were assembled into a scratch crate with the dependency versions of
§4.2 and run on Linux x86_64 (rustc 1.100.1) on 2026-12-09. Re-run these checks after any
dependency upgrade; each is a few dozen lines and belongs in the test suite from M1/M4 on.

| Check | Result |
|---|---|
| Generate ML-DSA-65 and Ed25519 identities with `rcgen`, reload from PKCS#8 PEM, fingerprints equal | pass; SPKI 1,974 / 44 bytes, certificate 5,476 / 286 bytes |
| SPKI algorithm OIDs | `2.16.840.1.101.3.4.3.18` (ML-DSA-65), `1.3.101.112` (Ed25519) |
| Mutual-TLS QUIC handshake with `kx_groups = [X25519MLKEM768]`, TLS 1.3 only, pinned verifiers, both identity types | pass |
| Unauthorized client key | rejected; client sees `ConnectionClosed` with code `0x131` (TLS alert 49) on first read, not during `connect` |
| Provider without `TLS13_AES_128_GCM_SHA256` | **panic** in `quinn-proto` 0.11.19 — never remove that suite |
| `Incoming::remote_address_validated` / `retry` / `refuse` | pass; handshake succeeds through a Retry |
| Dual-stack `[::]` listener built with `socket2` + `Endpoint::new`, reached by an IPv4 client | pass |
| `AsyncWriteExt::shutdown` on a `SendStream` delivers a clean end-of-stream | pass |
| `impl Drop for SendStream` | finishes the stream (read from the source) — hence the self-delimiting rule of §6.1 |
| `ConnectionStats` field names used in `NetStats` | compile-checked (`path.min_rtt`, `path.current_mtu: u16`, `frame_tx.data_blocked`, `udp_tx.ios`, …) |
| Windowed chunker vs `FastCDC::new`; delta scenarios; resume with a second basis | pass; figures in §8.6 |
| Frames → zstd → `ChannelWriter` → pump → pipe → pump → `ChannelReader` → zstd → frames | pass; hash of 3 MB payload equal |
| clap: default sync command plus sub-commands, `--progress[=MODE]` | pass for the argument vectors listed in §12.1 |
| indicatif `MultiProgress` with `println`/`suspend`; `tracing` writer through `suspend`; per-target filter | pass |
| Remote operand parser of §12.2 (plain `rustc`, no dependencies) | pass; 45 operands: scp-like, `::`, IPv4, IPv6, URL with and without port, `host:`, local look-alikes, every error variant, non-UTF-8 path bytes |
| `SafeRoot` of §9.2 with `rustix` 1.1 on Linux | pass; the table below the code in §9.2. A symlink in an intermediate component fails with `ENOTDIR`, whether it points outside or inside the root |

Not verified here, and therefore the first things to prove during implementation: anything on
macOS (including the errno of the `SafeRoot` walk, expected to be `ELOOP`); `rustix`/`libc`
filesystem calls other than those of `SafeRoot`; the daemon-side module code of §13.3, which is
a sketch; behavior under packet loss; throughput of any kind.
