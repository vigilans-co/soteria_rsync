# srsync — STRIDE Threat Model

| | |
|---|---|
| **System** | `srsync` (single binary: client, daemon `srsync serve`, key manager) |
| **Version analysed** | 1.0.0, commit `73d6314` plus the working-tree changes to `srsync-net/src/trust.rs` and `srsync-cli/src/daemon/*` (wildcard `allow`, `authorized_keys` permission preservation, systemd reload fixes) |
| **Date** | 2026-12-14 |
| **Method** | STRIDE per element over a data-flow diagram, followed by a code review of every control claimed in `docs/ARCHITECTURE.md` §5, §7.7, §9.2 and §13 |
| **Companion documents** | `docs/ARCHITECTURE.md` (design; §5.1 contains the original, short threat table), `README.md` (operation) |

This document supersedes the short table in `ARCHITECTURE.md` §5.1 as the reference threat model.
Every control listed as **in place** was checked in the source; the file and symbol are given so
the claim can be re-verified after changes. Every **gap** is something the code does not do today.

---

## Contents

1. [Scope and assumptions](#1-scope-and-assumptions)
2. [System model](#2-system-model)
3. [Assets](#3-assets)
4. [Risk rating method](#4-risk-rating-method)
5. [STRIDE-per-element matrix](#5-stride-per-element-matrix)
6. [Threat catalogue](#6-threat-catalogue)
   * [S — Spoofing](#61-s--spoofing)
   * [T — Tampering](#62-t--tampering)
   * [R — Repudiation](#63-r--repudiation)
   * [I — Information disclosure](#64-i--information-disclosure)
   * [D — Denial of service](#65-d--denial-of-service)
   * [E — Elevation of privilege](#66-e--elevation-of-privilege)
7. [Findings and prioritised recommendations](#7-findings-and-prioritised-recommendations)
8. [Operator hardening checklist](#8-operator-hardening-checklist)
9. [Security test plan](#9-security-test-plan)
10. [Accepted risks and out of scope](#10-accepted-risks-and-out-of-scope)
11. [Maintaining this model](#11-maintaining-this-model)

---

## 1. Scope and assumptions

### 1.1 In scope

* The `srsync` client in all three roles: local copy, push (client is the sender) and pull (client
  is the receiver).
* The `srsync serve` daemon: QUIC listener, authentication, module authorisation, session engine,
  reload and shutdown.
* Key management commands: `keygen`, `key show|scan|trust|forget|authorize`.
* On-disk state: identities, `known_hosts`, `authorized_keys`, `srsyncd.toml`, logs, temp and
  partial files.
* Deployment artefacts: `contrib/systemd/srsync.service`, `contrib/launchd/com.vigilans.srsync.plist`,
  `scripts/release_srsync.sh`, `scripts/updateservice.sh`.
* The build and dependency supply chain (`Cargo.lock`, crates.io dependencies).

### 1.2 Assumptions

| # | Assumption | Consequence if false |
|---|---|---|
| A1 | The OS kernel, filesystem and root account on each host are trustworthy. | Nothing in srsync can defend against a compromised kernel or root. |
| A2 | `aws-lc-rs`, `rustls` and `quinn` implement TLS 1.3, ML-KEM-768, ML-DSA-65 and QUIC correctly. | Breaks S-01, S-03, T-01, I-01. |
| A3 | The daemon runs as the dedicated unprivileged `srsync` account, as in the shipped systemd unit. | Running as root makes E-01, E-02 and E-03 critical (see §6.6). |
| A4 | Administrators verify a server fingerprint out of band the first time (`srsync key scan` + `key trust`). | First-contact MITM (S-04) becomes realistic. |
| A5 | Module directories are not shared with untrusted local users unless the operator intends it. | Increases the reach of E-01 and E-06. |

---

## 2. System model

### 2.1 Components

| ID | Element | Type | Description |
|---|---|---|---|
| EE1 | Client operator | External entity | Person or script running `srsync` with a client identity. |
| EE2 | Daemon administrator | External entity | Root on the server; edits `srsyncd.toml` and `authorized_keys`, manages the service. |
| EE3 | Network attacker | External entity | On-path or off-path. Can send arbitrary UDP to port 8730 and observe or modify traffic. |
| EE4 | Local user on a client host | External entity | Shares `/tmp` and possibly destination directories with the client operator. |
| EE5 | Local user on the server host | External entity | Can execute or read files in module directories if permissions allow. |
| EE6 | Downstream consumers | External entity | Web servers, backup jobs and users that read module contents after a sync. |
| EE7 | Supply chain | External entity | crates.io, the Rust toolchain, the release host and download channel. |
| P1 | `srsync` client | Process | CLI parsing, `HostTrust`/TOFU, sender (`srsync-engine/src/sender.rs`) or receiver (`receiver.rs`). |
| P2 | `srsync serve` daemon | Process | Accept loop, Retry, `AuthorizedPolicy`, `check_policy`/`authorize`, session engine (`srsync-cli/src/daemon/*`). |
| P3 | Key management | Process | `srsync keygen`, `srsync key …` (`srsync-cli/src/keys.rs`, `srsync-net/src/trust.rs`). |
| P4 | Service manager | Process | systemd (`Type=notify`, `SIGHUP` reload) or launchd. |
| DS1 | Client identity | Data store | `~/.config/srsync/identity.key` (PKCS#8 PEM, `0600`) + `identity.pub`. |
| DS2 | `known_hosts` | Data store | `~/.config/srsync/known_hosts`: pinned `host:port` → algorithm + fingerprint. |
| DS3 | Client config / environment | Data store | `~/.config/srsync/config.toml`, `SRSYNC_*` variables. |
| DS4 | Local tree | Data store | Source (push) or destination (pull) files on the client. |
| DS5 | Host identity | Data store | `/etc/srsync/host.key` (+ `.pub`). |
| DS6 | `authorized_keys` | Data store | `/etc/srsync/authorized_keys`: algorithm, fingerprint, name. |
| DS7 | Daemon config | Data store | `/etc/srsync/srsyncd.toml`: listen address, limits, `[[module]]` table. |
| DS8 | Module trees | Data store | Directories exported as modules (for example `/srv/backup`). |
| DS9 | Logs | Data store | journald (daemon), `--log-file`, flight recorder `$TMPDIR/srsync-debug-<pid>.log`. |
| DS10 | Temp / partial files | Data store | `.<name>.srsync-tmp`, `.srsync-partial` siblings in destination directories. |

### 2.2 Data flows

| ID | From → To | Content | Protection |
|---|---|---|---|
| DF1 | P1 ⇄ P2 (UDP 8730) | QUIC: control, list, transfer and event streams | TLS 1.3, `X25519MLKEM768`, mutual pinned authentication |
| DF2 | P2 ⇄ DS8 | File reads/writes on behalf of an authorised key | `SafeRoot` fd-relative, no-follow resolution |
| DF3 | P1 ⇄ DS4 | Local reads/writes | fd-relative, `O_NOFOLLOW`, temp files `O_EXCL` `0600` |
| DF4 | EE2 → DS5/DS6/DS7 | Configuration and trust changes | Filesystem permissions; `authorized_keys` mode check |
| DF5 | P4 ⇄ P2 | `READY`/`RELOADING`/`STOPPING`, `SIGHUP`, `SIGTERM` | Unix signals; `NOTIFY_SOCKET` |
| DF6 | P1 → DS1/DS2 | Key generation, TOFU acceptance | `0600` key creation; atomic rewrite |
| DF7 | P1/P2 → DS9 | Diagnostics | Filesystem permissions (see I-07) |
| DF8 | EE7 → P1/P2 | Binary, dependencies | `Cargo.lock`, SHA-256 checksum of the tarball |

### 2.3 Trust boundaries

| ID | Boundary | What crosses it |
|---|---|---|
| TB1 | Network ↔ host | Every UDP datagram on port 8730 (DF1). Anything before the handshake completes is **unauthenticated**. |
| TB2 | Authenticated peer ↔ local engine | Every frame after the handshake. An authorised key is **authenticated, not trusted**: every value is hostile until validated. This applies to both sides: a daemon is a hostile peer for a pulling client. |
| TB3 | Module root ↔ rest of the server filesystem | Every client-supplied path (DF2). Enforced by `SafeRoot`. |
| TB4 | `srsync` service account ↔ other server accounts | Files written into modules, the host key, logs. |
| TB5 | Client operator ↔ other client accounts | Shared `/tmp`, shared destination directories. |
| TB6 | Build/release ↔ installed binary | DF8. |

### 2.4 Data-flow diagram

```mermaid
flowchart LR
  subgraph ClientHost["Client host (TB5)"]
    EE1([Client operator])
    P1[["P1 srsync client"]]
    DS1[(DS1 identity.key)]
    DS2[(DS2 known_hosts)]
    DS4[(DS4 local tree)]
    DS9c[(DS9 logs / flight recorder in /tmp)]
  end

  subgraph Net["Network (TB1)"]
    EE3([Network attacker])
  end

  subgraph ServerHost["Server host (TB4)"]
    P2[["P2 srsync serve (user srsync)"]]
    P4[["P4 systemd / launchd"]]
    DS5[(DS5 host.key)]
    DS6[(DS6 authorized_keys)]
    DS7[(DS7 srsyncd.toml)]
    subgraph Module["Module root (TB3)"]
      DS8[(DS8 module tree)]
    end
    DS9s[(DS9 journald)]
    EE2([Administrator])
    EE5([Local users])
    EE6([Downstream consumers])
  end

  EE1 --> P1
  P1 <--> DS1
  P1 <--> DS2
  P1 <--> DS4
  P1 --> DS9c
  P1 <== "DF1 QUIC / TLS 1.3 / X25519MLKEM768 (TB2)" ==> P2
  EE3 -. "UDP floods, MITM attempts" .-> P2
  P2 --> DS5
  P2 --> DS6
  P2 --> DS7
  P2 <== "DF2 SafeRoot" ==> DS8
  P2 --> DS9s
  P4 <--> P2
  EE2 --> DS6
  EE2 --> DS7
  EE5 -. "execute / read" .-> DS8
  EE6 -. "consume" .-> DS8
```

---

## 3. Assets

| ID | Asset | Security property | Where |
|---|---|---|---|
| AS1 | File contents and metadata in modules | Confidentiality, integrity, availability | DS8 |
| AS2 | File contents on clients | Confidentiality, integrity | DS4 |
| AS3 | Client private keys | Confidentiality (impersonation) | DS1 |
| AS4 | Host private key | Confidentiality (server impersonation) | DS5 |
| AS5 | Trust stores | Integrity (who may connect, which server is genuine) | DS2, DS6 |
| AS6 | Daemon policy | Integrity (module paths, `read_only`, `allow_delete`, `allow`) | DS7 |
| AS7 | Server accounts and privileges | Integrity of the host (no privilege gain via synced files) | TB4 |
| AS8 | Service availability and bandwidth | Availability | P2, network |
| AS9 | Audit trail | Integrity, availability (attribution) | DS9 |
| AS10 | Release artefacts | Integrity, authenticity | DF8 |

---

## 4. Risk rating method

Each threat gets **Likelihood** (L/M/H) and **Impact** (L/M/H) for the default deployment: shipped
systemd unit, `srsync` service account, ML-DSA-65 keys, LAN or Internet exposure.

| | Impact L | Impact M | Impact H |
|---|---|---|---|
| **Likelihood H** | Medium | High | Critical |
| **Likelihood M** | Low | Medium | High |
| **Likelihood L** | Low | Low | Medium |

The rating is for the **residual** risk after the controls in place. Threat IDs (`S-01`, …) are
stable; recommendation IDs (`REC-01`, …) are in §7.

---

## 5. STRIDE-per-element matrix

`●` = analysed threats exist; `–` = not applicable to this element type or no credible threat.

| Element | S | T | R | I | D | E | Threats |
|---|---|---|---|---|---|---|---|
| P1 client | ● | ● | ● | ● | ● | ● | S-03, S-04, T-05, T-08, R-04, I-07, I-08, D-07, E-07 |
| P2 daemon | ● | ● | ● | ● | ● | ● | S-01, S-06, T-03, T-04, R-01, I-03, D-01..D-05, E-01..E-05 |
| P3 key management | ● | ● | – | ● | – | – | S-02, S-07, T-07, I-09 |
| P4 service manager | ● | ● | – | – | ● | ● | S-08, D-06, E-05 |
| DF1 QUIC | ● | ● | – | ● | ● | – | S-01, S-03, S-04, S-05, T-01, T-02, I-01, I-02, D-01 |
| DF2 module I/O | – | ● | – | ● | ● | ● | T-03, T-04, I-04, I-05, D-04, E-01..E-03 |
| DS1/DS5 identities | – | ● | – | ● | – | – | S-02, I-06 |
| DS2/DS6 trust stores | – | ● | – | ● | – | – | T-07, I-09 |
| DS7 daemon config | – | ● | – | – | – | ● | T-07 |
| DS8 module trees | – | ● | – | ● | ● | ● | T-04, I-05, D-04, E-01, E-06 |
| DS9 logs | – | ● | ● | ● | ● | – | T-08, R-01, R-03, I-07 |
| DF8 supply chain | ● | ● | – | – | – | ● | T-09, E-04 |

---

## 6. Threat catalogue

Format for every entry:

* **Threat**: what the attacker does, and which element and boundary are involved.
* **In place**: controls verified in the code (file › symbol).
* **Gaps**: what is missing or weaker than documented.
* **Risk**: L × I → rating.
* **Recommendation**: reference to §7.

### 6.1 S — Spoofing

#### S-01 Impersonating a client to the daemon

* **Threat:** EE3 connects to P2 claiming to be an authorised client (TB1 → TB2).
* **In place:**
  * Mutual TLS 1.3; the client certificate is required (`srsync-net/src/tls.rs › server_config`
    uses `with_client_cert_verifier`).
  * `PinnedVerifier::check` computes SHA-256 over the certificate's SPKI and asks
    `AuthorizedPolicy::is_trusted`. That passes only if the fingerprint is in `authorized_keys`
    **and** the presented algorithm equals the recorded algorithm **and** `min_identity` allows it
    (`srsync-net/src/verify.rs`).
  * Proof of possession: `verify_tls13_signature` checks the TLS 1.3 CertificateVerify against
    the presented key. TLS 1.2 signatures are refused.
  * Failure is a TLS alert 49 during the handshake, before any application stream exists
    (`QUIC_CRYPTO_ACCESS_DENIED = 0x131`).
  * `handle_connection` repeats the fingerprint lookup after the handshake and closes with code 5
    if the key disappeared in a concurrent reload (`daemon/server.rs`).
* **Gaps:** none found.
* **Risk:** L × H → **Medium**. Rated Medium only because of impact. The residual likelihood depends
  entirely on key theft (S-02).

#### S-02 Stolen client (or host) private key

* **Threat:** an attacker who obtains DS1 or DS5 impersonates that identity indefinitely.
* **In place:**
  * Keys are created with `O_CREAT|O_EXCL` and mode `0600` (`identity.rs › save_keypair`).
  * Loading refuses any group or other permission bit (`Identity::load_file`, `mode & 0o077`).
  * The PEM text is held in `Zeroizing<String>`.
  * Revocation: remove the line from `authorized_keys` and `SIGHUP`. `recheck_sessions` aborts
    running sessions of the removed key (`daemon/server.rs`).
* **Gaps:**
  * No passphrase, OS keychain, agent or hardware-token support. A file copy is a full compromise.
  * The DER copy (`Identity::key`) and rustls' internal copies are not zeroized.
  * Keys have no expiry, so there is no rotation pressure.
  * `Identity::load_file` checks the mode with `fs::metadata` (follows symlinks) and then reads.
    This is a small TOCTOU window, relevant only if an attacker can already write to the key's
    directory.
* **Risk:** M × H → **High** for laptops and CI runners that hold write-capable keys; Medium elsewhere.
* **Recommendation:** REC-12, REC-15.

#### S-03 Impersonating a pinned server (MITM)

* **Threat:** EE3 intercepts DF1 for a host already in `known_hosts`, or one given with
  `--host-fingerprint`.
* **In place:** `HostTrust::pinned_entries` / `pinned_fingerprint` accept only matching
  fingerprint and algorithm pairs. On mismatch `resolve_and_connect` returns
  `NetError::HostKeyMismatch` with expected and received fingerprints (`srsync-net/src/endpoint.rs`).
  Certificate subject, SANs, dates and the SNI value `"srsync"` play no part.
* **Gaps:** none found.
* **Risk:** L × H → **Medium** (impact-driven; requires breaking A2).

#### S-04 First-contact MITM (trust on first use)

* **Threat:** on the first connection to an unknown host, EE3 presents its own key and the user
  accepts it.
* **In place:**
  * The TOFU prompt shows algorithm and fingerprint, and only appears when **both** stdin and stderr
    are terminals.
  * Non-interactive runs fail closed with instructions to run `srsync key trust`.
  * No application data (Hello, paths, file lists) is sent before consent.
  * `srsync key scan` and `key trust` support out-of-band verification. README §13 tells users
    to verify fingerprints.
* **Gaps:**
  * Users habitually type `yes`.
  * In TLS 1.3 mutual authentication the client presents its certificate during the handshake,
    so the impostor learns the client's public key and fingerprint before the user decides (I-08).
    This is a privacy leak, not an authentication bypass: the impostor cannot use the key without
    the private half.
* **Risk:** M × H → **High** on untrusted networks for interactive first use; Low for scripted
  deployments that pin first.
* **Recommendation:** REC-16.

#### S-05 Quantum-capable active attacker forging classical identities

* **Threat:** a future adversary forges Ed25519 signatures to impersonate a client or server.
* **In place:** ML-DSA-65 is the default identity. The daemon can refuse Ed25519 clients with
  `min_identity = "ml-dsa-65"` (`daemon/config.rs`, `MinIdentity::allows`).
* **Gaps:** the default is `min_identity = "any"`. Clients have no equivalent "refuse Ed25519
  servers" switch beyond pinning an ML-DSA fingerprint.
* **Risk:** L × H → **Medium** (long-term).
* **Recommendation:** REC-14.

#### S-06 Spoofed source addresses and reflection

* **Threat:** EE3 sends Initial packets with forged source IPs to use the daemon as an amplifier,
  or to make it spend handshake CPU for victims.
* **In place:** every unvalidated address receives a stateless QUIC Retry before any TLS work
  (`run_daemon_loop`: `if !inc.remote_address_validated() { inc.retry() }`). QUIC's 3×
  anti-amplification limit applies.
* **Gaps:** README §8 documents `require_address_validation = true` as a setting. The parser
  ignores it and Retry is always on. That is safe, but misleading (T-07).
* **Risk:** L × L → **Low**.

#### S-07 Key-name and ACL confusion

* **Threat:** a key gains module access its owner did not intend because module ACLs refer to
  names, not fingerprints.
* **In place:** names match `[A-Za-z0-9._@+-]{1,64}`. Duplicate names and fingerprints in
  `authorized_keys` are rejected. `srsync serve --check` warns about `allow` entries not present
  in `authorized_keys`.
* **Gaps:** `allow = ["*"]` grants every key that is in `authorized_keys`, now and in the future.
  Authorising a new key for module A silently grants it every wildcard module. `--check` does not
  flag wildcard modules.
* **Risk:** M × M → **Medium**.
* **Recommendation:** REC-09.

#### S-08 Spoofing service-manager signals or notifications

* **Threat:** a local user sends `SIGHUP`/`SIGTERM` to P2 or forges `sd_notify` messages.
* **In place:** only root or the `srsync` account can signal the daemon. systemd's default
  `NotifyAccess=main` accepts notifications only from the main PID.
* **Gaps:** none in srsync.
* **Risk:** L × L → **Low**.

### 6.2 T — Tampering

#### T-01 Modifying or replaying data in transit

* **Threat:** EE3 alters, injects or replays QUIC packets.
* **In place:** QUIC packet protection with TLS 1.3 AEAD suites, ordered AES-256-GCM,
  ChaCha20-Poly1305, AES-128-GCM (`tls.rs › crypto_provider`). 0-RTT is disabled on both sides
  (`max_early_data_size = 0`, `enable_early_data = false`), so there is no replayable early data.
* **Gaps:** none.
* **Risk:** L × H → **Medium** (impact-driven; depends on A2).

#### T-02 Cryptographic downgrade

* **Threat:** EE3 forces weaker key exchange, TLS version or protocol version.
* **In place:** TLS 1.3 only. Exactly one key-exchange group (`X25519MLKEM768`), so there is
  nothing to downgrade to. TLS 1.2 signature verification is refused. ALPN is `srsync/1`. The
  srsync protocol version is negotiated in `Hello` **inside** the encrypted, authenticated channel.
* **Gaps:** none.
* **Risk:** L × M → **Low**.

#### T-03 Escaping the module (path traversal, symlink races)

* **Threat:** an authorised but malicious client reads or writes outside the module root (TB3).
* **In place:**
  * Wire paths are split strictly by `split_relative`: `""`, `.`, `..`, NUL and empty components
    are errors, and depth is at most 1,024 (`srsync-proto/src/limits.rs`).
  * Every list entry name passes `validate_name` on the receiver (`receiver.rs › validate_listing`).
  * `SafeRoot` resolves one component at a time with fd-relative `openat` and `O_NOFOLLOW`. A
    symlink anywhere in a client-supplied path is refused, even if its target is inside the module
    (`srsync-fs/src/safe_root.rs`).
  * The module root cannot be deleted, replaced, re-moded or re-owned (`protect_root`).
  * Hard links are created only between entries of the same transfer, and therefore inside the
    destination.
  * Covered by e2e tests: symlink confinement, root protection, read-only and no-delete modules.
* **Gaps:** on Linux, `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` would give kernel-enforced
  confinement as defence in depth. The current userspace walk is correct but stands alone.
* **Risk:** L × H → **Medium** (impact-driven).
* **Recommendation:** REC-17 (optional hardening).

#### T-04 Destructive or malicious writes by an authorised client

* **Threat:** a malicious or compromised client (stolen key, ransomware on the laptop) overwrites
  or deletes module contents through a legitimate push.
* **In place:**
  * `read_only` defaults to `true` (fail-safe).
  * `allow_delete` is enforced on push (`authorize.rs › check_policy`).
  * Deletion runs only after a fully successful scan and transfer, never outside the destination,
    and never on the module root.
  * Files are installed atomically by temp file and rename, with a BLAKE3 check.
* **Gaps:**
  * `allow_delete` defaults to **`true`**.
  * `--max-delete` is a **client** option copied into the session options. The daemon cannot
    impose a ceiling.
  * Overwriting needs no `--delete` at all: any writable module can have every file replaced with
    garbage.
  * There is no versioning, backup directory or append-only mode.
* **Risk:** M × H → **High** for backup-style modules.
* **Recommendation:** REC-05, REC-06.

#### T-05 Malicious daemon tampering with a pulling client

* **Threat:** a compromised or impostor daemon (after S-04) sends hostile listings and content to a
  client that pulls (TB2 reversed).
* **In place:**
  * The same receiver validation as on the daemon: single-component names, no `..`, symlink
    targets at most 4,096 bytes, all writes fd-relative inside the destination root.
  * Device, FIFO and socket entries are skipped with a warning.
  * Filenames are passed through `escape_display` before printing, so they cannot inject
    terminal escapes.
* **Gaps:**
  * With `--delete`, the server decides what disappears from the destination (by design, but
    worth stating).
  * Symlinks with arbitrary targets, such as `/etc/shadow` or `../../..`, are created as sent.
    There is no `--safe-links` / `--munge-links` equivalent.
  * With `-a` the server also decides mode bits, including setuid, and xattrs (E-07).
* **Risk:** L × M → **Low** with pinned hosts; Medium after a first-contact MITM.
* **Recommendation:** REC-01, REC-10.

#### T-06 Local races during a sync (TOCTOU)

* **Threat:** EE4 or EE5 swaps directories or files for symlinks while srsync is writing.
* **In place:** all receiver operations are relative to directory file descriptors with
  `O_NOFOLLOW`. Temp files are `O_CREAT|O_EXCL` with mode `0600`. Installation is `renameat`. Delta
  reconstruction is verified with BLAKE3 before install.
* **Gaps:** none found.
* **Risk:** L × M → **Low**.

#### T-07 Tampering with, or misconfiguring, trust stores and daemon policy

* **Threat:** DS6 or DS7 is modified by someone other than the administrator, or a typo silently
  weakens policy.
* **In place:**
  * `AuthorizedKeys::load_file` refuses a group- or world-writable `authorized_keys`.
  * `atomic_write` (used by `key authorize` and `key trust`) writes `0600` and then `fchmod`s to
    the previous mode minus g/o write, preserves owner and group, and renames atomically
    (`srsync-net/src/trust.rs`).
  * A failed `SIGHUP` reload keeps the previous configuration.
* **Gaps:**
  * `srsyncd.toml` has **no** permission or owner check.
  * `authorized_keys` is checked for mode but not owner: a file owned by an unprivileged account
    with mode `0644` is accepted.
  * `server.check_key_permissions = false` disables the `authorized_keys` check entirely.
  * The client's `known_hosts` (`KnownHosts::load_file`) has no permission check.
  * The config structs do not use `#[serde(deny_unknown_fields)]`, so unknown keys are
    **silently ignored**. A typo such as `allow_delte = false` leaves deletion enabled (fail-open,
    because `allow_delete` defaults to `true`).
  * README §8 documents `require_address_validation` and `max_connections`. Neither exists in the
    parser (the real limit is `[limits] max_sessions`), so an administrator who sets
    `max_connections = 4` gets 64.
* **Risk:** M × M → **Medium**.
* **Recommendation:** REC-07, REC-08.

#### T-08 Symlink clobbering through diagnostic files

* **Threat:** on a shared client host, EE4 pre-creates `/tmp/srsync-debug-<pid>.log` as a symlink
  to a file the victim owns. When the victim's srsync fails, the flight recorder truncates and
  overwrites the target.
* **In place:** nothing specific. The daemon is shielded by `PrivateTmp=yes`.
* **Gaps:**
  * `FlightRecorder::flush_to_temp_file` uses `File::create` on a predictable name
    (`std::env::temp_dir()` + PID): it follows symlinks, truncates, has no `O_EXCL`, and takes its
    mode from the umask.
  * `--log-file` uses `OpenOptions::create(true).append(true)`, which follows symlinks. The path
    is user-chosen, so that one is lower risk.
* **Risk:** M × M → **Medium** on multi-user machines; Low on single-user machines.
* **Recommendation:** REC-03.

#### T-09 Tampered binaries and dependencies

* **Threat:** an attacker substitutes the release tarball, compromises a dependency, or tampers
  with the install path.
* **In place:**
  * `Cargo.lock` is committed and release builds use `--locked`.
  * Clippy runs with `-D warnings`; `unsafe_code` is denied outside `srsync-fs`.
  * A SHA-256 checksum is published next to the tarball.
* **Gaps:**
  * The checksum is not signed, so it gives integrity against corruption, not authenticity. It is
    useless if the download channel is compromised.
  * There are no signed git tags.
  * There is no `cargo audit` / `cargo deny` gate.
  * `cargo auditable` (SBOM) is commented out, and a bare `cargo-auditable` command on line 17 of
    `scripts/release_srsync.sh` fails if the tool is not installed.
  * macOS signing and notarisation are not automated.
* **Risk:** L × H → **Medium**.
* **Recommendation:** REC-11.

#### T-10 Delta-reconstruction confusion

* **Threat:** a hostile sender crafts chunk references or hash collisions to corrupt other files.
* **In place:** chunk identities are BLAKE3-256. Basis references are limited
  (`MAX_BASES = 4`, `MAX_CHUNKS_PER_BASIS`), and the reconstructed file is verified against the
  sender's whole-file BLAKE3 before install. A sender can only affect files it is allowed to write
  anyway.
* **Gaps:** none.
* **Risk:** L × L → **Low**.

### 6.3 R — Repudiation

#### R-01 A client denies having pushed, overwritten or deleted data

* **Threat:** after damage to a module, nobody can tell which key did it, when, or from where.
* **In place:** each session is tied to a cryptographically authenticated key name and
  fingerprint (`RunningSession`). journald records daemon start (with host fingerprint), reloads,
  signals and peer-identity errors.
* **Gaps:**
  * There is **no per-session audit record** at the default log level: no entry for session start
    or end with key name, fingerprint, remote address, module, direction, paths, bytes, files
    changed, files deleted and outcome.
  * Unauthorised connection attempts (alert 49) are not logged on the daemon side.
* **Risk:** H × M → **High** for any multi-user or Internet-exposed deployment.
* **Recommendation:** REC-04.

#### R-02 Shared keys defeat attribution

* **Threat:** several people or hosts share one identity, so audit records cannot separate them.
* **In place:** names are unique in `authorized_keys`, and README recommends one key per host.
* **Gaps:** nothing technical prevents copying `identity.key` to several machines.
* **Risk:** M × L → **Low**.

#### R-03 Log tampering on the server

* **Threat:** an attacker who gains the `srsync` account or root erases evidence.
* **In place:** journald is not writable by the `srsync` account.
* **Gaps:** no remote log forwarding is configured or documented.
* **Risk:** L × M → **Low**.
* **Recommendation:** REC-04 (forwarding guidance).

#### R-04 Client-side record of what happened

* **Threat:** the operator cannot prove what a client run did.
* **In place:** `-i`/`-v`, `--stats`, `--log-file`, `--progress=json`.
* **Gaps:** nothing is recorded unless requested; this is expected for a CLI.
* **Risk:** L × L → **Low**.

### 6.4 I — Information disclosure

#### I-01 Eavesdropping, including "harvest now, decrypt later"

* **In place:** the hybrid `X25519MLKEM768` exchange is the only group offered. Session keys hold
  unless both X25519 and ML-KEM-768 are broken.
* **Risk:** L × H → **Medium** (impact-driven; A2).

#### I-02 Traffic analysis

* **Threat:** packet sizes and timing reveal file counts, sizes and activity patterns.
* **In place:** zstd compression partially obscures sizes.
* **Gaps:** no padding or cover traffic. Out of scope by design (`ARCHITECTURE.md` §5.1).
* **Risk:** M × L → **Low** (accepted).

#### I-03 Module and server enumeration

* **Threat:** EE3 learns which modules exist, or that srsync runs at all.
* **In place:** unauthenticated peers never get past the handshake. Unknown and not-allowed modules
  return the identical message "module not available". `srsync ls` lists only modules whose
  `allow` contains the key (`visible_modules`).
* **Gaps:** anyone can obtain the server's public key and fingerprint and confirm an srsync daemon
  (`srsync key scan` works without authorisation). This is inherent to TLS server authentication.
* **Risk:** H × L → **Medium** for fingerprinting; Low otherwise (accepted).

#### I-04 Reading outside a module

* Same controls as T-03 (pull paths are resolved through `SafeRoot::locate`, and symlinks are
  never followed).
* **Risk:** L × H → **Medium** (impact-driven).

#### I-05 Cross-tenant disclosure inside a shared module

* **Threat:** key B pulls files that key A pushed into the same module.
* **In place:** access control is per module, by design.
* **Gaps:** wildcard and multi-key modules give every listed key full read access to everything in
  them. There is no per-key sub-tree.
* **Risk:** M × M → **Medium** (configuration-dependent).
* **Recommendation:** REC-09.

#### I-06 Private keys in memory, swap and core dumps

* **In place:** the PEM text is zeroized on drop. `Debug` for `Identity` prints only the
  fingerprint.
* **Gaps:**
  * DER key copies remain in memory.
  * No `mlock`.
  * The systemd unit does not set `LimitCORE=0`, so a crash may write the host key into a core
    file (systemd-coredump).
  * The host key is readable by the service account, so any compromise of that account
    (see E-01) exposes it.
* **Risk:** L × H → **Medium**.
* **Recommendation:** REC-02, REC-12.

#### I-07 Logs leak paths, names and addresses

* **Threat:** EE4 reads another user's srsync diagnostics.
* **In place:** daemon logs go to journald.
* **Gaps:**
  * The flight recorder and `--log-file` are created with umask-derived modes. That is
    `0644`/`0664` on Ubuntu, readable by other local users, in a shared `/tmp`.
  * `-vvv` and `--debug` include full paths, fingerprints and remote addresses.
* **Risk:** M × L → **Low** (Medium where filenames are sensitive).
* **Recommendation:** REC-03.

#### I-08 Client identity revealed to an unverified server

* See S-04: the client certificate is sent before the TOFU decision. The fingerprint links the
  client across servers.
* **Risk:** M × L → **Low**.

#### I-09 Key names in `authorized_keys`

* **Threat:** local users read `user@host` labels and fingerprints.
* **In place:** README recommends `root:srsync 0640`. `atomic_write` preserves an existing mode.
* **Gaps:** a newly created file gets `0644`.
* **Risk:** L × L → **Low**.

#### I-10 Error-message detail

* Path errors (not found, not a directory, symlink in path) are returned only to keys already
  allowed in that module. They reveal nothing beyond what a pull would.
* **Risk:** L × L → **Low**.

### 6.5 D — Denial of service

#### D-01 Unauthenticated handshake flooding

* **Threat:** EE3 with real (validated) addresses opens many handshakes. Each costs the daemon an
  ML-DSA-65 signature, an ML-KEM encapsulation and certificate parsing.
* **In place:** Retry stops spoofed sources (S-06), and quinn's internal incoming-connection limits
  apply.
* **Gaps:**
  * The accept loop spawns a task per incoming connection with no concurrency cap and no per-IP
    rate limit (`run_daemon_loop`).
  * `max_sessions` is checked only after `Hello`, which is post-authentication (D-02).
* **Risk:** M × M → **Medium** when exposed to the Internet; Low on a LAN.
* **Recommendation:** REC-13.

#### D-02 Authenticated connections that bypass session limits

* **Threat:** a holder of an authorised key opens many connections that never send `Hello`, or that
  only send `ListModules`.
* **In place:** `HELLO_DEADLINE` = 120 s, `idle_timeout` (default 60 s), and
  `max_sessions`/`max_sessions_per_key` counted at `Hello`.
* **Gaps:** connections before `Hello` and `ListModules` connections are **not counted** against
  any limit. 120 s is generous.
* **Risk:** M × M → **Medium**.
* **Recommendation:** REC-13.

#### D-03 Resource exhaustion through hostile protocol values

* **In place:**
  * Every length and count is bounded (`srsync-proto/src/limits.rs`): `MAX_FRAME`/`MAX_DATA`
    1 MiB, `MAX_NAME` 1 KiB, `MAX_DEPTH` 1,024, `MAX_ENTRIES_PER_LISTING` 4,096, symlink, xattr,
    chunk, filter and pull-path limits.
  * Queues between threads and streams are bounded (`bridge.rs`: `PUMP_QUEUE`).
  * Streams per session are capped (`max_streams_per_session` + 4).
* **Gaps:** zstd decoders use `Decoder::new` with the library's default window limit (up to
  128 MiB per stream). A hostile peer can make each of up to 32 streams per session, times 64
  sessions, allocate large windows.
* **Risk:** L × M → **Low**.
* **Recommendation:** REC-13 (set `window_log_max`).

#### D-04 Disk exhaustion

* **Threat:** an authorised client fills the module filesystem, or leaves `.srsync-partial` files
  behind.
* **In place:** none in srsync (`--max-size` is a client option).
* **Gaps:** no per-module quota, no daemon-side maximum file size, no partial-file expiry.
* **Risk:** M × M → **Medium**.
* **Recommendation:** REC-06.

#### D-05 Bandwidth monopolisation

* **In place:** the effective rate is the minimum of `limits.max_bw_per_session`, module `max_bw`
  and the client `--bwlimit` (`authorize.rs`).
* **Gaps:** `limits.max_bw_total` is parsed but **never enforced**.
* **Risk:** M × L → **Low**.
* **Recommendation:** REC-08.

#### D-06 Service disruption through reload or restart

* **In place:**
  * A failed reload keeps the old configuration.
  * `RELOADING=1` carries `MONOTONIC_USEC`, as systemd ≥ 253 requires.
  * `SIGTERM` drains for 30 s and then cancels.
  * Insecure `authorized_keys` permissions make startup fail closed.
  * `key authorize` no longer breaks permissions under umask `0002`.
* **Risk:** L × L → **Low**.

#### D-07 Malicious daemon stalling a client

* **In place:** connect and I/O timeouts. Ctrl-C cancels every await point, and a second Ctrl-C
  forces exit 130.
* **Risk:** L × L → **Low**.

### 6.6 E — Elevation of privilege

#### E-01 Setuid and setgid files planted through a push

* **Threat:** an authorised client pushes an executable with mode `04755` (or `02755`). With
  `-a`/`-p` the daemon applies the full mode from the wire: `fchmod(file, job.entry.mode)` at
  install and in `check_and_apply_meta_only` (`srsync-engine/src/receiver.rs`). Only
  `--no-perms` masks to `0o777`.
  * **Default deployment (`User=srsync`):** the file is owned by `srsync` and is setuid. Any local
    user who can execute files in the module (EE5) runs code as `srsync`. From there they can read
    `/etc/srsync/host.key` (AS4), read every module, and write every writable module.
  * **Root deployment** (README §8 documents removing `User=` "to preserve owners", with
    `CAP_FSETID`/`CAP_CHOWN`): combined with E-03 the client creates **setuid-root** binaries.
    That is full root compromise for anyone who can execute them.
* **In place:**
  * `NoNewPrivileges=yes` covers the daemon itself only, not other users executing the files.
  * `ProtectSystem=strict` and `ReadWritePaths` limit where files can be written.
* **Gaps:**
  * No masking of `S_ISUID`/`S_ISGID` on the daemon side.
  * The unit lacks `RestrictSUIDSGID=yes`.
  * No guidance to mount module filesystems `nosuid,nodev`.
* **Risk:** M × H → **High** (Critical when the daemon runs as root).
* **Recommendation:** REC-01, REC-02.

#### E-02 Privileged extended attributes

* **Threat:** the client sends xattrs in privileged namespaces. `PlatformFs::set_xattrs` applies
  every name it receives (`srsync-fs/src/platform.rs`).
  * As `srsync`: the kernel permits only `user.*`, so this is harmless.
  * As root or with capabilities: `security.capability` grants file capabilities (for example
    `cap_setuid+ep`), `trusted.*` writes trusted metadata, and `system.posix_acl_access` widens
    ACLs.
* **Gaps:** no namespace allowlist.
* **Risk:** L × H → **Medium** (High when run as root).
* **Recommendation:** REC-01.

#### E-03 Arbitrary ownership

* **Threat:** with `-o -g` and `--numeric-ids`, a client asks a root daemon to `fchown` files to any
  uid and gid, including `0`.
* **In place:** as `srsync`, `fchown` fails and the error is ignored, so it is harmless.
* **Gaps:** no module-level policy to force or limit owners.
* **Risk:** L × H → **Medium** (High when run as root).
* **Recommendation:** REC-01.

#### E-04 Memory-safety or logic bugs in pre-authentication parsing

* **Threat:** a bug in code reachable before authentication (quinn, rustls, aws-lc-rs,
  x509-parser via `Fingerprint::cert_info`) or after it (postcard frame decoding, zstd, delta
  engine) leads to code execution.
* **In place:**
  * Memory-safe Rust; `unsafe` is confined to `srsync-fs`.
  * Bounded decoding (D-03).
  * The daemon runs unprivileged and sandboxed.
* **Gaps:** no fuzzing of frame decoders, listing validation or certificate handling. No
  dependency vulnerability gate (T-09).
* **Risk:** L × H → **Medium**.
* **Recommendation:** REC-11, REC-18.

#### E-05 Escaping the service sandbox

* **In place:** the unit sets `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`,
  `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`, `ProtectKernelModules`,
  `ProtectControlGroups`, `RestrictAddressFamilies`, `RestrictNamespaces`, `LockPersonality`,
  `MemoryDenyWriteExecute`, `SystemCallArchitectures=native` and per-module `ReadWritePaths`.
* **Gaps:**
  * The unit is missing `RestrictSUIDSGID=yes`, `CapabilityBoundingSet=` (empty),
    `AmbientCapabilities=`, `UMask=0027`, `LimitCORE=0`, `SystemCallFilter=@system-service`,
    `ProtectProc=invisible`, `ProtectClock`, `ProtectHostname`, `ProtectKernelLogs` and
    `RestrictRealtime`.
  * The launchd plist has no sandbox profile.
* **Risk:** L × M → **Low**.
* **Recommendation:** REC-02.

#### E-06 Planted symlinks abused by other privileged software

* **Threat:** a client pushes `module/www/passwd → /etc/shadow`. srsync never follows it, but a web
  server, indexer or root backup job reading the module might (EE6).
* **In place:** srsync's own confinement (T-03).
* **Gaps:** no daemon option to refuse or "munge" symlinks with absolute or escaping targets.
* **Risk:** M × M → **Medium** (deployment-dependent).
* **Recommendation:** REC-10.

#### E-07 Privilege gain on a client that pulls as root

* **Threat:** the mirror of E-01, E-02 and E-03. Root on a client runs
  `srsync -a server:mod/ /srv/restore/`. A malicious or impostor server sets setuid-root modes,
  root ownership, `security.capability` xattrs, and symlinks in the restored tree.
* **In place:** names, paths and specials are validated (T-05).
* **Gaps:** the same lack of masking on the client receiver.
* **Risk:** L × H → **Medium**.
* **Recommendation:** REC-01, REC-10.

---

## 7. Findings and prioritised recommendations

### 7.1 Summary of significant findings

| Rank | Finding | Threats | Risk |
|---|---|---|---|
| 1 | Pushed files keep setuid/setgid bits and privileged xattrs; root deployments allow setuid-root | E-01, E-02, E-03, E-07 | **High** (Critical as root) |
| 2 | No per-session audit trail on the daemon | R-01 | **High** |
| 3 | Destructive pushes: `allow_delete` defaults to `true`, `--max-delete` is client-controlled, no versioning | T-04 | **High** |
| 4 | Unknown config keys silently ignored; README documents non-existent keys; config and `known_hosts` not permission-checked | T-07, D-05 | Medium |
| 5 | Flight recorder uses a predictable `/tmp` name, follows symlinks, umask permissions | T-08, I-07 | Medium |
| 6 | Session limits bypassed before `Hello` and by `ListModules`; no handshake concurrency or per-IP cap | D-01, D-02 | Medium |
| 7 | Unsigned release artefacts; no dependency audit; broken `cargo-auditable` line | T-09, E-04 | Medium |
| 8 | Wildcard `allow = ["*"]` widens access silently | S-07, I-05 | Medium |
| 9 | No disk quota or partial-file expiry | D-04 | Medium |
| 10 | No safe-links / munge-links | T-05, E-06 | Medium |

### 7.2 Recommendations

Each item names the change, where it goes, and the threats it closes. Code items are written so
they can be handed to an implementer directly.

| ID | Priority | Recommendation | Closes |
|---|---|---|---|
| REC-01 | **P0** | **Mode, xattr and owner policy on every receiver.** (a) Mask `S_ISUID\|S_ISGID` (`0o6000`) from `entry.mode` before every `fchmod` in `receiver.rs`, unless explicitly allowed: a new module option `allow_suid = false` (default) on the daemon, `--preserve-suid` on the client. (b) Allowlist xattr names to `user.*` by default, with a module option `xattr_namespaces = ["user"]`. Drop others with a `WarnCode`. (c) Add module options `force_uid` / `force_gid`, or `owner = "keep" \| "daemon"` (default `daemon`), so a root daemon never `fchown`s to client-chosen IDs unless configured to. Add e2e tests for each. | E-01, E-02, E-03, E-07 |
| REC-02 | **P0** | **Harden `contrib/systemd/srsync.service`:** `RestrictSUIDSGID=yes`, `UMask=0027`, `LimitCORE=0`, `CapabilityBoundingSet=`, `AmbientCapabilities=`, `SystemCallFilter=@system-service`, `SystemCallErrorNumber=EPERM`, `ProtectProc=invisible`, `ProcSubset=pid`, `ProtectClock=yes`, `ProtectHostname=yes`, `ProtectKernelLogs=yes`, `RestrictRealtime=yes`. Replace the README "running as root" advice with "do not run as root; use `force_uid`/`force_gid` (REC-01)". Recommend `nosuid,nodev` mounts for module filesystems. | E-01, E-05, I-06 |
| REC-03 | P1 | **Safe diagnostic files.** Create the flight-recorder dump with `O_CREAT\|O_EXCL\|O_NOFOLLOW\|O_CLOEXEC`, mode `0600`, and a random name (the `tempfile` crate or `rustix` with a random suffix). Prefer `$XDG_STATE_HOME/srsync/` (macOS: `~/Library/Logs/srsync/`) over `$TMPDIR`. Open `--log-file` with `O_NOFOLLOW` and mode `0600` when creating. | T-08, I-07 |
| REC-04 | P1 | **Audit log.** Emit `tracing::info!(target: "srsync::audit", …)` at session start (session id, key name, fingerprint, remote address, module, direction, requested paths, `delete`/`dry_run` flags) and at session end (outcome or abort code, files created/updated/deleted, bytes, duration). Log handshake rejections (alert 49) with remote address and presented fingerprint, rate-limited. Document journald forwarding (`systemd-journal-remote` or rsyslog). | R-01, R-03 |
| REC-05 | P1 | **Safer delete defaults.** Change the `allow_delete` default to `false`, matching the fail-safe `read_only = true`. Add a daemon-side module option `max_delete` that caps the client's value (`min(client, module)`) and aborts with exit 25 when exceeded. | T-04 |
| REC-06 | P2 | **Write-protection features.** Module option `append_only = true` (refuse overwrite and delete). Module option `backup_dir` (move replaced and deleted files aside, like rsync `--backup-dir`). Daemon-side `max_file_size` and `max_partial_age` (expire `.srsync-partial`). Document filesystem quotas and snapshots (ZFS, btrfs, LVM) for backup modules. | T-04, D-04 |
| REC-07 | P1 | **Strict configuration parsing.** Add `#[serde(deny_unknown_fields)]` to `DaemonConfigFile`, `ServerSection`, `LimitsSection`, `ModuleSection` and the client `ClientConfigFile`, or at least turn unknown keys into `--check` errors. Fix README §8 so it shows only real keys (`[limits] max_sessions`, not `max_connections`, and no `require_address_validation`). | T-07, S-06 |
| REC-08 | P1 | **Permission and owner checks** for `srsyncd.toml`: refuse if group/other-writable or owned by a non-root user other than the service user. Add an owner check (root or service user) to `authorized_keys`. Warn on group/other-writable `known_hosts` on the client. Implement `limits.max_bw_total` with a shared token bucket, or reject the key until it is implemented. | T-07, D-05 |
| REC-09 | P2 | **Wildcard visibility.** Make `srsync serve --check` print, for each module with `allow = ["*"]`, the resolved list of keys that currently have access. Log a warning at startup and reload. Document per-tenant modules as the way to keep keys apart. | S-07, I-05 |
| REC-10 | P2 | **Symlink policy.** Client option `--safe-links` (skip symlinks whose target is absolute or escapes the transfer root). Daemon module option `symlinks = "keep" \| "safe" \| "refuse"` (default `safe` for writable modules). | T-05, E-06, E-07 |
| REC-11 | P1 | **Supply chain.** Sign release tarballs and checksums (minisign, cosign or GPG) and publish the public key in the README. Use signed git tags. Add `cargo deny check` (advisories, licences, sources) and `cargo audit` to the release gate. Enable `cargo auditable build` and fix line 17 of `scripts/release_srsync.sh`. Automate macOS `codesign` and notarisation. | T-09, E-04 |
| REC-12 | P2 | **Key protection.** Optional passphrase-encrypted PKCS#8 (`-----BEGIN ENCRYPTED PRIVATE KEY-----`) or an OS keychain backend. `mlock` the key buffer where available. Zeroize DER copies held by `Identity`. Open the key file first and `fstat` the descriptor, instead of `metadata` then `read`. | S-02, I-06 |
| REC-13 | P2 | **DoS limits.** Guard the accept loop with a `Semaphore` capping concurrent handshakes, plus a per-source-IP token bucket. Count a connection against `max_sessions_per_key` as soon as the peer is authenticated, not at `Hello`. Reduce the effective hello deadline to about 15 s. Set `zstd` `window_log_max(24)` on every decoder (`receiver.rs`, `client.rs`, daemon list and transfer decoders). | D-01, D-02, D-03 |
| REC-14 | P3 | **Post-quantum by default.** Change the `min_identity` default to `"ml-dsa-65"` for new configurations. Add a client option `require_pq_host = true` that refuses Ed25519 server keys. | S-05 |
| REC-15 | P3 | **Revocation and rotation.** Optional `expires=YYYY-MM-DD` field in `authorized_keys` lines. A `srsync key revoke NAME` helper that removes the line and signals the daemon. A documented rotation runbook. | S-02 |
| REC-16 | P3 | **First-contact hygiene.** Show the fingerprint in a form that is easy to compare (for example word groups) and the `srsync key scan` command to run on the server. Document distributing `known_hosts` lines through configuration management. | S-04 |
| REC-17 | P3 | **Kernel-enforced confinement on Linux.** Use `openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS\|RESOLVE_NO_MAGICLINKS)` when available in `SafeRoot`, falling back to the current walk. | T-03 |
| REC-18 | P2 | **Fuzzing.** `cargo-fuzz` targets for `read_frame` / postcard decoding of `Control`, `ListFrame` and `TransferFrame`; for `validate_listing`; for `split_relative`; and for `Fingerprint::cert_info`. Run them in CI for a fixed time per commit. | E-04, D-03 |

---

## 8. Operator hardening checklist

These steps can be taken today, without code changes.

**Server**

- [ ] Run the daemon as the dedicated `srsync` account (never root).
- [ ] Add `RestrictSUIDSGID=yes`, `UMask=0027` and `LimitCORE=0` to the unit (`systemctl edit srsync`).
- [ ] Mount module filesystems with `nosuid,nodev` (and `noexec` where possible), or keep modules
      unreadable by untrusted local users (`chmod 0750`, group `srsync`).
- [ ] `chown root:srsync /etc/srsync/authorized_keys /etc/srsync/srsyncd.toml && chmod 0640` both;
      `chown srsync:srsync /etc/srsync/host.key && chmod 0600`.
- [ ] Set `min_identity = "ml-dsa-65"` unless Ed25519 clients are required.
- [ ] Set `allow_delete = false` explicitly on every module that does not need it, and double-check
      the spelling (unknown keys are ignored, T-07).
- [ ] Prefer one module per client or tenant. Avoid `allow = ["*"]` on writable modules.
- [ ] List only writable module paths in `ReadWritePaths=`. Read-only modules stay read-only at
      the OS level too.
- [ ] Use `[limits] max_sessions`, `max_sessions_per_key` and `max_bw_per_session`. Note that
      `max_connections`, `require_address_validation` and `max_bw_total` currently have **no effect**.
- [ ] Firewall UDP 8730 to known client networks where possible.
- [ ] Put backup modules on a filesystem with quotas and scheduled snapshots.
- [ ] Forward journald to a central log host.
- [ ] After editing configuration, run `sudo -u srsync srsync serve --config /etc/srsync/srsyncd.toml --check`
      before `systemctl reload srsync`.

**Client**

- [ ] Verify a server fingerprint out of band (`srsync key scan` on the server console), then
      `srsync key trust`. Never accept a TOFU prompt on an untrusted network.
- [ ] Use one identity per machine. Keep `~/.config/srsync` at `0700`.
- [ ] Use `--host-fingerprint` or a pre-populated `known_hosts` in scripts and CI.
- [ ] Do not pull with `-a` as root from a server you do not fully trust. Pull as an unprivileged
      user (ownership changes then fail harmlessly) and add `--no-perms` (modes are masked to `0777`)
      until REC-01 is implemented.
- [ ] On shared machines, set `TMPDIR` to a private directory (`mkdir -m 700 ~/.cache/tmp`) so the
      flight recorder cannot be raced (T-08).

---

## 9. Security test plan

Tests that should exist (✓ = already present in the suite).

| Threat | Test |
|---|---|
| S-01 | ✓ Unauthorised client is rejected with alert 49 / `0x131` (`net_tests.rs`); unauthorised `ls` exits 5 (`e2e_tests.rs`). Add: authorised fingerprint presented with a different algorithm is rejected. |
| S-03 | ✓ Pinned host with a different key fails with `HostKeyMismatch` (`net_tests.rs`) and exit 5 "HOST KEY MISMATCH" (`e2e_tests.rs`). |
| S-04 | ✓ Unknown host in non-interactive mode exits 5 with a `srsync key trust` hint (`e2e_tests.rs`). Add: PTY test that the prompt is not overwritten by progress and that Ctrl-C exits 130 (so far verified only by hand). |
| T-03 | ✓ Symlink confinement, module root protection, `..` rejected. Add: race test that swaps a directory for a symlink between listing and write. |
| T-04 | ✓ `read_only` and `allow_delete = false` enforced with exit 5 (`e2e_tests.rs`). Add (after REC-05): daemon `max_delete` caps the client value. |
| T-07 | ✓ `authorized_keys` mode preserved and tightened (`net_tests.rs`). Add (after REC-07): unknown key in `srsyncd.toml` makes `--check` fail. |
| T-08 | Add (after REC-03): a pre-existing symlink at the dump path is not followed; the dump has mode `0600`. |
| R-01 | Add (after REC-04): a push produces start and end audit events with key name, module and counts. |
| D-02 | Add (after REC-13): more than `max_sessions_per_key` pre-`Hello` connections are refused. |
| D-03 | Add: oversized frame, too-deep path and too many entries each yield `Protocol` errors, not allocation. |
| E-01 | Add (after REC-01): pushing a `04755` file results in `0755` on the daemon unless `allow_suid = true`. |
| E-02 | Add (after REC-01): a `trusted.*` or `security.*` xattr is dropped with a warning. |
| E-04 | Add (REC-18): fuzz targets run in CI. |

---

## 10. Accepted risks and out of scope

| Item | Rationale |
|---|---|
| Compromised endpoint (malware running as the operator or the service account) | It can read keys and data directly; no transport design prevents this (`ARCHITECTURE.md` §5.1). |
| Traffic analysis (I-02) | Padding would cost bandwidth for a file-transfer tool; accepted. |
| Server fingerprint discoverable by anyone (I-03) | Inherent to authenticated TLS servers. |
| DoS by an authorised key within configured limits | Accepted by design; limits are the control. |
| Content-level malware in synced files | srsync transports bytes; scanning is a deployment concern. |
| macOS-specific behaviour (`MacFs`, launchd) | Written but not executed in this review. The threats apply equally; verification is pending a macOS run. |

---

## 11. Maintaining this model

Revisit this document whenever any of the following changes:

* the wire protocol (`srsync-proto`), especially new frame types or capabilities;
* authentication or trust code (`srsync-net/src/{tls,verify,trust,identity}.rs`);
* `SafeRoot` or receiver write paths (`srsync-fs`, `srsync-engine/src/receiver.rs`);
* daemon configuration keys or defaults (`srsync-cli/src/daemon/config.rs`);
* deployment units in `contrib/` or the release scripts in `scripts/`;
* a REC item is implemented (update the threat's **In place**, **Gaps** and **Risk**, and tick the
  test in §9).

| Date | Change |
|---|---|
| 2026-12-14 | Initial STRIDE model for srsync 1.0.0. |
