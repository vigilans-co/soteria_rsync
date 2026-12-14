# srsync — STRIDE Threat Model

| | |
|---|---|
| **System** | `srsync` (single binary: client, daemon `srsync serve`, key manager) |
| **Version analyzed** | 1.0.0, commit `73d6314` plus the working-tree changes to `srsync-net/src/trust.rs` and `srsync-cli/src/daemon/*` (wildcard `allow`, `authorized_keys` permission preservation, systemd reload fixes) |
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
7. [Findings and prioritized recommendations](#7-findings-and-prioritized-recommendations)
8. [Operator hardening checklist](#8-operator-hardening-checklist)
9. [Security test plan](#9-security-test-plan)
10. [Accepted risks and out of scope](#10-accepted-risks-and-out-of-scope)
11. [Maintaining this model](#11-maintaining-this-model)

---

## 1. Scope and assumptions

### 1.1 In scope

* The `srsync` client in all three roles: local copy, push (client is the sender) and pull (client
  is the receiver).
* The `srsync serve` daemon: QUIC listener, authentication, module authorization, session engine,
  reload and shutdown.
* Key management commands: `keygen`, `key show|scan|trust|forget|authorize`.
* On-disk state: identities, `known_hosts`, `authorized_keys`, `srsyncd.toml`, logs, temp and
  partial files.
* Deployment artifacts: `contrib/systemd/srsync.service`, `contrib/launchd/com.vigilans.srsync.plist`,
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
| DS9 | Logs | Data store | journald (daemon), `--log-file`, flight recorder under `$XDG_STATE_HOME/srsync` or the platform log directory. |
| DS10 | Temp / partial files | Data store | `.<name>.srsync-tmp`, `.srsync-partial` siblings in destination directories. |

### 2.2 Data flows

| ID | From → To | Content | Protection |
|---|---|---|---|
| DF1 | P1 ⇄ P2 (UDP 8730) | QUIC: control, list, transfer and event streams | TLS 1.3, `X25519MLKEM768`, mutual pinned authentication |
| DF2 | P2 ⇄ DS8 | File reads/writes on behalf of an authorized key | `SafeRoot` fd-relative, no-follow resolution |
| DF3 | P1 ⇄ DS4 | Local reads/writes | fd-relative, `O_NOFOLLOW`, temp files `O_EXCL` `0600` |
| DF4 | EE2 → DS5/DS6/DS7 | Configuration and trust changes | Filesystem permissions; `authorized_keys` mode check |
| DF5 | P4 ⇄ P2 | `READY`/`RELOADING`/`STOPPING`, `SIGHUP`, `SIGTERM` | Unix signals; `NOTIFY_SOCKET` |
| DF6 | P1 → DS1/DS2 | Key generation, TOFU acceptance | `0600` key creation; atomic rewrite |
| DF7 | P1/P2 → DS9 | Diagnostics | Filesystem permissions (see I-07) |
| DF8 | EE7 → P1/P2 | Binary, dependencies | `Cargo.lock`, signed tarball/checksum, dependency gate |

### 2.3 Trust boundaries

| ID | Boundary | What crosses it |
|---|---|---|
| TB1 | Network ↔ host | Every UDP datagram on port 8730 (DF1). Anything before the handshake completes is **unauthenticated**. |
| TB2 | Authenticated peer ↔ local engine | Every frame after the handshake. An authorized key is **authenticated, not trusted**: every value is hostile until validated. This applies to both sides: a daemon is a hostile peer for a pulling client. |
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
    DS9c[(DS9 logs / flight recorder in user state directory)]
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
| AS10 | Release artifacts | Integrity, authenticity | DF8 |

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

`●` = analyzed threats exist; `–` = not applicable to this element type or no credible threat.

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

* **Threat:** EE3 connects to P2 claiming to be an authorized client (TB1 → TB2).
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
  * Optional `expires=YYYY-MM-DD` dates reject expired keys during authentication; `srsync key
    revoke NAME` atomically removes a key while preserving ownership and safe permissions.
* **Gaps:**
  * No passphrase, OS keychain, agent or hardware-token support. A file copy is a full compromise.
  * The DER copy (`Identity::key`) and rustls' internal copies are not zeroized.
  * Expiration is checked at authentication time; currently running sessions are not terminated
    automatically when a key's expiry date passes.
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
  * The fingerprint is grouped for comparison, and the prompt gives an out-of-band `srsync key scan`
    command.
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
* **Gaps:** existing config files can explicitly retain `min_identity = "any"`; the daemon does
  not silently rewrite operator policy.
* **Risk:** L × H → **Medium** for deployments that intentionally allow Ed25519.
* **Recommendation:** REC-14 implemented; clients also support `--require-pq-host` and the
  `defaults.require_pq_host` setting.

#### S-06 Spoofed source addresses and reflection

* **Threat:** EE3 sends Initial packets with forged source IPs to use the daemon as an amplifier,
  or to make it spend handshake CPU for victims.
* **In place:** every unvalidated address receives a stateless QUIC Retry before any TLS work
  (`run_daemon_loop`: `if !inc.remote_address_validated() { inc.retry() }`). QUIC's 3×
  anti-amplification limit applies. The daemon also applies a
  bounded per-IP token bucket plus a handshake semaphore after address validation.
* **Gaps:** rate limits are process-local and have not yet been load-tested against distributed
  source networks.
* **Risk:** L × L → **Low**.

#### S-07 Key-name and ACL confusion

* **Threat:** a key gains module access its owner did not intend because module ACLs refer to
  names, not fingerprints.
* **In place:** names match `[A-Za-z0-9._@+-]{1,64}`. Duplicate names and fingerprints in
  `authorized_keys` are rejected. `srsync serve --check` warns about `allow` entries not present
  in `authorized_keys`; wildcard modules list all resolved key names in startup and check warnings.
* **Gaps:** `allow = ["*"]` still grants every key in `authorized_keys`, including future keys;
  an operator can overlook the warning and intentionally or accidentally retain broad access.
* **Risk:** M × L → **Low** with visible warnings; the broad ACL remains a conscious risk.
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

* **Threat:** an authorized but malicious client reads or writes outside the module root (TB3).
* **In place:**
  * Wire paths are split strictly by `split_relative`: `""`, `.`, `..`, NUL and empty components
    are errors, and depth is at most 1,024 (`srsync-proto/src/limits.rs`).
  * Every list entry name passes `validate_name` on the receiver (`receiver.rs › validate_listing`).
  * `SafeRoot` uses Linux `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` when
    available, falling back only for unavailable/blocked syscall errors; it then resolves each
    component fd-relative with `O_NOFOLLOW` on Linux and macOS (`srsync-fs/src/safe_root.rs`).
  * The module root cannot be deleted, replaced, re-moded or re-owned (`protect_root`).
  * Hard links are created only between entries of the same transfer, and therefore inside the
    destination.
  * Covered by e2e tests: symlink confinement, root protection, read-only and no-delete modules.
* **Gaps:** macOS uses the fd-relative component walk; Linux falls back to it when `openat2` is
  unavailable, blocked, or rejects the syscall ABI.
* **Risk:** L × H → **Medium** (impact-driven).
* **Recommendation:** REC-17 implemented; Linux's kernel-assisted path has a tested fallback.

#### T-04 Destructive or malicious writes by an authorized client

* **Threat:** a malicious or compromised client (stolen key, ransomware on the laptop) overwrites
  or deletes module contents through a legitimate push.
* **In place:**
  * `read_only` defaults to `true` (fail-safe).
  * `allow_delete` is enforced on push (`authorize.rs › check_policy`).
  * Deletion runs only after a fully successful scan and transfer, never outside the destination,
    and never on the module root.
  * Files are installed atomically by temp file and rename, with a BLAKE3 check.
* **Gaps:**
  * A writable module still permits overwrites unless `append_only = true`; it is not a versioned
    backup system.
  * There is no `backup_dir` or built-in versioning; administrators still need filesystem
    snapshots, quotas or an external backup policy.
* **Risk:** M × H → **High** for backup-style modules.
* **Recommendation:** REC-05 implemented; REC-06 partially implemented (`append_only`,
  `max_delete`, `max_file_size`, and `max_partial_age` exist; `backup_dir` is deferred).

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
  * `--safe-links` only rejects absolute or escaping links; it does not munge links or protect
    other local software from links that are safe relative to the transfer root.
  * An operator may explicitly allow privileged mode bits or broader xattr namespaces in a
    module/client policy.
* **Risk:** L × M → **Low** with pinned hosts; Medium after a first-contact MITM.
* **Recommendation:** REC-01 and REC-10 implemented with receiver defaults and opt-in exceptions.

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
  * `server.check_key_permissions = false` remains an explicit escape hatch that disables the
    `authorized_keys` mode and owner checks.
  * The config check follows a symlink to its target; administrators should keep the config path
    and all parent directories administrator-controlled.
* **Risk:** M × M → **Medium**.
* **Recommendation:** REC-07 implemented; REC-08 implemented except the intentionally deferred
  shared `max_bw_total` bucket (the unsupported key is rejected).

#### T-08 Symlink clobbering through diagnostic files

* **Threat:** on a shared client host, EE4 races diagnostic-file creation or supplies a symlink as
  the explicit `--log-file` target.
* **In place:** flight-recorder logs use a random name, `O_EXCL|O_NOFOLLOW`, mode `0600`, and a
  user-owned state/log directory. Explicit log files use `O_NOFOLLOW`, nonblocking regular-file
  checks, and mode `0600`.
* **Gaps:** parent directories above the final state directory are trusted from the user's
  configuration/environment.
* **Risk:** M × M → **Medium** on multi-user machines; Low on single-user machines.
* **Recommendation:** REC-03 implemented.

#### T-09 Tampered binaries and dependencies

* **Threat:** an attacker substitutes the release tarball, compromises a dependency, or tampers
  with the install path.
* **In place:** the release script runs `cargo deny`, `cargo audit`, clippy, tests, coverage and
  `cargo auditable`; it signs archives/checksums with minisign or GPG, and supports optional
  macOS code signing/notarization and opt-in signed local tags.
* **Gaps:** the project does not publish or independently distribute the signing public key, and
  signed tags are opt-in. The release script is not executed in CI by this change.
* **Risk:** L × H → **Medium**.
* **Recommendation:** REC-11 partially implemented; publication and CI enforcement remain open.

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
* **In place:** session start/end, key name, session ID, module, direction, module-list requests,
  authorization rejections and rate-limited handshake failures are logged under
  `srsync::audit`.
* **Gaps:** session records do not yet include remote address, requested paths, final transfer
  outcome, or aggregate files/bytes; rejected handshake logs are deliberately rate-limited and
  generic.
* **Risk:** M × M → **Medium**; without paths and outcomes the record is not a full forensic trail.
* **Recommendation:** REC-04 partially implemented.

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
  (`srsync key scan` works without authorization). This is inherent to TLS server authentication.
* **Risk:** H × L → **Medium** for fingerprinting; Low otherwise (accepted).

#### I-04 Reading outside a module

* Same controls as T-03 (pull paths are resolved through `SafeRoot::locate`, and symlinks are
  never followed).
* **Risk:** L × H → **Medium** (impact-driven).

#### I-05 Cross-tenant disclosure inside a shared module

* **Threat:** key B pulls files that key A pushed into the same module.
* **In place:** access control is per module, by design.
* **Gaps:** wildcard and multi-key modules give every listed key full read access to everything in
  them. There is no per-key subtree.
* **Risk:** M × M → **Medium** (configuration-dependent).
* **Recommendation:** REC-09.

#### I-06 Private keys in memory, swap and core dumps

* **In place:** the PEM text is zeroized on drop. `Debug` for `Identity` prints only the
  fingerprint.
* **Gaps:**
  * DER key copies remain in memory and are not `mlock`ed.
  * Encrypted PKCS#8 and OS keychain storage are not implemented.
  * The host key is readable by the service account, so compromise of that account exposes it.
* **Risk:** L × H → **Medium**.
* **Recommendation:** REC-02, REC-12.

#### I-07 Logs leak paths, names and addresses

* **Threat:** EE4 reads another user's srsync diagnostics.
* **In place:** daemon logs go to journald; flight-recorder and explicit log files use mode `0600`,
  random/exclusive or no-follow creation, and a user-owned log directory.
* **Gaps:** `-vvv` and `--debug` can include full paths, fingerprints and remote addresses; users
  must still protect diagnostic output and any copies they share.
* **Risk:** M × L → **Low** (Medium where filenames are sensitive).
* **Recommendation:** REC-03.

#### I-08 Client identity revealed to an unverified server

* See S-04: the client certificate is sent before the TOFU decision. The fingerprint links the
  client across servers.
* **Risk:** M × L → **Low**.

#### I-09 Key names in `authorized_keys`

* **Threat:** local users read `user@host` labels and fingerprints.
* **In place:** README recommends `root:srsync 0640`; `atomic_write` preserves owner and safe mode,
  and new files are not group/other-writable.
* **Gaps:** names and public fingerprints remain readable to local users when the file mode allows.
* **Risk:** L × L → **Low**.

#### I-10 Error-message detail

* Path errors (not found, not a directory, symlink in path) are returned only to keys already
  allowed in that module. They reveal nothing beyond what a pull would.
* **Risk:** L × L → **Low**.

### 6.5 D — Denial of service

#### D-01 Unauthenticated handshake flooding

* **Threat:** EE3 with real (validated) addresses opens many handshakes. Each costs the daemon an
  ML-DSA-65 signature, an ML-KEM encapsulation and certificate parsing.
* **In place:** QUIC Retry, a semaphore before `inc.await`, and a token bucket per validated source
  IP limit handshake work; rejected attempts are rate-limited in audit logs.
* **Gaps:** distributed source IPs can still consume the configured aggregate handshake capacity;
  production values need deployment-specific load testing.
* **Risk:** M × M → **Medium** when exposed to the Internet; reduced on a LAN.
* **Recommendation:** REC-13 implemented; load testing remains open.

#### D-02 Authenticated connections that bypass session limits

* **Threat:** a holder of an authorized key opens many connections that never send `Hello`, or that
  only send `ListModules`.
* **In place:** 15-second hello deadline; authenticated connections count against global and
  per-key session limits immediately, including `ListModules`.
* **Gaps:** the semaphore and counts are process-local; there is no shared quota across multiple
  daemon processes.
* **Risk:** L × M → **Low** for a single daemon process.
* **Recommendation:** REC-13 implemented.

#### D-03 Resource exhaustion through hostile protocol values

* **In place:**
  * Every length and count is bounded (`srsync-proto/src/limits.rs`): `MAX_FRAME`/`MAX_DATA`
    1 MiB, `MAX_NAME` 1 KiB, `MAX_DEPTH` 1,024, `MAX_ENTRIES_PER_LISTING` 4,096, symlink, xattr,
    chunk, filter and pull-path limits.
  * Queues between threads and streams are bounded (`bridge.rs`: `PUMP_QUEUE`).
  * Streams per session are capped (`max_streams_per_session` + 4).
* **In place:** every network zstd decoder sets `window_log_max(24)`; stream, frame, listing and
  queue counts are bounded.
* **Gaps:** property tests are not a substitute for sustained fuzzing or adversarial load tests.
* **Risk:** L × L → **Low**.
* **Recommendation:** REC-13 implemented; REC-18 remains partial.

#### D-04 Disk exhaustion

* **Threat:** an authorized client fills the module filesystem, or leaves `.srsync-partial` files
  behind.
* **In place:** modules can cap incoming file size and expire partial files older than
  `max_partial_age`.
* **Gaps:** no project-enforced filesystem quota; a module can still fill its underlying volume
  with many permitted files. `backup_dir` is not implemented.
* **Risk:** M × M → **Medium**.
* **Recommendation:** REC-06.

#### D-05 Bandwidth monopolization

* **In place:** the effective rate is the minimum of `limits.max_bw_per_session`, module `max_bw`
  and the client `--bwlimit` (`authorize.rs`).
* **Gaps:** cross-session `limits.max_bw_total` is explicitly rejected; there is no shared bucket.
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

* **Threat:** an authorized client sends mode `04755` or `02755` on a pushed executable.
* **In place:** receiver policy strips `0o6000` by default; `allow_suid` is an explicit module
  exception. The shipped systemd unit has `RestrictSUIDSGID=yes`, an empty capability set, and the
  README recommends `nosuid,nodev` mounts and a dedicated account.
* **Gaps:** administrators can deliberately enable `allow_suid`; launchd has no equivalent
  sandbox profile.
* **Risk:** L × M → **Low by default**; **Medium** when explicitly enabled.
* **Recommendation:** REC-01 and REC-02 implemented.

#### E-02 Privileged extended attributes

* **Threat:** the client sends xattrs in privileged namespaces. `PlatformFs::set_xattrs` applies
  every name it receives (`srsync-fs/src/platform.rs`).
  * As `srsync`: the kernel permits only `user.*`, so this is harmless.
  * As root or with capabilities: `security.capability` grants file capabilities (for example
    `cap_setuid+ep`), `trusted.*` writes trusted metadata, and `system.posix_acl_access` widens
    ACLs.
* **In place:** receiver xattrs are allowlisted to `user.*` by default and filtered per daemon
  module or client policy before application.
* **Gaps:** an administrator can opt in to additional namespaces; macOS represents its xattrs as
  a single user namespace.
* **Risk:** L × M → **Low by default**.
* **Recommendation:** REC-01 implemented.

#### E-03 Arbitrary ownership

* **Threat:** with `-o -g` and `--numeric-ids`, a client asks a privileged daemon to apply
  arbitrary UID/GID values.
* **In place:** module policy defaults to forcing the daemon UID/GID; `force_uid`/`force_gid` can
  set explicit values. `owner = "keep"` is an explicit opt-in limited by OS permissions. The
  systemd unit drops capabilities and the README advises against root execution.
* **Gaps:** a custom deployment can run with broad privileges and configure `owner = "keep"`.
* **Risk:** L × M → **Low for the supplied service unit**; higher for custom root deployments.
* **Recommendation:** REC-01 and REC-02 implemented.

#### E-04 Memory-safety or logic bugs in pre-authentication parsing

* **Threat:** a bug in code reachable before authentication (quinn, rustls, aws-lc-rs,
  x509-parser via `Fingerprint::cert_info`) or after it (postcard frame decoding, zstd, delta
  engine) leads to code execution.
* **In place:**
  * Memory-safe Rust; `unsafe` is confined to `srsync-fs`.
  * Bounded decoding (D-03).
  * The daemon runs unprivileged and sandboxed.
* **Gaps:** bounded property tests exist for frame decoding and path splitting, but there are no
  cargo-fuzz targets for listing validation or certificate handling, and fuzz CI is deferred.
  The release script runs dependency audit and policy checks, but it is not yet a CI gate.
* **Risk:** L × H → **Medium**.
* **Recommendation:** REC-11, REC-18.

#### E-05 Escaping the service sandbox

* **In place:** the unit sets `NoNewPrivileges`, `RestrictSUIDSGID`, `UMask=0077`, `LimitCORE=0`,
  an empty capability set, syscall filtering, `ProtectSystem=strict`, `ProtectHome`, private tmp
  and devices, kernel/process restrictions, and per-module `ReadWritePaths`.
* **Gaps:** the launchd plist has no sandbox profile; operators must review platform-specific
  service permissions.
* **Risk:** L × M → **Low**.
* **Recommendation:** REC-02.

#### E-06 Planted symlinks abused by other privileged software

* **Threat:** a client pushes `module/www/passwd → /etc/shadow`. srsync never follows it, but a web
  server, indexer or root backup job reading the module might (EE6).
* **In place:** srsync's own confinement (T-03); daemon modules can keep links, accept only
  non-escaping relative links, or refuse
  all links; writable modules default to the safe policy.
* **Gaps:** there is no link-munging mode that rewrites accepted targets.
* **Risk:** M × M → **Medium** (deployment-dependent).
* **Recommendation:** REC-10 implemented except optional link munging.

#### E-07 Privilege gain on a client that pulls as root

* **Threat:** the mirror of E-01, E-02 and E-03. Root on a client runs
  `srsync -a server:mod/ /srv/restore/`. A malicious or impostor server sets setuid-root modes,
  root ownership, `security.capability` xattrs, and symlinks in the restored tree.
* **In place:** client receiver applies the same set-ID mask, xattr namespace policy, owner mapping,
  and optional `--safe-links` policy as the server receiver.
* **Gaps:** an operator can explicitly enable set-ID preservation or broad xattr namespaces.
* **Risk:** L × M → **Low by default**.
* **Recommendation:** REC-01, REC-10 implemented.

---

## 7. Findings and prioritized recommendations

### 7.1 Summary of significant findings

| Rank | Finding | Threats | Current status | Residual risk |
|---|---|---|---|---|
| 1 | Privileged metadata from peers | E-01, E-02, E-03, E-07 | Set-ID stripped and xattrs allowlisted by default; owner IDs are force-mapped by module policy | Low by default; higher only when explicitly enabled |
| 2 | Incomplete session audit trail | R-01 | Authentication, module requests and session start/end are logged | Medium; no path/outcome aggregates or remote address |
| 3 | Destructive pushes and no versioning | T-04 | `allow_delete=false`, server `max_delete`, and append-only mode are implemented | High for writable modules without snapshots/versioning |
| 4 | Configuration and trust-store mistakes | T-07, D-05 | Strict keys and config ownership/mode checks; known-host write warning | Low; explicit permission-check escape hatch remains |
| 5 | Diagnostic-file symlink/race | T-08, I-07 | Random exclusive no-follow files and mode `0600` | Low; parent directories are environment-controlled |
| 6 | Handshake/session exhaustion | D-01, D-02 | Handshake semaphore, bounded per-IP buckets, 15-second hello deadline and early per-key count | Medium; still needs traffic/load testing |
| 7 | Release and dependency supply chain | T-09, E-04 | Release gate and artifact signing implemented in script | Medium; no CI execution or published signing key |
| 8 | Wildcard module access | S-07, I-05 | Startup/check warns with resolved key names | Low; wildcard still intentionally grants future keys |
| 9 | Disk exhaustion and stale partials | D-04 | `max_file_size` and `max_partial_age` implemented | Medium; quotas and `backup_dir` remain deferred |
| 10 | Unsafe received links | T-05, E-06 | Client safe-link option and daemon `safe`/`refuse` policies | Low by default for writable modules |

### 7.2 Recommendations

Each recommendation records implementation status against the source and tests at the end of its
row. Deferred work is not implied to be complete by the presence of a configuration field or a
documentation entry.

| ID | Priority | Recommendation | Closes | Status |
|---|---|---|---|---|
| REC-01 | **P0** | Mask setuid/setgid, filter xattr namespaces, and apply module owner/UID/GID policy on every receiver. Client `--preserve-suid` is explicit opt-in; default receiver policy strips bits and permits only `user.*`. | E-01, E-02, E-03, E-07 | **Implemented**; helper/unit tests and live push test cover masks and xattr filtering |
| REC-02 | **P0** | Harden systemd with `RestrictSUIDSGID`, `UMask=0077`, core/capability/process/kernel/syscall restrictions; advise a dedicated unprivileged account and `nosuid,nodev` module mounts. | E-01, E-05, I-06 | **Implemented** in unit and README; launchd sandboxing remains platform-limited |
| REC-03 | P1 | Create random exclusive no-follow flight-recorder files under platform state/log directories with mode `0600`; open explicit log files without following symlinks. | T-08, I-07 | **Implemented**; mode and symlink tests added |
| REC-04 | P1 | Add daemon audit events for auth/session/module activity and rate-limit handshake failures; complete records with peer address, paths, outcome and transfer aggregates. | R-01, R-03 | **Partial**; basic events exist, detailed transfer context and remote address remain open |
| REC-05 | P1 | Default `allow_delete` to false and clamp client deletion limits against module `max_delete`. | T-04 | **Implemented**; config and live QUIC cap test added |
| REC-06 | P2 | Implement append-only, max file size and partial age; add `backup_dir` only with safe atomic/versioning semantics; document filesystem quotas/snapshots. | T-04, D-04 | **Partial**; `backup_dir` and project-specific quota enforcement deferred |
| REC-07 | P1 | Reject unknown daemon/client configuration fields and show only supported keys in README. | T-07, S-06 | **Implemented**; strict parsing and unknown-field tests added |
| REC-08 | P1 | Check daemon config and authorized-key ownership/modes, warn on writable known_hosts; reject unsupported shared `max_bw_total`. | T-07, D-05 | **Partial**; checks and rejection are implemented, shared bandwidth bucket deferred |
| REC-09 | P2 | Warn and print resolved authorized key names for wildcard module access at startup and `serve --check`. | S-07, I-05 | **Partial**; startup and check warnings exist; reload warning output remains open |
| REC-10 | P2 | Add client safe-link and daemon `keep`/`safe`/`refuse` policies. | T-05, E-06, E-07 | **Implemented**; helper and local sync tests added |
| REC-11 | P1 | Gate release on dependency audit/policy, auditable builds, signed archives/checksums, optional signed tags and macOS signing/notarization. Publish the signing public key and run the gate in CI. | T-09, E-04 | **Partial**; script implements gates/signing; public-key publication and CI execution deferred |
| REC-12 | P2 | Add encrypted PKCS#8/keychain storage, `mlock`, and DER zeroization; ensure key file permissions are checked from opened-descriptor metadata. | S-02, I-06 | **Partial**; descriptor fstat implemented; encrypted storage, keychain, mlock and DER zeroization deferred |
| REC-13 | P2 | Bound handshakes/per-IP traffic, count authenticated sessions before Hello, set 15-second hello deadline, and cap every zstd decoder window. | D-01, D-02, D-03 | **Implemented**; Linux tests pass; load testing remains open |
| REC-14 | P3 | Default daemon identity policy to ML-DSA-65 and let clients require PQ server identities via CLI or config. | S-05 | **Implemented**; host trust tests added |
| REC-15 | P3 | Parse UTC key expiration, provide `key revoke`, and document rotation/reload. | S-02 | **Partial**; expiration and revoke are implemented; revoke requires an explicit daemon reload |
| REC-16 | P3 | Group first-contact fingerprints, show an out-of-band `key scan` hint, and document managed known_hosts distribution. | S-04 | **Implemented**; grouped fingerprints parse as well as display |
| REC-17 | P3 | Use Linux `openat2` beneath/no-symlink resolution with the existing component walk as fallback. | T-03 | **Implemented**; symlink confinement tests cover the fallback-compatible behavior |
| REC-18 | P2 | Add bounded property tests now; create cargo-fuzz targets and run fixed-time CI fuzzing for protocol, listing, path and certificate parsers. | E-04, D-03 | **Partial**; arbitrary-byte frame and `split_relative` property tests added; cargo-fuzz/CI deferred |

---

## 8. Operator hardening checklist

These steps can be taken today by administrators using the supplied binaries and service files.

**Server**

- [ ] Run the daemon as the dedicated `srsync` account (never root).
- [ ] Confirm the installed unit includes `RestrictSUIDSGID=yes`, `UMask=0077`, an empty
      capability set, syscall filtering and `LimitCORE=0` (the repository unit does).
- [ ] Mount module filesystems with `nosuid,nodev` (and `noexec` where possible), or keep modules
      unreadable by untrusted local users (`chmod 0750`, group `srsync`).
- [ ] `chown root:srsync /etc/srsync/authorized_keys /etc/srsync/srsyncd.toml && chmod 0640` both;
      `chown srsync:srsync /etc/srsync/host.key && chmod 0600`.
- [ ] Set `min_identity = "ml-dsa-65"` unless Ed25519 clients are required.
- [ ] Keep `allow_delete = false` unless a module needs deletions; this is the default. Unknown
      configuration keys fail validation instead of being silently ignored.
- [ ] Prefer one module per client or tenant. Avoid `allow = ["*"]` on writable modules.
- [ ] List only writable module paths in `ReadWritePaths=`. Read-only modules stay read-only at
      the OS level too.
- [ ] Use `[limits] max_sessions`, `max_sessions_per_key`, `max_handshakes`, `per_ip_rate`,
      `per_ip_burst` and `max_bw_per_session`. `max_bw_total` is rejected until implemented.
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
- [ ] Use `--require-pq-host` or `defaults.require_pq_host = true` when Ed25519 host keys are not
      acceptable.
- [ ] Use `--safe-links` when pulling symlinks from a host that should not choose escaping targets.
- [ ] Keep `known_hosts` non-writable by group/others; srsync warns if it is not.
- [ ] Protect `-vvv` logs and flight-recorder dumps: they can contain sensitive path and peer details.

---

## 9. Security test plan

Tests that should exist (✓ = already present in the suite).

| Threat | Test |
|---|---|
| S-01 | ✓ Unauthorized client is rejected with alert 49 / `0x131` (`net_tests.rs`); unauthorized `ls` exits 5 (`e2e_tests.rs`). |
| S-03 | ✓ Pinned host with a different key fails with `HostKeyMismatch` (`net_tests.rs`) and exit 5 "HOST KEY MISMATCH" (`e2e_tests.rs`). |
| S-04 | ✓ Unknown host in non-interactive mode exits 5 with a `srsync key trust` hint (`e2e_tests.rs`); interactive prompt/Ctrl-C behavior was manually verified. |
| S-02 | ✓ Expiration parse/rejection and key removal are tested in `net_tests.rs`; active sessions are not terminated automatically at expiry. |
| T-03 | ✓ Symlink confinement, module root protection, and `..` rejection. Add: race test that swaps a directory for a symlink between listing and write. |
| T-04 | ✓ `read_only`, delete policy, append-only, and server `max_delete` clamp (unit/e2e); no built-in `backup_dir` yet. |
| T-07 | ✓ unknown keys fail validation; insecure daemon config is refused; authorized-key permissions and wildcard warnings are tested. |
| T-08 | ✓ log file no-follow/mode test and flight-recorder `0600`/random-name test. |
| R-01 | Audit events are emitted in code; add tests asserting event fields once remote address/outcome are added. |
| D-02 | ✓ code counts authenticated connections before Hello; add concurrency/load testing for the configured limits. |
| D-03 | ✓ Arbitrary-byte frame and `split_relative` property tests; add `validate_listing` and certificate fuzz targets. |
| E-01 | ✓ live push of a `04755` file arrives as `0755` by default. |
| E-02 | ✓ xattr namespace filtering unit test; add platform-specific xattr filesystem integration coverage. |
| E-04 | Partial: `cargo audit`/`cargo deny` release gate and bounded property tests exist; sustained cargo-fuzz CI remains deferred. |

---

## 10. Accepted risks and out of scope

| Item | Rationale |
|---|---|
| Compromised endpoint (malware running as the operator or the service account) | It can read keys and data directly; no transport design prevents this (`ARCHITECTURE.md` §5.1). |
| Traffic analysis (I-02) | Padding would cost bandwidth for a file-transfer tool; accepted. |
| Server fingerprint discoverable by anyone (I-03) | Inherent to authenticated TLS servers. |
| DoS by an authorized key within configured limits | Accepted by design; limits are the control. |
| Content-level malware in synced files | srsync transports bytes; scanning is a deployment concern. |
| macOS-specific behavior (`MacFs`, launchd) | Written but not executed in this review. The threats apply equally; verification is pending a macOS run. |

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
| 2026-12-14 | Updated after REC-01…REC-18 implementation review; marked deferred items and residual gaps. |
