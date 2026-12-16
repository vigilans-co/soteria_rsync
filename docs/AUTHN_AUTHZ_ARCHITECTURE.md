# srsync authentication and authorization architecture

This document explains how `srsync` decides **who is on the other end of a connection**
(authentication) and **what that party may do** (authorization). It covers the post-quantum
cryptography (PQC) the system is built on, the key files and trust stores, the exact order of
checks in the handshake and on the daemon, and why this design is more secure than the legacy
`rsync` daemon (`rsync://`) and `rsync` over SSH.

It describes the code as implemented. Each mechanism names the file and function that enforces it,
so the document can be checked against the source. Related documents:

* `docs/ARCHITECTURE.md`: full design (§5 security architecture, §3.3 modules, §6.8 admission
  control, §9.2 `SafeRoot`, §13 daemon).
* `docs/THREAT_MODEL_STRIDE.md`: STRIDE threat model, findings and residual risks.
* `README.md`: user and operator instructions (§5 keys, §8 running as a service, §13 security
  notes).

## Contents

1. [Summary](#1-summary)
2. [Terminology](#2-terminology)
3. [Cryptographic foundations and post-quantum design](#3-cryptographic-foundations-and-post-quantum-design)
4. [Identities and key files](#4-identities-and-key-files)
5. [Trust stores](#5-trust-stores)
6. [Authentication: the mutual TLS 1.3 handshake over QUIC](#6-authentication-the-mutual-tls-13-handshake-over-quic)
7. [Admission control around authentication](#7-admission-control-around-authentication)
8. [Authorization](#8-authorization)
9. [Key lifecycle: onboarding, rotation, expiry and revocation](#9-key-lifecycle-onboarding-rotation-expiry-and-revocation)
10. [Audit and logging](#10-audit-and-logging)
11. [Comparison with legacy rsync](#11-comparison-with-legacy-rsync)
12. [Limitations and residual risks](#12-limitations-and-residual-risks)
13. [Code map](#13-code-map)

---

## 1. Summary

* **One protocol, no passwords, no shell.** Every connection is QUIC with TLS 1.3 and **mutual**
  certificate authentication. Both sides prove possession of a private key in every handshake.
  No password, no shared secret, no login shell and no remote Unix account is involved.
* **Post-quantum by default, end to end:**
  * **Key exchange is always hybrid post-quantum:** `X25519MLKEM768` (X25519 plus ML-KEM-768,
    FIPS 203) is the *only* key-exchange group offered or accepted. There is no classical-only
    group to fall back to, so recorded traffic stays protected against a future quantum computer
    ("harvest now, decrypt later").
  * **Identities are post-quantum by default:** keys are ML-DSA-65 (FIPS 204) unless the operator
    explicitly chooses Ed25519. The daemon's default `min_identity = "ml-dsa-65"` rejects
    classical client keys, and the client's `--require-pq-host` rejects classical server keys.
* **Raw public keys, pinned by fingerprint.** There are no certificate authorities. A peer is
  identified by the SHA-256 fingerprint of its public key (`SHA256:…`), like SSH. The server lists
  allowed clients in `authorized_keys`, and the client pins servers in `known_hosts`.
* **Authorization is per module and per key.** A key that authenticates may only list and use the
  *modules* whose `allow` list names it. Each module sets read-only, delete, symlink, set-ID,
  ownership, size and append-only policies. The daemon clamps client-requested options to these
  limits; it never widens them.
* **Confinement is enforced by the filesystem layer, not by string checks alone.** Every path a
  client sends is resolved one component at a time from the module root without following
  symbolic links (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux), so a client cannot
  escape the module even with crafted symlinks.
* **Fail closed, and say little to strangers.** An unknown key fails the TLS handshake before any
  application byte is exchanged. An unknown module and a forbidden module produce the identical
  answer, so module names cannot be probed.

---

## 2. Terminology

| Term | Meaning |
|---|---|
| **Identity** | A key pair (`id.key` and `id.pub`) and a self-signed X.509 certificate generated from it at load time. The certificate is only a container for the public key; its subject, issuer and validity dates are ignored. |
| **Fingerprint** | `SHA256:` + unpadded base64 of SHA-256 over the DER `SubjectPublicKeyInfo` (SPKI). It identifies a key, not a certificate. |
| **Key name** | Label for a client key in `authorized_keys` (`[A-Za-z0-9._@+-]{1,64}`), e.g. `alice@laptop`. Module `allow` lists and audit logs refer to keys by this name. |
| **Daemon** | `srsync serve`, normally run under systemd or launchd as the dedicated `srsync` account. |
| **Module** | A directory the daemon exports under a name (`[[module]]` in `srsyncd.toml`). Remote paths are always `host:module/path`. |
| **Authentication (AuthN)** | Proving which key the peer holds. Done in the TLS handshake. |
| **Authorization (AuthZ)** | Deciding what an authenticated key may do. Done on the daemon after the handshake. |
| **TOFU** | Trust on first use: the client asks the user to confirm an unknown server fingerprint once and then pins it. |
| **PQC** | Post-quantum cryptography: algorithms believed to resist attacks by large quantum computers. |

---

## 3. Cryptographic foundations and post-quantum design

### 3.1 Why post-quantum matters for a file-sync tool

A cryptographically relevant quantum computer would break the elliptic-curve and RSA mathematics
behind today's key exchanges (Shor's algorithm). Two different risks follow:

1. **Confidentiality, retroactively ("harvest now, decrypt later").** An attacker can record
   encrypted traffic *today* and decrypt it once a quantum computer exists. Backups, photos,
   documents and source code synchronized by `srsync` often stay sensitive for decades. This risk
   is addressed only by a post-quantum **key exchange**, and it must be in place *before* the
   quantum computer exists, because the recording happens now.
2. **Authentication, in real time.** Forging a signature requires a quantum computer *at the time of
   the attack*, to impersonate a peer in a live handshake. Past sessions cannot be
   retroactively impersonated. This risk is addressed by post-quantum **signatures**
   (identities).

`srsync` addresses both: the key exchange is always hybrid post-quantum, and the default identity
algorithm is a post-quantum signature scheme.

### 3.2 Algorithms

| Purpose | Algorithm | Standard | Where configured |
|---|---|---|---|
| Key exchange (every connection) | **X25519MLKEM768**: X25519 ECDH combined with ML-KEM-768 | ML-KEM: NIST FIPS 203; hybrid group per IETF TLS hybrid design (codepoint `0x11EC`) | `crypto_provider()` in `crates/srsync-net/src/tls.rs` |
| Identity signatures (default) | **ML-DSA-65** (formerly Dilithium3) | NIST FIPS 204, security category 3 | `Identity::generate`, `srsync keygen` default |
| Identity signatures (optional) | Ed25519 | RFC 8032 | `srsync keygen --algo ed25519` |
| Bulk encryption | AES-256-GCM (preferred), ChaCha20-Poly1305, AES-128-GCM | TLS 1.3 (RFC 8446) | `crypto_provider()` |
| Key fingerprints | SHA-256 over the SPKI | FIPS 180-4 | `Fingerprint::of_spki` in `identity.rs` |
| Protocol | TLS 1.3 only, ALPN `srsync/1`, inside QUIC v1 | RFC 9000/9001 | `server_config()` and `client_config()` |

The cryptography is provided by `rustls` on top of **AWS-LC** (`aws-lc-rs`), a FIPS-validated
library that ships ML-KEM and ML-DSA. The `ring` crate is banned from the dependency tree
(`scripts/deny.toml`).

### 3.3 The hybrid key exchange

```rust
// crates/srsync-net/src/tls.rs
pub fn crypto_provider() -> Arc<CryptoProvider> {
    use rustls::crypto::aws_lc_rs::cipher_suite::*;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // Exactly one group: there is nothing to downgrade to.
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    // Reorder, never remove: quinn needs TLS13_AES_128_GCM_SHA256 for Initial packets.
    provider.cipher_suites = vec![
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
        TLS13_AES_128_GCM_SHA256,
    ];
    Arc::new(provider)
}
```

How the hybrid works: the client sends an X25519 public key and an ML-KEM-768 encapsulation key
in its ClientHello. The server answers with its X25519 share and an ML-KEM ciphertext. Both sides
concatenate the ML-KEM shared secret and the X25519 shared secret and feed the result into the
TLS 1.3 key schedule. An attacker must break **both** algorithms to recover the session keys:

* If ML-KEM turned out to have a classical weakness, X25519 still protects the session at
  today's level.
* If a quantum computer breaks X25519, ML-KEM-768 still protects the session.

**No downgrade is possible.** Because `kx_groups` contains exactly one entry on both client and
server, a man in the middle cannot strip the post-quantum share and force a classical exchange.
There is nothing else to negotiate, so the handshake simply fails if a peer does not support
`X25519MLKEM768`.

Other hardening in the same configuration:

* TLS 1.2 and earlier are disabled (`with_protocol_versions(&[&TLS13])`). The verifier also
  refuses TLS 1.2 signatures explicitly.
* **0-RTT is disabled** on both sides (`max_early_data_size = 0`, `enable_early_data = false`),
  which rules out replay of early data.
* The SNI is the constant `"srsync"`, so the client does not leak the host name it targets, and
  trust never depends on names.

### 3.4 Post-quantum identities

ML-DSA-65 is the default for `srsync keygen`, for `srsync key scan`, and for the daemon's
`min_identity`. Each ML-DSA handshake carries roughly a 5.5 KB certificate (the public key is
1,952 bytes) and a 3.3 KB signature per side. That adds about one round trip to the handshake
(measurements in `docs/ARCHITECTURE.md` §5.8), which is irrelevant for file transfers.

Ed25519 remains available for constrained links or interoperability with tooling. Its use is an
explicit, visible choice:

| Side | Control | Default | Effect |
|---|---|---|---|
| Daemon | `[server] min_identity` | `"ml-dsa-65"` | Clients presenting an Ed25519 key are rejected during the handshake, even when listed in `authorized_keys`. `"any"` allows both. |
| Client | `--require-pq-host` or `require_pq_host = true` in `config.toml` | off | Servers presenting an Ed25519 key are rejected, even when pinned in `known_hosts`. |
| Both | `srsync keygen --algo` | `ml-dsa-65` | Algorithm of newly generated keys. |

With both defaults applied (ML-DSA-65 keys on both ends and `min_identity = "ml-dsa-65"`) the
entire authentication and key exchange is post-quantum. The algorithm is read from the
certificate's SPKI OID (`2.16.840.1.101.3.4.3.18` for ML-DSA-65, `1.3.101.112` for Ed25519).
Certificates with any other algorithm are rejected outright (`Fingerprint::cert_info`).

### 3.5 What the TLS layer guarantees

Once the handshake completes, every stream (control, file list, transfers, events) inherits:

* **Confidentiality** under post-quantum hybrid keys.
* **Integrity and authenticity** of every QUIC packet (AEAD). A tampered packet is discarded and
  never reaches the protocol parser.
* **Peer binding:** the session keys are bound to the handshake transcript, which both identities
  signed, so data cannot be spliced into another peer's session.

Separately, file contents are verified end to end with BLAKE3 before a file is installed. That
protects against bugs and disk errors, not against an attacker, because the TLS layer already
authenticates every byte.

---

## 4. Identities and key files

### 4.1 Generation

```text
srsync keygen                          # ML-DSA-65, ~/.config/srsync/id.key, name USER@HOST
srsync keygen --algo ed25519           # classical, only if you need it
sudo -u srsync srsync keygen -o /etc/srsync/host.key --name nas.example.net   # daemon host key
```

`Identity::generate` (`crates/srsync-net/src/identity.rs`) creates the key pair with `rcgen`
using AWS-LC. `Identity::save_keypair` then:

* validates the key name (`validate_key_name`: `[A-Za-z0-9._@+-]{1,64}`),
* creates the private key with `O_CREAT | O_EXCL | O_CLOEXEC` and mode **0600**, so an existing key
  is never overwritten unless `--force` is given, and the mode is fixed regardless of umask,
* writes the public line next to it as `id.pub`.

### 4.2 File formats

```text
# id.key: PKCS#8 PEM private key (ML-DSA-65 or Ed25519), mode 0600
-----BEGIN PRIVATE KEY-----
...
-----END PRIVATE KEY-----

# id.pub: one line "<algorithm-tag> <fingerprint> <name>"
srsync-ml-dsa-65 SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4 alice@laptop
```

The public line contains only the fingerprint, not the public key itself. That is enough, because
the peer presents its full public key in the handshake and proves possession with a signature;
the fingerprint only has to match. A fingerprint is a SHA-256 digest (128-bit collision
resistance even against quantum search), so lines stay short and easy to compare by eye.
`Fingerprint::grouped()` prints it in 4-character groups for out-of-band comparison
(`SHA256:X32w-A+Mo-ha9Y-…`), and `Fingerprint::parse` accepts both forms.

### 4.3 Loading and permission checks

`Identity::load_file` opens the file **first** and then checks the permissions of the open
descriptor (`fstat`), so the file cannot be swapped between check and use. It refuses any key
readable or writable by group or others (`mode & 0o077 != 0`) with a message that includes the
`chmod 0600` fix. The PEM text and the in-memory PKCS#8 copy are held in `Zeroizing` buffers, and
the `Debug` implementation of `Identity` prints only the algorithm and fingerprint. Key material
is never logged at any level.

### 4.4 Certificates are containers, not credentials

`srsync` wraps each key in a freshly generated self-signed certificate because TLS transports
public keys in certificates. Nothing in that certificate is trusted: subject, issuer, validity
period, extensions and chains are all ignored. The only trusted facts are "this peer holds the
private key for SPKI *X*" (proved by the TLS `CertificateVerify` signature) and "SHA-256(*X*) is
in my trust store". As a result:

* there is no certificate authority to compromise, and no CA bundle to keep current,
* certificates never expire unexpectedly; key lifetime is managed explicitly (`expires=`, §9),
* there is no host-name validation to get wrong.

---

## 5. Trust stores

### 5.1 Daemon: `authorized_keys`

```text
# /etc/srsync/authorized_keys   (owner root or srsync, never group/other-writable)
# <algorithm-tag>   <fingerprint>                                  <name>          [expires=YYYY-MM-DD]
srsync-ml-dsa-65    SHA256:Q1z0z0ZtE0Zg0kq8m9ZHjv3Fv8oXc7v2fJb5c3yYd7Q  alice@laptop
srsync-ml-dsa-65    SHA256:8l0eXw6p1F2v1g1Qm2lW8Jq3m0c2Yb0V0w7r4kq8yEw  ci-runner       expires=2027-06-30
srsync-ed25519      SHA256:3m3X1n8Zr2Hb6i2rXq8Qd0Kx0yJYc1q9Hj4n2V7pT0s  legacy-box
```

Parsing (`AuthorizedKeys::parse` in `crates/srsync-net/src/trust.rs`) is strict and fails the
whole file, with path and line number, on:

* a line that does not have 3 or 4 fields,
* an unknown algorithm tag or a malformed fingerprint,
* an invalid key name, or a malformed `expires=` date,
* a **duplicate name** or a **duplicate fingerprint**, so one name always means one key, and audit
  logs are unambiguous.

`AuthorizedKeys::load_file` additionally refuses a file that is not owned by root or the
daemon's effective user, or that is writable by group or others. A file someone else could edit
would let them grant themselves access.

The algorithm tag is enforced: a fingerprint listed as `srsync-ml-dsa-65` does not authorize a
peer presenting an Ed25519 key that happens to hash to it (`entry.algorithm == alg` in
`AuthorizedPolicy::is_trusted`).

### 5.2 Client: `known_hosts`

```text
# ~/.config/srsync/known_hosts
nas.example.net:8730   srsync-ml-dsa-65 SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4
[2001:db8::10]:8730    srsync-ml-dsa-65 SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4
```

Entries are keyed by `host:port` as written on the command line, lower-cased, with IPv6
literals in brackets (`format_host_port`). A host may have several lines, which is how a server
key is rotated without breaking clients (§9.3). Each entry pins both algorithm and fingerprint.
The client logs a warning (`KnownHosts::permission_warning`) when the file is writable by group or
others.

### 5.3 Safe updates

All writers (`srsync key authorize`, `key revoke`, `key trust`, `key forget`, and the TOFU prompt)
go through `atomic_write` in `trust.rs`:

1. validate the new entry and re-parse the existing file (no duplicates, no corruption),
2. write a temporary file created with mode 0600,
3. `fsync`, then `fchmod` to the existing mode with group/other write bits cleared (0644 for a new
   file), independent of the caller's umask,
4. `fchown` back to the existing owner and group, so `sudo srsync key authorize` keeps
   `root:srsync`,
5. `rename` over the original, so readers see either the old or the new file, never a partial one.

---

## 6. Authentication: the mutual TLS 1.3 handshake over QUIC

### 6.1 Sequence

```text
 client (srsync)                                                daemon (srsync serve)
 ───────────────                                                ─────────────────────
 Initial: ClientHello ─────────────────────────────────────────► [no address validation yet]
   key_share = X25519MLKEM768 only, ALPN srsync/1, SNI "srsync"
                       ◄───────────────────────────────────── Retry (address validation token)
 Initial: ClientHello + token ─────────────────────────────────► per-IP token bucket ✓
                                                                 handshake slot (semaphore) ✓
                       ◄───────────────────────────────────── ServerHello (X25519 + ML-KEM ciphertext)
                                                               {EncryptedExtensions}
                                                               {CertificateRequest}   (client cert mandatory)
                                                               {Certificate: server SPKI}
                                                               {CertificateVerify: ML-DSA-65 signature}
 PinnedVerifier::verify_server_cert
   SPKI → (fingerprint, algorithm)
   HostTrust: pinned? matches? PQ required?   ✗ → abort, "HOST KEY MISMATCH"
 rustls verifies CertificateVerify signature  ✗ → abort
 {Certificate: client SPKI}
 {CertificateVerify: client signature}
 {Finished} ───────────────────────────────────────────────────► PinnedVerifier::verify_client_cert
                                                                  AuthorizedPolicy: min_identity,
                                                                  listed?, algorithm, not expired
                                                                  ✗ → TLS alert 49 access_denied
                                                                 rustls verifies client signature ✗ → abort
 [TOFU only] show fingerprint, ask "yes/no"                      peer_info(conn) → fingerprint → key name
   no application data is sent before consent                    per-key / total session limits
 Control stream: Hello{module, paths, options} ────────────────► (within 15 s)  authorize()  (§8)
                       ◄───────────────────────────────────── HelloAck | Abort{PermissionDenied, …}
```

### 6.2 One verifier for both directions

`PinnedVerifier<P: TrustPolicy>` (`crates/srsync-net/src/verify.rs`) implements both rustls
traits, `ServerCertVerifier` (client side) and `ClientCertVerifier` (daemon side):

```rust
fn check(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
    let (fp, alg) = Fingerprint::cert_info(cert)?;   // SPKI → SHA-256, OID → algorithm
    if self.policy.is_trusted(&fp, alg) {
        Ok(())
    } else {
        // Sent to the peer as TLS alert 49 (access_denied).
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ))
    }
}

fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>,
                          dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
    verify_tls13_signature(message, cert, dss, &self.algs)   // unchanged rustls/AWS-LC check
}
```

Two properties are essential:

1. **The proof of possession is never skipped.** The verifier replaces only chain building, name
   checks and expiry with a fingerprint lookup. The `CertificateVerify` signature over the
   handshake transcript is still checked by rustls and AWS-LC. Without it, anyone who knew a
   public key (which is public) could impersonate its owner.
2. **TLS 1.2 signatures are refused**, and the client certificate is mandatory on the server
   (`with_client_cert_verifier`), so there is no anonymous mode.

The verifier is generic over a `TrustPolicy`. The implementations are:

| Policy | Used by | Decision |
|---|---|---|
| `AuthorizedPolicy` | daemon | `min_identity` allows the algorithm, **and** the fingerprint is in `authorized_keys` with the same algorithm, **and** the key is not expired. Rejections are written to the `srsync::audit` log (rate-limited to one line per second). Reads an atomically swappable `Arc<AuthorizedKeys>`, so `SIGHUP` takes effect for the next handshake. |
| `HostTrust` | client | Records the presented `(fingerprint, algorithm)`. Rejects non-ML-DSA keys when `require_pq` is set. When pinned, accepts only a listed fingerprint (and algorithm, for `known_hosts` entries). In TOFU mode, accepts so the user can be asked. |
| `Tofu` | `srsync key scan` | Accepts and records anything; used with a throw-away identity only to learn a server's fingerprint. |
| `PinSet` | tests and tools | Strict set of fingerprints. |

### 6.3 Client side: verifying the server

`connect_authenticated` in `crates/srsync-cli/src/client.rs` chooses the policy:

```text
--host-fingerprint SHA256:… given?    ── yes ─► pinned to that fingerprint (any algorithm)
            │ no
entry for host:port in known_hosts?   ── yes ─► pinned to those (algorithm, fingerprint) pairs
            │ no
TOFU ─► handshake completes, but no application data is sent yet
        ├─ stdin and stderr are terminals ─► print algorithm + grouped fingerprint,
        │                                    suggest "srsync key scan HOST" for out-of-band checks,
        │                                    ask "(yes/no)"
        │                                      yes → append to known_hosts (atomic), continue
        │                                      anything else → close, exit 5
        │                                      Ctrl-C → close, exit 130
        └─ non-interactive (cron, CI, systemd) ─► fail, exit 5, print the exact
                                                  "srsync key trust HOST SHA256:…" command
```

`--require-pq-host` applies in all three modes. Further rules:

* **A changed host key is never accepted automatically.** If the host is pinned and the server
  presents a different key, `resolve_and_connect` returns `HostKeyMismatch`, and the client
  prints *expected* and *received* fingerprints together with the `srsync key forget` /
  `srsync key trust` commands to use if the re-key was intentional. There is no prompt and no
  override flag (exit code 5).
* **Consent before data.** The TOFU decision happens after the handshake but before the control
  stream is opened, so nothing, not even the module name, is sent to an unconfirmed server.
* The progress display is paused while the prompt is shown. If the daemon's 15-second hello
  deadline expires while the user reads the fingerprint, the client reconnects with the now-pinned
  key.
* `srsync key scan HOST` connects with a newly generated throw-away identity and the `Tofu`
  policy. In TLS 1.3 the client has verified and recorded the server certificate before the server
  rejects the throw-away client key, so scanning works from unauthorized machines and leaks
  nothing about the server's authorized keys.

### 6.4 Daemon side: verifying the client

1. **During the handshake** `AuthorizedPolicy::is_trusted` decides, as above. An unknown, expired,
   wrong-algorithm or below-minimum key ends the handshake with TLS alert 49 `access_denied`.
   Because a TLS 1.3 client considers its handshake finished before the server has judged the
   client certificate, the client sees this on its first read as QUIC error `0x131`
   (`CRYPTO_ERROR` 0x100 + alert 49). `is_unauthorized_io_error` maps exactly this code to the
   message that the server does not authorize the key, with the public line to add to
   `authorized_keys` (exit code 5).
2. **After the handshake** `handle_connection` (`crates/srsync-cli/src/daemon/server.rs`) calls
   `peer_info(&conn)` to obtain the verified fingerprint, looks it up again in the current
   `authorized_keys`, and binds the session to the **key name**. The connection is closed if the
   key was removed in between. From here on, authorization and audit use only this name.

No application-level secret, token or password exists anywhere in the protocol. A stolen
`known_hosts` or `authorized_keys` file reveals only public fingerprints.

---

## 7. Admission control around authentication

Post-quantum handshakes are more expensive than classical ones, so the daemon limits how much
work an unauthenticated party can cause. The checks run in this order (`run_daemon_loop` and
`handle_connection`):

| # | Stage | Check | Default (`[limits]`) | On failure |
|---|---|---|---|---|
| 1 | Before any crypto | **QUIC Retry**: the client must echo a token, proving it owns its source address. This blocks spoofed-source floods and amplification. | always on | Retry is sent; the connection is not processed |
| 2 | Before any crypto | **Per-IP token bucket** | `per_ip_rate = 10`/s, `per_ip_burst = 20`; at most 4,096 tracked addresses | dropped, audit `per-IP rate limit exceeded` |
| 3 | Before any crypto | **Concurrent handshake slots** (semaphore) | `max_handshakes = 32` | dropped, audit `handshake concurrency limit reached` |
| 4 | Handshake | Mutual TLS, `AuthorizedPolicy` (§6.4) | | alert 49; failed handshakes are logged to audit |
| 5 | After authentication | **Session limits**, counted per key and in total, including `ListModules` connections | `max_sessions = 64`, `max_sessions_per_key = 8` | closed with "session limit exceeded", audit |
| 6 | After authentication | **Hello deadline**: the control stream and first frame must arrive in time | 15 s | closed ("hello timeout") |
| 7 | After authentication | Protocol version range | | `Abort{Version}` |
| 8 | Authorization | `authorize()` (§8) | | `Abort` with `PermissionDenied`, `Protocol`, `NotFound` or `Io` |

The handshake slot is released as soon as the peer is authenticated, so slow transfers never
block new logins. Per-key session counters are released by a drop guard (`KeyCountGuard`) when the
connection ends, including on errors and panics. `limits.idle_timeout` (default 60 s) closes
silent connections.

---

## 8. Authorization

### 8.1 Model

Authorization is deliberately simple and explicit: **key name × module → policy**. There are no
Unix accounts, groups or shells on the server side. The client never names a server filesystem
path; it names a module, and the daemon maps that to a directory.

```toml
# /etc/srsync/srsyncd.toml   (owner root or srsync, never group/other-writable)
[server]
host_key        = "/etc/srsync/host.key"
authorized_keys = "/etc/srsync/authorized_keys"
min_identity    = "ml-dsa-65"          # default

[[module]]
name         = "backup"
path         = "/srv/backup"
read_only    = false                   # default true
allow_delete = true                    # default false
allow        = ["alice@laptop", "ci-runner"]
max_delete   = 500
symlinks     = "safe"                  # default "safe" for writable modules, "keep" for read-only
xattr_namespaces = ["user"]            # default
owner        = "daemon"                # default: files are owned by the service account
```

The configuration loader (`load_and_validate_daemon_config` in
`crates/srsync-cli/src/daemon/config.rs`) fails closed:

* the file must be owned by root or the service user and not be group/other-writable,
* **unknown keys are rejected** (`deny_unknown_fields`), so a misspelled `read_only` cannot silently
  become "writable",
* module names must match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, be unique, and point to an existing
  absolute directory,
* every module needs a non-empty `allow` list. `allow = ["*"]` (any authorized key) is accepted
  but produces a warning listing exactly which keys it currently covers, and
  `srsync serve --check` prints those warnings,
* `allow` entries not present in `authorized_keys` produce warnings,
* unimplemented settings (such as `max_bw_total`) are rejected rather than ignored.

Secure defaults: modules are **read-only**, deletion is **off**, set-ID bits are **stripped**,
only `user.*` extended attributes are accepted, received files are owned by the **daemon
account**, and writable modules use the **safe** symlink policy.

### 8.2 Ordered checks on `Hello`

`check_policy` and `authorize` in `crates/srsync-cli/src/daemon/authorize.rs` run in a fixed order.
The first failure ends the session with `Control::Abort`:

| # | Check | Answer | Client exit |
|---|---|---|---|
| 1 | Module exists **and** its `allow` list contains the key name (or `*`) | `PermissionDenied`, "module not available". The same text is used for both cases, so module names cannot be probed. | 5 |
| 2 | Push into a `read_only` module | `PermissionDenied`, "module is read-only" | 5 |
| 3 | `--delete` on a push without `allow_delete` | `PermissionDenied` | 5 |
| 4 | `--delete` on an `append_only` module | `PermissionDenied` | 5 |
| 5 | Path count: exactly one destination for a push; 1..=`MAX_PULL_PATHS` for a pull | `Protocol` | 2 |
| 6 | Wire-path syntax (`split_relative`): no `..`, no `.`, no empty, leading, trailing or doubled `/`, no NUL | `Protocol`, "invalid remote path" | 2 |
| 7 | Open the module root as a `SafeRoot` | `Io` | 11 |
| 8 | Resolve every path inside the module without following symlinks (`validate_pull_path`, `validate_push_path`; `--mkpath` checks that no symlink or file blocks creation) | `NotFound`, e.g. "not a directory (symbolic links are not followed)" | 3 |

Only after all of these pass does the daemon send `HelloAck` and log `sync session authorized`.

### 8.3 The grant: the server clamps, the client only asks

`authorize` returns a `Grant` that the engine uses for the rest of the session. Each value is
the **most restrictive** of what the client asked for and what the server allows:

| Setting | Effective value |
|---|---|
| Bandwidth | `min(limits.max_bw_per_session, module.max_bw, client --bwlimit)` |
| Parallel streams | `min(limits.max_streams_per_session, client --jobs)` |
| Delete cap | `min(client --max-delete, module.max_delete)`; exceeding it fails the run with exit 25 |
| Receive policy | always the module's `ReceivePolicy`; client options cannot weaken it |

The **receive policy** (`ReceivePolicy` in `crates/srsync-engine/src/lib.rs`) governs what a
pushing client can create on the server, so an authorized writer cannot use file metadata to
escalate privileges:

| Option | Default | Protection |
|---|---|---|
| `allow_suid` | `false` | setuid and setgid bits (`0o6000`) are stripped from received modes, so no one can plant a set-ID executable for local users of the server to run |
| `xattr_namespaces` | `["user"]` | `security.*`, `trusted.*` and `system.*` attributes (SELinux labels, file capabilities, ACLs) are dropped, with a warning |
| `owner` / `force_uid` / `force_gid` | `daemon` | files belong to the service account; client-supplied owners are applied only with `owner = "keep"` |
| `symlinks` | `safe` (writable modules) | `safe` keeps only relative links that stay inside the module; `refuse` skips all links; `keep` stores links verbatim. Links are never followed on the server either way |
| `append_only` | `false` | existing files are never overwritten or deleted |
| `max_file_size` | unlimited | larger files are skipped, and a transfer that grows past the limit is aborted |
| `max_partial_age` | unlimited | stale resume files are expired |

### 8.4 Confinement: `SafeRoot`

Authorization would be meaningless if a granted path could escape its module. Every filesystem
operation on the daemon is fd-relative through `SafeRoot` (`crates/srsync-fs/src/safe_root.rs`):

* The module root is opened once as a directory descriptor. The module's configured `path` is the
  only place where a symlink is ever followed, because the administrator chose it.
* Below the root, paths are resolved **one component at a time** with `O_NOFOLLOW | O_DIRECTORY`.
  On Linux the kernel enforces this first with
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, falling back to the
  component walk where `openat2` is unavailable or blocked by seccomp.
* `..` and absolute paths are rejected on the client, on the wire (`split_relative`) and in
  `SafeRoot`.
* A symlinked directory inside a module is never traversed, even if its target is inside the
  module. Uploading a symlink that points to `/etc` and then writing "through" it fails.
* The module root itself is protected (`protect_root`): a client cannot delete or replace it, or
  change its mode, owner, timestamps or extended attributes.
* Every name sent by a peer is validated (no `/`, NUL, `.` or `..`, and length limits) before use.

### 8.5 Listing modules

`srsync ls host:` sends `Control::ListModules`. `visible_modules` returns **only the modules whose
`allow` list contains the caller's key**, with name, comment and read-only flag, and never the
server path. An authenticated key therefore cannot even learn that other modules exist. The
request is audit-logged and counts against session limits.

### 8.6 Reload and revocation of running sessions

On `SIGHUP` (or `systemctl reload srsync`) the daemon re-reads and fully re-validates
`srsyncd.toml` and `authorized_keys`. An invalid new configuration is rejected and the old one
stays active. A valid one is swapped in atomically: new handshakes use the new
`authorized_keys` and `min_identity` immediately. Then `recheck_sessions` examines every running
session and **cancels** any whose:

* fingerprint is no longer in `authorized_keys`, or now maps to a different name,
* module was removed or no longer allows the key, or
* module `path` changed.

Removing a key and reloading therefore takes effect for both new and running sessions within
moments. The reload is signaled to systemd with `RELOADING=1` plus `MONOTONIC_USEC`, as systemd
v253+ requires.

---

## 9. Key lifecycle: onboarding, rotation, expiry and revocation

### 9.1 Onboarding a client

```text
# on the client
srsync keygen                                   # prints the public line
srsync key scan nas.example.net                 # compare with the server admin's fingerprint
srsync key trust nas.example.net SHA256:…       # or answer "yes" at the first-contact prompt

# on the server (admin)
sudo srsync key authorize 'srsync-ml-dsa-65 SHA256:… alice@laptop' --expires 2027-12-31
sudoedit /etc/srsync/srsyncd.toml               # add "alice@laptop" to the module's allow list
sudo systemctl reload srsync
```

The private key never leaves the machine on which it was generated. Only the one-line public
fingerprint is exchanged, and it is safe to send by email or chat. What must be authentic is
the *server's* fingerprint the client pins, so compare it out of band (`srsync key scan` on the
server's console, or the fingerprint the daemon logs at startup).

### 9.2 Expiry

`authorized_keys` entries may carry `expires=YYYY-MM-DD` (`srsync key authorize --expires`). A key
is accepted through the end of that day (UTC) and rejected during the handshake afterwards, with
an audit line "client key expired". An unparsable date is treated as expired (fail closed).

### 9.3 Rotating keys

* **Client key:** generate a new key under a new name, authorize it, add it to the module `allow`
  lists, reload, switch the client, then revoke the old name.
* **Server key:** `known_hosts` allows several entries per host. Distribute the new fingerprint
  to clients with `srsync key trust` (a second line) *before* switching the daemon's `host_key`,
  restart the daemon, then remove the old line. A client that was not updated gets a
  `HOST KEY MISMATCH` error, never a silent acceptance.

### 9.4 Revocation

```text
sudo srsync key revoke alice@laptop      # atomic removal from /etc/srsync/authorized_keys
sudo systemctl reload srsync             # new handshakes refused; running sessions canceled
```

On the client, `srsync key forget HOST` removes a server's pins.

---

## 10. Audit and logging

The daemon writes security events to the `srsync::audit` tracing target, which goes to journald
under systemd and can be forwarded to a SIEM:

| Event | Fields |
|---|---|
| `client authorization rejected` | reason: not authorized, expired, or algorithm below minimum (rate-limited) |
| `connection rejected` | reason: per-IP rate, handshake limit, session limit, QUIC handshake failed (rate-limited) |
| `authenticated session started` | key name, session id |
| `module list requested` | key name, session id |
| `sync session authorized` | key name, module, session id, direction |
| session canceled after reload | key name, module (`srsync::daemon`) |

Fingerprints are public and are logged freely. Private keys, PEM text and session secrets are
never logged. Debug and flight-recorder files are created with `O_EXCL | O_NOFOLLOW` and mode 0600.

---

## 11. Comparison with legacy rsync

"Legacy rsync" means the two ways `rsync` is normally deployed between machines: the **rsync
daemon** (`rsync://host/module`, TCP port 873) and **rsync over SSH** (`rsync -e ssh host:/path`).

### 11.1 The rsync daemon (`rsync://`)

| Aspect | rsync daemon | srsync |
|---|---|---|
| Transport encryption | **None.** File contents, file lists and module names cross the network in clear text. | Always encrypted: TLS 1.3 inside QUIC, no plaintext mode. |
| Key exchange | None | Hybrid post-quantum `X25519MLKEM768`, no downgrade |
| Client authentication | Optional username and password (`auth users`, `secrets file`), checked by an MD4 or MD5 challenge-response depending on protocol version. Modules without `auth users` are **anonymous**. | Mandatory mutual public-key authentication with an ML-DSA-65 (default) or Ed25519 signature on every handshake. No anonymous mode. |
| Secret storage | Server keeps **plaintext passwords** in the secrets file; clients keep them in `--password-file` or `RSYNC_PASSWORD`. | No shared secrets. The server stores only public fingerprints; each private key stays on its own machine (mode 0600). |
| Offline guessing | A captured challenge and response lets an attacker brute-force the password offline with a fast hash. | Nothing to guess: authentication is a signature. |
| Server authentication | **None.** A client cannot tell whether it is talking to the real server; DNS or ARP spoofing redirects backups to an attacker. | The server proves its key in every handshake; pinned in `known_hosts`, a changed key is a hard failure. |
| Integrity in transit | None beyond TCP checksums; an on-path attacker can modify files and file lists. | AEAD on every packet; tampering is detected and discarded. |
| Authorization | Per module: `read only`, `write only`, `auth users`, `hosts allow/deny` (IP-based, spoofable on a local network). | Per module and per key name, with fail-closed config parsing, server-side option clamping and receive policies (§8). |
| Confinement | `use chroot` (needs root) or path munging (`munge symlinks`); historically a frequent source of escapes. | fd-relative `SafeRoot`, `openat2(RESOLVE_BENEATH)` on Linux, no symlink traversal, protected module root, no root required. |
| Module enumeration | `rsync host::` lists every module not marked `list = no`, to anyone. | Only modules the authenticated key may use are listed; probing an unknown name looks like "not allowed". |
| Privileges | Often run as root so it can chroot and set ownership. | Runs as an unprivileged account under a hardened systemd unit; ownership mapping without root. |

### 11.2 rsync over SSH

SSH fixes the rsync daemon's lack of encryption and server authentication, and modern OpenSSH
also offers a hybrid post-quantum key exchange (`sntrup761x25519-sha512`, and
`mlkem768x25519-sha256` in recent releases). The remaining differences are structural:

| Aspect | rsync over SSH | srsync |
|---|---|---|
| What a key grants | A **login shell** as a Unix user. The remote `rsync` runs with all of that user's permissions, and the same key can run any other command unless the administrator adds `command=` restrictions (e.g. `rrsync`) by hand. | Only the srsync protocol. No shell, no command execution, no remote Unix account. A key grants exactly the modules whose `allow` list names it. |
| Scope of access | Anything the Unix user can read or write, anywhere on the filesystem (`host:/etc/…`). | Only module directories; there is no syntax to name a server path. |
| Authorization granularity | Unix permissions of the login user, plus optional `authorized_keys` options. | Per key × per module: read-only, delete permission and caps, append-only, size limits, symlink, set-ID, xattr and ownership policies, all enforced by the server. |
| Identity algorithms | RSA, ECDSA, Ed25519. OpenSSH has **no post-quantum signature** algorithm, so authentication remains classical. | ML-DSA-65 by default; the daemon can *require* post-quantum client keys (`min_identity`), and the client can require a post-quantum server key (`--require-pq-host`). |
| Key exchange | PQ hybrid only if both ends run a recent OpenSSH and the algorithm is negotiated; older peers silently use classical ECDH. | Hybrid post-quantum is the **only** option on both ends; there is no classical fallback to negotiate down to. |
| Unprivileged-user escalation | A pushing user writes files with the modes they choose, subject to their account; with root logins (common for backups), setuid files and arbitrary ownership are possible. | Set-ID bits stripped, ownership forced to the service account, and dangerous xattrs dropped by default (§8.3). |
| Peer-controlled paths | rsync trusts the remote side to send sensible file lists; several CVEs exploited that (below). | Every peer-supplied name and path is treated as hostile and resolved inside `SafeRoot`. |

### 11.3 Implementation safety

`rsync` is written in C, and its protocol parser processes data from the remote peer in the same
process that has filesystem access. In January 2025 six vulnerabilities were disclosed together,
including a heap buffer overflow in checksum handling that allowed **remote code execution on
the server** (CVE-2024-12084), an information leak of uninitialized memory (CVE-2024-12085), a
malicious server reading **arbitrary files from the client** (CVE-2024-12086), path traversal
through crafted file lists (CVE-2024-12087), a `--safe-links` bypass (CVE-2024-12088), and a
symlink race condition (CVE-2024-12747).

`srsync` reduces this class of risk by construction:

* It is written in Rust. `unsafe` code is denied in every crate except the small filesystem layer
  (`srsync-fs`), where each block carries a `// SAFETY:` justification.
* Wire messages are decoded with `postcard` into typed structures with explicit size limits
  (`docs/ARCHITECTURE.md` §7.7). Property tests feed arbitrary bytes to the decoders.
* **No application data is parsed before mutual authentication.** An unauthenticated attacker can
  reach only the QUIC and TLS stacks (quinn, rustls and AWS-LC), never the sync protocol.
* Paths and names from a peer pass through `split_relative` and `SafeRoot` before any system call,
  on both the client (pull) and the server (push).

### 11.4 Summary

| Property | rsync daemon | rsync over SSH | srsync |
|---|---|---|---|
| Encrypted transport | ✗ | ✓ | ✓ |
| Post-quantum key exchange | ✗ | depends on OpenSSH version and negotiation | ✓ always, no fallback |
| Post-quantum authentication | ✗ | ✗ | ✓ default (ML-DSA-65) |
| Server authentication | ✗ | ✓ (host keys) | ✓ (pinned fingerprints) |
| No shared secrets or passwords | ✗ | ✓ (with keys) | ✓ |
| Key cannot run commands or get a shell | ✓ | ✗ unless restricted by hand | ✓ |
| Per-key, per-directory authorization | partial (user names per module) | ✗ (Unix permissions) | ✓ |
| Server-enforced delete caps and append-only | ✗ | ✗ | ✓ |
| Set-ID stripping and ownership forcing by default | ✗ | ✗ | ✓ |
| Kernel-enforced path confinement without root | ✗ | ✗ | ✓ (Linux `openat2`) |
| Key expiry and live revocation of running sessions | ✗ | partial (`expiry-time` option, no live revoke) | ✓ |
| Memory-safe implementation | ✗ (C) | ✗ (C) | ✓ (Rust) |

---

## 12. Limitations and residual risks

These are known and tracked in `docs/THREAT_MODEL_STRIDE.md`:

* **First contact is TOFU.** A user who answers "yes" without comparing the fingerprint can pin an
  attacker's key. Mitigations: `srsync key scan` plus out-of-band comparison, `--host-fingerprint`,
  pre-distributed `known_hosts`, and the refusal to prompt in non-interactive runs.
* **Ed25519 is still allowed when chosen.** With `min_identity = "any"`, or without
  `--require-pq-host`, authentication can be classical. The key exchange is post-quantum
  regardless.
* **Private keys are unencrypted at rest** (protected by mode 0600 and the service account).
  Passphrase-encrypted PKCS#8, OS keychains and `mlock` are deferred.
* **Expiry is checked at handshake time.** A session that is already running when its key expires
  continues until it ends; removing the key and reloading cancels it immediately.
* **Authorization is per module, not per file.** Finer-grained control means exporting
  separate modules.
* **The audit trail is session-level.** It records who connected, to which module and in which
  direction; per-file audit records are not yet emitted.
* **A compromised server key** lets an attacker impersonate the server until clients remove the
  pin; there is no central revocation, by design (no CA).
* **`allow = ["*"]`** grants every current *and future* authorized key; the warning at startup and
  in `srsync serve --check` exists for that reason.

---

## 13. Code map

| Concern | File | Key items |
|---|---|---|
| TLS provider, PQ key exchange, TLS 1.3 only, no 0-RTT | `crates/srsync-net/src/tls.rs` | `crypto_provider`, `server_config`, `client_config`, `peer_info` |
| Fingerprint verification, trust policies | `crates/srsync-net/src/verify.rs` | `PinnedVerifier`, `AuthorizedPolicy`, `HostTrust`, `Tofu`, `PinSet` |
| Identities, key generation and loading | `crates/srsync-net/src/identity.rs` | `Identity`, `KeyAlgorithm`, `Fingerprint`, `validate_key_name` |
| `authorized_keys`, `known_hosts`, expiry, atomic writes | `crates/srsync-net/src/trust.rs` | `AuthorizedKeys`, `KnownHosts`, `MinIdentity`, `KeyEntry::is_expired_at`, `atomic_write` |
| Client connect, mismatch detection, key scan | `crates/srsync-net/src/endpoint.rs` | `resolve_and_connect`, `scan_host` |
| Unauthorized (alert 49) detection | `crates/srsync-net/src/quic_link.rs` | `is_unauthorized_io_error` |
| Client trust flow and TOFU prompt | `crates/srsync-cli/src/client.rs` | `connect_authenticated` |
| Key management commands | `crates/srsync-cli/src/keys.rs` | `keygen`, `key show/scan/trust/forget/authorize/revoke` |
| Admission control, identification, audit, reload | `crates/srsync-cli/src/daemon/server.rs` | `run_daemon_loop`, `handle_connection`, `allow_ip`, `recheck_sessions`, `KeyCountGuard` |
| Daemon configuration and secure defaults | `crates/srsync-cli/src/daemon/config.rs` | `load_and_validate_daemon_config` |
| Authorization checks and grant | `crates/srsync-cli/src/daemon/authorize.rs` | `check_policy`, `authorize`, `effective_max_delete`, `visible_modules` |
| Receive policy enforcement | `crates/srsync-engine/src/lib.rs`, `receiver.rs` | `ReceivePolicy`, `SymlinkPolicy` |
| Path confinement | `crates/srsync-fs/src/safe_root.rs` | `SafeRoot::open`, `open_dir`, `locate` |
| Wire-path validation | `crates/srsync-proto` | `split_relative`, `validate_module_name` |
| Exit codes | `crates/srsync-cli/src/exit.rs` | `EXIT_AUTH = 5`, `map_net_error`, `map_abort_code` |
