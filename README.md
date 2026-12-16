# soteria_rsync

![Soteria](docs/data/Soteria.jpeg)

A modern rsync replacement in Rust over QUIC with Post-Quantum Cryptography (PQC).

The command is **`srsync`**. It synchronizes directory trees between machines (and locally),
sending only what changed, over an encrypted QUIC connection whose key exchange is hybrid
post-quantum (`X25519MLKEM768`) and whose identities are ML-DSA-65 keys by default. It runs on
Linux and macOS, needs no SSH, and is a single binary that is client, server and key tool.

> **Project status: implemented.** The README describes current client and daemon behavior;
> release artifacts and deployment settings still need to be prepared for your platform.

## Contents

1. [Why srsync](#1-why-srsync)
2. [Requirements and building](#2-requirements-and-building)
3. [Quick start](#3-quick-start)
4. [Concepts](#4-concepts)
5. [Creating and managing keys](#5-creating-and-managing-keys)
6. [Synchronizing files](#6-synchronizing-files)
7. [Progress, verbose output and statistics](#7-progress-verbose-output-and-statistics)
8. [Running srsync as a service](#8-running-srsync-as-a-service)
9. [Client configuration](#9-client-configuration)
10. [Exit codes](#10-exit-codes)
11. [Differences from rsync](#11-differences-from-rsync)
12. [Troubleshooting](#12-troubleshooting)
13. [Security notes](#13-security-notes)
14. [Building, testing and releasing](#14-building-testing-and-releasing)
15. [Documentation and license](#15-documentation-and-license)

---

## 1. Why srsync

| | rsync over SSH | srsync |
|---|---|---|
| Transport | One TCP stream; one lost packet stalls everything | QUIC: one stream per file or batch, no head-of-line blocking, survives a change of network |
| Many small files | One file after another on a single stream | Hundreds of files per stream, several streams at once |
| Changed large files | Fixed-size blocks found with a rolling checksum | Content-defined chunks (FastCDC) + BLAKE3; every file verified with a 256-bit hash |
| Encryption | Whatever your SSH negotiates | TLS 1.3, hybrid post-quantum key exchange always, no classical fallback |
| Authentication | SSH users and keys | One key per machine, fingerprints in `known_hosts` / `authorized_keys`; ML-DSA-65 by default |
| Dependencies | `ssh`, `sshd`, `rsync` on both ends | One self-contained binary |
| Feedback | `--progress`, `--stats` opt-in | Progress on by default; a statistics report that names the bottleneck |

`srsync` is **not** wire-compatible with rsync and does not implement every rsync option. See
[Differences from rsync](#11-differences-from-rsync).

---

## 2. Requirements and building

| | Linux | macOS |
|---|---|---|
| OS | x86_64 or aarch64; kernel 4.18 or newer for UDP segmentation offload | Apple Silicon or Intel; a currently supported macOS release |
| Rust | stable 1.88 or newer (`rustup`) | same |
| C toolchain | `sudo apt install build-essential cmake` or `sudo dnf install gcc gcc-c++ cmake` | `xcode-select --install` (Apple clang — not Homebrew GCC) |

```sh
git clone <repository-url> soteria_rsync
cd soteria_rsync
cargo build --release
sudo install -m 0755 target/release/srsync /usr/local/bin/srsync
srsync --version
```

The same binary must be installed on every machine that takes part in a sync. For development
builds, running the test suite, linting, coverage and release packaging, see
[Building, testing and releasing](#14-building-testing-and-releasing).

---

## 3. Quick start

Goal: push `~/photos` from a laptop to `/srv/backup/photos` on a server called
`nas.example.net`.

**On the server (Linux quick start; see section 8 for platform-specific service setup)**

```sh
# 1. A place for configuration and a key for the server
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin srsync
sudo install -d -o root -g srsync -m 0750 /etc/srsync
sudo install -d -o srsync -g srsync -m 0750 /srv/backup
sudo install -d -o srsync -g srsync -m 0700 /var/cache/srsync/backup
sudo srsync keygen -o /etc/srsync/host.key --name nas.example.net
sudo chown srsync:srsync /etc/srsync/host.key /etc/srsync/host.pub
#    → prints:  srsync-ml-dsa-65 SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4 nas.example.net

# 2. A configuration that exports the directory as module "backup"
sudo tee /etc/srsync/srsyncd.toml >/dev/null <<'EOF'
[server]
listen = "[::]:8730"
host_key = "/etc/srsync/host.key"
authorized_keys = "/etc/srsync/authorized_keys"
stream_window = "16M"

[[module]]
name = "backup"
path = "/srv/backup"
read_only = false
allow_delete = false
signature_cache = "/var/cache/srsync/backup"
allow = ["*"]
EOF
sudo chmod 0640 /etc/srsync/srsyncd.toml
sudo install -o root -g srsync -m 0640 /dev/null /etc/srsync/authorized_keys

# 3. Try it in the foreground first (Ctrl-C to stop); section 8 turns it into a service
sudo -u srsync srsync serve --config /etc/srsync/srsyncd.toml
```

**On the laptop**

```sh
# 4. A key for this machine
srsync keygen
#    → prints:  srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ alice@laptop
```

**On the server again** — authorize the laptop by pasting the line it printed:

```sh
# 5.
echo 'srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ alice@laptop' \
  | sudo tee -a /etc/srsync/authorized_keys
sudo chmod go-w /etc/srsync/authorized_keys
sudo pkill -HUP -x srsync          # or: sudo systemctl reload srsync
```

**On the laptop** — synchronize:

```sh
# 6.
srsync ~/photos/ nas.example.net:backup/photos/
```

The first connection shows the server's fingerprint and asks whether to trust it. Compare it
with the line printed in step 1, answer `y`, and the transfer starts with a live progress
display. Run the same command again: nothing is sent, because nothing changed.

---

## 4. Concepts

**Identity.** Every machine — client or server — has one signing key pair. The private key
stays on the machine (`identity.key` or `host.key`). The public part is represented by one line:

```
srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ alice@laptop
   algorithm                       fingerprint                          name
```

There are no usernames and no passwords. Access is granted to keys.

**Fingerprint.** `SHA256:` followed by the base64 of the SHA-256 hash of the public key. It is
safe to publish, to send by e-mail, and to read out over the phone. Trust decisions are made on
fingerprints only.

**Module.** A named directory that a server exports, like an rsync daemon module. Remote paths
always start with a module name. A client can never reach anything outside the modules it has
been allowed to use.

**Remote path.**

| You write | It means |
|---|---|
| `nas.example.net:backup/photos/` | host `nas.example.net`, module `backup`, path `photos/` inside it |
| `[2001:db8::10]:backup/photos/` | the same with an IPv6 address |
| `srsync://nas.example.net:9000/backup/photos/` | URL form; the only form with a port inside |
| `nas:backup/photos/` | `nas` is an alias from your [client configuration](#9-client-configuration) |
| `./notes:2026.txt`, `/data/x` | local paths (a `/` before the first `:`, or no `:`) |

Exactly one side of a command may be remote. Copies between two local paths work too.

**Rules for remote paths.** Three rules follow from the module model. They are part of how a
server confines its clients, so there is no option that switches them off. None of them applies
to local paths: `../photos/` or a symlinked directory on your own machine work as usual.

1. **`..` is refused, never resolved.** The part after the module name is relative to the
   module and cannot climb out of it. A `..` component anywhere in a remote path is a usage
   error (exit code 1), reported before anything is sent to the server:

   | You write | Result |
   |---|---|
   | `nas:backup/../etc`, `nas:backup/a/..` | error: `".." is not allowed in a remote path` |
   | `nas:/etc/passwd` | error: `remote paths start with a module name, not "/"` |
   | `nas:backup//a/./b/` | accepted; the same as `nas:backup/a/b/` (repeated `/` and `.` are dropped) |
   | `nas:backup`, `nas:backup/`, `nas:backup/.` | accepted; all three mean the contents of the module's root directory |

   `..` is rejected even where it would stay inside the module (`nas:backup/a/../b`). What
   `a/..` means depends on whether `a` is a symbolic link, which only the server can know, so
   `srsync` does not guess: write `nas:backup/b`.

2. **Symbolic links in a remote path are never followed.** The server walks a remote path one
   component at a time and stops at a symbolic link, even when the link points to a place
   inside the same module. If `current` on the server is a link to `releases/42`:

   | You write | Result |
   |---|---|
   | `nas:www/current/` or `nas:www/current/index.html` | error (exit code 3): `www/current: not a directory (symbolic links are not followed)` |
   | `nas:www/releases/42/` | works: name the real directory |
   | `srsync nas:www/current .` (pull, no trailing slash) | copies the link itself, as a link |
   | `srsync build.tar nas:www/current` (push of one file, no trailing slash) | replaces the link with the file; nothing is written through the link |

   Symbolic links *inside* the tree being transferred are not affected: they are copied as
   links, in both directions. The directory that the administrator configured as the module's
   `path` may itself be, or lie behind, a symbolic link; that one is followed, because the
   administrator chose it ([section 8.1](#81-server-configuration-file)).

3. **The module's root directory belongs to the server's administrator.** A client can fill
   it, but cannot delete, rename or replace it, and cannot change its permissions, owner,
   timestamps or extended attributes. `srsync -a photos/ nas:backup/` therefore copies
   everything in `photos/` but leaves the permissions and owner of the module's directory as
   the administrator set them; only its modification time moves, as it does for any directory
   that gains or loses entries. `--delete` empties the root directory of what is not in the
   source but never removes the directory itself. Everything below the root is handled
   normally. To have a directory's own permissions and times reproduced, synchronize it into
   the module as an entry: `srsync -a photos nas:backup/` creates `backup/photos` with the
   metadata of `photos`.

**Direction.** *Push* = local source, remote destination. *Pull* = remote source, local
destination. The options and the output are the same for both.

---

## 5. Creating and managing keys

### 5.1 Create the key of a client

```sh
srsync keygen
```

```
Generated ML-DSA-65 identity
  private key   /home/alice/.config/srsync/identity.key   (mode 0600 — never share this file)
  public line   /home/alice/.config/srsync/identity.pub

srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ alice@laptop

Send the line above to the administrator of each server you want to use.
```

| Option | Meaning |
|---|---|
| `--algo ml-dsa-65` | Default. Post-quantum signature key (FIPS 204) |
| `--algo ed25519` | Classical key: smaller and slightly faster handshake, not quantum-safe |
| `-o, --output FILE` | Write the private key to `FILE` and the public line to the same path with `.pub` instead of `.key` |
| `--name NAME` | The label in the public line (default `user@hostname`); letters, digits and `. _ @ + -` |
| `--force` | Overwrite an existing key (the old identity is lost; every server must be told the new line) |

The client key lives in `~/.config/srsync/` (or `$XDG_CONFIG_HOME/srsync/`) on Linux and macOS
alike. Use a different key for one command with `-I FILE`, or per server in the
[client configuration](#9-client-configuration).

### 5.2 Create the key of a server

```sh
sudo srsync keygen -o /etc/srsync/host.key --name nas.example.net
```

This writes `/etc/srsync/host.key` (private) and `/etc/srsync/host.pub` (public line). If the
service runs as a dedicated account (recommended, [section 8](#8-running-srsync-as-a-service)),
give that account the key:

```sh
sudo chown srsync:srsync /etc/srsync/host.key /etc/srsync/host.pub
sudo chmod 0600 /etc/srsync/host.key
```

Publish the public line (`cat /etc/srsync/host.pub`) to your users so they can verify it on
first connection.

### 5.3 Look at a key

```sh
srsync key show                          # this machine's public line
srsync key show -f /etc/srsync/host.key  # a specific key
srsync key scan nas.example.net          # ask a running server for its public line
```

`key scan` only *displays* what the server presents; it does not trust it.

### 5.4 Authorize a client on a server

The server's `authorized_keys` file contains one public line per client that may connect:

```
# /etc/srsync/authorized_keys
srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ alice@laptop
srsync-ed25519   SHA256:D6sEyTsj3JLouVijguPrvPo3K0GWv+TL1O64LKEYGiM  ci-runner
```

Add a client either by appending its line with an editor, or with the helper, which validates
the line and refuses duplicates:

```sh
sudo srsync key authorize --file /etc/srsync/authorized_keys \
  'srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ alice@laptop'
sudo srsync key authorize --file /etc/srsync/authorized_keys --expires 2027-12-31 \
  'srsync-ml-dsa-65 SHA256:La9YBln9Qj3K1co07ATjOcmJqLaUvfrtKO0GHfdSxGQ temporary-build'
sudo systemctl reload srsync             # Linux
sudo launchctl kill SIGHUP system/com.vigilans.srsync   # macOS
```

* The **name** at the end of the line (`alice@laptop`) is what the `allow = [...]` lists of the
  modules refer to, and what appears in the server log. Names must be unique in the file.
* The file must be owned by root (or the service account) and must not be writable by group or
  others; the server refuses to start otherwise.
* `--expires YYYY-MM-DD` adds a UTC expiration date. An expired line remains in the file but is
  rejected during authentication; use `key revoke NAME` to remove it.
* `key revoke NAME --file FILE` atomically removes a key while preserving the file's owner and
  safe permissions. Reload the daemon to withdraw active access immediately.
* Being in `authorized_keys` lets a key *connect*. What it may *access* is decided per module
  ([section 8.1](#81-server-configuration-file)).

### 5.5 Trust a server on a client

The client keeps the fingerprints of servers it trusts in `~/.config/srsync/known_hosts`. There
are three ways to fill it.

**Interactively (trust on first use).** The first time you connect:

```
The authenticity of host 'nas.example.net:8730' cannot be established.
Its identity is:  srsync-ml-dsa-65 SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4
Trust this host and remember it? [y/N]
```

Compare the fingerprint with the one the administrator gave you before answering `y`.

**In advance (recommended for anything automated).**

```sh
srsync key trust nas.example.net 'SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4'
```

**Per command**, without touching `known_hosts`:

```sh
srsync --host-fingerprint 'SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4' src/ nas.example.net:backup/
```

In scripts and cron jobs there is nobody to answer the question, so an unknown server is an
error (exit code 5) that prints the exact `srsync key trust …` command to run. Trust a server
explicitly with `srsync key trust` before running unattended jobs.

**If a server's key changes** you get

```
HOST KEY MISMATCH for nas.example.net:8730
  expected  SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4
  received  SHA256:oEKuPhhNn3S/zybQQuReRYFDoqsA++E1QZawC5t8TZM
Someone may be intercepting the connection, or the server was re-keyed.
```

and nothing is transferred. If the change is legitimate:

```sh
srsync key forget nas.example.net
srsync key trust  nas.example.net 'SHA256:…new fingerprint…'
```

### 5.6 Rotate or revoke keys

| Task | Steps |
|---|---|
| Revoke a client | `sudo srsync key revoke NAME --file /etc/srsync/authorized_keys`, then reload the service. Running sessions of that key are stopped |
| Replace a client key | `srsync keygen --force` on the client; replace its line on every server; reload |
| Replace a server key | `srsync keygen -o /etc/srsync/host.key --force`; restart the service; every client runs `key forget` + `key trust` |
| Require post-quantum client keys | `min_identity = "ml-dsa-65"` in the server configuration (the default for new configurations) |
| Expire a client key | Add `--expires YYYY-MM-DD` to `srsync key authorize`; keys are rejected after that UTC date |

### 5.7 Files and permissions

| File | Where | Mode | Contains |
|---|---|---|---|
| `identity.key` | `~/.config/srsync/` | `0600` | Client private key (PKCS#8 PEM). Never copy it to another machine; generate one key per machine |
| `identity.pub` | `~/.config/srsync/` | `0644` | Client public line |
| `known_hosts` | `~/.config/srsync/` | `0644` | Servers this client trusts |
| `host.key` | `/etc/srsync/` | `0600` | Server private key |
| `host.pub` | `/etc/srsync/` | `0644` | Server public line |
| `authorized_keys` | `/etc/srsync/` | `0644` | Clients this server accepts |

Private keys are not passphrase-protected in this version; protect them with file permissions
and disk encryption.
The client warns if `known_hosts` is writable by group or others; remove those permissions with
`chmod go-w ~/.config/srsync/known_hosts`.

---

## 6. Synchronizing files

### 6.1 Synopsis

```
srsync [OPTIONS] SRC... DEST
srsync ls HOST:[MODULE[/PATH]]
```

A trailing slash on a **source** means "the contents of", exactly as in rsync:

| Command | Result |
|---|---|
| `srsync photos/ nas:backup/photos/` | The contents of `photos` land in `backup/photos` |
| `srsync photos nas:backup/` | Creates `backup/photos/…` |
| `srsync a.txt b.txt docs/ nas:backup/misc/` | `misc/a.txt`, `misc/b.txt` and the contents of `docs` |
| `srsync report.pdf nas:backup/2026-report.pdf` | Copies one file under a new name |

### 6.2 What happens by default

Without any option, `srsync` already does what most people want:

* recurses into directories;
* copies symbolic links as links, preserves permissions and modification times;
* skips files whose size and modification time are unchanged;
* sends only the changed parts of files that exist on both sides;
* replaces each file atomically, after verifying a BLAKE3 hash of its content;
* keeps partially transferred large files so that an interrupted run can resume;
* shows progress when run in a terminal and prints a two-line summary.

It never deletes anything on the destination unless you pass `--delete`.

### 6.3 Examples

```sh
# Push a directory, preserving owners and groups as well (run as root on both ends for that)
srsync -a /var/www/ web1:sites/www/

# Pull a directory from a server
srsync nas:backup/photos/ ~/restore/photos/

# Mirror: make the destination identical, deleting what no longer exists in the source
srsync --delete ~/projects/ nas:backup/projects/

# See what a mirror would do, without doing it
srsync -n -i --delete ~/projects/ nas:backup/projects/

# Slow or metered link: compress, and never use more than 2 MiB/s
srsync -z --bwlimit 2M ~/Documents/ nas:backup/documents/

# Skip build products and VCS data
srsync --exclude 'target/' --exclude '.git/' --exclude '*.o' ~/src/ nas:backup/src/

# Only C sources and headers
srsync --include '*/' --include '*.c' --include '*.h' --exclude '*' ~/src/ nas:backup/c-only/

# Compare by content instead of size and time (slower, reads every file on both sides)
srsync -c /etc/ nas:backup/etc/

# Many small files on a fast network: more parallel streams
srsync -j 32 ~/maildir/ nas:backup/maildir/

# Unreliable network: try again up to five times, resuming where the last attempt stopped
srsync --retries 5 ~/video/ nas:backup/video/

# macOS: keep extended attributes (Finder tags, resource forks)
srsync -X ~/Pictures/ nas:backup/pictures/

# Local copy
srsync ~/photos/ /mnt/usb/photos/

# List what a server offers to you, then a directory
srsync ls nas:
srsync ls nas:backup/photos/
```

### 6.4 Options

**Selection and comparison**

| Option | Default | Effect |
|---|---|---|
| `-r, --recursive` / `--no-recursive` | on | Descend into directories |
| `-c, --checksum` | off | Decide by content hash instead of size and modification time |
| `--size-only` | off | Decide by size only |
| `--modify-window NS` | 0 | Treat modification times within `NS` nanoseconds as equal (e.g. `2000000000` for FAT volumes) |
| `-u, --update` | off | Skip files that are newer on the destination |
| `--ignore-existing` | off | Never touch files that already exist on the destination |
| `--existing` | off | Never create new files on the destination |
| `--min-size SIZE`, `--max-size SIZE` | — | Skip files smaller / larger than `SIZE` |
| `--exclude PATTERN`, `--include PATTERN` | — | Filter rules ([6.5](#65-filter-rules)) |
| `--exclude-from FILE`, `--include-from FILE` | — | Read rules from a file, one per line |
| `-x, --one-file-system` | off | Do not cross mount points in the source |

**What is preserved**

| Option | Default | Effect |
|---|---|---|
| `-a, --archive` | off | Everything below that matters for backups: recursion, links, permissions, times, group, owner |
| `-l, --links` / `--no-links` | on | Copy symbolic links as links (`--no-links`: skip them) |
| `-p, --perms` / `--no-perms` | on | Permission bits |
| `-t, --times` / `--no-times` | on | Modification times (nanosecond precision) |
| `-o, --owner` | off | Owner. Needs root on the receiving side |
| `-g, --group` | off | Group |
| `--numeric-ids` | off | Transfer uid/gid numbers as they are instead of matching users and groups by name |
| `-X, --xattrs` | off | Extended attributes |
| `--xattr-namespace NAMESPACE` | `user` | Repeat to allow additional namespaces when receiving with `-X` |
| `--preserve-suid` | off | Preserve setuid/setgid bits when receiving; the server additionally requires module `allow_suid = true` for pushes |
| `-H, --hard-links` | off | Hard links |

Device files, FIFOs and sockets are skipped with a notice. ACLs and sparse-file layout are not
preserved.

**How data is transferred**

| Option | Default | Effect |
|---|---|---|
| `-z, --compress` | off | Compress file data with zstd (already-compressed formats are detected by suffix and skipped) |
| `--compress-level N` | 3 | zstd level, 1 (fastest) to 19 |
| `--skip-compress LIST` | built-in list | Additional comma-separated suffixes that should not be compressed |
| `-W, --whole-file` | off (on for local copies) | Always send whole files; do not look for unchanged parts |
| `--no-whole-file` | | Use the delta algorithm; disables the local whole-file copy shortcut |
| `-j, --jobs N` | 8 | Number of files (or batches of small files) in flight at once, 1–64 |
| `--io-threads N` | min(2 × CPUs, 16) | Threads that scan and compare directories |
| `--bwlimit RATE` | unlimited | Maximum transfer rate in bytes per second; `K`, `M`, `G` suffixes |
| `--partial` / `--no-partial` | on | Keep interrupted files (as `.NAME.srsync-partial`) to resume later |
| `--signature-cache PATH` | off | Cache receiver-side delta signatures; use a private, persistent directory |
| `--fsync` | off | Force every file and directory to stable storage before reporting success |
| `--mkpath` | off | Create all missing parent directories of the destination |
| `--safe-links` | off | Skip received symlinks whose targets are absolute or escape the receiving root |
| `-n, --dry-run` | off | Change nothing; report what would be done |

**Deleting**

| Option | Default | Effect |
|---|---|---|
| `--delete` | off | Remove destination entries that do not exist in the source. Runs after all transfers have succeeded |
| `--delete-excluded` | off | Also remove destination entries that match an exclude rule |
| `--max-delete N` | unlimited | If more than `N` entries would be removed, remove none and exit with code 25 |

Safety rules that cannot be switched off: nothing is deleted if any part of the source could not
be read; nothing outside the destination directory is ever touched; a server only honors
`--delete` on modules configured with `allow_delete = true`, and the server's `max_delete` module
limit takes precedence over a larger client value. Append-only modules refuse overwrites and
deletions, even if a client asks for `--delete`.

**Connection**

| Option | Default | Effect |
|---|---|---|
| `--port N` | 8730 | UDP port of the server |
| `-I, --identity FILE` | `~/.config/srsync/identity.key` | Private key to authenticate with |
| `--known-hosts FILE` | `~/.config/srsync/known_hosts` | Trust store to use |
| `--host-fingerprint FPR` | — | Accept exactly this server key and no other |
| `--require-pq-host` | off | Refuse an Ed25519 server identity; require ML-DSA-65 |
| `--connect-timeout SECS` | 10 | Give up connecting after this long (per address) |
| `--timeout SECS` | 30 | Give up when the connection has been silent this long |
| `--retries N` | 0 | Start over after a connection failure, up to `N` times |
| `--congestion cubic\|bbr` | cubic | Congestion control algorithm; try `bbr` on lossy long-distance links |
| `--stream-window SIZE` | adaptive (16 MiB minimum) | QUIC per-stream receive window, 8–256 MiB; larger values help a single large file on high-RTT links |
| `-4`, `-6` | — | Use only IPv4 / only IPv6 |

**Reporting** — see [section 7](#7-progress-verbose-output-and-statistics)

| Option | Default | Effect |
|---|---|---|
| `--progress[=auto\|bar\|plain\|json\|off]` | `auto` | Progress display |
| `--no-progress` | | Same as `--progress=off` |
| `--progress-interval SECS` | 5 | How often `plain` and `json` progress is printed |
| `-v`, `-vv`, `-vvv` | | Increasing detail |
| `-q, --quiet` | | Errors only |
| `-i, --itemize-changes` | off | One line per changed entry |
| `--stats[=text\|json]` | off | Full statistics report at the end |
| `--stats-file FILE` | — | Also write the statistics as JSON to `FILE` |
| `--debug LIST` | — | Trace selected areas: `auth,net,proto,scan,compare,delta,xfer,fs,filter,delete,stats` or `all` |
| `--log-file FILE` | — | Write a complete debug log to `FILE` |
| `--log-format text\|json` | text | Format of the log file |
| `--color auto\|always\|never` | auto | Colors; `NO_COLOR` is honored |

Sizes accept `K`, `M`, `G`, `T` (multiples of 1024). An option that `srsync` does not know is an
error — it is never silently ignored.

### 6.5 Filter rules

Rules are checked in the order given on the command line; **the first rule that matches wins**;
a path that matches no rule is included.

| Pattern | Matches |
|---|---|
| `*.o` | Any file or directory whose name ends in `.o`, at any depth |
| `/build` | `build` at the top of the transfer only |
| `cache/` | Directories named `cache` (not files) |
| `docs/**/*.pdf` | PDF files anywhere below a `docs` directory |
| `?`, `[a-z]` | One character; one character from a set |

`*` does not cross a `/`; `**` does. An excluded directory is not entered at all. With
`--delete`, excluded entries on the destination are left alone unless `--delete-excluded` is given.

### 6.6 Interrupted transfers

Press Ctrl-C once to stop cleanly: the statistics gathered so far are printed and large files in
flight are kept as hidden `.NAME.srsync-partial` files next to their destination. Run the same
command again and only the missing parts are sent. The same happens after a network failure, a
crash or a reboot. Partial files are removed automatically once their file has been completed.

---

## 7. Progress, verbose output and statistics

### 7.1 Progress (on by default)

In a terminal, `srsync` shows a live display on stderr:

```
 Scanning   1,204,331 entries · 412.6 GiB                                        [source, 4.1 s]
 Syncing    ━━━━━━━━━━━━━━━━━━╸─────────  63%  260.1 / 412.6 GiB   1.21 GiB/s   eta 02:07
            758,112 / 1,204,331 files · 5,870 sent · 21 deleted · wire 11.6 MiB/s ↑ · 0 errors
   ⠹ vm/images/build-07.qcow2              3.1 / 8.0 GiB   38%   delta 92% matched
   ⠼ photos/2026/12/IMG_8841.CR3          18.2 / 31.0 MiB  58%
   ⠴ 212 small files                       1.9 / 3.7 MiB   51%
```

* The bar counts **source bytes known to be in sync** — skipped because unchanged, matched
  against existing data, or actually sent. That is why it can advance at gigabytes per second
  over a slow link.
* `wire` is what the network is really carrying.
* The percentage and ETA appear once the source has been scanned completely; until then the
  total is still growing.
* The lower lines are the largest transfers in flight.

| Mode | Use |
|---|---|
| `--progress=auto` (default) | `bar` in a terminal; nothing when output is redirected (cron, pipes) |
| `--progress=bar` | Force the live display |
| `--progress=plain` | One line every few seconds — good for log files and CI |
| `--progress=json` | One JSON object per line on stderr — for programs |
| `--progress=off`, `--no-progress`, `-q` | No progress |

```
[00:01:35] 63% 260.1/412.6 GiB  1.21 GiB/s  wire 11.6 MiB/s  758112/1204331 files  eta 00:02:07
```

### 7.2 Verbose output

| Flag | You get |
|---|---|
| *(none)* | Progress, warnings and errors, a two-line summary |
| `-i` | One line per entry that was created, changed or deleted |
| `-v` | `-i` plus connection details and phase timings |
| `-vv` | Every decision and its reason — including why a file was *not* transferred; per-file transfer details; log messages from the server |
| `-vvv` | Protocol frames, stream lifecycle, queue depths and QUIC path statistics every second |
| `--debug=delta,net` | Full tracing for chosen areas only, at any `-v` level |
| `--log-file run.log` | Everything at debug level in a file, without cluttering the terminal |

```
$ srsync -v photos/ nas:backup/photos/
connected nas.example.net:8730 [2001:db8::10]  TLS 1.3 · X25519MLKEM768 · host ml-dsa-65 SHA256:X32wA+Mo…  handshake 212 ms · rtt 41 ms
<f+++++++++ 2026/12/IMG_8841.CR3
<f.st...... albums/index.db
.d..t...... 2026/12/
cL+++++++++ latest -> 2026/12
*deleting   tmp/export.log
```

The itemized format is rsync's:

```
YXcstpoguax path
│││││││││││
││└┴┴┴┴┴┴┴┴─ what changed: c content · s size · t time · p permissions · o owner · g group · x xattrs
│└────────── type: f file · d directory · L symlink · S special
└─────────── < sent · > received · c created · h hard link · . only attributes changed · * message
```

`+++++++++` marks a new entry.

```
$ srsync -vv …
decide  2026/12/IMG_8841.CR3   new, 31.0 MiB                         → whole
decide  albums/index.db        mtime differs (dest older by 3d 2h)   → delta (avg chunk 16 KiB, basis 5,112 chunks)
decide  albums/cover.jpg       up to date
xfer    albums/index.db        delta: 80.1 MiB matched (97.4%) · 2.1 MiB literal → 0.6 MiB zstd · 0.41 s
```

Every log line of a run carries a short session id that also appears in the server's log, so
both sides of a problem can be matched up. If a run dies of a connection, protocol or I/O
failure, the last few thousand debug records are saved automatically and their path is printed
— you do not have to reproduce the failure with `-vvv`.

### 7.3 Statistics

Every run ends with two lines:

```
sent 2.19 GiB · received 14.3 MiB · 12.2 MiB/s on the wire · 6,102 files transferred · 25 deleted · 0 errors
total size 412.6 GiB · speedup 187.5× · 3m 12s
```

`--stats` prints the full report (the figures below illustrate the layout):

```
════════════════════════════════ srsync statistics ════════════════════════════════
Result        completed · 0 errors · 0 warnings                              exit 0
Session       3f9a1c07 · push · laptop → nas.example.net:8730 [backup/photos]
Elapsed       3m 12.4s   connect 0.21s · scan 4.1s · transfer 3m 05s · delete 0.2s · finalise 2.9s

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
  UDP buffers    rx 8 MiB / 8 MiB requested · tx 8 MiB / 8 MiB requested · kernel drops 0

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

How to read it:

| Line | Meaning |
|---|---|
| **speedup** | Size of the whole source tree divided by the bytes that crossed the network. The same figure rsync calls "speedup" |
| **transfer speedup** | Size of the files that needed work divided by the bytes on the wire: the gain from the delta algorithm and compression alone |
| **time saved** | How much longer a plain copy of everything would have taken at the network speed that was actually achieved |
| **matched by delta** | Data that was already on the destination and was reused instead of being sent |
| **overhead** | Share of network bytes that were not file data: file list, signatures, QUIC and TLS |
| **Pipeline** | For each stage, the share of time spent working (`busy`), waiting for input (`wait-in`) and waiting for the next stage (`wait-out`). A stage that is mostly `wait-out` is being held back by what follows it |
| **Bottleneck** | The conclusion drawn from the pipeline and network figures, with the options most likely to help |
| **datagrams … per call** | How many UDP packets each system call carried. Low values on Linux mean segmentation offload is not working |

`--stats=json` prints the same data as JSON; `--stats-file run.json` writes the JSON to a file
whatever else is displayed — handy for dashboards and for comparing runs. When a run is
interrupted or fails, the report is still printed with what was collected.
When a local regular file is installed through the fast path, the `Files` section also reports
`Local fast copies`; the JSON includes `local_copy_files`. The UDP buffer line reports the actual
kernel grant, and Linux includes the socket's `/proc/net/udp` drop count where available.
Configured signature caches report `Signature cache hits` in text and `signature_cache_hits` in
JSON. Cache population reads are included in receiver disk and hash statistics.

---

## 8. Running srsync as a service

The server is `srsync serve`. It listens on **UDP port 8730**, authenticates every client by its
key, and gives each key access to the modules listed for it.

### 8.1 Server configuration file

`/etc/srsync/srsyncd.toml`:

```toml
[server]
listen = "[::]:8730"                   # UDP address; "[::]" also accepts IPv4
host_key = "/etc/srsync/host.key"
authorized_keys = "/etc/srsync/authorized_keys"
min_identity = "ml-dsa-65"             # default; use "any" only if Ed25519 client keys are needed
congestion = "cubic"                    # cubic | bbr
stream_window = "16M"                   # per-stream QUIC window; 8M..256M
log_level = "info"                     # error | warn | info | debug | trace
log_format = "text"                    # text | json

[limits]
max_sessions = 64
max_sessions_per_key = 8
max_streams_per_session = 32
idle_timeout = "60s"
max_bw_per_session = "50M"             # optional; bytes per second
max_handshakes = 32                     # concurrent QUIC handshakes
per_ip_rate = 10                        # new validated connections per second
per_ip_burst = 20                       # token-bucket burst size

[[module]]
name = "backup"                        # first component of remote paths: host:backup/...
path = "/srv/backup"
comment = "Nightly backups"
read_only = false                      # defaults to true
allow_delete = false                   # defaults to false
max_delete = 1000                      # optional server-enforced cap per push
owner = "daemon"                       # force receiver ownership to the srsync service account
allow_suid = false                     # default: strip setuid/setgid bits
xattr_namespaces = ["user"]            # default; allow only these namespaces
symlinks = "safe"                      # keep | safe | refuse; safe is the writable-module default
append_only = false                    # true refuses overwrites and deletions
max_file_size = "1T"                   # optional receiver-side size cap
max_partial_age = "720h"               # optional age limit for resumable partials
signature_cache = "/var/cache/srsync/backup" # optional receiver-side delta-signature cache
allow = ["alice@laptop", "ci-runner"]  # key names from authorized_keys; ["*"] means all keys

[[module]]
name = "media"
path = "/srv/media"
read_only = true
allow = ["*"]
```

Only `[server]` with `host_key` and `authorized_keys`, and at least one `[[module]]` with `name`,
`path` and a non-empty `allow` list, are required. The sample shows the current defaults and
optional settings. Unknown keys are errors, and `limits.max_bw_total` is explicitly rejected
until a shared cross-session bandwidth bucket is implemented. The former `listen = ["…"]`,
`max_connections`, `require_address_validation`, `shutdown_grace`, `forward_logs`, and old
`[limits]` keys are not supported; remove them when upgrading. The config must be owned by root or
the service account and must not be group/other-writable. Check a file without starting the server:

```sh
srsync serve --config /etc/srsync/srsyncd.toml --check
```

**Module policy reference:** `read_only` defaults to `true`; set it to `false` for a writable
module. `allow_delete` defaults to `false`, and `max_delete` is an optional hard server-side cap
even when a client supplies a larger `--max-delete`. `append_only = true` skips existing
non-directory entries, allows adding children to existing directories, disables deletion, and
rejects `--delete`. `max_file_size` caps source entries and incoming file
streams; `max_partial_age` removes older hidden resume files during a scan. These size values use
binary `K`, `M`, `G`, or `T` suffixes; durations accept milliseconds, seconds, minutes, or hours.

`owner` accepts `"daemon"` (the default, force the daemon account's UID/GID) or `"keep"` (retain
the sender's IDs where the daemon's OS permissions allow it). `force_uid` and `force_gid` override
those mapped IDs. `allow_suid` defaults to `false` and strips setuid/setgid bits; enable it only for
a trusted module and prefer a `nosuid` mount. `symlinks` is `"keep"`, `"safe"`, or `"refuse"`; the
default is `"safe"` for writable modules and `"keep"` for read-only modules. `xattr_namespaces`
defaults to `["user"]`; on macOS, where xattrs do not have Linux namespaces, `user` means all
extended attributes. Every wildcard `allow = ["*"]` is printed with the resolved authorized key
names in `serve --check` output.

The per-IP settings `per_ip_rate` and `per_ip_burst` are new-connection tokens per second and the
token-bucket burst size; `max_handshakes` limits concurrent QUIC handshakes. All default to
positive bounded values. `max_bw_total` is rejected rather than silently ignored because shared
cross-session bandwidth limiting is not implemented.

How a server treats the paths of a module (the client's view is in
[section 4](#4-concepts), "Rules for remote paths"):

* **`path` is yours.** It is the only path the server ever follows symbolic links in: it may be
  a link, or lie behind one, and is resolved when a session starts. If you repoint such a link,
  sessions that are already running stay in the directory they opened.
* **Paths from clients are confined to it.** `..` is rejected, an absolute path cannot be
  expressed, and no symbolic link is followed on a client's behalf — not in the path of a
  request, not while walking a tree, and also not when the link's target is inside the module.
  A layout such as `current -> releases/42` therefore cannot be addressed through the link;
  clients must name `releases/42`, or you export the target as a module of its own.
* **The root directory keeps your settings.** Clients can create, change and (with
  `allow_delete`) remove everything *in* the module's directory, but they cannot delete, rename
  or replace the directory itself, nor change its permissions, owner, timestamps or extended
  attributes. Create it with the owner and mode you want before the first transfer.

The server reads and writes files **as the account it runs as**. Run it as a dedicated, unprivileged
service account; do not run it as root. The default `owner = "daemon"` forces pushed ownership to
that account, even when the daemon has broader privileges. `owner = "keep"` preserves the sender's
numeric IDs only when the daemon's OS permissions permit it; `force_uid` and `force_gid` can set
specific receiving IDs. Choose deliberately: a non-root daemon cannot generally chown to another
user.

| Run as | When |
|---|---|
| A dedicated account that owns the module directories (recommended) | Backups, mirrors, drop boxes |
| Your own account | A personal machine; use `owner = "keep"` only if you need the sender's IDs |

### 8.2 Linux (systemd)

```sh
# 1. Service account and directories
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin srsync
sudo install -d -o root   -g srsync -m 0750 /etc/srsync
sudo install -d -o srsync -g srsync -m 0750 /srv/backup
sudo install -d -o srsync -g srsync -m 0700 /var/cache/srsync/backup

# 2. Server key (section 5.2), empty client list, configuration (section 8.1)
#    Skip keygen if you already created the key in the quick start; it refuses to overwrite.
sudo srsync keygen -o /etc/srsync/host.key --name "$(hostname -f)"
sudo chown srsync:srsync /etc/srsync/host.key /etc/srsync/host.pub
sudo install -o root -g srsync -m 0640 /dev/null /etc/srsync/authorized_keys
sudoedit /etc/srsync/srsyncd.toml
sudo -u srsync srsync serve --config /etc/srsync/srsyncd.toml --check

# 3. Unit file
sudo install -m 0644 contrib/systemd/srsync.service /etc/systemd/system/srsync.service
sudo install -m 0644 contrib/sysctl.d/90-srsync.conf /etc/sysctl.d/90-srsync.conf
sudo sysctl --system
sudoedit /etc/systemd/system/srsync.service      # ReadWritePaths for writable modules and signature caches
sudo systemctl daemon-reload
sudo systemctl enable --now srsync

# 4. Verify
systemctl status srsync
journalctl -u srsync -f
srsync key scan localhost
```

`contrib/systemd/srsync.service`:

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
ReadWritePaths=/srv/backup /var/cache/srsync/backup

[Install]
WantedBy=multi-user.target
```

Notes:

* `ProtectSystem=strict` makes the whole file system read-only for the service except the
  `ReadWritePaths`. Writable modules and configured `signature_cache` directories must be listed
  there or cache writes and transfers fail with "Read-only file system".
* `ProtectHome=yes` hides `/home`, `/root` and `/run/user`. To export a directory below `/home`,
  change it to `ProtectHome=no` (or `read-only` for download-only modules).
* The supplied unit runs as the dedicated account and drops all capabilities. Do not remove
  `User=`/`Group=` or run the daemon as root to preserve file owners; use the module's `owner`,
  `force_uid` and `force_gid` policy instead.
* Mount backup filesystems with `nosuid,nodev` where practical. The receiver strips setuid/setgid
  bits by default; `allow_suid = true` is a deliberate module-level exception.
* **Per-user service:** copy the unit to `~/.config/systemd/user/`, remove `User=`, `Group=`
  and the `Protect*` lines, point `--config` at a file in your home directory, then
  `systemctl --user enable --now srsync` and `loginctl enable-linger "$USER"` so it runs while
  you are logged out.

### 8.3 macOS (launchd)

```sh
# Use an existing dedicated local service account; the plist defaults to _srsync.
# 1. Directories, server key, client list, configuration
sudo install -d -o root -g wheel -m 0750 /etc/srsync
sudo install -d -o _srsync -m 0750 /srv/backup
sudo srsync keygen -o /etc/srsync/host.key --name "$(hostname)"
sudo chown _srsync /etc/srsync/host.key
sudo chmod 0600 /etc/srsync/host.key
sudo install -o root -g wheel -m 0644 /dev/null /etc/srsync/authorized_keys
sudoedit /etc/srsync/srsyncd.toml
sudo chown root:wheel /etc/srsync/srsyncd.toml
sudo chmod 0644 /etc/srsync/srsyncd.toml
sudo -u _srsync srsync serve --config /etc/srsync/srsyncd.toml --check

# 2. Launch daemon
sudo install -o root -g wheel -m 0644 contrib/launchd/com.vigilans.srsync.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.vigilans.srsync.plist
sudo launchctl enable system/com.vigilans.srsync

# 3. Verify
sudo launchctl print system/com.vigilans.srsync | head -20
tail -f /var/log/srsync.log
srsync key scan localhost
```

`contrib/launchd/com.vigilans.srsync.plist`:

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

Notes:

* `UserName` is the account the server runs as. Ensure `_srsync` exists or replace it with an
  existing dedicated, unprivileged account that owns the module directories. The host private key
  must be owned by that account and mode `0600`; config and `authorized_keys` may be root-owned and
  readable, but must not be group/other-writable. Do not run the daemon as root.
* **Full Disk Access.** macOS blocks background programs from Desktop, Documents, Downloads,
  external and network volumes. If a module lives there, add `/usr/local/bin/srsync` under
  *System Settings → Privacy & Security → Full Disk Access*. The symptom otherwise is
  `Operation not permitted` in the log.
* **Firewall.** If the macOS firewall is on, allow incoming connections for `srsync` when
  prompted, or under *System Settings → Network → Firewall → Options*.
* Stop and remove: `sudo launchctl bootout system/com.vigilans.srsync`.
* Restart after changing the plist: `bootout`, then `bootstrap` again.
* Reload keys and modules: `sudo launchctl kill SIGHUP system/com.vigilans.srsync`.
* **Per-user agent:** put the plist (without `UserName`) in `~/Library/LaunchAgents/` and use
  `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.vigilans.srsync.plist`.

### 8.4 Firewall

Open **UDP** 8730 (not TCP) towards the server.

```sh
sudo ufw allow 8730/udp                                                          # Ubuntu / Debian
sudo firewall-cmd --permanent --add-port=8730/udp && sudo firewall-cmd --reload  # Fedora / RHEL
sudo nft add rule inet filter input udp dport 8730 accept                        # plain nftables
```

On a home router or cloud security group, forward or allow UDP 8730 as well. Some networks
block or throttle UDP other than DNS; `srsync key scan HOST` from the client side tells you
quickly whether the server is reachable.

### 8.5 Kernel tuning

QUIC runs over UDP and benefits from large socket buffers. `srsync` asks for 8 MiB in each
direction and emits a one-time warning when either granted buffer is below half that request.
The final statistics show requested and granted sizes; Linux also reports the socket's kernel
drop count when `/proc/net/udp` is readable.

```sh
# Linux
printf 'net.core.rmem_max = 16777216\nnet.core.wmem_max = 16777216\n' | sudo tee /etc/sysctl.d/90-srsync.conf
sudo sysctl --system

# macOS (check first; not persistent across reboots)
sysctl kern.ipc.maxsockbuf
sudo sysctl -w kern.ipc.maxsockbuf=16777216
```

Apply this on both ends for multi-gigabit transfers. It is not needed for correctness.

### 8.6 Day-to-day operation

| Task | Linux | macOS |
|---|---|---|
| Start / stop | `sudo systemctl start\|stop srsync` | `sudo launchctl bootstrap\|bootout system …` |
| Reload keys, modules and limits without dropping transfers | `sudo systemctl reload srsync` | `sudo launchctl kill SIGHUP system/com.vigilans.srsync` |
| Logs | `journalctl -u srsync` | `/var/log/srsync.log` |
| More detail | `log_level = "debug"` + reload | same |
| Is it up? | `srsync key scan HOST` | same |
| Upgrade | Replace `/usr/local/bin/srsync`, `sudo systemctl restart srsync` | Replace the binary, `sudo launchctl kickstart -k system/com.vigilans.srsync` |

A reload applies changes to `authorized_keys`, modules and limits. Changing `listen` or the host
key needs a restart. If a reloaded file contains an error, the server keeps the previous
configuration and logs the problem. On stop or restart, running transfers get up to 30 seconds to
finish; the daemon then cancels remaining sessions. Interrupted clients can run the command again
and resume.

The daemon emits a small set of audit records (it does not yet include paths, peer addresses, or
transfer totals):

```
INFO srsync::audit key=alice@laptop session_id=3 authenticated session started
INFO srsync::audit key=alice@laptop module=backup session_id=3 direction=Push sync session authorized
INFO srsync::audit key=alice@laptop session_id=3 authenticated session ended
```

### 8.7 Upgrading the executable and restarting the service

After building a new release binary (`cargo build --release`), install it over `/usr/local/bin/srsync`
and restart the service. Use `install` (rather than `cp`) so the old binary is unlinked before the
new one is written, avoiding `Text file busy` while the daemon is running.

**Linux (systemd)**

```sh
# 1. Install the new executable
sudo install -m 0755 target/release/srsync /usr/local/bin/srsync

# 2. Restart the service (30-second drain, then cancellation)
sudo systemctl restart srsync

# 3. Verify the new binary and service status
srsync --version
systemctl status srsync
srsync key scan localhost
```

**macOS (launchd)**

```sh
sudo install -m 0755 target/release/srsync /usr/local/bin/srsync
sudo launchctl kickstart -k system/com.vigilans.srsync
srsync --version
srsync key scan localhost
```

Your existing `/etc/srsync/srsyncd.toml`, `/etc/srsync/host.key`, `/etc/srsync/authorized_keys`
and service unit file are preserved across binary upgrades. If the new release introduces
configuration changes, validate the config before restarting with
`srsync serve --config /etc/srsync/srsyncd.toml --check`.

---

## 9. Client configuration

Optional file `~/.config/srsync/config.toml`. Command-line options override environment
variables, which override a `[host.NAME]` section, which overrides `[defaults]`.

```toml
[defaults]
jobs = 8
progress = "auto"
compress = false
congestion = "cubic"
# stream_window = "16M"                # optional; omit for adaptive host samples
signature_cache = "~/.cache/srsync"    # optional, receiver-side; private directory
require_pq_host = true

[host.nas]                              # lets you write:  srsync src/ nas:backup/
address = "nas.example.net"
port = 8730
identity = "~/.config/srsync/identity.key"
fingerprint = "SHA256:X32wA+Moha9Yj+/R6xv+CGZEhaB2kj6bOOh8JXhfNv4"   # pin: only this server key is accepted
compress = true
stream_window = "64M"                   # optional per-host override for high-RTT links
```

`stream_window` accepts 8–256 MiB. Without an explicit value, the client stores the last observed
RTT and transfer rate for that host and chooses a bounded bandwidth-delay-product window on the
next run; `--bwlimit` is used as the rate estimate when set. The UDP buffer sample is not reused as
a permission or trust decision. `signature_cache` is optional and may be configured globally or
per host; the daemon has a separate per-module path. Cache files are private, bounded, and treated
as untrusted data; any miss or invalid entry falls back to rebuilding the signature from the basis.

| Environment variable | Meaning |
|---|---|
| `SRSYNC_CONFIG_DIR` | Directory holding `identity.key`, `known_hosts`, `config.toml` |
| `SRSYNC_IDENTITY` | Private key file to use |
| `SRSYNC_PORT` | Default server port |
| `SRSYNC_LOG` | Same syntax as `--debug`; also read by the server |
| `NO_COLOR` | Disable colors |

Shell completion: `srsync completions bash|zsh|fish` prints a completion script.

---

## 10. Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Wrong usage (unknown option, bad argument) |
| 2 | The two sides cannot work together (protocol version, unsupported feature) |
| 3 | A source or destination cannot be used |
| 5 | Authentication or authorization failed: unknown or changed server key, client key not authorized, module not permitted |
| 10 | Network error: name resolution, connection refused or lost |
| 11 | Fatal file error, for example the destination is full |
| 12 | Protocol error |
| 20 | Interrupted (Ctrl-C, SIGTERM) |
| 23 | Some files could not be transferred; the rest was synchronized |
| 24 | Some source files disappeared during the run |
| 25 | `--max-delete` prevented the deletions |
| 30 | Timed out during the transfer |
| 35 | Timed out while connecting |

Where rsync has a code with the same meaning, the number is the same.

---

## 11. Differences from rsync

| Topic | rsync | srsync |
|---|---|---|
| No options: `src/ dst/` | Skips directories without `-r`; does not keep times without `-t` | Recursive; keeps links, permissions and times |
| `-a` | `-rlptgoD` | The same idea; device and special files are skipped with a notice |
| Remote paths | `user@host:/any/path` through SSH | `host:module/path`; no users, no arbitrary paths |
| `..` in a remote path | Resolved on the remote side | Refused as a usage error |
| Symbolic link in a remote path | Followed (`host:/srv/current/` enters the link's target) | Never followed; name the real directory |
| Top directory of the destination | Receives the permissions, owner and times of the source directory | The same, except for a module's root directory, which a client cannot alter |
| Transport and login | SSH (or unencrypted `rsync://`) | QUIC + TLS 1.3 with its own keys; nothing else to configure |
| Progress | Off unless `--progress` / `--info=progress2` | On in a terminal |
| Deleting | `--delete` deletes during the transfer by default | `--delete` always deletes after a successful transfer |
| Updating files | Temp file then rename (or `--inplace`) | Always temp file, hash check, atomic rename |
| Interrupted files | Dropped unless `--partial` | Kept and resumed by default |
| Parallelism | One file at a time | `--jobs` files at a time |
| Compression | zlib / zstd / lz4 | zstd |
| Filters | Rich rule language (`--filter`, merge files, `.rsync-filter`) | `--include` / `--exclude` (+ `-from`), first match wins |
| Not available | — | `--inplace`, `--backup`, `--link-dest`, `--sparse`, ACLs (`-A`), devices (`-D`), batch mode, remote-to-remote |
| Compatibility | — | Cannot talk to an rsync server or client |

---

## 12. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `the server does not authorize this key` (exit 5) | Your public line is not in the server's `authorized_keys`, or the service was not reloaded. The message prints the exact line to add |
| `module not available` (exit 5) | The module does not exist, or your key's name is not in its `allow` list. `srsync ls HOST:` shows what you may use |
| `module is read-only` / `--delete is not allowed on this module` | Server policy: `read_only` / `allow_delete` in `srsyncd.toml` |
| `".." is not allowed in a remote path` (exit 1) | `..` is never resolved in a remote path. Write the path without it, relative to the module: `nas:backup/b`, not `nas:backup/a/../b` ([section 4](#4-concepts)) |
| `remote paths start with a module name, not "/"` (exit 1) | `HOST:/path` does not exist in `srsync`. Use `HOST:MODULE/PATH`; `srsync ls HOST:` shows the modules you may use |
| `…: not a directory (symbolic links are not followed)` (exit 3) | A component of the remote path is a symbolic link on the server. Name the directory the link points to, or ask the administrator to export it as a module ([section 4](#4-concepts)) |
| Permissions, owner or times of a module's top directory are not copied | Intended: a module's root directory belongs to the administrator and is never altered by a client. Synchronize the directory as an entry instead (`srsync -a photos nas:backup/`) |
| `HOST KEY MISMATCH` (exit 5) | The server presents a different key than the one you trusted. Verify with the administrator, then `srsync key forget HOST` and `srsync key trust HOST FPR` |
| `unknown host key` in a script (exit 5) | Nobody can answer the trust question. Pin the server with `srsync key trust` or `--host-fingerprint` |
| Connection times out (exit 35) | UDP 8730 is blocked somewhere, the server is not running, or the address is wrong. Test with `srsync key scan HOST`; check the firewall ([8.4](#84-firewall)) and `systemctl status srsync` |
| `private key … is accessible by others` | `chmod 600` the key file |
| Server refuses to start: `authorized_keys is writable by group or others` | `chmod go-w /etc/srsync/authorized_keys` |
| `Read-only file system` on the server | The module path is missing from `ReadWritePaths=` in the systemd unit |
| `Operation not permitted` on macOS | Grant Full Disk Access to `srsync` ([8.3](#83-macos-launchd)) |
| The same files are sent on every run | The destination cannot store the modification time exactly (FAT, some network shares): use `--modify-window`, or `--size-only`; or times are not being preserved (`--no-times`) |
| `name collision` errors when copying to a Mac | The source has names that differ only in case (`Makefile`, `makefile`) or Unicode form; a default macOS volume cannot hold both. Rename one, or use a case-sensitive APFS volume |
| `name not representable` on macOS | The source file name is not valid UTF-8; macOS file systems reject it |
| Exit code 23 | Some entries failed; the errors are listed at the end and with `-v`. The rest was synchronized; fix the cause and run again |
| `UDP socket buffers are smaller than requested` | Performance hint: inspect the granted sizes in `--stats` and see [8.5](#85-kernel-tuning) |
| It is slower than expected | Run with `--stats` and read the **Bottleneck** line: it says whether the network, a disk or a CPU is the limit and which option to try (`-z`, `--jobs`, `--io-threads`, `--congestion bbr`, `--whole-file`) |
| A run failed and you want to know why | Re-run with `-vv`, or send the flight-recorder file whose path was printed, together with the matching `session=` lines from the server log |

---

## 13. Security notes

* **Confidentiality** always uses the hybrid `X25519MLKEM768` key exchange with TLS 1.3. There
  is no setting that turns it off and no fallback to a classical-only exchange, so recorded
  traffic stays protected even against a future quantum computer.
* **Authentication** is mutual and by key. With the default ML-DSA-65 identities it is
  quantum-safe as well. Ed25519 identities are safe against today's attackers only; a server can
  refuse them with `min_identity = "ml-dsa-65"`.
* **Trust** is by fingerprint, as with SSH. Verify a server's fingerprint through a second
  channel the first time, and prefer `srsync key trust` or a `fingerprint =` pin over
  interactive acceptance for anything automated.
* **Unknown clients never reach the file-serving code**: a key that is not in
  `authorized_keys` is rejected during the TLS handshake.
* **Modules confine clients.** Paths are resolved component by component without following
  symbolic links, so a client cannot escape a module with `..` or with a link it uploaded.
  `..` is refused outright (by the client as a usage error, and again by the server, which does
  not rely on the client), and a link is not followed even when its target is inside the
  module: deciding whether a link "stays inside" would mean resolving it, and it can be swapped
  between the check and the use. Symbolic links inside a module are stored and returned as they
  are, never followed by the server. Other software that reads a module's directory on the
  server (a web server, a backup job) may still follow a link that a client stored there.
* **A module's root directory cannot be altered by clients.** They can change what is in it,
  but not delete or replace it, nor set its permissions, owner, timestamps or extended
  attributes. The access the administrator gave that directory stays as it was.
* **Private keys are plain files.** Keep them `0600`, one per machine, and revoke a lost one by
  deleting its line from `authorized_keys` and reloading.
* **Run the service with the least privilege that works** — a dedicated account and the
  hardened systemd unit above — and export only the directories that need exporting.
* File sizes, counts and timing are visible to a network observer as traffic volume; contents
  and names are not.

---

## 14. Building, testing and releasing

The repository is a six-crate Rust workspace (edition 2024, minimum supported Rust version 1.88)
that builds a **single executable**, `srsync` (from `crates/srsync-cli`). That one binary serves
as the client, the daemon (`srsync serve`), the key tool (`srsync keygen`, `srsync key`), the
remote listing tool (`srsync ls`) and the shell-completion generator (`srsync completions`).

| Crate | Role |
|---|---|
| `crates/srsync-proto` | Wire protocol types, length-prefixed `postcard` framing, limits and path/module validation |
| `crates/srsync-delta` | Windowed FastCDC chunking, BLAKE3 signatures and zero-copy delta generation/reconstruction |
| `crates/srsync-fs` | fd-relative `SafeRoot` confinement, Linux/macOS filesystem layer, name normalization and UID/GID cache |
| `crates/srsync-net` | ML-DSA-65 / Ed25519 identities, `known_hosts` / `authorized_keys`, `X25519MLKEM768` mutual-TLS QUIC transport |
| `crates/srsync-engine` | Concurrent sender/receiver pipelines, filters, zstd compression, batching, delta resume and stats |
| `crates/srsync-cli` | The `srsync` executable: CLI, daemon, key management, live progress, verbose and `--stats` reporting |

### 14.1 Building

Ensure the Rust toolchain (stable ≥ 1.88) and native C/CMake toolchain listed in
[section 2](#2-requirements-and-building) are installed. Native build tools are required because
`aws-lc-sys` (cryptography) and `zstd-sys` (compression) compile C and assembly sources.

**Development (debug) build** — fast compilation with full debug assertions:

```sh
cargo build
# Executable: target/debug/srsync
```

**Optimized release build** — uses `Cargo.lock` verbatim (`--locked`) and the workspace release
profile (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`,
`debug = "line-tables-only"`):

```sh
cargo build --release --locked
# Executable: target/release/srsync
```

`debug = "line-tables-only"` keeps file and line numbers in crash backtraces without full DWARF
debug info. If you want the smallest possible binary, run `strip target/release/srsync` after
building.

**Install locally** (pick one):

```sh
# System-wide install (matches the paths in contrib/ service units)
sudo install -m 0755 target/release/srsync /usr/local/bin/srsync

# Or into ~/.cargo/bin
cargo install --path crates/srsync-cli --locked
```

**Quick smoke check:**

```sh
srsync --version
srsync --help
```

### 14.2 Formatting, linting and dependency checks

The workspace enforces strict compile-time lints via `Cargo.toml` and `clippy.toml`:

* `unsafe_code = "deny"` in every crate except `srsync-fs` (which wraps low-level POSIX/Darwin
  syscalls).
* `clippy::unwrap_used = "deny"` and `clippy::expect_used = "deny"` in all non-test code.

Run the formatting and linter checks before committing or releasing:

```sh
# Check formatting
cargo fmt --check

# Lint all crates, binaries and tests with warnings treated as errors
cargo clippy --workspace --all-targets -- -D warnings
```

To verify that no dependency pulls in `ring` alongside `aws-lc-rs`:

```sh
cargo tree --workspace -i ring
# Expected: "error: package ID specification `ring` did not match any packages"
```

(`cargo tree --target all -i ring` does list `ring`: `quinn-proto` depends on it only for
`wasm32-unknown-unknown`, a target srsync does not build for.)

**Dependency policy and security advisories** (requires `cargo-deny` and `cargo-audit`; see
`scripts/install_cargo_tools.sh`):

```sh
# Licenses, banned crates (`ring`), wildcard versions and crate sources, evaluated only for the
# four supported Linux and macOS targets
cargo deny --config scripts/deny.toml check

# Cargo.lock against the RustSec advisory database
cargo audit
```

Both must finish without errors before a release. If `cargo deny` rejects a license, review the
new crate's license before adding it to the `allow` list in `scripts/deny.toml`.

### 14.3 Testing and code coverage

**Run the entire test suite** (unit tests, property tests, filesystem confinement checks, and
live loopback QUIC push/pull/delta/security end-to-end tests):

```sh
cargo test --workspace
```

**Run tests for an individual crate or test target:**

```sh
cargo test -p srsync-proto
cargo test -p srsync-delta
cargo test -p srsync-fs
cargo test -p srsync-net
cargo test -p srsync-engine
cargo test -p srsync-cli --test unit_tests
cargo test -p srsync-cli --test e2e_tests
```

**Run a single test with output shown:**

```sh
cargo test -p srsync-cli --test e2e_tests <test_name> -- --nocapture
```

**Run the suite in release mode** (recommended before tagging a release):

```sh
cargo test --workspace --release --locked
```

**Measure line coverage** using LLVM source-based instrumentation:

```sh
# One-time setup
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --locked

# Summary table across all workspace crates
cargo llvm-cov --workspace --summary-only

# Detailed HTML report in target/llvm-cov/html/index.html
cargo llvm-cov --workspace --html

# Release gate: fail if workspace line coverage drops below 80%
cargo llvm-cov --workspace --all-targets --fail-under-lines 80 --summary-only
```

**Validate the service definitions** on their respective platforms:

```sh
# Linux (systemd)
systemd-analyze verify contrib/systemd/srsync.service

# macOS (launchd)
plutil -lint contrib/launchd/com.vigilans.srsync.plist
```

### 14.4 Releasing the executable

**Supported release targets:**

| Target triple | Platform | Build host notes |
|---|---|---|
| `x86_64-unknown-linux-gnu` | Linux x86_64 | Build on Linux (use an older distro/container glibc baseline if distributing widely) |
| `aarch64-unknown-linux-gnu` | Linux ARM64 | Build natively on ARM64 Linux or with a matching cross C/CMake sysroot |
| `aarch64-apple-darwin` | macOS Apple Silicon | Build on macOS with Apple clang (Xcode Command Line Tools) |
| `x86_64-apple-darwin` | macOS Intel | Build on macOS with Apple clang (Xcode Command Line Tools) |

Because `aws-lc-sys` and `zstd-sys` compile native C/assembly code, building each OS family on a
native host (or CI runner) avoids cross-toolchain issues.

`scripts/release_srsync.sh` is the release gate and packager. It never deletes existing files,
commits, or pushes. It refuses to overwrite an existing `dist/srsync-<version>-<target>` staging
directory or archive; move an old artifact yourself or choose another version/target.

Before running it, update `[workspace.package].version` in `Cargo.toml`, refresh `Cargo.lock`, and
install the required release tools (`cargo-deny`, `cargo-audit`, `cargo-auditable`, and
`cargo-llvm-cov`). It runs formatting, dependency-policy and advisory checks, clippy, release
tests, and the 80% line-coverage gate before building an auditable binary.

Choose exactly one release signing method:

```sh
# minisign (the signer may prompt locally for a protected-key passphrase)
export MINISIGN_SECRET_KEY="$HOME/.minisign/srsync.key"

# Or GPG instead:
# export GPG_SIGNING_KEY="<signing key ID>"

# Optional overrides for a cross-build or a version not yet committed in Cargo.toml:
# export SRSYNC_TARGET="aarch64-unknown-linux-gnu"
# export SRSYNC_VERSION="1.2.3"

scripts/release_srsync.sh
```

The script packages the executable, README, license and service definitions; writes SHA-256
checksums; and signs both the archive and checksum. On macOS, set `APPLE_CODESIGN_IDENTITY` to
sign the executable and optionally `APPLE_NOTARY_PROFILE` to submit a zip for notarization.
Notarization requires the corresponding Apple tools and credentials configured in the keychain.
To create a signed local tag after packaging, set `CREATE_SIGNED_TAG=1`; this only creates the
tag and never pushes it. Review and publish artifacts and tags through your normal release process.

Users installing a release archive can verify the checksum before unpacking:

```sh
# Linux
sha256sum -c --ignore-missing SHA256SUMS

# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS

tar -xzf "srsync-${VERSION}-${TARGET}.tar.gz"
sudo install -m 0755 "srsync-${VERSION}-${TARGET}/srsync" /usr/local/bin/srsync
```

---

## 15. Documentation and license

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — the complete design: protocol, algorithms,
  security model, concurrency, statistics, test plan and implementation roadmap.
* [`docs/AUTHN_AUTHZ_ARCHITECTURE.md`](docs/AUTHN_AUTHZ_ARCHITECTURE.md) — how authentication and
  authorization work, the post-quantum cryptography they rely on, and how srsync compares with
  the rsync daemon and rsync over SSH.
* [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) — how the transport, engine and filesystem layer
  are built to outperform TCP-based rsync, current limitations, measurement method and tuning guide.
* [`docs/THREAT_MODEL_STRIDE.md`](docs/THREAT_MODEL_STRIDE.md) — STRIDE threat model, findings and
  operator hardening checklist.
* [`docs/INITIAL_ANALYSIS.md`](docs/INITIAL_ANALYSIS.md) — the analysis that motivated the project.

Licensed under the MIT license; see [`LICENSE`](LICENSE).
