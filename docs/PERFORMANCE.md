# srsync — Performance Architecture

This document explains how `srsync` is built to be faster than the original, TCP-based `rsync`
(rsync over SSH and the `rsync://` daemon), which parts of the architecture and implementation
produce each gain, and where `srsync` is currently *not* faster. It complements
[`ARCHITECTURE.md`](ARCHITECTURE.md) (the full design), [`AUTHN_AUTHZ_ARCHITECTURE.md`](AUTHN_AUTHZ_ARCHITECTURE.md)
(security) and the [README](../README.md) (usage).

> **Status of the numbers in this document.** Every constant, default and code path cited here
> was checked against the current source tree, with file and function names. No controlled
> benchmark of `srsync` against `rsync` has been run yet. Statements about speedups are therefore
> *expectations derived from the design* and are labeled as such; the experiments that will confirm
> or refute them are listed in [§13](#13-how-to-measure-the-difference) and in
> `ARCHITECTURE.md` §17. The only real-world figures quoted come from `srsync --stats` output of
> a live run and from the delta-engine reference tests.

## Contents

1. [Summary](#1-summary)
2. [Where legacy rsync spends its time](#2-where-legacy-rsync-spends-its-time)
3. [Transport: QUIC over UDP instead of TCP (and SSH)](#3-transport-quic-over-udp-instead-of-tcp-and-ssh)
4. [Connection setup cost](#4-connection-setup-cost)
5. [Parallel transfer streams](#5-parallel-transfer-streams)
6. [Small-file batching](#6-small-file-batching)
7. [Delta transfer: content-defined chunks and BLAKE3](#7-delta-transfer-content-defined-chunks-and-blake3)
8. [Resume and partial files](#8-resume-and-partial-files)
9. [Compression](#9-compression)
10. [Filesystem I/O](#10-filesystem-io)
11. [Concurrency, backpressure and memory](#11-concurrency-backpressure-and-memory)
12. [Observability: knowing where the time went](#12-observability-knowing-where-the-time-went)
13. [How to measure the difference](#13-how-to-measure-the-difference)
14. [Where srsync is not (yet) faster](#14-where-srsync-is-not-yet-faster)
15. [Improving the not-yet-faster cases](#15-improving-the-not-yet-faster-cases)
16. [Tuning guide](#16-tuning-guide)
17. [Appendix: performance-relevant constants](#17-appendix-performance-relevant-constants)

---

## 1. Summary

| Bottleneck in legacy rsync | What srsync does instead | Where in the code | Expected effect |
|---|---|---|---|
| One TCP byte stream carries everything; one lost packet stalls all files (head-of-line blocking) | QUIC: many independent streams over one UDP connection; loss on one stream does not stall the others | `srsync-net/src/transport.rs`, `quic_link.rs` | Higher throughput on lossy and long-RTT links |
| SSH channel flow-control window limits throughput on high bandwidth-delay paths | QUIC: 16 MiB default per stream (8–256 MiB configurable/adaptive), 64 MiB per connection, 8 MiB requested UDP socket buffers | `transport.rs` `TransportTuning::default`, `endpoint.rs` `bind` | More headroom for a lone large file on long-RTT paths |
| Double encryption and framing (TLS-less rsync protocol inside SSH) and an extra process hop | One TLS 1.3 layer inside QUIC, in-process, no `ssh` subprocess | `srsync-net/src/tls.rs`, `endpoint.rs` | Less CPU per byte and fewer copies |
| Files are transferred strictly one after another | Up to `--jobs` (default 8, cap 64) concurrent streams, scheduled as each directory is compared | `srsync-engine/src/receiver.rs` `execute_transfers_streaming` | Overlaps scan, compare, disk, CPU and network latency |
| Per-file request/response round trips dominate trees of small files | Files ≤ 64 KiB are batched, up to 256 files or 4 MiB per stream | `receiver.rs` `SMALL_FILE_THRESHOLD`, `BATCH_MAX_*` | Many fewer streams and round trips for small-file trees |
| Fixed-size blocks plus a byte-by-byte rolling search on the sender; MD5/MD4 (or xxhash) strong checksums | FastCDC content-defined chunks, BLAKE3-128 hashes, hash-map lookup per chunk, rayon-parallel hashing | `srsync-delta/src/lib.rs` | Cheaper delta computation for large files; insert/delete resilient |
| `--partial` keeps a partial file but it is only reused as the *only* basis | Partial file used as an additional delta basis next to the old destination file (up to 4 bases) | `receiver.rs`, `srsync-delta` `BasisIndex` | Interrupted transfers resume without resending data |
| zlib compression of everything, including already-compressed media | zstd (level 3 default) per stream, skipped for 38 known compressed suffixes; file list zstd level 1 | `srsync-engine/src/compress.rs`, `sender.rs` | Less CPU wasted on JPEG/MP4/ZIP; better ratio and speed when it helps |
| Receiver rewrites the whole file even when nothing changed (in a delta run with `--checksum`) | Lazy materialization: an all-matching delta never creates a new file | `receiver.rs` `LazyOutput` | No write amplification for unchanged large files |
| Copying matched blocks goes through user space | `copy_file_range`, clone-and-patch via Linux reflink and macOS `fclonefileat`, plus local-copy bypass | `srsync-fs/src/platform.rs`, `receiver.rs` | Fewer copies; CoW sharing on supported filesystems |
| `--stats` tells you totals, not *why* it was slow | Per-stage busy/wait instrumentation and an automatic bottleneck verdict | `srsync-engine/src/stats.rs` `attribute_bottleneck` | Tuning is guided by data, not guesswork |

The remainder of the document explains each row, then lists the honest exceptions
([§14](#14-where-srsync-is-not-yet-faster)).

---

## 2. Where legacy rsync spends its time

To understand the gains it helps to be precise about the baseline. Classic rsync (protocol 30/31,
rsync 3.x) works like this:

```
 client                                        server
 ┌──────────┐   one TCP connection (SSH or rsync://)   ┌──────────┐
 │ sender   │ ════════════════════════════════════════ │ receiver │
 │          │                                          │ generator│
 └──────────┘                                          └──────────┘
   file list ──────────────────────────────────────────►
            ◄──────────────── block checksums for file N (generator)
   delta for file N ───────────────────────────────────►   (receiver writes file N)
            ◄──────────────── block checksums for file N+1
   ...
```

* **One byte stream.** The file list, checksums, deltas, and error messages are multiplexed onto a
  single TCP stream (inside an SSH channel in the common case). TCP delivers bytes strictly in
  order, so a single lost segment stalls everything behind it until it is retransmitted.
* **Serial files.** The generator, sender, and receiver are pipelined, but each file's data is sent
  in sequence. There is no concurrent transfer of several files; a slow `open()` or `fsync` on one
  file delays all others.
* **SSH flow control.** OpenSSH uses its own per-channel window on top of TCP. On paths with a
  large bandwidth-delay product (for example 1 Gbit/s × 80 ms ≈ 10 MB in flight), the SSH window
  rather than the network often caps throughput. Patched builds (HPN-SSH) exist precisely because
  of this.
* **Two crypto layers and an extra process.** Data passes from `rsync` to `ssh` through a pipe,
  is encrypted by SSH, and decrypted on the other side by `sshd`, which pipes it to the remote
  `rsync`. That is extra copies and context switches per byte.
* **Rolling-checksum delta.** The receiver (generator) splits the old file into fixed blocks of
  roughly `√size` bytes and sends a weak rolling checksum and a strong checksum per block. The
  sender then slides a window over the new file *one byte at a time*, updating the rolling sum and
  doing a hash lookup at every offset, and confirms candidates with the strong checksum (MD4, MD5,
  or xxhash depending on version). This is very good at finding matches but costs CPU on the
  sender proportional to file size, and it is single-threaded.
* **Per-file overhead for small files.** For a tree of a million 4 KiB files, the fixed per-file
  work (list entry, checksum exchange, open/close, metadata) dominates the actual data volume.
* **Compression is all or nothing.** `-z` compresses the entire stream with zlib (or zstd/lz4 in
  rsync ≥ 3.2 when both ends support it), wasting CPU on media that is already compressed unless
  the user maintains `--skip-compress` lists.

`srsync` keeps rsync's *semantics* (trailing-slash rule, quick check by size and mtime, delta
updates, `--delete`) but changes nearly every one of these mechanics.

---

## 3. Transport: QUIC over UDP instead of TCP (and SSH)

### 3.1 Independent streams remove head-of-line blocking

`srsync` uses QUIC (the `quinn` crate) over UDP. One QUIC connection carries several kinds of
streams (`ARCHITECTURE.md` §6.4):

| Stream | Direction | Purpose |
|---|---|---|
| Control | bidirectional, one | session negotiation and completion |
| List | unidirectional, one | the file list, zstd-compressed |
| Events | unidirectional, one | daemon → client progress and log events |
| Transfer | bidirectional, many | one per batch or file being transferred |

QUIC retransmits lost packets *per stream*. A lost packet that belongs to the transfer of
`IMG_4925.HEIC` stalls only that stream; the other seven transfers, the file list and the progress
events keep flowing. With TCP, the same loss would stall every byte queued behind it.

The expected effect grows with loss and RTT: on a clean LAN the difference is small; on Wi-Fi,
cellular, or a congested WAN path it can be large (hypothesis H4 in `ARCHITECTURE.md` §17).

### 3.2 Windows sized for long fat pipes

The transport parameters are set in `crates/srsync-net/src/transport.rs`:

```rust
impl Default for TransportTuning {
    fn default() -> Self {
        Self {
            max_peer_bidi_streams: 64,
            stream_window: 16 << 20,      // 16 MiB per stream by default
            connection_window: 64 << 20,  // 64 MiB per connection
            idle_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(5),
            congestion: Congestion::Cubic,
        }
    }
}
```

and applied to every connection by `transport_config`, which also sets the send window to at least
the larger of the configured stream and connection windows. The stream window defaults to 16 MiB;
the client can adapt it from a cached host RTT/rate sample, while client and server accept explicit
values from 8 to 256 MiB. The connection window remains 64 MiB by default.

`crates/srsync-net/src/endpoint.rs` `bind` requests 8 MiB UDP send and receive socket buffers,
emits a one-time warning when either granted value is below half the request, and retains the
granted sizes for `--stats`. Linux also reports the socket's kernel drop count when `/proc/net/udp`
is available; `contrib/sysctl.d/90-srsync.conf` raises the request limits.

### 3.3 Congestion control is selectable

`--congestion cubic|bbr` selects quinn's CUBIC (default) or BBR controller per connection.
CUBIC behaves like Linux TCP's default and is fair to other traffic; BBR estimates bottleneck
bandwidth and RTT and usually keeps throughput up under random (non-congestion) loss. With TCP and
rsync the controller is a system-wide kernel setting; with `srsync` it is a per-run choice made in
user space.

### 3.4 One crypto layer, in process

TLS 1.3 is integrated into QUIC: each packet is encrypted once (AES-GCM or ChaCha20-Poly1305
negotiated by rustls/quinn) inside the `srsync` process. There is no `ssh` subprocess, no pipe
between `rsync` and `ssh`, and no second layer of framing. The receive path is
`UDP socket → quinn → stream → bounded channel → worker thread`, with no extra process hop.

### 3.5 Connection migration keeps long transfers alive

quinn's path migration is left enabled. A laptop that changes networks or a client behind a NAT
that rebinds its port keeps the same session within the idle timeout. A TCP connection would be
reset, and rsync would have to restart (and with `--partial`, re-scan) from the beginning.

---

## 4. Connection setup cost

Connection setup is *not* where `srsync` saves time; it is roughly comparable to SSH and is paid
once per run. It is documented here so that results on tiny transfers are interpreted correctly.

| Step | rsync over SSH | srsync |
|---|---|---|
| Transport handshake | TCP 3-way handshake: 1 RTT | QUIC Retry (address validation, always on): 1 RTT |
| Crypto handshake | SSH key exchange + user auth: typically 2–4 RTTs, plus shell and `rsync --server` startup | TLS 1.3 inside QUIC: 1 RTT (larger messages because of ML-KEM-768 and ML-DSA-65) |
| Session negotiation | rsync protocol version exchange | `Hello` / `HelloAck` on the control stream: 1 RTT |

Notes:

* The post-quantum key exchange (`X25519MLKEM768`) and ML-DSA-65 certificates make the handshake
  messages several KiB larger than a classical handshake. On a fast link this costs well under a
  millisecond; on a very slow link it can add a round trip (hypothesis H6). After the handshake,
  bulk encryption is symmetric and costs the same as without PQC.
* A live run against a LAN server reported `handshake=6ms rtt=2ms` (connection log line), i.e.
  setup is a negligible part of any non-trivial transfer.
* 0-RTT is deliberately disabled for security reasons (see `AUTHN_AUTHZ_ARCHITECTURE.md`); this
  trades one round trip per run for replay protection.

---

## 5. Parallel transfer streams

### 5.1 What happens

As each directory listing is compared (`receiver.rs` `run_receiver`), jobs are sent to a bounded
channel consumed by the streaming transfer scheduler. It begins before `ListFrame::End`, so scan,
compare, and transfer can overlap. The scheduler:

1. groups small files into batches ([§6](#6-small-file-batching)) and keeps whole-file and delta
   transfers as single units;
2. starts each unit as a tokio task on its own QUIC transfer stream, limited by a semaphore of
   `min(--jobs, max_transfer_streams)` permits — by default `min(8, 64) = 8`;
3. on the sender, each incoming transfer request gets its own blocking read worker
   (`sender.rs`, `tokio::task::spawn_blocking`) that opens the file fd-relative, reads 1 MiB slabs,
   optionally chunks/compresses, and pushes frames through a bounded channel to the stream.

The job queue has capacity 128; a full queue backpressures compare. Batch jobs flush at 256 files,
4 MiB, or 50 ms; whole and delta jobs dispatch immediately. Hard-link installation, deletion and
directory finalization still wait until all transfers finish.

### 5.2 Why it is faster than rsync's serial transfer

* **Latency hiding.** While one file waits for `open`, `fstat`, signature hashing, or the last
  bytes in flight, seven others are moving data. rsync's single pipeline cannot overlap per-file
  latency across files.
* **Multiple cores.** Reading, BLAKE3 hashing, zstd compression and decompression, and writing
  happen on separate worker threads per active transfer on both sides. rsync's sender and receiver
  are each one single-threaded process.
* **Loss isolation.** Combined with [§3.1](#31-independent-streams-remove-head-of-line-blocking),
  a retransmission stalls one of eight transfers rather than the whole session.

### 5.3 Files that change while being read

The sender `fstat`s each file before and after reading. If the file changed, the receiver gets a
failure for that file, and `execute_transfers` re-requests it once as a whole-file transfer after
the main batch completes. The other transfers are not affected.

---

## 6. Small-file batching

Per-file overhead dominates trees of small files. `srsync` removes most of it:

```rust
// crates/srsync-engine/src/receiver.rs
const SMALL_FILE_THRESHOLD: u64 = 64 << 10;   // files ≤ 64 KiB are batched
const BATCH_MAX_FILES: usize = 256;           // per batch
const BATCH_MAX_BYTES: u64 = 4 << 20;         // per batch
```

* One transfer stream carries up to 256 small files or 4 MiB, whichever comes first, as a
  sequence of `FileHeader` / `Data` / `FileEnd` frames. A tree of one million 4 KiB files needs on
  the order of 4,000 batch streams instead of one million request/response exchanges.
* Batches are always zstd-compressed when `-z` is on, with one compression context per stream,
  so many small text files compress together better than they would individually.
* Up to `--jobs` batches run concurrently ([§5](#5-parallel-transfer-streams)).
* The wire protocol accepts up to 1,024 files per batch request (`srsync-proto/src/limits.rs`
  `MAX_BATCH_FILES`), so the batch size can be raised later without a protocol change.

Expected effect (hypothesis H1): for small-file trees on links with ≥ 20 ms RTT, several times
faster than rsync over SSH on an initial copy.

---

## 7. Delta transfer: content-defined chunks and BLAKE3

### 7.1 When delta is used

| File situation | Transfer mode (`receiver.rs`) |
|---|---|
| New file, ≤ 64 KiB | batch |
| New file, > 64 KiB, no partial | whole |
| Changed file, ≥ 256 KiB (`DELTA_MIN_SIZE`), not `--whole-file` | **delta** against the old destination file |
| New or changed file with a usable partial file | **delta** with the partial as an extra basis ([§8](#8-resume-and-partial-files)) |
| Local copy (`srsync a/ b/`) | whole (implied `--whole-file`, as in rsync) |

### 7.2 How it differs from rsync's algorithm

| | rsync | srsync (`crates/srsync-delta/src/lib.rs`) |
|---|---|---|
| Block boundaries | fixed size (≈ `√size`) in the old file | content-defined (FastCDC v2020) in both files |
| Sender search | rolling checksum at *every byte offset*, hash lookup per offset | one chunking pass; one hash-map lookup *per chunk* |
| Strong hash | MD4 / MD5 / xxhash | BLAKE3, truncated to 128 bits |
| Parallelism | single-threaded | signature hashing parallelized with rayon per window |
| Bases | one (old file, or partial) | up to 4 (`MAX_BASES`): old file *and* partial file |
| Whole-file check | MD5/xxhash | BLAKE3 over the full file, verified before install |

Because chunk boundaries depend on content, an insertion or deletion shifts only the chunks it
touches; the boundaries after it resynchronize, so the remaining chunks match again. That gives the
insert/delete resilience rsync gets from its rolling search, without examining every byte offset.

Chunk parameters are a pure function of the source size (`ChunkParams::for_size`): the average
chunk is `size / 8192` rounded up to a power of two and clamped between 16 KiB and 1 MiB, with
`min = avg / 4` and `max = avg × 4`. A signature is therefore about 8,000 entries for most files
(≈ 20 bytes each: length plus 16-byte hash), i.e. ≈ 160 KiB, regardless of whether the file is
2 MiB or 1 GiB.

### 7.3 Measured delta efficiency

The reference tests (24 MiB random basis, `ARCHITECTURE.md` §8.6) produced:

| Scenario | Literal bytes sent | Matched |
|---|---|---|
| identical file | 0 | 100% |
| 1,000 bytes inserted at offset 5,000,000 | 8,196 | 99.97% |
| 100,000 bytes deleted | 27,050 | 99.9% |
| 3 MiB appended | 3,147,591 | 88.9% |
| two 100-byte overwrites, far apart | 54,837 | 99.8% |
| unrelated 8 MiB file | 8,388,608 | 0% |
| resume: new 24 MiB file, first 15 MiB present as a partial | 9,451,913 | 62.4% |

### 7.4 Implementation details that matter for speed

* **Windowed chunking.** `for_each_chunk` and `build_signature` hold one window (at least 4 MiB,
  or 4 × the max chunk) in memory instead of the whole file, and produce exactly the cut points of
  whole-buffer FastCDC (verified for 0 B – 33 MiB inputs with several read sizes).
* **Parallel hashing.** `build_signature` collects all complete chunk spans in a window and hashes
  them with `rayon`'s `par_iter`, so signature generation on the receiver scales with cores.
* **Zero-copy delta.** `compute_delta_borrowed` emits `DeltaOpRef::Data(&[u8])` slices that
  borrow from the read buffer; adjacent matching chunks are coalesced into one `Copy` range.
* **Constant-time lookup.** `BasisIndex` maps each 128-bit chunk hash to `(basis, chunk index)` in
  a `HashMap`, so each source chunk costs one lookup.

### 7.5 Chunk size across runs (no size cliff)

A natural worry with size-derived chunk parameters is that a file growing across a power-of-two
size bucket would change the average chunk size and stop matching. That does not happen here. The
receiver chooses `ChunkParams::for_size(new_size)` from the *new* file's size (known from the file
list), chunks the old file with those parameters when it builds the signature, and sends the
parameters in `RequestFrame::Delta`. The sender's `send_delta_file` chunks the new file with exactly
the parameters it received. Both files are therefore always chunked identically within one run,
whatever their sizes were in earlier runs; nothing is cached between runs.

The price is the same one rsync pays: every delta transfer reads and hashes the whole old file on
the receiver to build the signature ([§15.5](#155-avoid-re-reading-the-basis-for-every-signature)).

---

## 8. Resume and partial files

rsync's `--partial` keeps an interrupted file, and the next run uses it as the basis *instead of*
the old destination file. `srsync` keeps partial files for transfers of at least 1 MiB
(`PARTIAL_MIN_SIZE`) and, on the next run, offers the partial as an **additional** basis alongside
the old destination file. The sender's `BasisIndex` holds both signatures, so chunks can be copied
from whichever basis contains them.

Consequences:

* An interrupted 20 GiB transfer resumes with only the missing tail (and any changed chunks) on the
  wire, as in the 62.4% resume example above.
* `--retries N` re-runs the whole sync after network failures; because partials are reused as
  bases, each retry continues from where the previous attempt stopped.
* Stale temporary files older than 24 hours are cleaned up (`STALE_TEMP_AGE_SECS`), and servers can
  cap partial age per module (`max_partial_age`).

---

## 9. Compression

| | rsync `-z` | srsync `-z` |
|---|---|---|
| Algorithm | zlib (zstd/lz4 in ≥ 3.2 if negotiated) | zstd |
| Default level | zlib 6 | zstd 3 (`--compress-level 1..19`) |
| Granularity | whole session stream | per transfer stream; one context per stream |
| Already-compressed files | compressed anyway unless `--skip-compress` | skipped automatically for 38 suffixes (`compress.rs` `INCOMPRESSIBLE`: `heic`, `jpg`, `mov`, `mp4`, `zip`, `zst`, `7z`, `pdf`, …), plus `--skip-compress` |
| File list | part of the stream | always its own zstd stream at level 1, flushed every 10 ms |
| Decoder memory | — | window capped (`window_log_max(24)`, 16 MiB) to bound memory against hostile peers |

The per-file decision is made in `sender.rs` when a request is served: batches are always
compressed when `-z` is on; single files are compressed unless the suffix is in the skip list. The
response stream begins with a one-byte codec marker so the receiver knows whether to decompress.

Skipping incompressible data matters on photo and video libraries: the live run quoted in
[§12](#12-observability-knowing-where-the-time-went) moved mostly `HEIC`/`MOV`/`ZIP` content, for
which compression would only cost CPU.

---

## 10. Filesystem I/O

### 10.1 Copying matched data without user-space copies

When a delta `Copy` operation refers to a range of an existing basis file, the receiver copies it
with `copy_file_range` on Linux (`srsync-fs/src/platform.rs`), which keeps the data in the kernel
and lets filesystems such as Btrfs, XFS and NFS 4.2 share or offload the copy. If the call is
unsupported (`EXDEV`, `ENOSYS`, `EINVAL`, `EOPNOTSUPP`) it falls back to a `pread`/`pwrite` loop.
A `FICLONE` reflink helper is available on Linux for whole-file clones. rsync always moves basis
blocks through user-space buffers.

### 10.2 Lazy materialization

During a delta transfer the receiver does not create the temporary output file up front.
`LazyOutput` tracks how much of the incoming delta is a pure identity copy of the existing file from
offset 0. If the *entire* result is identical (for example a `--checksum` run on an unchanged
large file), no temporary file is ever created, nothing is written, and only metadata is updated.
rsync would rebuild the file and rename it over the original.

### 10.3 Preallocation and atomic install

* The output file is preallocated with `fallocate(FALLOC_FL_KEEP_SIZE)` on Linux and
  `F_PREALLOCATE` on macOS, reducing fragmentation and metadata updates for large files.
* Each file is written to a temporary name, verified against its BLAKE3 digest, and installed with
  one `rename`. A failed verification is retried up to twice (`MAX_VERIFY_RETRIES`) before the file
  is reported as failed.

### 10.4 fd-relative access

All paths are resolved relative to directory file descriptors through `SafeRoot` (and
`openat2(RESOLVE_BENEATH)` on Linux when available). This exists for security, but it also avoids
repeated full-path lookups: each directory is opened once and its children are accessed by
name relative to that fd.

---

## 11. Concurrency, backpressure and memory

### 11.1 Threads and tasks

| Stage | Where | Execution |
|---|---|---|
| Directory walk | sender | bounded waves of parallel directory reads/filtering; ordered emission and ID allocation |
| File-list encoder | sender | one thread: frames → zstd level 1 → bounded channel, flushed every 10 ms |
| Compare | receiver | one async compare task; destination entry/stat lookup uses a reusable bounded metadata pool |
| Signature (delta basis) | receiver | blocking worker, rayon-parallel hashing |
| Read + delta + compress | sender | one blocking worker per active transfer request |
| Decompress + apply | receiver | one worker per active transfer (`--jobs`) |
| Network I/O | both | tokio tasks pumping bounded channels into QUIC streams |

Blocking filesystem work never runs on the async runtime's threads; it runs in `spawn_blocking`
workers or dedicated threads, so network I/O keeps flowing while disks are busy.

### 11.2 Flow control is the backpressure

There is no application-level windowing protocol. The bridge between worker threads and QUIC
streams (`srsync-engine/src/bridge.rs`) uses bounded channels of 4 slabs × 256 KiB
(`PUMP_QUEUE`, `PUMP_SLAB`). When the receiver's disk is slow:

```
disk slow → apply worker's channel fills → pump stops reading the QUIC stream
→ stream window closes → sender's write() suspends → its channel fills → its read worker blocks
```

Every link of that chain is metered, which is how the statistics can attribute the slowdown to a
stage. Memory per active transfer and side is bounded: about 1 MiB of channel slabs, one chunking
window (4–16 MiB) for delta transfers, and one zstd context.

### 11.3 Bandwidth limiting

`--bwlimit RATE` is a token bucket in the sender's pump (`bridge.rs` `RateLimiter`), with a burst
of `max(64 KiB, rate × 100 ms)`, applied to transfer-stream bytes only; list and control traffic are
exempt so the session stays responsive.

---

## 12. Observability: knowing where the time went

`srsync --stats` (and `--stats-file FILE` / `--stats-format json`) report, beyond rsync's totals:

* **Speedup and time saved**: logical bytes vs. wire bytes, a "naive copy" time estimate, wire and
  effective rates.
* **Delta and compression**: matched vs. literal bytes, compression ratio and overhead, metadata
  traffic (list and signature bytes).
* **Timing and resources per side**: phase times (scan, compare, transfer, delete, finalize), disk
  bytes and operations, user/system CPU, and peak RSS for both sender and receiver.
* **QUIC path statistics**: handshake time, RTT (smoothed and minimum), path MTU, congestion
  controller, datagrams, packets lost, congestion events, and congestion window.
* **Pipeline and bottleneck**: per stage (`scan`, `read+delta`, `compare`, `signature`, `apply`),
  the share of time busy, waiting for input, and waiting for output, and a verdict from
  `attribute_bottleneck` (`stats.rs`) with a concrete suggestion.

Example (live pull of 88 MiB of photos and videos over a LAN, abridged):

```
Summary
  Total file size:       88.11 MiB
  Wire bytes:            90.46 MiB
  Wire rate:             73.58 MiB/s
Files
  Transferred:           16 total (0 batch in 0 streams, 16 whole, 0 delta, 0 unchanged after check)
Network (QUIC)
  Handshake:             6.2 ms  RTT: 1.4 ms (min 247 µs)  MTU: 1452  CC: cubic
  Loss & congestion:     sent 6,053 pkts, lost 0 (0.00%), cwnd 14.1 KiB, CC events 0, flow blocked 0
Pipeline & bottleneck
  Stage          Where      Busy%  WaitIn%  WaitOut%      Items
  read+delta     remote     92.2%     0.0%      7.8%         16
  apply          local      75.2%    24.8%      0.0%         16
Bottleneck: BALANCED
```

This run is an initial copy of already-compressed files, so the "speedup" was 0.97×: there was
nothing to save by delta or compression, and the useful numbers are the wire rate and the pipeline
table. rsync offers no equivalent of the pipeline table; with it, the question "should I raise
`--jobs`, enable `-z`, or switch to BBR?" can be answered from one run.

---

## 13. How to measure the difference

Because no controlled benchmark exists yet, use this method to compare `srsync` with rsync on
your own hardware and links.

1. **Datasets** (from `ARCHITECTURE.md` §17): a real source tree (≈ 90 k files, ≈ 1.5 GB); one
   million 4 KiB files; one 20 GiB incompressible file; a 20 GiB disk image with 1% of its blocks
   rewritten; a mixed home directory.
2. **Network profiles** with `tc netem` between namespaces or hosts: LAN; WAN 100 Mbit/s, 50 ms
   RTT; lossy 100 Mbit/s, 100 ms, 1% loss; mobile 20 Mbit/s, 150 ms, 2% loss.
3. **Runs per case**: initial copy, no-change re-run, incremental re-run, and an interrupted
   transfer resumed.
4. **Commands** (equivalent options):

   ```bash
   # baseline
   rsync -a --stats --partial  src/ host:/dst/            # over SSH
   rsync -a --stats --partial  src/ rsync://host/mod/dst/ # daemon, unencrypted

   # srsync
   srsync -a --stats --stats-file run.json --partial src/ host:mod/dst/
   srsync -a --stats -j 16 --congestion bbr          src/ host:mod/dst/
   ```

5. **Record** wall time, wire bytes, and CPU on both ends; for srsync keep the `--stats-file`
   JSON, which includes the pipeline table and the bottleneck verdict.
6. **Drop caches** (`echo 3 > /proc/sys/vm/drop_caches` on Linux, `purge` on macOS) between cold
   runs so disk caching does not dominate.

Expected outcomes, to be confirmed: the largest wins on small-file trees over WAN (H1) and on
lossy links (H4); similar or slightly better results on a clean LAN for large incompressible files,
where both tools are limited by disk or a single core's encryption speed (H5).

---

## 14. Where srsync is not (yet) faster

These are real limitations of the current implementation, found while checking the code for this
document. They are candidates for future work; [§15](#15-improving-the-not-yet-faster-cases)
explains each one in more depth and proposes concrete improvements.

| Limitation | Detail | Impact | Possible fix |
|---|---|---|---|
| **Transfers start after the compare finishes** | Transfer jobs are now sent to a bounded scheduler while listings are still being compared; small batches flush at 256 files, 4 MiB, or 50 ms. | The first transferred bytes can overlap the remaining scan and compare, though compare stays sequential. | Implemented in `receiver.rs`; measure first-byte latency on deep trees. |
| **Single-threaded walk and compare** | Sender directory reads use bounded parallel waves; receiver destination name/stat lookup uses a reusable bounded metadata pool. `io_threads` now controls both paths. | Directory metadata work can use multiple cores; the current sender wave prefetch still serializes listing emission and FileId allocation. | Implemented in `sender.rs` and `srsync-fs/src/platform.rs`; a bulk macOS `getattrlistbulk` path remains future work. |
| **One QUIC connection** | All streams share one connection, encrypted by one core. | Expected ceiling of ≈ 3–5 Gbit/s per session (H5). | `Control::Join` is reserved in the protocol for multiple connections per session (`ARCHITECTURE.md` §6.9). |
| **Per-stream window on a single large file** | Default is now 16 MiB; `--stream-window` and client/server config accept 8–256 MiB. When no explicit value is set, the client uses a prior host RTT/rate sample to choose a bounded BDP-based value. | A window still cannot exceed the 64 MiB connection window, and one stream may remain limited on very long, very fast paths. | Configurable window shipped; splitting one file across streams remains protocol work. |
| **Signature built from scratch every time** | Optional receiver cache keys signatures by device, inode, size, mtime, and chunk parameters; hits avoid the pre-transfer basis read. After an install, cache population currently rereads and hashes the new file and is included in receiver disk/hash statistics. | A cache hit moves the read off the critical pre-transfer path, but does not reduce total bytes read across a changed-file run until signature generation is integrated with the write/chunk pipeline. | Cache storage and validation are implemented in `signature_cache.rs`; eliminating the refresh read is future work. |
| **macOS clone path** | APFS delta materialization uses `fclonefileat` and patches changed ranges; unsupported filesystems fall back to ordinary copying. | APFS can share unchanged blocks; `fcopyfile` is not used. | Implemented behind `#[cfg(target_os = "macos")]`; not executed on this Linux host. |
| **UDP buffer limits** | The endpoint reports granted send/receive buffer sizes, warns once when either is below half the 8 MiB request, and Linux stats include `/proc/net/udp{,6}` drops. | Kernel drop counts are local endpoint observations and are unavailable on macOS. | Added `contrib/sysctl.d/90-srsync.conf`; README documents Linux and macOS tuning. |
| **Handshake size** | PQ certificates and key shares enlarge the handshake. | Negligible except for very small transfers on very slow links. | — (security requirement). |
| **Local copies** | Whole/delta local jobs can bypass framing via reflink or `copy_range`; source metadata is rechecked and changed sources fall back to the normal transfer path. | The fast path applies to regular files; small-file batches and special files still use the in-memory link. | Implemented; `--stats` reports local fast copies. |

---

## 15. Improving the not-yet-faster cases

This section records implementation guidance and current status for each limitation from
[§14](#14-where-srsync-is-not-yet-faster). Several original suggestions are now shipped; the
status summary below supersedes any older “Today” or “Suggestions” wording retained in the detailed
design notes. Code snippets remain sketches, not compiled implementation fragments.

| Item | Current status |
|---|---|
| 1 — streaming transfers | Implemented with a bounded receiver job channel and 50 ms small-file batch flush. |
| 2 — parallel scan/compare | Implemented as ordered parallel sender read waves and parallel destination metadata lookup. |
| 3 — multiple QUIC connections | Deferred; requires a negotiated join token and capability. |
| 4 — large-file stream window | 16 MiB default and 8–256 MiB configurable; adaptive BDP selection uses cached host samples. Splitting a file remains deferred. |
| 5 — signature cache | Implemented as an optional bounded, validated, no-follow cache; hits avoid basis reads before transfer, while post-install cache refresh currently rereads the new file and is counted in stats. |
| 6 — macOS clone path | Implemented with APFS `fclonefileat` and clone-and-patch; macOS execution remains unverified here. |
| 7 — UDP buffers | One-time visible warning, local stats, Linux kernel drop parsing, and a sysctl drop-in implemented; macOS drop counters are unavailable. |
| 8 — handshake size | No change; post-quantum handshake cost remains an intentional security trade-off. |
| 9 — local copy bypass | Implemented for eligible regular files with source re-stat and stream fallback. |

Ground rules for every item:

* **Measure first.** Each item names the `--stats` fields that show the problem. Capture a
  baseline with `--stats --stats-format json --stats-file before.json` on the dataset that
  exhibits it (see [§13](#13-how-to-measure-the-difference)), and compare after the change.
* **Keep the protocol stable where possible.** Items marked *no protocol change* can ship in either
  the client or the server alone. Items that need new messages must be negotiated through the
  `caps` bit field in `Hello`/`HelloAck`, so an old peer keeps working with the old behavior.
* **Keep the safety properties.** Every new code path must still go through `SafeRoot`, stay
  cancelable through the session's cancellation token, and use bounded queues.

### 15.1 Start transferring before the compare finishes

**Today.** `run_receiver` (`crates/srsync-engine/src/receiver.rs`) compares each directory as soon
as its listing arrives, but `compare_directory` only pushes `FileTransferJob`s into a `Vec`. That
`Vec` is handed to `execute_transfers` after `ListFrame::End`, once the list decoder and pump have
been joined. On a tree with millions of entries, the network stays idle for the whole scan and
compare, which can take minutes.

The sender is already ready for an earlier start: its accept loop in `run_sender`
(`sender.rs`) serves transfer streams *concurrently* with `run_walk_and_encode`. Because the
receiver opens the transfer streams, the change is entirely on the receiving side.

**Suggestions.**

1. **Stream jobs into the transfer scheduler (main fix, no protocol change).** Replace the
   `Vec<FileTransferJob>` with a bounded `tokio::sync::mpsc` channel. Start the streaming scheduler as
   a task before the list loop, and have it pull jobs from the channel, batch them, and dispatch
   them under the existing semaphore.

   ```rust
   // sketch: receiver.rs
   let (job_tx, job_rx) = mpsc::channel::<FileTransferJob>(4 * BATCH_MAX_FILES);
   let xfer = tokio::spawn(execute_transfers_streaming(ctx.clone(), dir_table.clone(),
                                                       id_map.clone(), job_rx, /* meters */));
   // in the ListFrame::Dir arm, compare_directory(.., &job_tx) sends instead of pushing;
   // a full channel naturally pauses the compare (backpressure), it never grows without bound.
   // after ListFrame::End:
   drop(job_tx);          // closes the channel; the scheduler drains and returns
   xfer.await??;
   ```

2. **Batch with a size-or-time flush.** Implemented: the batcher closes at `BATCH_MAX_FILES`,
   `BATCH_MAX_BYTES`, or after 50 ms; large files (whole or delta) dispatch immediately.

3. **Share the directory and ID tables safely.** Implemented with `RwLock`-protected directory and
   ID maps, and a shared installed-entry map. A directory is registered before jobs within it are
   submitted.

4. **Leave the later phases where they are.** Hard links (which need their targets installed),
   `--delete` (which needs the full list and the `io_errors` count) and bottom-up directory
   finalization keep running after all transfers. Only the transfer phase moves earlier.

5. **Progress and statistics.** The progress total grows while transfers run, which the progress
   bar already handles while scanning. `phase_compare_us` and `phase_transfer_us` will overlap,
   so the text report should show the overlap rather than adding them up.

**How to tell it worked.** The time to the first transferred byte becomes roughly one directory's
compare time instead of the full scan. In `--stats`, the overlap between `compare` and `transfer`
should be close to the shorter of the two, and wall clock should approach
`max(scan, transfer)` instead of `scan + transfer`.

**Tests to add.** A local sync of a deep tree that asserts transfers started before
`ListFrame::End` (for example, an event counter observed in a test hook), plus the existing
hard-link, delete and finalization tests unchanged.

### 15.2 Parallelize the walk and the compare

**Today.** The sender walks the tree in one `spawn_blocking` task (`run_walk_and_encode`), and
the receiver compares inline in the list loop. `EngineTuning::io_threads` (`min(2 × cores, 16)`)
only sizes the `StageMeter`s. On a no-change re-run of millions of files, each side is limited by
one thread issuing `getdents` and `statx`/`fstatat` calls, the same ceiling rsync has
(hypothesis H2).

**Suggestions.**

1. **Sender: a directory worker pool.** `WalkJob`s already describe a directory by its `SafeRoot`
   path components rather than an open fd, so they can be handed to several workers. Use
   `io_threads` workers that each take a `WalkJob`, open the directory, `read_dir` and `lstat` its
   entries, and return a finished listing. One encoder thread serializes listings onto the list
   stream. The receiver already accepts listings in any order as long as a directory's parent came
   first (it parks the rest in `gated`), so the encoder only has to keep that rule: send a listing
   after its parent's listing.

   ```rust
   // sketch: sender.rs
   let (job_tx, job_rx) = crossbeam_channel::bounded::<WalkJob>(1024);
   let (out_tx, out_rx) = crossbeam_channel::bounded::<DirListing>(64);
   for _ in 0..ctx.tuning.io_threads {
       let (job_rx, job_tx, out_tx) = (job_rx.clone(), job_tx.clone(), out_tx.clone());
       std::thread::spawn(move || walk_worker(job_rx, job_tx, out_tx)); // stat + filter
   }
   // encoder thread: assigns DirIds, enforces parent-before-child, encodes, flushes every 10 ms
   ```

   The tricky parts are termination (count outstanding jobs, since workers also produce jobs) and
   keeping `--one-file-system`, filters and the `EMFILE` bound (at most one open directory per
   worker) intact.

2. **Receiver: compare in workers too.** `compare_directory` does a `read_dir` and a stat per
   destination entry. Run it on a small pool, keyed by directory, and merge results back in order
   so job submission and `pending_deletes` stay deterministic. This combines naturally with
   [§15.1](#151-start-transferring-before-the-compare-finishes): workers send jobs straight into
   the transfer channel.

3. **Cheaper metadata calls.** On Linux, ask `statx` for only the fields the quick check needs
   (size, mtime, mode, type, and owner when preserving). On macOS, `getattrlistbulk` returns names
   and attributes for many entries in one call and can replace `readdir` + one `fstatat` per
   entry.

4. **Make `io_threads` real.** Once the pools exist, `io_threads` should size them, and the
   `scan`/`compare` meters will then show the parallelism that `Busy%` already assumes.

*No protocol change*: listings already carry directory IDs and may arrive in any parent-first
order.

**How to tell it worked.** On a no-change re-run of a large tree, the `scan` (remote) and
`compare` (local) stage times drop roughly with the number of workers until the disk or the
metadata cache becomes the limit; `Files scanned` per second in the report rises accordingly.
The best test dataset is a tree of 1–10 million small files on a warm cache and on a cold cache.

### 15.3 Scale beyond one QUIC connection

**Today.** Every stream of a session shares one QUIC connection. quinn encrypts and decrypts a
connection's packets on the task that drives it, so one core does all the AES-GCM or ChaCha20
work and packet processing. The expected ceiling is about 3–5 Gbit/s per session (hypothesis
H5), which matters only on 10 Gbit/s and faster links.

**Suggestions.**

1. **Measure before building anything.** On a 10 Gbit/s or 25 Gbit/s test link, run a large-file
   pull and check whether one core sits at 100% in the quinn driver (`perf top`, or
   `Busy%` of `read+delta`/`apply` well below 100% while throughput plateaus). If it does not, this
   item is not needed.
2. **Cheaper packets first.** Make sure UDP GSO/GRO is in effect (quinn uses it automatically on
   Linux when the kernel supports it), and allow a larger path MTU where the network supports it,
   so the same throughput needs fewer packets and fewer system calls.
3. **Multiple connections per session with `Control::Join`.** The protocol already reserves
   `Control::Join { session_id, token }`. The `HelloAck` would carry a join token. The client opens
   `N` more connections (each with the full mutual-TLS handshake, so the security model is
   unchanged) and sends `Join` on each. The server attaches them to the existing session, and
   transfer streams are spread round-robin or by least outstanding bytes. quinn runs each
   connection on its own driver task, so encryption spreads across cores.
4. **Guardrails.** Count joined connections against `max_sessions_per_key` and the handshake
   limit, bind the token to the authenticated key fingerprint, and expire it after a few seconds.

*Protocol change*: needs a capability bit and the join token in `HelloAck`; old peers simply never
see extra connections.

**How to tell it worked.** `Wire rate` on a single large transfer scales with the number of
connections until the disk or the NIC is the limit, and per-core CPU use is spread evenly.

### 15.4 A single large file held back by its stream window

**Today.** A file is sent on one transfer stream whose receive window defaults to 16 MiB
(`TransportTuning::stream_window`), configurable from 8 to 256 MiB. With several transfers running, the 64 MiB connection window
is shared and the link stays full. When one large file is the *last* active transfer, it alone
has to fill the path, and a stream can then have at most its configured window in flight. The
default 16 MiB supports about 1.34 Gbit/s at 100 ms RTT or 134 Mbit/s at 1 s RTT.

The live 88 MiB pull quoted earlier logged `peer claims to be blocked at stream level` repeatedly
while the 44 MiB `Sam-selected.zip` was the last file in flight. On that LAN (1–2 ms RTT) a 16 MiB
window is far more than the bandwidth-delay product, so the message mainly means the receiving
application was not reading as fast as data arrived (the `apply` stage writes and hashes the
file). On long paths the window itself becomes the limit.

**Suggestions.**

1. **Select a useful bounded window (implemented, no protocol change).** In quinn 0.11 the
   per-stream receive window is fixed when the connection is configured. Each receiving peer sets
   its own advertised value. The default is 16 MiB; explicit client/server settings accept 8–256
   MiB, and the client remembers host RTT/rate samples and uses
   `clamp(2 × rate × RTT, 16 MiB, 256 MiB)` unless overridden. A configured `--bwlimit` is used as
   the rate input. The connection window is raised to at least the stream window.
3. **Split very large files across several streams (protocol change).** Let the receiver request
   byte ranges of one file on several transfer streams (for example 4 ranges of a 10 GiB file),
   write them with `pwrite` at their offsets into the same preallocated temporary file, and verify
   the whole-file BLAKE3 digest at the end as today. This also spreads hashing and decompression
   across cores. It requires a range field in the transfer request and a capability bit.
4. **Keep the receiver's apply stage ahead.** Make sure the apply worker never waits on hashing:
   BLAKE3 can hash the received slabs on a second thread (or with `blake3`'s `rayon` feature for
   large slabs) while the first thread writes, and the bridge queue (`bridge.rs`, 4 × 256 KiB) can be
   enlarged for large files so short disk stalls do not immediately close the window.

**How to tell it worked.** The `peer claims to be blocked at stream level` debug messages stop or
become rare at the end of a transfer, `Wire rate` during the tail of a run stays near the rate
seen while many files were active, and the `apply` stage no longer shows `WaitIn%` caused by the
network.

### 15.5 Avoid re-reading the basis for every signature

**Today.** For each delta transfer the receiver opens the old destination file (and any partial)
and runs `build_signature` over all of it on a blocking worker (`receiver.rs`, the `Delta` branch
of the single-file transfer). A 50 GiB virtual-machine image with a 10 MiB change therefore costs
a 50 GiB read and BLAKE3 pass on the receiver before the first delta byte is requested. rsync has
the same cost, so this is not a regression, but it is the dominant cost of small changes to very
large files and is visible as a high `signature` `Busy%` in the pipeline table.

**Suggestions.**

1. **A signature cache on the receiver (implemented, no protocol change).** The client accepts
   `--signature-cache PATH` or client config; the daemon has a per-module `signature_cache` path.
   Cache keys include `(device, inode, size, mtime, ChunkParams)`. A hit avoids the pre-transfer
   basis read, and a miss falls back to building the signature normally. Current cache population
   rereads and hashes the installed file after the transfer; the bytes are included in stats, so
   the cache moves I/O off the critical pre-transfer path but does not yet reduce total bytes read
   for a changed-file run. Computing signatures as output chunks are written is follow-up work.
2. **Only cache when parameters will match.** The cached signature is usable only if the next
   run's `ChunkParams::for_size(new_size)` equals the cached parameters. Since the average chunk
   size changes only at power-of-two size boundaries, this holds for most edits. On a mismatch the
   receiver simply rebuilds the signature as today.
3. **Treat cache files as untrusted input.** They live in a writable directory, so parse them with
   the same size limits as wire data, never let them influence which files are opened, and write
   them with `O_NOFOLLOW` and mode `0600`.
4. **Overlap signature reading with the request.** Without a cache, the receiver can stream
   `SigPart` frames as each window is hashed instead of after the whole signature is built, so the
   sender starts chunking the new file earlier. The protocol already sends the signature in parts,
   so this needs no protocol change.

**How to tell it worked.** On a re-run after a small change to a large file, `Receiver disk/CPU`
`read` bytes drop from about the file size to about the changed bytes, and the `signature` stage
time drops to near zero.

### 15.6 Fast copies on macOS

**Today.** `MacFs::reflink` uses `fclonefileat`; APFS clones the basis file into the temporary
destination and the receiver patches changed ranges. Unsupported filesystems fall back to the
existing `pread`/`pwrite` copy path. The whole-file local-copy shortcut also tries this clone before
using `copy_range`.

**Implementation details** (the `fclonefileat` call is behind `#[cfg(target_os = "macos")]` and
has a `// SAFETY:` comment, as the guidelines require):

1. **Whole-file clone with `fclonefileat`.** When a delta turns out to need most of the old file
   unchanged, clone the old file to the temporary name with `fclonefileat(src_fd, dst_dir_fd,
   tmp_name, 0)` and then patch only the changed ranges with `pwrite`. On APFS this is an
   instant metadata operation, and unchanged blocks are shared on disk. Fall back to the current
   path on `ENOTSUP` or `EXDEV` (other filesystems, other volumes).
2. The existing `PlatformFs::reflink` callers now use the same clone-and-patch flow on macOS and Linux.
3. **Larger, aligned copies.** For the remaining `copy_range` calls, enlarge the buffer (1–4 MiB),
   disable caching for one-shot data with `F_NOCACHE`, and coalesce adjacent `Copy` operations
   (already done in `compute_delta_borrowed`) into single calls.
4. **The same clone-and-patch on Linux.** The design (`ARCHITECTURE.md`, post-v1 item) describes
   clone-and-patch with `FICLONE` for Btrfs and XFS; it is the same code path with a different
   system call and should be built once for both platforms.

*No protocol change.*

**How to tell it worked.** On APFS, `Receiver disk/CPU` `write` bytes for a small change to a large
file drop from roughly the file size to roughly the changed bytes, and the `apply` stage time drops
with them.

### 15.7 UDP socket buffers

**Today.** `endpoint.rs` `bind` requests 8 MiB send and receive buffers, logs a debug message when
the kernel grants less than half, and continues. On a default Linux system `net.core.rmem_max` is
about 208 KiB, so at high rates bursts of packets can be dropped by the kernel before quinn sees
them, which looks like network loss and makes the congestion controller back off.

**Suggestions.**

1. **Warn where the user can see it.** Promote the debug message to a one-time warning (and a
   field in `--stats`, for example `UDP buffers: rx 208 KiB of 8 MiB requested`) that names the
   README's kernel tuning section.
2. **Ship the tuning with the service.** Add a `contrib/sysctl.d/90-srsync.conf` with
   `net.core.rmem_max` and `wmem_max`, and mention it in the systemd installation steps. On macOS,
   document `kern.ipc.maxsockbuf`.
3. **Report kernel drops.** On Linux, read the socket's drop counter (`SO_RXQ_OVFL` ancillary data
   or `/proc/net/udp` drops) and include it in the Network section of `--stats`, so kernel drops
   are not confused with path loss.

*No protocol change.*

### 15.8 Handshake size

The post-quantum key exchange and ML-DSA-65 certificates are a security requirement, and their
cost is one handshake per run. Two things can still reduce their effect:

* **Reuse the connection for several operations.** A future "multi-sync" mode (several source
  and destination pairs, or a watch mode that syncs repeatedly) would pay the handshake once.
* **Ed25519 identities where acceptable.** Ed25519 certificates are much smaller than ML-DSA-65
  ones and save a round trip on very slow links. The key exchange stays post-quantum
  (`X25519MLKEM768`), so recorded traffic stays protected; only authentication becomes
  classical. Servers that require `min_identity = "ml-dsa-65"` keep refusing them.

0-RTT stays disabled for replay protection; this document does not propose changing that.

### 15.9 Local copies

A local copy runs the full sender and receiver over the in-memory `MemLink`, so every file is
read, framed, passed through a channel, and written. That is correct and keeps one code path, but
it does more work than a plain copy.

**Suggestions.**

1. **Bypass framing for whole-file local transfers.** When both ends are local, copy whole files
   with `copy_file_range` (Linux) or `fcopyfile`/`fclonefileat` (macOS) directly between the
   source and the temporary destination, and still verify and install them as today. On
   copy-on-write filesystems this makes a local copy nearly free.
2. **Benefit from §15.1 and §15.2.** Streaming jobs and parallel walks help local copies as much
   as remote ones, because local runs on large trees are usually limited by metadata operations.

### 15.10 Suggested order of work

| Priority | Item | Payoff | Effort | Protocol change |
|---|---|---|---|---|
| 1 | [§15.1](#151-start-transferring-before-the-compare-finishes) Stream jobs during the compare | Large on big trees: first byte after one directory, not the whole scan | Medium (receiver only) | No |
| 2 | [§15.4](#154-a-single-large-file-held-back-by-its-stream-window) items 1–2: larger, configurable stream window | Large on long-RTT paths for large files | Small | No |
| 3 | [§15.2](#152-parallelize-the-walk-and-the-compare) Parallel walk and compare | Large on no-change re-runs of millions of files | Medium–large | No |
| 4 | [§15.7](#157-udp-socket-buffers) UDP buffer warning and sysctl file | Avoids silent drops at high rates | Small | No |
| 5 | [§15.6](#156-fast-copies-on-macos) macOS `fclonefileat` and clone-and-patch | Large for deltas on APFS | Small–medium | No |
| 6 | [§15.5](#155-avoid-re-reading-the-basis-for-every-signature) Receiver signature cache | Large for small changes to very large files | Medium | No |
| 7 | [§15.4](#154-a-single-large-file-held-back-by-its-stream-window) item 3: split large files | Large single-file transfers on fast links | Medium | Yes |
| 8 | [§15.3](#153-scale-beyond-one-quic-connection) Multiple connections | Only above ~3–5 Gbit/s | Large | Yes |
| 9 | [§15.9](#159-local-copies) Local copy bypass | Local copies only | Small–medium | No |

Items 1, 2, 4.1–4.2, 5, 6, 7 and 9 are implemented without changing the protocol. Item 4.3 (range
requests) and multiple connections remain protocol changes and are deferred; the handshake item
is an intentional non-change.

---

## 16. Tuning guide

| Situation | What to try | Why |
|---|---|---|
| Many small files, high RTT | Defaults (batching is automatic); `-j 16` | More batches in flight hide the RTT |
| Large files over a long fat pipe | `-j 16`; raise UDP buffers (README "Kernel tuning") | More streams use more of the 64 MiB connection window |
| Lossy Wi-Fi, cellular, or congested WAN | `--congestion bbr` | BBR does not treat random loss as congestion |
| Compressible data (source code, logs, CSV) on a slow link | `-z` (optionally `--compress-level 6`) | zstd trades CPU for wire bytes |
| Already-compressed media | Do not use `-z`, or rely on the automatic skip list | Avoids wasted CPU |
| Fast LAN, CPU-bound sender | No `-z`; consider `-W/--whole-file` | Skips delta and compression CPU when bandwidth is cheap |
| Unchanged large files, need content verification | `-c/--checksum` | Lazy materialization avoids rewriting identical files |
| Interrupted transfers | `--partial`, `--retries N` | Partials become delta bases on the next attempt |
| Sharing a link politely | `--bwlimit 50M` | Token bucket on transfer streams only |
| Unsure what limits you | `--stats` | The pipeline table and bottleneck verdict name the slow stage |

Defaults can be set per host in the client configuration (`jobs`, `compress`, `compress_level`,
`congestion`, `bwlimit`); see the README.

---

## 17. Appendix: performance-relevant constants

| Constant | Value | Location |
|---|---|---|
| `max_peer_bidi_streams` | 64 | `srsync-net/src/transport.rs` |
| `stream_window` | 16 MiB default; 8–256 MiB configurable | `srsync-net/src/transport.rs`; client and daemon config |
| `connection_window` (= send window) | 64 MiB | `srsync-net/src/transport.rs` |
| `keep_alive` / `idle_timeout` | 5 s / 30 s | `srsync-net/src/transport.rs` |
| Congestion controller | CUBIC (BBR optional) | `srsync-net/src/transport.rs` |
| `UDP_BUFFER_BYTES` | 8 MiB | `srsync-net/src/transport.rs`, used in `endpoint.rs` |
| `--jobs` default | 8 | `srsync-cli/src/client.rs` |
| `max_transfer_streams` | 64 | `srsync-engine/src/lib.rs` `EngineTuning` |
| `io_threads` | `min(2 × cores, 16)` | `srsync-engine/src/lib.rs` `EngineTuning`; sender walk and filesystem metadata workers |
| `SMALL_FILE_THRESHOLD` | 64 KiB | `srsync-engine/src/receiver.rs` |
| `BATCH_MAX_FILES` / `BATCH_MAX_BYTES` | 256 / 4 MiB | `srsync-engine/src/receiver.rs` |
| `DELTA_MIN_SIZE` | 256 KiB | `srsync-engine/src/receiver.rs` |
| `PARTIAL_MIN_SIZE` | 1 MiB | `srsync-engine/src/receiver.rs` |
| `MAX_VERIFY_RETRIES` | 2 | `srsync-engine/src/receiver.rs` |
| `READ_SLAB` | 1 MiB | `srsync-engine/src/sender.rs` |
| List flush interval / list zstd level | 10 ms / 1 | `srsync-engine/src/sender.rs` |
| `PUMP_SLAB` × `PUMP_QUEUE` | 256 KiB × 4 | `srsync-engine/src/bridge.rs` |
| `--bwlimit` burst | `max(64 KiB, rate × 100 ms)` | `srsync-engine/src/bridge.rs` |
| zstd default level | 3 (range 1–19) | `srsync-cli/src/client.rs` |
| zstd decoder window cap | 2^24 (16 MiB) | `srsync-cli/src/client.rs`, receiver |
| Chunk average | `size / 8192` → power of two, 16 KiB – 1 MiB; min = avg/4, max = avg×4 | `srsync-proto` `ChunkParams::for_size` |
| Chunk hash | BLAKE3, 128 bits | `srsync-delta/src/lib.rs` `chunk_hash` |
| `MAX_BASES` | 4 | `srsync-proto/src/limits.rs` |
| `MAX_FRAME` / `MAX_DATA` | 1 MiB / 1 MiB | `srsync-proto/src/limits.rs` |
| `MAX_BATCH_FILES` (protocol limit) | 1,024 | `srsync-proto/src/limits.rs` |
