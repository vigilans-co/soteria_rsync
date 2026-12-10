use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MIN_PROTOCOL: u16 = 1;
pub const DEFAULT_PORT: u16 = 8730;
pub const ALPN: &[u8] = b"srsync/1";

/// Stream kind prefix bytes (§6.4).
pub mod stream_kind {
    pub const CONTROL: u8 = 0x01;
    pub const LIST: u8 = 0x02;
    pub const EVENTS: u8 = 0x03;
    pub const TRANSFER: u8 = 0x04;
}

/// Stream codec prefix bytes (§6.4).
pub mod codec {
    pub const NONE: u8 = 0x00;
    pub const ZSTD: u8 = 0x01;
}

/// Identifies one entry of the file list for the lifetime of a session. Assigned by the sender.
/// `FileId(0)` is the transfer root (the destination directory itself).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct FileId(pub u64);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Timestamp {
    pub secs: i64,
    pub nanos: u32,
}

impl Timestamp {
    pub fn diff_ns(self, other: Self) -> u128 {
        let a = (self.secs as i128) * 1_000_000_000 + (self.nanos as i128);
        let b = (other.secs as i128) * 1_000_000_000 + (other.nanos as i128);
        a.abs_diff(b)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Special,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkParams {
    pub min: u32,
    pub avg: u32,
    pub max: u32,
}

impl ChunkParams {
    pub fn for_size(size: u64) -> Self {
        let avg = (size / 8192)
            .next_power_of_two()
            .clamp(16 << 10, 1 << 20) as u32;
        Self {
            min: avg / 4,
            avg,
            max: avg * 4,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Sender,
    Receiver,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferMode {
    Batch,
    Whole,
    Delta,
}

pub mod caps {
    pub const ZSTD: u64 = 1 << 0;
    pub const XATTRS: u64 = 1 << 1;
    pub const HARD_LINKS: u64 = 1 << 2;
    pub const ID_NAMES: u64 = 1 << 3;
    pub const MULTI_BASIS: u64 = 1 << 4;
    pub const ALL_V1: u64 = ZSTD | XATTRS | HARD_LINKS | ID_NAMES | MULTI_BASIS;
}
