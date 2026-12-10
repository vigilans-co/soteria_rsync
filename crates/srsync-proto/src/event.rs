use serde::{Deserialize, Serialize};

use crate::types::{EntryKind, TransferMode};

#[derive(Serialize, Deserialize, Debug)]
pub enum EventFrame {
    Event(Event),
    Progress(ProgressSnapshot),
    Log {
        level: u8,
        target: String,
        message: String,
    },
    End,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Event {
    Phase(Phase),
    Connected(Box<ConnInfo>),
    Decision(Box<Decision>),
    Item(Box<Item>),
    Deleted {
        path: Vec<u8>,
        kind: EntryKind,
    },
    Warning {
        path: Option<Vec<u8>>,
        code: WarnCode,
        message: String,
    },
    Error {
        path: Option<Vec<u8>>,
        code: ErrorCode,
        message: String,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Connecting,
    Handshake,
    Scanning,
    Transferring,
    Deleting,
    Finalising,
    Done,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ConnInfo {
    pub peer_addr: String,
    pub host_display: String,
    pub local_identity: String,
    pub peer_identity: String,
    pub handshake_ms: u64,
    pub rtt_ms: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Decision {
    pub path: Vec<u8>,
    pub kind: EntryKind,
    pub size: u64,
    pub action: Action,
    pub reason: Reason,
    pub detail: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    UpToDate,
    MetaOnly,
    Batch,
    Whole,
    Delta,
    Mkdir,
    Symlink,
    HardLink,
    Skip,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    New,
    SizeDiffers,
    MtimeDiffers,
    ChecksumRequested,
    KindDiffers,
    MetaDiffers,
    Same,
    Filtered,
    IgnoreExisting,
    ExistingOnly,
    NewerOnDest,
    SizeOutOfRange,
    SpecialSkipped,
    SymlinkSkipped,
    PartialExists,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Item {
    pub path: Vec<u8>,
    pub kind: EntryKind,
    pub change: ItemChange,
    pub link_target: Option<Vec<u8>>,
    pub mode: Option<TransferMode>,
    pub logical: u64,
    pub matched: u64,
    pub literal: u64,
    pub elapsed_us: u64,
    pub dry_run: bool,
}

/// Bitset for rsync-style itemize flags (§11.3).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ItemChange {
    pub sent: bool,
    pub received: bool,
    pub local_change: bool,
    pub hard_link: bool,
    pub new_entry: bool,
    pub checksum: bool,
    pub size: bool,
    pub time: bool,
    pub perms: bool,
    pub owner: bool,
    pub group: bool,
    pub xattrs: bool,
}

impl ItemChange {
    pub fn format_prefix(&self, kind: EntryKind, is_push: bool) -> String {
        let y = if self.hard_link {
            'h'
        } else if self.local_change {
            'c'
        } else if self.sent || self.received {
            if is_push { '<' } else { '>' }
        } else {
            '.'
        };
        let x = match kind {
            EntryKind::File => 'f',
            EntryKind::Dir => 'd',
            EntryKind::Symlink => 'L',
            EntryKind::Special => 'S',
        };
        if self.new_entry {
            return format!("{y}{x}+++++++++");
        }
        let c = if self.checksum { 'c' } else { '.' };
        let s = if self.size { 's' } else { '.' };
        let t = if self.time { 't' } else { '.' };
        let p = if self.perms { 'p' } else { '.' };
        let o = if self.owner { 'o' } else { '.' };
        let g = if self.group { 'g' } else { '.' };
        let xattr = if self.xattrs { 'x' } else { '.' };
        format!("{y}{x}{c}{s}{t}{p}{o}{g}..{xattr}")
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarnCode {
    SkippedSpecial,
    DuplicateRootEntry,
    Vanished,
    StillChanging,
    DeleteSkippedDueToErrors,
    StalePartial,
    ChownPermissionDenied,
    General,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    SourceIo,
    DestIo,
    VerifyFailed,
    NameCollision,
    NameNotRepresentable,
    NonEmptyDirWithoutDelete,
    MaxDeleteExceeded,
    PermissionDenied,
    General,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ProgressSnapshot {
    pub scan_done: bool,
    pub scanned_entries: u64,
    pub scanned_bytes: u64,
    pub examined_entries: u64,
    pub up_to_date_files: u64,
    pub up_to_date_bytes: u64,
    pub transferred_files: u64,
    pub transferred_bytes: u64,
    pub matched_bytes: u64,
    pub literal_bytes: u64,
    pub deleted: u64,
    pub warnings: u64,
    pub errors: u64,
    pub active: Vec<ActiveTransfer>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ActiveTransfer {
    pub path: Vec<u8>,
    pub size: u64,
    pub done: u64,
    pub mode: TransferMode,
    pub files: u32,
}
