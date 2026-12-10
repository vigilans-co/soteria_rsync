use serde::{Deserialize, Serialize};

use crate::filter::FilterRule;
use crate::stats::SideStats;

#[derive(Serialize, Deserialize, Debug)]
pub enum Control {
    Hello(Box<Hello>),
    HelloAck(HelloAck),
    Finished(Box<SideStats>),
    FinishedAck(Box<SideStats>),
    Abort(Abort),
    Join {
        session_id: [u8; 16],
        token: [u8; 32],
    },
    ListModules,
    Modules(Vec<ModuleInfo>),
}

/// Deliberately without the module's directory: clients never learn server paths (§3.3.5).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ModuleInfo {
    pub name: String,
    pub comment: String,
    pub read_only: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Hello {
    pub protocol: u16,
    pub min_protocol: u16,
    pub software: String,
    pub caps: u64,
    pub direction: Direction,
    pub module: String,
    pub paths: Vec<RemotePath>,
    pub options: SessionOptions,
    pub event_level: EventLevel,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RemotePath {
    pub path: Vec<u8>,
    pub trailing_slash: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Push,
    Pull,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventLevel {
    Errors,
    Progress,
    Itemize,
    Debug,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preserve {
    pub links: bool,
    pub perms: bool,
    pub times: bool,
    pub owner: bool,
    pub group: bool,
    pub xattrs: bool,
    pub hard_links: bool,
}

impl Default for Preserve {
    fn default() -> Self {
        Self {
            links: true,
            perms: true,
            times: true,
            owner: false,
            group: false,
            xattrs: false,
            hard_links: false,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompareMode {
    #[default]
    QuickCheck,
    SizeOnly,
    Checksum,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SessionOptions {
    pub recursive: bool,
    pub preserve: Preserve,
    pub compare: CompareMode,
    pub modify_window_ns: u64,
    pub update_only: bool,
    pub ignore_existing: bool,
    pub existing_only: bool,
    pub whole_file: bool,
    pub compress_level: Option<i8>,
    pub skip_compress: Vec<String>,
    pub jobs: u16,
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
    pub filters: Vec<FilterRule>,
    pub bwlimit: Option<u64>,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            preserve: Preserve::default(),
            compare: CompareMode::QuickCheck,
            modify_window_ns: 0,
            update_only: false,
            ignore_existing: false,
            existing_only: false,
            whole_file: false,
            compress_level: None,
            skip_compress: Vec::new(),
            jobs: 8,
            delete: false,
            delete_excluded: false,
            max_delete: None,
            dry_run: false,
            partial: true,
            fsync: false,
            one_file_system: false,
            numeric_ids: false,
            mkpath: false,
            min_size: None,
            max_size: None,
            filters: Vec::new(),
            bwlimit: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct HelloAck {
    pub protocol: u16,
    pub software: String,
    pub caps: u64,
    pub session_id: [u8; 16],
    pub max_transfer_streams: u16,
    pub bwlimit: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Abort {
    pub code: AbortCode,
    pub message: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortCode {
    Protocol,
    Version,
    Unsupported,
    PermissionDenied,
    NotFound,
    Io,
    Limit,
    Cancelled,
    Internal,
}
