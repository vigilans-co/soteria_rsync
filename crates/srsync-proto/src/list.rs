use serde::{Deserialize, Serialize};

use crate::types::{EntryKind, FileId, Timestamp};

#[derive(Serialize, Deserialize, Debug)]
pub enum ListFrame {
    Begin {
        root: Option<Entry>,
    },
    IdMap {
        users: Vec<(u32, String)>,
        groups: Vec<(u32, String)>,
    },
    Dir(DirListing),
    SourceError {
        dir: FileId,
        name: Vec<u8>,
        message: String,
    },
    End(ListEnd),
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DirListing {
    pub dir: FileId,
    pub first: FileId,
    pub entries: Vec<Entry>,
    pub last: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Entry {
    pub name: Vec<u8>,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime: Timestamp,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub extra: Option<Box<EntryExtra>>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct EntryExtra {
    pub link_target: Option<Vec<u8>>,
    pub hard_link_to: Option<FileId>,
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default)]
pub struct ListEnd {
    pub dirs: u64,
    pub files: u64,
    pub bytes: u64,
    pub io_errors: u32,
}
