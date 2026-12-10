use serde::{Deserialize, Serialize};

use crate::types::{ChunkParams, FileId, Timestamp};

#[derive(Serialize, Deserialize, Debug)]
pub enum RequestFrame {
    Full {
        file: FileId,
    },
    Batch {
        files: Vec<BatchItem>,
    },
    Delta {
        file: FileId,
        params: ChunkParams,
        bases: u8,
    },
    SigPart {
        basis: u8,
        chunks: Vec<ChunkSig>,
    },
    RequestEnd,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BatchItem {
    pub file: FileId,
    pub have: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkSig {
    pub len: u32,
    pub hash: [u8; 16],
}

#[derive(Serialize, Deserialize, Debug)]
pub enum TransferFrame {
    FileHeader {
        file: FileId,
        size: u64,
        mtime: Timestamp,
    },
    Data {
        len: u32,
    },
    Copy {
        basis: u8,
        first: u32,
        count: u32,
    },
    FileEnd {
        len: u64,
        hash: [u8; 32],
        changed_during_read: bool,
    },
    Unchanged {
        file: FileId,
    },
    FileError {
        file: FileId,
        kind: FileErrorKind,
        message: String,
    },
    StreamEnd,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileErrorKind {
    Vanished,
    PermissionDenied,
    Io,
    NotAFile,
}
