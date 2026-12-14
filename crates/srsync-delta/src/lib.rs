use std::collections::HashMap;
use std::io::{self, Read, Write};

use fastcdc::v2020::FastCDC;
use rayon::prelude::*;
pub use srsync_proto::{ChunkParams, ChunkSig};

pub type ChunkHash = [u8; 16];

pub fn chunk_hash(data: &[u8]) -> ChunkHash {
    let h = blake3::hash(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

/// Calls `f(offset, chunk)` for every content-defined chunk of `r`, in order, holding one window
/// in memory. Cut points are identical to `FastCDC::new` over the whole input (§8.6).
pub fn for_each_chunk<R: Read>(
    mut r: R,
    p: ChunkParams,
    mut f: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut buf = vec![0u8; (p.max as usize * 4).max(4 << 20)];
    let (mut filled, mut base, mut eof) = (0usize, 0u64, false);
    loop {
        while !eof && filled < buf.len() {
            match r.read(&mut buf[filled..]) {
                Ok(0) => eof = true,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        let mut consumed = 0usize;
        for c in FastCDC::new(
            &buf[..filled],
            p.min as usize,
            p.avg as usize,
            p.max as usize,
        ) {
            // A cut point is final only if the chunker saw `max` bytes ahead, or the input ended.
            if !eof && filled - c.offset < p.max as usize {
                break;
            }
            f(base + c.offset as u64, &buf[c.offset..c.offset + c.length])?;
            consumed = c.offset + c.length;
        }
        buf.copy_within(consumed..filled, 0);
        filled -= consumed;
        base += consumed as u64;
        if eof && filled == 0 {
            return Ok(base);
        }
    }
}

/// Build the signature for a basis stream, parallelising chunk hashing with rayon across each
/// window. Returns `(total_bytes, sigs)`.
pub fn build_signature<R: Read>(mut r: R, p: ChunkParams) -> io::Result<(u64, Vec<ChunkSig>)> {
    let mut buf = vec![0u8; (p.max as usize * 4).max(4 << 20)];
    let (mut filled, mut base, mut eof) = (0usize, 0u64, false);
    let mut sigs = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();

    loop {
        while !eof && filled < buf.len() {
            match r.read(&mut buf[filled..]) {
                Ok(0) => eof = true,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        spans.clear();
        let mut consumed = 0usize;
        for c in FastCDC::new(
            &buf[..filled],
            p.min as usize,
            p.avg as usize,
            p.max as usize,
        ) {
            if !eof && filled - c.offset < p.max as usize {
                break;
            }
            spans.push((c.offset, c.length));
            consumed = c.offset + c.length;
        }
        if !spans.is_empty() {
            let slice = &buf[..filled];
            let hashed: Vec<ChunkSig> = spans
                .par_iter()
                .map(|&(off, len)| ChunkSig {
                    len: len as u32,
                    hash: chunk_hash(&slice[off..off + len]),
                })
                .collect();
            sigs.extend(hashed);
        }
        buf.copy_within(consumed..filled, 0);
        filled -= consumed;
        base += consumed as u64;
        if eof && filled == 0 {
            return Ok((base, sigs));
        }
    }
}

/// Built by the sender from the receiver's signature frames (and by the receiver for layout).
#[derive(Default, Debug, Clone)]
pub struct BasisIndex {
    /// `layout[basis][chunk] = (offset, len)`
    pub layout: Vec<Vec<(u64, u32)>>,
    map: HashMap<ChunkHash, (u8, u32)>,
}

impl BasisIndex {
    pub fn add_basis(&mut self, sig: impl IntoIterator<Item = (u32, ChunkHash)>) -> u8 {
        let basis = self.layout.len() as u8;
        let mut chunks = Vec::new();
        let mut off = 0u64;
        for (i, (len, hash)) in sig.into_iter().enumerate() {
            self.map.entry(hash).or_insert((basis, i as u32));
            chunks.push((off, len));
            off += len as u64;
        }
        self.layout.push(chunks);
        basis
    }

    pub fn add_basis_sigs(&mut self, sigs: &[ChunkSig]) -> u8 {
        self.add_basis(sigs.iter().map(|s| (s.len, s.hash)))
    }

    /// Resolve a `Copy { basis, first, count }` into `(byte_offset, byte_len)`.
    pub fn range(&self, basis: u8, first: u32, count: u32) -> io::Result<(u64, u64)> {
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero-count copy",
            ));
        }
        let chunks = self
            .layout
            .get(basis as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid basis index"))?;
        let start = first as usize;
        let end = start
            .checked_add(count as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "copy range overflow"))?;
        if end > chunks.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "copy chunk index out of bounds",
            ));
        }
        let off = chunks[start].0;
        let (last_off, last_len) = chunks[end - 1];
        let total = (last_off + last_len as u64).saturating_sub(off);
        Ok((off, total))
    }

    pub fn num_bases(&self) -> usize {
        self.layout.len()
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum DeltaOp {
    Copy { basis: u8, first: u32, count: u32 },
    Data(Vec<u8>),
}

/// Borrowed delta op for zero-copy streaming emission on the sender hot path.
#[derive(Debug, PartialEq, Eq)]
pub enum DeltaOpRef<'a> {
    Copy { basis: u8, first: u32, count: u32 },
    Data(&'a [u8]),
}

#[derive(Debug, Clone, Copy)]
pub struct DeltaSummary {
    pub len: u64,
    pub hash: blake3::Hash,
    pub matched: u64,
    pub literal: u64,
}

/// Sender side (owned `DeltaOp`). One pass over the source: chunk, look up, coalesce adjacent
/// copies, hash the file.
pub fn compute_delta<R: Read>(
    src: R,
    p: ChunkParams,
    index: &BasisIndex,
    mut emit: impl FnMut(DeltaOp) -> io::Result<()>,
) -> io::Result<DeltaSummary> {
    compute_delta_borrowed(src, p, index, |op| match op {
        DeltaOpRef::Copy {
            basis,
            first,
            count,
        } => emit(DeltaOp::Copy {
            basis,
            first,
            count,
        }),
        DeltaOpRef::Data(slice) => emit(DeltaOp::Data(slice.to_vec())),
    })
}

/// Sender side (zero-copy borrowed `DeltaOpRef`).
pub fn compute_delta_borrowed<R: Read>(
    src: R,
    p: ChunkParams,
    index: &BasisIndex,
    mut emit: impl FnMut(DeltaOpRef<'_>) -> io::Result<()>,
) -> io::Result<DeltaSummary> {
    let mut hasher = blake3::Hasher::new();
    let (mut matched, mut literal) = (0u64, 0u64);
    let mut run: Option<(u8, u32, u32)> = None;

    let len = for_each_chunk(src, p, |_, data| {
        hasher.update(data);
        match index.map.get(&chunk_hash(data)) {
            Some(&(basis, idx))
                if index.layout[basis as usize][idx as usize].1 as usize == data.len() =>
            {
                matched += data.len() as u64;
                match &mut run {
                    Some((b, first, count)) if *b == basis && *first + *count == idx => {
                        *count += 1;
                    }
                    _ => {
                        if let Some((basis, first, count)) = run.replace((basis, idx, 1)) {
                            emit(DeltaOpRef::Copy {
                                basis,
                                first,
                                count,
                            })?;
                        }
                    }
                }
            }
            _ => {
                literal += data.len() as u64;
                if let Some((basis, first, count)) = run.take() {
                    emit(DeltaOpRef::Copy {
                        basis,
                        first,
                        count,
                    })?;
                }
                emit(DeltaOpRef::Data(data))?;
            }
        }
        Ok(())
    })?;
    if let Some((basis, first, count)) = run.take() {
        emit(DeltaOpRef::Copy {
            basis,
            first,
            count,
        })?;
    }
    Ok(DeltaSummary {
        len,
        hash: hasher.finalize(),
        matched,
        literal,
    })
}

/// Pure in-memory apply helper for tests and verification.
pub fn apply_ops<W: Write>(
    bases: &[&[u8]],
    index: &BasisIndex,
    ops: &[DeltaOp],
    mut out: W,
) -> io::Result<(u64, blake3::Hash)> {
    let mut hasher = blake3::Hasher::new();
    let mut written = 0u64;
    for op in ops {
        match op {
            DeltaOp::Copy {
                basis,
                first,
                count,
            } => {
                let (off, len) = index.range(*basis, *first, *count)?;
                let src = bases
                    .get(*basis as usize)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing basis"))?;
                let start = off as usize;
                let end = start + len as usize;
                let slice = src.get(start..end).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "basis out of bounds")
                })?;
                hasher.update(slice);
                out.write_all(slice)?;
                written += len;
            }
            DeltaOp::Data(data) => {
                hasher.update(data);
                out.write_all(data)?;
                written += data.len() as u64;
            }
        }
    }
    Ok((written, hasher.finalize()))
}
