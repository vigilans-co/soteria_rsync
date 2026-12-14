use std::io::{self, Cursor, Read};

use fastcdc::v2020::FastCDC;
use proptest::prelude::*;
use srsync_delta::*;

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state = seed.wrapping_add(0x9e3779b97f4a7c15);
    for chunk in out.chunks_mut(8) {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

struct SmallReader<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
}

impl<'a> Read for SmallReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.step).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn windowed_chunker_matches_whole_buffer() {
    let data = pseudo_random(5 << 20, 42);
    let p = ChunkParams::for_size(data.len() as u64);
    let expected: Vec<(u64, usize)> =
        FastCDC::new(&data, p.min as usize, p.avg as usize, p.max as usize)
            .map(|c| (c.offset as u64, c.length))
            .collect();

    for step in [4096, 1_000_000, usize::MAX] {
        let mut got = Vec::new();
        let total = for_each_chunk(
            SmallReader {
                data: &data,
                pos: 0,
                step,
            },
            p,
            |off, chunk| {
                got.push((off, chunk.len()));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(total as usize, data.len());
        assert_eq!(got, expected);
    }
}

#[test]
fn delta_scenarios_from_spec() {
    // Use 4 MiB basis (same characteristics as §8.6, fast in unit tests)
    let basis = pseudo_random(4 << 20, 1);
    let p = ChunkParams::for_size(basis.len() as u64);
    let (sig_len, sigs) = build_signature(Cursor::new(&basis), p).unwrap();
    assert_eq!(sig_len as usize, basis.len());

    let mut idx = BasisIndex::default();
    idx.add_basis_sigs(&sigs);
    assert_eq!(idx.num_bases(), 1);

    // 1. Identical file
    let mut ops = Vec::new();
    let sum = compute_delta(Cursor::new(&basis), p, &idx, |op| {
        ops.push(op);
        Ok(())
    })
    .unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(sum.literal, 0);
    assert_eq!(sum.matched as usize, basis.len());
    let mut rebuilt = Vec::new();
    let (w, h) = apply_ops(&[&basis], &idx, &ops, &mut rebuilt).unwrap();
    assert_eq!(w as usize, basis.len());
    assert_eq!(h, sum.hash);
    assert_eq!(rebuilt, basis);

    // 2. Insert 1,000 bytes in the middle
    let mut inserted = basis[..1_000_000].to_vec();
    inserted.extend_from_slice(&pseudo_random(1000, 99));
    inserted.extend_from_slice(&basis[1_000_000..]);
    let mut ops = Vec::new();
    let sum = compute_delta(Cursor::new(&inserted), p, &idx, |op| {
        ops.push(op);
        Ok(())
    })
    .unwrap();
    assert!(sum.matched as f64 / inserted.len() as f64 > 0.98);
    let mut rebuilt = Vec::new();
    let (_, h) = apply_ops(&[&basis], &idx, &ops, &mut rebuilt).unwrap();
    assert_eq!(h, sum.hash);
    assert_eq!(rebuilt, inserted);

    // 3. Delete 100,000 bytes
    let mut deleted = basis[..500_000].to_vec();
    deleted.extend_from_slice(&basis[600_000..]);
    let mut ops = Vec::new();
    let sum = compute_delta(Cursor::new(&deleted), p, &idx, |op| {
        ops.push(op);
        Ok(())
    })
    .unwrap();
    assert!(sum.matched as f64 / deleted.len() as f64 > 0.97);
    let mut rebuilt = Vec::new();
    let (_, h) = apply_ops(&[&basis], &idx, &ops, &mut rebuilt).unwrap();
    assert_eq!(h, sum.hash);
    assert_eq!(rebuilt, deleted);

    // 4. Append 512 KiB
    let mut appended = basis.clone();
    appended.extend_from_slice(&pseudo_random(512 << 10, 77));
    let mut ops = Vec::new();
    let sum = compute_delta(Cursor::new(&appended), p, &idx, |op| {
        ops.push(op);
        Ok(())
    })
    .unwrap();
    assert!(sum.matched as f64 / appended.len() as f64 > 0.85);
    let mut rebuilt = Vec::new();
    let (_, h) = apply_ops(&[&basis], &idx, &ops, &mut rebuilt).unwrap();
    assert_eq!(h, sum.hash);
    assert_eq!(rebuilt, appended);

    // 5. Two 100-byte overwrites far apart
    let mut overwritten = basis.clone();
    overwritten[100_000..100_100].fill(0xAA);
    overwritten[3_000_000..3_000_100].fill(0xBB);
    let mut ops = Vec::new();
    let sum = compute_delta(Cursor::new(&overwritten), p, &idx, |op| {
        ops.push(op);
        Ok(())
    })
    .unwrap();
    assert!(sum.matched as f64 / overwritten.len() as f64 > 0.95);
    let mut rebuilt = Vec::new();
    let (_, h) = apply_ops(&[&basis], &idx, &ops, &mut rebuilt).unwrap();
    assert_eq!(h, sum.hash);
    assert_eq!(rebuilt, overwritten);

    // 6. Unrelated file
    let unrelated = pseudo_random(1 << 20, 555);
    let mut ops = Vec::new();
    let sum = compute_delta(Cursor::new(&unrelated), p, &idx, |op| {
        ops.push(op);
        Ok(())
    })
    .unwrap();
    assert_eq!(sum.matched, 0);
    assert_eq!(sum.literal as usize, unrelated.len());

    // 7. Empty file
    let mut ops = Vec::new();
    let sum = compute_delta(Cursor::new(&[][..]), p, &idx, |op| {
        ops.push(op);
        Ok(())
    })
    .unwrap();
    assert!(ops.is_empty());
    assert_eq!(sum.len, 0);

    // 8. Resume with partial as second basis
    let full = pseudo_random(4 << 20, 888);
    let partial = &full[..2_500_000];
    let p_full = ChunkParams::for_size(full.len() as u64);
    let (_, partial_sigs) = build_signature(Cursor::new(partial), p_full).unwrap();
    let mut idx2 = BasisIndex::default();
    idx2.add_basis_sigs(&sigs); // unrelated basis 0
    idx2.add_basis_sigs(&partial_sigs); // partial basis 1
    let mut ops = Vec::new();
    let sum = compute_delta(Cursor::new(&full), p_full, &idx2, |op| {
        ops.push(op);
        Ok(())
    })
    .unwrap();
    assert!(sum.matched as f64 / full.len() as f64 > 0.55);
    let mut rebuilt = Vec::new();
    let (_, h) = apply_ops(&[&basis, partial], &idx2, &ops, &mut rebuilt).unwrap();
    assert_eq!(h, sum.hash);
    assert_eq!(rebuilt, full);
}

#[test]
fn basis_index_bounds_checks() {
    let mut idx = BasisIndex::default();
    idx.add_basis(vec![(100, [1u8; 16]), (200, [2u8; 16])]);
    assert_eq!(idx.range(0, 0, 2).unwrap(), (0, 300));
    assert_eq!(idx.range(0, 1, 1).unwrap(), (100, 200));
    assert!(idx.range(0, 0, 0).is_err());
    assert!(idx.range(1, 0, 1).is_err());
    assert!(idx.range(0, 1, 2).is_err());
    assert!(idx.range(0, u32::MAX, 2).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn delta_roundtrip_arbitrary(
        basis in proptest::collection::vec(any::<u8>(), 0..65536),
        target in proptest::collection::vec(any::<u8>(), 0..65536),
    ) {
        let p = ChunkParams { min: 1024, avg: 4096, max: 16384 };
        let (_, sigs) = build_signature(Cursor::new(&basis), p).unwrap();
        let mut idx = BasisIndex::default();
        idx.add_basis_sigs(&sigs);
        let mut ops = Vec::new();
        let sum = compute_delta(Cursor::new(&target), p, &idx, |op| {
            ops.push(op);
            Ok(())
        }).unwrap();
        prop_assert_eq!(sum.len as usize, target.len());
        prop_assert_eq!(sum.matched + sum.literal, sum.len);
        let mut rebuilt = Vec::new();
        let (written, hash) = apply_ops(&[&basis], &idx, &ops, &mut rebuilt).unwrap();
        prop_assert_eq!(written, sum.len);
        prop_assert_eq!(hash, sum.hash);
        prop_assert_eq!(rebuilt, target);
    }
}
