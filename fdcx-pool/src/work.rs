//! FDCX work rules, written from the node source (fdcx-core 7c60184: src/primitives/block.cpp GetPoWHash, src/pow.cpp,
//! src/rpc/mining.cpp getblocktemplate = Bitcoin Core v32.1) and the stratum client of fdcx-miner (ckpool-style Bitcoin
//! stratum v1). The node's standard getblocktemplate gives the transactions; the pool builds the coinbase itself:
//! BIP34 height + 8-byte extranonce (4 bytes ours = extranonce1, 4 bytes the miner's = extranonce2), payout, witness
//! commitment. No dev fund, no extra outputs.

use crate::common::sha256d;

/// The extranonce pushed in the coinbase scriptSig right after the BIP34 height: extranonce1 (per session, ours) then
/// extranonce2 (rolled by the miner).
pub const EXTRANONCE_LEN: usize = 8;
pub const EN1_LEN: usize = 4;
pub const EN2_LEN: usize = 4;
/// Coinbase transaction version (as the node's own templates).
pub const COINBASE_VERSION: u32 = 2;

/// The header fields of one block (raw byte order for the hashes, as serialized).
#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    pub version: u32,
    pub prev: [u8; 32],
    pub merkle: [u8; 32],
    pub time: u32,
    pub bits: u32,
    pub nonce: [u8; 4],
}

impl Header {
    /// The 80-byte header as serialized (and hashed for the block id).
    pub fn bytes(&self) -> [u8; 80] {
        let mut h = [0u8; 80];
        h[..4].copy_from_slice(&self.version.to_le_bytes());
        h[4..36].copy_from_slice(&self.prev);
        h[36..68].copy_from_slice(&self.merkle);
        h[68..72].copy_from_slice(&self.time.to_le_bytes());
        h[72..76].copy_from_slice(&self.bits.to_le_bytes());
        h[76..80].copy_from_slice(&self.nonce);
        h
    }

    /// The block id: sha256d of the 80-byte header, raw order (as Bitcoin).
    pub fn id(&self) -> [u8; 32] {
        sha256d(&self.bytes())
    }
}

/// The block height as the coinbase scriptSig must start (BIP34: `CScript() << height`).
pub fn bip34_height(height: u64) -> Vec<u8> {
    match height {
        0 => vec![0x00],
        1..=16 => vec![0x50 + height as u8],
        _ => {
            let mut n = height.to_le_bytes().to_vec();
            while n.len() > 1 && n[n.len() - 1] == 0 {
                n.pop();
            }
            if n[n.len() - 1] & 0x80 != 0 {
                n.push(0); // room for the sign bit
            }
            let mut v = vec![n.len() as u8];
            v.extend(n);
            v
        }
    }
}

/// The coinbase around the extranonce: (coinb1, coinb2), non-witness serialization. coinb1 ends with the push opcode
/// of the extranonce; coinb2 starts with the input's sequence and ends with the lock time. Outputs in order.
pub fn coinbase_parts(height: u64, outputs: &[(u64, Vec<u8>)]) -> (Vec<u8>, Vec<u8>) {
    let h = bip34_height(height);
    let mut c1 = COINBASE_VERSION.to_le_bytes().to_vec();
    c1.push(1); // one input
    c1.extend_from_slice(&[0u8; 32]);
    c1.extend_from_slice(&[0xff; 4]);
    c1.extend(compact_size(h.len() + 1 + EXTRANONCE_LEN));
    c1.extend(h);
    c1.push(EXTRANONCE_LEN as u8);
    let mut c2 = vec![0xff; 4]; // sequence
    c2.extend(compact_size(outputs.len()));
    for (value, script) in outputs {
        c2.extend_from_slice(&value.to_le_bytes());
        c2.extend(compact_size(script.len()));
        c2.extend_from_slice(script);
    }
    c2.extend_from_slice(&[0u8; 4]); // lock time
    (c1, c2)
}

/// The coinbase with our extranonce in place, without witness: its sha256d is the txid (merkle leaf).
pub fn coinbase(coinb1: &[u8], extranonce: &[u8; EXTRANONCE_LEN], coinb2: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(coinb1.len() + EXTRANONCE_LEN + coinb2.len());
    c.extend_from_slice(coinb1);
    c.extend_from_slice(extranonce);
    c.extend_from_slice(coinb2);
    c
}

/// The coinbase as it goes in the block: segwit marker and flag, and the 32-byte zero witness reserved value
/// (BIP141; needed because the coinbase carries the witness commitment).
pub fn coinbase_with_witness(coinb1: &[u8], extranonce: &[u8; EXTRANONCE_LEN], coinb2: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(coinb1.len() + EXTRANONCE_LEN + coinb2.len() + 36);
    c.extend_from_slice(&coinb1[..4]);
    c.extend_from_slice(&[0x00, 0x01]);
    c.extend_from_slice(&coinb1[4..]);
    c.extend_from_slice(extranonce);
    c.extend_from_slice(&coinb2[..coinb2.len() - 4]);
    c.extend_from_slice(&[0x01, 0x20]);
    c.extend_from_slice(&[0u8; 32]);
    c.extend_from_slice(&coinb2[coinb2.len() - 4..]);
    c
}

/// Folds a transaction id up a merkle branch (index 0: the coinbase is always the left side).
pub fn merkle_root(txid: &[u8; 32], branch: &[[u8; 32]]) -> [u8; 32] {
    let mut h = *txid;
    for b in branch {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&h);
        buf[32..].copy_from_slice(b);
        h = sha256d(&buf);
    }
    h
}

/// The merkle root of a full list of txids (Bitcoin: the last one paired with itself).
pub fn merkle_root_of(txids: &[[u8; 32]]) -> [u8; 32] {
    if txids.is_empty() {
        return [0; 32];
    }
    let mut level = txids.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for i in (0..level.len()).step_by(2) {
            let r = level[(i + 1).min(level.len() - 1)];
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&level[i]);
            buf[32..].copy_from_slice(&r);
            next.push(sha256d(&buf));
        }
        level = next;
    }
    level[0]
}

/// The branch of index 0 for a list of txids (the first entry, the coinbase, is not used).
pub fn branch_of(txids: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    let mut level = txids.to_vec();
    while level.len() > 1 {
        out.push(level[1.min(level.len() - 1)]);
        let mut next = Vec::new();
        for i in (0..level.len()).step_by(2) {
            let r = level[(i + 1).min(level.len() - 1)];
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&level[i]);
            buf[32..].copy_from_slice(&r);
            next.push(sha256d(&buf));
        }
        level = next;
    }
    out
}

/// Bitcoin's compact size prefix.
pub fn compact_size(n: usize) -> Vec<u8> {
    match n {
        0..=0xfc => vec![n as u8],
        0xfd..=0xffff => {
            let mut v = vec![0xfd];
            v.extend_from_slice(&(n as u16).to_le_bytes());
            v
        }
        _ => {
            let mut v = vec![0xfe];
            v.extend_from_slice(&(n as u32).to_le_bytes());
            v
        }
    }
}

/// The serialized block: header, transaction count, coinbase (with witness), the template's transactions.
pub fn block_bytes(h: &Header, coinbase_witness: &[u8], txs: &[Vec<u8>]) -> Vec<u8> {
    let mut b = h.bytes().to_vec();
    b.extend(compact_size(1 + txs.len()));
    b.extend_from_slice(coinbase_witness);
    for t in txs {
        b.extend_from_slice(t);
    }
    b
}

/// The 256-bit target of a compact nBits (arith_uint256::SetCompact), little-endian; None if negative/overflowing/zero.
pub fn target_from_bits(bits: u32) -> Option<[u8; 32]> {
    let size = (bits >> 24) as usize;
    let mut word = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 || word == 0 {
        return None;
    }
    let mut t = [0u8; 32];
    if size <= 3 {
        word >>= 8 * (3 - size);
        t[..4].copy_from_slice(&word.to_le_bytes());
    } else {
        let shift = size - 3;
        let wb = word.to_le_bytes();
        for i in 0..3 {
            if wb[i] != 0 && shift + i >= 32 {
                return None;
            }
            if shift + i < 32 {
                t[shift + i] = wb[i];
            }
        }
    }
    (t != [0u8; 32]).then_some(t)
}

/// a <= b for little-endian 256-bit values (the node compares uint256 this way).
pub fn le_leq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    true
}

/// Stratum's prevhash field: the serialized (raw) previous block hash with the bytes of every 4-byte word reversed
/// (fdcx-miner applies flip32 to get the header bytes back, like cgminer/ckpool).
pub fn stratum_prevhash(prev: &[u8; 32]) -> String {
    let mut f = [0u8; 32];
    for w in 0..8 {
        for i in 0..4 {
            f[w * 4 + i] = prev[w * 4 + 3 - i];
        }
    }
    crate::common::hex(&f)
}

/// Bitcoin's difficulty-1 target 0x00000000ffff0000...0 as a float (ckpool "truediffone"; fdcx-miner uses the same).
pub const TRUEDIFFONE: f64 = 26959535291011309493156476344723991336010898738574164086137773096960.0;

/// The share target of a stratum difficulty, little-endian: ckpool's target_from_diff(), which fdcx-miner's
/// boundaryFromDiff() mirrors, so pool and miner agree to the last bit.
pub fn target_from_diff(diff: f64) -> [u8; 32] {
    let mut t = [0u8; 32];
    if diff <= 0.0 {
        return [0xff; 32];
    }
    const B192: f64 = 6277101735386680763835789423207666416102355444464034512896.0;
    const B128: f64 = 340282366920938463463374607431768211456.0;
    const B64: f64 = 18446744073709551616.0;
    let mut d = TRUEDIFFONE / diff;
    for (off, b) in [(24usize, B192), (16, B128), (8, B64)] {
        let h = (d / b) as u64; // saturates at u64::MAX like the C cast does for in-range values
        t[off..off + 8].copy_from_slice(&h.to_le_bytes());
        d -= h as f64 * b;
    }
    let h = d as u64;
    t[..8].copy_from_slice(&h.to_le_bytes());
    t
}

/// The stratum difficulty of a target (network difficulty for a block target).
pub fn diff_of_target(target: &[u8; 32]) -> f64 {
    TRUEDIFFONE / crate::common::le_to_f64(target).max(1.0)
}

/// A cheap check of what a miner sent as login before the node is asked: bech32 (fdcx1...) or base58 characters.
/// The node's validateaddress decides.
pub fn address_shape_ok(a: &str) -> bool {
    (26..=90).contains(&a.len()) && a.bytes().all(|c| c.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{display_hex, sha256d};

    #[test]
    fn bip34() {
        assert_eq!(bip34_height(1), vec![0x51]);
        assert_eq!(bip34_height(16), vec![0x60]);
        assert_eq!(bip34_height(17), vec![0x01, 0x11]);
        assert_eq!(bip34_height(127), vec![0x01, 0x7f]);
        assert_eq!(bip34_height(128), vec![0x02, 0x80, 0x00]);
        assert_eq!(bip34_height(255), vec![0x02, 0xff, 0x00]);
        assert_eq!(bip34_height(256), vec![0x02, 0x00, 0x01]);
        // 8259 = 0x2043: the official pool's block 8259 starts its scriptSig with 02 43 20.
        assert_eq!(bip34_height(8259), vec![0x02, 0x43, 0x20]);
    }

    #[test]
    fn coinbase_layout() {
        let pay = {
            let mut s = vec![0x00, 0x14];
            s.extend_from_slice(&[7u8; 20]);
            s
        };
        let (c1, c2) = coinbase_parts(300, &[(6_400_000_000, pay.clone()), (0, vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed])]);
        let en = [1, 2, 3, 4, 5, 6, 7, 8];
        let tx = coinbase(&c1, &en, &c2);
        // version 2, one input, null prevout, scriptSig = push(height 300) push8(extranonce1 + extranonce2)
        assert_eq!(&tx[..5], &[2, 0, 0, 0, 1]);
        assert_eq!(&tx[5..41], &[[0u8; 32].as_slice(), &[0xff; 4]].concat()[..]);
        assert_eq!(&tx[41..54], &[12, 0x02, 0x2c, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(tx.len(), c1.len() + 8 + c2.len());
        // coinb1 ends right before extranonce1, coinb2 starts right after extranonce2 (stratum v1 split).
        assert_eq!(*c1.last().unwrap(), 0x08);
        assert_eq!(&c2[..4], &[0xff; 4]);
        let w = coinbase_with_witness(&c1, &en, &c2);
        assert_eq!(&w[..6], &[2, 0, 0, 0, 0, 1]);
        assert_eq!(w.len(), tx.len() + 2 + 34);
        assert_eq!(&w[w.len() - 38..w.len() - 4], &[[0x01u8, 0x20].as_slice(), &[0u8; 32]].concat()[..]);
    }

    #[test]
    fn compact_targets() {
        // Mainnet block 1 start bits 0x1d00ffff: difficulty 1 (2^32 hashes).
        let t = target_from_bits(0x1d00_ffff).unwrap();
        assert_eq!(display_hex(&t), format!("00000000ffff{}", "0".repeat(52)));
        assert!((diff_of_target(&t) - 1.0).abs() < 1e-9);
        // Block 8259 bits 1c0850a7: the explorer says difficulty 30.78708469817501.
        let t = target_from_bits(0x1c08_50a7).unwrap();
        assert!((diff_of_target(&t) - 30.78708469817501).abs() < 1e-9, "{}", diff_of_target(&t));
        // Regtest 0x207fffff: about 2 hashes.
        let r = target_from_bits(0x207f_ffff).unwrap();
        assert!((crate::common::work_of(&r) - 2.0).abs() < 0.01);
        assert!(le_leq(&[0; 32], &t) && !le_leq(&[0xff; 32], &t));
        assert!(target_from_bits(0x0100_0000).is_none());
    }

    #[test]
    fn share_targets_like_ckpool() {
        // diff 1 -> 0x00000000ffff0000...: the same as bits 0x1d00ffff.
        assert_eq!(target_from_diff(1.0), target_from_bits(0x1d00_ffff).unwrap());
        // diff 2 -> 0x000000007fff8000...
        assert_eq!(display_hex(&target_from_diff(2.0)), format!("000000007fff8{}", "0".repeat(51)));
        // A fractional difficulty (GPU shares are well below 1 on FDCX): 1/16 -> 0x0000000ffff0...
        assert_eq!(display_hex(&target_from_diff(1.0 / 16.0)), format!("0000000ffff{}", "0".repeat(53)));
        for d in [1.0 / 1024.0, 0.03125, 1.0, 30.787, 1e6] {
            let back = diff_of_target(&target_from_diff(d));
            assert!((back / d - 1.0).abs() < 1e-9, "{d} -> {back}");
        }
        assert_eq!(target_from_diff(0.0), [0xff; 32]);
    }

    #[test]
    fn prevhash_flip32() {
        let mut raw = [0u8; 32];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = i as u8;
        }
        let s = stratum_prevhash(&raw);
        assert!(s.starts_with("03020100070605040b0a0908"), "{s}");
        assert_eq!(sha256d(b"").len(), 32);
    }

    #[test]
    fn merkle() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        for txids in [vec![a], vec![a, b], vec![a, b, c], vec![a, b, c, a, b]] {
            assert_eq!(merkle_root(&txids[0], &branch_of(&txids)), merkle_root_of(&txids));
        }
        assert_eq!(merkle_root_of(&[a]), a);
    }

    #[test]
    fn addresses() {
        assert!(address_shape_ok("fdcx1qehx6yq3y4njjnz29dqgjwnwh0rnzka45vn4m88"));
        assert!(address_shape_ok("rfdcx1qehx6yq3y4njjnz29dqgjwnwh0rnzka45vn4m88"));
        assert!(!address_shape_ok("fdcx1q.bad-worker-name"));
        assert!(!address_shape_ok("fdcx1q"));
    }
}
