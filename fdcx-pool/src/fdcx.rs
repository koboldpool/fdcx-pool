//! FDCXHash (FishHash v1 with the FDCX seed) through the vendored fdcx-hash C++ code in light mode: the 72 MB light
//! cache is built once (a few seconds), then every hash computes its DAG items from it (milliseconds). Thread-safe:
//! the cache is read-only after init. Same call as the node's CBlockHeader::GetPoWHash().

unsafe extern "C" {
    fn kobold_fdcx_init() -> i32;
    fn kobold_fdcx_hash(input: *const u8, len: usize, out32: *mut u8);
}

/// Builds the light cache now (otherwise the first hash does it). False if it could not be allocated.
pub fn init() -> bool {
    unsafe { kobold_fdcx_init() == 0 }
}

/// The proof-of-work hash of a serialized 80-byte header, raw byte order (compare as a little-endian number).
pub fn pow_hash(header: &[u8; 80]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { kobold_fdcx_hash(header.as_ptr(), header.len(), out.as_mut_ptr()) };
    out
}

/// FDCXHash of any input (for the fdcx-hash self-test vector).
pub fn hash_bytes(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe { kobold_fdcx_hash(input.as_ptr(), input.len(), out.as_mut_ptr()) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{display_hex, hex, unhex32};
    use crate::work::{Header, le_leq, target_from_bits};

    #[test]
    fn selftest_vector() {
        // fdcx-hash/fdcxhash_selftest.cpp pins this digest (also src/test/fdcx_tests.cpp of the node).
        assert_eq!(
            hex(&hash_bytes(b"the quick brown fox jumps over the lazy dog")),
            "cf1263e09f9db74b3f11f908004106860ce4abfb0a9bdf740bb3f06177e454e9"
        );
    }

    #[test]
    fn mainnet_block_8259() {
        // explorer.feardc.net /api/block/8259 (11 Dec 2026): a real block must meet its own target with our hash,
        // and its id must be sha256d of the same 80 bytes.
        let mut prev = unhex32("d6eef4d621cd06164719b89eea3d11accf9ebcd0214465db9ffd0ceb2f2348c7").unwrap();
        prev.reverse();
        let mut merkle = unhex32("ddbb5d3382af84987bdd18a39fcc67acde52e1c5ddfc1a90423cee914f9e6ea4").unwrap();
        merkle.reverse();
        let h = Header { version: 0x2000_0000, prev, merkle, time: 1796990122, bits: 0x1c08_50a7, nonce: 1856317462u32.to_le_bytes() };
        assert_eq!(display_hex(&h.id()), "733eafb0e135d3e0ebd07bfb1a0ddde106be7020de348e53415af7e05c9dda3a");
        let pow = pow_hash(&h.bytes());
        let target = target_from_bits(h.bits).unwrap();
        assert!(le_leq(&pow, &target), "pow {} above target", display_hex(&pow));
        // One nonce off: almost surely above the target (difficulty 30.8).
        let mut bad = h.clone();
        bad.nonce = 1856317463u32.to_le_bytes();
        assert!(!le_leq(&pow_hash(&bad.bytes()), &target));
    }
}
