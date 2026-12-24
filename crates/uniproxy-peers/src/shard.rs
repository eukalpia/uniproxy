//! Shards of a `peers` section (HAProxy `stktable_get_key_shard`): an entry belongs to shard
//! `XXH64(key, seed) % shards + 1`, where the seed is `XXH64(table name, 0)`. A member with a
//! `shard` gets only the entries of that shard; a member with no shard gets all of them. The hash
//! must agree with HAProxy's, so a mixed cluster sends the same entries to the same members.

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

/// XXH64 of `input` with `seed`, as in HAProxy's `xxhash.h`.
pub fn xxh64(input: &[u8], seed: u64) -> u64 {
    fn round(acc: u64, lane: u64) -> u64 {
        acc.wrapping_add(lane.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1)
    }
    fn merge(acc: u64, lane: u64) -> u64 {
        (acc ^ round(0, lane)).wrapping_mul(P1).wrapping_add(P4)
    }
    fn word(b: &[u8]) -> u64 {
        let mut w = [0u8; 8];
        w.copy_from_slice(&b[..8]);
        u64::from_le_bytes(w)
    }
    let len = input.len();
    let mut rest = input;
    let mut h = if len >= 32 {
        let (mut v1, mut v2, mut v3, mut v4) = (seed.wrapping_add(P1).wrapping_add(P2), seed.wrapping_add(P2), seed, seed.wrapping_sub(P1));
        while rest.len() >= 32 {
            v1 = round(v1, word(&rest[0..]));
            v2 = round(v2, word(&rest[8..]));
            v3 = round(v3, word(&rest[16..]));
            v4 = round(v4, word(&rest[24..]));
            rest = &rest[32..];
        }
        let mut h = v1.rotate_left(1).wrapping_add(v2.rotate_left(7)).wrapping_add(v3.rotate_left(12)).wrapping_add(v4.rotate_left(18));
        for v in [v1, v2, v3, v4] {
            h = merge(h, v);
        }
        h
    } else {
        seed.wrapping_add(P5)
    };
    h = h.wrapping_add(len as u64);
    while rest.len() >= 8 {
        h ^= round(0, word(rest));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        rest = &rest[8..];
    }
    if rest.len() >= 4 {
        let mut w = [0u8; 4];
        w.copy_from_slice(&rest[..4]);
        h ^= u64::from(u32::from_le_bytes(w)).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        rest = &rest[4..];
    }
    for &b in rest {
        h ^= u64::from(b).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

/// The seed of a table: HAProxy hashes its id.
pub fn table_seed(name: &str) -> u64 {
    xxh64(name.as_bytes(), 0)
}

/// The shard of the hashed `key` with the table's `seed` and `shards` shards: 1 to `shards`. 0
/// when the section has no shards.
pub fn shard_with_seed(key: &[u8], seed: u64, shards: u32) -> u32 {
    if shards == 0 {
        return 0;
    }
    (xxh64(key, seed) % u64::from(shards)) as u32 + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values printed by HAProxy's own `xxhash.h` (XXH64) for these inputs.
    #[test]
    fn matches_haproxy_xxhash() {
        assert_eq!(xxh64(b"", 0), 0xef46_db37_51d8_e999);
        assert_eq!(xxh64(b"abc", 0), 0x44bc_2cf5_ad77_0999);
        assert_eq!(xxh64(b"", 12345), 0x9558_4af7_701f_808d);
        assert_eq!(xxh64(b"abc", 12345), 0x0170_0e64_f6f2_3509);
        assert_eq!(xxh64(b"127.0.0.1", 0), 0xc08b_1587_df65_b7a7);
        assert_eq!(xxh64(b"127.0.0.1", 12345), 0x560c_8a52_6d21_3544);
        assert_eq!(xxh64(b"a-long-key-of-more-than-thirty-two-bytes-to-hit-stripes", 0), 0x6da7_b38d_7701_5136);
        assert_eq!(xxh64(b"a-long-key-of-more-than-thirty-two-bytes-to-hit-stripes", 12345), 0x6316_d9c4_d945_0689);
        assert_eq!(xxh64(b"t", 0), 0x938d_507d_8517_a864);
        assert_eq!(xxh64(&[10, 0, 0, 7], 0), 0xaa20_c24f_0753_00c7);
    }

    #[test]
    fn the_seed_is_the_hash_of_the_table_name_and_the_shard_is_in_range() {
        assert_eq!(table_seed("t"), 0x938d_507d_8517_a864);
        for key in [&b"10.0.0.7"[..], b"", b"abc"] {
            let s = shard_with_seed(key, table_seed("t"), 3);
            assert!((1..=3).contains(&s));
        }
        assert_eq!(shard_with_seed(b"abc", table_seed("t"), 0), 0);
        // (seed(t) xxh64 of "abc") % 2 + 1, computed from the values above.
        assert_eq!(shard_with_seed(b"abc", table_seed("t"), 2), (xxh64(b"abc", table_seed("t")) % 2) as u32 + 1);
    }

    /// HAProxy hashes an integer key as the host holds it (little endian here) and a string up to
    /// its first NUL. The values are from its xxhash.h with the seed of the table `t`.
    #[test]
    fn integer_and_string_keys_hash_as_haproxy_hashes_them() {
        use crate::store::TableStore;
        use crate::table::{DataSpec, DataType, KeyType, TableDef};
        let seed = table_seed("t");
        assert_eq!(xxh64(&[2, 1, 0, 0], seed), 0x36b6_e483_bed6_2237);
        assert_eq!(xxh64(b"ab", seed), 0xc4be_d111_4121_b5d3);
        let int_def = TableDef::new("t", KeyType::Sint, 4, 60_000, vec![DataSpec::new(DataType::Gpc0)]).unwrap();
        let mut ints = TableStore::with_capacity(int_def, 10);
        ints.set_shards(2);
        // 258 is 00 00 01 02 on the wire (big endian) and 02 01 00 00 in the host's memory.
        assert_eq!(ints.shard_of(&258i32.to_be_bytes()), shard_with_seed(&[2, 1, 0, 0], seed, 2));
        let str_def = TableDef::new("t", KeyType::Str, 8, 60_000, vec![DataSpec::new(DataType::Gpc0)]).unwrap();
        let mut strs = TableStore::with_capacity(str_def, 10);
        strs.set_shards(2);
        assert_eq!(strs.shard_of(b"ab\0cd\0\0\0"), shard_with_seed(b"ab", seed, 2));
        assert_eq!(strs.shard_of(b"ab"), shard_with_seed(b"ab", seed, 2));
    }

    /// Without shards nothing is hashed: every entry has shard 0.
    #[test]
    fn without_shards_the_shard_is_zero_for_every_key() {
        use crate::store::TableStore;
        use crate::table::{DataSpec, DataType, KeyType, TableDef};
        let def = TableDef::new("t", KeyType::Ipv4, 4, 60_000, vec![DataSpec::new(DataType::Gpc0)]).unwrap();
        let store = TableStore::with_capacity(def, 10);
        assert_eq!(store.shard_of(&[10, 0, 0, 7]), 0);
    }
}
