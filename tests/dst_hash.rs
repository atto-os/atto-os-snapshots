//! Integration: snapshots' FNV-1a hash against attos-dst's.
//!
//! Both crates implement the same 64-bit FNV-1a (offset basis
//! 0xcbf29ce484222325, prime 0x100000001b3). Snapshot genesis and
//! child hashes must therefore be reproducible with `dst::fnv1a`,
//! and a chain verified by `SnapshotStore::verify` must verify
//! under the dst hash as well.

use attos_dst::fnv1a as dst_fnv1a;
use attos_snapshots::{fnv1a as snapshot_fnv1a, SnapshotStore};

#[test]
fn fnv1a_implementations_agree() {
    let mut corpus: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"a".to_vec(),
        b"attos".to_vec(),
        b"attos-dst/v1".to_vec(),
        (0u8..=255).collect(),
        vec![0xAB; 1024],
    ];
    corpus.push("snapshot-payload".repeat(64).into_bytes());
    for input in &corpus {
        assert_eq!(snapshot_fnv1a(input), dst_fnv1a(input), "input len {}", input.len());
    }
}

#[test]
fn genesis_hash_is_reproducible_with_dst_hash() {
    let mut store = SnapshotStore::new();
    let payload = b"genesis".to_vec();
    let id = store.push_genesis(payload.clone()).unwrap();
    assert_eq!(store.get(id).unwrap().hash, dst_fnv1a(&payload));
}

#[test]
fn child_hash_recomputes_with_dst_hash_and_chain_verifies() {
    let mut store = SnapshotStore::new();
    let genesis = store.push_genesis(b"root".to_vec()).unwrap();
    let child_payload = b"child".to_vec();
    let child = store.push_child(genesis, child_payload.clone()).unwrap();

    let parent_hash = store.get(genesis).unwrap().hash;
    let mut buf = parent_hash.to_le_bytes().to_vec();
    buf.extend_from_slice(&child_payload);
    assert_eq!(store.get(child).unwrap().hash, dst_fnv1a(&buf));
    assert_eq!(store.verify(child), Ok(2));
}
