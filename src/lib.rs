//! attos-snapshots: hash-linked snapshot chains.
//!
//! Every snapshot links to its parent by an FNV-1a hash: the child
//! hash covers the parent hash and its own payload, so a tampered
//! ancestor breaks validation for every descendant. Snapshots may
//! fork: one parent may have several children, and fork points are
//! reportable.

/// FNV-1a, 64-bit variant. Deterministic, no deps.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = OFFSET;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(PRIME);
    }
    h
}

fn hash_child(parent_hash: u64, payload: &[u8]) -> u64 {
    let mut buf = parent_hash.to_le_bytes().to_vec();
    buf.extend_from_slice(payload);
    fnv1a(&buf)
}

/// One record in a snapshot chain. `hash` covers the parent hash and
/// the payload, never the id: identical content under identical
/// parents hashes identically.
#[derive(Debug, Clone)]
pub struct Record {
    pub id: u64,
    pub parent: Option<u64>,
    pub payload: Vec<u8>,
    pub hash: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    /// No snapshot with that id exists.
    UnknownParent,
    /// A second genesis was attempted (chain already started).
    AlreadySeeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// Unknown leaf id.
    UnknownSnapshot,
    /// A record's hash does not match its parent hash + payload.
    BrokenLink(u64),
}
/// Append-only snapshot store. Ids are assigned in push order,
/// starting at 0 (the genesis).
pub struct SnapshotStore {
    records: Vec<Record>,
}

impl SnapshotStore {
    pub fn new() -> Self {
        Self { records: Vec::new() }
    }

    /// Create the genesis snapshot (no parent). Fails once seeded.
    pub fn push_genesis(&mut self, payload: Vec<u8>) -> Result<u64, PushError> {
        if !self.records.is_empty() {
            return Err(PushError::AlreadySeeded);
        }
        let hash = fnv1a(&payload);
        self.records.push(Record {
            id: 0,
            parent: None,
            payload,
            hash,
        });
        Ok(0)
    }

    /// Create a child of `parent`. Fails closed on unknown parent.
    /// Forks are allowed: several children may share one parent.
    pub fn push_child(&mut self, parent: u64, payload: Vec<u8>) -> Result<u64, PushError> {
        let p = self
            .records
            .get(parent as usize)
            .ok_or(PushError::UnknownParent)?;
        let id = self.records.len() as u64;
        let hash = hash_child(p.hash, &payload);
        self.records.push(Record { id, parent: Some(parent), payload, hash });
        Ok(id)
    }

    pub fn get(&self, id: u64) -> Option<&Record> {
        self.records.get(id as usize)
    }
}

impl SnapshotStore {
    /// Validate a chain from `leaf` back to genesis by recomputing
    /// each link's hash. Returns the number of records walked.
    pub fn verify(&self, leaf: u64) -> Result<usize, ChainError> {
        let mut id = leaf;
        let mut steps = 0usize;
        loop {
            let rec = self
                .records
                .get(id as usize)
                .ok_or(ChainError::UnknownSnapshot)?;
            let expected = match rec.parent {
                None => fnv1a(&rec.payload),
                Some(p) => {
                    let parent = self
                        .records
                        .get(p as usize)
                        .ok_or(ChainError::UnknownSnapshot)?;
                    hash_child(parent.hash, &rec.payload)
                }
            };
            if expected != rec.hash {
                return Err(ChainError::BrokenLink(rec.id));
            }
            steps += 1;
            match rec.parent {
                None => return Ok(steps),
                Some(p) => id = p,
            }
        }
    }

    /// Fork points: ids with more than one child. Sorted ascending.
    pub fn fork_points(&self) -> Vec<u64> {
        let mut counts: Vec<u64> = vec![0; self.records.len()];
        for rec in &self.records {
            if let Some(p) = rec.parent {
                if let Some(c) = counts.get_mut(p as usize) {
                    *c += 1;
                }
            }
        }
        counts
            .iter()
            .enumerate()
            .filter(|(_, c)| **c > 1)
            .map(|(i, _)| i as u64)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_is_stable() {
        // Known FNV-1a vectors (64-bit).
        assert_eq!(fnv1a(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a(b"hello"), 0xa430_d846_80aa_bd0b);
    }

    #[test]
    fn genesis_rejects_second_seed() {
        let mut s = SnapshotStore::new();
        assert_eq!(s.push_genesis(b"g".to_vec()), Ok(0));
        assert_eq!(s.push_genesis(b"g2".to_vec()), Err(PushError::AlreadySeeded));
    }

    #[test]
    fn child_rejects_unknown_parent() {
        let mut s = SnapshotStore::new();
        s.push_genesis(b"g".to_vec()).unwrap();
        assert_eq!(s.push_child(7, b"x".to_vec()), Err(PushError::UnknownParent));
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;

    fn store() -> SnapshotStore {
        let mut s = SnapshotStore::new();
        s.push_genesis(b"genesis".to_vec()).unwrap();
        s
    }

    #[test]
    fn verify_walks_full_chain() {
        let mut s = store();
        let a = s.push_child(0, b"a".to_vec()).unwrap();
        let b = s.push_child(a, b"b".to_vec()).unwrap();
        assert_eq!(s.verify(b), Ok(3));
        assert_eq!(s.verify(99), Err(ChainError::UnknownSnapshot));
    }

    #[test]
    fn tampered_payload_breaks_link() {
        let mut s = store();
        let a = s.push_child(0, b"a".to_vec()).unwrap();
        let b = s.push_child(a, b"b".to_vec()).unwrap();
        // Tamper with the genesis payload after hashing.
        s.records[0].payload = b"TAMPERED".to_vec();
        assert_eq!(s.verify(b), Err(ChainError::BrokenLink(0)));
        // A tampered ancestor breaks validation for every descendant,
        // including the direct child: the walk always reaches genesis.
        assert_eq!(s.verify(a), Err(ChainError::BrokenLink(0)));
    }

    #[test]
    fn identical_content_hashes_identically() {
        let mut s = SnapshotStore::new();
        s.push_genesis(b"g".to_vec()).unwrap();
        let a = s.push_child(0, b"same".to_vec()).unwrap();
        let b = s.push_child(0, b"same".to_vec()).unwrap();
        assert_eq!(s.get(a).unwrap().hash, s.get(b).unwrap().hash);
    }

    #[test]
    fn fork_points_report_branches() {
        let mut s = store();
        let a = s.push_child(0, b"a".to_vec()).unwrap();
        let _b = s.push_child(0, b"b".to_vec()).unwrap();
        let _c = s.push_child(a, b"c".to_vec()).unwrap();
        assert_eq!(s.fork_points(), vec![0]);
    }

    #[test]
    fn no_forks_is_empty() {
        let mut s = store();
        let a = s.push_child(0, b"a".to_vec()).unwrap();
        let _b = s.push_child(a, b"b".to_vec()).unwrap();
        assert!(s.fork_points().is_empty());
    }
}
