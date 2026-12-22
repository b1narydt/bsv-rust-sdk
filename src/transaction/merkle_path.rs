//! MerklePath implementation for BUMP format (BRC-74) SPV proofs.
//!
//! Provides compact Merkle proof verification for transaction inclusion in a block.
//! Used by BEEF format and the Wallet layer for SPV verification.

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Write};

use super::error::TransactionError;
use super::{read_varint, write_varint};
use crate::primitives::hash::hash256;
use crate::primitives::utils::{from_hex, to_hex};

/// Maximum Merkle tree height permitted for 64-bit leaf offsets.
///
/// Heights >= 64 would overflow `u64` bit shifts (`offset >> height`, `offset << 1`)
/// and correspond to blocks with at least `2^64` transactions.
pub const MAX_MERKLE_TREE_HEIGHT: usize = 63;

/// Maximum total number of [`MerklePathLeaf`] entries permitted across all
/// levels of a single deserialized BUMP to bound memory amplification from
/// crafted 2-byte duplicate-leaf payloads.
pub const MAX_MERKLE_PATH_TOTAL_LEAVES: usize = 65_536;

/// Compact internal representation of a resolved Merkle tree node in LE wire order.
#[derive(Clone, Copy)]
enum NodeValue {
    Hash([u8; 32]),
    Duplicate,
}

/// A single leaf/node in the Merkle path at a given tree level.
#[derive(Debug, Clone, PartialEq)]
pub struct MerklePathLeaf {
    /// The offset (index) of this node at its level in the tree.
    pub offset: u64,
    /// The hash of this node as a hex string (big-endian display format).
    /// None if this is a duplicate leaf.
    pub hash: Option<String>,
    /// True if this leaf represents a target transaction ID.
    pub txid: bool,
    /// True if the sibling hash is the same as the current node's hash.
    pub duplicate: bool,
}

/// Represents a Merkle Path (BUMP format, BRC-74) for SPV proof verification.
///
/// Contains the block height and a tree of leaves at each level needed
/// to compute the Merkle root from a target transaction ID.
#[derive(Debug, Clone, PartialEq)]
pub struct MerklePath {
    /// The block height in which the transaction is included.
    pub block_height: u32,
    /// Tree levels from bottom (level 0 = leaf level) to top.
    /// Each level contains the leaves/nodes needed for proof computation.
    pub path: Vec<Vec<MerklePathLeaf>>,
}

impl MerklePath {
    /// Create a new MerklePath, validating offsets and root consistency.
    pub fn new(
        block_height: u32,
        path: Vec<Vec<MerklePathLeaf>>,
    ) -> Result<Self, TransactionError> {
        Self::new_inner(block_height, path, true)
    }

    /// Internal constructor with optional legal-offsets-only validation.
    fn new_inner(
        block_height: u32,
        path: Vec<Vec<MerklePathLeaf>>,
        legal_offsets_only: bool,
    ) -> Result<Self, TransactionError> {
        // Validate: at least one level, bounded height (<= 63), no empty level 0,
        // no duplicate offsets at any level, and legal offsets at levels > 0. A BUMP
        // with tree height 0 (the wire carries the height as a byte) has no
        // level to prove anything from; TS throws from its constructor.
        if path.is_empty() {
            return Err(TransactionError::InvalidFormat(
                "Empty merkle path: tree height must be at least 1".to_string(),
            ));
        }
        if path.len() > MAX_MERKLE_TREE_HEIGHT {
            return Err(TransactionError::InvalidFormat(format!(
                "Invalid merkle path: tree height {} exceeds maximum ({MAX_MERKLE_TREE_HEIGHT})",
                path.len()
            )));
        }
        let mut legal_offsets: Vec<HashSet<u64>> =
            (0..path.len()).map(|_| HashSet::new()).collect();

        for (height, leaves) in path.iter().enumerate() {
            if leaves.is_empty() && height == 0 {
                return Err(TransactionError::InvalidFormat(format!(
                    "Empty level at height: {height}"
                )));
            }
            let mut offsets_at_height = HashSet::new();
            for leaf in leaves {
                if offsets_at_height.contains(&leaf.offset) {
                    return Err(TransactionError::InvalidFormat(format!(
                        "Duplicate offset: {}, at height: {}",
                        leaf.offset, height
                    )));
                }
                offsets_at_height.insert(leaf.offset);

                if height == 0 {
                    if !leaf.duplicate {
                        for (h, legal_offset) in legal_offsets
                            .iter_mut()
                            .enumerate()
                            .take(path.len())
                            .skip(1)
                        {
                            let shifted = leaf.offset.checked_shr(h as u32).ok_or_else(|| {
                                TransactionError::InvalidFormat(format!(
                                    "Invalid merkle path: height {h} exceeds offset bit width"
                                ))
                            })?;
                            legal_offset.insert(shifted ^ 1);
                        }
                    }
                } else if legal_offsets_only && !legal_offsets[height].contains(&leaf.offset) {
                    let legal: Vec<String> = legal_offsets[height]
                        .iter()
                        .map(|o| o.to_string())
                        .collect();
                    return Err(TransactionError::InvalidFormat(format!(
                        "Invalid offset: {}, at height: {}, with legal offsets: {}",
                        leaf.offset,
                        height,
                        legal.join(", ")
                    )));
                }
            }
        }

        if path.len() == 1 && path[0].len() == 1 && path[0][0].offset != 0 {
            return Err(TransactionError::InvalidFormat(format!(
                "Invalid merkle path: lone leaf must be at offset 0, got {}",
                path[0][0].offset
            )));
        }

        let mp = MerklePath { block_height, path };

        // Verify all leaves at level 0 compute to the same root, sharing a single
        // memoization table across all leaves so compound BUMPs validate in O(N).
        let level_sorted = mp.level_sorted_flags();
        let mut memo: HashMap<(usize, u64), Option<NodeValue>> = HashMap::new();
        let mut root: Option<String> = None;
        for leaf in &mp.path[0] {
            let computed =
                mp.compute_root_with_memo(leaf.hash.as_deref(), &level_sorted, &mut memo)?;
            if let Some(ref r) = root {
                if *r != computed {
                    return Err(TransactionError::InvalidFormat(
                        "Mismatched roots".to_string(),
                    ));
                }
            } else {
                root = Some(computed);
            }
        }

        Ok(mp)
    }

    /// Parse a MerklePath from BUMP binary format (strict: rejects illegal offsets).
    pub fn from_binary(reader: &mut impl Read) -> Result<Self, TransactionError> {
        Self::from_binary_with(reader, true)
    }

    /// Parse a MerklePath from BUMP binary format, choosing whether to enforce
    /// legal offsets. TS `Beef.fromReader` parses embedded bumps with
    /// `MerklePath.fromReader(br, false)` (legalOffsetsOnly = false) so BEEFs
    /// carrying non-canonical/untrimmed bumps still parse; the `compute_root`
    /// consistency check remains the SPV guard. Standalone `from_binary` stays
    /// strict (`true`).
    pub fn from_binary_with(
        reader: &mut impl Read,
        legal_offsets_only: bool,
    ) -> Result<Self, TransactionError> {
        let block_height_u64 =
            read_varint(reader).map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
        let block_height = u32::try_from(block_height_u64).map_err(|_| {
            TransactionError::InvalidFormat(format!(
                "block_height {block_height_u64} exceeds u32::MAX"
            ))
        })?;
        let mut tree_height_buf = [0u8; 1];
        reader
            .read_exact(&mut tree_height_buf)
            .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
        let tree_height = tree_height_buf[0] as usize;
        if tree_height == 0 {
            return Err(TransactionError::InvalidFormat(
                "Empty merkle path: tree height must be at least 1".to_string(),
            ));
        }
        if tree_height > MAX_MERKLE_TREE_HEIGHT {
            return Err(TransactionError::InvalidFormat(format!(
                "Invalid merkle path: tree height {tree_height} exceeds maximum ({MAX_MERKLE_TREE_HEIGHT})"
            )));
        }

        let mut path: Vec<Vec<MerklePathLeaf>> = Vec::with_capacity(tree_height);
        for _ in 0..tree_height {
            path.push(Vec::new());
        }

        let mut total_leaves: usize = 0;
        for level_vec in path.iter_mut().take(tree_height) {
            let n_leaves_u64 =
                read_varint(reader).map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
            let n_leaves = usize::try_from(n_leaves_u64).map_err(|_| {
                TransactionError::InvalidFormat(format!(
                    "Invalid merkle path: leaf count {n_leaves_u64} exceeds maximum ({MAX_MERKLE_PATH_TOTAL_LEAVES})"
                ))
            })?;
            total_leaves = total_leaves.checked_add(n_leaves).ok_or_else(|| {
                TransactionError::InvalidFormat(format!(
                    "Invalid merkle path: total leaf count exceeds maximum ({MAX_MERKLE_PATH_TOTAL_LEAVES})"
                ))
            })?;
            if total_leaves > MAX_MERKLE_PATH_TOTAL_LEAVES {
                return Err(TransactionError::InvalidFormat(format!(
                    "Invalid merkle path: total leaf count {total_leaves} exceeds maximum ({MAX_MERKLE_PATH_TOTAL_LEAVES})"
                )));
            }
            level_vec.reserve(n_leaves.min(1024));
            for _ in 0..n_leaves {
                let offset = read_varint(reader)
                    .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
                let mut flags_buf = [0u8; 1];
                reader
                    .read_exact(&mut flags_buf)
                    .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
                let flags = flags_buf[0];

                let duplicate = (flags & 1) != 0;
                let is_txid = (flags & 2) != 0;

                let hash = if duplicate {
                    None
                } else {
                    let mut hash_bytes = [0u8; 32];
                    reader
                        .read_exact(&mut hash_bytes)
                        .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
                    // Store as hex in big-endian display format (reverse of LE wire order)
                    hash_bytes.reverse();
                    Some(to_hex(&hash_bytes))
                };

                level_vec.push(MerklePathLeaf {
                    offset,
                    hash,
                    txid: is_txid,
                    duplicate,
                });
            }
            // Sort by offset
            level_vec.sort_by_key(|l| l.offset);
        }

        MerklePath::new_inner(block_height, path, legal_offsets_only)
    }

    /// Serialize the MerklePath to BUMP binary format.
    pub fn to_binary(&self, writer: &mut impl Write) -> Result<(), TransactionError> {
        write_varint(writer, self.block_height as u64)
            .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
        let tree_height = u8::try_from(self.path.len()).map_err(|_| {
            TransactionError::InvalidFormat(format!(
                "merkle path tree height {} exceeds u8::MAX",
                self.path.len()
            ))
        })?;
        writer
            .write_all(&[tree_height])
            .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;

        for level in &self.path {
            write_varint(writer, level.len() as u64)
                .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
            for leaf in level {
                write_varint(writer, leaf.offset)
                    .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
                let mut flags: u8 = 0;
                if leaf.duplicate {
                    flags |= 1;
                }
                if leaf.txid {
                    flags |= 2;
                }
                writer
                    .write_all(&[flags])
                    .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
                if !leaf.duplicate {
                    let h = leaf.hash.as_deref().ok_or_else(|| {
                        TransactionError::InvalidFormat(
                            "non-duplicate merkle leaf missing hash".to_string(),
                        )
                    })?;
                    let mut hash_bytes =
                        from_hex(h).map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
                    if hash_bytes.len() != 32 {
                        return Err(TransactionError::InvalidFormat(format!(
                            "merkle leaf hash must be 32 bytes, got {}",
                            hash_bytes.len()
                        )));
                    }
                    // Reverse from BE display format to LE wire format
                    hash_bytes.reverse();
                    writer
                        .write_all(&hash_bytes)
                        .map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
                }
            }
        }
        Ok(())
    }

    /// Parse a MerklePath from a hex-encoded BUMP string.
    pub fn from_hex(hex: &str) -> Result<Self, TransactionError> {
        let bytes = from_hex(hex).map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
        let mut cursor = Cursor::new(bytes);
        Self::from_binary(&mut cursor)
    }

    /// Serialize the MerklePath to a hex-encoded BUMP string.
    pub fn to_hex(&self) -> Result<String, TransactionError> {
        let mut buf = Vec::new();
        self.to_binary(&mut buf)?;
        Ok(to_hex(&buf))
    }

    /// Decode a big-endian display hex hash into its 32-byte internal LE form.
    fn decode_hash_le(hex: &str) -> Result<[u8; 32], TransactionError> {
        let bytes = from_hex(hex).map_err(|e| TransactionError::InvalidFormat(e.to_string()))?;
        if bytes.len() != 32 {
            return Err(TransactionError::InvalidFormat(format!(
                "merkle leaf hash must be 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut le = [0u8; 32];
        le.copy_from_slice(&bytes);
        le.reverse();
        Ok(le)
    }

    /// Encode a 32-byte internal LE hash into big-endian display hex.
    fn encode_hash_be(le: &[u8; 32]) -> String {
        let mut be = *le;
        be.reverse();
        to_hex(&be)
    }

    /// Compute Bitcoin Merkle parent hash directly on stack-allocated LE `[u8; 32]` arrays.
    #[inline]
    fn merkle_hash_le(left_le: &[u8; 32], right_le: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(left_le);
        buf[32..].copy_from_slice(right_le);
        hash256(&buf)
    }

    /// Check whether each level in `self.path` is sorted by `offset` so lookups
    /// can use O(log N) binary search while remaining correct if a caller mutated
    /// `self.path` directly into an unsorted order.
    fn level_sorted_flags(&self) -> Vec<bool> {
        self.path
            .iter()
            .map(|level| level.windows(2).all(|w| w[0].offset <= w[1].offset))
            .collect()
    }

    /// Find the leaf at a given level with the specified offset.
    fn find_leaf(
        &self,
        height: usize,
        offset: u64,
        level_sorted: &[bool],
    ) -> Option<&MerklePathLeaf> {
        let level = self.path.get(height)?;
        if level_sorted.get(height).copied().unwrap_or(false) {
            level
                .binary_search_by_key(&offset, |l| l.offset)
                .ok()
                .map(|idx| &level[idx])
        } else {
            level.iter().find(|l| l.offset == offset)
        }
    }

    /// Find a node at `height`/`offset`, or compute it recursively from lower levels
    /// using stack-allocated LE hashes and memoization to prevent exponential recomputation.
    ///
    /// A single-level compound path can omit every intermediate node. In that form,
    /// `max_offset` identifies an odd right edge whose missing peer must be duplicated.
    fn find_or_compute_node(
        &self,
        height: usize,
        offset: u64,
        max_offset: u64,
        level_sorted: &[bool],
        memo: &mut HashMap<(usize, u64), Option<NodeValue>>,
    ) -> Result<Option<NodeValue>, TransactionError> {
        if let Some(&cached) = memo.get(&(height, offset)) {
            return Ok(cached);
        }

        // Check if leaf exists explicitly at this level.
        if let Some(leaf) = self.find_leaf(height, offset, level_sorted) {
            let val = if leaf.duplicate {
                Some(NodeValue::Duplicate)
            } else if let Some(ref h) = leaf.hash {
                if h.is_empty() {
                    None
                } else {
                    Some(NodeValue::Hash(Self::decode_hash_le(h)?))
                }
            } else {
                None
            };
            memo.insert((height, offset), val);
            return Ok(val);
        }

        // Cannot compute level 0 leaves.
        if height == 0 {
            memo.insert((height, offset), None);
            return Ok(None);
        }

        // Compute from the level below using checked shift/add to prevent u64 overflow.
        let h = height - 1;
        let Some(l) = offset.checked_shl(1) else {
            memo.insert((height, offset), None);
            return Ok(None);
        };
        let Some(r) = l.checked_add(1) else {
            memo.insert((height, offset), None);
            return Ok(None);
        };

        let left_le = match self.find_or_compute_node(h, l, max_offset, level_sorted, memo)? {
            Some(NodeValue::Hash(hash)) => hash,
            _ => {
                memo.insert((height, offset), None);
                return Ok(None);
            }
        };

        let right_node = self.find_or_compute_node(h, r, max_offset, level_sorted, memo)?;
        let parent_le = match right_node {
            Some(NodeValue::Duplicate) => Self::merkle_hash_le(&left_le, &left_le),
            Some(NodeValue::Hash(right_le)) => Self::merkle_hash_le(&left_le, &right_le),
            None if self.path.len() == 1 && max_offset.checked_shr(h as u32) == Some(l) => {
                Self::merkle_hash_le(&left_le, &left_le)
            }
            _ => {
                memo.insert((height, offset), None);
                return Ok(None);
            }
        };

        let result = Some(NodeValue::Hash(parent_le));
        memo.insert((height, offset), result);
        Ok(result)
    }

    /// Find the offset index of a txid at level 0.
    fn index_of(&self, txid: &str) -> Result<u64, TransactionError> {
        self.path
            .first()
            .into_iter()
            .flatten()
            .find(|l| l.hash.as_deref() == Some(txid))
            .map(|l| l.offset)
            .ok_or_else(|| {
                TransactionError::InvalidFormat(format!(
                    "Transaction ID {txid} not found in the Merkle Path"
                ))
            })
    }

    /// Compute the Merkle root from a transaction ID.
    ///
    /// If txid is None, uses the first leaf with a hash at level 0.
    /// For a compound path containing only level zero, the effective tree height
    /// comes from the largest leaf offset rather than the serialized level count.
    pub fn compute_root(&self, txid: Option<&str>) -> Result<String, TransactionError> {
        let level_sorted = self.level_sorted_flags();
        let mut memo = HashMap::new();
        self.compute_root_with_memo(txid, &level_sorted, &mut memo)
    }

    fn compute_root_with_memo(
        &self,
        txid: Option<&str>,
        level_sorted: &[bool],
        memo: &mut HashMap<(usize, u64), Option<NodeValue>>,
    ) -> Result<String, TransactionError> {
        if self.path.is_empty() {
            return Err(TransactionError::InvalidFormat(
                "Empty merkle path: tree height must be at least 1".to_string(),
            ));
        }
        if self.path.len() > MAX_MERKLE_TREE_HEIGHT {
            return Err(TransactionError::InvalidFormat(format!(
                "Invalid merkle path: tree height {} exceeds maximum ({MAX_MERKLE_TREE_HEIGHT})",
                self.path.len()
            )));
        }

        let txid = match txid {
            Some(t) => t,
            None => self
                .path
                .first()
                .into_iter()
                .flatten()
                .find_map(|l| l.hash.as_deref())
                .ok_or_else(|| {
                    TransactionError::InvalidFormat(
                        "No valid leaf found in the Merkle Path".to_string(),
                    )
                })?,
        };

        let index = self.index_of(txid)?;

        // Special case: single-transaction block (coinbase at offset 0 only)
        if self.path.len() == 1 && self.path[0].len() == 1 {
            if self.path[0][0].offset != 0 {
                return Err(TransactionError::InvalidFormat(format!(
                    "Invalid merkle path: lone leaf must be at offset 0, got {}",
                    self.path[0][0].offset
                )));
            }
            return Ok(txid.to_string());
        }

        let max_offset = self.path[0]
            .iter()
            .map(|leaf| leaf.offset)
            .max()
            .unwrap_or(0);
        let offset_height = (u64::BITS - max_offset.leading_zeros()) as usize;
        let tree_height = self.path.len().max(offset_height);
        if tree_height > MAX_MERKLE_TREE_HEIGHT {
            return Err(TransactionError::InvalidFormat(format!(
                "Invalid merkle path: effective tree height {tree_height} exceeds maximum ({MAX_MERKLE_TREE_HEIGHT})"
            )));
        }

        let mut working_le = Self::decode_hash_le(txid)?;

        for height in 0..tree_height {
            let shifted_index = index.checked_shr(height as u32).ok_or_else(|| {
                TransactionError::InvalidFormat(format!(
                    "Invalid merkle path: height {height} exceeds offset bit width"
                ))
            })?;
            let offset = shifted_index ^ 1;
            let node = self.find_or_compute_node(height, offset, max_offset, level_sorted, memo)?;

            if node.is_none()
                && self.path.len() == 1
                && max_offset.checked_shr(height as u32) == Some(shifted_index)
            {
                working_le = Self::merkle_hash_le(&working_le, &working_le);
                continue;
            }

            let node = node.ok_or_else(|| {
                TransactionError::InvalidFormat(format!(
                    "Missing hash for index {index} at height {height}"
                ))
            })?;

            working_le = match node {
                NodeValue::Duplicate => Self::merkle_hash_le(&working_le, &working_le),
                NodeValue::Hash(sibling_le) => {
                    if offset % 2 != 0 {
                        // Sibling is on the right (odd offset): hash(working || sibling)
                        Self::merkle_hash_le(&working_le, &sibling_le)
                    } else {
                        // Sibling is on the left (even offset): hash(sibling || working)
                        Self::merkle_hash_le(&sibling_le, &working_le)
                    }
                }
            };
        }

        Ok(Self::encode_hash_be(&working_le))
    }

    /// Verify that `txid` is included in the block at `self.block_height` by
    /// computing the Merkle root and checking it against `chain_tracker`.
    ///
    /// Matches TS `MerklePath.verify(txid, chainTracker)`.
    pub async fn verify(
        &self,
        txid: &str,
        chain_tracker: &dyn crate::transaction::chain_tracker::ChainTracker,
    ) -> Result<bool, TransactionError> {
        let root = self.compute_root(Some(txid))?;
        chain_tracker
            .is_valid_root_for_height(&root, self.block_height)
            .await
    }

    /// Combine another MerklePath into this one (compound proof).
    ///
    /// Both paths must have the same block height, the same tree height, and
    /// compute to the same root. Conflicting nodes at identical `(height, offset)`
    /// or interior nodes inconsistent with lower levels are rejected without
    /// mutating `self`. After merging and trimming, every level-0 leaf with a
    /// hash is re-verified to compute the same Merkle root.
    pub fn combine(&mut self, other: &MerklePath) -> Result<(), TransactionError> {
        if self.block_height != other.block_height {
            return Err(TransactionError::InvalidFormat(
                "You cannot combine paths which do not have the same block height.".to_string(),
            ));
        }
        if self.path.is_empty() || other.path.is_empty() {
            return Err(TransactionError::InvalidFormat(
                "Empty merkle path: tree height must be at least 1".to_string(),
            ));
        }
        if self.path.len() != other.path.len() {
            return Err(TransactionError::InvalidFormat(format!(
                "You cannot combine paths which do not have the same tree height: {} vs {}.",
                self.path.len(),
                other.path.len()
            )));
        }
        if self.path.len() > MAX_MERKLE_TREE_HEIGHT {
            return Err(TransactionError::InvalidFormat(format!(
                "Invalid merkle path: tree height {} exceeds maximum ({MAX_MERKLE_TREE_HEIGHT})",
                self.path.len()
            )));
        }
        let root1 = self.compute_root(None)?;
        let root2 = other.compute_root(None)?;
        if root1 != root2 {
            return Err(TransactionError::InvalidFormat(
                "You cannot combine paths which do not have the same root.".to_string(),
            ));
        }

        let mut combined_path: Vec<Vec<MerklePathLeaf>> = Vec::with_capacity(self.path.len());
        for h in 0..self.path.len() {
            let mut level: Vec<MerklePathLeaf> = Vec::new();
            let mut seen_self = HashSet::new();
            for leaf in &self.path[h] {
                if !seen_self.insert(leaf.offset) {
                    return Err(TransactionError::InvalidFormat(format!(
                        "Duplicate offset: {}, at height: {}",
                        leaf.offset, h
                    )));
                }
                level.push(leaf.clone());
            }
            let mut seen_other = HashSet::new();
            for leaf in &other.path[h] {
                if !seen_other.insert(leaf.offset) {
                    return Err(TransactionError::InvalidFormat(format!(
                        "Duplicate offset: {}, at height: {}",
                        leaf.offset, h
                    )));
                }
                if let Some(existing) = level.iter_mut().find(|l| l.offset == leaf.offset) {
                    if existing.duplicate != leaf.duplicate || existing.hash != leaf.hash {
                        return Err(TransactionError::InvalidFormat(format!(
                            "Conflicting leaf at height {h}, offset {} when combining MerklePaths",
                            leaf.offset
                        )));
                    }
                    // Upgrade to txid if the other has it marked
                    if leaf.txid {
                        existing.txid = true;
                    }
                } else {
                    level.push(leaf.clone());
                }
            }
            level.sort_by_key(|l| l.offset);
            combined_path.push(level);
        }

        let mut candidate = MerklePath {
            block_height: self.block_height,
            path: combined_path,
        };

        // Validate parent-child consistency before trimming removes computable interior nodes.
        let max_offset = candidate.path[0]
            .iter()
            .map(|l| l.offset)
            .max()
            .unwrap_or(0);
        let level_sorted = vec![true; candidate.path.len()];
        let mut memo = HashMap::new();
        for h in 1..candidate.path.len() {
            for parent in &candidate.path[h] {
                let Some(ref parent_hash) = parent.hash else {
                    continue;
                };
                let Some(left_off) = parent.offset.checked_shl(1) else {
                    continue;
                };
                let Some(right_off) = left_off.checked_add(1) else {
                    continue;
                };
                let left = candidate.find_or_compute_node(
                    h - 1,
                    left_off,
                    max_offset,
                    &level_sorted,
                    &mut memo,
                )?;
                let right = candidate.find_or_compute_node(
                    h - 1,
                    right_off,
                    max_offset,
                    &level_sorted,
                    &mut memo,
                )?;
                if let (Some(NodeValue::Hash(left_le)), Some(right_node)) = (left, right) {
                    let expected_le = match right_node {
                        NodeValue::Duplicate => Self::merkle_hash_le(&left_le, &left_le),
                        NodeValue::Hash(right_le) => Self::merkle_hash_le(&left_le, &right_le),
                    };
                    if Self::encode_hash_be(&expected_le) != *parent_hash {
                        return Err(TransactionError::InvalidFormat(format!(
                            "Inconsistent interior node at height {h}, offset {} when combining MerklePaths",
                            parent.offset
                        )));
                    }
                }
            }
        }

        candidate.trim();

        // Post-merge & post-trim: verify every level-0 leaf with a hash computes the same root.
        let mut post_memo = HashMap::new();
        for leaf in &candidate.path[0] {
            if let Some(ref h) = leaf.hash {
                let computed =
                    candidate.compute_root_with_memo(Some(h), &level_sorted, &mut post_memo)?;
                if computed != root1 {
                    return Err(TransactionError::InvalidFormat(
                        "Combined MerklePath root mismatch after merge".to_string(),
                    ));
                }
            }
        }

        self.path = candidate.path;
        Ok(())
    }

    /// Remove unnecessary intermediate nodes that can be recomputed.
    ///
    /// Keeps only the minimum set of nodes needed for root computation
    /// from all txid-marked leaves at level 0.
    pub fn trim(&mut self) {
        // `path` is a public field, so an empty path can arrive here; there
        // is nothing to trim.
        if self.path.is_empty() {
            return;
        }
        // Sort all levels by offset first
        for level in self.path.iter_mut() {
            level.sort_by_key(|l| l.offset);
        }

        // Determine which offsets at each higher level are computed from level 0 txid nodes
        let mut computed_offsets: Vec<u64> = Vec::new();
        let mut drop_offsets: Vec<u64> = Vec::new();

        // Process level 0
        for i in 0..self.path[0].len() {
            let n = &self.path[0][i];
            if n.txid {
                // Level 0 txid nodes enable computing level 1
                let co = n.offset >> 1;
                // SAFETY: unwrap guarded by is_empty() short-circuit
                if computed_offsets.is_empty() || *computed_offsets.last().unwrap() != co {
                    computed_offsets.push(co);
                }
            } else {
                let is_odd = n.offset % 2 == 1;
                let peer_idx = if is_odd { i.wrapping_sub(1) } else { i + 1 };
                if peer_idx < self.path[0].len() {
                    let peer = &self.path[0][peer_idx];
                    if !peer.txid {
                        // Drop non-txid level 0 nodes without a txid peer
                        // SAFETY: unwrap guarded by is_empty() short-circuit
                        if drop_offsets.is_empty() || *drop_offsets.last().unwrap() != peer.offset {
                            drop_offsets.push(peer.offset);
                        }
                    }
                }
            }
        }

        // Remove dropped offsets from level 0
        Self::drop_offsets_from_level(&mut self.path[0], &drop_offsets);

        // Process higher levels
        for h in 1..self.path.len() {
            drop_offsets = computed_offsets.clone();
            computed_offsets = drop_offsets.iter().fold(Vec::new(), |mut acc, &o| {
                let no = o >> 1;
                // SAFETY: unwrap guarded by is_empty() short-circuit
                if acc.is_empty() || *acc.last().unwrap() != no {
                    acc.push(no);
                }
                acc
            });
            Self::drop_offsets_from_level(&mut self.path[h], &drop_offsets);
        }
    }

    /// Remove leaves with offsets in the drop list from a level.
    fn drop_offsets_from_level(level: &mut Vec<MerklePathLeaf>, drop_offsets: &[u64]) {
        for &offset in drop_offsets.iter().rev() {
            if let Some(idx) = level.iter().position(|n| n.offset == offset) {
                level.remove(idx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct ValidVector {
        #[allow(dead_code)]
        name: String,
        hex: String,
        block_height: u32,
        #[serde(default)]
        expected_root: Option<String>,
        #[serde(default)]
        path_json: Option<serde_json::Value>,
    }

    #[derive(Deserialize)]
    struct InvalidVector {
        name: String,
        hex: String,
        expected_error: String,
    }

    fn load_valid_vectors() -> Vec<ValidVector> {
        let data = include_str!("../../test-vectors/bump_valid.json");
        serde_json::from_str(data).expect("Failed to parse bump_valid.json")
    }

    fn load_invalid_vectors() -> Vec<InvalidVector> {
        let data = include_str!("../../test-vectors/bump_invalid.json");
        serde_json::from_str(data).expect("Failed to parse bump_invalid.json")
    }

    #[test]
    fn test_from_binary_round_trip() {
        let vectors = load_valid_vectors();
        for v in &vectors {
            let mp = MerklePath::from_hex(&v.hex).unwrap_or_else(|e| {
                panic!("Failed to parse '{}': {}", v.name, e);
            });
            assert_eq!(
                mp.block_height, v.block_height,
                "block_height mismatch for '{}'",
                v.name
            );
            let re_hex = mp.to_hex().unwrap_or_else(|e| {
                panic!("Failed to serialize '{}': {}", v.name, e);
            });
            assert_eq!(re_hex, v.hex, "Round-trip hex mismatch for '{}'", v.name);
        }
    }

    #[test]
    fn test_compute_root() {
        let vectors = load_valid_vectors();
        for v in &vectors {
            if let Some(ref expected_root) = v.expected_root {
                let mp = MerklePath::from_hex(&v.hex).unwrap();
                // Get txids from path_json if available, otherwise use all txid leaves
                let txids: Vec<String> = if let Some(ref pj) = v.path_json {
                    if let Some(arr) = pj.get("txids").and_then(|t| t.as_array()) {
                        arr.iter()
                            .filter_map(|t| t.as_str().map(|s| s.to_string()))
                            .collect()
                    } else {
                        mp.path[0].iter().filter_map(|l| l.hash.clone()).collect()
                    }
                } else {
                    mp.path[0].iter().filter_map(|l| l.hash.clone()).collect()
                };

                for txid in &txids {
                    let root = mp.compute_root(Some(txid)).unwrap_or_else(|e| {
                        panic!("compute_root failed for '{}' txid {}: {}", v.name, txid, e);
                    });
                    assert_eq!(
                        root, *expected_root,
                        "Root mismatch for '{}' txid {}",
                        v.name, txid
                    );
                }
            }
        }
    }

    #[test]
    fn test_level_zero_compound_path_round_trips_and_computes_shared_root() {
        let hex = "6401040002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0102bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0202cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0302dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        let expected_root = "fd02fb9070e9f55fe8a7674be02515d3a61deabff94db50f3b519d516fb6e8ef";

        let path = MerklePath::from_hex(hex).expect("parse level-zero compound BUMP");
        assert_eq!(path.path.len(), 1);
        assert_eq!(path.path[0].len(), 4);
        assert_eq!(path.to_hex().unwrap(), hex);

        for txid in ["aa", "bb", "cc", "dd"].map(|byte| byte.repeat(32)) {
            assert_eq!(path.compute_root(Some(&txid)).unwrap(), expected_root);
        }
    }

    #[test]
    fn test_level_zero_compound_path_duplicates_odd_last_nodes() {
        let leaves = ["01", "02", "03"]
            .into_iter()
            .enumerate()
            .map(|(offset, byte)| MerklePathLeaf {
                offset: offset as u64,
                hash: Some(byte.repeat(32)),
                txid: true,
                duplicate: false,
            })
            .collect();
        let path = MerklePath::new(100, vec![leaves]).expect("parse odd compound path");
        let expected_root = "acbd47d5022a6c5e954ad677df8ec221c893f871889826df53f0f1ad3f023e22";

        for txid in ["01", "02", "03"].map(|byte| byte.repeat(32)) {
            assert_eq!(path.compute_root(Some(&txid)).unwrap(), expected_root);
        }
    }

    #[test]
    fn test_rejects_compound_path_with_mismatched_roots() {
        let level_zero = ["aa", "bb", "cc", "dd"]
            .into_iter()
            .enumerate()
            .map(|(offset, byte)| MerklePathLeaf {
                offset: offset as u64,
                hash: Some(byte.repeat(32)),
                txid: true,
                duplicate: false,
            })
            .collect();
        let inconsistent_upper_level = vec![MerklePathLeaf {
            offset: 1,
            hash: Some("11".repeat(32)),
            txid: false,
            duplicate: false,
        }];

        let error = MerklePath::new(100, vec![level_zero, inconsistent_upper_level])
            .expect_err("inconsistent branches must not share a compound path");
        assert!(
            error.to_string().contains("Mismatched roots"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_invalid_bumps() {
        let vectors = load_invalid_vectors();
        for v in &vectors {
            let result = MerklePath::from_hex(&v.hex);
            assert!(
                result.is_err(),
                "Expected error for '{}' but got Ok",
                v.name
            );
            // For vectors where the error is a validation error (not a truncation/parse error),
            // verify the specific error message. Parse errors from truncated data may differ.
            let err_msg = result.unwrap_err().to_string();
            if !err_msg.contains("failed to fill whole buffer") {
                assert!(
                    err_msg.contains(&v.expected_error),
                    "Error for '{}': expected '{}' but got '{}'",
                    v.name,
                    v.expected_error,
                    err_msg
                );
            }
        }
    }

    #[test]
    fn test_from_binary_with_legal_offsets_false_accepts_illegal_offset() {
        // TS parity: Beef.fromReader parses embedded bumps with
        // legalOffsetsOnly=false. The "Invalid offset" invalid-bump vector is
        // rejected by the strict `from_binary`, but must PARSE via
        // `from_binary_with(_, false)` (the offset legality check is skipped;
        // SPV integrity is still enforced later by compute_root).
        let v = load_invalid_vectors()
            .into_iter()
            .find(|v| v.name.contains("Invalid offset"))
            .expect("an 'Invalid offset' vector must exist");
        let bytes = from_hex(&v.hex).expect("decode invalid-offset vector hex");

        let strict = MerklePath::from_binary(&mut std::io::Cursor::new(&bytes));
        assert!(
            matches!(&strict, Err(e) if e.to_string().contains("Invalid offset")),
            "strict from_binary must reject the illegal offset, got: {strict:?}"
        );

        let relaxed = MerklePath::from_binary_with(&mut std::io::Cursor::new(&bytes), false);
        assert!(
            relaxed.is_ok(),
            "from_binary_with(_, false) must accept the illegal-offset bump (TS parity), got: {:?}",
            relaxed.err()
        );
    }

    #[test]
    fn test_combine() {
        // Use the BRC-74 vector which has multiple txids.
        // Replicates the TS SDK test: split the full path into two partial paths
        // (one for txid2, one for txid3) and combine them.
        let hex = "fe8a6a0c000c04fde80b0011774f01d26412f0d16ea3f0447be0b5ebec67b0782e321a7a01cbdf7f734e30fde90b02004e53753e3fe4667073063a17987292cfdea278824e9888e52180581d7188d8fdea0b025e441996fc53f0191d649e68a200e752fb5f39e0d5617083408fa179ddc5c998fdeb0b0102fdf405000671394f72237d08a4277f4435e5b6edf7adc272f25effef27cdfe805ce71a81fdf50500262bccabec6c4af3ed00cc7a7414edea9c5efa92fb8623dd6160a001450a528201fdfb020101fd7c010093b3efca9b77ddec914f8effac691ecb54e2c81d0ab81cbc4c4b93befe418e8501bf01015e005881826eb6973c54003a02118fe270f03d46d02681c8bc71cd44c613e86302f8012e00e07a2bb8bb75e5accff266022e1e5e6e7b4d6d943a04faadcf2ab4a22f796ff30116008120cafa17309c0bb0e0ffce835286b3a2dcae48e4497ae2d2b7ced4f051507d010a00502e59ac92f46543c23006bff855d96f5e648043f0fb87a7a5949e6a9bebae430104001ccd9f8f64f4d0489b30cc815351cf425e0e78ad79a589350e4341ac165dbe45010301010000af8764ce7e1cc132ab5ed2229a005c87201c9a5ee15c0f91dd53eff31ab30cd4";
        let expected_root = "57aab6e6fb1b697174ffb64e062c4728f2ffd33ddcfa02a43b64d8cd29b483b4";
        let txid2 = "d888711d588021e588984e8278a2decf927298173a06737066e43f3e75534e00";
        let txid3 = "98c9c5dd79a18f40837061d5e0395ffb52e700a2689e641d19f053fc9619445e";

        let full = MerklePath::from_hex(hex).unwrap();

        // TS test logic:
        // path0A = first 2 elements of level 0 (offset 3048, 3049)
        // path0B = last 2 elements of level 0 (offset 3050, 3051)
        // path1A = level 1 without first element (only 1525)
        // path1B = level 1 without last element (only 1524)
        // Both share levels 2-11.

        let path_a_levels: Vec<Vec<MerklePathLeaf>> = {
            let mut levels = Vec::new();
            // Level 0: first 2 leaves
            levels.push(full.path[0][..2].to_vec());
            // Level 1: skip first, keep rest
            levels.push(full.path[1][1..].to_vec());
            // Levels 2-11: same
            for h in 2..full.path.len() {
                levels.push(full.path[h].clone());
            }
            levels
        };

        let path_b_levels: Vec<Vec<MerklePathLeaf>> = {
            let mut levels = Vec::new();
            // Level 0: last 2 leaves
            levels.push(full.path[0][2..].to_vec());
            // Level 1: keep all but last
            let l1_len = full.path[1].len();
            levels.push(full.path[1][..l1_len - 1].to_vec());
            // Levels 2-11: same
            for h in 2..full.path.len() {
                levels.push(full.path[h].clone());
            }
            levels
        };

        // Skip legal-offsets-only validation for partial paths
        let mut path_a = MerklePath::new_inner(full.block_height, path_a_levels, false).unwrap();
        let path_b = MerklePath::new_inner(full.block_height, path_b_levels, false).unwrap();

        // Verify partial paths work for their own txids
        assert_eq!(path_a.compute_root(Some(txid2)).unwrap(), expected_root);
        assert!(path_a.compute_root(Some(txid3)).is_err());
        assert!(path_b.compute_root(Some(txid2)).is_err());
        assert_eq!(path_b.compute_root(Some(txid3)).unwrap(), expected_root);

        // Combine
        path_a.combine(&path_b).unwrap();

        // After combine, both txids should compute correctly
        assert_eq!(path_a.compute_root(Some(txid2)).unwrap(), expected_root);
        assert_eq!(path_a.compute_root(Some(txid3)).unwrap(), expected_root);
    }

    #[test]
    fn test_single_tx_block() {
        let hex = "fdd2040101000202ef57aa9f29c8141ae17935c88434457b2117890f23efba0d0e0cba7a7a37d5";
        let txid = "d5377a7aba0c0e0dbaef230f8917217b453484c83579e11a14c8299faa57ef02";
        let mp = MerklePath::from_hex(hex).unwrap();
        let root = mp.compute_root(Some(txid)).unwrap();
        assert_eq!(root, txid, "Single-tx block: root should equal txid");
    }

    #[test]
    fn test_rejects_tree_height_64_and_255_without_panic() {
        // C-2 regression: wire BUMP with tree_height = 64 or 255 must fail cleanly,
        // never triggering a u64 shift overflow panic or wrap-around.
        for bad_height in [64u8, 128u8, 255u8] {
            let bytes = vec![0x01, bad_height]; // block_height=1, tree_height=bad_height
            let err = MerklePath::from_binary(&mut Cursor::new(&bytes))
                .expect_err("tree_height >= 64 must be rejected");
            assert!(
                err.to_string().contains("exceeds maximum"),
                "unexpected error for height {bad_height}: {err}"
            );
        }

        // Direct MerklePath::new with 64 levels must also be rejected cleanly.
        let mut levels = vec![vec![MerklePathLeaf {
            offset: 0,
            hash: Some("aa".repeat(32)),
            txid: true,
            duplicate: false,
        }]];
        levels.extend((1..64).map(|_| Vec::new()));
        let err = MerklePath::new(1, levels).expect_err("64-level path must be rejected");
        assert!(err.to_string().contains("exceeds maximum"));
    }

    #[test]
    fn test_rejects_u64_max_offset_without_shift_overflow() {
        let mp = MerklePath {
            block_height: 1,
            path: vec![vec![
                MerklePathLeaf {
                    offset: 0,
                    hash: Some("aa".repeat(32)),
                    txid: true,
                    duplicate: false,
                },
                MerklePathLeaf {
                    offset: u64::MAX,
                    hash: Some("bb".repeat(32)),
                    txid: false,
                    duplicate: false,
                },
            ]],
        };
        let err = mp
            .compute_root(Some(&"aa".repeat(32)))
            .expect_err("offset with bit 63 set must be rejected");
        assert!(
            err.to_string().contains("exceeds maximum"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_sparse_deep_bump_does_not_hang() {
        // C-2 regression: 63-level sparse BUMP with only level 0 populated and
        // empty upper levels must reject immediately (bounded by memoization).
        let mut levels = vec![vec![
            MerklePathLeaf {
                offset: 0,
                hash: Some("aa".repeat(32)),
                txid: true,
                duplicate: false,
            },
            MerklePathLeaf {
                offset: 1,
                hash: Some("bb".repeat(32)),
                txid: false,
                duplicate: false,
            },
        ]];
        levels.extend((1..63).map(|_| Vec::new()));
        let err = MerklePath::new(1, levels).expect_err("missing sibling at height 1 must error");
        assert!(
            err.to_string().contains("Missing hash"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_from_binary_rejects_excessive_leaf_count() {
        let mut bytes = Vec::new();
        write_varint(&mut bytes, 1).unwrap(); // block_height = 1
        bytes.push(1); // tree_height = 1
        write_varint(&mut bytes, (MAX_MERKLE_PATH_TOTAL_LEAVES + 1) as u64).unwrap();
        let err = MerklePath::from_binary(&mut Cursor::new(&bytes))
            .expect_err("n_leaves exceeding MAX_MERKLE_PATH_TOTAL_LEAVES must error");
        assert!(
            err.to_string().contains("exceeds maximum"),
            "unexpected error: {err}"
        );
    }
}
