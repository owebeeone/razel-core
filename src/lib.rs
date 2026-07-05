//! `razel-core` — the **generic** graph spine. Build-agnostic by design: NO `Label`/`RepoId`/path/
//! `ActivityKind` (those are build vocabulary → `razel-ids`), so `razel-engine` depends on this and stays
//! build-agnostic (the DRR48-3 core-split; the standalone-engine goal). Hardened per the DR55/DR48 scar-check.
//! SKELETON where noted (Digest fold, etc.) — the *shapes* are real.

use std::any::Any;
use std::sync::Arc;

/// The CORE row's reference mock (ContractManifest: Mock path) + its red-first seams.
pub mod mock;

// ───────────────────────── Identity (F4) ─────────────────────────
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Digest([u8; 32]);
impl Digest {
    /// Content digest, codec-independent. SKELETON (real impl: blake3) but with REAL avalanche: FNV-1a
    /// accumulation over all bytes + the length, then a splitmix64 expansion to 32 bytes. A single-byte
    /// change diffuses across the whole digest — the earlier per-byte fold collided on trivial diffs,
    /// which for a content-addressed store is a correctness bug, not just weak hashing.
    pub fn of(bytes: &[u8]) -> Digest {
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(PRIME);
        }
        h ^= bytes.len() as u64; // length-sensitivity: "" must not alias "\0"
        h = h.wrapping_mul(PRIME);
        let mut out = [0u8; 32];
        let mut x = h;
        for chunk in out.chunks_mut(8) {
            // splitmix64 — full-avalanche expansion of the accumulated state.
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes());
        }
        Digest(out)
    }
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }
}

// ──────────────────── Typed demand surface (REQ-CORE-003/004, ADR-0002) ────────────────────
/// Closed kind discriminant — one per node-kind crate (F15: add a kind, never edit the engine).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct KindId(pub u32);

/// A node-kind's typed key. A *generic bound* (typed at the node edge); NEVER used as `dyn Key`.
pub trait Key: Clone + Eq + std::hash::Hash + Ord + Send + Sync + 'static {
    fn kind(&self) -> KindId;
    /// Canonical, deterministic encoding (sorted maps / fixed order) — REQ-CORE-014.
    fn encode(&self) -> Vec<u8>;
}

/// The erased engine-level key: typed at the node edge, opaque canonical bytes at the engine boundary.
/// Equality IFF `(kind, canonical)` equal (REQ-CORE-004). Host paths MUST NOT be encoded into a key.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct NodeKey {
    kind: KindId,
    canonical: Arc<[u8]>,
}
impl NodeKey {
    pub fn from_key<K: Key>(k: &K) -> NodeKey {
        NodeKey { kind: k.kind(), canonical: Arc::from(k.encode().into_boxed_slice()) }
    }
    /// Direct construction for tests / erased producers.
    pub fn new(kind: KindId, canonical: impl Into<Vec<u8>>) -> NodeKey {
        NodeKey { kind, canonical: Arc::from(canonical.into().into_boxed_slice()) }
    }
    pub fn kind(&self) -> KindId { self.kind }
    pub fn canonical(&self) -> &[u8] { &self.canonical }
}

// ──────────────────── Values + the six-axis policy (REQ-CORE-005/006/007/008) ────────────────────
pub trait Value: Send + Sync + 'static {
    fn policy(&self) -> ValuePolicy;
    /// Pure equivalence; only meaningful when `policy().comparable`.
    fn value_eq(&self, other: &dyn Value) -> bool;
    /// Codec-independent content identity (AC key + cross-process early cutoff).
    fn content_digest(&self) -> Digest;
    fn as_any(&self) -> &dyn Any;
}
pub type NodeValue = Arc<dyn Value>;

/// FIVE stored axes; `unshareable()` is **derived** (`!shareable`), never a sixth flag — REQ-CORE-006.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ValuePolicy {
    pub comparable: bool,
    pub always_dirty: bool,
    pub shareable: bool,
    pub serializable: bool,
    pub process_local: bool,
}
impl ValuePolicy {
    /// Derived, never stored (REQ-CORE-006). MUTANT `mutant_policy_unshareable_not_inverse` (core-row
    /// red-first evidence): returns `shareable` itself — the impossible `shareable && unshareable` state
    /// the derived form exists to forbid. `unshareable_is_inverse_of_shareable` must go RED. Never enable
    /// in a real build.
    pub fn unshareable(&self) -> bool {
        #[cfg(feature = "mutant_policy_unshareable_not_inverse")]
        return self.shareable;
        #[cfg(not(feature = "mutant_policy_unshareable_not_inverse"))]
        return !self.shareable;
    }
}

/// A reference concrete value so impls/tests can build `NodeValue`s.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Bytes(pub Vec<u8>);
impl Value for Bytes {
    fn policy(&self) -> ValuePolicy {
        ValuePolicy { comparable: true, always_dirty: false, shareable: true, serializable: true, process_local: false }
    }
    fn value_eq(&self, other: &dyn Value) -> bool {
        other.as_any().downcast_ref::<Bytes>().is_some_and(|o| o.0 == self.0)
    }
    fn content_digest(&self) -> Digest { Digest::of(&self.0) }
    fn as_any(&self) -> &dyn Any { self }
}

// ──────────────────── Fail-closed error vocabulary (P3, REQ-CORE-009/010/011) ────────────────────
// No restart-missing variant (DR55-2-C4). No `Default`. No `Error -> NodeValue`. `Result` is `#[must_use]`.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Error {
    /// Loud, uncoercible-to-a-value: a capability that is not implemented.
    Unsupported { what: &'static str, detail: String },
    Invalid { what: String, detail: String },
    /// Two producers claim one output, etc.
    Conflict { what: String, detail: String },
    /// Engine-owned dependency cycle.
    Cycle { keys: Vec<NodeKey> },
    /// KNOWN absence — explicitly NOT restart-missingness.
    NotFound { what: String, detail: String },
    /// A declared input is absent at a READ boundary.
    InputMissing { what: String, detail: String },
    /// Engine-owned non-termination guard (REQ-ENGINE-004): a restart loop exceeded the structural
    /// progress bound (MAX_RESTARTS passes for one node-evaluation). NOT a restart-missing variant —
    /// restart missingness lives ONLY in `Demand::Missing` / `ComputeResult::Missing` (REQ-ENGINE-007);
    /// this is a *termination* error. Mirrors `Cycle`'s engine-owned shape (carries the offending keys).
    RestartLimit { key: NodeKey, missing: Vec<NodeKey>, passes: u32 },
}

// ──────────────────── Generic observation (the engine's progress is build-agnostic) ────────────────────
// The engine emits node lifecycle by KEY + phase only. Build vocabulary (`ActivityKind`/`Label`/`Operands`,
// in `razel-ids`) is applied by a layer ABOVE, so the engine stays generic (resolves the §7.2 leak).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EventPhase { Started, Finished }

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NodeEvent {
    pub key: NodeKey,
    pub phase: EventPhase,
}
