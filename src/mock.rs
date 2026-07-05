//! `razel-core::mock` — the CORE row's reference mock (ContractManifest: Mock path). Tiny, deterministic
//! value/key kinds plus the two seams the conformance suite (`razel-ids/tests/core_conformance.rs`) needs a
//! mock producer for: a boundary codec (REQ-CORE-001/008) and the no-absorb seam (REQ-CORE-009).
//!
//! Red-first mutants (Canonical Mutant Registry; NEVER enable in a real build):
//!   - `mutant_absorbing_unknown_api` — `absorb_error_into_value` grows an absorbing value type, so
//!     `no_absorbing_value_type` / `unsupported_cannot_become_value` go RED.
//!   - `mutant_policy_unshareable_not_inverse` (lives in lib.rs) — `ValuePolicy::unshareable()` stops
//!     being `!shareable`, so `unshareable_is_inverse_of_shareable` goes RED.

use crate::{Bytes, Digest, Error, Key, KindId, NodeValue, Value, ValuePolicy};
use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The mock node-kind discriminant ("mk").
pub const MOCK_KIND: KindId = KindId(0x6d6b);

// ──────────────── Mock key (REQ-CORE-004/014) ────────────────
/// A mock typed key over a `BTreeMap` payload, so the canonical encoding is INSERTION-ORDER-INDEPENDENT
/// by construction (`canonical_encoding_deterministic`, REQ-CORE-014).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct MockKey {
    fields: BTreeMap<String, String>,
}
impl MockKey {
    pub fn with(mut self, k: &str, v: &str) -> Self {
        self.fields.insert(k.to_string(), v.to_string());
        self
    }
}
impl Key for MockKey {
    fn kind(&self) -> KindId {
        MOCK_KIND
    }
    /// Sorted (BTreeMap iteration) + length-framed pairs → deterministic canonical bytes.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.fields.len() as u64).to_be_bytes());
        for (k, v) in &self.fields {
            for s in [k, v] {
                out.extend_from_slice(&(s.len() as u64).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
        }
        out
    }
}

// ──────────────── Mock value kinds — one per interesting ValuePolicy corner (REQ-CORE-006/007) ────────────────
/// `comparable = false`: consumers MUST treat every recompute as changed. Its `value_eq` deliberately
/// returns a useless constant `true` — trusting it is exactly the bug the policy axis forbids.
pub struct MockNotComparable(pub Vec<u8>);
impl Value for MockNotComparable {
    fn policy(&self) -> ValuePolicy {
        ValuePolicy { comparable: false, always_dirty: false, shareable: true, serializable: false, process_local: false }
    }
    fn value_eq(&self, _other: &dyn Value) -> bool {
        true // contractually meaningless when !comparable (REQ-CORE-007)
    }
    fn content_digest(&self) -> Digest {
        Digest::of(&self.0)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// `always_dirty = true`: invalid the instant it is produced (non-hermetic input).
pub struct MockAlwaysDirty(pub Vec<u8>);
impl Value for MockAlwaysDirty {
    fn policy(&self) -> ValuePolicy {
        ValuePolicy { comparable: true, always_dirty: true, shareable: false, serializable: false, process_local: false }
    }
    fn value_eq(&self, other: &dyn Value) -> bool {
        other.as_any().downcast_ref::<MockAlwaysDirty>().is_some_and(|o| o.0 == self.0)
    }
    fn content_digest(&self) -> Digest {
        Digest::of(&self.0)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// `process_local = true`: MUST be rejected (typed `Error`) at any process/disk/mesh boundary
/// (REQ-CORE-008) — never silently dropped or zero-filled.
pub struct MockProcessLocal(pub Vec<u8>);
impl Value for MockProcessLocal {
    fn policy(&self) -> ValuePolicy {
        ValuePolicy { comparable: true, always_dirty: false, shareable: false, serializable: false, process_local: true }
    }
    fn value_eq(&self, other: &dyn Value) -> bool {
        other.as_any().downcast_ref::<MockProcessLocal>().is_some_and(|o| o.0 == self.0)
    }
    fn content_digest(&self) -> Digest {
        Digest::of(&self.0)
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Known source absence AS A VALUE (REQ-CORE-010): `Nonexistent` is a typed value a node can publish —
/// it is not an `Error` and not evaluator restart missingness.
#[derive(PartialEq, Eq, Debug)]
pub enum MockFileState {
    Present(Vec<u8>),
    Nonexistent,
}
impl Value for MockFileState {
    fn policy(&self) -> ValuePolicy {
        ValuePolicy { comparable: true, always_dirty: false, shareable: true, serializable: false, process_local: false }
    }
    fn value_eq(&self, other: &dyn Value) -> bool {
        other.as_any().downcast_ref::<MockFileState>().is_some_and(|o| o == self)
    }
    fn content_digest(&self) -> Digest {
        // Domain-tagged so Present(b"") can never alias Nonexistent.
        match self {
            MockFileState::Present(b) => {
                let mut tagged = vec![1u8];
                tagged.extend_from_slice(b);
                Digest::of(&tagged)
            }
            MockFileState::Nonexistent => Digest::of(&[0u8]),
        }
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Every mock value kind, for per-kind policy iteration (`value_policy_declared_per_kind`).
pub fn all_mock_value_kinds() -> Vec<(&'static str, NodeValue)> {
    vec![
        ("bytes", Arc::new(Bytes(b"mock".to_vec())) as NodeValue),
        ("not_comparable", Arc::new(MockNotComparable(b"mock".to_vec()))),
        ("always_dirty", Arc::new(MockAlwaysDirty(b"mock".to_vec()))),
        ("process_local", Arc::new(MockProcessLocal(b"mock".to_vec()))),
        ("file_state_present", Arc::new(MockFileState::Present(b"mock".to_vec()))),
        ("file_state_nonexistent", Arc::new(MockFileState::Nonexistent)),
    ]
}

// ──────────────── Mock wire codecs (REQ-CORE-001/008) ────────────────
// Two codecs with DIFFERENT wire bytes for the SAME logical content: `content_digest` must not depend on
// which one shipped the value (codec-independence, ADR-0002 §4), and a round-trip through either must
// preserve `value_eq` + `content_digest`.

/// Codec A: length-framed raw bytes.
pub fn encode_codec_a(v: &Bytes) -> Vec<u8> {
    let mut out = (v.0.len() as u64).to_be_bytes().to_vec();
    out.extend_from_slice(&v.0);
    out
}
pub fn decode_codec_a(bytes: &[u8]) -> Result<Bytes, Error> {
    if bytes.len() < 8 {
        return Err(Error::Invalid { what: "codec_a frame".into(), detail: "short frame".into() });
    }
    let len = u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize;
    if bytes.len() != 8 + len {
        return Err(Error::Invalid { what: "codec_a frame".into(), detail: "length mismatch".into() });
    }
    Ok(Bytes(bytes[8..].to_vec()))
}

/// Codec B: lowercase-hex text (deliberately different wire bytes from codec A).
pub fn encode_codec_b(v: &Bytes) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.0.len() * 2);
    for b in &v.0 {
        out.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    out
}
pub fn decode_codec_b(bytes: &[u8]) -> Result<Bytes, Error> {
    let s = std::str::from_utf8(bytes)
        .map_err(|e| Error::Invalid { what: "codec_b utf8".into(), detail: e.to_string() })?;
    if s.len() % 2 != 0 {
        return Err(Error::Invalid { what: "codec_b hex".into(), detail: "odd length".into() });
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|e| Error::Invalid { what: "codec_b hex".into(), detail: e.to_string() })?;
        out.push(byte);
    }
    Ok(Bytes(out))
}

/// The mock process/disk/mesh boundary (REQ-CORE-008): consults the DECLARED policy — a `process_local`
/// value is a typed `Error::Unsupported`, a `!serializable` value a typed `Error::Invalid`. NEVER a
/// silent drop or a zero-filled stand-in.
pub fn boundary_encode(v: &NodeValue) -> Result<Vec<u8>, Error> {
    let p = v.policy();
    if p.process_local {
        return Err(Error::Unsupported {
            what: "boundary_encode(process_local)",
            detail: "a process-local value must not cross a process/disk/mesh boundary".into(),
        });
    }
    if !p.serializable {
        return Err(Error::Invalid {
            what: "boundary_encode".into(),
            detail: "value kind is not serializable".into(),
        });
    }
    let b = v.as_any().downcast_ref::<Bytes>().ok_or_else(|| Error::Invalid {
        what: "boundary_encode".into(),
        detail: "the mock codec ships only Bytes".into(),
    })?;
    Ok(encode_codec_a(b))
}
pub fn boundary_decode(bytes: &[u8]) -> Result<NodeValue, Error> {
    Ok(Arc::new(decode_codec_a(bytes)?))
}

// ──────────────── The no-absorb seam (REQ-CORE-009, catalog #1) ────────────────
/// The ONLY place a producer could try to launder an `Error` into a `NodeValue`. The correct answer is
/// that no such conversion exists — always `None`. Under `mutant_absorbing_unknown_api` the v3 `Absorb`
/// shortcut is resurrected and the `no_absorbing_value_type` gate must go RED.
///
/// The same law at compile level (REQ-CORE-009 — `Error` is not a `Value`, so `Arc<Error>` can never
/// unsize to `NodeValue`):
/// ```compile_fail
/// let e = razel_core::Error::Invalid { what: "x".into(), detail: "y".into() };
/// let _: razel_core::NodeValue = std::sync::Arc::new(e);
/// ```
/// And REQ-CORE-011 — `Error` implements no `Default`:
/// ```compile_fail
/// let _ = <razel_core::Error as Default>::default();
/// ```
pub fn absorb_error_into_value(e: Error) -> Option<NodeValue> {
    #[cfg(feature = "mutant_absorbing_unknown_api")]
    {
        return Some(Arc::new(mutant_absorb::AbsorbedError(format!("{e:?}"))));
    }
    #[cfg(not(feature = "mutant_absorbing_unknown_api"))]
    {
        let _ = e;
        None
    }
}

#[cfg(feature = "mutant_absorbing_unknown_api")]
mod mutant_absorb {
    use super::*;
    /// The v3 `Absorb` shortcut — a value type that wraps an `Error`. Exists ONLY under the mutant
    /// feature; its very existence is the violation the gate exists to forbid.
    pub struct AbsorbedError(pub String);
    impl Value for AbsorbedError {
        fn policy(&self) -> ValuePolicy {
            ValuePolicy { comparable: true, always_dirty: false, shareable: true, serializable: false, process_local: false }
        }
        fn value_eq(&self, other: &dyn Value) -> bool {
            other.as_any().downcast_ref::<AbsorbedError>().is_some_and(|o| o.0 == self.0)
        }
        fn content_digest(&self) -> Digest {
            Digest::of(self.0.as_bytes())
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
    }
}

// ──────────────── Error vocabulary tripwires (REQ-CORE-010) ────────────────
/// Exhaustive-WITHOUT-wildcard variant naming. Inside the defining crate `#[non_exhaustive]` does not
/// force a wildcard arm, so ADDING an evaluator-missing/restart variant to `Error` breaks THIS match at
/// compile time and forces the vocabulary review (`missing_dep_is_not_error`).
pub fn error_variant_token(e: &Error) -> &'static str {
    match e {
        Error::Unsupported { .. } => "unsupported",
        Error::Invalid { .. } => "invalid",
        Error::Conflict { .. } => "conflict",
        Error::Cycle { .. } => "cycle",
        Error::NotFound { .. } => "not_found",
        Error::InputMissing { .. } => "input_missing",
        // REQ-ENGINE-004 termination guard — NOT restart missingness (which lives only in the engine's
        // Demand::Missing / ComputeResult::Missing shapes and is not an Error).
        Error::RestartLimit { .. } => "restart_limit",
    }
}

/// Mock byte-read boundary (REQ-CORE-010): absence at a READ boundary is a typed `NotFound`, never
/// evaluator missingness and never an empty value (`read_missing_file_returns_notfound_not_compute_missing`).
pub fn mock_read_bytes(fs: &BTreeMap<String, Vec<u8>>, path: &str) -> Result<Vec<u8>, Error> {
    fs.get(path).cloned().ok_or_else(|| Error::NotFound {
        what: format!("mock source {path}"),
        detail: "known absence at a read boundary".into(),
    })
}
