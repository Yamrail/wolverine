#![forbid(unsafe_code)]

//! Ingridge OS R021 Recomputable Evidence Streaming & Safe Disposal Library (Apache-2.0).

pub mod lifecycle;
pub mod streaming;

pub use lifecycle::{stage_copy, BoundedStorageController, DataLifecycleState, DisposalReceipt, ReacquisitionClass, SourceLifecycle, StorageAction};
pub use streaming::{EvidenceChain, ExtractedRecord, StreamingLineExtractor};
