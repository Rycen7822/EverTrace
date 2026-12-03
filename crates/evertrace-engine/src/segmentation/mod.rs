mod burst;
mod checkpoint;
mod detector;
mod incremental;
mod production;
pub(crate) mod refinement;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod session_episode;
mod token;

pub(crate) use burst::{BurstFoldUpdate, OperationBurstFolder, close_burst};
pub(crate) use checkpoint::advance_idle_checkpoints;
pub use checkpoint::{CheckpointResolution, build_checkpoint, capture_summary};
pub use detector::{AlignmentOutcome, DetectorError, GrayZoneDisposition};
pub(crate) use detector::{DetectorUpdate, SegmentationDetector};
pub use evertrace_store::SegmentationCurrentView;
pub use incremental::{IncrementalSegmentationStep, IncrementalSegmenter, SegmentOutcome};
pub(crate) use production::advance_activity;
pub(crate) use token::ActivityToken;
pub use token::{BoundaryEvidence, SegmentationFacts, StateDeltaKind, VerifierTransition};
