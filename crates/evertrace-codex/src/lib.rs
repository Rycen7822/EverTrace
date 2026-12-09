#![forbid(unsafe_code)]
#![deny(warnings)]

//! Codex local adapter capabilities, managed wiring, and format boundaries.

pub mod binding;
pub mod capabilities;
pub mod hook_input;
pub mod install;
pub mod inventory;
pub mod json_scan;
pub mod policy;
pub mod recovery;
pub mod session_import;
pub mod source_time;

pub use binding::NativeHostKind;
pub use capabilities::{
    AdmissionFailureObservability, CODEX_ELIGIBLE_EVENT_MANIFEST, CODEX_LOCAL_MANIFEST_ID,
    CODEX_SESSION_LAYOUT_REVISION, CapabilityError, CaptureGuarantee, CodexCapabilities,
    HookActivation, InstallHostProbe, MaxHostResolvedScope, McpBindingMechanism, McpSessionBinding,
    QualifiedSessionCatalogRoot, SessionCatalogRootError, SessionCatalogRootKind,
    SessionCatalogRootResult, SessionCatalogRootState, inventory_profile_version,
    probe_install_host, qualify_requested_session_root,
};
