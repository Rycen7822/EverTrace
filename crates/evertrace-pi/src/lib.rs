#![forbid(unsafe_code)]
#![deny(warnings)]

//! Pi local adapter capabilities, managed wiring, extension assets, and session format boundaries.

pub mod capabilities;
pub mod extension_assets;
pub mod install;
pub mod inventory;
pub mod recovery;
pub mod session_import;
pub mod trust;

pub const PI_LOCAL_MANIFEST_ID: &str = "pi_local_v1";
pub const PI_ELIGIBLE_EVENT_MANIFEST: &str = "pi_host_events_v1";
pub const PI_SESSION_LAYOUT_REVISION: &str = "pi_session_jsonl_v1";
pub const PI_SOURCE_FORMAT: &str = "pi_session_jsonl_v1";
pub const PI_IDENTITY_DOMAIN: &str = "pi-session-jsonl-v1";
pub const PI_HOOK_IDENTITY_DOMAIN: &str = "pi-hook-delivery-v1";
pub const PI_DEFAULT_MCP_EXPOSURE: &str = "deferred";
pub const PI_MCP_SERVER_DESCRIPTION: &str = concat!(
    "Local cross-session coding memory & @due reminders: ",
    "search past decisions, bug fixes, work episodes, read details, and save durable notes."
);

pub use capabilities::{
    PiHostProbe, default_pi_agent_dir, inventory_profile_version,
    inventory_profile_version_with_runtime, probe_pi_host, valid_pi_version,
};

pub(crate) fn normalize_absolute_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::path::{Component, PathBuf};
    if !path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {
                out.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir if out.pop() => {}
            Component::ParentDir => return None,
        }
    }
    Some(out)
}
