use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use evertrace_capture::{DeviceKey, DeviceKeyStore, mcp_call_auth_tag, verify_mcp_call_auth_tag};
use evertrace_codex::binding::{
    BINDING_PROTOCOL_REVISION, BindingAnchor, CanonicalBindingCall, PublicWorkspace,
    TransportWorkspace, valid_lexical_absolute_path,
};
use evertrace_domain::revision::RevisionId;
use thiserror::Error;

const MCP_CLAIM_TTL: Duration = Duration::from_secs(5);
const MCP_CWD_TTL: Duration = Duration::from_secs(30);
const MCP_BINDING_CAPACITY: usize = 256;
const MAX_INVENTORY_CWDS_PER_CONNECTION: usize = 16;

#[derive(Clone, Eq, PartialEq)]
pub struct McpBindingIssue {
    pub session_id: String,
    pub turn_id: String,
    pub tool_use_id: String,
    pub agent_id: Option<String>,
    pub bound_cwd: Option<String>,
    pub action: String,
    pub workspace: String,
    pub input: String,
    pub refs: Vec<String>,
    pub launcher_protocol_revision: u32,
}

#[derive(Clone, Eq, PartialEq)]
pub struct McpBindingGrant {
    pub bound_workspace: String,
    pub expires_at_us: i64,
}

#[derive(Clone, Eq, PartialEq)]
pub struct McpResolvedScope {
    pub workspace: PublicWorkspace,
    pub anchor: Option<BindingAnchor>,
    pub bound_cwd: Option<String>,
    pub mechanism: McpScopeMechanism,
    pub(crate) repository_report: Option<Arc<evertrace_codex::CodexCapabilities>>,
    pub(crate) inventory_host: Option<Arc<crate::repository::NativeHostContext>>,
}

impl McpResolvedScope {
    pub(crate) fn effective_cwd<'a>(&'a self, client_cwd: &'a str) -> &'a str {
        if self.mechanism == McpScopeMechanism::ExactClaim {
            self.bound_cwd.as_deref().unwrap_or(client_cwd)
        } else {
            client_cwd
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McpScopeMechanism {
    ExactClaim,
    ConnectionScoped,
    CwdOnly,
    Explicit,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum McpBindingError {
    #[error("MCP scope is unresolved")]
    ScopeUnresolved,
}

#[derive(Clone)]
pub struct McpBindingAuthority {
    device_key: DeviceKey,
    state: Arc<Mutex<McpBindingState>>,
}

#[derive(Default)]
struct McpBindingState {
    claims: BTreeMap<String, McpClaim>,
    client_cwds: BTreeMap<String, McpPinnedCwd>,
    next_inventory_token: u64,
}

struct McpClaim {
    anchor: BindingAnchor,
    bound_cwd: Option<String>,
    workspace: PublicWorkspace,
    canonical_call_auth_tag: [u8; 32],
    expires_at: Instant,
    repository_report: Option<Arc<evertrace_codex::CodexCapabilities>>,
}

struct McpPinnedCwd {
    path: String,
    expires_at: Instant,
    inventory_slots: BTreeMap<String, McpInventorySlot>,
}

struct McpInventorySlot {
    host: Option<Arc<crate::repository::NativeHostContext>>,
    report: Option<Arc<evertrace_codex::CodexCapabilities>>,
    session: Option<String>,
    pending: bool,
    pending_token: u64,
    last_seen: Instant,
}

impl McpPinnedCwd {
    fn inventory_slot_mut(&mut self, cwd: &str, now: Instant) -> &mut McpInventorySlot {
        if !self.inventory_slots.contains_key(cwd)
            && self.inventory_slots.len() >= MAX_INVENTORY_CWDS_PER_CONNECTION
            && let Some(oldest_cwd) = self
                .inventory_slots
                .iter()
                .min_by_key(|(_, slot)| slot.last_seen)
                .map(|(key, _)| key.clone())
        {
            self.inventory_slots.remove(&oldest_cwd);
        }
        let slot = self
            .inventory_slots
            .entry(cwd.to_owned())
            .or_insert_with(|| McpInventorySlot {
                host: None,
                report: None,
                session: None,
                pending: false,
                pending_token: 0,
                last_seen: now,
            });
        slot.last_seen = now;
        slot
    }
}

impl McpInventorySlot {
    fn mark_pending(&mut self, token: u64) {
        self.pending = true;
        self.pending_token = token;
    }
}

impl McpBindingState {
    fn next_token(&mut self) -> u64 {
        self.next_inventory_token = self.next_inventory_token.wrapping_add(1).max(1);
        self.next_inventory_token
    }
}

impl McpBindingAuthority {
    pub fn from_device_key_dir(path: &std::path::Path) -> Result<Self, McpBindingError> {
        DeviceKeyStore::new(path)
            .load()
            .map(Self::new)
            .map_err(|_| McpBindingError::ScopeUnresolved)
    }

    pub fn new(device_key: DeviceKey) -> Self {
        Self {
            device_key,
            state: Arc::new(Mutex::new(McpBindingState::default())),
        }
    }

    pub fn issue(&self, issue: McpBindingIssue) -> Result<McpBindingGrant, McpBindingError> {
        self.issue_with_report(issue, None)
    }

    pub fn issue_with_report(
        &self,
        issue: McpBindingIssue,
        repository_report: Option<Arc<evertrace_codex::CodexCapabilities>>,
    ) -> Result<McpBindingGrant, McpBindingError> {
        let anchor = BindingAnchor {
            session_id: issue.session_id,
            turn_id: issue.turn_id,
            tool_use_id: issue.tool_use_id,
            agent_id: issue.agent_id,
        };
        anchor
            .validate()
            .map_err(|_| McpBindingError::ScopeUnresolved)?;
        if issue
            .bound_cwd
            .as_deref()
            .is_some_and(|path| !valid_lexical_absolute_path(path))
        {
            return Err(McpBindingError::ScopeUnresolved);
        }
        let original = CanonicalBindingCall {
            action: issue.action,
            workspace: issue.workspace,
            input: issue.input,
            refs: issue.refs,
        };
        let workspace = PublicWorkspace::parse(&original.workspace)
            .map_err(|_| McpBindingError::ScopeUnresolved)?;
        if issue.launcher_protocol_revision != BINDING_PROTOCOL_REVISION {
            return Err(McpBindingError::ScopeUnresolved);
        }
        let canonical_call_auth_tag = mcp_call_auth_tag(
            &original
                .canonical_bytes()
                .map_err(|_| McpBindingError::ScopeUnresolved)?,
            &self.device_key,
        )
        .map_err(|_| McpBindingError::ScopeUnresolved)?;
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .map_err(|_| McpBindingError::ScopeUnresolved)?;
        state.clean(now);
        if state.claims.len() >= MCP_BINDING_CAPACITY {
            return Err(McpBindingError::ScopeUnresolved);
        }
        let token = RevisionId::new_v7().to_string();
        state.claims.insert(
            token.clone(),
            McpClaim {
                anchor,
                bound_cwd: issue.bound_cwd,
                workspace,
                canonical_call_auth_tag,
                expires_at: now + MCP_CLAIM_TTL,
                repository_report,
            },
        );
        Ok(McpBindingGrant {
            bound_workspace: format!("@bound:v1:{token}"),
            expires_at_us: unix_time_us()
                .saturating_add(i64::try_from(MCP_CLAIM_TTL.as_micros()).unwrap_or(i64::MAX)),
        })
    }

    pub fn pin_client_cwd(
        &self,
        connection_id: &str,
        client_cwd: &str,
    ) -> Result<(), McpBindingError> {
        if !valid_lexical_absolute_path(client_cwd) {
            return Err(McpBindingError::ScopeUnresolved);
        }
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .map_err(|_| McpBindingError::ScopeUnresolved)?;
        state.clean(now);
        if let Some(pinned) = state.client_cwds.get_mut(connection_id) {
            if pinned.path != client_cwd {
                return Err(McpBindingError::ScopeUnresolved);
            }
            pinned.expires_at = now + MCP_CWD_TTL;
            return Ok(());
        }
        if state.client_cwds.len() >= MCP_BINDING_CAPACITY {
            return Err(McpBindingError::ScopeUnresolved);
        }
        state.client_cwds.insert(
            connection_id.into(),
            McpPinnedCwd {
                path: client_cwd.into(),
                expires_at: now + MCP_CWD_TTL,
                inventory_slots: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub(crate) fn observe_inventory_host(
        &self,
        connection_id: &str,
        peer: crate::repository::NativeHostPeer,
        lifetime: std::sync::Weak<()>,
        data_root: &std::path::Path,
        effective_cwd: &std::path::Path,
    ) -> Option<Arc<crate::repository::NativeHostContext>> {
        let cwd_key = effective_cwd.to_str()?;
        let cached = self
            .state
            .lock()
            .ok()?
            .client_cwds
            .get(connection_id)?
            .inventory_slots
            .get(cwd_key)
            .and_then(|slot| slot.host.clone());
        let observed = cached
            .as_ref()
            .filter(|value| value.current() && value.cwd == effective_cwd)
            .cloned()
            .or_else(|| {
                crate::repository::NativeHostContext::observe(
                    peer,
                    lifetime,
                    data_root,
                    Some(effective_cwd),
                )
                .map(Arc::new)
            });
        let now = Instant::now();
        let mut state = self.state.lock().ok()?;
        let token = (cached != observed && observed.is_some()).then(|| state.next_token());
        let entry = state.client_cwds.get_mut(connection_id)?;
        let slot = entry.inventory_slot_mut(cwd_key, now);
        if cached != observed {
            if let Some(token) = token {
                slot.mark_pending(token);
            } else {
                slot.pending = false;
            }
        }
        slot.host = observed.clone();
        observed
    }

    pub(crate) fn retain_inventory_report(
        &self,
        connection: &str,
        effective_cwd: &str,
        scope: &McpResolvedScope,
    ) {
        if scope.mechanism != McpScopeMechanism::ExactClaim {
            return;
        }
        let now = Instant::now();
        if let Ok(mut state) = self.state.lock() {
            let next_token = state.next_token();
            if let Some(entry) = state.client_cwds.get_mut(connection) {
                let slot = entry.inventory_slot_mut(effective_cwd, now);
                let session = scope
                    .anchor
                    .as_ref()
                    .map(|anchor| anchor.session_id.clone());
                if slot.session != session
                    || slot
                        .report
                        .as_ref()
                        .and_then(|report| report.inventory_host())
                        != scope
                            .repository_report
                            .as_ref()
                            .and_then(|report| report.inventory_host())
                {
                    slot.mark_pending(next_token);
                }
                slot.session = session;
                slot.report = scope
                    .repository_report
                    .as_ref()
                    .filter(|report| report.inventory_host().is_some())
                    .cloned();
            }
        }
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn pending_inventory_contexts(
        &self,
        after: Option<&(String, String)>,
        limit: usize,
    ) -> Vec<(
        (String, String),
        u64,
        Arc<crate::repository::NativeHostContext>,
        Arc<evertrace_codex::CodexCapabilities>,
    )> {
        let Ok(state) = self.state.lock() else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for (connection_id, entry) in &state.client_cwds {
            if let Some((after_conn, _)) = after
                && connection_id.as_str() < after_conn.as_str()
            {
                continue;
            }
            for (cwd_key, slot) in &entry.inventory_slots {
                if let Some((after_conn, after_cwd)) = after
                    && (connection_id.as_str(), cwd_key.as_str())
                        <= (after_conn.as_str(), after_cwd.as_str())
                {
                    continue;
                }
                if !slot.pending {
                    continue;
                }
                if let (Some(host), Some(report)) = (slot.host.clone(), slot.report.clone()) {
                    items.push((
                        (connection_id.clone(), cwd_key.clone()),
                        slot.pending_token,
                        host,
                        report,
                    ));
                    if items.len() >= limit {
                        return items;
                    }
                }
            }
        }
        items
    }

    pub(crate) fn inventory_context_admitted(&self, key: &(String, String), token: u64) {
        if let Ok(mut state) = self.state.lock()
            && let Some(entry) = state.client_cwds.get_mut(&key.0)
            && let Some(slot) = entry.inventory_slots.get_mut(&key.1)
            && slot.pending
            && slot.pending_token == token
        {
            slot.pending = false;
        }
    }

    pub(crate) fn inventory_context_stale(
        &self,
        context: &evertrace_domain::inventory::InventoryContext,
    ) {
        if let Ok(mut state) = self.state.lock() {
            let mut next_token = state.next_inventory_token;
            for entry in state.client_cwds.values_mut() {
                for slot in entry.inventory_slots.values_mut() {
                    if slot.host.as_ref().is_some_and(|host| {
                        host.cwd.to_str() == Some(context.cwd.as_str())
                            && host.home.to_str() == Some(context.host_home.as_str())
                            && host.config_root.to_str() == Some(context.host_config_root.as_str())
                            && host.profile == context.host_profile
                    }) {
                        next_token = next_token.wrapping_add(1).max(1);
                        slot.mark_pending(next_token);
                    }
                }
            }
            state.next_inventory_token = next_token;
        }
    }

    pub(crate) fn active_inventory_contexts(
        &self,
    ) -> Vec<(
        Arc<crate::repository::NativeHostContext>,
        Arc<evertrace_codex::CodexCapabilities>,
    )> {
        let Ok(state) = self.state.lock() else {
            return Vec::new();
        };
        state
            .client_cwds
            .values()
            .flat_map(|entry| entry.inventory_slots.values())
            .filter_map(|slot| Some((slot.host.clone()?, slot.report.clone()?)))
            .collect()
    }

    pub(crate) fn inventory_session_ref(
        &self,
        host: &crate::repository::NativeHostContext,
    ) -> Option<String> {
        let state = self.state.lock().ok()?;
        let mut sessions = state
            .client_cwds
            .values()
            .flat_map(|entry| entry.inventory_slots.values())
            .filter_map(|slot| {
                (slot.host.as_deref() == Some(host))
                    .then_some(slot.session.as_deref())
                    .flatten()
            });
        let session = sessions.next()?;
        sessions
            .all(|other| other == session)
            .then(|| format!("session:{session}"))
    }

    pub fn resolve(
        &self,
        call: &CanonicalBindingCall,
    ) -> Result<McpResolvedScope, McpBindingError> {
        let transport = TransportWorkspace::parse(&call.workspace)
            .map_err(|_| McpBindingError::ScopeUnresolved)?;
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .map_err(|_| McpBindingError::ScopeUnresolved)?;
        state.clean(now);
        match transport {
            TransportWorkspace::BoundClaim(token) => {
                let claim = state
                    .claims
                    .remove(&token)
                    .ok_or(McpBindingError::ScopeUnresolved)?;
                if claim.expires_at <= now {
                    return Err(McpBindingError::ScopeUnresolved);
                }
                let original = CanonicalBindingCall {
                    action: call.action.clone(),
                    workspace: claim.workspace.canonical(),
                    input: call.input.clone(),
                    refs: call.refs.clone(),
                };
                let canonical = original
                    .canonical_bytes()
                    .map_err(|_| McpBindingError::ScopeUnresolved)?;
                if !verify_mcp_call_auth_tag(
                    &canonical,
                    &self.device_key,
                    &claim.canonical_call_auth_tag,
                )
                .map_err(|_| McpBindingError::ScopeUnresolved)?
                {
                    return Err(McpBindingError::ScopeUnresolved);
                }
                Ok(McpResolvedScope {
                    workspace: claim.workspace,
                    anchor: Some(claim.anchor),
                    bound_cwd: claim.bound_cwd,
                    mechanism: McpScopeMechanism::ExactClaim,
                    repository_report: claim.repository_report,
                    inventory_host: None,
                })
            }
            TransportWorkspace::Public(workspace) => {
                if workspace == PublicWorkspace::Active {
                    Ok(McpResolvedScope {
                        workspace,
                        anchor: None,
                        bound_cwd: None,
                        mechanism: McpScopeMechanism::CwdOnly,
                        repository_report: None,
                        inventory_host: None,
                    })
                } else {
                    Ok(McpResolvedScope {
                        workspace,
                        anchor: None,
                        bound_cwd: None,
                        mechanism: McpScopeMechanism::Explicit,
                        repository_report: None,
                        inventory_host: None,
                    })
                }
            }
        }
    }
}

impl McpBindingState {
    fn clean(&mut self, now: Instant) {
        self.claims.retain(|_, claim| claim.expires_at > now);
        self.client_cwds.retain(|_, cwd| cwd.expires_at > now);
    }
}

fn unix_time_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_micros()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(workspace: &str, input: &str) -> CanonicalBindingCall {
        CanonicalBindingCall {
            action: "search".into(),
            workspace: workspace.into(),
            input: input.into(),
            refs: vec!["atom:019c0000-0000-7000-8000-000000000001".into()],
        }
    }

    fn issue_for(call: &CanonicalBindingCall) -> McpBindingIssue {
        McpBindingIssue {
            session_id: "session-a".into(),
            turn_id: "turn-a".into(),
            tool_use_id: "tool-a".into(),
            agent_id: None,
            bound_cwd: None,
            action: call.action.clone(),
            workspace: call.workspace.clone(),
            input: call.input.clone(),
            refs: call.refs.clone(),
            launcher_protocol_revision: BINDING_PROTOCOL_REVISION,
        }
    }

    fn new_device_key() -> DeviceKey {
        let directory =
            std::env::temp_dir().join(format!("evertrace-mcp-key-{}", RevisionId::new_v7()));
        let key = DeviceKeyStore::new(&directory).load_or_create().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
        key
    }

    fn new_authority() -> McpBindingAuthority {
        McpBindingAuthority::new(new_device_key())
    }

    #[test]
    fn inventory_pending_needs_host_evidence_and_is_cleared_only_when_admitted() {
        let authority = new_authority();
        authority.pin_client_cwd("reader", "/workspace").unwrap();
        let key = ("reader".to_owned(), "/workspace".to_owned());
        let token = {
            let mut state = authority.state.lock().unwrap();
            let t1 = state.next_token();
            let t2 = state.next_token();
            let entry = state.client_cwds.get_mut("reader").unwrap();
            let slot = entry.inventory_slot_mut("/workspace", Instant::now());
            assert!(!slot.pending);
            slot.mark_pending(t1);
            slot.mark_pending(t2);
            assert!(slot.pending);
            (t1, t2)
        };
        assert!(authority.pending_inventory_contexts(None, 1).is_empty());
        // Stale token must NOT clear the newer pending observation.
        authority.inventory_context_admitted(&key, token.0);
        assert!(
            authority.state.lock().unwrap().client_cwds["reader"].inventory_slots["/workspace"]
                .pending
        );
        // Matching token clears it.
        authority.inventory_context_admitted(&key, token.1);
        assert!(
            !authority.state.lock().unwrap().client_cwds["reader"].inventory_slots["/workspace"]
                .pending
        );
    }

    #[test]
    fn claim_is_exact_single_use_and_leaves_no_connection_authority() {
        let authority = new_authority();
        let original = call("@active", "needle");
        let grant = authority.issue(issue_for(&original)).unwrap();
        let bound = call(&grant.bound_workspace, "needle");
        let exact = authority.resolve(&bound).unwrap();
        assert_eq!(exact.mechanism, McpScopeMechanism::ExactClaim);
        assert!(authority.resolve(&bound).is_err());
        let after = authority.resolve(&call("@active", "again")).unwrap();
        assert_eq!(after.mechanism, McpScopeMechanism::CwdOnly);
        assert!(after.anchor.is_none());
        assert_eq!(
            authority
                .resolve(&call("@active", "again"))
                .unwrap()
                .mechanism,
            McpScopeMechanism::CwdOnly
        );
        let report = Arc::new(evertrace_codex::CodexCapabilities::unobserved(
            evertrace_codex::CODEX_LOCAL_MANIFEST_ID,
        ));
        let grant = authority
            .issue_with_report(issue_for(&original), Some(Arc::clone(&report)))
            .unwrap();
        let other = authority.issue(issue_for(&original)).unwrap();
        assert!(
            authority
                .resolve(&call(&other.bound_workspace, "needle"))
                .unwrap()
                .repository_report
                .is_none()
        );
        let resolved = authority
            .resolve(&call(&grant.bound_workspace, "needle"))
            .unwrap();
        assert!(Arc::ptr_eq(
            resolved.repository_report.as_ref().unwrap(),
            &report
        ));
        assert!(
            authority
                .resolve(&call(&grant.bound_workspace, "needle"))
                .is_err()
        );
        assert!(
            authority
                .resolve(&call("@active", "needle"))
                .unwrap()
                .repository_report
                .is_none()
        );
    }

    #[test]
    fn tamper_consumes_claim_and_same_key_restart_drops_state() {
        let key = new_device_key();
        let authority = McpBindingAuthority::new(key.clone());
        let original = call("@active", "needle");
        let grant = authority.issue(issue_for(&original)).unwrap();
        let tampered = call(&grant.bound_workspace, "different");
        assert!(authority.resolve(&tampered).is_err());
        assert!(
            authority
                .resolve(&call(&grant.bound_workspace, "needle"))
                .is_err()
        );

        let other = McpBindingAuthority::new(key);
        let second = authority.issue(issue_for(&original)).unwrap();
        assert!(
            other
                .resolve(&call(&second.bound_workspace, "needle"))
                .is_err()
        );
    }

    #[test]
    fn every_call_field_is_authenticated_and_matching_claim_failures_are_consumed() {
        for mutation in 0..4 {
            let authority = new_authority();
            let original = call("@active", "needle");
            let grant = authority.issue(issue_for(&original)).unwrap();
            let mut tampered = call(&grant.bound_workspace, "needle");
            match mutation {
                0 => tampered.action = "get".into(),
                1 => tampered.input = "changed".into(),
                2 => tampered.refs = vec!["atom:changed".into()],
                3 => tampered.workspace.push('x'),
                _ => unreachable!(),
            }
            assert!(authority.resolve(&tampered).is_err());
            assert!(authority.resolve(&call("@active", "next")).is_ok());
            assert!(authority.resolve(&call("@active", "next")).is_ok());
            if mutation < 3 {
                assert!(authority.state.lock().unwrap().claims.is_empty());
            }
        }
    }

    #[test]
    fn cwd_is_absolute_and_pinned_per_connection() {
        let authority = new_authority();
        assert!(authority.pin_client_cwd("a", "relative").is_err());
        authority.pin_client_cwd("a", "/workspace/one").unwrap();
        authority.pin_client_cwd("a", "/workspace/one").unwrap();
        assert!(authority.pin_client_cwd("a", "/workspace/two").is_err());
        authority.pin_client_cwd("b", "/workspace/two").unwrap();
        assert!(authority.pin_client_cwd("c", "/repo/../other").is_err());
    }

    #[test]
    fn exact_claim_never_leaks_anchor_into_later_public_workspaces() {
        let authority = new_authority();
        let original = call("@active", "needle");
        let grant = authority.issue(issue_for(&original)).unwrap();
        authority
            .resolve(&call(&grant.bound_workspace, "needle"))
            .unwrap();
        let repository = evertrace_domain::ids::RepositoryId::new_v7();
        let explicit = authority
            .resolve(&call(&repository.to_string(), "next"))
            .unwrap();
        assert_eq!(explicit.workspace, PublicWorkspace::Repository(repository));
        assert_eq!(explicit.mechanism, McpScopeMechanism::Explicit);
        assert!(explicit.anchor.is_none());
        let active = authority.resolve(&call("@active", "again")).unwrap();
        assert_eq!(active.workspace, PublicWorkspace::Active);
        assert_eq!(active.mechanism, McpScopeMechanism::CwdOnly);
        assert!(active.anchor.is_none());

        let other = authority
            .resolve(&call(&repository.to_string(), "next"))
            .unwrap();
        assert!(other.anchor.is_none());
        assert_eq!(other.mechanism, McpScopeMechanism::Explicit);
    }

    #[test]
    fn sequential_claims_are_exact_per_session_and_leave_no_residual_anchor() {
        let authority = new_authority();
        for session in ["session-a", "session-b"] {
            let original = call("@active", session);
            let mut issue = issue_for(&original);
            issue.session_id = session.into();
            let grant = authority.issue(issue).unwrap();
            let exact = authority
                .resolve(&call(&grant.bound_workspace, session))
                .unwrap();
            assert_eq!(exact.mechanism, McpScopeMechanism::ExactClaim);
            assert_eq!(exact.anchor.unwrap().session_id, session);
            let after = authority.resolve(&call("@active", "after")).unwrap();
            assert_eq!(after.mechanism, McpScopeMechanism::CwdOnly);
            assert!(after.anchor.is_none());
        }
    }

    #[test]
    fn same_cwd_concurrent_sessions_do_not_cross_scope() {
        let authority = new_authority();
        authority
            .pin_client_cwd("connection-a", "/workspace/shared")
            .unwrap();
        authority
            .pin_client_cwd("connection-b", "/workspace/shared")
            .unwrap();

        let issue = |session: &str| {
            let original = call("@active", session);
            let mut issue = issue_for(&original);
            issue.session_id = session.into();
            (original, issue)
        };
        let (call_a, issue_a) = issue("session-a");
        let (call_b, issue_b) = issue("session-b");
        let grant_a = authority.issue(issue_a).unwrap();
        let grant_b = authority.issue(issue_b).unwrap();

        let left = authority.clone();
        let right = authority.clone();
        let exact_a = std::thread::spawn(move || {
            left.resolve(&call(&grant_a.bound_workspace, &call_a.input))
        });
        let exact_b = std::thread::spawn(move || {
            right.resolve(&call(&grant_b.bound_workspace, &call_b.input))
        });
        assert_eq!(
            exact_a.join().unwrap().unwrap().anchor.unwrap().session_id,
            "session-a"
        );
        assert_eq!(
            exact_b.join().unwrap().unwrap().anchor.unwrap().session_id,
            "session-b"
        );
        let follow_up = authority.resolve(&call("@active", "follow-up")).unwrap();
        assert_eq!(follow_up.mechanism, McpScopeMechanism::CwdOnly);
        assert!(follow_up.anchor.is_none());
    }

    #[test]
    fn expired_and_concurrent_double_consume_fail_closed() {
        let authority = new_authority();
        let original = call("@active", "needle");
        let grant = authority.issue(issue_for(&original)).unwrap();
        {
            let token = grant.bound_workspace.strip_prefix("@bound:v1:").unwrap();
            authority
                .state
                .lock()
                .unwrap()
                .claims
                .get_mut(token)
                .unwrap()
                .expires_at = Instant::now();
        }
        assert!(
            authority
                .resolve(&call(&grant.bound_workspace, "needle"))
                .is_err()
        );

        let grant = authority.issue(issue_for(&original)).unwrap();
        let bound = call(&grant.bound_workspace, "needle");
        let left = authority.clone();
        let right = authority.clone();
        let first = std::thread::spawn(move || left.resolve(&bound));
        let second_call = call(&grant.bound_workspace, "needle");
        let second = std::thread::spawn(move || right.resolve(&second_call));
        assert_eq!(
            [
                first.join().unwrap().is_ok(),
                second.join().unwrap().is_ok()
            ]
            .into_iter()
            .filter(|success| *success)
            .count(),
            1
        );
    }

    #[test]
    fn bound_cwd_is_validated_single_use_and_never_leaks_across_claims() {
        let authority = new_authority();
        let plugin_cwd = "/home/u/.gemini/config/plugins/evertrace";
        authority.pin_client_cwd("shared-mcp", plugin_cwd).unwrap();

        let original = call("@active", "needle");
        for invalid in ["", "relative/path", "/repo/../escape", "/bad\npath"] {
            let mut issue = issue_for(&original);
            issue.bound_cwd = Some(invalid.into());
            assert_eq!(
                authority.issue(issue).err(),
                Some(McpBindingError::ScopeUnresolved)
            );
        }

        let mut issue_a = issue_for(&original);
        issue_a.session_id = "session-a".into();
        issue_a.bound_cwd = Some("/workspace/repo-a".into());
        let grant_a = authority.issue(issue_a).unwrap();

        let mut issue_b = issue_for(&original);
        issue_b.session_id = "session-b".into();
        issue_b.bound_cwd = Some("/workspace/repo-b".into());
        let grant_b = authority.issue(issue_b).unwrap();

        let resolved_a = authority
            .resolve(&call(&grant_a.bound_workspace, "needle"))
            .unwrap();
        assert_eq!(resolved_a.mechanism, McpScopeMechanism::ExactClaim);
        assert_eq!(resolved_a.bound_cwd.as_deref(), Some("/workspace/repo-a"));
        assert_eq!(resolved_a.effective_cwd(plugin_cwd), "/workspace/repo-a");

        let resolved_b = authority
            .resolve(&call(&grant_b.bound_workspace, "needle"))
            .unwrap();
        assert_eq!(resolved_b.mechanism, McpScopeMechanism::ExactClaim);
        assert_eq!(resolved_b.bound_cwd.as_deref(), Some("/workspace/repo-b"));
        assert_eq!(resolved_b.effective_cwd(plugin_cwd), "/workspace/repo-b");

        let unbound = authority.resolve(&call("@active", "after")).unwrap();
        assert_eq!(unbound.mechanism, McpScopeMechanism::CwdOnly);
        assert!(unbound.bound_cwd.is_none());
        assert_eq!(unbound.effective_cwd(plugin_cwd), plugin_cwd);
    }

    #[test]
    fn shared_connection_keeps_per_cwd_inventory_slots_isolated() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("evertrace-binding-slots-{}", RevisionId::new_v7()));
        let gemini = dir.join(".gemini");
        let config_root = gemini.join("config");
        let plugin_dir = config_root.join("plugins/evertrace");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        for p in [
            &dir,
            &gemini,
            &config_root,
            &config_root.join("plugins"),
            &plugin_dir,
        ] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mcp_cfg = plugin_dir.join("mcp_config.json");
        std::fs::write(&mcp_cfg, b"{}").unwrap();
        std::fs::set_permissions(&mcp_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();

        let lifetime = Arc::new(());
        let host_a = Arc::new(
            crate::repository::NativeHostContext::for_test_agy(
                Arc::downgrade(&lifetime),
                gemini.clone(),
                config_root.clone(),
                std::path::PathBuf::from("/workspace/repo-a"),
                true,
            )
            .unwrap(),
        );
        let host_b = Arc::new(
            crate::repository::NativeHostContext::for_test_agy(
                Arc::downgrade(&lifetime),
                gemini.clone(),
                config_root.clone(),
                std::path::PathBuf::from("/workspace/repo-b"),
                true,
            )
            .unwrap(),
        );
        let mk_report = |host: &crate::repository::NativeHostContext| {
            let obs = evertrace_codex::inventory::InventoryHostObservation {
                host_kind: host.host_kind,
                home: host.home.clone(),
                config_root: host.config_root.clone(),
                cwd: host.cwd.clone(),
                profile: host.profile.clone(),
                selections_observed: true,
            };
            Arc::new(
                evertrace_codex::CodexCapabilities::unobserved("agy-test-v1")
                    .with_inventory_host(obs)
                    .unwrap(),
            )
        };
        let report_a = mk_report(&host_a);
        let report_b = mk_report(&host_b);

        let authority = new_authority();
        authority
            .pin_client_cwd("shared-mcp", plugin_dir.to_str().unwrap())
            .unwrap();
        {
            let mut state = authority.state.lock().unwrap();
            let entry = state.client_cwds.get_mut("shared-mcp").unwrap();
            let now = Instant::now();
            let slot_a = entry.inventory_slot_mut("/workspace/repo-a", now);
            slot_a.host = Some(host_a.clone());
            let slot_b = entry.inventory_slot_mut("/workspace/repo-b", now);
            slot_b.host = Some(host_b.clone());
        }
        let mk_scope = |sid: &str, cwd: &str, report: Arc<evertrace_codex::CodexCapabilities>| {
            McpResolvedScope {
                workspace: PublicWorkspace::Active,
                anchor: Some(BindingAnchor {
                    session_id: sid.into(),
                    turn_id: "step-0".into(),
                    tool_use_id: "call_1".into(),
                    agent_id: None,
                }),
                bound_cwd: Some(cwd.into()),
                mechanism: McpScopeMechanism::ExactClaim,
                repository_report: Some(report),
                inventory_host: None,
            }
        };
        authority.retain_inventory_report(
            "shared-mcp",
            "/workspace/repo-a",
            &mk_scope("sess-a", "/workspace/repo-a", report_a),
        );
        authority.retain_inventory_report(
            "shared-mcp",
            "/workspace/repo-b",
            &mk_scope("sess-b", "/workspace/repo-b", report_b),
        );

        assert_eq!(authority.active_inventory_contexts().len(), 2);
        assert_eq!(
            authority.inventory_session_ref(&host_a).as_deref(),
            Some("session:sess-a")
        );
        assert_eq!(
            authority.inventory_session_ref(&host_b).as_deref(),
            Some("session:sess-b")
        );
        let pending = authority.pending_inventory_contexts(None, 8);
        assert_eq!(pending.len(), 2);
        assert_eq!(
            pending[0].0,
            ("shared-mcp".to_owned(), "/workspace/repo-a".to_owned())
        );
        assert_eq!(
            pending[1].0,
            ("shared-mcp".to_owned(), "/workspace/repo-b".to_owned())
        );

        // Admitting repo-a must leave repo-b pending and both contexts active; stale token is ignored.
        authority.inventory_context_admitted(&pending[0].0, pending[0].1.wrapping_add(99));
        assert_eq!(authority.pending_inventory_contexts(None, 8).len(), 2);
        authority.inventory_context_admitted(&pending[0].0, pending[0].1);
        let remaining = authority.pending_inventory_contexts(None, 8);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].0, pending[1].0);
        assert_eq!(authority.active_inventory_contexts().len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
