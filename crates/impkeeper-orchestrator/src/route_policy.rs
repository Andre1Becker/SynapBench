//! WP06 route-scope policy enforcement at the trusted-host boundary: durable
//! route-mode/policy/pin settings across global, project, agent and task
//! scope, exact-scope pinned-change approvals, resolution with stored WP03
//! registry consent/constraints, and durable route-selection explanations.
//! No provider, model, worker or network call happens here.

use std::str::FromStr;

use impkeeper_core::clock::Clock;
use impkeeper_core::quota::RouteScopeKind;
use impkeeper_core::redaction::PayloadRedactor;
use impkeeper_providers::capability::CapabilityRegistry;
use impkeeper_providers::contract::ProviderKind;
use impkeeper_providers::quota_failover::{
    RouteCandidate, RouteDecision, RouteRequirements, RouteScopeEntry, RouteSettingSources,
    evaluate_routes, narrow_route_with_registry, request_scope_entry, resolve_route_policy,
};
use impkeeper_security::approvals::{
    ApprovalError, ApprovalOutcome, ApprovalScope, ApprovalStatus, ApprovalStore,
};
use impkeeper_security::policy::RiskTier;
use impkeeper_storage::{
    EffectiveRoutePolicyInput, RouteExplanation, RouteExplanationDraft,
    RouteExplanationEvaluationInput, RouteScopeSetting, RouteScopeSettingDraft,
    RouteScopeStackEntryInput, RouteSettingSources as StorageSources,
};
use serde_json::json;

use crate::{Orchestrator, OrchestratorError};

/// Approval reference presented with a pinned-change write.
pub struct PinChangeApproval<'a> {
    pub approvals: &'a ApprovalStore,
    pub approval_id: &'a str,
}

/// Canonical WP02 approval scope for one exact pin change (project, scope,
/// scope reference and new pinned provider/model; both `None` clears a pin).
pub fn pin_change_approval_scope(
    project_id: &str,
    scope: RouteScopeKind,
    scope_ref: &str,
    pinned_provider: Option<&str>,
    pinned_model: Option<&str>,
) -> ApprovalScope {
    ApprovalScope {
        project_id: project_id.to_string(),
        task_id: String::new(),
        tool: "route_scope".into(),
        operation: "pin_change".into(),
        target: format!("{}:{}", scope.as_str(), scope_ref),
        parameters: json!({
            "scope": scope.as_str(),
            "scope_ref": scope_ref,
            "pinned_provider": pinned_provider,
            "pinned_model": pinned_model,
        }),
        credential_scope: Vec::new(),
        risk: RiskTier::R2Modify,
    }
}

fn consume_pin_approval(
    approval: &PinChangeApproval<'_>,
    expected: &ApprovalScope,
) -> Result<(), OrchestratorError> {
    match approval
        .approvals
        .revalidate(approval.approval_id, expected)
    {
        Ok(ApprovalOutcome::Approved { .. }) => {
            let consumed = approval
                .approvals
                .try_get(approval.approval_id)
                .map_err(|_| OrchestratorError::Failover("pin_approval_denied"))?
                .is_some_and(|stored| matches!(stored.status, ApprovalStatus::Consumed { .. }));
            if consumed {
                Ok(())
            } else {
                Err(OrchestratorError::Failover("pin_approval_not_one_time"))
            }
        }
        Ok(ApprovalOutcome::AwaitingDecision) => {
            Err(OrchestratorError::Failover("pin_approval_pending"))
        }
        Err(ApprovalError::NotFound) => Err(OrchestratorError::Failover("pin_approval_missing")),
        Err(ApprovalError::AlreadyConsumed) => {
            Err(OrchestratorError::Failover("pin_approval_consumed"))
        }
        Err(ApprovalError::Expired) => Err(OrchestratorError::Failover("pin_approval_expired")),
        Err(ApprovalError::EmergencyStop) => {
            Err(OrchestratorError::Failover("pin_approval_emergency_stop"))
        }
        Err(ApprovalError::MaterialChange) => {
            Err(OrchestratorError::Failover("pin_approval_mismatch"))
        }
        Err(ApprovalError::OwnerProofRequired) => {
            Err(OrchestratorError::Failover("pin_approval_owner_proof"))
        }
        Err(ApprovalError::NotPending)
        | Err(ApprovalError::NotApproved)
        | Err(ApprovalError::ModelAuthorityDenied) => {
            Err(OrchestratorError::Failover("pin_approval_denied"))
        }
        // A durable-store failure fails closed without authorizing the pin
        // change; the orchestrator pin-change bridge keeps the fixed
        // `pin_approval_denied` label documented for this boundary.
        Err(
            ApprovalError::SchemaMismatch
            | ApprovalError::RedactionFailed
            | ApprovalError::StoreUnavailable,
        ) => Err(OrchestratorError::Failover("pin_approval_denied")),
        // A submission-time pending-cap refusal cannot occur on the
        // revalidation path; keep a fail-closed denial label.
        Err(ApprovalError::LimitReached) => Err(OrchestratorError::Failover("pin_approval_denied")),
    }
}

pub(crate) fn route_entry_from_setting(
    setting: &RouteScopeSetting,
) -> Result<RouteScopeEntry, OrchestratorError> {
    let allowed_providers = setting
        .allowed_providers
        .as_ref()
        .map(|list| {
            list.iter()
                .map(|provider| {
                    ProviderKind::from_str(provider)
                        .map_err(|_| OrchestratorError::Failover("route_scope_providers"))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let pinned_provider = setting
        .pinned_provider
        .as_deref()
        .map(|provider| {
            ProviderKind::from_str(provider)
                .map_err(|_| OrchestratorError::Failover("route_scope_pin"))
        })
        .transpose()?;
    Ok(RouteScopeEntry {
        scope: setting.scope,
        scope_ref: setting.scope_ref.clone(),
        route_mode: setting.route_mode,
        policy: setting.policy,
        local_only: setting.local_only,
        allowed_providers,
        pinned_provider,
        pinned_model: setting.pinned_model.clone(),
        paid_fallback_authorized: setting.paid_fallback_authorized,
    })
}

fn stack_entry_input(entry: &RouteScopeEntry) -> RouteScopeStackEntryInput {
    RouteScopeStackEntryInput {
        scope: entry.scope,
        scope_ref: entry.scope_ref.clone(),
        route_mode: entry.route_mode,
        policy: entry.policy,
        local_only: entry.local_only,
        allowed_providers: entry
            .allowed_providers
            .as_ref()
            .map(|list| list.iter().map(|p| p.as_str().to_string()).collect()),
        pinned_provider: entry.pinned_provider.map(|p| p.as_str().to_string()),
        pinned_model: entry.pinned_model.clone(),
        paid_fallback_authorized: entry.paid_fallback_authorized,
    }
}

fn effective_policy_input(
    effective: &impkeeper_providers::quota_failover::EffectiveRouteSettings,
) -> EffectiveRoutePolicyInput {
    let RouteSettingSources {
        route_mode,
        policy,
        local_only,
        allowed_providers,
        pinned_provider,
        pinned_model,
        paid_fallback_authorized,
    } = effective.sources;
    EffectiveRoutePolicyInput {
        route_mode: effective.route_mode,
        policy: effective.policy,
        local_only: effective.local_only,
        allowed_providers: effective
            .allowed_providers
            .iter()
            .map(|p| p.as_str().to_string())
            .collect(),
        pinned_provider: effective.pinned_provider.map(|p| p.as_str().to_string()),
        pinned_model: effective.pinned_model.clone(),
        paid_fallback_authorized: effective.paid_fallback_authorized,
        sources: StorageSources {
            route_mode,
            policy,
            local_only,
            allowed_providers,
            pinned_provider,
            pinned_model,
            paid_fallback_authorized,
        },
    }
}

pub struct RouteScopeResolveDraft<'a> {
    pub project_id: &'a str,
    pub task_id: &'a str,
    pub agent_id: Option<&'a str>,
    pub request: &'a RouteRequirements,
    pub candidates: &'a [RouteCandidate],
}

/// Read-only resolved route scope: effective requirements, narrowed
/// candidates, deterministic route decision and the evidence needed to record
/// a durable explanation. Never calls a provider or model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRouteScope {
    pub requirements: RouteRequirements,
    pub candidates: Vec<RouteCandidate>,
    pub decision: RouteDecision,
    pub stack: Vec<RouteScopeStackEntryInput>,
    pub effective: EffectiveRoutePolicyInput,
}

pub struct RouteExplanationRequest<'a> {
    pub project_id: &'a str,
    pub task_id: &'a str,
    pub resolved: &'a ResolvedRouteScope,
    pub note: &'a str,
}

impl Orchestrator {
    /// Stores or replaces one route-scope setting. Changing (setting,
    /// modifying or clearing) a pin requires a matching, approved,
    /// unconsumed, unexpired WP02 approval; the approval is consumed exactly
    /// once. A refused write leaves the stored setting unchanged.
    pub fn set_route_scope_setting(
        &mut self,
        mut draft: RouteScopeSettingDraft,
        pin_approval: Option<PinChangeApproval<'_>>,
        clock: &dyn Clock,
    ) -> Result<RouteScopeSetting, OrchestratorError> {
        self.db.ensure_route_policy_schema()?;
        self.db.validate_route_scope_setting_input(&draft)?;
        let existing =
            self.db
                .route_scope_setting(&draft.project_id, draft.scope, &draft.scope_ref)?;
        let pin_changed = impkeeper_storage::route_pin_change_required(
            existing.as_ref(),
            draft.pinned_provider.as_deref(),
            draft.pinned_model.as_deref(),
        );
        if pin_changed {
            let approval =
                pin_approval.ok_or(OrchestratorError::Failover("pin_approval_required"))?;
            let expected = pin_change_approval_scope(
                &draft.project_id,
                draft.scope,
                &draft.scope_ref,
                draft.pinned_provider.as_deref(),
                draft.pinned_model.as_deref(),
            );
            consume_pin_approval(&approval, &expected)?;
            draft.pin_change_approved = true;
        } else {
            draft.pin_change_approved = false;
        }
        Ok(self.db.set_route_scope_setting(&draft, clock)?)
    }

    /// Clears one route-scope setting; clearing an existing pin requires an
    /// exact-scope approved approval (bound to both pins being `None`).
    pub fn clear_route_scope_setting(
        &mut self,
        project_id: &str,
        scope: RouteScopeKind,
        scope_ref: &str,
        pin_approval: Option<PinChangeApproval<'_>>,
        clock: &dyn Clock,
    ) -> Result<Option<RouteScopeSetting>, OrchestratorError> {
        self.db.ensure_route_policy_schema()?;
        let existing = self.db.route_scope_setting(project_id, scope, scope_ref)?;
        let Some(existing) = existing else {
            return Ok(None);
        };
        let pin_changed = impkeeper_storage::route_pin_change_required(Some(&existing), None, None);
        let mut approved = false;
        if pin_changed {
            let approval =
                pin_approval.ok_or(OrchestratorError::Failover("pin_approval_required"))?;
            let expected = pin_change_approval_scope(project_id, scope, scope_ref, None, None);
            consume_pin_approval(&approval, &expected)?;
            approved = true;
        }
        Ok(self
            .db
            .clear_route_scope_setting(project_id, scope, scope_ref, approved, clock)?)
    }

    /// Resolves stored scope settings (global, project, optional agent, task)
    /// with the caller's request scope and stored WP03 registry facts into
    /// effective requirements and narrowed candidate flags, then evaluates
    /// routes deterministically. Read-only: no row or event is written.
    pub fn resolve_route_scope(
        &self,
        draft: RouteScopeResolveDraft<'_>,
        registry: &CapabilityRegistry,
    ) -> Result<ResolvedRouteScope, OrchestratorError> {
        self.db.ensure_route_policy_schema()?;
        let _task = self.db.get_task(draft.project_id, draft.task_id)?;
        if draft.candidates.len() > impkeeper_core::quota::MAX_ROUTE_EXPLANATION_EVALUATIONS {
            return Err(OrchestratorError::Failover("route_scope_candidates"));
        }
        let mut stored: Vec<RouteScopeEntry> = Vec::new();
        if let Some(setting) = self
            .db
            .route_scope_setting("", RouteScopeKind::Global, "")?
        {
            stored.push(route_entry_from_setting(&setting)?);
        }
        if let Some(setting) = self.db.route_scope_setting(
            draft.project_id,
            RouteScopeKind::Project,
            draft.project_id,
        )? {
            stored.push(route_entry_from_setting(&setting)?);
        }
        if let Some(agent) = draft.agent_id
            && let Some(setting) =
                self.db
                    .route_scope_setting(draft.project_id, RouteScopeKind::Agent, agent)?
        {
            stored.push(route_entry_from_setting(&setting)?);
        }
        if let Some(setting) =
            self.db
                .route_scope_setting(draft.project_id, RouteScopeKind::Task, draft.task_id)?
        {
            stored.push(route_entry_from_setting(&setting)?);
        }
        let mut request_entry = request_scope_entry(draft.request);
        let mut candidates = draft.candidates.to_vec();
        narrow_route_with_registry(
            draft.project_id,
            &mut request_entry,
            &mut candidates,
            registry,
        )
        .map_err(OrchestratorError::Failover)?;
        let resolved = resolve_route_policy(&stored, &request_entry, draft.request)
            .map_err(OrchestratorError::Failover)?;
        let decision = evaluate_routes(&candidates, &resolved.requirements);
        let stack = resolved.stack.iter().map(stack_entry_input).collect();
        Ok(ResolvedRouteScope {
            requirements: resolved.requirements,
            candidates,
            decision,
            stack,
            effective: effective_policy_input(&resolved.effective),
        })
    }

    pub fn list_route_selection_explanations(
        &self,
        project_id: &str,
        task_id: &str,
    ) -> Result<Vec<RouteExplanation>, OrchestratorError> {
        Ok(self
            .db
            .list_route_selection_explanations(project_id, task_id)?)
    }

    /// Durably records one route-selection explanation (resolved scope stack,
    /// effective settings with contributing scopes, selected route, every
    /// candidate's exclusions in fixed order and a redacted note) plus one
    /// `route_selection_explained` event. Changes no task state.
    pub fn record_route_explanation(
        &mut self,
        request: RouteExplanationRequest<'_>,
        clock: &dyn Clock,
        redactor: &dyn PayloadRedactor,
    ) -> Result<RouteExplanation, OrchestratorError> {
        let selected = request.resolved.decision.selected.as_ref();
        let evaluations = request
            .resolved
            .decision
            .evaluations
            .iter()
            .map(|evaluation| RouteExplanationEvaluationInput {
                provider: evaluation.provider.as_str().to_string(),
                account_id: evaluation.account_id.clone(),
                model: evaluation.model.clone(),
                eligible: evaluation.eligible,
                reasons: evaluation.reasons.clone(),
            })
            .collect();
        let draft = RouteExplanationDraft {
            project_id: request.project_id.to_string(),
            task_id: request.task_id.to_string(),
            stack: request.resolved.stack.clone(),
            effective: request.resolved.effective.clone(),
            selected_provider: selected.map(|selection| selection.provider.as_str().to_string()),
            selected_model: selected.map(|selection| selection.model.clone()),
            selected_effort: selected
                .and_then(|selection| selection.effort.map(|effort| effort.as_str().to_string())),
            evaluations,
            note: request.note.to_string(),
        };
        Ok(self
            .db
            .record_route_selection_explanation(&draft, clock, redactor)?)
    }
}
