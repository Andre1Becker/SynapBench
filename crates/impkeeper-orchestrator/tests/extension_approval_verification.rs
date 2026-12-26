use impkeeper_core::clock::FixedClock;
use impkeeper_extensions::approval::ExtensionApprovalVerifier;
use impkeeper_extensions::approval::{ExtensionApprovalBinding, review_approval_binding};
use impkeeper_orchestrator::{ExtensionAuthority, extension_approval_scope};
use impkeeper_security::approvals::{
    ApprovalScope, ApprovalStatus, ApprovalStore, OwnerProof, reject_model_authority,
};

const NOW: i64 = 1_800_000_000;

fn binding() -> ExtensionApprovalBinding {
    review_approval_binding(
        "project-alpha",
        "alpha-review",
        "1.0.0",
        "project",
        &"a".repeat(64),
    )
}

fn store() -> ApprovalStore {
    ApprovalStore::new(Box::new(FixedClock::new(NOW)))
}

fn submit_approved(
    store: &ApprovalStore,
    scope: &ApprovalScope,
    expires_at: Option<i64>,
    one_time: bool,
) -> String {
    let id = store
        .submit(scope.clone(), expires_at, one_time)
        .expect("submit");
    let principal = reject_model_authority("owner").expect("owner");
    let proof = OwnerProof::from_authenticated_session(&principal, "test-session", NOW);
    store
        .approve(&id, scope, "owner", Some(&proof))
        .expect("approve");
    id
}

#[test]
fn verification_reports_every_fixed_label_and_never_mutates_the_approval() {
    let store = store();
    let authority = ExtensionAuthority::new(&store);
    let binding = binding();
    let scope = extension_approval_scope(&binding);
    assert_eq!(scope.task_id, "extension");
    assert_eq!(scope.tool, "extension");
    assert_eq!(scope.operation, "extension.review_permissions");
    assert_eq!(scope.target, "alpha-review@1.0.0");

    assert_eq!(
        authority.verify_extension_approval("approval-missing", &binding, NOW),
        Err("extension_approval_missing")
    );

    // A foreign-project approval is denied before any scope comparison.
    let foreign_scope = extension_approval_scope(&review_approval_binding(
        "project-beta",
        "alpha-review",
        "1.0.0",
        "project",
        &"a".repeat(64),
    ));
    let foreign_id = submit_approved(&store, &foreign_scope, None, false);
    assert_eq!(
        authority.verify_extension_approval(&foreign_id, &binding, NOW),
        Err("extension_approval_denied")
    );

    // Any material change to a bound field is a mismatch.
    let approved_id = submit_approved(&store, &scope, None, false);
    let changed = review_approval_binding(
        "project-alpha",
        "alpha-review",
        "1.0.0",
        "project",
        &"b".repeat(64),
    );
    assert_eq!(
        authority.verify_extension_approval(&approved_id, &changed, NOW),
        Err("extension_approval_mismatch")
    );

    // Pending, denied and expired statuses map to their fixed labels.
    let pending_id = store.submit(scope.clone(), None, false).expect("pending");
    assert_eq!(
        authority.verify_extension_approval(&pending_id, &binding, NOW),
        Err("extension_approval_pending")
    );
    store.deny(&pending_id).expect("deny");
    assert_eq!(
        authority.verify_extension_approval(&pending_id, &binding, NOW),
        Err("extension_approval_denied")
    );
    let expiring_id = submit_approved(&store, &scope, Some(NOW + 10), false);
    assert_eq!(
        authority.verify_extension_approval(&expiring_id, &binding, NOW),
        Ok(())
    );
    assert_eq!(
        authority.verify_extension_approval(&expiring_id, &binding, NOW + 10),
        Err("extension_approval_expired")
    );
    let past_expiry = store
        .submit(scope.clone(), Some(NOW), false)
        .expect("submit");
    let principal = reject_model_authority("owner").expect("owner");
    let proof = OwnerProof::from_authenticated_session(&principal, "test-session", NOW - 5);
    assert!(
        store
            .approve(&past_expiry, &scope, "owner", Some(&proof))
            .is_err()
    );
    assert_eq!(
        authority.verify_extension_approval(&past_expiry, &binding, NOW),
        Err("extension_approval_expired")
    );

    // Withdrawn and consumed approvals fail closed.
    let withdrawn_id = submit_approved(&store, &scope, None, false);
    store.withdraw(&withdrawn_id).expect("withdraw");
    assert_eq!(
        authority.verify_extension_approval(&withdrawn_id, &binding, NOW),
        Err("extension_approval_invalidated")
    );
    let consumed_id = submit_approved(&store, &scope, None, true);
    assert!(matches!(
        store.revalidate(&consumed_id, &scope),
        Ok(impkeeper_security::approvals::ApprovalOutcome::Approved { .. })
    ));
    assert_eq!(
        authority.verify_extension_approval(&consumed_id, &binding, NOW),
        Err("extension_approval_consumed")
    );

    // Success is read-only: even a one-time approval stays approved.
    let one_time_id = submit_approved(&store, &scope, None, true);
    assert_eq!(
        authority.verify_extension_approval(&one_time_id, &binding, NOW),
        Ok(())
    );
    assert_eq!(
        authority.verify_extension_approval(&one_time_id, &binding, NOW),
        Ok(())
    );
    assert!(matches!(
        store.get(&one_time_id).expect("approval").status,
        ApprovalStatus::Approved { .. }
    ));
    assert!(matches!(
        store.get(&approved_id).expect("approval").status,
        ApprovalStatus::Approved { .. }
    ));
}
