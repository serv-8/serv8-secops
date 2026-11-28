// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:SecOps
// SPDX-License-Identifier: Apache-2.0

//! Pure domain logic for security cases.
//!
//! The rule this module exists to enforce: **containment never executes
//! without a recorded approval.** There is no autonomy level, no severity, and
//! no category that changes that, so the predicate takes no such argument.
//!
//! State and verdict are kept apart: where the case is, and what it turned out
//! to be. A false positive is a valid, countable outcome.
//!
//! See `DESIGN.md` section 2, section 3 and section 8.

use serv8::secops::contracts::{CaseState, ContainmentKind, ContainmentState, Verdict};

/// Whether a containment action may execute.
///
/// The only thing that authorises execution is an approval. A proposed action
/// and an already-applied one are both non-executable.
pub fn may_execute(state: ContainmentState) -> bool {
    matches!(state, ContainmentState::Approved)
}

/// Whether this containment kind is unconditionally gated.
///
/// Every kind is. The function exists so a caller reads the answer from the
/// design rather than assuming, and so a future change has one place to make.
pub fn is_unconditionally_gated(_kind: ContainmentKind) -> bool {
    true
}

/// Whether a case may move between states.
///
/// A resolved case cannot return to open: a reopening creates a new linked case,
/// so the false-positive rate stays countable per detection.
pub fn may_move_to(from: CaseState, to: CaseState) -> bool {
    matches!(
        (from, to),
        (CaseState::Open, CaseState::Resolved) | (CaseState::Open, CaseState::Duplicated)
    )
}

/// Whether a verdict may be attached in this state.
///
/// A verdict is only settable on conclusion, and a case is never resolved
/// without one.
pub fn verdict_settable(state: CaseState) -> bool {
    matches!(state, CaseState::Resolved | CaseState::Duplicated)
}

/// Whether a verdict requires a link to the case it duplicates.
pub fn verdict_needs_link(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::Duplicated)
}

/// The two invariants that keep state and verdict honest, as one predicate.
pub fn state_and_verdict_agree(state: CaseState, verdict: Option<Verdict>) -> bool {
    let concluded = matches!(state, CaseState::Resolved | CaseState::Duplicated);
    concluded == verdict.is_some()
}

/// Whether a case counts toward the false-positive rate for its detection.
///
/// A false positive is a result, not a failure: it is what tunes detection, so
/// it must be countable rather than folded into a generic closure.
pub fn counts_as_false_positive(verdict: Option<Verdict>) -> bool {
    matches!(verdict, Some(Verdict::FalsePositive))
}

/// The severity a confirmed case escalates to when no analyst has triaged it.
///
/// A suspected case starts at the severity the signal reports; confirmation does
/// not raise it silently. This function exists to make "confirmation does not
/// change severity" explicit rather than accidental.
pub fn severity_after_confirmation(reported: &str) -> &str {
    reported
}

/// Whether every task being complete is enough to resolve the case.
///
/// It is not. Resolution is a separate, attributed decision; completing the work
/// items leaves the case open until an analyst concludes it.
pub fn tasks_complete_resolves_case() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containment_never_executes_before_approval() {
        assert!(!may_execute(ContainmentState::Proposed));
        assert!(may_execute(ContainmentState::Approved));
        assert!(!may_execute(ContainmentState::Applied));
        assert!(!may_execute(ContainmentState::Failed));
    }

    #[test]
    fn every_containment_kind_is_gated() {
        for kind in [
            ContainmentKind::TokenRevoke,
            ContainmentKind::AccountDisable,
            ContainmentKind::EndpointIsolate,
            ContainmentKind::CredentialRotate,
        ] {
            assert!(is_unconditionally_gated(kind), "{kind:?}");
        }
    }

    #[test]
    fn a_resolved_case_never_returns_to_open() {
        assert!(!may_move_to(CaseState::Resolved, CaseState::Open));
        assert!(!may_move_to(CaseState::Duplicated, CaseState::Open));
        assert!(may_move_to(CaseState::Open, CaseState::Resolved));
    }

    #[test]
    fn a_verdict_is_only_settable_on_conclusion() {
        assert!(!verdict_settable(CaseState::Open));
        assert!(verdict_settable(CaseState::Resolved));
        assert!(verdict_settable(CaseState::Duplicated));
    }

    #[test]
    fn state_and_verdict_must_agree() {
        assert!(state_and_verdict_agree(CaseState::Open, None));
        assert!(!state_and_verdict_agree(
            CaseState::Open,
            Some(Verdict::TruePositive)
        ));
        assert!(!state_and_verdict_agree(CaseState::Resolved, None));
        assert!(state_and_verdict_agree(
            CaseState::Resolved,
            Some(Verdict::FalsePositive)
        ));
    }

    #[test]
    fn a_false_positive_is_countable() {
        assert!(counts_as_false_positive(Some(Verdict::FalsePositive)));
        assert!(!counts_as_false_positive(Some(Verdict::TruePositive)));
        assert!(!counts_as_false_positive(None));
    }

    #[test]
    fn a_duplicated_verdict_needs_a_link() {
        assert!(verdict_needs_link(Verdict::Duplicated));
        assert!(!verdict_needs_link(Verdict::Other));
    }

    #[test]
    fn confirmation_does_not_change_severity_silently() {
        assert_eq!(severity_after_confirmation("high"), "high");
    }

    #[test]
    fn completing_the_tasks_does_not_resolve_the_case() {
        assert!(!tasks_complete_resolves_case());
    }
}
