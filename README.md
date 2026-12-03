# Serv8:SecOps - Information Security Management Service

**Website: [serv.sentin8.dev](https://serv.sentin8.dev/)** - the product pages, the design of record per service, and the security model.

## Summary

Serv8:SecOps implements ISM. It ingests SIEM and EDR signals, forms security
incidents, and executes containment - token revocation, account disable, endpoint
isolation - under unconditional human approval.

## Motivation

Security automation has a different risk profile from every other process: a false
positive that disables an account is itself an outage, and an autonomous
containment that runs on a spoofed signal is an attacker's tool. The design
therefore separates the automatable part (correlation, triage, drafting a
containment plan) from the unautomatable part (executing containment), and makes
the second one require approval at every autonomy level.

## Architecture & High-Level Design

```mermaid
graph TD
    SIEM["SIEM / EDR"] -->|"M2M signals"| SIG["signal ingest"]
    SIG --> COR["correlation"]
    COR --> SUS["security incident (suspected)"]
    SUS --> CONF{"analyst confirms"}
    CONF -->|"confirmed"| CI["confirmed incident"]
    CI --> PLAN["containment plan (agent-drafted)"]
    PLAN --> GATE["gate: always park"]
    GATE --> APPR{"analyst approves"}
    APPR -->|"token"| REV["Sentin8:Auth revoke"]
    APPR -->|"account"| DIS["Sentin8:Auth disable"]
    APPR -->|"endpoint"| ISO["CMDB isolate"]
    REV & DIS & ISO --> AUD["audit + containment record"]
```

## Key Traits and Data Structures

- `SecurityIncident`: state (suspected, confirmed, contained, closed, false
  positive), severity, affected CIs and subjects, evidence reference.
- `ContainmentAction`: kind, target, state, approver, result.
- `Revocation`: an Auth reference per revoked subject - never the token.
- `SiemSignal`: raw signal with a correlation key.

## Rationale, Trade-offs, and Alternatives

**Why containment is never autonomous.** The autonomy ladder exists for
efficiency; containment is the one class where the cost of a false positive
exceeds the cost of the delay. Keeping it gated for every binding is a deliberate
asymmetry, documented as an invariant rather than a configuration.

**Why signals are correlated before an incident exists.** A single EDR alert is
not an incident. Correlation with a key, then a human confirmation, keeps the
incident list meaningful and keeps a noisy sensor from generating pages.

**Why no token material is stored.** A revocation record that held the token would
be a credential store disguised as an audit record. Only the Auth reference is
kept.

## Internal Implementation & Invariants

- Containment is always approval-gated.
- A confirmed incident cannot return to suspected.
- No token, password, or key material in any table.
- Every applied action has an approver and a result.
- Signal source comes from the authenticated client.
- A target change between proposal and approval refuses the action.

## Development

```bash
make build
make enroll
```

## Unresolved Questions / Future Designs

- Whether any containment class may ever be autonomous.
- The endpoint isolation execution contract.
- Retention of raw SIEM payloads versus privacy constraints.
