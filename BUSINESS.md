# Serv8:SecOps - Business Requirements & Functionality

> Audience: product owners and business analysts. For architecture read
> `README.md`; for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

Serv8:SecOps gives the security team a faster route from a signal to a contained
incident, without giving an automated system the power to disable an account on its
own.

- SIEM and EDR signals are correlated into security incidents automatically.
- An analyst confirms an incident before it counts as one.
- A containment plan is drafted automatically, so the analyst reviews rather than
  composes.
- Containment executes only after explicit approval, with a recorded approver.
- Every revocation and isolation is recorded with the Auth reference.

## 2. Business Scope (What the Service Provides)

| Capability | What the business gets |
|---|---|
| Signal ingest | SIEM and EDR signals with source authentication |
| Correlation | Signals grouped into an incident candidate |
| Incident lifecycle | Open, resolved, or duplicated, with a separate conclusion verdict |
| Task breakdown | An incident is worked through assignable tasks with their own states |
| Containment planning | A drafted plan naming the target and the action kind |
| Containment execution | Token revocation, account disable, endpoint isolation |
| Revocation ledger | A record of every revoked subject with its Auth reference |
| False-positive accounting | Every concluded case carries a verdict, so the detection false-positive rate is measurable |
| Escalation | Confirmed incidents reach a human security analyst |

### What the service does NOT own (business boundary)

| Concern | Owner |
|---|---|
| Identity, tokens, account state | Sentin8:Auth |
| The endpoint's CI record | Serv8:CMDB |
| The general incident raised alongside a security incident | Serv8:Ticket |
| The SIEM and EDR products | External |
| The autonomy gate decision | Serv8:Agent |

## 3. Business Capabilities

| Capability | Business rule |
|---|---|
| Ingest | Signals are accepted only from an authenticated source; the source is never taken from the payload |
| Correlate | Signals sharing a correlation key form one candidate |
| Confirm | Only a human analyst moves a suspected incident to confirmed |
| Plan | Containment actions are proposed with a target and a kind |
| Approve | Every containment action is gated, at every autonomy level |
| Execute | Applied against Auth or the endpoint tool; recorded with approver and result |
| Revalidate | A target that changed since the proposal refuses the action |
| Conclude with a verdict | A case is resolved with true positive, false positive, indeterminate, other, or duplicated, and the verdict is recorded separately from the state |
| Duplicate a case | A `duplicated` verdict requires a link to the case it duplicates |
| Work as tasks | Tasks are assigned and completed independently; completing every task does not resolve the case on its own |

## 4. Business Events (Outbound)

| Event | Fires when |
|---|---|
| `serv8:secops:incident:confirmed` | An analyst confirms a suspected incident |
| `serv8:secops:containment:applied` | A containment action completed |

## 5. Business Rules & Invariants

1. Containment is always approval-gated.
2. A confirmed incident cannot return to suspected.
3. No token, password, or key material is stored.
4. Every applied action has an approver and a result.
5. A signal's source is the authenticated client.
6. A moved target refuses the action.
7. Revocation records hold references, not tokens.

## 6. Target-User Roles & Use Cases

| Role | Use case |
|---|---|
| Security analyst | Confirm incidents, review and approve containment |
| Security Triage agent | Correlate, draft incident and containment plan |
| Process owner (ISM) | Promote the security agent's read and drafting capability only |
| Identity administrator | Receives revocation calls through Auth |

## 7. KPIs / Success Criteria

| KPI | Target |
|---|---|
| Confirmed incidents with a drafted containment plan | 100 percent |
| Containment actions applied without an approver | Zero |
| Time from signal to confirmed incident | Declining trend |
| False positives closed without analyst rework | Increasing trend |
| Concluded cases carrying a verdict | 100 percent |
| False-positive rate measured per detection rule | Every rule, every period |
| Revocations with a recorded Auth reference | 100 percent |

## 8. Dependencies & Reliance on Other Services

| Dependency | Reliance | Degradation |
|---|---|---|
| Sentin8:Auth | Revocation and disable execution | Action recorded as failed, analyst paged |
| Serv8:CMDB | Endpoint CI target for isolation | Isolation cannot target; proposal stays parked |
| Sentin8:Flow | Containment approval task | Nothing executes until approval is available |
| Sentin8:AI | Correlation and plan drafting | Analyst works manually |
| Sentin8:Bus | Confirmed-incident propagation | Event buffers in the outbox |

## 9. Acceptance Criteria

1. A SIEM signal from an authenticated source creates a suspected incident.
2. Confirmation requires a human analyst.
3. A containment plan can be drafted automatically.
4. No containment action executes without approval.
5. A target changed between proposal and approval is refused.
6. The revocation ledger shows the Auth reference and never the token.
7. State and verdict are independent: a case is never resolved without a verdict, and a verdict is never set before the case is resolved.
8. A `duplicated` verdict requires a link to the duplicated case.
9. A reopened security question becomes a new case linked to the old one, so the false-positive rate stays countable.

## 10. Open Business Questions

- Whether any containment class may ever be autonomous.
- What the endpoint isolation execution contract is.
- How long raw SIEM payloads may be retained.
