# Serv8:SecOps - Detailed Design Document

> Audience: maintainers and reviewers modifying Information Security Management.
> For the vertical context read `../DESIGN.md`; for business functionality read
> `BUSINESS.md`.

## 1. Scope & Context

Serv8:SecOps owns ISM: security incidents, their containment actions, and the
identity and token revocations that follow a confirmed compromise. It is the
vertical's most tightly gated service: every mutating action is
approval-gated by construction.

**Owns:** `secops` schema - `security_incidents`, `security_tasks`,
`containment_actions`, `revocations`, `siem_signals`, `outbox`,
`audit_journal`.

**Does not own:** identity and token issuance (`sentin8-auth`, called to
revoke), the CI record of an affected endpoint (`serv8:cmdb`), the ticket raised
alongside a security incident (`serv8:ticket`), the SIEM and EDR products
(external sources).

### System context

```mermaid
graph TD
    subgraph s8["serv8"]
        SEC["Serv8:SecOps"]
        CMDB["Serv8:CMDB"]
        TKT["Serv8:Ticket"]
        AGT["Serv8:Agent"]
    end
    subgraph plat["platform"]
        AUTH["Sentin8:Auth"]
        AI["Sentin8:AI"]
        FLOW["Sentin8:Flow"]
        BUS["Sentin8:Bus"]
        BFF["Sentin8:BFF"]
        SYS["Sentin8:Sys"]
    end
    SIEM["SIEM / EDR"]
    ANALYST["Security analyst"]

    SIEM -->|"M2M signal ingest"| SEC
    ANALYST -->|"user token via BFF"| BFF
    BFF --> SEC
    AI -->|"M2M: triage, containment proposal"| SEC
    SEC -->|"M2M: revoke token / disable account"| AUTH
    SEC -->|"M2M: isolate endpoint (via cmdb ref)"| CMDB
    SEC -->|"approval workflow"| FLOW
    SEC -->|"outbox -> produce"| BUS
    BUS -->|"incident confirmed"| TKT
    SEC -->|"POST /v1/audit"| SYS
```

### Container view

```mermaid
graph TD
    subgraph api["API layer"]
        A1["/v1/security-incidents"]
        A2["/v1/security-incidents/{id}/containment"]
        A3["/v1/revocations"]
        A4["/v1/signals"]
        A5["/v1/internal/approvals/{id}/apply"]
        A6["/v1/admin/*"]
    end
    subgraph dom["Domain layer"]
        D1["signal correlation"]
        D2["severity + confirmation guard"]
        D3["containment proposal"]
        D4["revocation execution"]
    end
    subgraph store["Storage"]
        DB[("secops schema")]
        OB["secops.outbox"]
        AJ["secops.audit_journal"]
    end
    subgraph workers["Workers"]
        SIG["siem signal consumer"]
        REL["outbox relay"]
        AU["audit pusher"]
    end
    A1 & A2 & A3 & A4 & A5 & A6 --> D1 & D2 & D3 & D4
    D1 & D2 & D3 & D4 --> DB
    D2 --> OB
    D4 --> OB
    SIG --> DB
    REL --> OB
    AU --> AJ
```

## 2. Runtime Architecture

### Signal to confirmed incident

```mermaid
sequenceDiagram
    autonumber
    participant SIEM as SIEM / EDR
    participant SEC as Serv8:SecOps
    participant AI as Sentin8:AI
    participant AGT as Serv8:Agent
    participant DB as secops schema
    participant BUS as Sentin8:Bus
    participant FLOW as Sentin8:Flow
    participant AN as Security analyst

    SIEM->>SEC: POST /v1/signals (M2M, signed source)
    SEC->>DB: INSERT siem_signals
    SEC->>AI: trigger security triage agent (event)
    AI->>AGT: gate evaluate {risk_class: security_read}
    AGT-->>AI: allow (read)
    AI->>SEC: M2M POST /v1/security-incidents {severity, evidence}
    SEC->>DB: INSERT security_incidents state=suspected
    AI->>SEC: M2M POST /v1/security-incidents/{id}/confirm-recommendation
    SEC->>FLOW: confirmation task (approver = security analyst)
    FLOW->>AN: review evidence
    AN->>FLOW: confirm
    FLOW->>SEC: POST /v1/internal/approvals/{id}/apply
    SEC->>DB: state -> confirmed
    SEC->>BUS: outbox serv8:secops:incident:confirmed
```

### Containment execution (the highest gate)

```mermaid
sequenceDiagram
    autonumber
    participant AI as Sentin8:AI (security triage)
    participant SEC as Serv8:SecOps
    participant AGT as Serv8:Agent
    participant FLOW as Sentin8:Flow
    participant OWN as Security analyst
    participant AUTH as Sentin8:Auth
    participant CMDB as Serv8:CMDB
    participant SYS as Sentin8:Sys

    AI->>SEC: M2M POST /v1/security-incidents/{id}/containment
    Note right of AI: {kind: token_revoke | account_disable |<br/>endpoint_isolate, targets}
    SEC->>AGT: gate evaluate {risk_class: security_write}
    AGT-->>SEC: park (always gated)
    SEC->>FLOW: approval task (approver = security analyst)
    FLOW->>OWN: approve containment
    OWN->>FLOW: approve
    FLOW->>SEC: POST /v1/internal/approvals/{id}/apply
    SEC->>SEC: re-validate target still in scope
    alt token revoke
        SEC->>AUTH: M2M POST /v1/tokens/revoke
    else account disable
        SEC->>AUTH: M2M POST /v1/users/{sub}/disable
    else endpoint isolate
        SEC->>CMDB: M2M POST /v1/cis/{id}/isolate
    end
    SEC->>SEC: record containment_actions + revocations
    SEC->>SYS: POST /v1/audit (approver + action + target)
    SEC->>SEC: outbox serv8:secops:containment:applied
```

There is no `execute_auto` path for containment. The autonomy ladder applies to
this service's read and drafting capability only; the write is unconditionally
gated, which is the vertical's stated answer to the open security-scope question.

## 3. Data Model

```mermaid
erDiagram
    SECURITY_INCIDENTS ||--o{ CONTAINMENT_ACTIONS : "contains"
    SECURITY_INCIDENTS ||--o{ REVOCATIONS : "revokes"
    SECURITY_INCIDENTS ||--o{ SECURITY_TASKS : "worked through"
    SIEM_SIGNALS ||--o{ SECURITY_INCIDENTS : "correlates into"

    SECURITY_INCIDENTS {
        uuid id PK
        text title
        text state "open|resolved|duplicated"
        text verdict "indeterminate|true_positive|false_positive|other|duplicated"
        text severity "low|medium|high|critical"
        text category
        jsonb affected_cis
        jsonb affected_subjects
        text evidence_ref
        text analyst_sub
        uuid env_id
    }
    SECURITY_TASKS {
        uuid id PK
        uuid incident_id FK
        text title
        text state "waiting|in_progress|completed|cancel"
        text assignee_sub
        int order_no
        timestamptz due_at
        uuid env_id
    }
    CONTAINMENT_ACTIONS {
        uuid id PK
        uuid incident_id FK
        text kind "token_revoke|account_disable|endpoint_isolate|credential_rotate"
        jsonb target
        text state "proposed|approved|applied|failed"
        text approved_by
        text result_detail
        uuid env_id
    }
    REVOCATIONS {
        uuid id PK
        uuid incident_id FK
        text subject_kind "user|client|token"
        text subject_ref
        text auth_ref
        timestamptz at
        uuid env_id
    }
    SIEM_SIGNALS {
        uuid id PK
        text source
        text rule_ref
        text severity
        jsonb payload
        uuid correlation_key
        uuid env_id
    }
```

| Table | RLS | Notes |
|---|---|---|
| `security_incidents` | env-scoped | `state` and `verdict` are separate dimensions: the state says where the case is, the verdict says what it turned out to be |
| `security_tasks` | env-scoped | The assignable work items of a case; an incident is progressed by completing tasks, not by a single edit |
| `containment_actions` | env-scoped | `approved` requires `approved_by`; `applied` requires a result |
| `revocations` | env-scoped | Stores the Auth reference, never a token value |
| `siem_signals` | env-scoped | Correlation key groups signals into one incident candidate |

### State and verdict are different questions

A case has three orthogonal dimensions: where it is (`open`, `resolved`,
`duplicated`), what it turned out to be (`indeterminate`, `true_positive`,
`false_positive`, `other`, `duplicated`), and the state of each work item
(`waiting`, `in_progress`, `completed`, `cancel`). They are separate because the
questions are genuinely different, and conflating them loses information:

| Question | Field | Meaning |
|---|---|---|
| Where is the case? | `state` | Still being worked, concluded, or merged into another case |
| What was it? | `verdict` | Was the detection real, a false alarm, inconclusive, or something else entirely |

A case closed as `false_positive` is not a failure; it is a valid outcome that
must be countable, because the false-positive rate is what tunes the detection
rules. A single `false_positive` state cannot express "closed and it was a false
alarm" versus "still open, so far looking like a false alarm".

The **verdict is only settable on conclusion**, and `duplicated` requires a link
to the case it duplicates.

## 4. API Surface

| Method | Path | Audience | Authorization | Emits |
|---|---|---|---|---|
| POST | `/v1/signals` | SIEM/EDR (M2M) | `serv8:secops:signal:write` | - |
| GET | `/v1/security-incidents` / `/{id}` | analyst, agent | `serv8:secops:incident:read` | - |
| POST | `/v1/security-incidents` | agent (M2M), analyst | `serv8:secops:incident:create` | - |
| POST | `/v1/security-incidents/{id}/confirm` | analyst via Flow | `serv8:secops:incident:confirm` | `incident:confirmed` |
| POST | `/v1/security-incidents/{id}/containment` | agent (M2M), analyst | `serv8:secops:containment:propose` (always gated) | `containment:applied` |
| POST | `/v1/internal/approvals/{id}/apply` | Flow only | `serv8:secops:internal:execute` | - |
| GET | `/v1/revocations` | analyst | `serv8:secops:revocation:read` | - |
| GET | `/v1/admin/ui/{page}` | Dash | `serv8:secops:admin:ui:read` | - |

## 5. Cross-Cutting Concerns

- **Signal authenticity.** SIEM signals arrive over M2M with a verified client
  identity; a signal whose `source` claim does not match the token's client id is
  rejected. Payload content never sets the source.
- **Unconditional gating.** Every write that affects an identity, a token, or an
  endpoint is gated. The gate is evaluated before target validation and again
  after, so a target change between proposal and approval is caught.
- **No credentials stored.** `revocations.auth_ref` is a reference. No token
  value, no password, no key material is stored anywhere in this schema.
- **Evidence by reference.** `evidence_ref` points into Sentin8:Storage; the
  record holds the pointer, not the export.
- **Audit.** Every state change and every containment action is audited with the
  approving analyst. This is the vertical's most audited path.

## 6. Failure Modes & Recovery

```mermaid
flowchart TD
    A["containment approved"] --> B{"target still valid?"}
    B -->|no| C["400 target_changed<br/>approval stale, no action"]
    B -->|yes| D{"Auth reachable?"}
    D -->|no| E["action state=failed<br/>audit + page analyst"]
    D -->|yes| F["action applied"]
    F --> G["record + audit + event"]
    E --> H["retry is explicit:<br/>analyst re-approves"]
    I["SIEM signal flood"] --> J["bounded ingest queue<br/>drop-oldest with counter"]
    K["confirmation task"] -->|"analyst unavailable"| L["incident stays suspected<br/>escalation timer to security lead"]
```

- **Auth unreachable during containment.** The action is recorded as failed and
  the analyst is paged; the system never reports a containment that did not
  happen.
- **Signal flood.** Ingest is bounded and reports drops; correlation degrades,
  availability does not.
- **Approval staleness.** If the target's state changed between proposal and
  approval, the action is refused rather than applied to a moved target.

## 7. Concurrency & Performance Model

- Capped pool of 3.
- Containment actions are serialised per incident (a partial unique index on
  `(incident_id) WHERE state IN ('proposed','approved')` prevents two concurrent
  proposals for the same incident).
- Signal correlation uses a bounded window keyed on `correlation_key`.
- Revocation calls to Auth are made outside the local transaction, with the
  local record committed first so a crash between the call and the record cannot
  lose the action (record-then-call, reconcile-on-read).

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

1. Containment is always approval-gated; there is no autonomous containment.
2. `state` and `verdict` are independent fields. A case is never resolved
   without a verdict, and a verdict is never set before the case is resolved.
3. A verdict of `duplicated` requires a link to the case it duplicates.
4. A resolved case cannot return to `open`; a reopening creates a new case linked
   to the old one, so the false-positive rate stays countable per detection.
5. No token value, password, or key material is stored in any `secops` table.
6. Every applied containment action has an approver and a result detail.
7. A signal's source is the authenticated client, never the payload.
8. A target change between proposal and approval refuses the action.
9. Revocations store an Auth reference, not a token.
10. A task belongs to exactly one case, and completing every task does not by
    itself resolve the case: resolution is a separate, attributed decision.

No `unsafe`.

## 9. Testing Strategy

| Layer | Covers |
|---|---|
| Unit | Confirmation guard, containment state machine, correlation keying, target-change detection |
| Integration | Unconditional gate (no autonomy level permits auto-apply), Auth call failure handling, signal authenticity, RLS |
| Drift | Table parity; states match the design; containment kinds match the approved set |
| E2E | Signal to suspected incident, analyst confirmation, containment approval and application with audit trail |

## 10. Open Questions

- Whether specific containment classes (network isolation of a non-production
  endpoint) may ever be `execute_auto`. The current design says no for every
  class.
- Endpoint isolation execution target: today it is expressed as a CMDB CI flag
  and the actual isolation is performed by the endpoint tool through a declared
  action. The integration contract is not yet fixed.
- Retention of SIEM signal payloads versus privacy constraints.
