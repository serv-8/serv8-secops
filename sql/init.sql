-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Serv8:SecOps
-- SPDX-License-Identifier: Apache-2.0

-- Serv8:SecOps - security cases, work items and containment. Five domain
-- tables, all env-scoped and FORCE-RLS (design `serv8-secops/DESIGN.md`
-- section 3).

CREATE SCHEMA IF NOT EXISTS secops;

CREATE TABLE IF NOT EXISTS secops.siem_signals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    source          TEXT NOT NULL,
    rule_ref        TEXT,
    severity        TEXT,
    payload         JSONB NOT NULL,
    correlation_key UUID,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_secops_signals_correlation
    ON secops.siem_signals (env_id, correlation_key) WHERE correlation_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS secops.security_incidents (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    title           TEXT NOT NULL,
    -- WHERE the case is. Independent of what it turned out to be.
    state           TEXT NOT NULL DEFAULT 'open'
        CHECK (state IN ('open', 'resolved', 'duplicated')),
    -- WHAT it turned out to be. Only settable on conclusion.
    verdict         TEXT CHECK (verdict IN ('indeterminate', 'true_positive',
                                            'false_positive', 'other', 'duplicated')),
    severity        TEXT NOT NULL DEFAULT 'medium'
        CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    category        TEXT,
    affected_cis    JSONB NOT NULL DEFAULT '[]',
    affected_subjects JSONB NOT NULL DEFAULT '[]',
    evidence_ref    TEXT,
    analyst_sub     TEXT,
    duplicates_case_id UUID REFERENCES secops.security_incidents (id) ON DELETE RESTRICT,
    correlation_key UUID,
    confirmed_at    TIMESTAMPTZ,
    resolved_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A case is never resolved without a verdict, and a verdict is never set
    -- before the case is resolved.
    CONSTRAINT security_incidents_state_verdict_pairing CHECK (
        (state = 'open' AND verdict IS NULL)
        OR (state IN ('resolved', 'duplicated') AND verdict IS NOT NULL)
    ),
    -- A duplicated verdict requires the link to the case it duplicates.
    CONSTRAINT security_incidents_duplicate_link CHECK (
        (state = 'duplicated' AND duplicates_case_id IS NOT NULL)
        OR (state <> 'duplicated')
    )
);

CREATE INDEX IF NOT EXISTS idx_secops_cases_open
    ON secops.security_incidents (env_id, severity) WHERE state = 'open';

CREATE TABLE IF NOT EXISTS secops.security_tasks (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    incident_id     UUID NOT NULL REFERENCES secops.security_incidents (id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    state           TEXT NOT NULL DEFAULT 'waiting'
        CHECK (state IN ('waiting', 'in_progress', 'completed', 'cancel')),
    assignee_sub    TEXT,
    order_no        INTEGER NOT NULL DEFAULT 0,
    due_at          TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_secops_tasks_case
    ON secops.security_tasks (env_id, incident_id, order_no);

CREATE TABLE IF NOT EXISTS secops.containment_actions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    incident_id     UUID NOT NULL REFERENCES secops.security_incidents (id) ON DELETE CASCADE,
    kind            TEXT NOT NULL
        CHECK (kind IN ('token_revoke', 'account_disable', 'endpoint_isolate', 'credential_rotate')),
    target          JSONB NOT NULL DEFAULT '{}',
    state           TEXT NOT NULL DEFAULT 'proposed'
        CHECK (state IN ('proposed', 'approved', 'applied', 'failed')),
    approved_by     TEXT,
    result_detail   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    applied_at      TIMESTAMPTZ,
    -- An applied action names its approver and records its outcome.
    CONSTRAINT containment_actions_applied CHECK (
        state <> 'applied'
        OR (approved_by IS NOT NULL AND result_detail IS NOT NULL)
    )
);

-- Serialise in-flight containment per case: two concurrent proposals for the
-- same incident would let one approval silently authorise the other's target.
CREATE UNIQUE INDEX IF NOT EXISTS containment_actions_one_inflight
    ON secops.containment_actions (env_id, incident_id)
    WHERE state IN ('proposed', 'approved');

CREATE TABLE IF NOT EXISTS secops.revocations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    incident_id     UUID NOT NULL REFERENCES secops.security_incidents (id) ON DELETE CASCADE,
    subject_kind    TEXT NOT NULL CHECK (subject_kind IN ('user', 'client', 'token')),
    subject_ref     TEXT NOT NULL,
    -- The identity plane's own reference. Never a token value.
    auth_ref        TEXT NOT NULL,
    at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

DO $$
DECLARE t TEXT;
BEGIN
    FOR t IN
        SELECT c.relname FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'secops' AND c.relkind = 'r'
          AND c.relname NOT IN ('outbox', 'audit_journal')
    LOOP
        EXECUTE format('ALTER TABLE secops.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE secops.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I_dml ON secops.%I', t, t);
        EXECUTE format(
            'CREATE POLICY %I_dml ON secops.%I '
            'USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id()) '
            'WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id())',
            t, t);
    END LOOP;
END $$;

CREATE TABLE IF NOT EXISTS secops.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_secops_outbox_unrelayed
    ON secops.outbox (created_at) WHERE relayed = false;
ALTER TABLE secops.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE secops.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON secops.outbox;
CREATE POLICY outbox_select ON secops.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON secops.outbox;
CREATE POLICY outbox_insert ON secops.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON secops.outbox;
CREATE POLICY outbox_update ON secops.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION secops.secops_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('secops_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS outbox_notify_trigger ON secops.outbox;
CREATE TRIGGER outbox_notify_trigger
    AFTER INSERT ON secops.outbox
    FOR EACH ROW EXECUTE FUNCTION secops.secops_notify_outbox();

CREATE TABLE IF NOT EXISTS secops.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_secops_audit_journal_unpushed
    ON secops.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE secops.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE secops.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON secops.audit_journal;
CREATE POLICY audit_journal_dml ON secops.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

GRANT USAGE ON SCHEMA secops TO serv8_secops_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    secops.security_incidents, secops.security_tasks, secops.containment_actions,
    secops.revocations, secops.siem_signals, secops.outbox
    TO serv8_secops_service;

-- The audit journal is append-only to the service and updatable only for
-- the relay watermark. No DELETE: an audit trail that can be deleted is
-- not an audit trail, and the pusher is what marks a row delivered.
GRANT SELECT, INSERT, UPDATE (pushed, pushed_at) ON secops.audit_journal
    TO serv8_secops_service;
