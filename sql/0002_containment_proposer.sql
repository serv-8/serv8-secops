-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Serv8:SecOps
-- SPDX-License-Identifier: Apache-2.0

-- 0002_containment_proposer - record who proposed a containment action, and
-- refuse an approval by that same person.
--
-- Separation of duties is the whole point of the propose/approve split: a
-- containment action revokes a token, disables an account, isolates an endpoint
-- or rotates a credential, and the analyst who decided it was necessary is not
-- the analyst who confirms it was right. Nothing in the schema recorded the
-- proposer, so `POST /v1/containment/{id}/approve` had no one to compare the
-- approver against and every self-approval succeeded - the split was a shape,
-- not a control.
--
-- The check lives here rather than in the handler because a handler can be
-- bypassed by a second code path and a table constraint cannot.

ALTER TABLE secops.containment_actions
    ADD COLUMN IF NOT EXISTS proposed_by TEXT;

-- Refuse a self-approval at the storage layer.
--
-- The predicate fires only on the transition into `approved`, so replaying an
-- already-approved row (an idempotent approve) is not a violation: `approved_by`
-- already equals the value being written and the state no longer changes.
--
-- NULL handling: an action proposed before this column existed carries NULL and
-- stays approvable by anyone (there is no proposer to separate from), which is
-- the honest reading of a historical row rather than a silent refusal.
ALTER TABLE secops.containment_actions
    DROP CONSTRAINT IF EXISTS containment_actions_separation_of_duties;
ALTER TABLE secops.containment_actions
    ADD CONSTRAINT containment_actions_separation_of_duties CHECK (
        state <> 'approved'
        OR proposed_by IS NULL
        OR approved_by IS NULL
        OR proposed_by <> approved_by
    );

-- An approved action always names its approver: the constraint above is only
-- meaningful when `approved_by` is written on the transition.
ALTER TABLE secops.containment_actions
    DROP CONSTRAINT IF EXISTS containment_actions_approved_by_present;
ALTER TABLE secops.containment_actions
    ADD CONSTRAINT containment_actions_approved_by_present CHECK (
        state IN ('proposed', 'failed')
        OR approved_by IS NOT NULL
    );

-- The proposer is a lookup key for "what has this analyst proposed", which the
-- case view reads back.
CREATE INDEX IF NOT EXISTS idx_secops_containment_proposer
    ON secops.containment_actions (env_id, proposed_by)
    WHERE proposed_by IS NOT NULL;
