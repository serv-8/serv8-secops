// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:SecOps
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Serv8:SecOps.
//!
//! Output via `--print-registration`. `sentin8-cli vertical enroll` provisions
//! the platform and vertical rows from it.
//!
//! See `registry.md` and `DESIGN.md` section 4.

use sentin8::registration::{
    AdminScope, M2mGrant, PgRole, PolicySetDecl, Registration, SqlMigration,
};

/// The pages Sentin8:Dash renders for this service.
///
/// Declared rather than discovered: Dash builds its sidebar from this list,
/// so a page that is not here is unreachable no matter what the renderer knows
/// about. The icons are Material Icons code points.
const ADMIN_PAGES: &[sentin8::registration::AdminUiPage] = &[sentin8::registration::AdminUiPage {
    route: "incidents",
    label: "Security incidents",
    ui_endpoint: "/v1/admin/ui/incidents",
    data_endpoint: "/v1/admin/incidents",
    icon: "0xe32a",
}];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");
const SQL_2_CONTAINMENT_PROPOSER: &str =
    include_str!("../sql/0002_containment_proposer.sql");

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "serv8:secops:read,serv8:secops:write",
    role: "serv8_secops_service",
    bypass_rls: false,
    database: "serv8",
    cross_schema_grants: &[],
}];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Tuple("serv8:secops:admin", "serv8:secops:signal:write"),
    AdminScope::Tuple("serv8:secops:admin", "serv8:secops:incident:read"),
    AdminScope::Tuple("serv8:secops:admin", "serv8:secops:incident:create"),
    AdminScope::Tuple("serv8:secops:admin", "serv8:secops:incident:confirm"),
    AdminScope::Tuple("serv8:secops:admin", "serv8:secops:containment:propose"),
    AdminScope::Tuple("serv8:secops:admin", "serv8:secops:revocation:read"),
    AdminScope::Tuple("serv8:secops:admin", "serv8:secops:task:write"),
    AdminScope::Tuple("serv8:secops:service", "serv8:secops:internal:execute"),
];

const M2M_GRANTS: &[M2mGrant] = &[
    M2mGrant {
        workload: "serv8:secops",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    M2mGrant {
        workload: "secops",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    M2mGrant {
        workload: "serv8:secops-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "secops-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "secops-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    // The database-free HostContextResolver's resolve workload: on a
    // cache miss it calls Sys `GET /v1/resolve/hostname` with this
    // certificate identity (sentin8-tls context.rs `resolve_transport`).
    // Without it the resolve 401s and every tenant hostname answers 421
    // (Misdirected Request) - the app shows "Could not load".
    M2mGrant {
        workload: "serv8-secops-tls",
        scopes: &["sentin8:sys:instances:read"],
    },

];

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "serv8-secops-authorization",
    description: "Read in the environment; write behind the administrative scope.",
    policies: r#"
permit(
    principal,
    action == Action::"serv8:secops:signal:write",
    resource
) when {
    principal.scopes.contains("serv8:secops:signal:write")
    || principal.scopes.contains("serv8:secops:admin")
};

permit(
    principal,
    action == Action::"serv8:secops:incident:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:secops:incident:read")
        || principal.scopes.contains("serv8:secops:admin"))
};

permit(
    principal,
    action == Action::"serv8:secops:incident:create",
    resource
) when {
    principal.scopes.contains("serv8:secops:incident:create")
    || principal.scopes.contains("serv8:secops:admin")
};

permit(
    principal,
    action == Action::"serv8:secops:incident:confirm",
    resource
) when {
    principal.scopes.contains("serv8:secops:incident:confirm")
    || principal.scopes.contains("serv8:secops:admin")
};

permit(
    principal,
    action == Action::"serv8:secops:containment:propose",
    resource
) when {
    principal.scopes.contains("serv8:secops:containment:propose")
    || principal.scopes.contains("serv8:secops:admin")
};

permit(
    principal,
    action == Action::"serv8:secops:revocation:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:secops:revocation:read")
        || principal.scopes.contains("serv8:secops:admin"))
};

permit(
    principal,
    action == Action::"serv8:secops:task:write",
    resource
) when {
    principal.scopes.contains("serv8:secops:task:write")
    || principal.scopes.contains("serv8:secops:admin")
};

permit(
    principal,
    action == Action::"serv8:secops:internal:execute",
    resource
) when {
    principal.scopes.contains("serv8:secops:internal:execute")
};
"#,
    schema: Some(
        r#"entity User { scopes: Set<String>, env_id: String };
entity Resource;
action "serv8:secops:containment:propose" appliesTo { principal: [User], resource: [Resource] };
action "serv8:secops:incident:confirm" appliesTo { principal: [User], resource: [Resource] };
action "serv8:secops:incident:create" appliesTo { principal: [User], resource: [Resource] };
action "serv8:secops:incident:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:secops:internal:execute" appliesTo { principal: [User], resource: [Resource] };
action "serv8:secops:revocation:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:secops:signal:write" appliesTo { principal: [User], resource: [Resource] };
action "serv8:secops:task:write" appliesTo { principal: [User], resource: [Resource] };"#,
    ),
    mode: "enforced",
    default_enabled: true,
}];

/// Print the registration JSON for the CLI.
///
/// # Errors
///
/// Propagates a serialization failure rather than emitting a partial document.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    let reg = Registration {
        service_type: "serv8:secops",
        subdomain: "secops",
        health_path: "/v1/health",
        exposure: "internal",
        admin_scopes: ADMIN_SCOPES,
        error_codes: &[],
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(sentin8::registration::AdminUi {
            label: "Serv8 SecOps",
            icon: "0xe32a",
            service_flag: "serv8_secops",
            pages: ADMIN_PAGES,
        }),
        sql_migrations: vec![
            SqlMigration {
                version: 1,
                name: "init",
                sql: SQL_1_INIT,
            },
            SqlMigration {
                version: 2,
                name: "containment_proposer",
                sql: SQL_2_CONTAINMENT_PROPOSER,
            },
        ],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: &[],
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: crate::openapi::dump,
    };
    sentin8::registration::print_registration(section, &reg, crate::openapi::dump)
}
