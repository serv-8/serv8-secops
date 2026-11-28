// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:SecOps
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI document for Serv8:SecOps.

use utoipa::OpenApi;

/// The assembled OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Serv8:SecOps",
        description = "Security cases that separate where the case is from what it turned out to be, work items, and containment actions that never execute without a recorded approval.",
        license(name = "Apache-2.0")
    ),
    paths(
        crate::handlers::health,
        crate::status::operational_status,
        crate::admin::render_page,
        crate::handlers::ingest_signal,
        crate::handlers::list_cases,
        crate::handlers::open_case,
        crate::handlers::confirm_case,
        crate::handlers::resolve_case,
        crate::handlers::propose_containment,
        crate::handlers::approve_containment,
        crate::handlers::apply_containment,
        crate::handlers::list_revocations,
    ),
    components(schemas(
        crate::status::OperationalStatus,
        crate::handlers::SignalBody,
        crate::handlers::CaseView,
        crate::handlers::OpenCaseBody,
        crate::handlers::ResolveCaseBody,
        crate::handlers::ContainmentBody,
        crate::handlers::ContainmentOutcomeBody,
    )),
    tags(
        (name = "health", description = "Liveness"),
        (name = "status", description = "Operational lags"),
        (name = "signals", description = "Signal ingest"),
        (name = "cases", description = "Security cases"),
        (name = "containment", description = "Containment and revocation"),
        (name = "internal", description = "Execution callbacks"),
    )
)]
pub struct SecOpsOpenApi;

/// Serialize the OpenAPI document for the registration dump.
///
/// Returns `Value::Null` rather than panicking: this runs inside the CLI's
/// `--print-registration` path, where a panic would surface as an opaque
/// process crash instead of a diagnosable error.
pub fn dump() -> serde_json::Value {
    use utoipa::OpenApi as _;
    serde_json::to_value(SecOpsOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
}
