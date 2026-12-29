//! Bulwark REST API schema.

use axum::http::StatusCode;
use utoipa::openapi::RefOr;
use utoipa::{Modify, OpenApi};

use crate::{api, dto};

/// OpenAPI document covering every endpoint and schema.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Bulwark API",
        description = "REST API for the Bulwark DNS filtering resolver.",
        version = env!("CARGO_PKG_VERSION"),
        license(name = "MIT")
    ),
    modifiers(&DefaultResponseDescriptions),
    paths(
        api::status,
        api::setup,
        api::login,
        api::logout,
        api::get_config,
        api::put_upstreams,
        api::put_cache,
        api::put_filtering,
        api::put_server,
        api::put_querylog,
        api::put_stats_cfg,
        api::put_privacy,
        api::get_filters,
        api::put_custom_rules,
        api::add_custom_rule,
        api::check_domain,
        api::add_list,
        api::update_list,
        api::delete_list,
        api::refresh_list,
        api::get_clients,
        api::post_client,
        api::put_client,
        api::delete_client,
        api::get_stats,
        api::reset_stats,
        api::get_querylog,
        api::clear_querylog,
        api::get_upstreams,
        api::test_upstream,
    ),
    components(schemas(
        api::ErrorResponse,
        api::OkResponse,
        api::StatusResponse,
        api::Credentials,
        api::FilteringSettings,
        api::ServerUpdateResponse,
        api::FiltersResponse,
        api::CustomRules,
        api::AddRule,
        api::AddRuleResponse,
        api::NewList,
        api::AddListResponse,
        api::ListUpdate,
        api::CheckRequest,
        api::CheckResponse,
        api::TestUpstream,
        api::TestResult,
        api::ClientInput,
        dto::StatsResponse,
        dto::TopEntryDto,
        dto::SeriesPointDto,
        dto::LatencyPercentilesDto,
        dto::QueryLogResponse,
        dto::LogEntryView,
        dto::UpstreamStatDto,
        dto::TransportKindDto,
        bulwark_config::Config,
        bulwark_config::ServerConfig,
        bulwark_config::UpstreamsConfig,
        bulwark_config::CacheConfig,
        bulwark_config::BlockingMode,
        bulwark_config::FilterListConfig,
        bulwark_config::FilteringConfig,
        bulwark_config::ClientConfig,
        bulwark_config::QueryLogConfig,
        bulwark_config::StatsConfig,
        bulwark_config::PrivacyConfig,
        bulwark_config::AuthConfig,
    )),
    tags(
        (name = "auth", description = "Setup, login, and session management"),
        (name = "config", description = "Read and update configuration sections"),
        (name = "filters", description = "Filter lists, custom rules, and domain checks"),
        (name = "clients", description = "Client naming, tags, and per-client filtering"),
        (name = "stats", description = "Aggregate statistics"),
        (name = "querylog", description = "Query log browsing"),
        (name = "upstreams", description = "Upstream resolver status and testing"),
    )
)]
pub struct ApiDoc;

/// describes responses that have no description of their own by their status's reason phrase.
///
/// OpenAPI 3.1 requires the field, but utoipa leaves it out when empty.
struct DefaultResponseDescriptions;

impl Modify for DefaultResponseDescriptions {
	fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
		let operations = openapi.paths.paths.values_mut().flat_map(|item| {
			[
				&mut item.get,
				&mut item.put,
				&mut item.post,
				&mut item.delete,
				&mut item.patch,
			]
		});
		for operation in operations.flatten() {
			for (status, response) in &mut operation.responses.responses {
				let RefOr::T(response) = response else {
					continue;
				};
				if !response.description.is_empty() {
					continue;
				}
				let reason = StatusCode::from_bytes(status.as_bytes())
					.ok()
					.and_then(|status| status.canonical_reason());
				response.description = reason.unwrap_or(status).to_owned();
			}
		}
	}
}
