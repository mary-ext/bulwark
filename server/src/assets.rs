//! embedded web assets and SPA fallback.

use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;

/// path and contents of each file in the web bundle.
static ASSETS: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/assets.rs"));

const INDEX: &str = "index.html";

/// directory of files whose names change with their contents.
const HASHED: &str = "assets/";

fn find(path: &str) -> Option<&'static [u8]> {
	let (_, contents) = ASSETS.iter().find(|(name, _)| *name == path)?;
	Some(contents)
}

fn content_type(path: &str) -> &'static str {
	match path.rsplit_once('.').map(|(_, extension)| extension) {
		Some("css") => "text/css; charset=utf-8",
		Some("html") => "text/html; charset=utf-8",
		Some("ico") => "image/x-icon",
		Some("js") => "text/javascript; charset=utf-8",
		Some("json") => "application/json",
		Some("png") => "image/png",
		Some("svg") => "image/svg+xml",
		Some("txt") => "text/plain; charset=utf-8",
		Some("webmanifest") => "application/manifest+json",
		Some("woff") => "font/woff",
		Some("woff2") => "font/woff2",
		_ => "application/octet-stream",
	}
}

fn respond(path: &str, contents: &'static [u8]) -> Response {
	let caching = if path.starts_with(HASHED) {
		"public, max-age=31536000, immutable"
	} else {
		"no-cache"
	};
	let headers = [
		(header::CONTENT_TYPE, content_type(path)),
		(header::CACHE_CONTROL, caching),
	];
	(headers, contents).into_response()
}

async fn serve(uri: Uri) -> Response {
	let path = uri.path().trim_start_matches('/');
	if let Some(contents) = find(path) {
		return respond(path, contents);
	}
	if path.starts_with("api/") || path.starts_with(HASHED) {
		return (StatusCode::NOT_FOUND, "not found").into_response();
	}
	// other paths belong to the client-side router.
	match find(INDEX) {
		Some(contents) => respond(INDEX, contents),
		None => (
			StatusCode::NOT_FOUND,
			"Web UI not built. Run `pnpm install && pnpm build` in web/.",
		)
			.into_response(),
	}
}

/// router serving the embedded UI.
pub fn router() -> Router {
	Router::new().fallback(serve)
}
