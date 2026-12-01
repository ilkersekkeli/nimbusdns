// =============================================================================
// NimbusDNS Web Panel - Static File Serving
// =============================================================================
// Exposes the Assets struct and helper functions for the API server
// to embed the web panel on the same port.

use axum::{
    response::Response,
    http::StatusCode,
};
use rust_embed::Embed;

/// Embedded static files for the web panel
#[derive(Embed)]
#[folder = "static/"]
pub struct Assets;

/// Serve a file from the embedded assets
pub fn serve_file(filename: &str) -> Response {
    let filename = if filename.is_empty() || filename == "/" {
        "index.html"
    } else {
        filename.trim_start_matches('/')
    };

    match Assets::get(filename) {
        Some(content) => {
            let mime = mime_type(filename);
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", mime)
                // Assets are embedded in the binary and change with every
                // release; revalidate so an upgrade never pairs a new
                // index.html with a stale cached app.js.
                .header("Cache-Control", "no-cache")
                .header("X-Content-Type-Options", "nosniff")
                .header("X-Frame-Options", "DENY")
                .header("Referrer-Policy", "no-referrer")
                .body(axum::body::Body::from(content.data))
                .unwrap()
        }
        None => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(axum::body::Body::from("Not found"))
            .unwrap(),
    }
}

fn mime_type(filename: &str) -> &'static str {
    if filename.ends_with(".html") { "text/html; charset=utf-8" }
    else if filename.ends_with(".css") { "text/css; charset=utf-8" }
    else if filename.ends_with(".js") { "application/javascript; charset=utf-8" }
    else if filename.ends_with(".png") { "image/png" }
    else if filename.ends_with(".svg") { "image/svg+xml" }
    else if filename.ends_with(".ico") { "image/x-icon" }
    else { "application/octet-stream" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mime_types() {
        assert_eq!(mime_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(mime_type("style.css"), "text/css; charset=utf-8");
        assert_eq!(mime_type("app.js"), "application/javascript; charset=utf-8");
        assert_eq!(mime_type("logo.png"), "image/png");
        assert_eq!(mime_type("favicon.svg"), "image/svg+xml");
        assert_eq!(mime_type("favicon.ico"), "image/x-icon");
        assert_eq!(mime_type("data.bin"), "application/octet-stream");
    }

    #[test]
    fn test_serve_file_index_and_missing() {
        assert_eq!(serve_file("").status(), StatusCode::OK);
        assert_eq!(serve_file("/").status(), StatusCode::OK);
        assert_eq!(serve_file("index.html").status(), StatusCode::OK);
        assert_eq!(serve_file("definitely-missing.txt").status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_panel_assets_are_embedded() {
        for f in ["app.js", "app.css", "favicon.svg"] {
            let r = serve_file(f);
            assert_eq!(r.status(), StatusCode::OK, "{f} must be embedded");
            assert_eq!(r.headers()["Cache-Control"], "no-cache");
        }
    }
}
