import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap, createCodeParser } from "../src/index.js";

const tempDirs: string[] = [];
const sharedParser = createCodeParser();

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("Phase C7: Rust (Axum reverse-order layers + FromRequestParts, Actix .wrap(), Rocket FromRequest + macro guards)", () => {
  it("resolves Axum reverse-order .layer()/.route_layer(), safe CorsLayer vs auth from_fn, FromRequestParts custom extractors, and Actix .wrap()", async () => {
    const ws = makeTempDir("phase-c7-axum-actix-");
    writeFiles(ws, {
      "Cargo.toml": `[package]\nname = "rustweb"\nversion = "0.1.0"\n[dependencies]\naxum = "0.7"\n`,
      "src/middleware.rs": `
use axum::{extract::{FromRequestParts, Request}, http::StatusCode, middleware::Next, response::Response};

pub struct AuthUser { pub user_id: i64 }
pub struct ClientMeta { pub user_agent: String }

impl<S> FromRequestParts<S> for AuthUser where S: Send + Sync {
    type Rejection = StatusCode;
    async fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if parts.headers.get("Authorization").is_some() {
            Ok(AuthUser { user_id: 1 })
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }
}

impl<S> FromRequestParts<S> for ClientMeta where S: Send + Sync {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ua = parts.headers.get("User-Agent").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        Ok(ClientMeta { user_agent: ua })
    }
}

pub async fn require_session(req: Request, next: Next) -> Result<Response, StatusCode> {
    if req.headers().get("Authorization").is_none() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(req).await)
}
`,
      "src/handlers.rs": `
use axum::extract::State;
use crate::middleware::{AuthUser, ClientMeta};

pub async fn secret_billing() {}
pub async fn open_health() {}
pub async fn me_profile(_user: AuthUser) {}
pub async fn public_info(_meta: ClientMeta, State(_st): State<()>) {}
pub async fn nested_admin() {}
pub async fn nested_open() {}
`,
      "src/main.rs": `
use axum::{Router, routing::{get, post}, middleware};
use tower_http::cors::CorsLayer;
use crate::middleware::require_session;
use crate::handlers::{secret_billing, open_health, me_profile, public_info, nested_admin, nested_open};

pub fn build_app() -> Router {
    let admin_sub = Router::new().route("/metrics", get(nested_admin));
    let open_sub = Router::new().route("/docs", get(nested_open));
    Router::new()
        .route("/billing", post(secret_billing))
        .route_layer(middleware::from_fn(require_session))
        .nest("/admin", admin_sub.layer(middleware::from_fn(require_session)))
        .route("/health", get(open_health))
        .route("/me", get(me_profile))
        .route("/info", get(public_info))
        .nest("/public", open_sub)
        .layer(CorsLayer::permissive())
}
`,
      "tests/integration_test.rs": `
use axum::{Router, routing::get};
fn test_only() {}
pub fn test_router() -> Router {
    Router::new().route("/test-only", get(test_only))
}
`,
    });

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(run1.map.structural_hash).toBe(run2.map.structural_hash);

    const byKey = (method: string, routePath: string) =>
      run1.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // tests/integration_test.rs excluded
    expect(byKey("GET", "/test-only")).toBeUndefined();

    // Axum reverse-order: `/billing` added BEFORE `.route_layer(from_fn(require_session))` -> resolved
    const billing = byKey("POST", "/billing");
    expect(billing?.guard_status).toBe("resolved");
    expect(billing?.guards).toContain("require_session");

    // `/health` added AFTER `.route_layer(...)`, wrapped only by `CorsLayer::permissive()` -> verified_none!
    const health = byKey("GET", "/health");
    expect(health?.guard_status).toBe("verified_none");
    expect(health?.guards).toEqual([]);

    // Custom `FromRequestParts` extractors: `AuthUser` (401 on missing auth) vs `ClientMeta` (no auth check/reject)
    const me = byKey("GET", "/me");
    expect(me?.guard_status).toBe("resolved");
    expect(me?.guards).toContain("AuthUser");

    const info = byKey("GET", "/info");
    expect(info?.guard_status).toBe("verified_none");
    expect(info?.guards).toEqual([]);

    // Nested routers preserve per-nest layer scoping
    expect(byKey("GET", "/admin/metrics")?.guard_status).toBe("resolved");
    expect(byKey("GET", "/public/docs")?.guard_status).toBe("verified_none");
  });

  it("handles Rocket FromRequest auth vs non-auth extractors, delegation, macro-generated guards, Actix .wrap(), Option<Guard>, and cross-file DB tracing", async () => {
    const ws = makeTempDir("phase-c7-rocket-actix-");
    writeFiles(ws, {
      "Cargo.toml": `[package]\nname = "vaultapp"\nversion = "0.1.0"\n[dependencies]\nrocket = "0.5"\nactix-web = "4"\n`,
      "src/repo.rs": `
pub struct SecretRepo;
impl SecretRepo {
    pub async fn fetch_secrets(&self) {
        let _ = sqlx::query!("SELECT id, name FROM secrets_vault");
    }
    pub async fn delete_secret(&self) {
        let _ = sqlx::query!("DELETE FROM secrets_vault WHERE id = $1", 1);
    }
}
`,
      "src/auth.rs": `
use rocket::request::{FromRequest, Outcome, Request};
use rocket::http::Status;
use rocket::outcome::try_outcome;

pub struct ClientIp(pub String);
pub struct ClientHeaders(pub String);
pub struct AuthToken { pub user_id: String }
pub struct AdminGuard { pub user_id: String }

impl<'r> FromRequest<'r> for ClientIp {
    type Error = ();
    async fn from_request(_req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(ClientIp("127.0.0.1".into()))
    }
}

impl<'r> FromRequest<'r> for ClientHeaders {
    type Error = ();
    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let ua = req.headers().get_one("device-type").unwrap_or("").to_string();
        Outcome::Success(ClientHeaders(ua))
    }
}

impl<'r> FromRequest<'r> for AuthToken {
    type Error = &'static str;
    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match req.headers().get_one("Authorization") {
            Some(h) if h.starts_with("Bearer ") => Outcome::Success(AuthToken { user_id: "u1".into() }),
            _ => Outcome::Error((Status::Unauthorized, "unauthorized")),
        }
    }
}

impl<'r> FromRequest<'r> for AdminGuard {
    type Error = &'static str;
    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let tok = try_outcome!(AuthToken::from_request(req).await);
        Outcome::Success(AdminGuard { user_id: tok.user_id })
    }
}

macro_rules! role_guard {
    ($name:ident) => {
        pub struct $name;
        impl<'r> FromRequest<'r> for $name {
            type Error = &'static str;
            async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
                let _ = try_outcome!(AdminGuard::from_request(req).await);
                Outcome::Error((Status::Forbidden, "forbidden"))
            }
        }
    };
}

role_guard!(ManageKeysGuard);
`,
      "src/routes.rs": `
use rocket::{get, delete, routes, Route};
use actix_web::{web, post, middleware::Logger};
use crate::auth::{ClientIp, ClientHeaders, AuthToken, AdminGuard, ManageKeysGuard};
use crate::repo::SecretRepo;

#[get("/secrets")]
pub async fn list_secrets(_auth: AuthToken, _ip: ClientIp, repo: &SecretRepo) {
    repo.fetch_secrets().await;
}

#[delete("/keys")]
pub async fn purge_keys(_adm: ManageKeysGuard, repo: &SecretRepo) {
    repo.delete_secret().await;
}

#[get("/public-ping")]
pub async fn public_ping(_ip: ClientIp, _ch: ClientHeaders, _opt: Option<AuthToken>) {}

pub fn api_routes() -> Vec<Route> {
    routes![list_secrets, purge_keys, public_ping]
}

pub fn build_rocket(base: &str) {
    rocket::build().mount([base, "/api"].concat(), api_routes());
}

#[post("/webhook")]
pub async fn actix_webhook() {}

pub struct CustomOpaqueMiddleware;

pub fn configure_actix(cfg: &mut web::ServiceConfig) {
    cfg.service(web::scope("/actix-open").wrap(Logger::default()).service(actix_webhook));
    cfg.service(web::scope("/actix-opaque").wrap(CustomOpaqueMiddleware).route("/cb", web::post().to(actix_webhook)));
}
`,
    });

    const res = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const byKey = (method: string, routePath: string) =>
      res.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // Rocket `AuthToken` + cross-file `SecretRepo.fetch_secrets` -> `secrets_vault` DB read
    const secretsList = byKey("GET", "/api/secrets");
    expect(secretsList?.guard_status).toBe("resolved");
    expect(secretsList?.guards).toContain("AuthToken");
    expect(secretsList?.db_reads).toContain("secrets_vault");

    // Rocket macro-generated `ManageKeysGuard` (delegating to AdminGuard -> AuthToken) + DB write
    const purgeKeys = byKey("DELETE", "/api/keys");
    expect(purgeKeys?.guard_status).toBe("resolved");
    expect(purgeKeys?.guards).toContain("ManageKeysGuard");
    expect(purgeKeys?.db_writes).toContain("secrets_vault");

    // Rocket non-auth `ClientIp` + `ClientHeaders` + optional `Option<AuthToken>` -> verified_none!
    const pubPing = byKey("GET", "/api/public-ping");
    expect(pubPing?.guard_status).toBe("verified_none");
    expect(pubPing?.guards).toEqual([]);

    // Actix safe `Logger` -> verified_none vs unknown `CustomOpaqueMiddleware` -> unresolved_dynamic
    expect(byKey("POST", "/actix-open/webhook")?.guard_status).toBe("verified_none");
    const opaqueRoute = byKey("POST", "/actix-opaque/cb");
    expect(opaqueRoute?.guard_status).toBe("unresolved_dynamic");
    expect(opaqueRoute?.guard_unresolved_reason).toBe("dynamic_wrapper_or_middleware");
  });

  it("handles err_handler! FromRequest delegation, utoipa::path + split_for_parts() mutable Axum routers, #[from_request(via(Query))], and AuthCheck::new().check() transitive guards", async () => {
    const ws = makeTempDir("phase-c7-utoipa-mutable-");
    writeFiles(ws, {
      "Cargo.toml": `[package]\nname = "cratesapi"\nversion = "0.1.0"\n[dependencies]\naxum = "0.8"\nutoipa = "5"\nutoipa-axum = "0.2"\nrocket = "0.5"\n`,
      "src/rocket_err_macro.rs": `
use rocket::request::{FromRequest, Outcome, Request};
use rocket::outcome::try_outcome;
use rocket::{delete, routes, Route};

pub struct BaseHeaders;
pub struct OwnerOnlyHeaders;

impl<'r> FromRequest<'r> for BaseHeaders {
    type Error = &'static str;
    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Some(_tok) = req.headers().get_one("Authorization") else {
            err_handler!("missing auth")
        };
        Outcome::Success(BaseHeaders)
    }
}

impl<'r> FromRequest<'r> for OwnerOnlyHeaders {
    type Error = &'static str;
    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let _h = try_outcome!(BaseHeaders::from_request(req).await);
        Outcome::Success(OwnerOnlyHeaders)
    }
}

#[delete("/orgs/<id>")]
pub fn delete_org(_h: OwnerOnlyHeaders, id: String) {}

pub fn rocket_routes() -> Vec<Route> {
    routes![delete_org]
}
`,
      "src/auth.rs": `
use http::{StatusCode, request::Parts, header};

pub struct GuardGate;
impl GuardGate {
    pub fn require() -> Self { Self }
    pub async fn verify(&self, parts: &Parts) -> Result<(), StatusCode> {
        if parts.headers.get(header::AUTHORIZATION).is_none() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }
}
`,
      "src/controllers.rs": `
use axum::extract::{FromRequestParts, Query};
use crate::auth::GuardGate;

#[derive(FromRequestParts)]
#[from_request(via(Query))]
pub struct CatalogQuery { pub q: Option<String> }

#[utoipa::path(get, path = "/api/v1/catalog")]
pub async fn list_catalog(_params: CatalogQuery) {}

#[utoipa::path(delete, path = "/api/v1/catalog/{id}")]
pub async fn delete_catalog(parts: http::request::Parts) {
    let _ = GuardGate::require().verify(&parts).await;
}

pub async fn admin_stats() {}
`,
      "src/router.rs": `
use axum::{Router, Extension, routing::get};
use utoipa_axum::{router::OpenApiRouter, routes};
use crate::controllers::{list_catalog, delete_catalog, admin_stats};

pub fn build_axum_router() -> Router<()> {
    let (mut router, openapi) = OpenApiRouter::new()
        .routes(routes!(list_catalog, delete_catalog))
        .split_for_parts();
    router = router.route("/api/private/stats", get(admin_stats));
    router
        .route("/api/openapi.json", get(list_catalog).layer(Extension(openapi)))
        .with_state(())
}
`,
    });

    const res = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const byKey = (method: string, routePath: string) =>
      res.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // Rocket err_handler! macro + transitive OwnerOnlyHeaders -> BaseHeaders
    const delOrg = byKey("DELETE", "/orgs/{id}");
    expect(delOrg?.guard_status).toBe("resolved");
    expect(delOrg?.guards).toContain("OwnerOnlyHeaders");

    // Axum #[utoipa::path] unguarded query struct (`#[from_request(via(Query))]`) -> verified_none
    const listCat = byKey("GET", "/api/v1/catalog");
    expect(listCat?.framework).toBe("axum");
    expect(listCat?.guard_status).toBe("verified_none");

    // Axum #[utoipa::path] calling `GuardGate::require().verify(&parts)` -> transitive resolved!
    const delCat = byKey("DELETE", "/api/v1/catalog/{id}");
    expect(delCat?.framework).toBe("axum");
    expect(delCat?.guard_status).toBe("resolved");
    expect(delCat?.guards).toContain("GuardGate.verify");

    // Mutable `router = router.route(...)` preserved alongside `.routes(routes!(...))`
    expect(byKey("GET", "/api/private/stats")?.guard_status).toBe("verified_none");
  });
});
