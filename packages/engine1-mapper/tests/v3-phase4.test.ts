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

function writeFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("v3.1 Phase 4: PHP Adapter (Laravel, Composer, Eloquent & Blade)", () => {
  it("maps a Laravel fixture with Route::prefix('admin'), resource/apiResource only()/except() expansion, composer vendor/name is_direct deps, Eloquent/Schema tables, env vars, outbound HTTP, multipart/SSE, Blade templates, and deterministic structural_hash", async () => {
    const ws = makeTempDir("engine1-v3-p4-php-");

    writeFile(
      path.join(ws, "composer.json"),
      JSON.stringify({
        name: "acme/laravel-app",
        require: {
          php: "^8.3",
          "laravel/framework": "^11.0",
          "guzzlehttp/guzzle": "^7.9",
        },
      }),
    );

    writeFile(
      path.join(ws, "composer.lock"),
      JSON.stringify({
        packages: [
          { name: "laravel/framework", version: "v11.30.0" },
          { name: "guzzlehttp/guzzle", version: "7.9.2" },
          { name: "symfony/http-foundation", version: "v7.1.6" },
        ],
        "packages-dev": [],
      }),
    );

    writeFile(
      path.join(ws, "routes", "api.php"),
      [
        "<?php",
        "use Illuminate\\Support\\Facades\\Route;",
        "",
        "Route::prefix('admin')->middleware(['auth'])->group(function () {",
        "    Route::post('/reset-password/{userId}', [AdminController::class, 'resetPassword']);",
        "    Route::apiResource('orders', OrderController::class)->only(['index', 'store']);",
        "    Route::resource('posts', PostController::class)->except(['destroy', 'edit', 'create']);",
        "});",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "app", "Models", "AuditLog.php"),
      [
        "<?php",
        "class AuditLog extends Model {",
        "    protected $table = 'audit_logs';",
        "}",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "database", "migrations", "001_payments.php"),
      [
        "<?php",
        "Schema::create('payments', function ($table) {",
        "    $table->id();",
        "    $table->string('currency');",
        "});",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "app", "Http", "Controllers", "AdminController.php"),
      [
        "<?php",
        "use Illuminate\\Support\\Facades\\Http;",
        "class AdminController {",
        "    public function resetPassword($request, $dynKey) {",
        "        $appKey = env('APP_KEY');",
        "        $mail = getenv('MAIL_HOST');",
        "        $stripe = $_ENV['STRIPE_SECRET'];",
        "        $dyn = $_ENV[$dynKey];",
        "        $file = $request->file('avatar');",
        "        Http::post('https://hooks.example/reset');",
        "        $client = new \\GuzzleHttp\\Client();",
        "        $client->get('https://audit.example/check');",
        "        $ch = curl_init('https://legacy.example');",
        "        curl_exec($ch);",
        "        return response()->stream(function () {}, 200, ['Content-Type' => 'text/event-stream']);",
        "    }",
        "}",
      ].join("\n"),
    );

    // Blade template MUST be indexed in files[] (not skipped)
    writeFile(
      path.join(ws, "resources", "views", "dashboard.blade.php"),
      "<html><body>{{ $user->name }}</body></html>\n",
    );

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });

    expect(run1.map.schema_version).toBe("1.4.0");
    expect(run2.map.structural_hash).toBe(run1.map.structural_hash);

    // Packages
    expect(run1.map.packages).toEqual([
      { root_dir: ".", ecosystem: "composer", framework: "laravel" },
    ]);

    // Composer vendor/name deps with is_direct
    const depByName = new Map(
      run1.map.lockfile_dependencies.map((d) => [d.name, d]),
    );
    expect(depByName.get("laravel/framework")).toEqual({
      name: "laravel/framework",
      version: "v11.30.0",
      ecosystem: "composer",
      is_direct: true,
    });
    expect(depByName.get("guzzlehttp/guzzle")?.is_direct).toBe(true);
    expect(depByName.get("symfony/http-foundation")?.is_direct).toBe(false);

    // Prefixed routes + apiResource->only(['index', 'store']) + resource->except(['destroy', 'edit', 'create'])
    const routeKeys = run1.map.entry_points.map((ep) => `${ep.method} ${ep.path}`);
    expect(routeKeys).toContain("POST /admin/reset-password/{userId}");

    // apiResource('orders')->only(['index', 'store']): ONLY GET & POST /admin/orders
    expect(routeKeys).toContain("GET /admin/orders");
    expect(routeKeys).toContain("POST /admin/orders");
    expect(routeKeys).not.toContain("GET /admin/orders/{id}");
    expect(routeKeys).not.toContain("DELETE /admin/orders/{id}");
    expect(routeKeys).not.toContain("PUT /admin/orders/{id}");

    // resource('posts')->except(['destroy', 'edit', 'create']): index, store, show, update (PUT/PATCH), NO destroy/edit/create
    expect(routeKeys).toContain("GET /admin/posts");
    expect(routeKeys).toContain("POST /admin/posts");
    expect(routeKeys).toContain("GET /admin/posts/{id}");
    expect(routeKeys).toContain("PUT /admin/posts/{id}");
    expect(routeKeys).toContain("PATCH /admin/posts/{id}");
    expect(routeKeys).not.toContain("DELETE /admin/posts/{id}");
    expect(routeKeys).not.toContain("GET /admin/posts/create");
    expect(routeKeys).not.toContain("GET /admin/posts/{id}/edit");

    const resetEp = run1.map.entry_points.find(
      (ep) => ep.path === "/admin/reset-password/{userId}",
    );
    expect(resetEp?.guards).toContain("auth");

    // SQL tables (Eloquent $table + Schema::create)
    const tableNames = run1.map.sql_tables.map((t) => t.name);
    expect(tableNames).toEqual(expect.arrayContaining(["audit_logs", "payments"]));

    // Env vars + dynamic lookup
    const envNames = run1.map.env_vars.map((e) => e.name);
    expect(envNames).toEqual(
      expect.arrayContaining(["APP_KEY", "MAIL_HOST", "STRIPE_SECRET"]),
    );
    expect(run1.map.env_vars_dynamic).toHaveLength(1);

    // Outbound HTTP (Http::post, Guzzle, curl_exec)
    const httpPkgs = new Set(
      run1.map.external_sdk_calls
        .filter((c) => c.provider === "http_client")
        .map((c) => c.sdk_package),
    );
    expect(httpPkgs.has("Illuminate\\Support\\Facades\\Http")).toBe(true);
    expect(httpPkgs.has("guzzlehttp/guzzle")).toBe(true);
    expect(httpPkgs.has("curl")).toBe(true);

    // Multipart & SSE signals + Blade template indexed
    const ctrlFile = run1.map.files.find((f) =>
      f.path.endsWith("AdminController.php"),
    );
    expect(ctrlFile?.has_multipart).toBe(true);
    expect(ctrlFile?.has_realtime).toBe(true);
    expect(
      run1.map.files.some((f) => f.path === "resources/views/dashboard.blade.php"),
    ).toBe(true);
  });
});

describe("v3.1 Phase 4: Ruby Adapter (Rails, Bundler, ActiveRecord & ERB)", () => {
  it("maps a Rails fixture with namespace :admin, resources/resource only:/except: expansion, Gemfile/Gemfile.lock is_direct deps, ActiveRecord/schema.rb tables, env vars, outbound HTTP, ActiveStorage/ActionCable/SSE, ERB template, and deterministic structural_hash", async () => {
    const ws = makeTempDir("engine1-v3-p4-ruby-");

    writeFile(
      path.join(ws, "Gemfile"),
      [
        'source "https://rubygems.org"',
        'gem "rails", "~> 7.2.0"',
        'gem "faraday", "~> 2.10"',
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "Gemfile.lock"),
      [
        "GEM",
        "  remote: https://rubygems.org/",
        "  specs:",
        "    activesupport (7.2.1)",
        "    faraday (2.10.1)",
        "    rails (7.2.1)",
        "      activesupport (= 7.2.1)",
        "",
        "DEPENDENCIES",
        "  faraday (~> 2.10)",
        "  rails (~> 7.2.0)",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "config", "routes.rb"),
      [
        "Rails.application.routes.draw do",
        "  namespace :admin do",
        "    post '/reset-password/:user_id', to: 'passwords#reset'",
        "    resources :orders, only: [:index, :create]",
        "    resources :users, except: [:destroy, :new, :edit]",
        "    resource :profile, only: [:show, :update]",
        "  end",
        "  scope '/v1' do",
        "    get '/health', to: 'health#show'",
        "  end",
        "  mount ActionCable.server => '/cable'",
        "end",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "db", "schema.rb"),
      [
        "ActiveRecord::Schema[7.2].define do",
        '  create_table "invoices" do |t|',
        '    t.string "status", null: false',
        '    t.integer "amount_cents"',
        "  end",
        "end",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "app", "models", "account.rb"),
      [
        "class Account < ApplicationRecord",
        '  self.table_name = "user_accounts"',
        "  has_one_attached :avatar",
        "end",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "app", "controllers", "admin_controller.rb"),
      [
        "class AdminController < ApplicationController",
        "  include ActionController::Live",
        "  def reset(dyn_key)",
        '    master = ENV["RAILS_MASTER_KEY"]',
        '    redis = ENV.fetch("REDIS_URL")',
        "    dyn = ENV[dyn_key]",
        '    Net::HTTP.get(URI("https://a.example"))',
        '    Faraday.post("https://b.example")',
        '    HTTParty.get("https://c.example")',
        '    RestClient.post("https://d.example", {})',
        '    response.headers["Content-Type"] = "text/event-stream"',
        "    [master, redis, dyn]",
        "  end",
        "end",
      ].join("\n"),
    );

    // ERB template MUST be indexed in files[]
    writeFile(
      path.join(ws, "app", "views", "orders", "index.html.erb"),
      "<h1><%= @title %></h1>\n",
    );

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });

    expect(run1.map.schema_version).toBe("1.4.0");
    expect(run2.map.structural_hash).toBe(run1.map.structural_hash);

    // Packages
    expect(run1.map.packages).toEqual([
      { root_dir: ".", ecosystem: "bundler", framework: "rails" },
    ]);

    // Gemfile / Gemfile.lock is_direct
    const depByName = new Map(
      run1.map.lockfile_dependencies.map((d) => [d.name, d]),
    );
    expect(depByName.get("rails")).toEqual({
      name: "rails",
      version: "7.2.1",
      ecosystem: "bundler",
      is_direct: true,
    });
    expect(depByName.get("faraday")?.is_direct).toBe(true);
    expect(depByName.get("activesupport")?.is_direct).toBe(false);

    // Prefixed routes + resources/resource only:/except: expansion
    const routeKeys = run1.map.entry_points.map((ep) => `${ep.method} ${ep.path}`);
    expect(routeKeys).toContain("POST /admin/reset-password/{user_id}");
    expect(routeKeys).toContain("GET /v1/health");

    // resources :orders, only: [:index, :create]
    expect(routeKeys).toContain("GET /admin/orders");
    expect(routeKeys).toContain("POST /admin/orders");
    expect(routeKeys).not.toContain("GET /admin/orders/{id}");
    expect(routeKeys).not.toContain("DELETE /admin/orders/{id}");

    // resources :users, except: [:destroy, :new, :edit]
    expect(routeKeys).toContain("GET /admin/users");
    expect(routeKeys).toContain("POST /admin/users");
    expect(routeKeys).toContain("GET /admin/users/{id}");
    expect(routeKeys).toContain("PATCH /admin/users/{id}");
    expect(routeKeys).toContain("PUT /admin/users/{id}");
    expect(routeKeys).not.toContain("DELETE /admin/users/{id}");
    expect(routeKeys).not.toContain("GET /admin/users/new");
    expect(routeKeys).not.toContain("GET /admin/users/{id}/edit");

    // Singular resource :profile, only: [:show, :update]
    expect(routeKeys).toContain("GET /admin/profile");
    expect(routeKeys).toContain("PATCH /admin/profile");
    expect(routeKeys).toContain("PUT /admin/profile");
    expect(routeKeys).not.toContain("DELETE /admin/profile");
    expect(routeKeys).not.toContain("POST /admin/profile");

    // ActiveRecord + db/schema.rb tables
    const tableNames = run1.map.sql_tables.map((t) => t.name);
    expect(tableNames).toEqual(
      expect.arrayContaining(["invoices", "user_accounts"]),
    );

    // Env vars + dynamic lookup
    const envNames = run1.map.env_vars.map((e) => e.name);
    expect(envNames).toEqual(
      expect.arrayContaining(["RAILS_MASTER_KEY", "REDIS_URL"]),
    );
    expect(run1.map.env_vars_dynamic).toHaveLength(1);

    // Outbound HTTP
    const httpPkgs = new Set(
      run1.map.external_sdk_calls
        .filter((c) => c.provider === "http_client")
        .map((c) => c.sdk_package),
    );
    expect(httpPkgs.has("Net::HTTP")).toBe(true);
    expect(httpPkgs.has("Faraday")).toBe(true);
    expect(httpPkgs.has("HTTParty")).toBe(true);
    expect(httpPkgs.has("RestClient")).toBe(true);

    // ActiveStorage multipart, ActionCable/SSE realtime, ERB template indexed
    expect(
      run1.map.files.find((f) => f.path === "app/models/account.rb")?.has_multipart,
    ).toBe(true);
    expect(
      run1.map.files.find((f) => f.path === "config/routes.rb")?.has_realtime,
    ).toBe(true);
    expect(
      run1.map.files.find((f) => f.path === "app/controllers/admin_controller.rb")
        ?.has_realtime,
    ).toBe(true);
    expect(
      run1.map.files.some((f) => f.path === "app/views/orders/index.html.erb"),
    ).toBe(true);
  });
});

describe("v3.1 Phase 4: Rust Adapter (Axum & Actix-web) & Template Indexing", () => {
  it("maps an Axum + Actix fixture with .nest('/admin', ...), web::scope('/admin'), Cargo.toml/Cargo.lock is_direct deps, Diesel/SQLx/SeaORM, env vars, outbound HTTP, Multipart, Sse/WebSocketUpgrade, templates, and deterministic structural_hash", async () => {
    const ws = makeTempDir("engine1-v3-p4-rust-");

    // Axum service
    writeFile(
      path.join(ws, "axum-svc", "Cargo.toml"),
      [
        "[package]",
        'name = "axum-svc"',
        'version = "0.1.0"',
        "",
        "[dependencies]",
        'axum = "0.7.7"',
        'reqwest = "0.12.8"',
        'sqlx = "0.8.2"',
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "axum-svc", "Cargo.lock"),
      [
        "[[package]]",
        'name = "axum-svc"',
        'version = "0.1.0"',
        "",
        "[[package]]",
        'name = "axum"',
        'version = "0.7.7"',
        'source = "registry+https://github.com/rust-lang/crates.io-index"',
        "",
        "[[package]]",
        'name = "reqwest"',
        'version = "0.12.8"',
        'source = "registry+https://github.com/rust-lang/crates.io-index"',
        "",
        "[[package]]",
        'name = "tower-layer"',
        'version = "0.3.3"',
        'source = "registry+https://github.com/rust-lang/crates.io-index"',
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "axum-svc", "src", "schema.rs"),
      [
        "diesel::table! {",
        "    sessions (id) {",
        "        id -> Int4,",
        "        token -> Varchar,",
        "    }",
        "}",
        "",
        '#[sea_orm(table_name = "audit_events")]',
        "pub struct AuditEventModel {",
        "    pub id: i32,",
        "}",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "axum-svc", "src", "main.rs"),
      [
        "use axum::{Router, routing::{get, post}, extract::{Multipart, WebSocketUpgrade}, response::sse::Sse};",
        "use reqwest;",
        "use ureq;",
        "",
        "pub async fn reset_password(mut mp: Multipart, dyn_key: &str) {",
        '    let db = std::env::var("RUST_DATABASE_URL").unwrap();',
        '    let sha = env!("BUILD_SHA");',
        "    let _dyn = std::env::var(dyn_key);",
        '    let _ = reqwest::get("https://hooks.example/reset").await;',
        '    let _ = ureq::post("https://notify.example/ping");',
        '    let _ = sqlx::query!("UPDATE sessions SET token = $1 WHERE id = $2", db, sha);',
        "}",
        "",
        "pub async fn events_stream() -> Sse<()> { todo!() }",
        "pub async fn ws_handler(ws: WebSocketUpgrade) { let _ = ws; }",
        "",
        "pub fn build_router() -> Router {",
        "    let admin = Router::new()",
        '        .route("/reset-password/:user_id", post(reset_password))',
        '        .route("/events", get(events_stream))',
        '        .route("/ws", get(ws_handler));',
        '    Router::new().nest("/admin", admin)',
        "}",
      ].join("\n"),
    );

    // Actix-web service
    writeFile(
      path.join(ws, "actix-svc", "Cargo.toml"),
      [
        "[package]",
        'name = "actix-svc"',
        'version = "0.1.0"',
        "[dependencies]",
        'actix-web = "4.9.0"',
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "actix-svc", "src", "main.rs"),
      [
        "use actix_web::{web, post};",
        "",
        '#[post("/reset-password/{user_id}")]',
        "async fn actix_reset() {}",
        "",
        "pub fn configure(cfg: &mut web::ServiceConfig) {",
        '    cfg.service(web::scope("/actix-admin").service(actix_reset));',
        "}",
      ].join("\n"),
    );

    // All required template formats indexed in files[] (NOT skipped)
    writeFile(path.join(ws, "Views", "Home.cshtml"), "@model HomeViewModel\n<h1>Hi</h1>\n");
    writeFile(
      path.join(ws, "src", "main", "resources", "templates", "index.html"),
      '<html xmlns:th="http://www.thymeleaf.org"><p th:text="${msg}"></p></html>\n',
    );
    writeFile(
      path.join(ws, "templates", "email.thymeleaf"),
      "<p>Hello</p>\n",
    );

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });

    expect(run1.map.schema_version).toBe("1.4.0");
    expect(run2.map.structural_hash).toBe(run1.map.structural_hash);

    // Packages (both axum and actix_web detected)
    expect(run1.map.packages).toEqual([
      { root_dir: "actix-svc", ecosystem: "cargo", framework: "actix_web" },
      { root_dir: "axum-svc", ecosystem: "cargo", framework: "axum" },
    ]);

    // Cargo.toml / Cargo.lock is_direct (workspace self crate excluded)
    const depByName = new Map(
      run1.map.lockfile_dependencies.map((d) => [d.name, d]),
    );
    expect(depByName.has("axum-svc")).toBe(false);
    expect(depByName.get("axum")).toEqual({
      name: "axum",
      version: "0.7.7",
      ecosystem: "cargo",
      is_direct: true,
    });
    expect(depByName.get("reqwest")?.is_direct).toBe(true);
    expect(depByName.get("tower-layer")?.is_direct).toBe(false);

    // Prefixed Axum `.nest("/admin", ...)` & Actix `web::scope("/actix-admin")` routes with `{user_id}`
    const routesByKey = new Map(
      run1.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
    );
    const axumReset = routesByKey.get("POST /admin/reset-password/{user_id}");
    expect(axumReset).toBeDefined();
    expect(axumReset!.framework).toBe("axum");
    expect(axumReset!.has_multipart).toBe(true);
    expect(axumReset!.has_realtime).toBe(true);
    expect(axumReset!.db_writes).toContain("sessions");

    expect(routesByKey.get("GET /admin/events")?.framework).toBe("axum");
    expect(routesByKey.get("GET /admin/ws")?.framework).toBe("axum");

    const actixReset = routesByKey.get("POST /actix-admin/reset-password/{user_id}");
    expect(actixReset).toBeDefined();
    expect(actixReset!.framework).toBe("actix_web");

    // Diesel table! + SeaORM table_name
    const tableNames = run1.map.sql_tables.map((t) => t.name);
    expect(tableNames).toEqual(
      expect.arrayContaining(["audit_events", "sessions"]),
    );

    // Env vars (`std::env::var`, `env!`, dynamic `std::env::var(dyn_key)`)
    const envNames = run1.map.env_vars.map((e) => e.name);
    expect(envNames).toEqual(
      expect.arrayContaining(["BUILD_SHA", "RUST_DATABASE_URL"]),
    );
    expect(run1.map.env_vars_dynamic).toHaveLength(1);

    // Outbound HTTP (`reqwest`, `ureq`)
    const httpPkgs = new Set(
      run1.map.external_sdk_calls
        .filter((c) => c.provider === "http_client")
        .map((c) => c.sdk_package),
    );
    expect(httpPkgs.has("reqwest")).toBe(true);
    expect(httpPkgs.has("ureq")).toBe(true);

    // Template files indexed in files[] (NOT in skipped_files[])
    const indexedPaths = new Set(run1.map.files.map((f) => f.path));
    expect(indexedPaths.has("Views/Home.cshtml")).toBe(true);
    expect(
      indexedPaths.has("src/main/resources/templates/index.html"),
    ).toBe(true);
    expect(indexedPaths.has("templates/email.thymeleaf")).toBe(true);
    expect(run1.map.skipped_files).toEqual([]);
  });
});
