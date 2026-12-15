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

describe("v3.1 Phase 3: Java Adapter (Spring Boot, Maven & Gradle)", () => {
  it("maps a Spring Boot Maven fixture with class @RequestMapping prefix, manifest-only is_direct deps (group:artifact), @Entity/@Table, JPA/raw SQL, env vars, outbound HTTP, MultipartFile, SseEmitter/@ServerEndpoint, and deterministic structural_hash", async () => {
    const ws = makeTempDir("engine1-v3-p3-java-");

    writeFile(
      path.join(ws, "pom.xml"),
      [
        "<project>",
        "  <parent>",
        "    <groupId>org.springframework.boot</groupId>",
        "    <artifactId>spring-boot-starter-parent</artifactId>",
        "    <version>3.3.4</version>",
        "  </parent>",
        "  <properties>",
        "    <okhttp.version>4.12.0</okhttp.version>",
        "  </properties>",
        "  <dependencies>",
        "    <dependency>",
        "      <groupId>org.springframework.boot</groupId>",
        "      <artifactId>spring-boot-starter-web</artifactId>",
        "    </dependency>",
        "    <dependency>",
        "      <groupId>com.squareup.okhttp3</groupId>",
        "      <artifactId>okhttp</artifactId>",
        "      <version>${okhttp.version}</version>",
        "    </dependency>",
        "  </dependencies>",
        "</project>",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "src", "main", "java", "com", "acme", "UserEntity.java"),
      [
        "package com.acme;",
        "import jakarta.persistence.*;",
        "@Entity",
        '@Table(name = "app_users")',
        "public class UserEntity {",
        "  @Id",
        "  private Long id;",
        '  @Column(name = "email_address", nullable = false)',
        "  private String email;",
        "}",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "src", "main", "java", "com", "acme", "AdminController.java"),
      [
        "package com.acme;",
        "import org.springframework.beans.factory.annotation.Value;",
        "import org.springframework.web.bind.annotation.*;",
        "import org.springframework.web.client.RestTemplate;",
        "import org.springframework.web.reactive.function.client.WebClient;",
        "import org.springframework.web.multipart.MultipartFile;",
        "import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;",
        "import okhttp3.OkHttpClient;",
        "import java.net.http.HttpClient;",
        "import org.springframework.jdbc.core.JdbcTemplate;",
        "",
        "@RestController",
        '@RequestMapping("/admin")',
        "public class AdminController {",
        '  @Value("${SPRING_JWT_SECRET:default_val}")',
        "  private String jwtSecret;",
        "  private RestTemplate restTemplate;",
        "  private WebClient webClient;",
        "  private OkHttpClient okHttpClient;",
        "  private HttpClient httpClient;",
        "  private JdbcTemplate jdbcTemplate;",
        "",
        '  @PostMapping("/reset-password/{userId}")',
        '  @PreAuthorize("hasRole(\'ADMIN\')")',
        "  public String resetPassword(@PathVariable String userId, @RequestParam MultipartFile avatar, String dynKey) {",
        '    String apiKey = System.getenv("JAVA_API_KEY");',
        "    String dyn = System.getenv(dynKey);",
        '    restTemplate.postForObject("https://a.example/reset", null, String.class);',
        '    webClient.get();',
        "    okHttpClient.newCall(null);",
        "    httpClient.send(null, null);",
        '    jdbcTemplate.update("UPDATE app_users SET reset_token = ? WHERE id = ?", apiKey, userId);',
        "    return dyn;",
        "  }",
        "",
        '  @GetMapping("/events")',
        "  public SseEmitter stream() {",
        "    return new SseEmitter();",
        "  }",
        "",
        '  @RequestMapping("/legacy")',
        "  public String legacyAny() {",
        '    return "ok";',
        "  }",
        "}",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "src", "main", "java", "com", "acme", "AuditSocket.java"),
      [
        "package com.acme;",
        "import jakarta.websocket.server.ServerEndpoint;",
        '@ServerEndpoint("/ws/audit")',
        "public class AuditSocket {}",
      ].join("\n"),
    );

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });

    expect(run1.map.schema_version).toBe("1.1.0");
    expect(run2.map.structural_hash).toBe(run1.map.structural_hash);

    // Packages
    expect(run1.map.packages).toEqual([
      { root_dir: ".", ecosystem: "maven", framework: "spring_boot" },
    ]);

    // Maven group:artifact manifest-only dependencies emitted with is_direct: true
    const depByName = new Map(
      run1.map.lockfile_dependencies.map((d) => [d.name, d]),
    );
    expect(depByName.get("org.springframework.boot:spring-boot-starter-web")).toEqual({
      name: "org.springframework.boot:spring-boot-starter-web",
      version: "3.3.4",
      ecosystem: "maven",
      is_direct: true,
    });
    expect(depByName.get("com.squareup.okhttp3:okhttp")).toEqual({
      name: "com.squareup.okhttp3:okhttp",
      version: "4.12.0",
      ecosystem: "maven",
      is_direct: true,
    });

    // Prefixed routes + ANY fallback when @RequestMapping has no method
    const routesByKey = new Map(
      run1.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
    );
    const resetRoute = routesByKey.get("POST /admin/reset-password/{userId}");
    expect(resetRoute).toBeDefined();
    expect(resetRoute!.framework).toBe("spring_boot");
    expect(resetRoute!.guards).toContain("PreAuthorize");
    expect(resetRoute!.has_multipart).toBe(true);
    expect(resetRoute!.db_writes).toContain("app_users");

    expect(routesByKey.get("GET /admin/events")?.has_realtime).toBe(true);
    expect(routesByKey.get("ANY /admin/legacy")).toBeDefined();

    // @Entity / @Table
    const userTbl = run1.map.sql_tables.find((t) => t.name === "app_users");
    expect(userTbl).toBeDefined();
    expect(userTbl!.columns.map((c) => c.name)).toEqual(
      expect.arrayContaining(["id", "email_address"]),
    );

    // Env vars (@Value without leaking default_val, System.getenv static + dynamic)
    const envNames = run1.map.env_vars.map((e) => e.name);
    expect(envNames).toEqual(
      expect.arrayContaining(["JAVA_API_KEY", "SPRING_JWT_SECRET"]),
    );
    expect(run1.map.env_vars_dynamic).toHaveLength(1);

    // Outbound HTTP clients (RestTemplate, WebClient, OkHttpClient, HttpClient)
    const httpPkgs = new Set(
      run1.map.external_sdk_calls
        .filter((c) => c.provider === "http_client")
        .map((c) => c.sdk_package),
    );
    expect(httpPkgs.has("RestTemplate")).toBe(true);
    expect(httpPkgs.has("WebClient")).toBe(true);
    expect(httpPkgs.has("OkHttpClient")).toBe(true);
    expect(httpPkgs.has("HttpClient")).toBe(true);

    // @ServerEndpoint realtime signal
    const wsFile = run1.map.files.find((f) => f.path.endsWith("AuditSocket.java"));
    expect(wsFile?.has_realtime).toBe(true);
  });

  it("parses build.gradle.kts manifest-only dependencies with is_direct: true", async () => {
    const ws = makeTempDir("engine1-v3-p3-gradle-");
    writeFile(
      path.join(ws, "build.gradle.kts"),
      [
        'plugins { id("org.springframework.boot") version "3.3.0" }',
        "dependencies {",
        '  implementation("org.springframework.boot:spring-boot-starter-web:3.3.0")',
        '  implementation("org.postgresql:postgresql:42.7.4")',
        "}",
      ].join("\n"),
    );

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(map.packages).toEqual([
      { root_dir: ".", ecosystem: "gradle", framework: "spring_boot" },
    ]);
    expect(map.lockfile_dependencies).toEqual([
      {
        name: "org.postgresql:postgresql",
        version: "42.7.4",
        ecosystem: "gradle",
        is_direct: true,
      },
      {
        name: "org.springframework.boot:spring-boot-starter-web",
        version: "3.3.0",
        ecosystem: "gradle",
        is_direct: true,
      },
    ]);
  });
});

describe("v3.1 Phase 3: C# Adapter (ASP.NET Core, EF Core, Dapper, NuGet)", () => {
  it("maps an ASP.NET Core fixture with [Route('api/[controller]')], MapGroup('/admin'), manifest-only .csproj is_direct deps, EF Core DbSet/[Table], Dapper SQL, env vars, HttpClient/RestSharp, IFormFile, SSE/WebSockets, and deterministic structural_hash", async () => {
    const ws = makeTempDir("engine1-v3-p3-csharp-");

    writeFile(
      path.join(ws, "WebApi.csproj"),
      [
        '<Project Sdk="Microsoft.NET.Sdk.Web">',
        "  <ItemGroup>",
        '    <PackageReference Include="Dapper" Version="2.1.35" />',
        '    <PackageReference Include="RestSharp" Version="112.1.0" />',
        '    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.10" />',
        "  </ItemGroup>",
        "</Project>",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "Data", "AppDbContext.cs"),
      [
        "using System.ComponentModel.DataAnnotations;",
        "using System.ComponentModel.DataAnnotations.Schema;",
        "using Microsoft.EntityFrameworkCore;",
        "",
        '[Table("customer_orders")]',
        "public class Order {",
        "  [Key]",
        "  public int Id { get; set; }",
        "  public string? Notes { get; set; }",
        "}",
        "",
        "public class AppDbContext : DbContext {",
        "  public DbSet<Order> Orders { get; set; }",
        "  public DbSet<AuditRecord> AuditRecords { get; set; }",
        "}",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "Controllers", "AdminController.cs"),
      [
        "using System;",
        "using System.Net.Http;",
        "using Microsoft.AspNetCore.Authorization;",
        "using Microsoft.AspNetCore.Http;",
        "using Microsoft.AspNetCore.Mvc;",
        "using Microsoft.Extensions.Configuration;",
        "using Dapper;",
        "using RestSharp;",
        "",
        "[ApiController]",
        '[Route("api/[controller]")]',
        "[Authorize]",
        "public class AdminController : ControllerBase {",
        "  private readonly IConfiguration _config;",
        "  private readonly IHttpClientFactory _httpFactory;",
        "",
        '  [HttpPost("reset-password/{userId:int}")]',
        "  public IActionResult ResetPassword(int userId, IFormFile document, string dynKey) {",
        '    var apiKey = Environment.GetEnvironmentVariable("CSHARP_API_KEY");',
        '    var jwt = _config["JWT_SIGNING_KEY"];',
        "    var dyn = _config[dynKey];",
        '    var client = _httpFactory.CreateClient("hooks");',
        '    client.PostAsync("https://hooks.example/reset", null);',
        '    var rest = new RestClient("https://billing.example");',
        "    rest.ExecuteAsync(null);",
        '    conn.ExecuteAsync("UPDATE customer_orders SET status = @s WHERE id = @id");',
        "    return Ok(new { apiKey, jwt, dyn });",
        "  }",
        "",
        '  [HttpGet("events")]',
        "  public void Stream() {",
        '    Response.Headers["Content-Type"] = "text/event-stream";',
        "  }",
        "}",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "Program.cs"),
      [
        "var builder = WebApplication.CreateBuilder(args);",
        "var app = builder.Build();",
        "app.UseWebSockets();",
        'var adminGroup = app.MapGroup("/admin").RequireAuthorization();',
        'adminGroup.MapPost("/reset-token/{tokenId:guid}", (string tokenId) => "ok");',
        'app.MapGet("/health", () => "healthy");',
      ].join("\n"),
    );

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });

    expect(run1.map.schema_version).toBe("1.1.0");
    expect(run2.map.structural_hash).toBe(run1.map.structural_hash);

    // Packages
    expect(run1.map.packages).toEqual([
      { root_dir: ".", ecosystem: "nuget", framework: "aspnet_core" },
    ]);

    // Manifest-only .csproj PackageReference deps emitted with is_direct: true
    const depByName = new Map(
      run1.map.lockfile_dependencies.map((d) => [d.name, d]),
    );
    expect(depByName.get("Dapper")).toEqual({
      name: "Dapper",
      version: "2.1.35",
      ecosystem: "nuget",
      is_direct: true,
    });
    expect(depByName.get("RestSharp")?.is_direct).toBe(true);
    expect(depByName.get("Microsoft.EntityFrameworkCore")?.is_direct).toBe(true);

    // Controller [Route("api/[controller]")] -> /api/admin/... + Minimal API MapGroup("/admin")
    const routesByKey = new Map(
      run1.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
    );
    const ctrlRoute = routesByKey.get("POST /api/admin/reset-password/{userId}");
    expect(ctrlRoute).toBeDefined();
    expect(ctrlRoute!.framework).toBe("aspnet_core");
    expect(ctrlRoute!.guards).toContain("Authorize");
    expect(ctrlRoute!.has_multipart).toBe(true);
    expect(ctrlRoute!.db_writes).toContain("customer_orders");

    const minGroupRoute = routesByKey.get("POST /admin/reset-token/{tokenId}");
    expect(minGroupRoute).toBeDefined();
    expect(minGroupRoute!.guards).toContain("RequireAuthorization");
    expect(minGroupRoute!.has_realtime).toBe(true); // app.UseWebSockets() in Program.cs

    expect(routesByKey.get("GET /api/admin/events")?.has_realtime).toBe(true);
    expect(routesByKey.get("GET /health")).toBeDefined();

    // EF Core [Table("customer_orders")] & DbSet<AuditRecord>
    const sqlNames = run1.map.sql_tables.map((t) => t.name);
    expect(sqlNames).toContain("customer_orders");
    expect(sqlNames).toContain("audit_records");

    // Env vars + dynamic IConfiguration lookup
    const envNames = run1.map.env_vars.map((e) => e.name);
    expect(envNames).toEqual(
      expect.arrayContaining(["CSHARP_API_KEY", "JWT_SIGNING_KEY"]),
    );
    expect(run1.map.env_vars_dynamic).toHaveLength(1);

    // Outbound HTTP (HttpClient, IHttpClientFactory, RestSharp)
    const httpPkgs = new Set(
      run1.map.external_sdk_calls
        .filter((c) => c.provider === "http_client")
        .map((c) => c.sdk_package),
    );
    expect(httpPkgs.has("HttpClient")).toBe(true);
    expect(httpPkgs.has("IHttpClientFactory")).toBe(true);
    expect(httpPkgs.has("RestSharp")).toBe(true);
  });

  it("cross-references NuGet packages.lock.json for Direct vs Transitive dependencies", async () => {
    const ws = makeTempDir("engine1-v3-p3-nuget-lock-");
    writeFile(
      path.join(ws, "App.csproj"),
      '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Dapper" Version="2.1.35" /></ItemGroup></Project>\n',
    );
    writeFile(
      path.join(ws, "packages.lock.json"),
      JSON.stringify({
        version: 1,
        dependencies: {
          "net8.0": {
            Dapper: { type: "Direct", requested: "[2.1.35, )", resolved: "2.1.35" },
            "System.Data.SqlClient": { type: "Transitive", resolved: "4.8.6" },
          },
        },
      }),
    );

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const depByName = new Map(map.lockfile_dependencies.map((d) => [d.name, d]));
    expect(depByName.get("Dapper")?.is_direct).toBe(true);
    expect(depByName.get("System.Data.SqlClient")?.is_direct).toBe(false);
  });
});
