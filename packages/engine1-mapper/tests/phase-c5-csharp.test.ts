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

describe("Phase C5: C# / ASP.NET Core [Authorize]/[AllowAnonymous], Minimal API MapGroup, DI & FallbackPolicy", () => {
  it("resolves controller inheritance, [AllowAnonymous] precedence, Minimal API MapOrdersApi().RequireAuthorization() cross-file chains, DI repo DB tracing, and excludes test .csproj routes", async () => {
    const ws = makeTempDir("phase-c5-aspnet-");
    writeFiles(ws, {
      "src/WebApi/WebApi.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Dapper" Version="2.1.35" /></ItemGroup></Project>`,
      "tests/WebApi.UnitTests/WebApi.UnitTests.csproj": `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>`,
      "tests/WebApi.UnitTests/FakeEndpoint.cs": `
using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("test-only")]
public class FakeTestController : ControllerBase {
  [HttpGet("ping")] public string Ping() => "test";
}
`,
      "src/WebApi/Data/ILedgerRepository.cs": `
namespace LedgerApp.Data;
public interface ILedgerRepository {
  string LoadRows();
}
`,
      "src/WebApi/Data/DapperLedgerRepository.cs": `
using Dapper;
namespace LedgerApp.Data;
public class DapperLedgerRepository : ILedgerRepository {
  public string LoadRows() {
    conn.Query("SELECT * FROM ledger_entries");
    return "rows";
  }
}
`,
      "src/WebApi/Controllers/BaseSecureController.cs": `
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
namespace LedgerApp.Controllers;
[Authorize]
public abstract class BaseSecureController : ControllerBase {}
`,
      "src/WebApi/Controllers/InvoicesController.cs": `
using LedgerApp.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
namespace LedgerApp.Controllers;
[Route("api/[controller]")]
public class InvoicesController : BaseSecureController {
  private readonly ILedgerRepository _repo;
  public InvoicesController(ILedgerRepository repo) { _repo = repo; }

  [HttpGet]
  public string List() => _repo.LoadRows();

  [HttpGet("health")]
  [AllowAnonymous]
  public string Health() => "ok";

  [HttpDelete("{id}")]
  [Authorize("AdminPolicy")]
  public string Delete(int id) => "deleted";
}
`,
      "src/WebApi/Apis/CatalogRoutes.cs": `
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
public static class CatalogRoutes {
  public static RouteGroupBuilder MapCatalogRoutes(this IEndpointRouteBuilder app) {
    var api = app.MapGroup("/catalog");
    api.MapGet("/items", GetItems);
    api.MapGet("/public-info", GetPublicInfo).AllowAnonymous();
    return api;
  }
  public static string GetItems() => "items";
  public static string GetPublicInfo() => "pub";
}
`,
      "src/WebApi/Program.cs": `
using LedgerApp.Data;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<ILedgerRepository, DapperLedgerRepository>();
var app = builder.Build();
app.MapCatalogRoutes().RequireAuthorization();
app.MapGet("/status", () => "up");
app.Run();
`,
    });

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(run1.map.structural_hash).toBe(run2.map.structural_hash);

    const byKey = (method: string, routePath: string) =>
      run1.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // Test project endpoint MUST NOT be emitted
    expect(byKey("GET", "/test-only/ping")).toBeUndefined();

    // Inherited [Authorize] from BaseSecureController + DI interface tracing (_repo -> DapperLedgerRepository -> ledger_entries)
    const invList = byKey("GET", "/api/invoices");
    expect(invList?.guard_status).toBe("resolved");
    expect(invList?.guards).toContain("Authorize");
    expect(invList?.db_reads).toContain("ledger_entries");

    // [AllowAnonymous] on action overrides BaseSecureController [Authorize]
    const invHealth = byKey("GET", "/api/invoices/health");
    expect(invHealth?.guard_status).toBe("verified_none");
    expect(invHealth?.guards).toEqual([]);

    // Parameterized [Authorize("AdminPolicy")]
    const invDel = byKey("DELETE", "/api/invoices/{id}");
    expect(invDel?.guard_status).toBe("resolved");
    expect(invDel?.guards).toEqual(
      expect.arrayContaining(["Authorize", "Authorize:AdminPolicy"]),
    );

    // Cross-file `app.MapCatalogRoutes().RequireAuthorization()` protects `/catalog/items`, while `.AllowAnonymous()` overrides on `/catalog/public-info`
    expect(byKey("GET", "/catalog/items")?.guard_status).toBe("resolved");
    expect(byKey("GET", "/catalog/items")?.guards).toContain("RequireAuthorization");
    expect(byKey("GET", "/catalog/public-info")?.guard_status).toBe("verified_none");
    expect(byKey("GET", "/status")?.guard_status).toBe("verified_none");
  });

  it("handles global FallbackPolicy and unparsed FallbackPolicy / endpoint filters fail-closed", async () => {
    const ws1 = makeTempDir("phase-c5-fallback-");
    writeFiles(ws1, {
      "App.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
      "Program.cs": `
using Microsoft.AspNetCore.Authorization;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthorization(options => {
  options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
});
var app = builder.Build();
app.MapGet("/private", () => "secret");
app.MapGet("/public", () => "ok").AllowAnonymous();
app.Run();
`,
    });
    const res1 = await compileCodebaseMap(ws1, { codeParser: sharedParser });
    expect(res1.map.entry_points.find((e) => e.path === "/private")?.guard_status).toBe("resolved");
    expect(res1.map.entry_points.find((e) => e.path === "/private")?.guards).toContain("FallbackPolicy");
    expect(res1.map.entry_points.find((e) => e.path === "/public")?.guard_status).toBe("verified_none");

    const ws2 = makeTempDir("phase-c5-customfilter-");
    writeFiles(ws2, {
      "App.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
      "Program.cs": `
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/filtered", () => "x").AddEndpointFilter<CustomOpaqueFilter>();
app.Run();
`,
    });
    const res2 = await compileCodebaseMap(ws2, { codeParser: sharedParser });
    const filtered = res2.map.entry_points.find((e) => e.path === "/filtered");
    expect(filtered?.guard_status).toBe("unresolved_dynamic");
    expect(filtered?.guard_unresolved_reason).toBe("dynamic_wrapper_or_middleware");
  });
});
