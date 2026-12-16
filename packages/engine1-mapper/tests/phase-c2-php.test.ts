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

describe("Phase C2: PHP / Laravel 8-11 Middleware, HasMiddleware, Bootstrap, Kernel & Controller Inheritance", () => {
  it("resolves Laravel 11 bootstrap/app.php mounts, aliases, health route, HasMiddleware, withoutMiddleware, FormRequest validators, and passthrough vs enforcing middlewares", async () => {
    const ws = makeTempDir("phase-c2-l11-");
    writeFiles(ws, {
      "composer.json": JSON.stringify({
        name: "acme/ledger-api",
        require: { "laravel/framework": "^11.0" },
      }),
      "bootstrap/app.php": `<?php
use App\\Http\\Middleware\\VerifyApiSignature;
use App\\Http\\Middleware\\CheckAccountSuspended;
use Illuminate\\Foundation\\Application;
use Illuminate\\Foundation\\Configuration\\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware) {
        $middleware->alias([
            'sig.auth' => VerifyApiSignature::class,
        ]);
        $middleware->web(append: [
            CheckAccountSuspended::class,
        ]);
    })
    ->create();
`,
      "app/Http/Middleware/VerifyApiSignature.php": `<?php
namespace App\\Http\\Middleware;
use Closure;
use Illuminate\\Http\\Request;
class VerifyApiSignature {
    public function handle(Request $request, Closure $next) {
        if (!$request->user()) {
            abort(401, 'Unauthorized');
        }
        return $next($request);
    }
}
`,
      "app/Http/Middleware/CheckAccountSuspended.php": `<?php
namespace App\\Http\\Middleware;
use Closure;
use Illuminate\\Http\\Request;
class CheckAccountSuspended {
    public function handle(Request $request, Closure $next) {
        if (($request->user()) && (!$request->user()->isActive())) {
            abort(403, 'Suspended');
        }
        return $next($request);
    }
}
`,
      "app/Http/Controllers/Controller.php": `<?php
namespace App\\Http\\Controllers;
abstract class Controller {}
`,
      "app/Http/Controllers/BaseProtectedController.php": `<?php
namespace App\\Http\\Controllers;
use Illuminate\\Routing\\Controllers\\HasMiddleware;
use Illuminate\\Routing\\Controllers\\Middleware;
class BaseProtectedController extends Controller implements HasMiddleware {
    public static function middleware(): array {
        return [
            new Middleware('auth:sanctum', except: ['publicFeed']),
        ];
    }
}
`,
      "app/Http/Requests/CreateInvoiceRequest.php": `<?php
namespace App\\Http\\Requests;
use Illuminate\\Foundation\\Http\\FormRequest;
class CreateInvoiceRequest extends FormRequest {}
`,
      "app/Http/Controllers/InvoiceController.php": `<?php
namespace App\\Http\\Controllers;
use App\\Http\\Requests\\CreateInvoiceRequest;
use Illuminate\\Routing\\Controllers\\HasMiddleware;
use Illuminate\\Routing\\Controllers\\Middleware;
class InvoiceController extends BaseProtectedController implements HasMiddleware {
    public static function middleware(): array {
        return [
            new Middleware('sig.auth', only: ['store', 'destroy']),
        ];
    }
    public function publicFeed() { return []; }
    public function index() { return []; }
    public function store(CreateInvoiceRequest $request) {
        $this->authorize('create', Invoice::class);
        return [];
    }
    public function destroy(string $id) { return []; }
    public function webhook() { return []; }
}
`,
      "routes/web.php": `<?php
use App\\Http\\Controllers\\InvoiceController;
use Illuminate\\Support\\Facades\\Route;
Route::get('/login', [InvoiceController::class, 'publicFeed']);
`,
      "routes/api.php": `<?php
use App\\Http\\Controllers\\InvoiceController;
use Illuminate\\Support\\Facades\\Route;

Route::controller(InvoiceController::class)->group(function () {
    Route::get('/invoices/feed', 'publicFeed')->withoutMiddleware(['auth:sanctum']);
    Route::get('/invoices', 'index');
    Route::post('/invoices', 'store');
    Route::delete('/invoices/{id}', 'destroy');
    Route::post('/invoices/webhook', 'webhook')->withoutMiddleware(['auth:sanctum']);
});
`,
    });

    const { map: map1 } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const { map: map2 } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(map1.structural_hash).toBe(map2.structural_hash);

    const byKey = (method: string, routePath: string) =>
      map1.entry_points.find((e) => e.method === method && e.path === routePath);

    // Health route & login route with passthrough middleware MUST be verified_none
    const up = byKey("GET", "/up");
    expect(up?.guard_status).toBe("verified_none");
    expect(up?.guards).toEqual([]);

    const login = byKey("GET", "/login");
    expect(login?.guard_status).toBe("verified_none");
    expect(login?.guards).toEqual([]);

    // Inherited HasMiddleware except:['publicFeed'] + group api mount
    const feed = byKey("GET", "/api/invoices/feed");
    expect(feed?.guard_status).toBe("verified_none");
    expect(feed?.guards).toEqual([]);

    const list = byKey("GET", "/api/invoices");
    expect(list?.guard_status).toBe("resolved");
    expect(list?.guards).toContain("auth:sanctum");

    const store = byKey("POST", "/api/invoices");
    expect(store?.guard_status).toBe("resolved");
    expect(store?.guards).toContain("auth:sanctum");
    expect(store?.guards).toContain("VerifyApiSignature");
    expect(store?.guards).toContain("authorize:create");
    expect(store?.validators).toContain("laravel:CreateInvoiceRequest");
    expect(store?.body_mode).toBe("json");

    // Inherited base auth removed explicitly by withoutMiddleware(['auth:sanctum'])
    const webhook = byKey("POST", "/api/invoices/webhook");
    expect(webhook?.guard_status).toBe("verified_none");
    expect(webhook?.guards).toEqual([]);
  });

  it("handles Kernel.php, RouteServiceProvider, nested require routes, __construct except, Route::resource middleware option, and fail-closed unresolved_dynamic", async () => {
    const ws = makeTempDir("phase-c2-kernel-");
    writeFiles(ws, {
      "composer.json": JSON.stringify({
        name: "acme/legacy-app",
        require: { "laravel/framework": "^10.0" },
      }),
      "app/Http/Kernel.php": `<?php
namespace App\\Http;
class Kernel {
    protected $middlewareGroups = [
        'web' => [],
        'api' => ['throttle:api'],
    ];
    protected $middlewareAliases = [
        'auth' => \\App\\Http\\Middleware\\Authenticate::class,
    ];
}
`,
      "app/Http/Middleware/Authenticate.php": `<?php
namespace App\\Http\\Middleware;
class Authenticate {}
`,
      "app/Providers/RouteServiceProvider.php": `<?php
namespace App\\Providers;
use Illuminate\\Support\\Facades\\Route;
class RouteServiceProvider {
    public function boot(): void {
        Route::middleware('api')->prefix('v2')->group(base_path('routes/api.php'));
        Route::middleware('web')->group(base_path('routes/web.php'));
    }
}
`,
      "app/Http/Controllers/Controller.php": `<?php
namespace App\\Http\\Controllers;
class Controller {}
`,
      "app/Http/Controllers/ReportController.php": `<?php
namespace App\\Http\\Controllers;
class ReportController extends Controller {
    public function __construct() {
        $this->middleware('auth')->except(['health']);
    }
    public function health() { return []; }
    public function index() { return []; }
    public function store() { return []; }
}
`,
      "app/Http/Controllers/UnmappedBaseController.php": `<?php
namespace App\\Http\\Controllers;
use VendorPkg\\ExternalBaseController;
class UnmappedBaseController extends ExternalBaseController {
    public function run() { return []; }
}
`,
      "routes/web.php": `<?php
use App\\Http\\Controllers\\ReportController;
use App\\Http\\Controllers\\UnmappedBaseController;
use Illuminate\\Support\\Facades\\Route;

require __DIR__ . '/sub/extra.php';

Route::resource('reports', ReportController::class, [
    'middleware' => ['auth'],
    'only' => ['index', 'store'],
]);
Route::get('/closure-protected', [ReportController::class, 'health'])
    ->middleware(function ($request, $next) { return $next($request); });
Route::get('/vendor-inherited', [UnmappedBaseController::class, 'run']);
`,
      "routes/sub/extra.php": `<?php
use App\\Http\\Controllers\\ReportController;
use Illuminate\\Support\\Facades\\Route;
Route::get('/report-health', [ReportController::class, 'health']);
`,
      "routes/api.php": `<?php
use App\\Http\\Controllers\\ReportController;
use Illuminate\\Support\\Facades\\Route;
Route::get('/ping', [ReportController::class, 'health']);
`,
    });

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const byKey = (method: string, routePath: string) =>
      map.entry_points.find((e) => e.method === method && e.path === routePath);

    // RouteServiceProvider prefix 'v2' + controller constructor except('health')
    expect(byKey("GET", "/v2/ping")?.guard_status).toBe("verified_none");

    // Nested `require __DIR__ . '/sub/extra.php'` inside web group
    expect(byKey("GET", "/report-health")?.guard_status).toBe("verified_none");

    // Route::resource 3rd arg ['middleware' => ['auth'], 'only' => ...]
    expect(byKey("GET", "/reports")?.guards).toContain("auth");
    expect(byKey("POST", "/reports")?.guards).toContain("auth");
    expect(byKey("DELETE", "/reports/{report}")).toBeUndefined();

    // Closure middleware -> unresolved_dynamic
    const closureRoute = byKey("GET", "/closure-protected");
    expect(closureRoute?.guard_status).toBe("unresolved_dynamic");
    expect(closureRoute?.guard_unresolved_reason).toBe("dynamic_wrapper_or_middleware");

    // External unmapped superclass -> unresolved_dynamic
    const vendorRoute = byKey("GET", "/vendor-inherited");
    expect(vendorRoute?.guard_status).toBe("unresolved_dynamic");
    expect(vendorRoute?.guard_unresolved_reason).toBe("unresolved_superclass_or_concern");
  });
});
