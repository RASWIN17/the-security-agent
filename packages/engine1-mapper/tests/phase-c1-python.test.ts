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

describe("Phase C1: Python FastAPI cross-file dependencies, BaseSettings prefixes, validators & body modes", () => {
  it("resolves BaseSettings prefixes, Annotated auth vs DB resource aliases, ignores empty Depends(), tracks Pydantic/SQLModel validators + clean DB targets, and detects unresolved/global middleware", async () => {
    const ws = makeTempDir("phase-c1-fastapi-");
    writeFiles(ws, {
      "backend/pyproject.toml": [
        `[project]`,
        `name = "vault-api"`,
        `version = "0.1.0"`,
        `dependencies = ["fastapi>=0.115", "sqlmodel>=0.0.22", "pydantic-settings>=2.0"]`,
      ].join("\n"),
      "backend/app/core/config.py": [
        `from pydantic_settings import BaseSettings`,
        `class VaultSettings(BaseSettings):`,
        `    API_PREFIX: str = "/v2/vault"`,
        `    JWT_KEY: str = "secret"`,
        `cfg = VaultSettings()`,
      ].join("\n"),
      "backend/app/schemas.py": [
        `import uuid`,
        `from sqlmodel import Field, SQLModel`,
        `class AccountBase(SQLModel):`,
        `    email: str`,
        `    is_super: bool = False`,
        `class Account(AccountBase, table=True):`,
        `    id: uuid.UUID = Field(primary_key=True)`,
        `class AccountCreate(AccountBase):`,
        `    password: str`,
        `class LedgerCreate(SQLModel):`,
        `    amount: int`,
      ].join("\n"),
      "backend/app/auth_deps.py": [
        `from typing import Annotated`,
        `import jwt`,
        `from fastapi import Depends, HTTPException`,
        `from fastapi.security import OAuth2PasswordBearer`,
        `from sqlmodel import Session`,
        `from app.schemas import Account`,
        `bearer_scheme = OAuth2PasswordBearer(tokenUrl="/v2/vault/auth/token")`,
        `def acquire_db():`,
        `    with Session(None) as sess:`,
        `        yield sess`,
        `DbConnDep = Annotated[Session, Depends(acquire_db)]`,
        `BearerTokenDep = Annotated[str, Depends(bearer_scheme)]`,
        `def resolve_caller(db: DbConnDep, tok: BearerTokenDep) -> Account:`,
        `    try:`,
        `        jwt.decode(tok, "secret", algorithms=["HS256"])`,
        `    except Exception:`,
        `        raise HTTPException(status_code=403, detail="denied")`,
        `    return db.get(Account, "1")`,
        `CallerIdentity = Annotated[Account, Depends(resolve_caller)]`,
        `def enforce_superuser(caller: CallerIdentity) -> Account:`,
        `    if not caller.is_super:`,
        `        raise HTTPException(status_code=403, detail="forbidden")`,
        `    return caller`,
      ].join("\n"),
      "backend/app/routes_accounts.py": [
        `from typing import Annotated`,
        `from fastapi import APIRouter, Depends, HTTPException, Security`,
        `from fastapi.security import OAuth2PasswordRequestForm`,
        `from sqlmodel import func, select`,
        `from app.auth_deps import CallerIdentity, DbConnDep, enforce_superuser`,
        `from app.schemas import Account, AccountCreate, LedgerCreate`,
        `from .missing_mod import MissingAuthDep`,
        `router = APIRouter(prefix="/accounts")`,
        `@router.post("/token")`,
        `def issue_token(db: DbConnDep, form: Annotated[OAuth2PasswordRequestForm, Depends()]):`,
        `    user = db.get(Account, form.username)`,
        `    if not user:`,
        `        return {"ok": False}`,
        `    authenticate(user, form.password)`,
        `    return {"ok": True}`,
        `def authenticate(acc, pw): return acc`,
        `@router.post("/signup")`,
        `def signup(db: DbConnDep, payload: AccountCreate):`,
        `    obj = Account.model_validate(payload)`,
        `    db.add(obj)`,
        `    db.commit()`,
        `    return obj`,
        `@router.get("/me")`,
        `def me(caller: CallerIdentity, db: DbConnDep):`,
        `    db.exec(select(func.count()).select_from(Account))`,
        `    return caller`,
        `@router.delete("/{account_id}", dependencies=[Depends(enforce_superuser)])`,
        `def drop_account(account_id: str, db: DbConnDep):`,
        `    acc = db.get(Account, account_id)`,
        `    db.delete(acc)`,
        `    db.commit()`,
        `@router.post("/ledger")`,
        `def add_ledger(body: LedgerCreate, _=Security(enforce_superuser)):`,
        `    return body`,
        `@router.get("/broken")`,
        `def broken_ep(_=Depends(MissingAuthDep)):`,
        `    return {}`,
      ].join("\n"),
      "backend/app/main.py": [
        `from fastapi import FastAPI`,
        `from starlette.middleware.cors import CORSMiddleware`,
        `from app.core.config import cfg`,
        `from app.routes_accounts import router as accounts_router`,
        `app = FastAPI()`,
        `app.add_middleware(CORSMiddleware, allow_origins=["*"])`,
        `app.include_router(accounts_router, prefix=cfg.API_PREFIX)`,
        `@app.get("/health")`,
        `def health():`,
        `    return {"ok": True}`,
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const byKey = new Map(map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]));

    // CORS middleware does NOT mark /health as unresolved
    const health = byKey.get("GET /health");
    expect(health).toBeDefined();
    expect(health?.guards).toEqual([]);
    expect(health?.guard_status).toBe("verified_none");

    // Full BaseSettings prefix `/v2/vault` + empty Depends() ignored on OAuth2PasswordRequestForm
    const token = byKey.get("POST /v2/vault/accounts/token");
    expect(token).toBeDefined();
    expect(token?.guards).toEqual([]);
    expect(token?.guard_status).toBe("verified_none");
    expect(token?.body_mode).toBe("urlencoded");
    expect(map.files.find((f) => f.path === "backend/app/routes_accounts.py")?.has_multipart).toBe(false);

    // DbConnDep is non_auth_resource, imported AccountCreate validator + clean Account db_write (never "Account.model_validate")
    const signup = byKey.get("POST /v2/vault/accounts/signup");
    expect(signup).toBeDefined();
    expect(signup?.guards).toEqual([]);
    expect(signup?.guard_status).toBe("verified_none");
    expect(signup?.validators).toContain("pydantic:AccountCreate");
    expect(signup?.body_mode).toBe("json");
    expect(signup?.db_writes).toContain("Account");
    expect(signup?.db_writes).not.toContain("Account.model_validate");

    // Parameter Annotated alias CallerIdentity -> resolved guard `Depends(resolve_caller)` and ignores func.count
    const me = byKey.get("GET /v2/vault/accounts/me");
    expect(me?.guards).toContain("Depends(resolve_caller)");
    expect(me?.guard_status).toBe("resolved");
    expect(me?.db_reads).not.toContain("func.count");

    // Superuser dep + db.get -> db.delete clean table name `Account`
    const dropAcc = byKey.get("DELETE /v2/vault/accounts/{account_id}");
    expect(dropAcc?.guards).toContain("Depends(enforce_superuser)");
    expect(dropAcc?.guard_status).toBe("resolved");
    expect(dropAcc?.db_reads).toContain("Account");
    expect(dropAcc?.db_writes).toContain("Account");
    expect(dropAcc?.db_writes).not.toContain("acc");

    // Security(...) + Pydantic body
    const ledger = byKey.get("POST /v2/vault/accounts/ledger");
    expect(ledger?.guards).toContain("Security(enforce_superuser)");
    expect(ledger?.guard_status).toBe("resolved");
    expect(ledger?.validators).toContain("pydantic:LedgerCreate");

    // Broken local Depends import -> unresolved_import (NEVER verified_none)
    const broken = byKey.get("GET /v2/vault/accounts/broken");
    expect(broken?.guards).toEqual([]);
    expect(broken?.guard_status).toBe("unresolved_dynamic");
    expect(broken?.guard_unresolved_reason).toBe("unresolved_import");

    // Module-level HTTPException constant & delegated plugin auth helper + pyproject.toml direct deps fallback
    const depMap = new Map(map.lockfile_dependencies.map((d) => [d.name, d]));
    expect(depMap.get("fastapi")?.is_direct).toBe(true);
    expect(depMap.get("sqlmodel")?.is_direct).toBe(true);
  });

  it("recognizes module-level HTTPException(status_code=401) constants and plugin-delegated auth dependencies across files", async () => {
    const ws = makeTempDir("phase-c1-module-exc-");
    writeFiles(ws, {
      "pyproject.toml": `[project]\nname = "plugin-api"\ndependencies = ["fastapi==0.115.12"]\n`,
      "service.py": [
        `from typing import Annotated`,
        `from fastapi import Depends, HTTPException, Request`,
        `AuthErrorExc = HTTPException(status_code=401, detail="Invalid credentials")`,
        `def load_identity(request: Request):`,
        `    email = auth_backend.get_current_user(request)`,
        `    if not email:`,
        `        raise AuthErrorExc`,
        `    return email`,
        `Principal = Annotated[str, Depends(load_identity)]`,
      ].join("\n"),
      "main.py": [
        `from fastapi import FastAPI`,
        `from service import Principal`,
        `app = FastAPI()`,
        `@app.get("/profile")`,
        `def read_profile(principal: Principal):`,
        `    return {"principal": principal}`,
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const ep = map.entry_points.find((e) => e.path === "/profile");
    expect(ep?.guards).toContain("Depends(load_identity)");
    expect(ep?.guard_status).toBe("resolved");
    expect(map.lockfile_dependencies.find((d) => d.name === "fastapi")?.version).toBe("0.115.12");
  });

  it("fails closed on custom FastAPI BaseHTTPMiddleware while respecting resolved dependencies", async () => {
    const ws = makeTempDir("phase-c1-fastapi-mw-");
    writeFiles(ws, {
      "pyproject.toml": `[project]\nname = "mw-api"\ndependencies = ["fastapi"]\n`,
      "main.py": [
        `from fastapi import FastAPI`,
        `class CustomTenantMiddleware:`,
        `    pass`,
        `app = FastAPI()`,
        `app.add_middleware(CustomTenantMiddleware)`,
        `@app.get("/tenant/items")`,
        `def list_items():`,
        `    return []`,
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const ep = map.entry_points.find((e) => e.path === "/tenant/items");
    expect(ep?.guard_status).toBe("unresolved_dynamic");
    expect(ep?.guard_unresolved_reason).toBe("global_filter_unparsed");
  });
});

describe("Phase C1: Django, DRF & Flask route, inheritance, global middleware & guard resolution", () => {
  it("resolves Django LoginRequiredMixin cross-file inheritance, urls.py wrappers, inline auth checks, DRF DefaultRouter + DEFAULT_PERMISSION_CLASSES + AllowAny override", async () => {
    const ws = makeTempDir("phase-c1-django-drf-");
    writeFiles(ws, {
      "requirements.txt": "django==5.1.2\ndjangorestframework==3.15.2\n",
      "myproj/settings.py": [
        `MIDDLEWARE = [`,
        `    "django.middleware.security.SecurityMiddleware",`,
        `    "django.contrib.sessions.middleware.SessionMiddleware",`,
        `    "django.contrib.auth.middleware.AuthenticationMiddleware",`,
        `]`,
        `REST_FRAMEWORK = {`,
        `    "DEFAULT_PERMISSION_CLASSES": [`,
        `        "rest_framework.permissions.IsAuthenticated",`,
        `    ],`,
        `}`,
      ].join("\n"),
      "myproj/mixins.py": [
        `from django.contrib.auth.mixins import LoginRequiredMixin`,
        `class StaffPortalMixin(LoginRequiredMixin):`,
        `    pass`,
      ].join("\n"),
      "myproj/views.py": [
        `from django.http import HttpResponseForbidden`,
        `from django.views import View`,
        `from rest_framework import viewsets`,
        `from rest_framework.permissions import AllowAny`,
        `from rest_framework.views import APIView`,
        `from myproj.mixins import StaffPortalMixin`,
        `from .missing_mixin import GhostMixin`,
        `class OpsDashboardView(StaffPortalMixin, View):`,
        `    def get(self, request): return None`,
        `class BrokenCbv(GhostMixin):`,
        `    def get(self, request): return None`,
        `class PublicCatalogApi(APIView):`,
        `    permission_classes = [AllowAny]`,
        `    def get(self, request): return None`,
        `class InvoiceViewSet(viewsets.ModelViewSet):`,
        `    pass`,
        `def admin_wrapped(request):`,
        `    return None`,
        `def inline_checked(request):`,
        `    if not request.user.is_authenticated:`,
        `        return HttpResponseForbidden()`,
        `    return None`,
        `def open_portal(request, slug):`,
        `    return None`,
      ].join("\n"),
      "myproj/urls.py": [
        `from django.contrib.auth.decorators import login_required`,
        `from django.urls import include, path, re_path`,
        `from rest_framework.routers import DefaultRouter`,
        `from . import views`,
        `router = DefaultRouter()`,
        `router.register("invoices", views.InvoiceViewSet)`,
        `urlpatterns = [`,
        `    path("ops/", views.OpsDashboardView.as_view()),`,
        `    path("broken-cbv/", views.BrokenCbv.as_view()),`,
        `    path("catalog/", views.PublicCatalogApi.as_view()),`,
        `    path("wrapped/", login_required(views.admin_wrapped)),`,
        `    path("inline/", views.inline_checked),`,
        `    path("api/", include(router.urls)),`,
        `]`,
        `urlpatterns += [`,
        `    re_path(r"^portal/(?P<slug>[a-z-]+)/$", views.open_portal),`,
        `]`,
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const byKey = new Map(map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]));

    // Cross-file LoginRequiredMixin inheritance
    const ops = byKey.get("ANY /ops");
    expect(ops?.guards).toContain("LoginRequiredMixin");
    expect(ops?.guard_status).toBe("resolved");

    // Broken local mixin -> unresolved_superclass_or_concern
    const broken = byKey.get("ANY /broken-cbv");
    expect(broken?.guards).toEqual([]);
    expect(broken?.guard_status).toBe("unresolved_dynamic");
    expect(broken?.guard_unresolved_reason).toBe("unresolved_superclass_or_concern");

    // AllowAny overrides DRF DEFAULT_PERMISSION_CLASSES -> verified_none
    const catalog = byKey.get("ANY /catalog");
    expect(catalog?.guards).toEqual([]);
    expect(catalog?.guard_status).toBe("verified_none");

    // DRF DefaultRouter expanded with inherited IsAuthenticated
    const invPost = byKey.get("POST /api/invoices");
    expect(invPost?.guards).toContain("permission_classes:IsAuthenticated");
    expect(invPost?.guard_status).toBe("resolved");
    expect(byKey.get("DELETE /api/invoices/{pk}")?.guard_status).toBe("resolved");

    // urls.py wrapper + inline auth check + re_path ^$ stripping
    expect(byKey.get("ANY /wrapped")?.guards).toContain("login_required");
    expect(byKey.get("ANY /wrapped")?.guard_status).toBe("resolved");
    expect(byKey.get("ANY /inline")?.guards).toContain("request.user.is_authenticated");
    expect(byKey.get("ANY /inline")?.guard_status).toBe("resolved");

    const portal = byKey.get("ANY /portal/{slug}");
    expect(portal).toBeDefined();
    expect(portal?.guards).toEqual([]);
    expect(portal?.guard_status).toBe("verified_none");
  });

  it("handles Django unparsed global MIDDLEWARE and Flask @login_required / @before_request hooks", async () => {
    const ws = makeTempDir("phase-c1-django-flask-");
    writeFiles(ws, {
      "dj/requirements.txt": "django==5.1.2\n",
      "dj/settings.py": `MIDDLEWARE = ["dj.mw.CustomAuthGateMiddleware"]\n`,
      "dj/views.py": `def home(request): return None\n`,
      "dj/urls.py": `from django.urls import path\nfrom . import views\nurlpatterns = [path("home/", views.home)]\n`,
      "fl/requirements.txt": "flask==3.0.3\n",
      "fl/app.py": [
        `from flask import Blueprint, Flask`,
        `app = Flask(__name__)`,
        `bp_guarded = Blueprint("g", __name__, url_prefix="/g")`,
        `bp_open = Blueprint("o", __name__, url_prefix="/o")`,
        `@bp_guarded.before_request`,
        `def mystery_hook():`,
        `    pass`,
        `@bp_guarded.get("/secret")`,
        `def secret(): return "s"`,
        `@bp_open.get("/health")`,
        `def open_health(): return "ok"`,
        `@bp_open.post("/protected")`,
        `@login_required`,
        `def protected_post(): return "p"`,
        `app.register_blueprint(bp_guarded)`,
        `app.register_blueprint(bp_open)`,
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const byKey = new Map(map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]));

    const djHome = byKey.get("ANY /home");
    expect(djHome?.guard_status).toBe("unresolved_dynamic");
    expect(djHome?.guard_unresolved_reason).toBe("global_filter_unparsed");

    const flSecret = byKey.get("GET /g/secret");
    expect(flSecret?.guard_status).toBe("unresolved_dynamic");
    expect(flSecret?.guard_unresolved_reason).toBe("global_filter_unparsed");

    const flOpen = byKey.get("GET /o/health");
    expect(flOpen?.guard_status).toBe("verified_none");

    const flProtected = byKey.get("POST /o/protected");
    expect(flProtected?.guards).toContain("login_required");
    expect(flProtected?.guard_status).toBe("resolved");
  });
});
