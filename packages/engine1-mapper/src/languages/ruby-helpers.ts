import type { Node } from "web-tree-sitter";
import type { ExtractedImport } from "../extractors/symbols.js";
import { sortUtf8 } from "../utils/determinism.js";
import type {
  ExtractedTypeRelation,
  SymbolAuthFact,
} from "./adapter.js";

export const RUBY_KNOWN_EXTERNAL_BASE_CLASSES = new Set([
  "ActionController::Base",
  "ActionController::API",
  "ActionController::Metal",
  "ActiveRecord::Base",
  "ApplicationRecord",
  "ActiveJob::Base",
  "ActionMailer::Base",
  "ActionCable::Channel::Base",
  "ActionCable::Connection::Base",
  "ActiveSupport::Concern",
  "DeviseController",
  "Devise::SessionsController",
  "Devise::RegistrationsController",
  "Devise::PasswordsController",
  "Devise::ConfirmationsController",
  "Devise::UnlocksController",
  "Devise::OmniauthCallbacksController",
  "DeviseTokenAuth::SessionsController",
  "DeviseTokenAuth::RegistrationsController",
  "DeviseTokenAuth::PasswordsController",
  "DeviseTokenAuth::ConfirmationsController",
  "DeviseTokenAuth::TokenValidationsController",
  "DeviseTokenAuth::OmniauthCallbacksController",
  "DeviseTokenAuth::Concerns::SetUserByToken",
  "Pundit::Authorization",
  "ActionController::Live",
  "AbstractController::Base",
]);

export const RUBY_SAFE_FRAMEWORK_CALLBACKS = new Set([
  "verify_authenticity_token",
  "protect_from_forgery",
  "set_locale",
  "switch_locale",
  "handle_with_exception",
  "track_session_activity",
  "render_hc_if_custom_domain",
  "ensure_html_format",
  "set_application_pack",
  "set_global_config",
  "set_dashboard_scripts",
  "ensure_installation_onboarding",
  "check_signup_enabled",
  "ensure_account_name",
  "validate_captcha",
  "respond_to",
  "layout",
]);

export interface RubyCallbackRule {
  kind: "before" | "prepend_before" | "skip_before" | "after" | "skip_after";
  tokens: string[];
  isLambda: boolean;
  only: Set<string> | null;
  except: Set<string> | null;
  ifCond: string | null;
  unlessCond: string | null;
  line: number;
}

export interface ParsedRubyControllerOrConcern {
  symbolId: string;
  filePath: string;
  qualifiedName: string;
  leafName: string;
  controllerRouteKey: string | null; // e.g. "api/v1/accounts"
  isModuleOrConcern: boolean;
  isDeviseController: boolean;
  superclassRef: string | null;
  includedConcerns: string[];
  callbacks: RubyCallbackRule[];
  methodBodyCalls: Map<string, Set<string>>;
  methodParams: Map<string, boolean>; // action -> uses JSON/form body
  methodMultipart: Map<string, boolean>;
}

export function unquoteRubyNodeText(node: Node): string | null {
  if (node.type === "simple_symbol") {
    return node.text.startsWith(":") ? node.text.slice(1) : node.text;
  }
  if (node.type === "hash_key_symbol") {
    return node.text.replace(/:$/, "");
  }
  if (node.type === "string") {
    if (node.namedChildren.some((c) => c?.type === "interpolation")) {
      return null;
    }
    const content = node.namedChildren
      .filter((c): c is Node => c !== null && c.type === "string_content")
      .map((c) => c.text)
      .join("");
    if (content.length > 0 || node.text === '""' || node.text === "''") {
      return content;
    }
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === '"' && b === '"') || (a === "'" && b === "'")) {
        return t.slice(1, -1);
      }
    }
  }
  return null;
}

export function extractRubyListArg(node: Node | undefined): string[] {
  if (!node) return [];
  const single = unquoteRubyNodeText(node);
  if (single !== null) return [single];
  if (node.type === "array") {
    const out: string[] = [];
    for (const c of node.namedChildren) {
      const v = c ? unquoteRubyNodeText(c) : null;
      if (v !== null) out.push(v);
    }
    return out;
  }
  if (node.type === "string_array" || node.type === "symbol_array") {
    return node.namedChildren
      .filter((c): c is Node => c !== null)
      .map((c) => c.text.trim())
      .filter(Boolean);
  }
  return [];
}

export function extractRubyArgsAndKwargs(argsNode: Node | null): {
  posArgs: Node[];
  pairs: Map<string, Node>;
} {
  const posArgs: Node[] = [];
  const pairs = new Map<string, Node>();
  if (!argsNode) return { posArgs, pairs };

  for (const child of argsNode.namedChildren) {
    if (!child) continue;
    if (child.type === "pair") {
      const kNode = child.childForFieldName("key");
      const vNode = child.childForFieldName("value");
      const k = kNode ? unquoteRubyNodeText(kNode) : null;
      if (k && vNode) pairs.set(k, vNode);
    } else if (child.type === "hash") {
      for (const p of child.namedChildren) {
        if (!p || p.type !== "pair") continue;
        const kNode = p.childForFieldName("key");
        const vNode = p.childForFieldName("value");
        const k = kNode ? unquoteRubyNodeText(kNode) : null;
        if (k && vNode) pairs.set(k, vNode);
      }
    } else {
      posArgs.push(child);
    }
  }
  return { posArgs, pairs };
}

function toRubySnakeCase(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

export function controllerConstToRouteKey(constName: string): string | null {
  if (!constName.endsWith("Controller")) return null;
  const trimmed = constName.replace(/Controller$/, "");
  if (!trimmed) return null;
  return trimmed
    .split("::")
    .map((seg) => toRubySnakeCase(seg))
    .join("/");
}

export function routeKeyToConstName(routeKey: string): string {
  return (
    routeKey
      .split("/")
      .filter(Boolean)
      .map((seg) =>
        seg
          .split("_")
          .filter(Boolean)
          .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
          .join(""),
      )
      .join("::") + "Controller"
  );
}

/**
 * Infers Zeitwerk autoload namespace from Rails directory layout when present
 * (e.g., `app/controllers/concerns/mfa_guard.rb` -> ``, `app/controllers/api/v1/accounts_controller.rb` -> `Api::V1`).
 */
export function inferZeitwerkNamespace(filePath: string): string | null {
  const norm = filePath.replace(/^\/+/, "");
  const m = /^(?:app\/(?:controllers\/concerns|models\/concerns|controllers|models|jobs|mailers|services|helpers|policies)|lib)\/(.+)\.rb$/.exec(
    norm,
  );
  if (!m || !m[1]) return "";
  const dir = m[1].includes("/") ? m[1].slice(0, m[1].lastIndexOf("/")) : "";
  if (!dir) return "";
  return dir
    .split("/")
    .filter(Boolean)
    .map((seg) =>
      seg
        .split("_")
        .filter(Boolean)
        .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
        .join(""),
    )
    .join("::");
}

function collectRubyModuleStack(node: Node): string[] {
  const stack: string[] = [];
  let cur: Node | null = node.parent;
  while (cur) {
    if (cur.type === "module" || cur.type === "class") {
      const n = cur.childForFieldName("name")?.text;
      if (n) stack.unshift(n.replace(/^::/, ""));
    }
    cur = cur.parent;
  }
  return stack;
}

export function isRubyBuiltInAuthCallback(name: string): boolean {
  const clean = name.replace(/^:/, "").trim();
  if (!clean) return false;
  if (RUBY_SAFE_FRAMEWORK_CALLBACKS.has(clean)) return false;
  if (/^authenticate_[a-z0-9_]+!?$/i.test(clean)) return true;
  if (/^doorkeeper_authorize!?$/i.test(clean)) return true;
  if (/^(?:require|ensure)_(?:user|admin|member|account|login|auth|authenticated|logged_in|signed_in|api_key|token|bearer)/i.test(clean)) {
    return true;
  }
  if (
    clean === "verify_authorized" ||
    clean === "verify_policy_scoped" ||
    clean === "check_authorization" ||
    clean === "check_admin_authorization?" ||
    clean === "authenticate_or_request_with_http_basic" ||
    clean === "authenticate_or_request_with_http_token" ||
    clean === "authenticate_with_http_basic" ||
    clean === "authenticate_with_http_token" ||
    clean === "http_basic_authenticate_with" ||
    clean === "login_required" ||
    clean === "require_login" ||
    clean === "authorize_request" ||
    clean === "authorize_user!"
  ) {
    return true;
  }
  return false;
}

function extractCallbackRuleFromCall(call: Node): RubyCallbackRule | null {
  const mName = call.childForFieldName("method")?.text ?? "";
  let kind: RubyCallbackRule["kind"] | null = null;
  if (mName === "before_action" || mName === "before_filter" || mName === "append_before_action") {
    kind = "before";
  } else if (mName === "prepend_before_action" || mName === "prepend_before_filter") {
    kind = "prepend_before";
  } else if (mName === "skip_before_action" || mName === "skip_before_filter") {
    kind = "skip_before";
  } else if (mName === "after_action" || mName === "after_filter") {
    kind = "after";
  } else if (mName === "skip_after_action" || mName === "skip_after_filter") {
    kind = "skip_after";
  } else if (mName === "http_basic_authenticate_with") {
    kind = "before";
  }
  if (!kind) return null;

  const argsNode = call.childForFieldName("arguments");
  const blockNode = call.childForFieldName("block") ?? call.childForFieldName("do_block");
  const { posArgs, pairs } = extractRubyArgsAndKwargs(argsNode);

  if (mName === "http_basic_authenticate_with") {
    const onlyList = extractRubyListArg(pairs.get("only"));
    const exceptList = extractRubyListArg(pairs.get("except"));
    return {
      kind: "before",
      tokens: ["http_basic_authenticate_with"],
      isLambda: false,
      only: onlyList.length > 0 ? new Set(onlyList) : null,
      except: exceptList.length > 0 ? new Set(exceptList) : null,
      ifCond: pairs.get("if") ? (unquoteRubyNodeText(pairs.get("if")!) ?? "<expr>") : null,
      unlessCond: pairs.get("unless")
        ? (unquoteRubyNodeText(pairs.get("unless")!) ?? "<expr>")
        : null,
      line: call.startPosition.row + 1,
    };
  }

  const tokens: string[] = [];
  let isLambda = Boolean(blockNode);
  for (const arg of posArgs) {
    const s = unquoteRubyNodeText(arg);
    if (s !== null) {
      tokens.push(s);
    } else if (
      arg.type === "lambda" ||
      arg.type === "block" ||
      arg.type === "call"
    ) {
      isLambda = true;
    }
  }

  const onlyList = extractRubyListArg(pairs.get("only"));
  const exceptList = extractRubyListArg(pairs.get("except"));
  const ifNode = pairs.get("if");
  const unlessNode = pairs.get("unless");
  const parseCond = (n: Node | undefined): string | null => {
    if (!n) return null;
    const sym = unquoteRubyNodeText(n);
    if (sym !== null) return sym;
    return n.text.replace(/\s+/g, " ").trim();
  };

  return {
    kind,
    tokens,
    isLambda,
    only: onlyList.length > 0 ? new Set(onlyList) : null,
    except: exceptList.length > 0 ? new Set(exceptList) : null,
    ifCond: parseCond(ifNode),
    unlessCond: parseCond(unlessNode),
    line: call.startPosition.row + 1,
  };
}

function getClassOrModuleDirectStatements(bodyNode: Node | null): Node[] {
  if (!bodyNode) return [];
  const out: Node[] = [];
  for (const child of bodyNode.namedChildren) {
    if (!child) continue;
    if (child.type === "call") {
      const mName = child.childForFieldName("method")?.text ?? "";
      // Unwrap `included do ... end` inside `ActiveSupport::Concern`
      if (mName === "included") {
        const blk = child.childForFieldName("block");
        const blkBody = blk?.childForFieldName("body");
        if (blkBody) {
          for (const inner of blkBody.namedChildren) {
            if (inner) out.push(inner);
          }
          continue;
        }
      }
      out.push(child);
    } else if (child.type === "body_statement") {
      for (const inner of child.namedChildren) {
        if (inner) out.push(inner);
      }
    }
  }
  return out;
}

export function extractRubyControllersAndRelations(
  rootNode: Node,
  filePath: string,
): {
  typeRelations: ExtractedTypeRelation[];
  controllers: ParsedRubyControllerOrConcern[];
  imports: ExtractedImport[];
  authFacts: SymbolAuthFact[];
} {
  const typeRelations: ExtractedTypeRelation[] = [];
  const controllers: ParsedRubyControllerOrConcern[] = [];
  const imports: ExtractedImport[] = [];
  const importSeen = new Set<string>();
  const authFacts: SymbolAuthFact[] = [];

  const addImport = (specifier: string, line: number): void => {
    const key = `${specifier}\0${line}`;
    if (importSeen.has(key)) return;
    importSeen.add(key);
    const leaf = specifier.split("::").pop() ?? specifier;
    imports.push({
      specifier,
      is_dynamic: false,
      kind: "named",
      imported_name: leaf,
      local_name: leaf,
      is_type_only: false,
      start_line: line,
      start_col: 0,
    });
  };

  for (const reqCall of rootNode.descendantsOfType("call")) {
    if (!reqCall) continue;
    const mName = reqCall.childForFieldName("method")?.text ?? "";
    if (mName === "require_relative" || mName === "require") {
      const { posArgs } = extractRubyArgsAndKwargs(reqCall.childForFieldName("arguments"));
      const s = posArgs[0] ? unquoteRubyNodeText(posArgs[0]) : null;
      if (s) addImport(s, reqCall.startPosition.row + 1);
    }
  }

  // Handle top-level `ApplicationController.include_mod_with('Concerns::...')` outside the class block
  const postClassConcernsByName = new Map<string, Array<{ ref: string; line: number }>>();
  for (const call of rootNode.descendantsOfType("call")) {
    if (!call) continue;
    const mName = call.childForFieldName("method")?.text ?? "";
    const recv = call.childForFieldName("receiver")?.text?.replace(/^::/, "") ?? "";
    if ((mName === "include_mod_with" || mName === "prepend_mod_with" || mName === "include" || mName === "prepend") && recv && /^[A-Z]/.test(recv)) {
      const { posArgs } = extractRubyArgsAndKwargs(call.childForFieldName("arguments"));
      for (const a of posArgs) {
        const s = a ? (unquoteRubyNodeText(a) ?? (/^[A-Z]/.test(a.text) ? a.text.replace(/^::/, "") : null)) : null;
        if (s) {
          const list = postClassConcernsByName.get(recv) ?? [];
          list.push({ ref: s, line: call.startPosition.row + 1 });
          postClassConcernsByName.set(recv, list);
        }
      }
    }
  }

  for (const container of rootNode.descendantsOfType(["class", "module"])) {
    if (!container) continue;
    const rawName = container.childForFieldName("name")?.text?.replace(/^::/, "");
    if (!rawName) continue;
    const stack = collectRubyModuleStack(container);
    const qualifiedName = stack.length > 0 ? [...stack, rawName].join("::") : rawName;
    const leafName = qualifiedName.split("::").pop() ?? qualifiedName;
    const symbolId = `${filePath}::${qualifiedName}`;
    const line = container.startPosition.row + 1;
    const isModule = container.type === "module";

    const superNode = container.childForFieldName("superclass");
    const superclassRef =
      superNode?.text?.replace(/^<\s*/, "").replace(/^::/, "").trim() || null;
    if (superclassRef) {
      typeRelations.push({
        child_symbol_id: symbolId,
        parent_ref: superclassRef,
        relation: "extends",
        file_path: filePath,
        start_line: line,
      });
      addImport(superclassRef, line);
    }

    const bodyNode = container.childForFieldName("body");
    const stmts = getClassOrModuleDirectStatements(bodyNode);
    const includedConcerns: string[] = [];
    const callbacks: RubyCallbackRule[] = [];

    for (const st of stmts) {
      if (st.type !== "call") continue;
      const mName = st.childForFieldName("method")?.text ?? "";
      const recv = st.childForFieldName("receiver");
      if (!recv && (mName === "include" || mName === "prepend")) {
        const { posArgs } = extractRubyArgsAndKwargs(st.childForFieldName("arguments"));
        for (const arg of posArgs) {
          const rawMod = arg.text?.replace(/^::/, "").trim();
          if (rawMod && /^[A-Z]/.test(rawMod)) {
            includedConcerns.push(rawMod);
            typeRelations.push({
              child_symbol_id: symbolId,
              parent_ref: rawMod,
              relation: "includes_concern",
              file_path: filePath,
              start_line: st.startPosition.row + 1,
            });
            addImport(rawMod, st.startPosition.row + 1);
          }
        }
        continue;
      }

      if (!recv) {
        const cb = extractCallbackRuleFromCall(st);
        if (cb) callbacks.push(cb);
      }
    }

    // Attach external `<Class>.include_mod_with('Concerns::...')`
    for (const extra of [
      ...(postClassConcernsByName.get(rawName) ?? []),
      ...(qualifiedName !== rawName ? (postClassConcernsByName.get(qualifiedName) ?? []) : []),
    ]) {
      includedConcerns.push(extra.ref);
      typeRelations.push({
        child_symbol_id: symbolId,
        parent_ref: extra.ref,
        relation: "includes_concern",
        file_path: filePath,
        start_line: extra.line,
      });
    }

    // Method body analysis for auth facts (`authenticate_access_token!`, `check_admin_authorization?`) + per-action calls
    const methodBodyCalls = new Map<string, Set<string>>();
    const methodParams = new Map<string, boolean>();
    const methodMultipart = new Map<string, boolean>();

    if (bodyNode) {
      for (const mNode of bodyNode.namedChildren) {
        if (!mNode || (mNode.type !== "method" && mNode.type !== "singleton_method")) continue;
        // Skip methods inside nested inner classes
        if (mNode.parent?.id !== bodyNode.id) continue;
        const mName = mNode.childForFieldName("name")?.text;
        if (!mName) continue;

        const mCalls = new Set<string>();
        const mText = mNode.text;
        const mBody = mNode.childForFieldName("body");
        if (mBody) {
          for (const c of mBody.descendantsOfType("call")) {
            if (!c) continue;
            const cName = c.childForFieldName("method")?.text;
            if (cName) mCalls.add(cName);
          }
          for (const id of mBody.descendantsOfType("identifier")) {
            if (id?.text) mCalls.add(id.text);
          }
        }
        methodBodyCalls.set(mName, mCalls);
        if (/params(?:\[|\.permit|\.require|\.slice)/.test(mText)) {
          methodParams.set(mName, true);
        }
        if (/has_one_attached|has_many_attached|multipart|Tempfile|ActionDispatch::Http::UploadedFile/.test(mText)) {
          methodMultipart.set(mName, true);
        }

        // Auth fact classification for helper methods used in `before_action :method_name`
        const hasCredRead =
          /\b(?:current_user|current_admin|current_member|request\.headers|request\.authorization|bearer_access_token|cookies\.encrypted|session\[|authenticate_with_http_token|authenticate_with_http_basic|JWT\.decode|decode_bearer_token|@access_token|@current_user|@resource|Current\.user)\b/.test(
            mText,
          ) || mCalls.has("authenticate_user!") || mCalls.has("authenticate_access_token!");

        const hasUnauthOutcome =
          /\b(?:render_unauthorized|NotAuthorizedError|UnauthorizedError|AuthenticationError|AccessDenied|status:\s*:(?:unauthorized|forbidden)|status:\s*(?:401|403)\b|head\s+:(?:unauthorized|forbidden)|redirect_to\s+[^\n]*(?:login|sign_in|session))\b/.test(
            mText,
          ) ||
          mCalls.has("authenticate_user!") ||
          mCalls.has("authenticate_access_token!") ||
          mCalls.has("doorkeeper_authorize!");

        // Ignore passive getters (`@user ||= current_user`, `return false unless ...`) that never reject HTTP requests
        const isPassivePredicate = mName.endsWith("?") && !/\braise\b|\brender\b|\bhead\b|\bredirect_to\b/.test(mText);

        const depRefs = sortUtf8(
          [...mCalls].filter(
            (c) =>
              c !== mName &&
              (isRubyBuiltInAuthCallback(c) ||
                /^(?:ensure|check|validate|authenticate|authorize|verify)_/.test(c)),
          ),
        );

        if (!isPassivePredicate && hasCredRead && hasUnauthOutcome) {
          authFacts.push({
            symbol_id: `${filePath}::${qualifiedName}.${mName}`,
            has_cred_read: true,
            has_unauth_outcome: true,
            ...(depRefs.length > 0 ? { dep_refs: depRefs } : {}),
          });
          // Also register short helper symbol id for concern/mixin lookups
          authFacts.push({
            symbol_id: `${filePath}::${mName}`,
            has_cred_read: true,
            has_unauth_outcome: true,
            ...(depRefs.length > 0 ? { dep_refs: depRefs } : {}),
          });
        } else if (depRefs.length > 0 && !isPassivePredicate && !mName.endsWith("?")) {
          authFacts.push({
            symbol_id: `${filePath}::${qualifiedName}.${mName}`,
            ...(depRefs.length > 0 ? { dep_refs: depRefs } : {}),
          });
        }
      }
    }

    const isController =
      leafName.endsWith("Controller") ||
      filePath.includes("controllers/");
    const routeKey = controllerConstToRouteKey(qualifiedName);
    const isDeviseController =
      filePath.includes("devise") ||
      qualifiedName.includes("Devise") ||
      (superclassRef ? superclassRef.includes("Devise") : false);

    if (isController || isModule || callbacks.length > 0 || includedConcerns.length > 0) {
      controllers.push({
        symbolId,
        filePath,
        qualifiedName,
        leafName,
        controllerRouteKey: routeKey,
        isModuleOrConcern: isModule,
        isDeviseController,
        superclassRef,
        includedConcerns: sortUtf8([...new Set(includedConcerns)]),
        callbacks,
        methodBodyCalls,
        methodParams,
        methodMultipart,
      });
    }
  }

  return { typeRelations, controllers, imports, authFacts };
}
