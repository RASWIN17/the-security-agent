import type { ImportAliasRow, UnresolvedImportRow } from "../cache.js";
import type {
  ExtractedCallSite,
  ExtractedImport,
  ExtractedSymbol,
} from "../extractors/symbols.js";
import type {
  ExtractedNamespaceDecl,
  ExtractedTypeRelation,
  ExtractedValueAlias,
} from "../languages/adapter.js";
import type { CallEdge, CallEdgeConfidence } from "../resolver.js";
import { sortUtf8, utf8Compare } from "../utils/determinism.js";

export const MAX_CALL_DEPTH = 8;
export const MAX_INHERITANCE_DEPTH = 12;
export const MAX_ALIAS_DEPTH = 8;
export const MAX_AMBIGUOUS_TARGETS = 4;

/**
 * Known external framework base classes / traits / interfaces that live outside
 * user repositories and therefore do not indicate a missing local superclass.
 */
const EXTERNAL_FRAMEWORK_BASE_TYPES = new Set<string>([
  // Ruby on Rails
  "ActionController::Base",
  "ActionController::API",
  "ActionController::Metal",
  "ActiveRecord::Base",
  "ActiveJob::Base",
  "ActionMailer::Base",
  "ActionCable::Channel::Base",
  "ActionCable::Connection::Base",
  "ActiveSupport::Concern",
  // Python (FastAPI / Django / Flask / SQLAlchemy)
  "BaseModel",
  "BaseSettings",
  "SQLModel",
  "DeclarativeBase",
  "Model",
  "models.Model",
  "APIView",
  "ViewSet",
  "ModelViewSet",
  "ReadOnlyModelViewSet",
  "GenericAPIView",
  "View",
  "TemplateView",
  "FormView",
  "Exception",
  "object",
  "Enum",
  "str",
  "int",
  // Java / Spring
  "Object",
  "RuntimeException",
  "Exception",
  "JpaRepository",
  "CrudRepository",
  "PagingAndSortingRepository",
  "OncePerRequestFilter",
  "HttpServlet",
  // C# / ASP.NET Core
  "Controller",
  "ControllerBase",
  "DbContext",
  "BackgroundService",
  "Hub",
  // PHP / Laravel
  "Illuminate\\Routing\\Controller",
  "Illuminate\\Database\\Eloquent\\Model",
  "Illuminate\\Foundation\\Http\\FormRequest",
  "Model",
  "Eloquent",
  "Authenticatable",
]);

export interface SymbolFileContribution {
  file_path: string;
  symbols: readonly ExtractedSymbol[];
  imports?: readonly ExtractedImport[];
  call_sites?: readonly ExtractedCallSite[];
  type_relations?: readonly ExtractedTypeRelation[];
  value_aliases?: readonly ExtractedValueAlias[];
  namespace_decl?: ExtractedNamespaceDecl;
  /**
   * Set to `false` when `existing_call_edges` already contains this file's call
   * graph edges (e.g. `resolver.ts` `buildCallGraph` for JS/TS). Defaults to `true`.
   */
  generate_call_edges?: boolean;
  symbol_auth_facts?: ReadonlyMap<
    string,
    {
      auth_primitive?: string;
      has_cred_read?: boolean;
      has_unauth_outcome?: boolean;
      dep_refs?: readonly string[];
    }
  >;
}

export interface AmbiguousDispatchSkip {
  caller_symbol_id: string;
  src_path: string;
  call_expression: string;
  start_line: number;
  candidate_count: number;
}

export interface ResolvedSymbolMatch {
  symbol_id: string;
  file_path: string;
  confidence: CallEdgeConfidence;
}

export interface InheritanceResolution {
  ancestors: ResolvedSymbolMatch[];
  has_unresolved_ancestor: boolean;
  unresolved_refs: string[];
}

export type DependencyAuthRole =
  | {
      role: "auth_guard";
      guards: string[];
      confidence: "resolved" | "heuristic";
    }
  | {
      role: "non_auth_resource";
      guards: [];
    }
  | {
      role: "unresolved_dynamic";
      reason: "unresolved_import" | "ambiguous_dispatch";
      guards: [];
    };

export interface BoundedTraceResult {
  visited_symbols: string[];
  crossed_ambiguous_edge: boolean;
  hit_depth_limit: boolean;
}

export interface WorkspaceSymbolIndexInput {
  contributions: readonly SymbolFileContribution[];
  import_aliases?: readonly ImportAliasRow[];
  unresolved_imports?: readonly UnresolvedImportRow[];
  existing_call_edges?: readonly CallEdge[];
  config_guard_names?: ReadonlySet<string>;
}

function splitQualifiedLeaf(ref: string): string {
  const clean = ref.trim().replace(/^::|^\\/, "");
  const parts = clean.split(/::|\\|\.|#/);
  return parts[parts.length - 1] ?? clean;
}

function normalizeNamespaceKey(ns: string, name: string): string {
  const cleanNs = ns.trim().replace(/^::|^\\|::$|\\$/g, "").replace(/\\/g, "::").replace(/\./g, "::");
  const cleanName = name.trim().replace(/^::|^\\/g, "").replace(/\\/g, "::").replace(/\./g, "::");
  return cleanNs ? `${cleanNs}::${cleanName}` : cleanName;
}

/**
 * Language-agnostic cross-file symbol, inheritance, value-alias, DI-interface,
 * and bounded confidence-labeled call-graph index shared across all 8 languages.
 */
export class WorkspaceSymbolIndex {
  private readonly symbolById = new Map<
    string,
    { sym: ExtractedSymbol; file_path: string }
  >();
  private readonly symbolsByFile = new Map<string, ExtractedSymbol[]>();
  private readonly symbolsByFileAndName = new Map<
    string,
    Map<string, ExtractedSymbol[]>
  >();
  private readonly symbolsByNamespaceQual = new Map<string, ExtractedSymbol[]>();
  private readonly symbolsByShortName = new Map<string, ExtractedSymbol[]>();
  private readonly symbolFileById = new Map<string, string>();
  private readonly methodsByOwnerId = new Map<
    string,
    Map<string, ExtractedSymbol>
  >();
  private readonly implementorsByInterfaceName = new Map<string, string[]>();
  private readonly typeRelationsByChildId = new Map<
    string,
    ExtractedTypeRelation[]
  >();
  private readonly valueAliasesByFileAndName = new Map<
    string,
    Map<string, ExtractedValueAlias>
  >();
  private readonly valueAliasById = new Map<string, ExtractedValueAlias>();
  private readonly valueAliasesByShortName = new Map<
    string,
    ExtractedValueAlias[]
  >();
  private readonly namespaceByFile = new Map<string, ExtractedNamespaceDecl>();
  private readonly importAliasesByFile = new Map<
    string,
    Map<string, ImportAliasRow>
  >();
  private readonly unresolvedLocalNamesByFile = new Map<string, Set<string>>();
  private readonly unresolvedSpecifiersByFile = new Map<string, Set<string>>();
  private readonly authFactsBySymbolId = new Map<
    string,
    {
      auth_primitive?: string;
      has_cred_read?: boolean;
      has_unauth_outcome?: boolean;
      dep_refs?: readonly string[];
    }
  >();
  private readonly configGuardNames: ReadonlySet<string>;
  private readonly contributions: readonly SymbolFileContribution[];
  private readonly existingCallEdges: readonly CallEdge[];

  private builtAdapterEdges: CallEdge[] | null = null;
  private builtAmbiguousSkips: AmbiguousDispatchSkip[] | null = null;
  private mergedOutgoingByCaller: Map<string, CallEdge[]> | null = null;

  constructor(input: WorkspaceSymbolIndexInput) {
    this.contributions = [...input.contributions].sort((a, b) =>
      utf8Compare(a.file_path, b.file_path),
    );
    this.existingCallEdges = input.existing_call_edges ?? [];
    this.configGuardNames = input.config_guard_names ?? new Set();

    for (const alias of input.import_aliases ?? []) {
      let byLocal = this.importAliasesByFile.get(alias.src_path);
      if (!byLocal) {
        byLocal = new Map();
        this.importAliasesByFile.set(alias.src_path, byLocal);
      }
      byLocal.set(alias.local_name, alias);
    }

    const unresSpecsByFile = new Map<string, Set<string>>();
    for (const u of input.unresolved_imports ?? []) {
      let set = unresSpecsByFile.get(u.src_path);
      if (!set) {
        set = new Set();
        unresSpecsByFile.set(u.src_path, set);
      }
      set.add(u.specifier);
    }
    this.unresolvedSpecifiersByFile = unresSpecsByFile;

    // Pass 1: Index all symbols, namespaces, value aliases, and unresolved local bindings
    for (const contrib of this.contributions) {
      const fp = contrib.file_path;
      if (contrib.namespace_decl) {
        this.namespaceByFile.set(fp, contrib.namespace_decl);
      }
      if (contrib.symbol_auth_facts) {
        for (const [sid, facts] of contrib.symbol_auth_facts.entries()) {
          this.authFactsBySymbolId.set(sid, facts);
        }
      }

      const unresSpecs = unresSpecsByFile.get(fp);
      if (unresSpecs && contrib.imports) {
        const localUnres = new Set<string>();
        for (const imp of contrib.imports) {
          if (imp.specifier && unresSpecs.has(imp.specifier)) {
            if (imp.local_name) localUnres.add(imp.local_name);
            if (imp.imported_name && imp.imported_name !== "*") {
              localUnres.add(imp.imported_name);
            }
          }
        }
        if (localUnres.size > 0) {
          this.unresolvedLocalNamesByFile.set(fp, localUnres);
        }
      }

      const sortedSyms = [...contrib.symbols].sort((a, b) =>
        utf8Compare(a.symbol_id, b.symbol_id),
      );
      this.symbolsByFile.set(fp, sortedSyms);

      const byName = new Map<string, ExtractedSymbol[]>();
      const ns = contrib.namespace_decl?.package_or_namespace ?? "";

      const classByQualInFile = new Map<string, string>();
      for (const sym of sortedSyms) {
        this.symbolById.set(sym.symbol_id, { sym, file_path: fp });
        this.symbolFileById.set(sym.symbol_id, fp);

        for (const key of new Set([sym.name, sym.qualified_name])) {
          let arr = byName.get(key);
          if (!arr) {
            arr = [];
            byName.set(key, arr);
          }
          arr.push(sym);
        }

        if (sym.kind !== "method") {
          let shortArr = this.symbolsByShortName.get(sym.name);
          if (!shortArr) {
            shortArr = [];
            this.symbolsByShortName.set(sym.name, shortArr);
          }
          shortArr.push(sym);
        }

        const nsQual = normalizeNamespaceKey(ns, sym.qualified_name);
        let nsArr = this.symbolsByNamespaceQual.get(nsQual);
        if (!nsArr) {
          nsArr = [];
          this.symbolsByNamespaceQual.set(nsQual, nsArr);
        }
        nsArr.push(sym);

        if (
          sym.kind === "class" ||
          sym.kind === "struct" ||
          sym.kind === "interface"
        ) {
          classByQualInFile.set(sym.qualified_name, sym.symbol_id);
          if (!this.methodsByOwnerId.has(sym.symbol_id)) {
            this.methodsByOwnerId.set(sym.symbol_id, new Map());
          }
        }
      }
      this.symbolsByFileAndName.set(fp, byName);

      // Attach methods to owning class/struct/interface
      for (const sym of sortedSyms) {
        if (sym.kind !== "method") continue;
        const dotIdx = Math.max(
          sym.qualified_name.lastIndexOf("."),
          sym.qualified_name.lastIndexOf("#"),
          sym.qualified_name.lastIndexOf("::"),
        );
        if (dotIdx <= 0) continue;
        const ownerQual = sym.qualified_name
          .slice(0, dotIdx)
          .replace(/:$/, "");
        const ownerId = classByQualInFile.get(ownerQual);
        if (ownerId) {
          this.methodsByOwnerId.get(ownerId)?.set(sym.name, sym);
        }
      }

      // Index value aliases (`CurrentUser = Annotated[...]`, middleware aliases, etc.)
      if (contrib.value_aliases && contrib.value_aliases.length > 0) {
        let vaMap = this.valueAliasesByFileAndName.get(fp);
        if (!vaMap) {
          vaMap = new Map();
          this.valueAliasesByFileAndName.set(fp, vaMap);
        }
        for (const va of contrib.value_aliases) {
          vaMap.set(va.name, va);
          this.valueAliasById.set(va.symbol_id, va);
          let list = this.valueAliasesByShortName.get(va.name);
          if (!list) {
            list = [];
            this.valueAliasesByShortName.set(va.name, list);
          }
          list.push(va);
        }
      }

      // Index type relations (`extends`, `implements`, `includes_concern`, `trait_impl`)
      if (contrib.type_relations && contrib.type_relations.length > 0) {
        for (const rel of contrib.type_relations) {
          let list = this.typeRelationsByChildId.get(rel.child_symbol_id);
          if (!list) {
            list = [];
            this.typeRelationsByChildId.set(rel.child_symbol_id, list);
          }
          list.push(rel);
        }
      }
    }

    // Pass 2: Build interface/trait -> concrete implementor index for DI resolution
    for (const [childId, rels] of this.typeRelationsByChildId.entries()) {
      for (const rel of rels) {
        if (rel.relation !== "implements" && rel.relation !== "trait_impl") {
          continue;
        }
        const leaf = splitQualifiedLeaf(rel.parent_ref);
        for (const key of new Set([rel.parent_ref.trim(), leaf])) {
          let impls = this.implementorsByInterfaceName.get(key);
          if (!impls) {
            impls = [];
            this.implementorsByInterfaceName.set(key, impls);
          }
          if (!impls.includes(childId)) {
            impls.push(childId);
          }
        }
      }
    }
    for (const [k, impls] of this.implementorsByInterfaceName.entries()) {
      this.implementorsByInterfaceName.set(k, sortUtf8(impls));
    }
  }

  public isUnresolvedLocalImport(filePath: string, identifier: string): boolean {
    const base = identifier.split(/[.:\\]/)[0] ?? identifier;
    return this.unresolvedLocalNamesByFile.get(filePath)?.has(base) ?? false;
  }

  /**
   * Resolves a type, function, or module reference from `fromFilePath` with
   * explicit confidence (`"resolved"` for lexical/explicit import, `"heuristic"`
   * for unique autoload/namespace match, `"ambiguous"` for 2..4 matches).
   */
  public resolveSymbolReference(
    fromFilePath: string,
    rawRef: string,
  ): { matches: ResolvedSymbolMatch[]; tooManyCandidates: boolean } {
    const cleanRef = rawRef.trim();
    if (!cleanRef) return { matches: [], tooManyCandidates: false };

    // 1. Same-file lexical lookup (`resolved`)
    const sameFileHits = this.symbolsByFileAndName.get(fromFilePath)?.get(cleanRef);
    if (sameFileHits && sameFileHits.length === 1) {
      return {
        matches: [
          {
            symbol_id: sameFileHits[0]!.symbol_id,
            file_path: fromFilePath,
            confidence: "resolved",
          },
        ],
        tooManyCandidates: false,
      };
    }

    // 2. Explicit resolved `import_aliases` lookup (`resolved`)
    const fileAliases = this.importAliasesByFile.get(fromFilePath);
    if (fileAliases) {
      const dotIdx = cleanRef.indexOf(".");
      if (dotIdx > 0) {
        const modLocal = cleanRef.slice(0, dotIdx);
        const memberName = cleanRef.slice(dotIdx + 1);
        const alias = fileAliases.get(modLocal);
        if (alias) {
          const dstHits =
            this.symbolsByFileAndName.get(alias.dst_path)?.get(memberName) ?? [];
          if (dstHits.length === 1) {
            return {
              matches: [
                {
                  symbol_id: dstHits[0]!.symbol_id,
                  file_path: alias.dst_path,
                  confidence: "resolved",
                },
              ],
              tooManyCandidates: false,
            };
          }
        }
      } else {
        const alias = fileAliases.get(cleanRef);
        if (alias) {
          const targetName =
            alias.imported_name === "*" || alias.imported_name === "default"
              ? cleanRef
              : alias.imported_name;
          const dstHits =
            this.symbolsByFileAndName.get(alias.dst_path)?.get(targetName) ?? [];
          if (dstHits.length === 1) {
            return {
              matches: [
                {
                  symbol_id: dstHits[0]!.symbol_id,
                  file_path: alias.dst_path,
                  confidence: "resolved",
                },
              ],
              tooManyCandidates: false,
            };
          }
        }
      }
    }

    // 3. Fully-qualified or same-namespace lookup (`heuristic`)
    const ownNs = this.namespaceByFile.get(fromFilePath)?.package_or_namespace ?? "";
    for (const candidateNsKey of [
      normalizeNamespaceKey("", cleanRef),
      ...(ownNs ? [normalizeNamespaceKey(ownNs, cleanRef)] : []),
    ]) {
      const nsHits = this.symbolsByNamespaceQual.get(candidateNsKey);
      if (nsHits && nsHits.length > 0) {
        if (nsHits.length === 1) {
          const hit = nsHits[0]!;
          return {
            matches: [
              {
                symbol_id: hit.symbol_id,
                file_path: this.symbolFileById.get(hit.symbol_id) ?? fromFilePath,
                confidence: "heuristic",
              },
            ],
            tooManyCandidates: false,
          };
        }
        if (nsHits.length <= MAX_AMBIGUOUS_TARGETS) {
          return {
            matches: nsHits.map((h) => ({
              symbol_id: h.symbol_id,
              file_path: this.symbolFileById.get(h.symbol_id) ?? fromFilePath,
              confidence: "ambiguous",
            })),
            tooManyCandidates: false,
          };
        }
        return { matches: [], tooManyCandidates: true };
      }
    }

    // 4. Autoload convention / short-name fallback (`heuristic` if unique, `ambiguous` if 2..4)
    const leaf = splitQualifiedLeaf(cleanRef);
    const shortHits = this.symbolsByShortName.get(leaf) ?? [];
    if (shortHits.length === 1) {
      const hit = shortHits[0]!;
      return {
        matches: [
          {
            symbol_id: hit.symbol_id,
            file_path: this.symbolFileById.get(hit.symbol_id) ?? fromFilePath,
            confidence: "heuristic",
          },
        ],
        tooManyCandidates: false,
      };
    }
    if (shortHits.length >= 2 && shortHits.length <= MAX_AMBIGUOUS_TARGETS) {
      return {
        matches: shortHits.map((h) => ({
          symbol_id: h.symbol_id,
          file_path: this.symbolFileById.get(h.symbol_id) ?? fromFilePath,
          confidence: "ambiguous",
        })),
        tooManyCandidates: false,
      };
    }
    if (shortHits.length > MAX_AMBIGUOUS_TARGETS) {
      return { matches: [], tooManyCandidates: true };
    }

    return { matches: [], tooManyCandidates: false };
  }

  /**
   * Resolves the transitive superclass / mixin / concern / interface hierarchy
   * for `classSymbolId` with cycle protection (`MAX_INHERITANCE_DEPTH`).
   */
  public resolveInheritanceChain(classSymbolId: string): InheritanceResolution {
    const ancestors: ResolvedSymbolMatch[] = [];
    const unresolvedRefs = new Set<string>();
    const visited = new Set<string>([classSymbolId]);
    const queue: Array<{ symId: string; depth: number }> = [
      { symId: classSymbolId, depth: 0 },
    ];

    while (queue.length > 0) {
      const cur = queue.shift()!;
      if (cur.depth >= MAX_INHERITANCE_DEPTH) continue;
      const rels = this.typeRelationsByChildId.get(cur.symId) ?? [];
      const curFile = this.symbolFileById.get(cur.symId) ?? "";

      for (const rel of rels) {
        const refTrimmed = rel.parent_ref.trim();
        const leaf = splitQualifiedLeaf(refTrimmed);
        if (this.isUnresolvedLocalImport(curFile, refTrimmed)) {
          unresolvedRefs.add(refTrimmed);
          continue;
        }
        const isQualifiedRef =
          refTrimmed.includes("::") ||
          refTrimmed.includes("\\") ||
          refTrimmed.includes(".");
        if (isQualifiedRef && EXTERNAL_FRAMEWORK_BASE_TYPES.has(refTrimmed)) {
          continue;
        }
        const resolved = this.resolveSymbolReference(curFile, refTrimmed);
        if (resolved.matches.length === 0) {
          if (
            EXTERNAL_FRAMEWORK_BASE_TYPES.has(refTrimmed) ||
            (!resolved.tooManyCandidates && EXTERNAL_FRAMEWORK_BASE_TYPES.has(leaf))
          ) {
            continue;
          }
          unresolvedRefs.add(refTrimmed);
          continue;
        }
        if (resolved.matches.some((m) => m.confidence === "ambiguous")) {
          unresolvedRefs.add(refTrimmed);
          continue;
        }
        for (const m of resolved.matches) {
          if (!visited.has(m.symbol_id)) {
            visited.add(m.symbol_id);
            ancestors.push(m);
            queue.push({ symId: m.symbol_id, depth: cur.depth + 1 });
          }
        }
      }
    }

    return {
      ancestors,
      has_unresolved_ancestor: unresolvedRefs.size > 0,
      unresolved_refs: sortUtf8([...unresolvedRefs]),
    };
  }

  private resolveValueAliasInFile(
    fromFilePath: string,
    rawRef: string,
  ): {
    alias: ExtractedValueAlias | null;
    confidence: "resolved" | "heuristic";
    ambiguous: boolean;
  } {
    const clean = rawRef.trim();
    const localHit = this.valueAliasesByFileAndName.get(fromFilePath)?.get(clean);
    if (localHit) {
      return { alias: localHit, confidence: "resolved", ambiguous: false };
    }

    const fileAliases = this.importAliasesByFile.get(fromFilePath);
    if (fileAliases) {
      const dotIdx = clean.indexOf(".");
      if (dotIdx > 0) {
        const modLocal = clean.slice(0, dotIdx);
        const memberName = clean.slice(dotIdx + 1);
        const imp = fileAliases.get(modLocal);
        if (imp) {
          const hit = this.valueAliasesByFileAndName
            .get(imp.dst_path)
            ?.get(memberName);
          if (hit) {
            return { alias: hit, confidence: "resolved", ambiguous: false };
          }
        }
      } else {
        const imp = fileAliases.get(clean);
        if (imp) {
          const targetName =
            imp.imported_name === "*" || imp.imported_name === "default"
              ? clean
              : imp.imported_name;
          const hit = this.valueAliasesByFileAndName
            .get(imp.dst_path)
            ?.get(targetName);
          if (hit) {
            return { alias: hit, confidence: "resolved", ambiguous: false };
          }
        }
      }
    }

    const leaf = splitQualifiedLeaf(clean);
    const shortList = (this.valueAliasesByShortName.get(leaf) ?? []).filter(
      (va) => va.exported,
    );
    if (shortList.length === 1) {
      return { alias: shortList[0]!, confidence: "heuristic", ambiguous: false };
    }
    if (shortList.length > 1) {
      return { alias: null, confidence: "heuristic", ambiguous: true };
    }
    return { alias: null, confidence: "resolved", ambiguous: false };
  }

  /**
   * Discriminates auth-guard dependencies (e.g. FastAPI `CurrentUser ->
   * Annotated[User, Depends(get_current_user)] -> TokenDep -> OAuth2PasswordBearer`)
   * from non-auth resource dependencies (e.g. `SessionDep -> Depends(get_db)`
   * or Rocket `DbConn` / `ClientIp`). Never marks ambiguous or unresolved chains
   * as guarded.
   */
  public classifyDependencyAuthRole(
    fromFilePath: string,
    rawRef: string,
  ): DependencyAuthRole {
    const guards = new Set<string>();
    let confidence: "resolved" | "heuristic" = "resolved";
    let sawUnresolvedImport = false;
    let sawAmbiguous = false;

    const visitedKeys = new Set<string>();
    const visit = (curFile: string, ref: string, depth: number): void => {
      if (depth > MAX_ALIAS_DEPTH) return;
      const trimmed = ref.trim();
      if (!trimmed) return;
      const visitKey = `${curFile}\0${trimmed}`;
      if (visitedKeys.has(visitKey)) return;
      visitedKeys.add(visitKey);

      const leaf = splitQualifiedLeaf(trimmed);
      if (this.configGuardNames.has(trimmed) || this.configGuardNames.has(leaf)) {
        guards.add(leaf);
        return;
      }

      if (this.isUnresolvedLocalImport(curFile, trimmed)) {
        sawUnresolvedImport = true;
        return;
      }

      // 1. Check value alias (`Annotated`, middleware alias, const auth scheme)
      const vaRes = this.resolveValueAliasInFile(curFile, trimmed);
      if (vaRes.ambiguous) {
        sawAmbiguous = true;
        return;
      }
      if (vaRes.alias) {
        if (vaRes.confidence === "heuristic") confidence = "heuristic";
        const va = vaRes.alias;
        if (va.auth_primitive) {
          guards.add(va.name);
        } else if (va.has_cred_read && va.has_unauth_outcome) {
          guards.add(va.name);
        }
        for (const subRef of va.target_refs) {
          visit(va.file_path, subRef, depth + 1);
        }
        return;
      }

      // 2. Check function / class / extractor symbol
      const symRes = this.resolveSymbolReference(curFile, trimmed);
      if (
        symRes.tooManyCandidates ||
        symRes.matches.some((m) => m.confidence === "ambiguous")
      ) {
        sawAmbiguous = true;
        return;
      }
      if (symRes.matches.length === 1) {
        const match = symRes.matches[0]!;
        if (match.confidence === "heuristic") confidence = "heuristic";
        const facts = this.authFactsBySymbolId.get(match.symbol_id);
        const symName = this.symbolById.get(match.symbol_id)?.sym.name ?? leaf;
        if (facts?.auth_primitive) {
          guards.add(symName);
        } else if (facts?.has_cred_read && facts?.has_unauth_outcome) {
          guards.add(symName);
        }
        // Also follow outgoing `"resolved"` / `"heuristic"` call/dependency edges from this symbol
        const vaForSym = this.valueAliasById.get(match.symbol_id);
        if (vaForSym) {
          for (const subRef of vaForSym.target_refs) {
            visit(match.file_path, subRef, depth + 1);
          }
        }
        if (facts?.dep_refs) {
          for (const depRef of facts.dep_refs) {
            visit(match.file_path, depRef, depth + 1);
          }
        }
        for (const edge of this.getOutgoingEdges(match.symbol_id)) {
          if (edge.confidence === "ambiguous") {
            sawAmbiguous = true;
            continue;
          }
          if (edge.confidence === "heuristic") confidence = "heuristic";
          const calleeSym = this.symbolById.get(edge.callee_symbol_id);
          if (calleeSym) {
            visit(calleeSym.file_path, calleeSym.sym.name, depth + 1);
          }
        }
      }
    };

    visit(fromFilePath, rawRef, 0);

    if (guards.size > 0) {
      return {
        role: "auth_guard",
        guards: sortUtf8([...guards]),
        confidence,
      };
    }
    if (sawUnresolvedImport) {
      return {
        role: "unresolved_dynamic",
        reason: "unresolved_import",
        guards: [],
      };
    }
    if (sawAmbiguous) {
      return {
        role: "unresolved_dynamic",
        reason: "ambiguous_dispatch",
        guards: [],
      };
    }
    return {
      role: "non_auth_resource",
      guards: [],
    };
  }

  private resolveMethodAcrossHierarchy(
    ownerClassId: string,
    methodName: string,
  ): ResolvedSymbolMatch | null {
    const direct = this.methodsByOwnerId.get(ownerClassId)?.get(methodName);
    if (direct) {
      return {
        symbol_id: direct.symbol_id,
        file_path: this.symbolFileById.get(direct.symbol_id) ?? "",
        confidence: "resolved",
      };
    }
    const chain = this.resolveInheritanceChain(ownerClassId);
    for (const anc of chain.ancestors) {
      const m = this.methodsByOwnerId.get(anc.symbol_id)?.get(methodName);
      if (m) {
        return {
          symbol_id: m.symbol_id,
          file_path: anc.file_path,
          confidence: anc.confidence,
        };
      }
    }
    return null;
  }

  /**
   * Builds confidence-labeled `CallEdge[]` from adapter `call_sites[]` with
   * strict anti-explosion capping (`MAX_AMBIGUOUS_TARGETS = 4`).
   */
  public buildAdapterCallEdges(): {
    edges: CallEdge[];
    ambiguous_dispatches_skipped: AmbiguousDispatchSkip[];
  } {
    if (this.builtAdapterEdges && this.builtAmbiguousSkips) {
      return {
        edges: this.builtAdapterEdges,
        ambiguous_dispatches_skipped: this.builtAmbiguousSkips,
      };
    }

    const edges: CallEdge[] = [];
    const skipped: AmbiguousDispatchSkip[] = [];
    const dedup = new Set<string>();
    for (const e of this.existingCallEdges) {
      dedup.add(
        `${e.caller_symbol_id}\0${e.callee_symbol_id}\0${e.start_line}\0${e.start_col}\0${e.call_expression}`,
      );
    }

    const pushEdge = (edge: CallEdge): void => {
      if (edge.caller_symbol_id === edge.callee_symbol_id) return;
      const key = `${edge.caller_symbol_id}\0${edge.callee_symbol_id}\0${edge.start_line}\0${edge.start_col}\0${edge.call_expression}`;
      if (dedup.has(key)) return;
      dedup.add(key);
      edges.push(edge);
    };

    for (const contrib of this.contributions) {
      if (contrib.generate_call_edges === false) continue;
      if (!contrib.call_sites || contrib.call_sites.length === 0) continue;
      const fp = contrib.file_path;

      // Map method symbol_id -> owning class symbol_id in this file
      const ownerClassByMethodId = new Map<string, string>();
      for (const [ownerId, mMap] of this.methodsByOwnerId.entries()) {
        if (this.symbolFileById.get(ownerId) !== fp) continue;
        for (const mSym of mMap.values()) {
          ownerClassByMethodId.set(mSym.symbol_id, ownerId);
        }
      }

      for (const cs of contrib.call_sites) {
        const callerId = cs.enclosing_symbol_id ?? `${fp}::<module>`;
        const methodOrFn = cs.property ?? cs.callee;
        const receiver = cs.receiver;

        // Case 1: `self` / `this` / `$this` / `super` or bare call inside an owning class
        const enclosingClassId = ownerClassByMethodId.get(callerId) ?? null;
        if (
          enclosingClassId &&
          (receiver === "self" ||
            receiver === "this" ||
            receiver === "$this" ||
            receiver === "cls" ||
            receiver === "super" ||
            receiver === null)
        ) {
          if (receiver === "super") {
            const chain = this.resolveInheritanceChain(enclosingClassId);
            for (const anc of chain.ancestors) {
              const superMethod = this.methodsByOwnerId
                .get(anc.symbol_id)
                ?.get(methodOrFn);
              if (superMethod) {
                pushEdge({
                  caller_symbol_id: callerId,
                  callee_symbol_id: superMethod.symbol_id,
                  src_path: fp,
                  dst_path: anc.file_path,
                  call_expression: cs.callee,
                  start_line: cs.start_line,
                  start_col: cs.start_col,
                  confidence: anc.confidence,
                });
                break;
              }
            }
            continue;
          }
          const hierHit = this.resolveMethodAcrossHierarchy(
            enclosingClassId,
            methodOrFn,
          );
          if (hierHit) {
            pushEdge({
              caller_symbol_id: callerId,
              callee_symbol_id: hierHit.symbol_id,
              src_path: fp,
              dst_path: hierHit.file_path,
              call_expression: cs.callee,
              start_line: cs.start_line,
              start_col: cs.start_col,
              confidence: hierHit.confidence,
            });
            continue;
          }
        }

        // Case 2: Bare function call (`foo()`)
        if (receiver === null) {
          const refRes = this.resolveSymbolReference(fp, methodOrFn);
          if (refRes.tooManyCandidates) {
            const totalCands = (this.symbolsByShortName.get(splitQualifiedLeaf(methodOrFn)) ?? []).length;
            skipped.push({
              caller_symbol_id: callerId,
              src_path: fp,
              call_expression: cs.callee,
              start_line: cs.start_line,
              candidate_count: totalCands,
            });
            continue;
          }
          for (const m of refRes.matches) {
            pushEdge({
              caller_symbol_id: callerId,
              callee_symbol_id: m.symbol_id,
              src_path: fp,
              dst_path: m.file_path,
              call_expression: cs.callee,
              start_line: cs.start_line,
              start_col: cs.start_col,
              confidence: m.confidence,
            });
          }
          continue;
        }

        // Case 3: Qualified / receiver call (`UserService.find()`, `repo.save()`, `crud.create_user()`)
        // 3a. Module import alias (`crud.create_user` where `from app import crud`)
        const modAlias = this.importAliasesByFile.get(fp)?.get(receiver);
        if (modAlias) {
          const dstSyms =
            this.symbolsByFileAndName.get(modAlias.dst_path)?.get(methodOrFn) ?? [];
          if (dstSyms.length === 1) {
            pushEdge({
              caller_symbol_id: callerId,
              callee_symbol_id: dstSyms[0]!.symbol_id,
              src_path: fp,
              dst_path: modAlias.dst_path,
              call_expression: cs.callee,
              start_line: cs.start_line,
              start_col: cs.start_col,
              confidence: "resolved",
            });
            continue;
          }
        }

        // 3b. Receiver matches a class or DI interface name
        const recTypeRes = this.resolveSymbolReference(fp, receiver);
        if (recTypeRes.matches.length === 1) {
          const recMatch = recTypeRes.matches[0]!;
          const recSym = this.symbolById.get(recMatch.symbol_id)?.sym;

          if (recSym?.kind === "interface") {
            const implIds =
              this.implementorsByInterfaceName.get(recSym.name) ?? [];
            if (implIds.length === 1) {
              const implMethod = this.resolveMethodAcrossHierarchy(
                implIds[0]!,
                methodOrFn,
              );
              if (implMethod) {
                pushEdge({
                  caller_symbol_id: callerId,
                  callee_symbol_id: implMethod.symbol_id,
                  src_path: fp,
                  dst_path: implMethod.file_path,
                  call_expression: cs.callee,
                  start_line: cs.start_line,
                  start_col: cs.start_col,
                  confidence: "heuristic",
                });
                continue;
              }
            } else if (
              implIds.length >= 2 &&
              implIds.length <= MAX_AMBIGUOUS_TARGETS
            ) {
              for (const implId of implIds) {
                const implMethod = this.resolveMethodAcrossHierarchy(
                  implId,
                  methodOrFn,
                );
                if (implMethod) {
                  pushEdge({
                    caller_symbol_id: callerId,
                    callee_symbol_id: implMethod.symbol_id,
                    src_path: fp,
                    dst_path: implMethod.file_path,
                    call_expression: cs.callee,
                    start_line: cs.start_line,
                    start_col: cs.start_col,
                    confidence: "ambiguous",
                  });
                }
              }
              continue;
            } else if (implIds.length > MAX_AMBIGUOUS_TARGETS) {
              skipped.push({
                caller_symbol_id: callerId,
                src_path: fp,
                call_expression: cs.callee,
                start_line: cs.start_line,
                candidate_count: implIds.length,
              });
              continue;
            }
          } else {
            const clsMethod = this.resolveMethodAcrossHierarchy(
              recMatch.symbol_id,
              methodOrFn,
            );
            if (clsMethod) {
              const conf: CallEdgeConfidence =
                recMatch.confidence === "ambiguous" ||
                clsMethod.confidence === "ambiguous"
                  ? "ambiguous"
                  : recMatch.confidence === "heuristic" ||
                      clsMethod.confidence === "heuristic"
                    ? "heuristic"
                    : "resolved";
              pushEdge({
                caller_symbol_id: callerId,
                callee_symbol_id: clsMethod.symbol_id,
                src_path: fp,
                dst_path: clsMethod.file_path,
                call_expression: cs.callee,
                start_line: cs.start_line,
                start_col: cs.start_col,
                confidence: conf,
              });
              continue;
            }
          }
        }

        // 3c. Dynamic receiver method fallback: collect all workspace methods named `methodOrFn`
        //     strictly capped by MAX_AMBIGUOUS_TARGETS so common names (`save`, `get`) never explode.
        const matchingMethods: Array<{ sym: ExtractedSymbol; file_path: string }> = [];
        for (const [ownerId, mMap] of this.methodsByOwnerId.entries()) {
          const ownerSym = this.symbolById.get(ownerId)?.sym;
          if (ownerSym?.kind === "interface") continue;
          const m = mMap.get(methodOrFn);
          if (m) {
            matchingMethods.push({
              sym: m,
              file_path: this.symbolFileById.get(m.symbol_id) ?? fp,
            });
          }
        }
        if (matchingMethods.length > MAX_AMBIGUOUS_TARGETS) {
          skipped.push({
            caller_symbol_id: callerId,
            src_path: fp,
            call_expression: cs.callee,
            start_line: cs.start_line,
            candidate_count: matchingMethods.length,
          });
        } else if (matchingMethods.length >= 2) {
          for (const cand of matchingMethods) {
            pushEdge({
              caller_symbol_id: callerId,
              callee_symbol_id: cand.sym.symbol_id,
              src_path: fp,
              dst_path: cand.file_path,
              call_expression: cs.callee,
              start_line: cs.start_line,
              start_col: cs.start_col,
              confidence: "ambiguous",
            });
          }
        }
      }
    }

    edges.sort(
      (a, b) =>
        utf8Compare(a.caller_symbol_id, b.caller_symbol_id) ||
        utf8Compare(a.callee_symbol_id, b.callee_symbol_id) ||
        a.start_line - b.start_line ||
        a.start_col - b.start_col ||
        utf8Compare(a.call_expression, b.call_expression),
    );
    skipped.sort(
      (a, b) =>
        utf8Compare(a.src_path, b.src_path) ||
        a.start_line - b.start_line ||
        utf8Compare(a.caller_symbol_id, b.caller_symbol_id) ||
        utf8Compare(a.call_expression, b.call_expression),
    );

    this.builtAdapterEdges = edges;
    this.builtAmbiguousSkips = skipped;
    return { edges, ambiguous_dispatches_skipped: skipped };
  }

  private getOutgoingEdges(callerSymbolId: string): readonly CallEdge[] {
    if (!this.mergedOutgoingByCaller) {
      const { edges } = this.buildAdapterCallEdges();
      const map = new Map<string, CallEdge[]>();
      for (const e of [...this.existingCallEdges, ...edges]) {
        let list = map.get(e.caller_symbol_id);
        if (!list) {
          list = [];
          map.set(e.caller_symbol_id, list);
        }
        list.push(e);
      }
      this.mergedOutgoingByCaller = map;
    }
    return this.mergedOutgoingByCaller.get(callerSymbolId) ?? [];
  }

  /**
   * Deterministic cycle-safe BFS traversal with depth cap (`MAX_CALL_DEPTH = 8`)
   * and strict guard-vs-data asymmetry:
   * - `"guard"` mode NEVER traverses `"ambiguous"` edges (records `crossed_ambiguous_edge: true`).
   * - `"data"` mode traverses `"resolved"`, `"heuristic"`, and bounded `"ambiguous"` (`<= 4`).
   */
  public traceFromSymbol(
    startSymbolId: string,
    mode: "guard" | "data",
    maxDepth: number = MAX_CALL_DEPTH,
  ): BoundedTraceResult {
    const visited = new Set<string>([startSymbolId]);
    const queue: Array<{ id: string; depth: number }> = [
      { id: startSymbolId, depth: 0 },
    ];
    let crossedAmbiguousEdge = false;
    let hitDepthLimit = false;

    while (queue.length > 0) {
      const cur = queue.shift()!;
      const outgoing = this.getOutgoingEdges(cur.id);
      if (cur.depth >= maxDepth) {
        if (outgoing.length > 0) hitDepthLimit = true;
        continue;
      }
      for (const edge of outgoing) {
        const conf = edge.confidence ?? "resolved";
        if (conf === "ambiguous") {
          crossedAmbiguousEdge = true;
          if (mode === "guard") {
            continue;
          }
        }
        if (!visited.has(edge.callee_symbol_id)) {
          visited.add(edge.callee_symbol_id);
          queue.push({ id: edge.callee_symbol_id, depth: cur.depth + 1 });
        }
      }
    }

    return {
      visited_symbols: sortUtf8([...visited]),
      crossed_ambiguous_edge: crossedAmbiguousEdge,
      hit_depth_limit: hitDepthLimit,
    };
  }
}
