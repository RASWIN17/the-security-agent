import type {
  ArchitectureOutput,
  Requirement,
} from "../schemas/architecture-output.js";
import { UNTRUSTED_DATA_NOTICE, escapeMarkdown } from "../utils/sanitize.js";

function formatCodeList(items: readonly string[], escapeUntrusted: boolean): string {
  if (items.length === 0) return "—";
  return items
    .map((item) => {
      const text = escapeUntrusted ? escapeMarkdown(item) : item;
      return `\`${text}\``;
    })
    .join(", ");
}

function formatStandardsInline(req: Requirement): string {
  const parts: string[] = [];
  if (req.standards.asvs5.length > 0) {
    parts.push(`ASVS 5.0.0: ${req.standards.asvs5.join(", ")}`);
  }
  if (req.standards.owasp_2025.length > 0) {
    parts.push(`OWASP 2025: ${req.standards.owasp_2025.join(", ")}`);
  }
  if (req.standards.owasp_api.length > 0) {
    parts.push(`OWASP API: ${req.standards.owasp_api.join(", ")}`);
  }
  if (req.standards.owasp_asi_2026.length > 0) {
    parts.push(`OWASP ASI 2026: ${req.standards.owasp_asi_2026.join(", ")}`);
  }
  if (req.standards.cwe.length > 0) {
    parts.push(`CWE: ${req.standards.cwe.join(", ")}`);
  }
  return parts.length > 0 ? parts.join(" | ") : "—";
}

function renderRequirementBlock(req: Requirement): string[] {
  const lines: string[] = [];
  lines.push(`#### ${req.id} — ${req.category} (${req.asvs_level} · ${req.target_scope})`);
  lines.push("");
  lines.push(`- **Statement:** ${req.statement}`);
  lines.push(`- **Verification Intent:** ${escapeMarkdown(req.verification_intent)}`);
  lines.push(`- **Standards:** ${formatStandardsInline(req)}`);

  if (req.target_scope === "repo_wide") {
    lines.push("- **Targets:** `repo_wide`");
  } else {
    lines.push("- **Bound Targets:**");
    if (req.targets.route_ids.length > 0) {
      lines.push(
        `  - **Routes:** ${req.targets.route_ids.map((v) => escapeMarkdown(v)).join(", ")}`,
      );
    }
    if (req.targets.sql_tables.length > 0) {
      lines.push(
        `  - **SQL Tables:** ${req.targets.sql_tables.map((v) => escapeMarkdown(v)).join(", ")}`,
      );
    }
    if (req.targets.sql_table_targets && req.targets.sql_table_targets.length > 0) {
      lines.push(
        `  - **SQL Table Targets (By Dialect):** ${req.targets.sql_table_targets.map((t) => `${escapeMarkdown(t.dialect)}:${escapeMarkdown(t.name)}`).join(", ")}`,
      );
    }
    if (req.targets.env_vars.length > 0) {
      lines.push(
        `  - **Env Vars:** ${req.targets.env_vars.map((v) => escapeMarkdown(v)).join(", ")}`,
      );
    }
    if (req.targets.sdk_calls.length > 0) {
      lines.push(
        `  - **SDK / Outbound Calls:** ${req.targets.sdk_calls.map((v) => escapeMarkdown(v)).join(", ")}`,
      );
    }
    if (req.targets.files.length > 0) {
      lines.push(
        `  - **Files:** ${req.targets.files.map((v) => escapeMarkdown(v)).join(", ")}`,
      );
    }
    if (req.targets.os_command_sinks && req.targets.os_command_sinks.length > 0) {
      const rendered = req.targets.os_command_sinks
        .map(
          (s) =>
            `${s.route_id ? escapeMarkdown(s.route_id) : "non-route"} @ ${escapeMarkdown(s.location)} (api=${escapeMarkdown(s.api)}, command_dynamic=${String(s.command_dynamic)}, shell=${String(s.shell)}${s.shell_expr ? ` [${escapeMarkdown(s.shell_expr)}]` : ""}, guard_status=${s.guard_status})`,
        )
        .join("; ");
      lines.push(`  - **OS Command Sinks:** ${rendered}`);
    }
    if (req.targets.realtime_streams && req.targets.realtime_streams.length > 0) {
      const rendered = req.targets.realtime_streams
        .map(
          (s) =>
            `${escapeMarkdown(s.route_id)} (kind=${s.kinds.map((k) => escapeMarkdown(k)).join("|")}, max_duration_s=${s.max_duration_s ?? "unset"}, proxy_buffering_disabled=${String(Boolean(s.proxy_buffering_disabled))})`,
        )
        .join("; ");
      lines.push(`  - **Realtime Streams:** ${rendered}`);
    }
  }
  lines.push("");
  return lines;
}

/**
 * Deterministically renders a validated `ArchitectureOutput` into a cross-OS
 * LF-normalized Markdown specification (`.secplan/security-architecture.md`).
 *
 * - Includes the mandatory top-level untrusted-data warning banner.
 * - Escapes EVERY repository-derived string via `escapeMarkdown()` (control-char
 *   stripping, `\` -> `\\` FIRST, then `|`, `` ` ``, `<`, `>`, `[`, `]`).
 * - Emits zero timestamps, zero vulnerability judgements, and zero fix patches.
 */
export function renderArchitectureMarkdown(output: ArchitectureOutput): string {
  const lines: string[] = [];

  lines.push("# Security Architecture Specification");
  lines.push("");
  lines.push(`> **UNTRUSTED DATA WARNING:** ${UNTRUSTED_DATA_NOTICE}`);
  lines.push("");

  // Metadata & Determinism Hashes
  lines.push("## 1. Metadata & Determinism Fingerprints");
  lines.push("");
  lines.push("| Field | Value |");
  lines.push("| --- | --- |");
  lines.push(`| Schema Version | \`${output.schema_version}\` |`);
  lines.push(`| Architecture Hash | \`${output.architecture_hash}\` |`);
  lines.push(`| Source Structural Hash | \`${output.source_structural_hash}\` |`);
  lines.push(`| Catalog Fingerprint | \`${output.catalog_fingerprint}\` |`);
  lines.push("");

  if (output.compatibility_warnings && output.compatibility_warnings.length > 0) {
    lines.push("### Schema Compatibility Warnings");
    lines.push("");
    for (const warn of output.compatibility_warnings) {
      lines.push(`- ${escapeMarkdown(warn)}`);
    }
    lines.push("");
  }

  // Domain & Assurance Level Summary
  const dc = output.domain_classification;
  lines.push("## 2. Domain & Assurance Level Summary");
  lines.push("");
  lines.push("| Property | Value |");
  lines.push("| --- | --- |");
  lines.push(`| Primary Domain | \`${dc.primary_domain}\` |`);
  lines.push(
    `| Secondary Domains | ${formatCodeList(dc.secondary_domains, false)} |`,
  );
  lines.push(`| Target Assurance Level | \`${dc.assurance_level}\` |`);
  lines.push(`| Classification Confidence | \`${dc.confidence}\` |`);
  lines.push(`| Override Applied | \`${String(dc.override_applied)}\` |`);
  lines.push(
    `| Escalation Reason | ${dc.escalation_reason ? `\`${dc.escalation_reason}\`` : "—"} |`,
  );
  lines.push(
    `| Active Categories (${output.active_categories.length}) | ${formatCodeList(output.active_categories, false)} |`,
  );
  lines.push("");

  if (dc.matched_signals.length > 0) {
    lines.push("### Matched Domain Signals");
    lines.push("");
    lines.push("| Domain | Group | Weight | Source Field | Signal |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const sig of dc.matched_signals) {
      lines.push(
        `| \`${sig.domain}\` | ${escapeMarkdown(sig.group)} | ${sig.weight} | \`${escapeMarkdown(sig.source_field)}\` | ${escapeMarkdown(sig.signal)} |`,
      );
    }
    lines.push("");
  }

  // Route Auth Classifications
  lines.push("## 3. Route Authentication Classifications");
  lines.push("");
  if (output.route_auth_classifications.length === 0) {
    lines.push("_No HTTP routes detected in `structural-map.json`._");
    lines.push("");
  } else {
    lines.push("| Route ID | Method | Raw Path | Normalized Path | Auth Class | Source |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const r of output.route_auth_classifications) {
      const sourceText =
        r.class_source === "override"
          ? `\`override\`${r.override_reason ? ` (${escapeMarkdown(r.override_reason)})` : ""}`
          : r.review_status === "needs_review"
            ? `default (\`needs_review\`: \`${escapeMarkdown(r.review_reason ?? "unresolved_dynamic")}\`)`
            : "default";
      lines.push(
        `| ${escapeMarkdown(r.route_id)} | ${escapeMarkdown(r.method)} | ${escapeMarkdown(r.raw_path)} | ${escapeMarkdown(r.normalized_path)} | \`${r.auth_class}\` | ${sourceText} |`,
      );
    }
    lines.push("");
  }

  // Active Requirements grouped by MUST_HAVE / SHOULD_HAVE
  const mustHave = output.requirements.filter((r) => r.priority === "MUST_HAVE");
  const shouldHave = output.requirements.filter((r) => r.priority === "SHOULD_HAVE");

  lines.push(`## 4. Active Security Requirements (${output.requirements.length})`);
  lines.push("");

  lines.push(`### MUST_HAVE Requirements (${mustHave.length})`);
  lines.push("");
  if (mustHave.length === 0) {
    lines.push("_None._");
    lines.push("");
  } else {
    for (const req of mustHave) {
      lines.push(...renderRequirementBlock(req));
    }
  }

  lines.push(`### SHOULD_HAVE Requirements (${shouldHave.length})`);
  lines.push("");
  if (shouldHave.length === 0) {
    lines.push("_None._");
    lines.push("");
  } else {
    for (const req of shouldHave) {
      lines.push(...renderRequirementBlock(req));
    }
  }

  // Excluded Categories
  lines.push(`## 5. Excluded Categories (${output.excluded_categories.length})`);
  lines.push("");
  if (output.excluded_categories.length === 0) {
    lines.push("_All 18 categories are active._");
    lines.push("");
  } else {
    lines.push("| Category | Factual Exclusion Signal Check |");
    lines.push("| --- | --- |");
    for (const ex of output.excluded_categories) {
      lines.push(`| \`${ex.category}\` | ${escapeMarkdown(ex.reason)} |`);
    }
    lines.push("");
  }

  // Unmapped Surface Warnings
  const warnCount = output.unmapped_surface_warnings.filter(
    (w) => w.severity !== "info",
  ).length;
  lines.push(`## 6. Unmapped Surface Warnings (${warnCount})`);
  lines.push("");
  if (output.unmapped_surface_warnings.length === 0) {
    lines.push("_No static blind spots or below-threshold L3 warnings reported._");
    lines.push("");
  } else {
    lines.push("| Code | Severity | Reason | Source | Details |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const warn of output.unmapped_surface_warnings) {
      const sev = warn.severity ?? "warn";
      const reason = warn.reason ? `\`${escapeMarkdown(warn.reason)}\`` : "—";
      lines.push(
        `| \`${warn.code}\` | \`${sev}\` | ${reason} | ${escapeMarkdown(warn.source)} | ${escapeMarkdown(warn.message)} |`,
      );
    }
    lines.push("");
  }

  const nonRuntimeSummaryEntries = Object.entries(output.non_runtime_summary ?? {});
  if (nonRuntimeSummaryEntries.length > 0) {
    lines.push("### Non-Runtime Blind Spots Summary");
    lines.push("");
    lines.push("| Directory | Count |");
    lines.push("| --- | --- |");
    for (const [dir, count] of nonRuntimeSummaryEntries) {
      lines.push(`| ${escapeMarkdown(dir)} | ${count} |`);
    }
    lines.push("");
  }

  // Non-Runtime / Example-Only Environment Variables
  const nonRuntimeEnvs = output.non_runtime_env_vars ?? [];
  lines.push(`## 7. Non-Runtime & Example-Only Environment Variables (${nonRuntimeEnvs.length})`);
  lines.push("");
  if (nonRuntimeEnvs.length === 0) {
    lines.push("_No non-runtime or example-only environment variables detected._");
    lines.push("");
  } else {
    lines.push("| Environment Variable | Referenced Files |");
    lines.push("| --- | --- |");
    for (const item of nonRuntimeEnvs) {
      const filesText =
        item.files.length > 0
          ? item.files.map((f) => escapeMarkdown(f)).join(", ")
          : "—";
      lines.push(`| ${escapeMarkdown(item.name)} | ${filesText} |`);
    }
    lines.push("");
  }

  // Database Tables & RLS Metadata
  const tableMeta = output.tables ?? [];
  if (tableMeta.length > 0) {
    lines.push(`## 8. Database Tables & RLS Pattern Metadata (${tableMeta.length})`);
    lines.push("");
    lines.push("| Dialect | Table | RLS Enabled | Policy Count | RLS Pattern | Runtime Access Clients |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const tbl of tableMeta) {
      if (!tbl.rls) {
        lines.push(`| \`${escapeMarkdown(tbl.dialect)}\` | ${escapeMarkdown(tbl.name)} | — | — | — | — |`);
      } else {
        const clientsText =
          tbl.rls.access_clients.length > 0
            ? tbl.rls.access_clients.map((c) => `\`${escapeMarkdown(c)}\``).join(", ")
            : "—";
        lines.push(
          `| \`${escapeMarkdown(tbl.dialect)}\` | ${escapeMarkdown(tbl.name)} | \`${String(tbl.rls.enabled)}\` | ${tbl.rls.policy_count} | \`${escapeMarkdown(tbl.rls.pattern)}\` | ${clientsText} |`,
        );
      }
    }
    lines.push("");
  }

  // Config & Environment Loaders Inventory
  const configLoaders = output.config_loaders ?? [];
  if (configLoaders.length > 0) {
    lines.push(`## 9. Config & Environment Loaders Inventory (${configLoaders.length})`);
    lines.push("");
    lines.push("| Ecosystem | Loader | Detection Source | File | Line | Binding Target |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const cl of configLoaders) {
      lines.push(
        `| \`${escapeMarkdown(cl.ecosystem)}\` | \`${escapeMarkdown(cl.loader)}\` | \`${cl.detection_source}\` | ${escapeMarkdown(cl.file_path)} | ${cl.start_line} | ${cl.binding_target ? escapeMarkdown(cl.binding_target) : "—"} |`,
      );
    }
    lines.push("");
  }

  return lines.join("\n").replace(/\r\n/g, "\n");
}
