import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  compileCodebaseMap,
  type ConfigLoaderRecord,
  type StructuralMap,
} from "../src/index.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "engine1-phase-d-"));
  tempDirs.push(dir);
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function hasLoader(
  loaders: ConfigLoaderRecord[] | undefined,
  loader: string,
  ecosystem: string,
  source?: "dependency" | "code_pattern",
): boolean {
  if (!loaders) return false;
  return loaders.some(
    (item) =>
      item.loader === loader &&
      item.ecosystem === ecosystem &&
      (source === undefined || item.detection_source === source),
  );
}

describe("Phase D — Config & Environment Loader Inventory", () => {
  it("extracts Rust clap and figment loaders via Cargo.toml and AST without secret leakage", async () => {
    const repo = createTempRepo({
      "Cargo.toml": [
        '[package]',
        'name = "cli-svc"',
        'version = "0.1.0"',
        '',
        '[dependencies]',
        'clap = { version = "4.5", features = ["derive"] }',
        'figment = { version = "0.10", features = ["env"] }',
        'dotenvy = "0.15"',
      ].join("\n"),
      "src/main.rs": [
        "use clap::Parser;",
        "use figment::{Figment, providers::Env};",
        "",
        "#[derive(Parser, Debug)]",
        "#[command(author, version)]",
        "struct CliArgs {",
        "    #[arg(long)]",
        "    port: u16,",
        "}",
        "",
        "fn load_cfg() {",
        '    let _ = dotenvy::dotenv();',
        '    let _fig = Figment::new().merge(Env::prefixed("APP_"));',
        "}",
      ].join("\n"),
      ".env": "SECRET_TOKEN=super-secret-value-do-not-leak\nAPP_PORT=8080\n",
      "tests/loader_test.rs": "fn test_clap() {\n    let _ = dotenvy::dotenv();\n}\n",
    });

    const result = await compileCodebaseMap(repo);
    const map: StructuralMap = result.map;

    expect(hasLoader(map.config_loaders, "clap", "cargo", "dependency")).toBe(true);
    expect(hasLoader(map.config_loaders, "clap", "cargo", "code_pattern")).toBe(true);
    expect(hasLoader(map.config_loaders, "figment", "cargo", "dependency")).toBe(true);
    expect(hasLoader(map.config_loaders, "figment", "cargo", "code_pattern")).toBe(true);
    expect(hasLoader(map.config_loaders, "dotenvy", "cargo", "dependency")).toBe(true);
    expect(hasLoader(map.config_loaders, "dotenvy", "cargo", "code_pattern")).toBe(true);

    const clapCode = map.config_loaders!.find(
      (l) => l.loader === "clap" && l.detection_source === "code_pattern" && l.binding_target,
    );
    expect(clapCode?.binding_target).toBe("CliArgs");

    // Must ignore test files and never leak .env secret values
    expect(map.config_loaders!.some((l) => l.file_path.startsWith("tests/"))).toBe(false);
    expect(JSON.stringify(map)).not.toContain("super-secret-value-do-not-leak");
  });

  it("extracts Java, Go, Python, C#, PHP, Ruby, and JS/TS config loaders accurately", async () => {
    const repo = createTempRepo({
      // Java (Maven)
      "pom.xml": [
        "<project>",
        "  <dependencies>",
        "    <dependency>",
        "      <groupId>org.springframework.boot</groupId>",
        "      <artifactId>spring-boot-configuration-processor</artifactId>",
        "    </dependency>",
        "  </dependencies>",
        "</project>",
      ].join("\n"),
      "src/main/java/com/acme/AppProps.java": [
        "package com.acme;",
        "import org.springframework.boot.context.properties.ConfigurationProperties;",
        '@ConfigurationProperties(prefix = "app")',
        "public class AppProps { private String mode; }",
      ].join("\n"),

      // Go
      "go.mod": [
        "module example.com/svc",
        "require (",
        "  github.com/spf13/viper v1.19.0",
        "  github.com/kelseyhightower/envconfig v1.4.0",
        ")",
      ].join("\n"),
      "internal/config/cfg.go": [
        "package config",
        'import ("github.com/spf13/viper"; "github.com/kelseyhightower/envconfig")',
        "type Settings struct { Port int }",
        "func Load() {",
        "  var s Settings",
        "  viper.AutomaticEnv()",
        "  _ = viper.Unmarshal(&s)",
        '  _ = envconfig.Process("APP", &s)',
        "}",
      ].join("\n"),

      // Python
      "pyproject.toml": [
        '[project]',
        'name = "svc"',
        'dependencies = ["pydantic-settings>=2.0", "python-dotenv>=1.0"]',
      ].join("\n"),
      "app/settings.py": [
        "from pydantic_settings import BaseSettings",
        "from dotenv import load_dotenv",
        "load_dotenv()",
        "class AppSettings(BaseSettings):",
        "    debug: bool = False",
      ].join("\n"),

      // C#
      "Api.csproj": [
        '<Project Sdk="Microsoft.NET.Sdk.Web">',
        "  <ItemGroup>",
        '    <PackageReference Include="Microsoft.Extensions.Configuration.Binder" Version="8.0.0" />',
        '    <PackageReference Include="Microsoft.Extensions.Options" Version="8.0.0" />',
        "  </ItemGroup>",
        "</Project>",
      ].join("\n"),
      "Program.cs": [
        "using Microsoft.Extensions.Configuration;",
        "using Microsoft.Extensions.Options;",
        "public class Worker {",
        "    public Worker(IConfiguration cfg, IOptions<MailSettings> mail) {}",
        "}",
      ].join("\n"),

      // PHP
      "composer.json": JSON.stringify({
        require: { "vlucas/phpdotenv": "^5.6" },
      }),
      "bootstrap/env.php": [
        "<?php",
        "use Dotenv\\Dotenv;",
        "$dotenv = Dotenv::createImmutable(__DIR__);",
      ].join("\n"),

      // Ruby
      "Gemfile": ['source "https://rubygems.org"', 'gem "anyway_config"', 'gem "dotenv"'].join("\n"),
      "app/configs/billing_config.rb": [
        "class BillingConfig < Anyway::Config",
        "  attr_config :currency",
        "end",
      ].join("\n"),

      // JS/TS
      "package.json": JSON.stringify({
        name: "web-app",
        dependencies: { "@t3-oss/env-nextjs": "^0.11.0", envalid: "^8.0.0" },
      }),
      "src/env.ts": [
        'import { createEnv } from "@t3-oss/env-nextjs";',
        'import { cleanEnv } from "envalid";',
        "export const serverEnv = createEnv({});",
        "export const cleanCfg = cleanEnv(process.env, {});",
      ].join("\n"),
    });

    const result1 = await compileCodebaseMap(repo);
    const result2 = await compileCodebaseMap(repo);
    const loaders = result1.map.config_loaders;

    // Cross-run determinism
    expect(result1.map.structural_hash).toBe(result2.map.structural_hash);
    expect(loaders).toBeDefined();

    // Java
    expect(hasLoader(loaders, "spring-boot-configuration-processor", "maven", "dependency")).toBe(true);
    expect(hasLoader(loaders, "@ConfigurationProperties", "maven", "code_pattern")).toBe(true);
    // Go
    expect(hasLoader(loaders, "viper", "go", "dependency")).toBe(true);
    expect(hasLoader(loaders, "viper", "go", "code_pattern")).toBe(true);
    expect(hasLoader(loaders, "envconfig", "go", "code_pattern")).toBe(true);
    // Python
    expect(hasLoader(loaders, "pydantic-settings", "pypi", "dependency")).toBe(true);
    expect(hasLoader(loaders, "pydantic-settings", "pypi", "code_pattern")).toBe(true);
    expect(hasLoader(loaders, "python-dotenv", "pypi", "code_pattern")).toBe(true);
    // C#
    expect(hasLoader(loaders, "Microsoft.Extensions.Configuration", "nuget", "dependency")).toBe(true);
    expect(hasLoader(loaders, "IConfiguration", "nuget", "code_pattern")).toBe(true);
    expect(hasLoader(loaders, "IOptions", "nuget", "code_pattern")).toBe(true);
    // PHP
    expect(hasLoader(loaders, "vlucas/phpdotenv", "composer", "dependency")).toBe(true);
    expect(hasLoader(loaders, "vlucas/phpdotenv", "composer", "code_pattern")).toBe(true);
    // Ruby
    expect(hasLoader(loaders, "anyway_config", "bundler", "dependency")).toBe(true);
    expect(hasLoader(loaders, "anyway_config", "bundler", "code_pattern")).toBe(true);
    // JS/TS
    expect(hasLoader(loaders, "@t3-oss/env", "npm", "dependency")).toBe(true);
    expect(hasLoader(loaders, "@t3-oss/env", "npm", "code_pattern")).toBe(true);
    expect(hasLoader(loaders, "envalid", "npm", "code_pattern")).toBe(true);
  });

  it("omits config_loaders cleanly when no config loaders exist and ignores comments", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({ name: "plain-app", dependencies: { zod: "^3.23.0" } }),
      "src/index.ts": [
        '// import { createEnv } from "@t3-oss/env-nextjs";',
        "// dotenv.config();",
        "export const hello = 1;",
      ].join("\n"),
    });

    const result = await compileCodebaseMap(repo);
    expect(result.map.config_loaders).toBeUndefined();
  });
});
