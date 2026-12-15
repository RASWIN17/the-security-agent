import type { Engine1Ecosystem } from "../schemas/engine1-input.js";
import type { CategoryId } from "../schemas/architecture-output.js";
import { matchesPackagePattern } from "../utils/canonicalize.js";

export type EcosystemPackageRules = Partial<
  Record<Engine1Ecosystem, readonly string[]>
>;

const MAVEN_GRADLE_F1 = [
  "org.springframework.boot:spring-boot-starter-security",
  "io.jsonwebtoken:jjwt*",
] as const;

const MAVEN_GRADLE_F2 = [
  "org.springframework.boot:spring-boot-starter-data-jpa",
  "org.jooq:*",
  "org.hibernate.orm:*",
  "org.mybatis:*",
] as const;

const MAVEN_GRADLE_F3 = [
  "com.stripe:stripe-java",
  "com.adyen:adyen-java-api-library",
  "com.braintreepayments.gateway:braintree-java",
] as const;

const MAVEN_GRADLE_F4 = [
  "software.amazon.awssdk:s3",
  "commons-fileupload:*",
] as const;

const MAVEN_GRADLE_F5 = [
  "com.squareup.okhttp3:okhttp",
  "org.springframework.boot:spring-boot-starter-webflux",
] as const;

const MAVEN_GRADLE_F6 = [
  "dev.langchain4j:*",
  "org.springframework.ai:*",
] as const;

const MAVEN_GRADLE_F10 = ["com.svix:svix"] as const;

const MAVEN_GRADLE_F12 = [
  "org.bouncycastle:*",
  "com.google.crypto.tink:*",
] as const;

const MAVEN_GRADLE_F14 = [
  "org.springframework.boot:spring-boot-starter-websocket",
] as const;

/**
 * Direct-only per-ecosystem package rules using canonical coordinates:
 * - Maven/Gradle: `group:artifact`
 * - Composer: `vendor/name`
 * - Go: full module path (e.g. `github.com/stripe/stripe-go*`)
 * - NuGet: lowercase package ID
 * - PyPI: PEP-503 normalized (NEVER bare `paddle*`)
 */
export const FEATURE_DIRECT_PACKAGES: Partial<
  Record<CategoryId, EcosystemPackageRules>
> = {
  F1_AUTH_SESSIONS: {
    npm: [
      "next-auth",
      "@auth/*",
      "@supabase/supabase-js",
      "@clerk/*",
      "passport*",
      "jsonwebtoken",
      "jose",
      "lucia",
      "better-auth",
      "express-session",
    ],
    pypi: [
      "pyjwt",
      "python-jose",
      "authlib",
      "django-allauth",
      "flask-login",
      "passlib",
    ],
    go: ["github.com/golang-jwt/jwt*", "golang.org/x/oauth2"],
    maven: MAVEN_GRADLE_F1,
    gradle: MAVEN_GRADLE_F1,
    composer: ["laravel/sanctum", "laravel/passport", "tymon/jwt-auth"],
    bundler: ["devise", "jwt", "omniauth*"],
    nuget: [
      "microsoft.aspnetcore.authentication.*",
      "system.identitymodel.tokens.jwt",
    ],
    cargo: ["jsonwebtoken", "axum-login", "actix-identity"],
  },

  F2_DATABASE_SQL_ORM: {
    npm: [
      "prisma",
      "@prisma/client",
      "drizzle-orm",
      "pg",
      "mysql2",
      "typeorm",
      "sequelize",
      "knex",
      "mongoose",
      "better-sqlite3",
    ],
    pypi: [
      "sqlalchemy",
      "psycopg*",
      "pymysql",
      "django",
      "sqlmodel",
      "tortoise-orm",
      "pymongo",
    ],
    go: [
      "gorm.io/*",
      "github.com/jackc/pgx*",
      "github.com/jmoiron/sqlx",
      "entgo.io/ent",
      "github.com/lib/pq",
    ],
    maven: MAVEN_GRADLE_F2,
    gradle: MAVEN_GRADLE_F2,
    composer: ["doctrine/*", "illuminate/database"],
    bundler: ["activerecord", "sequel", "pg", "mysql2"],
    nuget: ["microsoft.entityframeworkcore*", "dapper", "npgsql"],
    cargo: ["sqlx", "diesel", "sea-orm", "tokio-postgres"],
  },

  F3_PAYMENTS_BILLING: {
    npm: [
      "stripe",
      "@stripe/*",
      "@paddle/*",
      "paddle-billing",
      "@paypal/*",
      "braintree",
      "razorpay",
      "@adyen/*",
    ],
    pypi: [
      "stripe",
      "paypalrestsdk",
      "braintree",
      "razorpay",
      "adyen",
      "paddle-billing",
      "paddle-*",
    ],
    go: [
      "github.com/stripe/stripe-go*",
      "github.com/adyen/adyen-go-api-library*",
    ],
    maven: MAVEN_GRADLE_F3,
    gradle: MAVEN_GRADLE_F3,
    composer: [
      "stripe/stripe-php",
      "laravel/cashier",
      "paypal/*",
      "braintree/braintree_php",
      "razorpay/razorpay",
    ],
    bundler: ["stripe", "braintree", "pay", "adyen-ruby-api-library"],
    nuget: ["stripe.net", "braintree", "adyen", "paypal*"],
    cargo: ["async-stripe*", "stripe-rust*"],
  },

  F4_FILE_UPLOAD_STORAGE: {
    npm: [
      "multer",
      "formidable",
      "busboy",
      "@aws-sdk/client-s3",
      "@google-cloud/storage",
      "uploadthing",
    ],
    pypi: ["boto3", "python-multipart", "django-storages"],
    go: ["github.com/aws/aws-sdk-go*"],
    maven: MAVEN_GRADLE_F4,
    gradle: MAVEN_GRADLE_F4,
    composer: ["league/flysystem*", "aws/aws-sdk-php"],
    bundler: ["aws-sdk-s3", "shrine", "carrierwave", "activestorage"],
    nuget: ["awssdk.s3", "azure.storage.blobs"],
    cargo: ["aws-sdk-s3", "actix-multipart"],
  },

  F5_OUTBOUND_HTTP_SSRF: {
    npm: ["axios", "got", "undici", "node-fetch"],
    pypi: ["requests", "httpx", "aiohttp", "urllib3"],
    go: ["github.com/go-resty/resty*"],
    maven: MAVEN_GRADLE_F5,
    gradle: MAVEN_GRADLE_F5,
    composer: ["guzzlehttp/guzzle"],
    bundler: ["faraday", "httparty"],
    nuget: ["restsharp", "flurl.http"],
    cargo: ["reqwest", "hyper"],
  },

  F6_AI_LLM_AGENTS: {
    npm: [
      "@modelcontextprotocol/sdk",
      "openai",
      "@anthropic-ai/sdk",
      "@google/genai",
      "@google/generative-ai",
      "ai",
      "langchain",
      "@langchain/*",
    ],
    pypi: [
      "mcp",
      "openai",
      "anthropic",
      "google-genai",
      "langchain*",
      "langgraph",
      "crewai",
      "autogen*",
      "llama-index*",
    ],
    go: [
      "github.com/sashabaranov/go-openai",
      "github.com/anthropics/anthropic-sdk-go",
    ],
    maven: MAVEN_GRADLE_F6,
    gradle: MAVEN_GRADLE_F6,
    composer: ["openai-php/*"],
    bundler: ["ruby-openai"],
    nuget: ["microsoft.semantickernel*", "azure.ai.openai"],
    cargo: ["async-openai", "rig-core"],
  },

  F10_WEBHOOKS_ASYNC: {
    npm: ["svix"],
    pypi: ["svix"],
    go: ["github.com/svix/svix-webhooks*"],
    maven: MAVEN_GRADLE_F10,
    gradle: MAVEN_GRADLE_F10,
    composer: ["svix/svix"],
    bundler: ["svix"],
    nuget: ["svix"],
    cargo: ["svix"],
  },

  F12_CRYPTO_PII: {
    npm: [
      "bcrypt",
      "bcryptjs",
      "argon2",
      "@aws-sdk/client-kms",
      "node-forge",
      "tweetnacl",
      "libsodium-wrappers",
    ],
    pypi: ["cryptography", "pycryptodome", "argon2-cffi", "bcrypt", "pynacl"],
    go: ["golang.org/x/crypto*"],
    maven: MAVEN_GRADLE_F12,
    gradle: MAVEN_GRADLE_F12,
    composer: ["defuse/php-encryption", "paragonie/halite"],
    bundler: ["bcrypt", "rbnacl", "lockbox"],
    nuget: ["bcrypt.net-next", "bouncycastle*", "azure.security.keyvault*"],
    cargo: ["argon2", "ring", "aes-gcm", "sodiumoxide"],
  },

  F14_REALTIME_STREAMING: {
    npm: ["ws", "socket.io", "pusher"],
    pypi: ["websockets", "python-socketio", "channels"],
    go: [
      "github.com/gorilla/websocket",
      "nhooyr.io/websocket",
      "github.com/coder/websocket",
    ],
    maven: MAVEN_GRADLE_F14,
    gradle: MAVEN_GRADLE_F14,
    composer: [
      "pusher/pusher-php-server",
      "laravel/reverb",
      "cboden/ratchet",
    ],
    bundler: ["actioncable", "anycable", "faye-websocket"],
    nuget: ["microsoft.aspnetcore.signalr*"],
    cargo: ["tokio-tungstenite", "actix-ws"],
  },

  F15_FRONTEND_TEMPLATES: {
    npm: [
      "react",
      "react-dom",
      "next",
      "vue",
      "nuxt",
      "@angular/core",
      "svelte",
      "@sveltejs/kit",
      "solid-js",
      "preact",
      "htmx.org",
      "alpinejs",
      "astro",
      "@remix-run/react",
      "react-router-dom",
    ],
  },
};

export interface DependencyLike {
  name: string;
  ecosystem: Engine1Ecosystem;
  is_direct: boolean;
}

/**
 * Returns all **direct** dependencies matching the ecosystem-specific package rules
 * for the given feature category (`is_direct === true` strictly enforced).
 */
export function findMatchingDirectPackages(
  category: CategoryId,
  dependencies: readonly DependencyLike[],
): DependencyLike[] {
  const rules = FEATURE_DIRECT_PACKAGES[category];
  if (!rules) return [];

  const matched: DependencyLike[] = [];
  for (const dep of dependencies) {
    if (!dep.is_direct) continue;
    const patterns = rules[dep.ecosystem];
    if (!patterns) continue;
    if (patterns.some((pat) => matchesPackagePattern(dep.ecosystem, dep.name, pat))) {
      matched.push(dep);
    }
  }
  return matched;
}
