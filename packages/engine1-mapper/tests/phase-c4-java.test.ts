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

describe("Phase C4: Java / Spring Boot SecurityFilterChain, @Order, securityMatcher & First-Match Rules", () => {
  it("evaluates multiple ordered Boot 3 SecurityFilterChain beans, securityMatcher, HTTP-method matchers, ConditionalOnProperty, interface guards & service-to-repo DB tracing", async () => {
    const ws = makeTempDir("phase-c4-boot3-");
    writeFiles(ws, {
      "pom.xml": `<project>
  <dependencies>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency>
  </dependencies>
</project>`,
      "src/main/resources/application.properties": `app.security.mode=strict\n`,
      "src/main/java/com/acme/security/SecurityConfigs.java": `package com.acme.security;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableMethodSecurity
public class SecurityConfigs {
  @Bean
  @Order(1)
  public SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
    return http
      .securityMatcher("/api/admin/**")
      .authorizeHttpRequests(auth -> auth
        .anyRequest().hasRole("ADMIN")
      )
      .build();
  }

  @Bean
  @Order(2)
  @ConditionalOnProperty(name = "app.security.mode", havingValue = "open")
  public SecurityFilterChain disabledOpenChain(HttpSecurity http) throws Exception {
    return http
      .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
      .build();
  }

  @Bean
  @Order(3)
  public SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
    return http
      .authorizeHttpRequests(auth -> auth
        .requestMatchers(HttpMethod.GET, "/api/public/**").permitAll()
        .anyRequest().authenticated()
      )
      .build();
  }
}
`,
      "src/main/java/com/acme/repo/LedgerRepository.java": `package com.acme.repo;
import org.springframework.data.jpa.repository.JpaRepository;
public interface LedgerRepository extends JpaRepository<Ledger, Long> {}
`,
      "src/main/java/com/acme/service/LedgerService.java": `package com.acme.service;
import com.acme.repo.LedgerRepository;
public class LedgerService {
  private LedgerRepository ledgerRepository;
  public Object fetchAll() {
    return ledgerRepository.findAll();
  }
}
`,
      "src/main/java/com/acme/api/LedgerApi.java": `package com.acme.api;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
public interface LedgerApi {
  @GetMapping("/api/public/ping")
  String ping();
  @PostMapping("/api/public/ping")
  String mutatePublic();
  @PreAuthorize("hasAuthority('SCOPE_READ')")
  @GetMapping("/api/admin/metrics")
  String metrics();
}
`,
      "src/main/java/com/acme/controller/LedgerController.java": `package com.acme.controller;
import com.acme.api.LedgerApi;
import com.acme.service.LedgerService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class LedgerController implements LedgerApi {
  private LedgerService ledgerService;
  @Override public String ping() { return "ok"; }
  @Override public String mutatePublic() { return "ok"; }
  @Override public String metrics() { return "metrics"; }
  @GetMapping("/api/ledger/items")
  public Object items() {
    return ledgerService.fetchAll();
  }
}
`,
    });

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(run1.map.structural_hash).toBe(run2.map.structural_hash);

    const byKey = (method: string, routePath: string) =>
      run1.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // @Order(3) `requestMatchers(HttpMethod.GET, "/api/public/**").permitAll()` -> GET is verified_none, POST falls through to anyRequest().authenticated()!
    const getPing = byKey("GET", "/api/public/ping");
    expect(getPing?.guard_status).toBe("verified_none");
    expect(getPing?.guards).toEqual([]);

    const postPing = byKey("POST", "/api/public/ping");
    expect(postPing?.guard_status).toBe("resolved");
    expect(postPing?.guards).toContain("spring:authenticated");

    // @Order(1) `securityMatcher("/api/admin/**")` matches FIRST + inherited interface @PreAuthorize
    const metrics = byKey("GET", "/api/admin/metrics");
    expect(metrics?.guard_status).toBe("resolved");
    expect(metrics?.guards).toEqual(
      expect.arrayContaining(["PreAuthorize", "spring:hasRole(ADMIN)"]),
    );

    // Disabled open chain did NOT override anyRequest().authenticated(), and service -> repository call tracing populates db_reads!
    const items = byKey("GET", "/api/ledger/items");
    expect(items?.guard_status).toBe("resolved");
    expect(items?.guards).toContain("spring:authenticated");
    expect(items?.db_reads).toContain("ledger");
  });

  it("handles Boot 2 WebSecurityConfigurerAdapter, disabled ConditionalOnProperty method-security override, and unparsed spring security fail-closed", async () => {
    const ws1 = makeTempDir("phase-c4-boot2-");
    writeFiles(ws1, {
      "pom.xml": `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>`,
      "src/main/resources/application.properties": `sec.enabled=true\n`,
      "src/test/resources/application.properties": `sec.enabled=false\n`,
      "src/main/java/com/acme/LegacySecConfig.java": `package com.acme;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
@ConditionalOnProperty(name = "sec.enabled", havingValue = "true")
public class LegacySecConfig extends WebSecurityConfigurerAdapter {
  @Override
  protected void configure(HttpSecurity http) throws Exception {
    http.authorizeRequests()
      .antMatchers("/health").permitAll()
      .anyRequest().authenticated();
  }
}
`,
      "src/main/java/com/acme/HealthController.java": `package com.acme;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class HealthController {
  @GetMapping("/health") public String health() { return "ok"; }
  @GetMapping("/orders") public String orders() { return "secret"; }
}
`,
    });

    const res1 = await compileCodebaseMap(ws1, { codeParser: sharedParser });
    const h1 = res1.map.entry_points.find((e) => e.path === "/health");
    const o1 = res1.map.entry_points.find((e) => e.path === "/orders");
    expect(h1?.guard_status).toBe("verified_none");
    expect(o1?.guard_status).toBe("resolved");
    expect(o1?.guards).toContain("spring:authenticated");

    // Case B: `spring-boot-starter-security` with custom unparsed RequestMatcher -> fail-closed `global_filter_unparsed`
    const ws2 = makeTempDir("phase-c4-unparsed-");
    writeFiles(ws2, {
      "pom.xml": `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>`,
      "src/main/java/com/acme/CustomMatcherConfig.java": `package com.acme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
public class CustomMatcherConfig {
  @Bean
  public SecurityFilterChain chain(HttpSecurity http) throws Exception {
    return http.authorizeHttpRequests(Customizer.withDefaults()).build();
  }
}
`,
      "src/main/java/com/acme/OpenController.java": `package com.acme;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class OpenController {
  @GetMapping("/data") public String data() { return "data"; }
}
`,
    });

    const res2 = await compileCodebaseMap(ws2, { codeParser: sharedParser });
    const d = res2.map.entry_points.find((e) => e.path === "/data");
    expect(d?.guard_status).toBe("unresolved_dynamic");
    expect(d?.guard_unresolved_reason).toBe("global_filter_unparsed");
  });
});
