export function getBenchmarkAuditKey(): string {
  return process.env.BENCH_AUDIT_KEY || "";
}
