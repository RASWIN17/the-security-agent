export function readAgentCacheDir() {
  return process.env.AGENT_TOOL_CACHE_DIR || "/tmp/tool-cache";
}
