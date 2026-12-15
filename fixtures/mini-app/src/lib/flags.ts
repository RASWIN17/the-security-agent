export function readDynamicFlag(flagName: string): string | undefined {
  return process.env[flagName];
}
