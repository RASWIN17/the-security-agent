import { spawn } from "node:child_process";
import { NextRequest, NextResponse } from "next/server";

export async function POST(req: NextRequest) {
  const body = await req.json();
  const child = spawn("python3", ["worker.py", String(body.task || "ping")], {
    shell: process.platform === "win32",
  });
  return NextResponse.json({ pid: child.pid });
}
