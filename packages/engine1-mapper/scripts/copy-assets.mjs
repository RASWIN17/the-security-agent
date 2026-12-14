import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const pkgRoot = path.resolve(__dirname, "..");
const srcQueriesDir = path.join(pkgRoot, "src", "queries");
const distQueriesDir = path.join(pkgRoot, "dist", "queries");

function copyScmRecursive(srcDir, dstDir) {
  if (!fs.existsSync(srcDir)) {
    return;
  }
  const entries = fs.readdirSync(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyScmRecursive(srcPath, dstPath);
    } else if (entry.isFile() && entry.name.endsWith(".scm")) {
      fs.mkdirSync(dstDir, { recursive: true });
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

copyScmRecursive(srcQueriesDir, distQueriesDir);
