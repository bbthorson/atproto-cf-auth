/// <reference types="node" />
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const SERVICE_AUTH_DIR = dirname(fileURLToPath(import.meta.url));

/** Strip JS/TS line and block comments while preserving string literals. */
function stripComments(source: string): string {
  let out = "";
  let i = 0;
  let quote: "'" | '"' | "`" | null = null;
  let inLineComment = false;
  let inBlockComment = false;

  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out += "\n";
      }
      i++;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 2;
        continue;
      }
      if (ch === "\n") out += "\n";
      i++;
      continue;
    }
    if (quote) {
      out += ch;
      if (ch === "\\") {
        if (next !== undefined) {
          out += next;
          i += 2;
          continue;
        }
      } else if (ch === quote) {
        quote = null;
      }
      i++;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 2;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
    }
    out += ch;
    i++;
  }
  return out;
}

describe("service-auth Workers compatibility", () => {
  const sourceFiles = readdirSync(SERVICE_AUTH_DIR)
    .filter((name) => name.endsWith(".ts") && !name.endsWith(".test.ts"))
    .sort();

  it("finds service-auth source modules", () => {
    expect(sourceFiles.length).toBeGreaterThan(0);
  });

  it.each(sourceFiles)("%s has no node:* imports, Buffer usage, runtime ../server/ imports, or redirect: 'error'", (file) => {
    const raw = readFileSync(join(SERVICE_AUTH_DIR, file), "utf8");
    const code = stripComments(raw);

    expect(code).not.toMatch(/["']node:/);
    expect(code).not.toMatch(/\bBuffer\b/);
    expect(code).not.toMatch(/redirect\s*:\s*["']error["']/);

    for (const stmt of code.matchAll(/(?:^|\n)\s*(import|export)\s+([\s\S]*?)\s+from\s+["']([^"']+)["']/g)) {
      const kind = stmt[1];
      const clause = stmt[2] ?? "";
      const specifier = stmt[3] ?? "";
      if (specifier.startsWith("../server/")) {
        expect(clause, `${file}: runtime ${kind} from ${specifier}`).toMatch(/^type\s+/);
      }
    }
  });
});
