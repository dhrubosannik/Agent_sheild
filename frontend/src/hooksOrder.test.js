import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * Rules-of-hooks guard (no ESLint in this project). A component must call
 * every hook before its first conditional return; otherwise React sees a
 * different number of hooks on different renders and throws error #310.
 * That happened in App.jsx once a signed-in user reached the dashboard.
 */
const SRC = new URL(".", import.meta.url).pathname;
const TOP_LEVEL_HOOK = /^ {2}(?:(?:const|let)\s+[^=]+=\s*)?use[A-Z]\w*\(/;
const TOP_LEVEL_EXIT = /^ {2}(?:if\s*\(.*\)\s*(?:return\b|\{\s*$)|return\b)/;

function componentFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return componentFiles(path);
    return /\.jsx$/.test(entry.name) && !/\.test\./.test(entry.name) ? [path] : [];
  });
}

function hooksAfterFirstExit(source) {
  const lines = source.split("\n");
  const firstExit = lines.findIndex((line) => TOP_LEVEL_EXIT.test(line));
  if (firstExit < 0) return [];
  return lines
    .map((line, index) => ({ line: line.trim(), number: index + 1 }))
    .filter(({ line, number }) => number > firstExit + 1 && TOP_LEVEL_HOOK.test(`  ${line}`) && lines[number - 1].startsWith("  ") && !lines[number - 1].startsWith("   "));
}

describe("rules of hooks", () => {
  it("detects a hook after a conditional return", () => {
    const bad = "function A() {\n  const [a] = useState(1);\n  if (a) return null;\n  const b = useMemo(() => 1, []);\n  return b;\n}";
    expect(hooksAfterFirstExit(bad).map((h) => h.number)).toEqual([4]);
  });

  it.each(componentFiles(SRC).map((path) => [path.slice(SRC.length), path]))(
    "%s calls no hook after its first conditional return",
    (_name, path) => {
      expect(hooksAfterFirstExit(readFileSync(path, "utf8"))).toEqual([]);
    },
  );
});
