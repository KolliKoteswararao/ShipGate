// Unified diff parsing for the side-by-side Auto-Fix view.

export interface DiffSide {
  no: number;
  text: string;
  kind: "ctx" | "del" | "add";
}

export interface DiffRow {
  left: DiffSide | null;
  right: DiffSide | null;
}

export interface DiffHunk {
  header: string;
  rows: DiffRow[];
  /** Old-side and new-side source lines, in order, for syntax highlighting. */
  oldLines: string[];
  newLines: string[];
}

export interface DiffFile {
  oldPath: string;
  newPath: string;
  hunks: DiffHunk[];
}

const HUNK = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/;

function stripPrefix(p: string): string {
  const s = p.trim().split("\t")[0] ?? "";
  if (s === "/dev/null") return s;
  return s.replace(/^[ab]\//, "");
}

export function parseUnifiedDiff(diff: string): DiffFile[] {
  const files: DiffFile[] = [];
  let file: DiffFile | null = null;
  let hunk: DiffHunk | null = null;
  let oldNo = 0;
  let newNo = 0;
  let dels: DiffSide[] = [];
  let adds: DiffSide[] = [];

  const flush = () => {
    if (!hunk) return;
    const n = Math.max(dels.length, adds.length);
    for (let i = 0; i < n; i++) hunk.rows.push({ left: dels[i] ?? null, right: adds[i] ?? null });
    dels = [];
    adds = [];
  };

  for (const raw of diff.replace(/\r\n/g, "\n").replace(/\n+$/, "").split("\n")) {
    if (raw.startsWith("--- ")) {
      flush();
      hunk = null;
      file = { oldPath: stripPrefix(raw.slice(4)), newPath: "", hunks: [] };
      files.push(file);
      continue;
    }
    if (raw.startsWith("+++ ") && file && !file.newPath) {
      file.newPath = stripPrefix(raw.slice(4));
      continue;
    }
    const m = HUNK.exec(raw);
    if (m && file) {
      flush();
      oldNo = Number(m[1]);
      newNo = Number(m[2]);
      hunk = { header: raw, rows: [], oldLines: [], newLines: [] };
      file.hunks.push(hunk);
      continue;
    }
    if (!hunk) continue;
    if (raw.startsWith("\\")) continue; // "\ No newline at end of file"
    const tag = raw[0];
    const text = raw.slice(1);
    if (tag === "-") {
      dels.push({ no: oldNo++, text, kind: "del" });
      hunk.oldLines.push(text);
    } else if (tag === "+") {
      adds.push({ no: newNo++, text, kind: "add" });
      hunk.newLines.push(text);
    } else if (tag === " " || raw === "") {
      flush();
      hunk.rows.push({ left: { no: oldNo++, text, kind: "ctx" }, right: { no: newNo++, text, kind: "ctx" } });
      hunk.oldLines.push(text);
      hunk.newLines.push(text);
    }
  }
  flush();
  return files.filter((f) => f.hunks.length > 0);
}

export function languageFor(path: string): string {
  const ext = path.toLowerCase().split(".").pop() ?? "";
  const map: Record<string, string> = {
    ts: "typescript",
    mts: "typescript",
    cts: "typescript",
    tsx: "tsx",
    js: "javascript",
    mjs: "javascript",
    cjs: "javascript",
    jsx: "jsx",
    json: "json",
    sql: "sql",
    rs: "rust",
    py: "python",
    yml: "yaml",
    yaml: "yaml",
    toml: "toml",
    sh: "bash",
    conf: "nginx",
  };
  return map[ext] ?? "text";
}
