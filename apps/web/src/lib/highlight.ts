// Shiki syntax highlighting rendered as CSS classes (never inline styles, so
// the nonce CSP stays strict). A private theme gives each token category a
// unique sentinel colour; tokens are then mapped back to `.tk-*` classes,
// whose real colours live in globals.css and follow the light/dark theme.
//
// Uses the JavaScript regex engine (no WebAssembly) and loads lazily.

import type { HighlighterCore, ThemeRegistrationRaw } from "shiki/core";

export interface Tok {
  text: string;
  cls: string;
}

const SENTINELS: Record<string, string> = {
  "#000001": "tk-fg",
  "#000002": "tk-comment",
  "#000003": "tk-string",
  "#000004": "tk-keyword",
  "#000005": "tk-number",
  "#000006": "tk-function",
  "#000007": "tk-type",
  "#000008": "tk-property",
  "#000009": "tk-tag",
  "#00000a": "tk-attr",
  "#00000b": "tk-punct",
};

const THEME: ThemeRegistrationRaw = {
  name: "shipgate-classes",
  type: "dark",
  settings: [
    { settings: { foreground: "#000001", background: "#000000" } },
    { scope: ["comment", "punctuation.definition.comment"], settings: { foreground: "#000002" } },
    { scope: ["string", "string.quoted", "string.template", "string.regexp"], settings: { foreground: "#000003" } },
    {
      scope: ["keyword", "storage", "storage.type", "storage.modifier", "keyword.control", "keyword.operator.new", "keyword.other"],
      settings: { foreground: "#000004" },
    },
    { scope: ["constant.numeric", "constant.language", "constant.character", "constant.other"], settings: { foreground: "#000005" } },
    { scope: ["entity.name.function", "support.function", "meta.function-call.generic"], settings: { foreground: "#000006" } },
    { scope: ["entity.name.type", "entity.name.class", "support.type", "support.class", "entity.name.namespace"], settings: { foreground: "#000007" } },
    { scope: ["variable.other.property", "meta.object-literal.key", "support.type.property-name", "variable.other.object.property"], settings: { foreground: "#000008" } },
    { scope: ["entity.name.tag"], settings: { foreground: "#000009" } },
    { scope: ["entity.other.attribute-name"], settings: { foreground: "#00000a" } },
    { scope: ["punctuation", "meta.brace", "keyword.operator"], settings: { foreground: "#00000b" } },
  ],
};

const LANGS = ["typescript", "tsx", "javascript", "jsx", "json", "sql", "rust", "python", "yaml", "toml", "bash", "nginx"] as const;

let highlighter: Promise<HighlighterCore> | null = null;

function load(): Promise<HighlighterCore> {
  highlighter ??= (async () => {
    const [{ createHighlighterCore }, { createJavaScriptRegexEngine }] = await Promise.all([
      import("shiki/core"),
      import("shiki/engine/javascript"),
    ]);
    return createHighlighterCore({
      themes: [THEME],
      langs: [
        import("shiki/langs/typescript.mjs"),
        import("shiki/langs/tsx.mjs"),
        import("shiki/langs/javascript.mjs"),
        import("shiki/langs/jsx.mjs"),
        import("shiki/langs/json.mjs"),
        import("shiki/langs/sql.mjs"),
        import("shiki/langs/rust.mjs"),
        import("shiki/langs/python.mjs"),
        import("shiki/langs/yaml.mjs"),
        import("shiki/langs/toml.mjs"),
        import("shiki/langs/bash.mjs"),
        import("shiki/langs/nginx.mjs"),
      ],
      engine: createJavaScriptRegexEngine(),
    });
  })();
  return highlighter;
}

/** Tokenizes `code` into lines of class-tagged tokens. Unknown languages and
 *  failures fall back to plain text, never throw. */
export async function highlightLines(code: string, lang: string): Promise<Tok[][]> {
  const plain = () => code.split("\n").map((l) => [{ text: l, cls: "tk-fg" }]);
  if (!(LANGS as readonly string[]).includes(lang)) return plain();
  try {
    const hl = await load();
    const { tokens } = hl.codeToTokens(code, { lang, theme: "shipgate-classes" });
    return tokens.map((line) =>
      line.map((t) => ({ text: t.content, cls: SENTINELS[(t.color ?? "").toLowerCase()] ?? "tk-fg" })),
    );
  } catch {
    return plain();
  }
}
