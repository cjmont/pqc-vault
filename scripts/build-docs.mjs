#!/usr/bin/env node
// Builds the documentation site in docs/ from site/<language>/*.md.
//
//   node scripts/build-docs.mjs                  write docs/ and the generated parts of README.md
//   node scripts/build-docs.mjs --check          fail if they are not what the sources produce
//   node scripts/build-docs.mjs --run-examples   run every JavaScript example of the pages
//                                                against the built package
//   node scripts/build-docs.mjs --run-java-examples   run every Java example of the pages that needs
//                                                only the JDK, with the java on the PATH (JDK 24
//                                                or newer); the ones that use pqc-vault are run by
//                                                the tests of the Java package (DocsTest)
//   A page whose front matter names a sample project ("sample: examples/react") shows files of
//   it: every ts, tsx and mjs block of the page must be lines of one of its files, comments apart.
//   node scripts/build-docs.mjs --drafts         preview the site with the pages that wait for
//                                                something (see AVAILABLE), in target/docs-preview/
//
// The site is plain HTML with no script: crawlers that do not run JavaScript,
// which is most of the ones behind AI answers, read everything. Each page
// carries schema.org data (the software, the article, the FAQ) built from the
// same text a person reads, so the two cannot drift apart. Every page exists
// in every language, with the same sections. The version and the date come
// from package.json and CHANGELOG.md. Files in site/static/ are copied as they are.
// The figures are drawn from their data by scripts/figures.mjs, once per language.
// The screenshots in site/shots/ are pictures of the sample projects as they
// run, taken by scripts/tutorial-media.mjs.

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { FIGURES } from "./figures.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SITE = "https://cjmont.github.io/pqc-vault/";
const REPO = "https://github.com/cjmont/pqc-vault";
const NPM = "https://www.npmjs.com/package/pqc-vault";
const CRATE = "https://crates.io/crates/pqc-vault";
const DOCS_RS = "https://docs.rs/pqc-vault";
const PYPI = "https://pypi.org/project/pqc-vault/";
const MAVEN = "https://central.sonatype.com/artifact/io.github.cjmont/pqc-vault";
// What exists outside this repository. A page whose front matter says
// "requires: maven" is built only once this says so, and the same switch adds
// the Java package to the links, the structured data and llms.txt: the site
// never names a package that cannot be installed yet. --drafts previews the
// site with everything switched on. When switching one on, also add it to the
// pages that list where pqc-vault runs (the home page, the guides that name
// the languages and the README).
const AVAILABLE = { pypi: true, maven: true };
const DRAFTS = process.argv.includes("--drafts");
function available(what) {
  if (!(what in AVAILABLE)) throw new Error(`nothing is known about "${what}"`);
  return DRAFTS || AVAILABLE[what];
}
const PYTHON = available("pypi");
const JAVA = available("maven");
// The picture that link previews show: site/static/pqc-banner.jpg.
const BANNER = {
  url: `${SITE}pqc-banner.jpg`,
  width: 1600,
  height: 825,
  alt: "pqc-vault: hybrid post-quantum cryptography for Node.js, Python, Rust and Java",
};
const AUTHOR = { "@type": "Person", name: "carlosmontanor", url: "https://github.com/cjmont" };
// IndexNow key: public by design, it only proves that this site asked to be crawled.
const INDEXNOW_KEY = "aa050c91c25ccccf0f364619ae369dc7";
const HOME = "index";
const LANGS = {
  en: {
    path: "",
    locale: "en_US",
    name: "English",
    contents: "Contents",
    skip: "Skip to content",
    version: "Version",
    updated: "Updated",
    guides: "Guides",
    figure: "Figure",
    library: "pqc-vault documentation",
    libraryNote: "Install, examples, API, sizes and FAQ of the library.",
    footer: "pqc-vault is open source under the Apache-2.0 license. This site is generated from the repository.",
  },
  es: {
    path: "es/",
    locale: "es_ES",
    name: "Español",
    contents: "Contenido",
    skip: "Ir al contenido",
    version: "Versión",
    updated: "Actualizado",
    guides: "Guías",
    figure: "Figura",
    library: "Documentación de pqc-vault",
    libraryNote: "Instalación, ejemplos, API, tamaños y preguntas frecuentes de la librería.",
    footer: "pqc-vault es código abierto con licencia Apache-2.0. Este sitio se genera a partir del repositorio.",
  },
};
// Crawlers behind AI search and AI answers, named so that the policy is explicit.
const AI_CRAWLERS = [
  "OAI-SearchBot",
  "ChatGPT-User",
  "GPTBot",
  "ClaudeBot",
  "Claude-SearchBot",
  "Claude-User",
  "PerplexityBot",
  "Perplexity-User",
  "Google-Extended",
  "Applebot-Extended",
  "Amazonbot",
  "meta-externalagent",
  "MistralAI-User",
  "DuckAssistBot",
  "CCBot",
];
const SOFTWARE_KEYWORDS = [
  "post-quantum cryptography",
  "post-quantum encryption",
  "hybrid encryption",
  "ML-KEM-768",
  "ML-DSA-65",
  "X25519",
  "Ed25519",
  "AES-256-GCM",
  "FIPS 203",
  "FIPS 204",
  "harvest now, decrypt later",
  "Node.js",
  "Rust",
  "WebAssembly",
  "browser",
  "React",
  "Angular",
];

const read = (path) => readFileSync(join(ROOT, path), "utf8").replace(/\r\n/g, "\n");

// The screenshots of site/shots/: the file, and the size a page shows it at.
// They are taken at two device pixels per CSS pixel.
const SHOTS = new Map(
  (() => {
    try {
      return readdirSync(join(ROOT, "site", "shots")).sort();
    } catch {
      return [];
    }
  })().map((file) => {
    const bytes = readFileSync(join(ROOT, "site", "shots", file));
    if (!/^[a-z0-9-]+\.png$/.test(file) || bytes.toString("latin1", 1, 4) !== "PNG") {
      throw new Error(`site/shots/${file}: a screenshot is a PNG with a name in lower case`);
    }
    return [
      file.slice(0, -4),
      { path: `shots/${file}`, bytes, width: Math.round(bytes.readUInt32BE(16) / 2), height: Math.round(bytes.readUInt32BE(20) / 2) },
    ];
  }),
);

const version = JSON.parse(read("packages/pqc-vault/package.json")).version;
const released = new RegExp(`^## \\[${version.replace(/\./g, "\\.")}\\] - (\\d{4}-\\d{2}-\\d{2})$`, "m").exec(
  read("CHANGELOG.md"),
);
if (!released) throw new Error(`CHANGELOG.md has no dated entry for ${version}`);
const date = released[1];

// ---- A small Markdown subset: exactly what the sources use, anything else is an error ----

const esc = (text) =>
  text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

const LINK = /\[([^\]]+)\]\(([^)\s]+)\)/g;

function inlineHtml(text) {
  return text
    .split(/(`[^`]+`)/)
    .map((part) =>
      part.length > 2 && part.startsWith("`") && part.endsWith("`")
        ? `<code>${esc(part.slice(1, -1))}</code>`
        : esc(part)
            .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
            .replace(LINK, (_, label, url) => `<a href="${url}">${label}</a>`),
    )
    .join("");
}

const inlineText = (text) =>
  text.replace(/`([^`]+)`/g, "$1").replace(/\*\*(.+?)\*\*/g, "$1").replace(LINK, "$1");

function cells(row) {
  const out = [];
  let cell = "";
  let inCode = false;
  for (const char of row.trim().replace(/^\|/, "").replace(/\|$/, "")) {
    if (char === "`") inCode = !inCode;
    if (char === "|" && !inCode) {
      out.push(cell.trim());
      cell = "";
    } else {
      cell += char;
    }
  }
  out.push(cell.trim());
  return out;
}

function parse(markdown, where) {
  const lines = markdown.split("\n");
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    let match;
    if (line.trim() === "") {
      i++;
    } else if ((match = /^```(\w+)$/.exec(line))) {
      const body = [];
      for (i++; i < lines.length && lines[i] !== "```"; i++) body.push(lines[i]);
      if (i === lines.length) throw new Error(`${where}: a code block is not closed`);
      i++;
      blocks.push({ type: "code", lang: match[1], text: body.join("\n") });
    } else if ((match = /^!\[([^\]]+)\]\(figure:([a-z0-9-]+)\)$/.exec(line))) {
      // A figure of scripts/figures.mjs, with the caption shown under it.
      blocks.push({ type: "figure", name: match[2], caption: match[1] });
      i++;
    } else if ((match = /^!\[([^\]]+)\]\(shot:([a-z0-9-]+) "([^"]+)"\)$/.exec(line))) {
      // A screenshot of site/shots/, with what it shows in words and the caption under it.
      blocks.push({ type: "shot", name: match[2], caption: match[1], description: match[3] });
      i++;
    } else if ((match = /^(#{2,3}) (.+?)(?: \{#([a-z0-9-]+)\})?$/.exec(line))) {
      blocks.push({ type: match[1] === "##" ? "h2" : "h3", text: match[2], id: match[3] });
      i++;
    } else if (line.startsWith("|")) {
      const rows = [];
      for (; i < lines.length && lines[i].startsWith("|"); i++) rows.push(cells(lines[i]));
      if (rows.length < 3 || !rows[1].every((cell) => /^-+$/.test(cell))) {
        throw new Error(`${where}: a table needs a header, a separator and a row`);
      }
      blocks.push({ type: "table", head: rows[0], rows: rows.slice(2) });
    } else if (line.startsWith("- ")) {
      const items = [];
      for (; i < lines.length && lines[i].startsWith("- "); i++) items.push(lines[i].slice(2));
      blocks.push({ type: "ul", items });
    } else if (/^(#|>|!|\* |\s|```)/.test(line)) {
      throw new Error(`${where}: not understood: ${line}`);
    } else {
      blocks.push({ type: "p", text: line });
      i++;
    }
  }
  return blocks;
}

// ---- Sample projects ----

// A tutorial for a framework shows the files of a project in examples/, which
// is built and run by its own tests. What the page shows must be what that
// project holds: each block is a run of lines of one of its files. Comments and
// blank lines are left out of the comparison, since a translation changes them.
const SAMPLE_LANGS = ["ts", "tsx", "mjs"];
const NOT_SOURCE = new Set(["node_modules", "dist", ".next", ".angular", "test"]);
const codeLines = (text) =>
  text
    .split("\n")
    .map((line) => line.trimEnd())
    .filter((line) => line.trim() !== "" && !/^\s*(\/\/|\/\*|\*)/.test(line));

const samples = new Map();
function sampleFiles(sample) {
  if (!samples.has(sample)) {
    const files = [];
    const walk = (dir) => {
      for (const name of readdirSync(join(ROOT, dir)).sort()) {
        if (NOT_SOURCE.has(name)) continue;
        const path = `${dir}/${name}`;
        if (statSync(join(ROOT, path)).isDirectory()) walk(path);
        else if (/\.(ts|tsx|mjs)$/.test(name)) files.push({ path, lines: codeLines(read(path)) });
      }
    };
    walk(sample);
    samples.set(sample, files);
  }
  return samples.get(sample);
}

function checkSample(page, blocks) {
  const sample = page.meta.sample;
  if (!/^examples\/[a-z0-9-]+$/.test(sample)) throw new Error(`${page.where}: "sample" names a folder of examples/`);
  const files = sampleFiles(sample);
  const shown = blocks.filter((block) => block.type === "code" && SAMPLE_LANGS.includes(block.lang));
  if (shown.length === 0) throw new Error(`${page.where}: it names ${sample} and shows none of its files`);
  for (const block of shown) {
    const lines = codeLines(block.text);
    const found =
      lines.length > 0 &&
      files.some((file) =>
        file.lines.some((_, start) => lines.every((line, offset) => file.lines[start + offset] === line)),
      );
    if (!found) {
      throw new Error(`${page.where}: a ${block.lang} block is not in ${sample}. It starts with: ${lines[0] ?? "(only comments)"}`);
    }
  }
}

// ---- Sources ----

function frontMatter(lang, file) {
  const where = `site/${lang}/${file}`;
  const split = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(read(where));
  if (!split) throw new Error(`${where}: no front matter`);
  const meta = Object.fromEntries(
    split[1].split("\n").map((line) => {
      const at = line.indexOf(": ");
      return [line.slice(0, at), line.slice(at + 2)];
    }),
  );
  for (const field of ["key", "headline", "title", "description", "tagline"]) {
    if (!meta[field]) throw new Error(`${where}: no "${field}" in the front matter`);
  }
  if ((meta.key === HOME) === Boolean(meta.slug)) throw new Error(`${where}: only the home page has no slug`);
  const url = SITE + LANGS[lang].path + (meta.slug ? `${meta.slug}/` : "");
  return { lang, where, meta, key: meta.key, url, source: split[2] };
}

function load(page, pagesOfLang) {
  const { lang, where } = page;
  const body = page.source
    .replaceAll("{{version}}", version)
    .replaceAll("{{date}}", date)
    .replace(/\{\{page:([a-z0-9-]+)\}\}/g, (_, key) => {
      const target = pagesOfLang.find((other) => other.key === key);
      if (!target) throw new Error(`${where}: no page "${key}" in this language`);
      return target.url;
    });
  // "{{ value }}" with spaces is the interpolation of an Angular template, in a code block.
  if (/\{\{[^\s}]/.test(body)) throw new Error(`${where}: a placeholder was not replaced`);
  const blocks = parse(body, where);
  for (const block of blocks) {
    if (block.type === "figure" && !FIGURES[block.name]) throw new Error(`${where}: no figure "${block.name}"`);
    if (block.type === "shot" && !SHOTS.has(block.name)) throw new Error(`${where}: no screenshot "${block.name}" in site/shots`);
  }
  if (page.meta.sample) checkSample(page, blocks);

  // Sections: every h2 opens one and must have an id, the same ids in every language.
  const sections = [];
  for (const block of blocks) {
    if (block.type === "h2") {
      if (!block.id) throw new Error(`${where}: "${block.text}" needs an {#id}`);
      sections.push({ id: block.id, title: block.text, blocks: [] });
    } else if (sections.length === 0) {
      throw new Error(`${where}: text before the first section`);
    } else {
      sections.at(-1).blocks.push(block);
    }
  }

  // The FAQ: every h3 of that section is a question, the paragraphs after it are its answer.
  const faq = [];
  for (const block of sections.find((section) => section.id === "faq")?.blocks ?? []) {
    if (block.type === "h3") faq.push({ question: block.text, answer: [] });
    else if (block.type === "p" && faq.length) faq.at(-1).answer.push(block.text);
    else throw new Error(`${where}: the FAQ holds questions and paragraphs only`);
  }
  if (faq.length === 0 || faq.some((entry) => entry.answer.length === 0)) {
    throw new Error(`${where}: the FAQ is empty or a question has no answer`);
  }
  return { ...page, body, blocks, sections, faq };
}

const byLang = Object.fromEntries(
  Object.keys(LANGS).map((lang) => {
    const found = readdirSync(join(ROOT, "site", lang))
      .filter((file) => file.endsWith(".md"))
      .sort()
      .map((file) => frontMatter(lang, file))
      // A page that waits for something outside the repository is left out until it exists.
      .filter((page) => !page.meta.requires || available(page.meta.requires));
    // The home page first, then the guides in the order of their keys.
    found.sort((a, b) => (a.key === HOME ? -1 : b.key === HOME ? 1 : a.key.localeCompare(b.key)));
    return [lang, found.map((page) => load(page, found))];
  }),
);
const pages = Object.values(byLang).flat();
const pageOf = (lang, key) => byLang[lang].find((page) => page.key === key);
const guidesOf = (lang) => byLang[lang].filter((page) => page.key !== HOME);

// Every page exists in every language with the same sections, questions, blocks and figures.
const shape = (page) =>
  JSON.stringify([
    page.sections.map((section) => section.id),
    page.faq.length,
    page.blocks.map((block) => (block.type === "figure" || block.type === "shot" ? `${block.type}:${block.name}` : block.type)),
  ]);
const [firstLang, ...otherLangs] = Object.keys(LANGS);
for (const lang of otherLangs) {
  const keys = (code) => byLang[code].map((page) => page.key).join(",");
  if (keys(lang) !== keys(firstLang)) throw new Error(`site/${lang} and site/${firstLang} do not hold the same pages`);
  for (const page of byLang[lang]) {
    if (shape(page) !== shape(pageOf(firstLang, page.key))) {
      throw new Error(`${page.where} does not have the same sections, questions and blocks as its ${firstLang} version`);
    }
  }
}

// ---- Figures ----

const figuresOf = (page) => [...new Set(page.blocks.filter((block) => block.type === "figure").map((block) => block.name))];
const usedFigures = [...new Set(pages.flatMap(figuresOf))].sort();
for (const name of Object.keys(FIGURES)) {
  if (!usedFigures.includes(name)) throw new Error(`scripts/figures.mjs: no page uses the figure "${name}"`);
}

// Screenshots are the same picture in every language; the words about them are the page's.
const shotsOf = (page) => page.blocks.filter((block) => block.type === "shot");
const usedShots = [...new Set(pages.flatMap((page) => shotsOf(page).map((block) => block.name)))].sort();
for (const name of SHOTS.keys()) {
  if (!usedShots.includes(name)) throw new Error(`site/shots: no page uses the screenshot "${name}"`);
}
// The address of every image of a page: its figures, then its screenshots.
const imagesOf = (page) => [
  ...figuresOf(page).map((name) => SITE + figure(name, page.lang).path),
  ...[...new Set(shotsOf(page).map((block) => block.name))].map((name) => SITE + SHOTS.get(name).path),
];

// One drawing per figure and language: the file, its size, and its description
// in words, which is what a reader who cannot see the image gets.
const drawn = new Map();
function figure(name, lang) {
  const id = `${name}.${lang}`;
  if (!drawn.has(id)) {
    const svg = FIGURES[name](lang);
    const size = /viewBox="0 0 ([\d.]+) ([\d.]+)"/.exec(svg);
    const description = /<desc[^>]*>([^<]+)<\/desc>/.exec(svg);
    if (!size || !description) throw new Error(`figure ${id}: no size or no description`);
    if (/[\u2013\u2014]/.test(svg)) throw new Error(`figure ${id}: a dash in its text`);
    drawn.set(id, {
      path: `figures/${id}.svg`,
      svg,
      width: Math.round(Number(size[1])),
      height: Math.round(Number(size[2])),
      description: description[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&"),
    });
  }
  return drawn.get(id);
}

// ---- HTML ----

function blockHtml(block, page) {
  switch (block.type) {
    case "figure": {
      const { path, width, height, description } = figure(block.name, page.lang);
      // A relative address, so that a preview on disk shows the image too.
      const up = "../".repeat(page.url.slice(SITE.length).split("/").filter(Boolean).length);
      return `<figure>\n<div class="figure"><img src="${up}${path}" alt="${esc(description)}" width="${width}" height="${height}" loading="lazy" decoding="async"></div>\n<figcaption>${inlineHtml(block.caption)}</figcaption>\n</figure>`;
    }
    case "shot": {
      const { path, width, height } = SHOTS.get(block.name);
      const up = "../".repeat(page.url.slice(SITE.length).split("/").filter(Boolean).length);
      return `<figure>\n<div class="figure shot"><img src="${up}${path}" alt="${esc(block.description)}" width="${width}" height="${height}" loading="lazy" decoding="async"></div>\n<figcaption>${inlineHtml(block.caption)}</figcaption>\n</figure>`;
    }
    case "h3":
      return `<h3${block.id ? ` id="${block.id}"` : ""}>${inlineHtml(block.text)}</h3>`;
    case "p":
      return `<p>${inlineHtml(block.text)}</p>`;
    case "ul":
      return `<ul>\n${block.items.map((item) => `<li>${inlineHtml(item)}</li>`).join("\n")}\n</ul>`;
    case "code":
      return `<pre><code class="language-${["cjs", "mjs"].includes(block.lang) ? "js" : block.lang}">${esc(block.text)}</code></pre>`;
    case "table": {
      const rowHeads = block.head[0] === "";
      const head = block.head
        .map((cell) => (cell === "" ? "<td></td>" : `<th scope="col">${inlineHtml(cell)}</th>`))
        .join("");
      const rows = block.rows.map(
        (row) =>
          `<tr>${row
            .map((cell, column) =>
              column === 0 && rowHeads
                ? `<th scope="row">${inlineHtml(cell)}</th>`
                : `<td>${inlineHtml(cell)}</td>`,
            )
            .join("")}</tr>`,
      );
      return `<div class="table"><table>\n<thead><tr>${head}</tr></thead>\n<tbody>\n${rows.join("\n")}\n</tbody>\n</table></div>`;
    }
    default:
      throw new Error(`no HTML for a ${block.type} block`);
  }
}

const CSS = `
:root{color-scheme:light dark;--bg:#fbfcfc;--fg:#16202a;--muted:#55636f;--line:#d9e0e4;--soft:#eef3f4;--accent:#0b6b63;--code:#f1f5f6}
@media (prefers-color-scheme:dark){:root{--bg:#0f1519;--fg:#e6edf0;--muted:#9aa9b3;--line:#27333b;--soft:#162026;--accent:#5fd0c2;--code:#141d22}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-padding-top:1rem}
body{margin:0;background:var(--bg);color:var(--fg);font:17px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
.wrap{max-width:52rem;margin:0 auto;padding:0 1.25rem}
a{color:var(--accent);text-underline-offset:.15em}
a:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:2px}
.skip{position:absolute;left:-999rem}
.skip:focus{left:1rem;top:1rem;background:var(--bg);padding:.5rem .75rem;border:1px solid var(--line);border-radius:6px}
header{border-bottom:1px solid var(--line);padding:1.25rem 0 1.75rem;background:var(--soft)}
.top{display:flex;justify-content:space-between;gap:1rem;margin:0 0 1.5rem;font-size:.95rem}
.top a.home{font-weight:650;text-decoration:none}
h1{font-size:2.2rem;line-height:1.15;margin:0;letter-spacing:-.02em;text-wrap:balance}
.tagline{font-size:1.2rem;margin:.6rem 0 1rem;max-width:40rem;text-wrap:pretty}
.meta{margin:0;color:var(--muted);font-size:.95rem}
nav{border-bottom:1px solid var(--line);padding:.9rem 0;font-size:.95rem}
nav ul{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:.3rem 1.1rem}
nav li{margin:0}
section{padding-top:1rem}
h2{font-size:1.55rem;line-height:1.25;margin:2.2rem 0 .8rem;letter-spacing:-.01em;text-wrap:balance}
h3{font-size:1.1rem;line-height:1.35;margin:1.8rem 0 .5rem}
p,ul{margin:.8rem 0}
ul{padding-left:1.3rem}
li{margin:.35rem 0}
code{font:0.9em/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;background:var(--code);padding:.1em .3em;border-radius:4px}
pre{background:var(--code);border:1px solid var(--line);border-radius:8px;padding:1rem;overflow-x:auto;margin:1rem 0}
pre code{background:none;padding:0;font-size:.86rem;line-height:1.55}
.table{overflow-x:auto;margin:1rem 0}
table{border-collapse:collapse;width:100%;font-size:.95rem}
th,td{border:1px solid var(--line);padding:.5rem .7rem;text-align:left;vertical-align:top}
thead th{background:var(--soft)}
figure{margin:1.6rem 0}
.figure{overflow-x:auto;border:1px solid var(--line);border-radius:10px}
.figure img{display:block;width:100%;min-width:34rem;height:auto}
.shot{background:#f4f6f7}
.shot img{min-width:0;max-width:650px;margin:0 auto}
figcaption{margin-top:.5rem;color:var(--muted);font-size:.92rem}
.guides{list-style:none;padding:0}
.guides li{border:1px solid var(--line);border-radius:8px;padding:.8rem 1rem;margin:.6rem 0}
.guides a{font-weight:650}
.guides span{display:block;color:var(--muted);font-size:.95rem}
footer{border-top:1px solid var(--line);margin-top:3rem;padding:1.5rem 0 3rem;color:var(--muted);font-size:.92rem}
@media (max-width:40rem){body{font-size:16px}h1{font-size:1.75rem}}
`.trim();

const ICON =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230b6b63'/%3E%3Cpath d='M16 6l8 3v6c0 5-3.4 8.6-8 11-4.6-2.4-8-6-8-11V9z' fill='%23fff'/%3E%3C/svg%3E";

function structuredData(page) {
  const { lang, meta, url } = page;
  const home = pageOf(lang, HOME);
  const isHome = page.key === HOME;
  const software = {
    "@type": "SoftwareSourceCode",
    "@id": `${SITE}#software`,
    name: "pqc-vault",
    description: home.meta.description,
    url: home.url,
    codeRepository: REPO,
    programmingLanguage: ["Rust", "TypeScript", "JavaScript", ...(PYTHON ? ["Python"] : []), ...(JAVA ? ["Java"] : [])],
    runtimePlatform: ["Node.js", "Web browsers (WebAssembly)", "Rust", ...(PYTHON ? ["Python"] : []), ...(JAVA ? ["Java"] : [])],
    license: "https://www.apache.org/licenses/LICENSE-2.0",
    version,
    dateModified: date,
    isAccessibleForFree: true,
    author: AUTHOR,
    sameAs: [REPO, NPM, CRATE, DOCS_RS, ...(PYTHON ? [PYPI] : []), ...(JAVA ? [MAVEN] : [])],
    keywords: [...SOFTWARE_KEYWORDS, ...(PYTHON ? ["Python"] : []), ...(JAVA ? ["Java"] : [])],
  };
  const article = {
    "@type": "TechArticle",
    "@id": `${url}#article`,
    headline: isHome ? meta.title : meta.headline,
    description: meta.description,
    inLanguage: lang,
    url,
    mainEntityOfPage: url,
    datePublished: date,
    dateModified: date,
    author: AUTHOR,
    isPartOf: { "@id": `${SITE}#website` },
  };
  const images = imagesOf(page);
  // The figures of the page, then the banner that every page shares.
  article.image = [...images, BANNER.url];
  if (isHome) {
    article.about = { "@id": `${SITE}#software` };
  } else {
    const [name, sameAs] = meta.about.split(" | ");
    article.about = { "@type": "Thing", name, sameAs };
    article.mentions = { "@id": `${SITE}#software` };
  }
  const graph = [
    { "@type": "WebSite", "@id": `${SITE}#website`, url: SITE, name: "pqc-vault", inLanguage: Object.keys(LANGS) },
    software,
    article,
    {
      "@type": "FAQPage",
      "@id": `${url}#faq`,
      inLanguage: lang,
      isPartOf: { "@id": `${SITE}#website` },
      mainEntity: page.faq.map((entry) => ({
        "@type": "Question",
        name: inlineText(entry.question),
        acceptedAnswer: { "@type": "Answer", text: entry.answer.map(inlineText).join(" ") },
      })),
    },
  ];
  if (!isHome) {
    graph.push({
      "@type": "BreadcrumbList",
      itemListElement: [
        { "@type": "ListItem", position: 1, name: "pqc-vault", item: home.url },
        { "@type": "ListItem", position: 2, name: meta.headline, item: url },
      ],
    });
  }
  // "<" is escaped so that no text can close the script element.
  return JSON.stringify({ "@context": "https://schema.org", "@graph": graph }, null, 1).replace(/</g, "\\u003c");
}

function guidesHtml(page) {
  const strings = LANGS[page.lang];
  const entries = guidesOf(page.lang)
    .filter((guide) => guide.key !== page.key)
    .map((guide) => `<li><a href="${guide.url}">${esc(guide.meta.headline)}</a><span>${esc(guide.meta.tagline)}</span></li>`);
  if (page.key !== HOME) {
    entries.push(
      `<li><a href="${pageOf(page.lang, HOME).url}">${esc(strings.library)}</a><span>${esc(strings.libraryNote)}</span></li>`,
    );
  }
  return `<section id="guides">\n<h2>${esc(strings.guides)}</h2>\n<ul class="guides">\n${entries.join("\n")}\n</ul>\n</section>`;
}

function pageHtml(page) {
  const { lang, meta, url } = page;
  const strings = LANGS[lang];
  const isHome = page.key === HOME;
  const other = Object.keys(LANGS).find((code) => code !== lang);
  const alternates = Object.keys(LANGS)
    .map((code) => `<link rel="alternate" hreflang="${code}" href="${pageOf(code, page.key).url}">`)
    .join("\n");
  const sections = page.sections
    .map(
      (section) =>
        `<section id="${section.id}">\n<h2>${inlineHtml(section.title)}</h2>\n${section.blocks.map((block) => blockHtml(block, page)).join("\n")}\n</section>`,
    )
    .join("\n\n");
  const links = `<a href="${REPO}">GitHub</a> · <a href="${NPM}">npm</a> · <a href="${CRATE}">crates.io</a>${PYTHON ? ` · <a href="${PYPI}">PyPI</a>` : ""}${JAVA ? ` · <a href="${MAVEN}">Maven Central</a>` : ""} · <a href="${DOCS_RS}">docs.rs</a>`;
  const metaLine = isHome
    ? `${esc(strings.version)} ${version} · <time datetime="${date}">${date}</time> · ${links}`
    : `${esc(strings.updated)} <time datetime="${date}">${date}</time> · pqc-vault ${version} · ${links}`;
  const contents = [...page.sections.map((section) => [section.id, section.title]), ["guides", strings.guides]];
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(meta.title)}</title>
<meta name="description" content="${esc(meta.description)}">
<meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">
<meta name="author" content="${AUTHOR.name}">
<link rel="canonical" href="${url}">
${alternates}
<link rel="alternate" hreflang="x-default" href="${pageOf(firstLang, page.key).url}">
<link rel="alternate" type="text/markdown" href="${SITE}${strings.path}llms-full.txt" title="Markdown">
<meta property="og:type" content="${isHome ? "website" : "article"}">
<meta property="og:site_name" content="pqc-vault">
<meta property="og:title" content="${esc(meta.title)}">
<meta property="og:description" content="${esc(meta.description)}">
<meta property="og:url" content="${url}">
<meta property="og:locale" content="${strings.locale}">
<meta property="og:locale:alternate" content="${LANGS[other].locale}">
<meta property="og:image" content="${BANNER.url}">
<meta property="og:image:type" content="image/jpeg">
<meta property="og:image:width" content="${BANNER.width}">
<meta property="og:image:height" content="${BANNER.height}">
<meta property="og:image:alt" content="${esc(BANNER.alt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="${BANNER.url}">
<meta name="twitter:image:alt" content="${esc(BANNER.alt)}">
<meta name="theme-color" content="#0b6b63">
<link rel="icon" href="${ICON}">
<style>
${CSS}
</style>
<script type="application/ld+json">
${structuredData(page)}
</script>
</head>
<body>
<a class="skip" href="#main">${esc(strings.skip)}</a>
<header>
<div class="wrap">
<p class="top"><a class="home" href="${pageOf(lang, HOME).url}">pqc-vault</a> <a href="${pageOf(other, page.key).url}" hreflang="${other}" lang="${other}">${LANGS[other].name}</a></p>
<h1>${esc(meta.headline)}</h1>
<p class="tagline">${esc(meta.tagline)}</p>
<p class="meta">${metaLine}</p>
</div>
</header>
<nav aria-label="${esc(strings.contents)}">
<div class="wrap">
<ul>
${contents.map(([id, title]) => `<li><a href="#${id}">${inlineHtml(title)}</a></li>`).join("\n")}
</ul>
</div>
</nav>
<main id="main" class="wrap">
${sections}

${guidesHtml(page)}
</main>
<footer>
<div class="wrap">
<p>${esc(strings.footer)} <a href="${REPO}">${REPO.replace("https://", "")}</a></p>
</div>
</footer>
</body>
</html>
`;
}

// ---- Text for language models, crawlers and the README ----

// A figure becomes its image and its description in words.
const plainMarkdown = (page) =>
  page.body
    .replace(/ \{#[a-z0-9-]+\}$/gm, "")
    .replace(/^```(cjs|mjs)$/gm, "```js")
    .replace(/^!\[([^\]]+)\]\(figure:([a-z0-9-]+)\)$/gm, (_, caption, name) => {
      const { path, description } = figure(name, page.lang);
      return `![${caption}](${SITE}${path})\n\n${LANGS[page.lang].figure}: ${description}`;
    })
    .replace(/^!\[([^\]]+)\]\(shot:([a-z0-9-]+) "([^"]+)"\)$/gm, (_, caption, name, description) => {
      return `![${caption}](${SITE}${SHOTS.get(name).path})\n\n${LANGS[page.lang].figure}: ${description}`;
    })
    .trim();

// Everything on the site in one Markdown file, per language.
function llmsFull(lang) {
  return `${byLang[lang]
    .map(
      (page) =>
        `# ${page.meta.headline === "pqc-vault" ? page.meta.title : page.meta.headline}\n\n> ${page.meta.description}\n\nPage: ${page.url}. pqc-vault ${version}, ${date}. Source: ${REPO}.\n\n${plainMarkdown(page)}`,
    )
    .join("\n\n---\n\n")}\n`;
}

function llmsIndex() {
  const home = pageOf(firstLang, HOME);
  const facts = home.sections.find((section) => section.id === "what").blocks.find((block) => block.type === "ul");
  const guideLinks = (lang) =>
    guidesOf(lang)
      .map((guide) => `- [${guide.meta.headline}](${guide.url}): ${guide.meta.tagline}`)
      .join("\n");
  return `# pqc-vault

> ${home.meta.description}

${facts.items.map((item) => `- ${item}`).join("\n")}
- Not a FIPS 140-3 validated module, and no independent third-party security audit.

## Documentation

- [Full documentation as Markdown](${SITE}llms-full.txt): the library documentation and every guide in one file
- [Documentation site, English](${SITE}): install, examples, API, sizes and FAQ
- [Documentation site, Spanish](${SITE}es/): the same content in Spanish
- [Node.js and browser guide](${REPO}/blob/main/packages/pqc-vault/README.md): usage from JavaScript and TypeScript in Node.js and in a web page, error codes, upgrade notes
- [Rust guide](${REPO}/blob/main/crates/pqc-vault-core/README.md): usage from Rust, with recipes
${PYTHON ? `- [Python guide](${REPO}/blob/main/crates/pqc-vault-py/README.md): usage from Python, error classes, threads and asyncio\n` : ""}${JAVA ? `- [Java guide](${REPO}/blob/main/packages/pqc-vault-java/README.md): usage from Java, exception classes, the native library\n` : ""}- [Rust API reference](${DOCS_RS}): every function and type of the crate

## Guides

${guideLinks("en")}

## Guides in Spanish

- [Full documentation in Spanish as Markdown](${SITE}es/llms-full.txt)
${guideLinks("es")}

## Source and packages

- [Repository](${REPO}): source code, tests, test vectors, fuzz targets
- [npm package](${NPM}): \`npm install pqc-vault\`
- [crates.io crate](${CRATE}): \`cargo add pqc-vault\`
${PYTHON ? `- [PyPI package](${PYPI}): \`pip install pqc-vault\`\n` : ""}${JAVA ? `- [Maven Central](${MAVEN}): \`io.github.cjmont:pqc-vault\`\n` : ""}
## Optional

- [Changelog](${REPO}/blob/main/CHANGELOG.md): what changed in each version
- [Security policy](${REPO}/blob/main/SECURITY.md): supported versions and how to report a vulnerability
`;
}

function sitemap() {
  const urls = pages
    .map((page) => {
      const alternates = Object.keys(LANGS)
        .map((code) => `    <xhtml:link rel="alternate" hreflang="${code}" href="${pageOf(code, page.key).url}"/>`)
        .join("\n");
      const images = imagesOf(page)
        .map((address) => `\n    <image:image>\n      <image:loc>${address}</image:loc>\n    </image:image>`)
        .join("");
      return `  <url>\n    <loc>${page.url}</loc>\n    <lastmod>${date}</lastmod>\n${alternates}${images}\n  </url>`;
    })
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
${urls}
</urlset>
`;
}

function robots() {
  return `# Everything on this site may be crawled, indexed, quoted and used in answers.
#
# A crawler reads robots.txt at the root of a host. This file takes effect when
# the site is served from the root of its own domain. Under
# cjmont.github.io/pqc-vault/ the host has no robots.txt, which also allows
# everything.

User-agent: *
Allow: /

# Search and answer engines built on language models, named one by one.
${AI_CRAWLERS.map((agent) => `User-agent: ${agent}`).join("\n")}
Allow: /

Sitemap: ${SITE}sitemap.xml
`;
}

// Replaces what is between two markers of README.md.
function between(readme, name, content) {
  const start = `<!-- ${name}:start -->`;
  const end = `<!-- ${name}:end -->`;
  const from = readme.indexOf(start);
  const to = readme.indexOf(end);
  if (from === -1 || to === -1 || to < from) throw new Error(`README.md: no ${start} ... ${end}`);
  return `${readme.slice(0, from)}${start}\n<!-- Generated by scripts/build-docs.mjs from site/. -->\n\n${content}\n\n${readme.slice(to)}`;
}

function readme() {
  let text = read("README.md");
  for (const lang of Object.keys(LANGS)) {
    const guides = guidesOf(lang)
      .map((guide) => `- [${guide.meta.headline}](${guide.url}): ${guide.meta.tagline}`)
      .join("\n");
    const faq = pageOf(lang, HOME)
      .faq.map((entry) => `### ${entry.question}\n\n${entry.answer.join("\n\n")}`)
      .join("\n\n");
    text = between(between(text, `guides:${lang}`, guides), `faq:${lang}`, faq);
  }
  return text;
}

// ---- Build, check, run ----

if (process.argv.includes("--run-examples")) {
  const packageDir = join(ROOT, "packages", "pqc-vault");
  const dir = join(packageDir, ".docs-examples");
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir);
  let count = 0;
  try {
    for (const page of pages) {
      const examples = page.blocks.filter((block) => block.type === "code" && ["js", "cjs"].includes(block.lang));
      for (const [index, block] of examples.entries()) {
        const file = join(dir, `${page.lang}-${page.key}-${index + 1}.${block.lang === "cjs" ? "cjs" : "mjs"}`);
        writeFileSync(file, `${block.text}\n`);
        // Inside the package, "pqc-vault" resolves to the package itself.
        execFileSync(process.execPath, [file], { cwd: packageDir, stdio: ["ignore", "ignore", "inherit"] });
        count++;
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  console.log(`ok: ${count} examples of the documentation run`);
  process.exit(0);
}

// The Java examples are whole programs: each runs as it is, from its source file.
if (process.argv.includes("--run-java-examples")) {
  const dir = join(ROOT, "target", "docs-java-examples");
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  let count = 0;
  try {
    for (const page of pages) {
      // The examples that use pqc-vault need its JAR: DocsTest runs those. The
      // ones that need a framework are files of examples/spring-boot, which
      // has its own tests; DocsTest checks that they say the same.
      const examples = page.blocks.filter(
        (block) =>
          block.type === "code" &&
          block.lang === "java" &&
          !block.text.includes("io.github.cjmont.pqcvault") &&
          !/org\.springframework|jakarta\.persistence/.test(block.text),
      );
      for (const [index, block] of examples.entries()) {
        const file = join(dir, `${page.lang}-${page.key}-${index + 1}.java`);
        writeFileSync(file, `${block.text}\n`);
        execFileSync("java", [file], { stdio: ["ignore", "ignore", "inherit"] });
        count++;
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  console.log(`ok: ${count} Java examples of the documentation run`);
  process.exit(0);
}

// Files served as they are, such as the ownership proofs that search engines ask for.
const staticFiles = (() => {
  try {
    return readdirSync(join(ROOT, "site", "static")).sort();
  } catch {
    return [];
  }
})();

// Images are copied byte for byte; anything else is text.
const BINARY = /\.(jpe?g|png|webp|gif|ico)$/i;
const staticFile = (file) =>
  BINARY.test(file) ? readFileSync(join(ROOT, "site", "static", file)) : read(`site/static/${file}`);
const sameContent = (path, content) =>
  Buffer.isBuffer(content) ? readFileSync(join(ROOT, path)).equals(content) : read(path) === content;

const outputs = new Map([
  ["docs/.nojekyll", ""],
  ...staticFiles.map((file) => [`docs/${file}`, staticFile(file)]),
  ["docs/robots.txt", robots()],
  ["docs/sitemap.xml", sitemap()],
  ["docs/llms.txt", llmsIndex()],
  ...Object.keys(LANGS).map((lang) => [`docs/${LANGS[lang].path}llms-full.txt`, llmsFull(lang)]),
  [`docs/${INDEXNOW_KEY}.txt`, INDEXNOW_KEY],
  ...pages.map((page) => [`docs/${page.url.slice(SITE.length)}index.html`, pageHtml(page)]),
  ...usedFigures.flatMap((name) => Object.keys(LANGS).map((lang) => [`docs/${figure(name, lang).path}`, figure(name, lang).svg])),
  ...usedShots.map((name) => [`docs/${SHOTS.get(name).path}`, SHOTS.get(name).bytes]),
  ["README.md", readme()],
]);

if (DRAFTS) {
  // A preview: nothing of the repository changes.
  if (process.argv.includes("--check")) throw new Error("--drafts is a preview, there is nothing to check");
  const preview = join(ROOT, "target", "docs-preview");
  rmSync(preview, { recursive: true, force: true });
  let count = 0;
  for (const [path, content] of outputs) {
    if (!path.startsWith("docs/")) continue;
    const file = join(preview, path.slice("docs/".length));
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, content);
    count++;
  }
  console.log(`preview: ${count} files in target/docs-preview, ${pages.length} pages, with everything in AVAILABLE switched on`);
} else if (process.argv.includes("--check")) {
  const stale = [...outputs].filter(([path, content]) => {
    try {
      return !sameContent(path, content);
    } catch {
      return true;
    }
  });
  if (stale.length) {
    console.error(`out of date: ${stale.map(([path]) => path).join(", ")}\nrun: node scripts/build-docs.mjs`);
    process.exit(1);
  }
  console.log(`ok: ${outputs.size} generated files match site/ at ${version}`);
} else {
  for (const [path, content] of outputs) {
    mkdirSync(dirname(join(ROOT, path)), { recursive: true });
    writeFileSync(join(ROOT, path), content);
  }
  console.log(`wrote ${outputs.size} files for ${version} (${date}): ${pages.length} pages`);
}
