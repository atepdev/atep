// Renders the Draft 10 specification (Markdown) into site/atep.dev/specification.html, between the
// <!-- spec:start --> and <!-- spec:end --> markers: a contents list and the full text.
//
//   node site/build-spec.mjs           write the page
//   node site/build-spec.mjs --check   fail (exit 1) when it is stale
//
// It reads only the Markdown the specification uses (headings, paragraphs, lists, tables, fenced code and
// inline code, links, bold and italic) and stops on anything else it recognises as unsupported. No dependencies.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const SPEC = "spec/ATEP-Specification-Draft-10.md";
const page = path.join(here, "atep.dev", "specification.html");
const REPO = "https://github.com/atepdev/atep/blob/main/spec/";
const START = "<!-- spec:start -->";
const END = "<!-- spec:end -->";

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
// The anchor GitHub gives a heading, so links written for the repository also work here.
export const slug = (s) => s.toLowerCase().replace(/[^a-z0-9 _-]/g, "").replace(/ /g, "-");

function inline(src) {
  const kept = [];
  const keep = (h) => `\u0000${kept.push(h) - 1}\u0000`;
  let s = src.replace(/(``?)(?!`)([\s\S]*?[^`])\1(?!`)/g, (_, t, code) => keep(`<code>${esc(code.replace(/^ (.*) $/, "$1"))}</code>`));
  s = s.replace(/\\([\\`*_{}\[\]<>()#+.!|-])/g, (_, c) => keep(esc(c)));
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, text, href) => {
    const to = /^(https?:|#)/.test(href) ? href : REPO + href;
    return keep(`<a href="${esc(to)}">${inline(text.replace(/\u0000(\d+)\u0000/g, (m, i) => `\u0001${i}\u0001`)).replace(/\u0001(\d+)\u0001/g, (m, i) => kept[i])}</a>`);
  });
  s = esc(s);
  s = s.replace(/\*\*(?=\S)([\s\S]*?\S)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/(^|[^*\w])\*(?=[^\s*])([^*]*[^\s*])\*(?![*\w])/g, "$1<em>$2</em>");
  while (/\u0000\d+\u0000/.test(s)) s = s.replace(/\u0000(\d+)\u0000/g, (_, i) => kept[i]);
  return s;
}

const LIST = /^( *)([-*]|\d+\.) +(.*)$/;

// Lines of one list (and anything indented under its items) to HTML.
function list(lines) {
  const base = LIST.exec(lines[0])[1].length;
  const items = [];
  const ordered = /\d/.test(LIST.exec(lines[0])[2]);
  const first = ordered ? parseInt(LIST.exec(lines[0])[2], 10) : 1;
  for (const l of lines) {
    const m = LIST.exec(l);
    if (m && m[1].length === base) items.push({ text: m[3], sub: [] });
    else items[items.length - 1].sub.push(l);
  }
  const tag = ordered ? "ol" : "ul";
  const body = items.map(({ text, sub }) => {
    let i = 0;
    while (i < sub.length && !LIST.test(sub[i])) text += " " + sub[i++].trim();
    return `<li>${inline(text)}${i < sub.length ? "\n" + list(sub.slice(i)) : ""}</li>`;
  });
  return `<${tag}${first !== 1 ? ` start="${first}"` : ""}>\n${body.join("\n")}\n</${tag}>`;
}

function cells(row) {
  const out = [""];
  let code = false;
  const body = row.trim().replace(/^\|/, "").replace(/\|$/, "");
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === "\\" && i + 1 < body.length) { out[out.length - 1] += c + body[++i]; continue; }
    if (c === "`") code = !code;
    if (c === "|" && !code) out.push("");
    else out[out.length - 1] += c;
  }
  return out.map((x) => x.trim());
}

export function render(md) {
  const lines = md.split("\n");
  const toc = [];
  const out = [];
  let meta = "";
  let open = false;
  for (let i = 0; i < lines.length; ) {
    const l = lines[i];
    if (l.trim() === "") { i++; continue; }
    if (/^# /.test(l)) { i++; continue; }
    const h = /^## (.*)$/.exec(l);
    if (h) {
      const id = slug(h[1]);
      toc.push({ id, title: h[1] });
      if (open) out.push("</section>");
      out.push(`<section aria-labelledby="${id}">\n<h2 id="${id}"><a href="#${id}">${inline(h[1])}</a></h2>`);
      open = true;
      i++;
      continue;
    }
    if (/^(#{3,}|>|!\[| {4}|---)/.test(l)) throw new Error(`${SPEC}:${i + 1}: unsupported Markdown: ${l.slice(0, 60)}`);
    if (l.startsWith("```")) {
      const code = [];
      for (i++; i < lines.length && !lines[i].startsWith("```"); i++) code.push(lines[i]);
      i++;
      out.push(`<pre tabindex="0"><code>${esc(code.join("\n"))}</code></pre>`);
      continue;
    }
    if (l.startsWith("|")) {
      const rows = [];
      while (i < lines.length && lines[i].startsWith("|")) rows.push(cells(lines[i++]));
      const [head, rule, ...body] = rows;
      if (!rule || !rule.every((c) => /^:?-+:?$/.test(c))) throw new Error(`${SPEC}:${i}: a table without a rule line`);
      for (const r of body) if (r.length !== head.length) throw new Error(`${SPEC}:${i}: a table row has ${r.length} cells, expected ${head.length}: ${r[0]}`);
      out.push(`<div class="tablewrap"><table>\n<thead><tr>${head.map((c) => `<th scope="col">${inline(c)}</th>`).join("")}</tr></thead>\n<tbody>\n${body.map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join("")}</tr>`).join("\n")}\n</tbody></table></div>`);
      continue;
    }
    if (LIST.test(l)) {
      const block = [];
      while (i < lines.length && (LIST.test(lines[i]) || /^ +\S/.test(lines[i]) || (lines[i] === "" && LIST.test(lines[i + 1] || "") && sameKind(l, lines[i + 1])))) {
        if (lines[i] !== "") block.push(lines[i]);
        i++;
      }
      out.push(list(block));
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() !== "" && !/^(## |```|\|)/.test(lines[i]) && !(LIST.test(lines[i]) && /^ *([-*]|1\.) /.test(lines[i]))) para.push(lines[i++]);
    const html = `<p>${inline(para.join(" "))}</p>`;
    if (!open && !meta) meta = html.replace("<p>", '<p class="fine">');
    else out.push(html);
  }
  if (open) out.push("</section>");
  return { toc, meta, body: out.join("\n") };
}

function sameKind(a, b) {
  return /\d/.test(LIST.exec(a)[2]) === /\d/.test(LIST.exec(b)[2]);
}

export function build(html) {
  const a = html.indexOf(START);
  const b = html.indexOf(END);
  if (a < 0 || b < a) throw new Error("specification.html: spec markers missing");
  const { toc, meta, body } = render(fs.readFileSync(path.join(here, "..", SPEC), "utf8"));
  const contents = toc.map((t) => `<li><a href="#${t.id}">${inline(t.title)}</a></li>`).join("\n");
  const block = `${START}
<div class="spec-layout">
<nav class="toc" aria-label="Contents">
<details id="toc" open><summary>Contents</summary>
<ul>
${contents}
</ul>
</details>
</nav>
<article class="spec-text">
${meta}
${body}
</article>
</div>
`;
  return html.slice(0, a) + block + html.slice(b);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const now = fs.readFileSync(page, "utf8");
  const next = build(now);
  if (process.argv.includes("--check")) {
    if (now !== next) {
      console.error("FAIL atep.dev/specification.html is out of date\nrun: node site/build-spec.mjs");
      process.exit(1);
    }
    console.log("specification page up to date");
  } else {
    fs.writeFileSync(page, next);
    console.log(`wrote atep.dev/specification.html (${Buffer.byteLength(next)} bytes) from ${SPEC}`);
  }
}
