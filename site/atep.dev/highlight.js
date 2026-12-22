// Syntax highlighting for code blocks that opt in with class="language-js" or
// class="language-bash" on <code>. A small tokenizer, no libraries; it builds
// text nodes and spans (never innerHTML), and without JavaScript the code is
// simply shown as plain text.
(function () {
  var LANGS = {
    js: {
      re: /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\[\s\S])*`)|\b(import|from|export|const|let|var|function|async|await|return|if|else|for|of|in|new|class|throw|try|catch|true|false|null|undefined)\b|\b(\d+(?:\.\d+)?)\b|([A-Za-z_$][\w$]*)(?=\()/g,
      kinds: ["comment", "string", "keyword", "number", "fn"]
    },
    bash: {
      re: /(#[^\n]*)|("(?:[^"\\]|\\[\s\S])*"|'[^']*')|((?:^|&&\s*|\|\s*)(?:[a-z][\w.\/-]*|\.\/[\w.\/-]+))|(\s--?[A-Za-z][\w-]*)/gm,
      kinds: ["comment", "string", "fn", "keyword"]
    }
  };

  function span(kind, text) {
    var s = document.createElement("span");
    s.className = "tok-" + kind;
    s.textContent = text;
    return s;
  }

  function paint(code, lang) {
    var text = code.textContent, re = new RegExp(lang.re.source, lang.re.flags), out = document.createDocumentFragment(), last = 0, m;
    while ((m = re.exec(text)) !== null) {
      if (m[0] === "") { re.lastIndex++; continue; }
      var i = 1;
      while (i <= lang.kinds.length && m[i] === undefined) i++;
      if (i > lang.kinds.length) continue;
      var kind = lang.kinds[i - 1], hit = m[0], lead = "";
      if (kind === "fn" && lang === LANGS.bash) {
        // keep the operator or line start (&&, |) as plain text, colour only the command word
        lead = hit.match(/^(?:&&\s*|\|\s*)?/)[0];
        hit = hit.slice(lead.length);
      }
      if (kind === "keyword" && lang === LANGS.bash) {
        lead = hit.match(/^\s*/)[0];
        hit = hit.slice(lead.length);
      }
      if (m.index > last) out.appendChild(document.createTextNode(text.slice(last, m.index)));
      if (lead) out.appendChild(document.createTextNode(lead));
      out.appendChild(span(kind, hit));
      last = m.index + m[0].length;
    }
    if (last < text.length) out.appendChild(document.createTextNode(text.slice(last)));
    code.textContent = "";
    code.appendChild(out);
  }

  var blocks = document.querySelectorAll("code[class*='language-']");
  for (var n = 0; n < blocks.length; n++) {
    var cls = blocks[n].className.match(/language-(\w+)/);
    if (cls && LANGS[cls[1]]) paint(blocks[n], LANGS[cls[1]]);
  }
})();
