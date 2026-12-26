// The figures of the documentation site, drawn from their data.
//
// Each figure is a function of the language and returns a complete SVG. Bars,
// segments and timelines are computed from the numbers they show, so a figure
// cannot disagree with them. build-docs.mjs writes one file per language to
// docs/figures/ and checks that every figure is used by a page.
//
// Colour is constant across the site: teal is post-quantum, orange is
// classical, grey is context. The four steps (two per colour scheme) pass the
// lightness, chroma, colour-blind separation and contrast checks against the
// surfaces of the site, #fbfcfc and #0f1519. Text never takes a data colour.

const W = 680;
const PAD = 24;
const FONT = 'system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif';
const TOP = 78; // where the plot starts, under the title and one line of subtitle
const LINE = 18; // extra height of a second subtitle line

const STYLE = `
text{font-family:${FONT};font-size:13px;fill:#16202a}
.title{font-size:17px;font-weight:650}
.sub{font-size:13.5px;fill:#55636f}
.dim{fill:#55636f}
.small{font-size:12px}
.tiny{font-size:11.5px;fill:#55636f}
.bold{font-weight:650}
.hero{font-size:27px;font-weight:650}
.num{font-variant-numeric:tabular-nums}
.on{fill:#fff}
.halo{paint-order:stroke;stroke:#fbfcfc;stroke-width:5px;stroke-linejoin:round}
.bg{fill:#fbfcfc}
.pq{fill:#00897b}
.cl{fill:#d2691e}
.ctx{fill:#7f8d96}
.hair{stroke:#d9e0e4;stroke-width:1;fill:none}
.axis{stroke:#aab5bc;stroke-width:1;fill:none}
.lead{stroke:#7f8d96;stroke-width:1;fill:none}
.flow{stroke:#55636f;stroke-width:1.5;fill:none}
.flowhead{fill:#55636f}
.ref{stroke:#55636f;stroke-width:1.5;stroke-dasharray:6 4;fill:none}
.link{stroke:#7f8d96;stroke-width:2;stroke-linecap:round;fill:none}
.card{fill:#fbfcfc;stroke:#c3ced4;stroke-width:1.25}
.open{fill:#fbfcfc;stroke:#7f8d96;stroke-width:1.25;stroke-dasharray:4 3}
.ring{stroke:#fbfcfc;stroke-width:2}
@media (prefers-color-scheme:dark){
text{fill:#e6edf0}
.sub,.dim,.tiny{fill:#9aa9b3}
.on{fill:#0b0b0b}
.halo{stroke:#0f1519}
.bg{fill:#0f1519}
.pq{fill:#2fa596}
.cl{fill:#e0823c}
.ctx{fill:#6b7b86}
.hair{stroke:#27333b}
.axis{stroke:#3d4b55}
.lead{stroke:#6b7b86}
.flow{stroke:#9aa9b3}
.flowhead{fill:#9aa9b3}
.ref{stroke:#9aa9b3}
.link{stroke:#6b7b86}
.card{fill:#0f1519;stroke:#34424c}
.open{fill:#0f1519;stroke:#6b7b86}
.ring{stroke:#0f1519}
}`.trim();

const esc = (text) => String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const round = (value) => Math.round(value * 100) / 100;

// A rough width of a line of text in the system sans, in pixels. Only used to
// refuse a label that would not fit where it is put: it errs on the wide side.
function textWidth(text, size = 13, bold = false) {
  let units = 0;
  for (const char of String(text)) {
    if (/[iljI.,:;'|!·]/.test(char)) units += 0.3;
    else if (char === " ") units += 0.3;
    else if (/[mwMW]/.test(char)) units += 0.88;
    else if (/[A-Z0-9]/.test(char)) units += 0.66;
    else if (/[frt()\-]/.test(char)) units += 0.4;
    else units += 0.56;
  }
  return units * size * (bold ? 1.07 : 1);
}

function fits(name, text, available, size = 13, bold = false) {
  const needed = textWidth(text, size, bold);
  if (needed > available) {
    throw new Error(`figure ${name}: "${text}" needs about ${Math.ceil(needed)}px, ${Math.floor(available)}px are free`);
  }
}

function label(x, y, text, { cls = "", anchor = "start" } = {}) {
  const attrs = [`x="${round(x)}"`, `y="${round(y)}"`];
  if (cls) attrs.push(`class="${cls}"`);
  if (anchor !== "start") attrs.push(`text-anchor="${anchor}"`);
  return `<text ${attrs.join(" ")}>${esc(text)}</text>`;
}

// A horizontal bar that grows from a baseline at its left: square there,
// rounded at the data end.
function bar(x, y, width, height, cls) {
  const w = Math.max(width, 2);
  const r = Math.min(4, w / 2, height / 2);
  return `<path class="${cls}" d="M${round(x)} ${round(y)}h${round(w - r)}a${r} ${r} 0 0 1 ${r} ${r}v${round(height - 2 * r)}a${r} ${r} 0 0 1 -${r} ${r}h-${round(w - r)}z"/>`;
}

const rect = (x, y, width, height, cls, radius = 0) =>
  `<rect class="${cls}" x="${round(x)}" y="${round(y)}" width="${round(width)}" height="${round(height)}"${radius ? ` rx="${radius}"` : ""}/>`;

const line = (x1, y1, x2, y2, cls) =>
  `<line class="${cls}" x1="${round(x1)}" y1="${round(y1)}" x2="${round(x2)}" y2="${round(y2)}"/>`;

// A straight arrow with a small solid head.
function arrow(x1, y1, x2, y2) {
  const angle = Math.atan2(y2 - y1, x2 - x1);
  const head = 7;
  const bx = x2 - head * Math.cos(angle);
  const by = y2 - head * Math.sin(angle);
  const side = 3.6;
  const points = [
    [x2, y2],
    [bx + side * Math.sin(angle), by - side * Math.cos(angle)],
    [bx - side * Math.sin(angle), by + side * Math.cos(angle)],
  ]
    .map(([x, y]) => `${round(x)},${round(y)}`)
    .join(" ");
  return `${line(x1, y1, bx, by, "flow")}<polygon class="flowhead" points="${points}"/>`;
}

// A dot with a ring in the surface colour, so it stays readable over a line.
const dot = (x, y, cls, radius = 5) =>
  `<circle class="${cls} ring" cx="${round(x)}" cy="${round(y)}" r="${radius}"/>`;

// A row of swatches and names under the subtitle.
function legend(name, entries, y) {
  let x = PAD;
  const out = [];
  for (const [cls, text] of entries) {
    out.push(rect(x, y - 9, 10, 10, cls, 2), label(x + 16, y, text, { cls: "small" }));
    x += 16 + textWidth(text, 12) + 22;
  }
  if (x - 22 > W - PAD) throw new Error(`figure ${name}: the legend does not fit`);
  return out.join("");
}

// The frame every figure shares: surface, title, subtitle, plot, source.
function frame(name, { title, subtitle, description, source, height, body }) {
  const subtitles = [subtitle].flat();
  fits(name, title, W - 2 * PAD, 17, true);
  for (const text of subtitles) fits(name, text, W - 2 * PAD, 13.5);
  fits(name, source, W - 2 * PAD, 11.5);
  const top = TOP + (subtitles.length - 1) * LINE;
  const total = top + height + 34;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${total}" width="${W}" height="${total}" role="img" aria-labelledby="figure-title figure-desc">
<title id="figure-title">${esc(title)}</title>
<desc id="figure-desc">${esc(description)}</desc>
<style>${STYLE}</style>
<rect class="bg" width="${W}" height="${total}" rx="10"/>
${label(PAD, 36, title, { cls: "title" })}
${subtitles.map((text, index) => label(PAD, 58 + index * LINE, text, { cls: "sub" })).join("\n")}
<g transform="translate(0 ${top})">
${body}
</g>
${label(PAD, total - 14, source, { cls: "tiny" })}
</svg>
`;
}

const pick = (lang, en, es) => (lang === "es" ? es : en);

// ---- Signature sizes ----

function signatureSizes(lang) {
  const name = "signature-sizes";
  const t = (en, es) => pick(lang, en, es);
  const rows = [
    ["Ed25519", 64, "cl"],
    ["RSA-2048", 256, "cl"],
    ["Falcon-512", 666, "pq"],
    ["ML-DSA-44", 2420, "pq"],
    ["ML-DSA-65", 3309, "pq"],
    ["ML-DSA-87", 4627, "pq"],
    ["SLH-DSA-128s", 7856, "pq"],
  ];
  const x0 = 136;
  const reach = W - PAD - 44 - x0; // room for the value after the longest bar
  const scale = reach / Math.max(...rows.map((row) => row[1]));
  const rowHeight = 30;
  const first = 30;
  const out = [legend(name, [["cl", t("Classical", "Clásica")], ["pq", t("Post-quantum", "Postcuántica")]], 8)];
  rows.forEach(([scheme, bytes, cls], index) => {
    const y = first + index * rowHeight;
    const emphasis = scheme === "ML-DSA-65" ? "bold" : "";
    fits(name, scheme, x0 - PAD - 10, 13, Boolean(emphasis));
    out.push(
      label(x0 - 10, y + 12.5, scheme, { cls: emphasis, anchor: "end" }),
      bar(x0, y, bytes * scale, 16, cls),
      label(x0 + Math.max(bytes * scale, 2) + 8, y + 12.5, String(bytes), { cls: `num ${emphasis}`.trim() }),
    );
  });
  const bottom = first + rows.length * rowHeight;
  out.push(line(x0, first - 6, x0, bottom - 8, "axis"));
  const note = t(
    "In bold, the parameter set pqc-vault uses. Falcon-512 is not a final standard yet.",
    "En negrita, el conjunto de parámetros que usa pqc-vault. Falcon-512 aún no es un estándar definitivo.",
  );
  fits(name, note, W - 2 * PAD, 12);
  out.push(label(PAD, bottom + 14, note, { cls: "small dim" }));
  return frame(name, {
    title: t("Signature sizes: classical and post-quantum", "Tamaño de las firmas: clásicas y postcuánticas"),
    subtitle: t(
      "Bytes per signature. Every post-quantum signature is larger than the ones it replaces.",
      "Bytes por firma. Todas las firmas postcuánticas ocupan más que las que sustituyen.",
    ),
    description: t(
      "Bar chart of signature sizes in bytes. Classical: Ed25519 64, RSA-2048 256. Post-quantum: Falcon-512 666, ML-DSA-44 2420, ML-DSA-65 3309, ML-DSA-87 4627, SLH-DSA-128s 7856.",
      "Gráfico de barras del tamaño de las firmas en bytes. Clásicas: Ed25519 64, RSA-2048 256. Postcuánticas: Falcon-512 666, ML-DSA-44 2420, ML-DSA-65 3309, ML-DSA-87 4627, SLH-DSA-128s 7856.",
    ),
    source: t(
      "Sources: FIPS 204, FIPS 205, RFC 8032, falcon-sign.info · cjmont.github.io/pqc-vault",
      "Fuentes: FIPS 204, FIPS 205, RFC 8032, falcon-sign.info · cjmont.github.io/pqc-vault",
    ),
    height: bottom + 20,
    body: out.join("\n"),
  });
}

// ---- Bytes sent to agree on a key ----

function keyAgreementBytes(lang) {
  const name = "key-agreement-bytes";
  const t = (en, es) => pick(lang, en, es);
  const rows = [
    ["X25519", 32, 32, "cl"],
    ["ML-KEM-512", 800, 768, "pq"],
    ["ML-KEM-768", 1184, 1088, "pq"],
    ["ML-KEM-1024", 1568, 1568, "pq"],
  ];
  const x0 = 136;
  const reach = W - PAD - 44 - x0;
  const scale = reach / Math.max(...rows.map((row) => row[1] + row[2]));
  const rowHeight = 34;
  const first = 30;
  const gap = 2;
  const out = [legend(name, [["cl", t("Classical", "Clásico")], ["pq", t("Post-quantum", "Postcuántico")]], 8)];
  rows.forEach(([scheme, key, reply, cls], index) => {
    const y = first + index * rowHeight;
    const emphasis = scheme === "ML-KEM-768" ? "bold" : "";
    const keyWidth = Math.max(key * scale - gap / 2, 2);
    const replyWidth = Math.max(reply * scale - gap / 2, 2);
    const replyX = x0 + keyWidth + gap;
    out.push(
      label(x0 - 10, y + 14.5, scheme, { cls: emphasis, anchor: "end" }),
      rect(x0, y, keyWidth, 20, cls),
      bar(replyX, y, replyWidth, 20, cls),
      label(replyX + replyWidth + 8, y + 14.5, String(key + reply), { cls: `num ${emphasis}`.trim() }),
    );
    // A number goes inside a segment only where it fits with room on both sides.
    for (const [x, width, bytes] of [[x0, keyWidth, key], [replyX, replyWidth, reply]]) {
      if (textWidth(String(bytes), 12) + 16 <= width) {
        out.push(label(x + 8, y + 14, String(bytes), { cls: "small num on" }));
      }
    }
  });
  const bottom = first + rows.length * rowHeight;
  out.push(line(x0, first - 6, x0, bottom - 8, "axis"));
  const notes = [
    t(
      "Each bar: the public key of the recipient, then the reply of the sender. The total is at the end.",
      "Cada barra: la clave pública del destinatario y después la respuesta del remitente. El total, al final.",
    ),
    t(
      "With X25519 both are 32 bytes. pqc-vault sends X25519 and ML-KEM-768 together.",
      "Con X25519 las dos ocupan 32 bytes. pqc-vault envía X25519 y ML-KEM-768 juntos.",
    ),
  ];
  notes.forEach((note, index) => {
    fits(name, note, W - 2 * PAD, 12);
    out.push(label(PAD, bottom + 14 + index * 17, note, { cls: "small dim" }));
  });
  return frame(name, {
    title: t("Bytes sent to agree on one key", "Bytes que se envían para acordar una clave"),
    subtitle: t(
      "A post-quantum key agreement sends kilobytes where an elliptic curve sends 64 bytes.",
      "Un acuerdo de clave postcuántico envía kilobytes donde una curva elíptica envía 64 bytes.",
    ),
    description: t(
      "Bar chart of the bytes two parties exchange to agree on a key: X25519 64 (32 plus 32), ML-KEM-512 1568 (800 plus 768), ML-KEM-768 2272 (1184 plus 1088), ML-KEM-1024 3136 (1568 plus 1568).",
      "Gráfico de barras de los bytes que dos partes intercambian para acordar una clave: X25519 64 (32 más 32), ML-KEM-512 1568 (800 más 768), ML-KEM-768 2272 (1184 más 1088), ML-KEM-1024 3136 (1568 más 1568).",
    ),
    source: t(
      "Sources: FIPS 203, RFC 7748 · cjmont.github.io/pqc-vault",
      "Fuentes: FIPS 203, RFC 7748 · cjmont.github.io/pqc-vault",
    ),
    height: bottom + 14 + (notes.length - 1) * 17 + 6,
    body: out.join("\n"),
  });
}

// ---- Inside a sealed message ----

function sealedMessage(lang) {
  const name = "sealed-message";
  const t = (en, es) => pick(lang, en, es);
  const parts = [
    ["header", 7, "ctx"],
    ["mlkem", 1088, "pq"],
    ["x25519", 32, "cl"],
    ["nonce", 12, "ctx"],
    ["data", null, "open"],
    ["tag", 16, "ctx"],
  ];
  const fixed = parts.reduce((sum, part) => sum + (part[1] ?? 0), 0);
  if (fixed !== 1155) throw new Error(`figure ${name}: the parts add up to ${fixed}`);
  const dataWidth = 96;
  const gap = 2;
  const scale = (W - 2 * PAD - dataWidth - gap * (parts.length - 1)) / fixed;
  const y = 8;
  const height = 28;
  const centre = {};
  const out = [];
  let x = PAD;
  for (const [id, bytes, cls] of parts) {
    const width = bytes === null ? dataWidth : bytes * scale;
    out.push(rect(x, y, width, height, cls, Math.min(4, width / 2)));
    centre[id] = x + width / 2;
    if (id === "mlkem") {
      const text = t("ML-KEM-768 ciphertext · 1088 bytes", "Texto cifrado de ML-KEM-768 · 1088 bytes");
      fits(name, text, width - 24, 13, true);
      out.push(label(x + 12, y + 18.5, text, { cls: "on bold" }));
    }
    if (id === "data") {
      const text = t("your data", "tus datos");
      fits(name, text, width - 12, 12);
      out.push(label(x + width / 2, y + 18, text, { cls: "small dim", anchor: "middle" }));
    }
    x += width + gap;
  }
  // The small parts are named under the bar, each on its own row, with a
  // leader from the part to its name.
  const below = y + height;
  const rows = [
    ["x25519", t("X25519 public key · 32 bytes", "Clave pública X25519 · 32 bytes")],
    ["nonce", t("Nonce · 12 bytes", "Nonce · 12 bytes")],
    ["data", t("Your data, encrypted with AES-256-GCM · same length as the input", "Tus datos, cifrados con AES-256-GCM · la misma longitud que la entrada")],
    ["tag", t("Authentication tag · 16 bytes", "Etiqueta de autenticación · 16 bytes")],
  ];
  rows.forEach(([id, text], index) => {
    const rowY = below + 24 + index * 20;
    fits(name, text, centre[id] - 8 - PAD - 120 * (index === 0 ? 1 : 0), 13);
    out.push(line(centre[id], below + 3, centre[id], rowY - 4, "lead"), line(centre[id] - 5, rowY - 4, centre[id], rowY - 4, "lead"));
    out.push(label(centre[id] - 9, rowY, text, { anchor: "end" }));
  });
  const headerY = below + 24;
  out.push(line(centre.header, below + 3, centre.header, headerY - 4, "lead"), line(centre.header, headerY - 4, centre.header + 5, headerY - 4, "lead"));
  out.push(label(centre.header + 9, headerY, t("Header · 7 bytes", "Cabecera · 7 bytes")));
  const bottom = below + 24 + (rows.length - 1) * 20;
  out.push(
    label(PAD, bottom + 26, t("Widths are to scale, except your data.", "Los anchos están a escala, salvo el de tus datos."), {
      cls: "small dim",
    }),
  );
  return frame(name, {
    title: t("Inside a sealed message", "Dentro de un mensaje sellado"),
    subtitle: t(
      "pqc-vault adds 1155 bytes to your data. The ML-KEM-768 ciphertext is 1088 of them.",
      "pqc-vault añade 1155 bytes a tus datos. El texto cifrado de ML-KEM-768 ocupa 1088.",
    ),
    description: t(
      "Layout of a sealed message, in order: header 7 bytes, ML-KEM-768 ciphertext 1088 bytes, X25519 public key 32 bytes, nonce 12 bytes, the encrypted data with the same length as the input, authentication tag 16 bytes. The fixed parts add up to 1155 bytes.",
      "Disposición de un mensaje sellado, en orden: cabecera 7 bytes, texto cifrado de ML-KEM-768 1088 bytes, clave pública X25519 32 bytes, nonce 12 bytes, los datos cifrados con la misma longitud que la entrada, etiqueta de autenticación 16 bytes. Las partes fijas suman 1155 bytes.",
    ),
    source: t(
      "Source: message format of pqc-vault 0.2.0 · cjmont.github.io/pqc-vault",
      "Fuente: formato de mensaje de pqc-vault 0.2.0 · cjmont.github.io/pqc-vault",
    ),
    height: bottom + 34,
    body: out.join("\n"),
  });
}

// ---- How the two key agreements become one key ----

function hybridKey(lang) {
  const name = "hybrid-key";
  const t = (en, es) => pick(lang, en, es);
  const out = [];
  // A box: a coloured edge that says classical or post-quantum, a name and a line under it.
  const box = (x, y, width, height, edge, heading, detail, tag) => {
    out.push(rect(x, y, width, height, "card", 6));
    if (edge) out.push(rect(x, y + 6, 5, height - 12, edge, 2.5));
    const inner = width - 32;
    fits(name, heading, inner - (tag ? textWidth(tag, 11.5) + 12 : 0), 13, true);
    fits(name, detail, inner, 12.5);
    out.push(label(x + 18, y + 26, heading, { cls: "bold" }), label(x + 18, y + 46, detail, { cls: "dim small" }));
    if (tag) out.push(label(x + width - 14, y + 25, tag, { cls: "tiny", anchor: "end" }));
  };
  const left = PAD;
  const boxWidth = 292;
  const right = W - PAD - boxWidth;
  box(left, 6, boxWidth, 62, "cl", "X25519", t("elliptic-curve key exchange", "intercambio de claves de curva elíptica"), t("classical", "clásico"));
  box(right, 6, boxWidth, 62, "pq", "ML-KEM-768", t("key encapsulation (FIPS 203)", "encapsulación de claves (FIPS 203)"), t("post-quantum", "postcuántico"));
  const leftX = left + boxWidth / 2;
  const rightX = right + boxWidth / 2;
  const secret = t("32-byte secret", "secreto de 32 bytes");
  out.push(arrow(leftX, 68, leftX, 118), arrow(rightX, 68, rightX, 118));
  out.push(label(leftX + 10, 97, secret, { cls: "small dim" }), label(rightX + 10, 97, secret, { cls: "small dim" }));
  const wide = 472;
  const wideX = (W - wide) / 2;
  box(
    wideX,
    118,
    wide,
    62,
    null,
    "HKDF-SHA256",
    t("mixes the two secrets and binds the public key of the recipient", "mezcla los dos secretos y liga la clave pública del destinatario"),
  );
  out.push(arrow(W / 2, 180, W / 2, 230), label(W / 2 + 10, 209, t("256-bit key", "clave de 256 bits"), { cls: "small dim" }));
  box(wideX, 230, wide, 62, null, "AES-256-GCM", t("encrypts your data and detects any change to it", "cifra tus datos y detecta cualquier cambio en ellos"));
  return frame(name, {
    title: t("How two key agreements become one key", "Cómo dos acuerdos de clave dan una sola clave"),
    subtitle: t(
      "The encryption key depends on both secrets. Breaking one of them is not enough.",
      "La clave de cifrado depende de los dos secretos. Romper uno de ellos no basta.",
    ),
    description: t(
      "Diagram. X25519, a classical elliptic-curve key exchange, and ML-KEM-768, a post-quantum key encapsulation, each produce a 32-byte secret. HKDF-SHA256 mixes the two secrets and binds the public key of the recipient, and produces a 256-bit key. AES-256-GCM uses that key to encrypt the data and detect any change to it.",
      "Diagrama. X25519, un intercambio de claves clásico de curva elíptica, y ML-KEM-768, una encapsulación de claves postcuántica, producen cada uno un secreto de 32 bytes. HKDF-SHA256 mezcla los dos secretos y liga la clave pública del destinatario, y produce una clave de 256 bits. AES-256-GCM usa esa clave para cifrar los datos y detectar cualquier cambio en ellos.",
    ),
    source: t(
      "Source: the hybrid construction of pqc-vault 0.2.0 · cjmont.github.io/pqc-vault",
      "Fuente: la construcción híbrida de pqc-vault 0.2.0 · cjmont.github.io/pqc-vault",
    ),
    height: 298,
    body: out.join("\n"),
  });
}

// ---- Harvest now, decrypt later ----

function harvestTimeline(lang) {
  const name = "harvest-timeline";
  const t = (en, es) => pick(lang, en, es);
  const x0 = 204;
  const x1 = W - PAD;
  const quantum = x0 + (x1 - x0) * 0.6;
  const out = [];
  // The time axis.
  out.push(arrow(x0, 30, x1, 30));
  out.push(label(x0, 20, t("today", "hoy"), { cls: "small dim" }));
  const machine = t("a large quantum computer exists", "existe una gran computadora cuántica");
  fits(name, machine, 2 * Math.min(quantum - x0 - 40, x1 - quantum), 12);
  out.push(label(quantum, 20, machine, { cls: "small dim", anchor: "middle" }));
  const lanes = [
    {
      y: 52,
      heading: t("RSA or elliptic curves", "RSA o curvas elípticas"),
      detail: t("classical key agreement", "acuerdo de clave clásico"),
      before: ["ctx", t("recorded and stored: unreadable", "grabado y guardado: ilegible")],
      after: ["cl", t("decrypted", "descifrado")],
    },
    {
      y: 116,
      heading: "X25519 + ML-KEM-768",
      detail: t("hybrid key agreement", "acuerdo de clave híbrido"),
      before: ["pq", t("recorded and stored: unreadable", "grabado y guardado: ilegible")],
      after: ["pq", t("still unreadable", "sigue ilegible")],
    },
  ];
  for (const lane of lanes) {
    fits(name, lane.heading, x0 - PAD - 14, 13, true);
    fits(name, lane.detail, x0 - PAD - 14, 12);
    out.push(label(PAD, lane.y + 10, lane.heading, { cls: "bold" }), label(PAD, lane.y + 27, lane.detail, { cls: "small dim" }));
    out.push(rect(x0, lane.y, quantum - x0 - 1, 20, lane.before[0]), bar(quantum + 1, lane.y, x1 - quantum - 1, 20, lane.after[0]));
    fits(name, lane.before[1], quantum - x0 - 8, 12);
    fits(name, lane.after[1], x1 - quantum - 8, 12);
    out.push(label(x0, lane.y + 36, lane.before[1], { cls: "small dim" }), label(quantum + 6, lane.y + 36, lane.after[1], { cls: "small" }));
  }
  out.push(line(quantum, 34, quantum, 158, "ref"));
  const note = t(
    "No date is implied: nobody knows when such a machine will exist.",
    "No se indica ninguna fecha: nadie sabe cuándo existirá una máquina así.",
  );
  out.push(label(PAD, 186, note, { cls: "small dim" }));
  return frame(name, {
    title: t("Harvest now, decrypt later", "Capturar ahora, descifrar después"),
    subtitle: t(
      "The same recorded traffic, protected by two kinds of key agreement.",
      "El mismo tráfico grabado, protegido por dos tipos de acuerdo de clave.",
    ),
    description: t(
      "Timeline from today to a time when a large quantum computer exists. Traffic protected by RSA or elliptic curves is recorded and stored unreadable, and is decrypted once that computer exists. Traffic protected by the hybrid key agreement X25519 plus ML-KEM-768 is recorded and stored unreadable, and stays unreadable. No date is implied.",
      "Línea de tiempo desde hoy hasta un momento en que existe una gran computadora cuántica. El tráfico protegido con RSA o curvas elípticas se graba y se guarda ilegible, y se descifra cuando esa computadora existe. El tráfico protegido con el acuerdo de clave híbrido X25519 más ML-KEM-768 se graba y se guarda ilegible, y sigue ilegible. No se indica ninguna fecha.",
    ),
    source: "cjmont.github.io/pqc-vault",
    height: 192,
    body: out.join("\n"),
  });
}

// ---- Mosca's inequality ----

function mosca(lang) {
  const name = "mosca";
  const t = (en, es) => pick(lang, en, es);
  const x0 = 96;
  const xEnd = x0 + 270; // where x ends and y starts
  const yEnd = W - PAD - 36; // where y ends
  const zEnd = x0 + 360; // where z ends
  const out = [];
  const rowXY = 34;
  const rowZ = 92;
  out.push(label(PAD, rowXY + 14.5, "X + Y", { cls: "bold" }), label(PAD, rowZ + 14.5, "Z", { cls: "bold" }));
  out.push(
    rect(x0, rowXY, xEnd - x0 - 1, 20, "ctx"),
    rect(xEnd + 1, rowXY, zEnd - xEnd - 2, 20, "ctx"),
    bar(zEnd + 1, rowXY, yEnd - zEnd - 1, 20, "cl"),
    bar(x0, rowZ, zEnd - x0 - 1, 20, "ctx"),
  );
  const xText = t("X: years the data must stay secret", "X: años que los datos deben seguir secretos");
  const yText = t("Y: years the migration takes", "Y: años que tarda la migración");
  const zText = t("Z: years until a quantum computer breaks the keys in use today", "Z: años hasta que una computadora cuántica rompa las claves actuales");
  fits(name, xText, xEnd - x0 - 8, 12);
  fits(name, yText, yEnd - xEnd - 8, 12);
  fits(name, zText, W - PAD - x0, 12);
  out.push(
    label(x0, rowXY - 8, xText, { cls: "small dim" }),
    label(xEnd + 4, rowXY - 8, yText, { cls: "small dim" }),
    label(x0, rowZ + 37, zText, { cls: "small dim" }),
  );
  out.push(line(zEnd, rowXY, zEnd, rowZ + 24, "ref"));
  const exposed = t("exposed", "expuesto");
  out.push(label((zEnd + yEnd) / 2, rowXY + 37, exposed, { cls: "small bold", anchor: "middle" }));
  out.push(label(PAD, 160, t("A schematic: the lengths are not estimates.", "Un esquema: las longitudes no son estimaciones."), { cls: "small dim" }));
  return frame(name, {
    title: t("Mosca's inequality", "La desigualdad de Mosca"),
    subtitle: t(
      "If X + Y is longer than Z, part of the data is exposed.",
      "Si X + Y dura más que Z, parte de los datos queda expuesta.",
    ),
    description: t(
      "Schematic of Mosca's inequality. One bar is X, the years the data must stay secret, followed by Y, the years the migration takes. A second bar is Z, the years until a quantum computer breaks the keys in use today. Where X plus Y reaches past the end of Z, the data is exposed. The lengths are not estimates.",
      "Esquema de la desigualdad de Mosca. Una barra es X, los años que los datos deben seguir secretos, seguida de Y, los años que tarda la migración. Una segunda barra es Z, los años hasta que una computadora cuántica rompa las claves actuales. Donde X más Y pasa del final de Z, los datos quedan expuestos. Las longitudes no son estimaciones.",
    ),
    source: t(
      "Source: M. Mosca, Cybersecurity in an era with quantum computers (2015) · cjmont.github.io/pqc-vault",
      "Fuente: M. Mosca, Cybersecurity in an era with quantum computers (2015) · cjmont.github.io/pqc-vault",
    ),
    height: 166,
    body: out.join("\n"),
  });
}

// ---- Migration deadlines ----

function migrationDeadlines(lang) {
  const name = "migration-deadlines";
  const t = (en, es) => pick(lang, en, es);
  const firstYear = 2024;
  const lastYear = 2035;
  const x0 = 168;
  const column = (W - PAD - x0) / (lastYear - firstYear + 1);
  const at = (year) => x0 + (year - firstYear + 0.5) * column;
  const lanes = [
    {
      heading: t("United States", "Estados Unidos"),
      detail: "NIST",
      marks: [
        [2024, t("FIPS 203, 204 and 205", "FIPS 203, 204 y 205"), "above", "start"],
        [2030, t("deprecated after 2030", "en desuso después de 2030"), "below", "middle"],
        [2035, t("disallowed after 2035", "prohibidos después de 2035"), "above", "end"],
      ],
    },
    {
      heading: t("United Kingdom", "Reino Unido"),
      detail: "NCSC",
      marks: [
        [2028, t("discovery and plan", "inventario y plan"), "above", "middle"],
        [2031, t("priority systems migrated", "sistemas prioritarios migrados"), "below", "middle"],
        [2035, t("migration complete", "migración completa"), "above", "end"],
      ],
    },
    {
      heading: t("European Union", "Unión Europea"),
      detail: t("coordinated roadmap", "hoja de ruta coordinada"),
      marks: [
        [2026, t("every member state has started", "todos los Estados miembros han empezado"), "above", "start"],
        [2030, t("high-risk uses migrated", "usos de alto riesgo migrados"), "below", "middle"],
      ],
    },
  ];
  const laneHeight = 70;
  const firstLane = 62;
  const bottom = firstLane + (lanes.length - 1) * laneHeight + 30;
  const out = [];
  for (let year = firstYear; year <= lastYear; year++) {
    out.push(label(at(year), 12, String(year), { cls: "small dim num", anchor: "middle" }));
    if (year > firstYear) out.push(line(at(year) - column / 2, 20, at(year) - column / 2, bottom, "hair"));
  }
  lanes.forEach((lane, index) => {
    const y = firstLane + index * laneHeight;
    fits(name, lane.heading, x0 - PAD - 8, 13, true);
    fits(name, lane.detail, x0 - PAD - 8, 12);
    out.push(label(PAD, y - 2, lane.heading, { cls: "bold" }), label(PAD, y + 15, lane.detail, { cls: "small dim" }));
    out.push(line(x0, y, W - PAD, y, "axis"));
    const spans = { above: [], below: [] };
    for (const [year, text, side, anchor] of lane.marks) {
      const x = at(year);
      const width = textWidth(text, 12);
      const textX = anchor === "start" ? x - 5 : anchor === "end" ? x + 5 : x;
      const from = anchor === "start" ? textX : anchor === "end" ? textX - width : textX - width / 2;
      if (from < x0 - 2 || from + width > W - PAD + 2) throw new Error(`figure ${name}: "${text}" leaves the plot`);
      if (spans[side].some(([a, b]) => from < b + 8 && a < from + width + 8)) {
        throw new Error(`figure ${name}: "${text}" runs into its neighbour`);
      }
      spans[side].push([from, from + width]);
      out.push(label(textX, side === "above" ? y - 13 : y + 23, text, { cls: "small halo", anchor }));
    }
    for (const [year] of lane.marks) out.push(dot(at(year), y, "pq"));
  });
  return frame(name, {
    title: t("Post-quantum migration deadlines", "Plazos de la migración postcuántica"),
    subtitle: t("What three authorities ask for, and by when.", "Qué piden tres autoridades, y para cuándo."),
    description: t(
      "Timeline from 2024 to 2035. United States, NIST: FIPS 203, 204 and 205 published in 2024; quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035. United Kingdom, NCSC: discovery and a plan by 2028, priority systems migrated by 2031, migration complete by 2035. European Union, coordinated roadmap: every member state has started by the end of 2026, high-risk uses migrated by the end of 2030.",
      "Línea de tiempo de 2024 a 2035. Estados Unidos, NIST: FIPS 203, 204 y 205 publicados en 2024; los algoritmos de clave pública vulnerables a la computación cuántica quedan en desuso después de 2030 y prohibidos después de 2035. Reino Unido, NCSC: inventario y plan para 2028, sistemas prioritarios migrados para 2031, migración completa para 2035. Unión Europea, hoja de ruta coordinada: todos los Estados miembros han empezado antes de que acabe 2026, usos de alto riesgo migrados antes de que acabe 2030.",
    ),
    source: t(
      "Sources: NIST IR 8547 (2026), NCSC migration timelines (2025), EU coordinated roadmap (2025)",
      "Fuentes: NIST IR 8547 (2026), plazos de migración del NCSC (2025), hoja de ruta coordinada de la UE (2025)",
    ),
    height: bottom + 4,
    body: out.join("\n"),
  });
}

// ---- What Grover's algorithm does to AES ----

function groverSecurity(lang) {
  const name = "grover-security";
  const t = (en, es) => pick(lang, en, es);
  const rows = [
    ["AES-128", 128],
    ["AES-192", 192],
    ["AES-256", 256],
  ];
  const x0 = 104;
  const x1 = W - PAD - 40;
  const scale = (x1 - x0) / 256;
  const first = 54;
  const rowHeight = 42;
  const bottom = first + (rows.length - 1) * rowHeight + 24;
  const out = [
    legend(
      name,
      [
        ["ctx", t("against a classical computer", "frente a una computadora clásica")],
        ["pq", t("against Grover's algorithm, at best for the attacker", "frente al algoritmo de Grover, en el mejor caso para el atacante")],
      ],
      8,
    ),
  ];
  for (const tick of [0, 64, 128, 192, 256]) {
    const x = x0 + tick * scale;
    out.push(line(x, 30, x, bottom, tick === 0 ? "axis" : "hair"), label(x, bottom + 16, String(tick), { cls: "small dim num", anchor: "middle" }));
  }
  out.push(label(x1 + 14, bottom + 16, "bits", { cls: "small dim" }));
  rows.forEach(([cipher, bits], index) => {
    const y = first + index * rowHeight;
    const classical = x0 + bits * scale;
    const grover = x0 + (bits / 2) * scale;
    out.push(
      label(x0 - 12, y + 4.5, cipher, { anchor: "end" }),
      line(grover, y, classical, y, "link"),
      dot(classical, y, "ctx", 6),
      dot(grover, y, "pq", 6),
      label(classical, y - 12, String(bits), { cls: "small num halo", anchor: "middle" }),
      label(grover, y - 12, String(bits / 2), { cls: "small num bold halo", anchor: "middle" }),
    );
  });
  const note = t(
    "NIST: Grover's algorithm is likely to give little or no advantage against AES in practice.",
    "NIST: es probable que el algoritmo de Grover dé poca o ninguna ventaja práctica contra AES.",
  );
  fits(name, note, W - 2 * PAD, 12);
  out.push(label(PAD, bottom + 42, note, { cls: "small dim" }));
  return frame(name, {
    title: t("What Grover's algorithm does to AES", "Qué le hace el algoritmo de Grover a AES"),
    subtitle: t(
      "Security in bits. At best for the attacker, Grover's algorithm halves it.",
      "Seguridad en bits. En el mejor caso para el atacante, el algoritmo de Grover la reduce a la mitad.",
    ),
    description: t(
      "Chart of AES security in bits against a classical computer and against Grover's algorithm in the best case for the attacker: AES-128 goes from 128 to 64, AES-192 from 192 to 96, AES-256 from 256 to 128. NIST considers it likely that Grover's algorithm gives little or no advantage against AES in practice.",
      "Gráfico de la seguridad de AES en bits frente a una computadora clásica y frente al algoritmo de Grover en el mejor caso para el atacante: AES-128 pasa de 128 a 64, AES-192 de 192 a 96, AES-256 de 256 a 128. El NIST considera probable que el algoritmo de Grover dé poca o ninguna ventaja práctica contra AES.",
    ),
    source: t(
      "Sources: L. Grover (1996), NIST post-quantum cryptography FAQ · cjmont.github.io/pqc-vault",
      "Fuentes: L. Grover (1996), preguntas frecuentes del NIST sobre PQC · cjmont.github.io/pqc-vault",
    ),
    height: bottom + 48,
    body: out.join("\n"),
  });
}

// ---- Estimates of what Shor's algorithm needs ----

function shorEstimates(lang) {
  const name = "shor-estimates";
  const t = (en, es) => pick(lang, en, es);
  const tileWidth = 298;
  const tiles = [
    {
      x: PAD,
      when: t("2019 · Gidney and Ekerå", "2019 · Gidney y Ekerå"),
      figure: t("20 million", "20 millones"),
      detail: t("noisy qubits, in 8 hours", "cúbits ruidosos, en 8 horas"),
    },
    {
      x: W - PAD - tileWidth,
      when: "2025 · Gidney",
      figure: t("under 1 million", "menos de 1 millón"),
      detail: t("noisy qubits, in under a week", "cúbits ruidosos, en menos de una semana"),
    },
  ];
  const out = [];
  for (const tile of tiles) {
    fits(name, tile.figure, tileWidth - 36, 27, true);
    fits(name, tile.detail, tileWidth - 36, 13);
    out.push(
      rect(tile.x, 6, tileWidth, 104, "card", 6),
      label(tile.x + 18, 32, tile.when, { cls: "small dim" }),
      label(tile.x + 18, 68, tile.figure, { cls: "hero" }),
      label(tile.x + 18, 92, tile.detail, { cls: "dim" }),
    );
  }
  out.push(arrow(PAD + tileWidth + 8, 58, W - PAD - tileWidth - 8, 58));
  return frame(name, {
    title: t("Factoring RSA-2048: the estimate keeps falling", "Factorizar RSA-2048: la estimación sigue bajando"),
    subtitle: t(
      "Physical qubits needed to factor a 2048-bit RSA key, in two published estimates.",
      "Cúbits físicos para factorizar una clave RSA de 2048 bits, según dos estimaciones publicadas.",
    ),
    description: t(
      "Two published estimates of the resources to factor a 2048-bit RSA key with Shor's algorithm. In 2019 Gidney and Ekerå estimated 20 million noisy qubits and 8 hours. In 2025 Gidney estimated under 1 million noisy qubits and under a week.",
      "Dos estimaciones publicadas de los recursos para factorizar una clave RSA de 2048 bits con el algoritmo de Shor. En 2019 Gidney y Ekerå estimaron 20 millones de cúbits ruidosos y 8 horas. En 2025 Gidney estimó menos de 1 millón de cúbits ruidosos y menos de una semana.",
    ),
    source: t(
      "Sources: arXiv:1905.09749 (2019), arXiv:2505.15917 (2025) · cjmont.github.io/pqc-vault",
      "Fuentes: arXiv:1905.09749 (2019), arXiv:2505.15917 (2025) · cjmont.github.io/pqc-vault",
    ),
    height: 116,
    body: out.join("\n"),
  });
}

// ---- The browser: the samples of the React and Angular tutorials ----
//
// Measured by scripts/tutorial-media.mjs on the built samples, with the
// pqc-vault 0.3.0 that npm serves, on one desktop computer.

const SAMPLE = {
  message: "IBAN ES91 2100 0418 4502 0005 1332",
  typed: 34, // bytes of the message as UTF-8
  sealed: 1189, // the body of the request: 34 + 1155
  receipt: 3379, // the body of the answer: a hybrid signature
  react: {
    files: "src/SecureForm.tsx · src/vault.ts",
    stack: "React 19.3",
    sends: "fetch",
    opens: { built: 227, gzip: 73 }, // kB of 1000 bytes: the script and the style sheet index.html names
    lazy: { built: 292, gzip: 215 }, // the chunk of pqc-vault/web
  },
  angular: {
    files: "src/app/app.ts · src/app/vault.ts",
    stack: "Angular 22",
    sends: "HttpClient",
    opens: { built: 137, gzip: 48 },
    lazy: { built: 292, gzip: 215 },
  },
  // The first seal in a new page, in milliseconds, over nine new pages; then
  // the median time of one of 200 later calls with 1 KiB.
  timing: [
    { browser: "Chromium 161", min: 13.84, median: 15.19, max: 20.94, seal: 0.31, open: 0.31 },
    { browser: "Firefox 162", min: 14.36, median: 16.24, max: 23.2, seal: 0.44, open: 0.38 },
    { browser: "WebKit 27.2", min: 52.08, median: 58.68, max: 72.04, seal: 0.43, open: 0.37 },
  ],
};
if (SAMPLE.sealed !== SAMPLE.typed + 1155) throw new Error("figures: the sealed message of the sample is its text plus 1155 bytes");

// What the page and the server of a sample do when the form is sent, in order.
function browserFlow(lang, framework) {
  const name = `browser-flow-${framework}`;
  const t = (en, es) => pick(lang, en, es);
  const { files, sends } = SAMPLE[framework];
  const width = 300;
  const page = PAD;
  const server = W - PAD - width;
  const pageLine = page + width / 2;
  const serverLine = server + width / 2;
  const out = [];
  const end = 548;
  out.push(line(pageLine, 78, pageLine, end, "lead"), line(serverLine, 78, serverLine, end, "lead"));

  // Who takes part: a name, its files, and the library and keys it holds.
  const party = (x, heading, second, third) => {
    for (const [text, size, bold] of [[heading, 13, true], [second, 12, false], [third, 12, false]]) fits(name, text, width - 36, size, bold);
    out.push(
      rect(x, 0, width, 78, "card", 6),
      label(x + 18, 25, heading, { cls: "bold" }),
      label(x + 18, 45, second, { cls: "small dim" }),
      label(x + 18, 63, third, { cls: "small dim" }),
    );
  };
  party(page, t("The page, in the browser", "La página, en el navegador"), files, t("pqc-vault/web and two public keys", "pqc-vault/web y dos claves públicas"));
  party(server, t("The server", "El servidor"), "server.mjs", t("pqc-vault and the two secret keys", "pqc-vault y las dos claves secretas"));

  // Something one side does on its own.
  const step = (x, y, heading, detail) => {
    fits(name, heading, width - 36, 13, true);
    fits(name, detail, width - 36, 12);
    out.push(rect(x, y, width, 54, "card", 6), label(x + 18, y + 23, heading, { cls: "bold" }), label(x + 18, y + 42, detail, { cls: "small dim" }));
  };
  // Something that crosses the network, from one line to the other.
  const message = (y, from, to, heading, detail) => {
    const middle = (pageLine + serverLine) / 2;
    const room = serverLine - pageLine - 24;
    fits(name, heading, room, 13, true);
    fits(name, detail, room, 12);
    out.push(
      label(middle, y - 10, heading, { cls: "bold", anchor: "middle" }),
      arrow(from, y, to, y),
      label(middle, y + 18, detail, { cls: "small dim", anchor: "middle" }),
    );
  };

  step(page, 96, t("1 · Seals the message", "1 · Sella el mensaje"), t(`seal() · ${SAMPLE.typed} bytes of text become ${SAMPLE.sealed}`, `seal() · ${SAMPLE.typed} bytes de texto pasan a ${SAMPLE.sealed}`));
  message(186, pageLine, serverLine, "2 · POST /api/messages", `${SAMPLE.sealed} bytes · application/octet-stream · ${sends}`);
  step(server, 222, t("3 · Opens the message", "3 · Abre el mensaje"), t(`open() · the ${SAMPLE.typed} bytes, or it answers 400`, `open() · los ${SAMPLE.typed} bytes, o responde 400`));
  step(server, 288, t("4 · Signs a receipt", "4 · Firma un recibo"), t(`sign() · a signature of ${SAMPLE.receipt} bytes`, `sign() · una firma de ${SAMPLE.receipt} bytes`));
  message(378, serverLine, pageLine, "5 · 200 OK", t(`${SAMPLE.receipt} bytes · the receipt`, `${SAMPLE.receipt} bytes · el recibo`));
  step(page, 414, t("6 · Checks the receipt", "6 · Comprueba el recibo"), t("verify() · true for these exact bytes", "verify() · true para estos mismos bytes"));
  step(page, 480, t("7 · Tells the user", "7 · Avisa al usuario"), t("the form says that it was delivered", "el formulario dice que se entregó"));

  return frame(name, {
    title: t("What happens when the form is sent", "Qué ocurre al enviar el formulario"),
    subtitle: [
      t("The sample of this tutorial, from the click to the answer on the screen.", "El ejemplo de este tutorial, desde el clic hasta la respuesta en pantalla."),
      t(`The message is “${SAMPLE.message}”, ${SAMPLE.typed} bytes.`, `El mensaje es «${SAMPLE.message}», ${SAMPLE.typed} bytes.`),
    ],
    description: t(
      `Sequence diagram of the sample. The page, in the browser, holds pqc-vault/web and two public keys; its files are ${files.replace(" · ", " and ")}. The server, server.mjs, holds pqc-vault and the two secret keys. 1: the page seals the message with seal(), and ${SAMPLE.typed} bytes of text become ${SAMPLE.sealed} bytes. 2: the page sends them with ${sends} as POST /api/messages, with the type application/octet-stream. 3: the server opens the message with open() and gets the ${SAMPLE.typed} bytes, or it answers 400. 4: the server signs a receipt with sign(), a signature of ${SAMPLE.receipt} bytes. 5: the server answers 200 with the ${SAMPLE.receipt} bytes of the receipt. 6: the page checks the receipt with verify(), which is true for these exact bytes. 7: the form tells the user that the message was delivered.`,
      `Diagrama de secuencia del ejemplo. La página, en el navegador, tiene pqc-vault/web y dos claves públicas; sus archivos son ${files.replace(" · ", " y ")}. El servidor, server.mjs, tiene pqc-vault y las dos claves secretas. 1: la página sella el mensaje con seal(), y ${SAMPLE.typed} bytes de texto pasan a ${SAMPLE.sealed} bytes. 2: la página los envía con ${sends} como POST /api/messages, con el tipo application/octet-stream. 3: el servidor abre el mensaje con open() y obtiene los ${SAMPLE.typed} bytes, o responde 400. 4: el servidor firma un recibo con sign(), una firma de ${SAMPLE.receipt} bytes. 5: el servidor responde 200 con los ${SAMPLE.receipt} bytes del recibo. 6: la página comprueba el recibo con verify(), que da true para estos mismos bytes. 7: el formulario avisa al usuario de que el mensaje se entregó.`,
    ),
    source: t(
      `Source: examples/${framework}, run with pqc-vault 0.3.0 · cjmont.github.io/pqc-vault`,
      `Fuente: examples/${framework}, ejecutado con pqc-vault 0.3.0 · cjmont.github.io/pqc-vault`,
    ),
    height: end + 6,
    body: out.join("\n"),
  });
}

// The bytes of the request and of the answer, by kind, to scale.
function browserWire(lang) {
  const name = "browser-wire";
  const t = (en, es) => pick(lang, en, es);
  const rest = SAMPLE.sealed - 1088 - 32; // header, nonce, tag and the encrypted text
  const rows = [
    {
      title: t("Typed in the form", "Escrito en el formulario"),
      parts: [[SAMPLE.typed, "ctx"]],
      note: t("The text. It never leaves the page as text.", "El texto. Nunca sale de la página como texto."),
    },
    {
      title: t("Request: the sealed message", "Petición: el mensaje sellado"),
      parts: [[1088, "pq"], [32, "cl"], [rest, "ctx"]],
      note: t(
        `ML-KEM-768 ciphertext 1088 · X25519 key 32 · header, nonce, tag and the encrypted text ${rest}`,
        `Texto cifrado de ML-KEM-768 1088 · clave X25519 32 · cabecera, nonce, etiqueta y el texto cifrado ${rest}`,
      ),
    },
    {
      title: t("Answer: the receipt", "Respuesta: el recibo"),
      parts: [[3309, "pq"], [64, "cl"], [6, "ctx"]],
      note: t("ML-DSA-65 signature 3309 · Ed25519 signature 64 · header 6", "Firma ML-DSA-65 3309 · firma Ed25519 64 · cabecera 6"),
    },
  ];
  const totals = rows.map((row) => row.parts.reduce((sum, part) => sum + part[0], 0));
  if (totals.join() !== [SAMPLE.typed, SAMPLE.sealed, SAMPLE.receipt].join()) throw new Error(`figure ${name}: the parts add up to ${totals}`);
  const gap = 2;
  const reach = W - 2 * PAD - 96; // room for the total after the longest bar
  const scale = reach / Math.max(...totals);
  const rowHeight = 70;
  const first = 34;
  const out = [legend(name, [["pq", t("Post-quantum", "Postcuántico")], ["cl", t("Classical", "Clásico")], ["ctx", t("The rest", "El resto")]], 8)];
  rows.forEach((row, index) => {
    const y = first + index * rowHeight;
    fits(name, row.title, W - 2 * PAD, 13, true);
    fits(name, row.note, W - 2 * PAD, 12);
    out.push(label(PAD, y + 4, row.title, { cls: "bold" }));
    let x = PAD;
    row.parts.forEach(([bytes, cls], part) => {
      const width = Math.max(bytes * scale, 2);
      // Square where it meets its neighbour, rounded at the end of the bar.
      out.push(part === row.parts.length - 1 ? bar(x, y + 13, width, 18, cls) : rect(x, y + 13, width, 18, cls));
      x += width + gap;
    });
    out.push(label(x + 6, y + 26.5, t(`${totals[index]} bytes`, `${totals[index]} bytes`), { cls: "num bold" }));
    out.push(label(PAD, y + 48, row.note, { cls: "small dim" }));
  });
  const bottom = first + rows.length * rowHeight;
  return frame(name, {
    title: t("What crosses the network", "Lo que cruza la red"),
    subtitle: t(
      `The request and the answer of the sample for a message of ${SAMPLE.typed} bytes. Widths are to scale.`,
      `La petición y la respuesta del ejemplo para un mensaje de ${SAMPLE.typed} bytes. Los anchos están a escala.`,
    ),
    description: t(
      `Bar chart in bytes, to scale. The text typed in the form is ${SAMPLE.typed} bytes and never leaves the page as text. The request, which is the sealed message, is ${SAMPLE.sealed} bytes: ML-KEM-768 ciphertext 1088, X25519 key 32, and ${rest} of header, nonce, tag and the encrypted text. The answer, which is the receipt, is ${SAMPLE.receipt} bytes: ML-DSA-65 signature 3309, Ed25519 signature 64, header 6.`,
      `Gráfico de barras en bytes, a escala. El texto escrito en el formulario ocupa ${SAMPLE.typed} bytes y nunca sale de la página como texto. La petición, que es el mensaje sellado, ocupa ${SAMPLE.sealed} bytes: texto cifrado de ML-KEM-768 1088, clave X25519 32, y ${rest} de cabecera, nonce, etiqueta y el texto cifrado. La respuesta, que es el recibo, ocupa ${SAMPLE.receipt} bytes: firma ML-DSA-65 3309, firma Ed25519 64, cabecera 6.`,
    ),
    source: t(
      "Source: the React and Angular samples, run with pqc-vault 0.3.0 · cjmont.github.io/pqc-vault",
      "Fuente: los ejemplos de React y Angular, ejecutados con pqc-vault 0.3.0 · cjmont.github.io/pqc-vault",
    ),
    height: bottom - 8,
    body: out.join("\n"),
  });
}

// What the built page of a sample loads when it opens, and when the form is first sent.
function browserLoad(lang, framework) {
  const name = `browser-load-${framework}`;
  const t = (en, es) => pick(lang, en, es);
  const { stack, opens, lazy } = SAMPLE[framework];
  const rows = [
    {
      title: t("When the page opens", "Al abrir la página"),
      detail: t(`${stack}, the application and the two public keys`, `${stack}, la aplicación y las dos claves públicas`),
      size: opens,
      cls: "ctx",
    },
    {
      title: t("When the form is first sent", "Al enviar el formulario por primera vez"),
      detail: t("pqc-vault/web, with its WebAssembly inside", "pqc-vault/web, con su WebAssembly dentro"),
      size: lazy,
      cls: "pq",
    },
  ];
  const value = (size) => t(`${size.gzip} kB gzipped · ${size.built} kB as built`, `${size.gzip} kB con gzip · ${size.built} kB sin comprimir`);
  const widest = Math.max(...rows.map((row) => textWidth(value(row.size), 13, true)));
  const reach = W - 2 * PAD - widest - 10;
  const scale = reach / Math.max(...rows.map((row) => row.size.gzip));
  const rowHeight = 78;
  const out = [];
  rows.forEach((row, index) => {
    const y = 6 + index * rowHeight;
    fits(name, row.title, W - 2 * PAD, 13, true);
    fits(name, row.detail, W - 2 * PAD, 12);
    const width = row.size.gzip * scale;
    out.push(
      label(PAD, y + 12, row.title, { cls: "bold" }),
      label(PAD, y + 30, row.detail, { cls: "small dim" }),
      bar(PAD, y + 40, width, 18, row.cls),
      label(PAD + width + 8, y + 53.5, value(row.size), { cls: "num bold" }),
    );
  });
  const bottom = 6 + rows.length * rowHeight;
  return frame(name, {
    title: t("What the browser downloads, and when", "Qué descarga el navegador, y cuándo"),
    subtitle: t(
      "The built page of the sample. The library arrives with the first submit, not with the page.",
      "La página compilada del ejemplo. La librería llega con el primer envío, no con la página.",
    ),
    description: t(
      `Bar chart of what the built page of the sample downloads, in kilobytes. When the page opens: ${stack}, the application and the two public keys, ${opens.gzip} kB gzipped, ${opens.built} kB as built. When the form is first sent: pqc-vault/web with its WebAssembly inside, ${lazy.gzip} kB gzipped, ${lazy.built} kB as built.`,
      `Gráfico de barras de lo que descarga la página compilada del ejemplo, en kilobytes. Al abrir la página: ${stack}, la aplicación y las dos claves públicas, ${opens.gzip} kB con gzip, ${opens.built} kB sin comprimir. Al enviar el formulario por primera vez: pqc-vault/web con su WebAssembly dentro, ${lazy.gzip} kB con gzip, ${lazy.built} kB sin comprimir.`,
    ),
    source: t(
      `Source: the build of examples/${framework} with pqc-vault 0.3.0 · cjmont.github.io/pqc-vault`,
      `Fuente: la compilación de examples/${framework} con pqc-vault 0.3.0 · cjmont.github.io/pqc-vault`,
    ),
    height: bottom - 10,
    body: out.join("\n"),
  });
}

// How long the first call takes in a new page, per browser, and the calls after it.
function browserTiming(lang) {
  const name = "browser-timing";
  const t = (en, es) => pick(lang, en, es);
  const number = (value, digits) => value.toFixed(digits).replace(".", t(".", ","));
  const x0 = 132;
  const x1 = 440;
  const top = 80; // milliseconds at the right end of the axis
  const scale = (x1 - x0) / top;
  const column = x1 + 28;
  const rowHeight = 46;
  const first = 34;
  const bottom = first + SAMPLE.timing.length * rowHeight;
  const out = [];
  const heads = [t("First call in a new page", "Primera llamada en una página nueva"), t("Each call after it, 1 KiB", "Cada llamada posterior, 1 KiB")];
  fits(name, heads[0], x1 - x0, 12);
  fits(name, heads[1], W - PAD - column, 12);
  out.push(label(x0, 12, heads[0], { cls: "small dim" }), label(column, 12, heads[1], { cls: "small dim" }));
  for (let tick = 0; tick <= top; tick += 20) {
    const x = x0 + tick * scale;
    out.push(line(x, first - 10, x, bottom - 6, tick === 0 ? "axis" : "hair"));
    out.push(label(x, bottom + 10, tick === top ? `${tick} ms` : String(tick), { cls: "tiny num", anchor: "middle" }));
  }
  SAMPLE.timing.forEach((row, index) => {
    const y = first + index * rowHeight + 16;
    const after = t(`seal ${number(row.seal, 2)} ms · open ${number(row.open, 2)} ms`, `seal ${number(row.seal, 2)} ms · open ${number(row.open, 2)} ms`);
    fits(name, row.browser, x0 - PAD - 10, 13);
    fits(name, after, W - PAD - column, 13);
    const median = x0 + row.median * scale;
    out.push(
      label(x0 - 10, y + 4.5, row.browser, { anchor: "end" }),
      line(x0 + row.min * scale, y, x0 + row.max * scale, y, "link"),
      dot(median, y, "pq"),
      label(median, y - 11, `${number(row.median, 0)} ms`, { cls: "num bold halo", anchor: "middle" }),
      label(column, y + 4.5, after, { cls: "num" }),
    );
  });
  const note = t(
    "The dot is the median of nine new pages. The line runs from the fastest to the slowest.",
    "El punto es la mediana de nueve páginas nuevas. La línea va de la más rápida a la más lenta.",
  );
  fits(name, note, W - 2 * PAD, 12);
  out.push(label(PAD, bottom + 34, note, { cls: "small dim" }));
  const list = (text) => SAMPLE.timing.map(text).join("; ");
  return frame(name, {
    title: t("The first call starts the WebAssembly", "La primera llamada arranca el WebAssembly"),
    subtitle: [
      t("Milliseconds of the first seal in a new page, which unpacks and compiles the library.", "Milisegundos del primer seal en una página nueva, que descomprime y compila la librería."),
      t("Each call after it takes under half a millisecond.", "Cada llamada posterior tarda menos de medio milisegundo."),
    ],
    description: t(
      `Chart of the time of the first seal in a new page, in milliseconds, as the median and the range of nine new pages per browser, and the median time of each later call with 1 KiB. ${list((row) => `${row.browser}: first call ${number(row.median, 0)} ms, from ${number(row.min, 0)} to ${number(row.max, 0)}, then seal ${number(row.seal, 2)} ms and open ${number(row.open, 2)} ms`)}.`,
      `Gráfico del tiempo del primer seal en una página nueva, en milisegundos, como la mediana y el rango de nueve páginas nuevas por navegador, y la mediana de cada llamada posterior con 1 KiB. ${list((row) => `${row.browser}: primera llamada ${number(row.median, 0)} ms, de ${number(row.min, 0)} a ${number(row.max, 0)}, después seal ${number(row.seal, 2)} ms y open ${number(row.open, 2)} ms`)}.`,
    ),
    source: t(
      "Source: scripts/tutorial-media.mjs, pqc-vault 0.3.0 on one desktop computer · cjmont.github.io/pqc-vault",
      "Fuente: scripts/tutorial-media.mjs, pqc-vault 0.3.0 en un ordenador de sobremesa · cjmont.github.io/pqc-vault",
    ),
    height: bottom + 40,
    body: out.join("\n"),
  });
}

export const FIGURES = {
  "signature-sizes": signatureSizes,
  "key-agreement-bytes": keyAgreementBytes,
  "sealed-message": sealedMessage,
  "hybrid-key": hybridKey,
  "harvest-timeline": harvestTimeline,
  mosca,
  "migration-deadlines": migrationDeadlines,
  "grover-security": groverSecurity,
  "shor-estimates": shorEstimates,
  "browser-flow-react": (lang) => browserFlow(lang, "react"),
  "browser-flow-angular": (lang) => browserFlow(lang, "angular"),
  "browser-wire": browserWire,
  "browser-load-react": (lang) => browserLoad(lang, "react"),
  "browser-load-angular": (lang) => browserLoad(lang, "angular"),
  "browser-timing": browserTiming,
};
