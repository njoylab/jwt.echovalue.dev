/* Banco locale. Lo stato vive nei campi. Non c'è storage e non c'è rete. */
(() => {
  const Jwt = globalThis.SigilloJwt;
  const { t } = Jwt;
  const Crypto = globalThis.SigilloCrypto;

  const tokenEl = document.getElementById("token");
  const tokenPaint = document.getElementById("token-paint");
  const headerEl = document.getElementById("header");
  const headerPaint = document.getElementById("header-paint");
  const payloadEl = document.getElementById("payload");
  const payloadPaint = document.getElementById("payload-paint");
  const titleEl = document.getElementById("screen-title");
  const findingEl = document.getElementById("finding");
  const pillEl = document.getElementById("pill");
  const copyBtn = document.getElementById("copy");
  const algEl = document.getElementById("alg");
  const secretEl = document.getElementById("secret");
  const b64El = document.getElementById("b64");
  const pubEl = document.getElementById("pub");
  const privEl = document.getElementById("priv");
  const hmacBox = document.getElementById("hmac-fields");
  const pemBox = document.getElementById("pem-fields");
  const hintEl = document.getElementById("sign-hint");
  const sizesEl = document.getElementById("sizes");
  const kidEl = document.getElementById("kid");
  const generateBtn = document.getElementById("generate");
  const sharesEl = document.getElementById("shares");
  const sigPreview = document.getElementById("sig-preview");
  const tokenNote = document.getElementById("token-note");
  const headerNote = document.getElementById("header-note");
  const payloadNote = document.getElementById("payload-note");

  let ticket = 0;
  let writing = false;

  function material() {
    return {
      secret: secretEl.value,
      secretIsBase64: b64El.checked,
      publicPem: pubEl.value,
      privatePem: privEl.value,
    };
  }

  function keyMode(alg) {
    if (Crypto.isHmac(alg)) return "hmac";
    if (Jwt.isSupported(alg)) return "pem";
    return "other";
  }

  function syncKeyFields() {
    const mode = keyMode(algEl.value);
    hmacBox.hidden = mode !== "hmac";
    pemBox.hidden = mode !== "pem";
    generateBtn.hidden = mode === "other";
    generateBtn.textContent = mode === "hmac" ? t("Genera segreto", "Generate secret") : t("Genera chiave", "Generate key pair");
  }

  function syncAlgSelect(alg) {
    let extra = algEl.querySelector("option[data-extra]");
    if (alg && !Jwt.isSupported(alg)) {
      if (!extra) {
        extra = document.createElement("option");
        extra.dataset.extra = "1";
        algEl.prepend(extra);
      }
      extra.value = alg;
      extra.textContent = alg;
      algEl.value = alg;
    } else if (extra) {
      extra.remove();
      if (Jwt.isSupported(alg)) algEl.value = alg;
    } else if (Jwt.isSupported(alg)) {
      algEl.value = alg;
    }
    syncKeyFields();
  }

  function paintToken(value) {
    tokenPaint.replaceChildren();
    if (!value) return;
    const parts = value.split(".");
    parts.forEach((part, index) => {
      if (index) {
        const dot = document.createElement("span");
        dot.className = "seg-dot";
        dot.textContent = ".";
        tokenPaint.append(dot);
      }
      const span = document.createElement("span");
      span.className = index === 1 ? "seg-p" : "seg";
      span.textContent = part;
      tokenPaint.append(span);
    });
  }

  function paintJson(pre, text) {
    pre.replaceChildren();
    if (!text) return;
    const re = /"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|\b(?:true|false|null)\b|[{}[\]:,]/g;
    let cursor = 0;
    for (const match of text.matchAll(re)) {
      if (match.index > cursor) pre.append(text.slice(cursor, match.index));
      const span = document.createElement("span");
      const bit = match[0];
      if (bit.startsWith('"')) {
        const after = text.slice(match.index + bit.length);
        span.className = /^\s*:/.test(after) ? "json-key" : "json-str";
      } else if (/^[{}[\]:,]$/.test(bit)) {
        span.className = "json-pun";
      } else {
        span.className = "json-num";
      }
      span.textContent = bit;
      pre.append(span);
      cursor = match.index + bit.length;
    }
    if (cursor < text.length) pre.append(text.slice(cursor));
  }

  function bindScroll(editor, paint) {
    editor.addEventListener("scroll", () => {
      paint.scrollTop = editor.scrollTop;
      paint.scrollLeft = editor.scrollLeft;
    });
  }

  function partIndex(token, caret) {
    const first = token.indexOf(".");
    if (first < 0 || caret <= first) return 0;
    const second = token.indexOf(".", first + 1);
    if (second < 0 || caret <= second) return 1;
    return 2;
  }

  function markPart(index) {
    document.querySelectorAll("[data-part]").forEach((button) => {
      button.setAttribute("aria-selected", button.dataset.part === String(index) ? "true" : "false");
    });
  }

  function renderShares(value) {
    const parts = value ? value.split(".") : ["", "", ""];
    while (parts.length < 3) parts.push("");
    const counts = parts.slice(0, 3).map((part) => part.length);
    document.querySelectorAll("[data-count]").forEach((node, index) => {
      node.textContent = String(counts[index] || 0);
    });
    sharesEl.querySelectorAll("[data-share]").forEach((node, index) => {
      node.style.flexGrow = String(Math.max(counts[index] || 0, 1));
    });
    sigPreview.value = parts.length > 2 ? parts.slice(2).join(".") : "";
  }

  function setSeal(kind) {
    const color = kind === "valid"
      ? "var(--accent)"
      : kind === "invalid"
        ? "var(--negative)"
        : "var(--control)";
    sharesEl.style.setProperty("--seal", color);
  }

  function renderClaims(payload) {
    const rows = Jwt.claimRows(payload, Date.now());
    for (const row of rows) {
      const tr = document.querySelector(`tr[data-claim="${row.key}"]`);
      tr.querySelector("th").firstChild.data = row.label + " ";
      const reading = tr.querySelector(".reading");
      const when = tr.querySelector(".when");
      reading.className = `reading${row.tone ? ` ${row.tone}` : ""}`;
      if (row.kind === "id" && row.present) {
        reading.replaceChildren();
        const code = document.createElement("code");
        code.textContent = row.reading;
        reading.append(code);
      } else {
        reading.textContent = row.reading;
      }
      when.hidden = !row.when;
      when.textContent = row.when;
    }
  }

  function countPhrase(n, one, many) {
    return `${n} ${n === 1 ? one : many}`;
  }

  function renderSizes(parsed) {
    if (!parsed || !parsed.ok) {
      sizesEl.textContent = t("Input 0 caratteri. Firma 0 byte.", "Input 0 characters. Signature 0 bytes.");
      return;
    }
    const input = parsed.parts[0].length + parsed.parts[1].length + 1;
    let bytes = 0;
    try {
      bytes = Jwt.b64urlToBytes(parsed.parts[2]).length;
    } catch {
      bytes = 0;
    }
    sizesEl.textContent = t(
      `Input ${countPhrase(input, "carattere", "caratteri")}. Firma ${bytes} byte.`,
      `Input ${countPhrase(input, "character", "characters")}. Signature ${countPhrase(bytes, "byte", "bytes")}.`,
    );
  }

  function renderKid(parsed) {
    const kid = parsed && parsed.ok && parsed.header && typeof parsed.header === "object"
      ? parsed.header.kid
      : "";
    if (kid) {
      kidEl.hidden = false;
      kidEl.textContent = "";
      const label = document.createElement("span");
      label.textContent = "kid ";
      const code = document.createElement("code");
      code.textContent = String(kid);
      kidEl.append(label, code);
    } else {
      kidEl.hidden = true;
      kidEl.textContent = "";
    }
  }

  function setHint(text) {
    hintEl.hidden = !text;
    hintEl.textContent = text || "";
  }

  function secretHint(alg) {
    if (!Crypto.isHmac(alg) || !secretEl.value) return "";
    try {
      const size = Crypto.secretBytes(secretEl.value, b64El.checked).length;
      const need = Crypto.hashBytes(alg);
      if (size < need) {
        return t(`Il segreto è di ${size} byte. Per ${alg} ne servono almeno ${need}, altrimenti la firma è più debole.`, `The secret is ${countPhrase(size, "byte", "bytes")}. Use at least ${need} bytes for ${alg}.`);
      }
    } catch {
      return "";
    }
    return "";
  }

  function setCopyState() {
    const ready = Boolean(tokenEl.value.trim());
    copyBtn.classList.toggle("btn-primary", ready);
    copyBtn.classList.toggle("btn-secondary", !ready);
    copyBtn.setAttribute("aria-disabled", ready ? "false" : "true");
  }

  function setPill(text, kind) {
    if (!text) {
      pillEl.hidden = true;
      pillEl.textContent = "";
      pillEl.className = "pill";
      return;
    }
    pillEl.hidden = false;
    pillEl.textContent = text;
    pillEl.className = `pill${kind ? ` ${kind}` : ""}`;
  }

  function setFinding(sentence, word, tone) {
    findingEl.replaceChildren();
    if (!word || !sentence.includes(word)) {
      findingEl.textContent = sentence;
      return;
    }
    const at = sentence.indexOf(word);
    findingEl.append(sentence.slice(0, at));
    const em = document.createElement("span");
    em.className = tone || "";
    em.textContent = word;
    findingEl.append(em, sentence.slice(at + word.length));
  }

  function showFrame(parsed, fromToken) {
    if (fromToken) {
      writing = true;
      if (parsed && parsed.headerText != null) {
        headerEl.value = parsed.headerText;
        paintJson(headerPaint, parsed.headerText);
      }
      if (parsed && parsed.payloadText != null) {
        payloadEl.value = parsed.payloadText;
        paintJson(payloadPaint, parsed.payloadText);
      }
      if (parsed && parsed.ok) syncAlgSelect(parsed.alg);
      writing = false;
    }
    const payload = parsed && parsed.ok ? parsed.payload : null;
    titleEl.textContent = Jwt.titleFor(payload);
    renderClaims(payload);
    renderSizes(parsed);
    renderKid(parsed);
    renderShares(tokenEl.value);
    setCopyState();
  }

  // Keep validation messages for unsaved edits when the language changes.
  const notes = new Map();

  function noteFor(el, it, en = it) {
    if (it !== en) notes.set(el, [it, en]);
    else notes.delete(el);
    el.hidden = !it;
    el.textContent = t(it, en);
  }

  async function verifyCurrent() {
    const my = ++ticket;
    const parsed = Jwt.parseToken(tokenEl.value);
    paintToken(tokenEl.value);
    renderShares(tokenEl.value);
    if (parsed.empty) {
      showFrame(null, false);
      titleEl.textContent = "Token";
      renderClaims(null);
      setPill("", "");
      setSeal("idle");
      setHint("");
      noteFor(tokenNote, "");
      setFinding(t("Incolla un JWT. Il testo resta in questa scheda.", "Paste a JWT. It stays in this tab."), "", "");
      setCopyState();
      return;
    }
    if (!parsed.ok) {
      showFrame(parsed, false);
      setPill(t("Illeggibile", "Unreadable"), "neg");
      setSeal("invalid");
      setHint("");
      noteFor(tokenNote, parsed.message);
      if (!notes.has(payloadNote)) noteFor(payloadNote, parsed.message);
      setFinding(parsed.message, "", "");
      return;
    }
    showFrame(parsed, false);
    noteFor(tokenNote, "");
    const alg = parsed.alg;
    const lead = Jwt.timeLead(parsed.payload, Date.now());
    const weak = secretHint(alg);
    if (String(alg).toLowerCase() === "none") {
      if (my !== ticket) return;
      setPill(t("Senza firma", "Unsigned"), "warn");
      setSeal("idle");
      setHint(t("alg none non firma nulla. Il payload è solo testo.", "The none algorithm leaves the payload unsigned."));
      setFinding(t("alg none. Questo token non ha una firma.", "This token is unsigned (alg none)."), "none", "warn");
      return;
    }
    if (!Jwt.isSupported(alg)) {
      if (my !== ticket) return;
      setPill(t("Non supportato", "Unsupported"), "warn");
      setSeal("idle");
      setHint("");
      setFinding(
        alg ? t(`L'algoritmo ${alg} non è supportato qui.`, `The ${alg} algorithm is not supported.`) : t("Nell'header manca alg.", "The header is missing alg."),
        "",
        "",
      );
      return;
    }
    const mode = keyMode(alg);
    const keys = material();
    if (mode === "hmac" && !keys.secret) {
      if (my !== ticket) return;
      setPill(t("Non controllata", "Unverified"), "");
      setSeal("idle");
      setHint("");
      setFinding(t(`Manca il segreto. L'algoritmo è ${alg}.`, `Enter the secret to verify the ${alg} signature.`), t("segreto", "secret"), "");
      return;
    }
    if (mode === "pem" && !keys.publicPem.trim()) {
      if (my !== ticket) return;
      setPill(t("Non controllata", "Unverified"), "");
      setSeal("idle");
      setHint(keys.privatePem.trim()
        ? t("La chiave privata firma. Per controllare serve anche la pubblica.", "The private key signs the token. Verification requires the public key.")
        : "");
      setFinding(t(`Manca la chiave pubblica. L'algoritmo è ${alg}.`, `Enter the public key to verify the ${alg} signature.`), t("chiave pubblica", "public key"), "");
      return;
    }
    const result = await Crypto.verify(
      alg,
      `${parsed.parts[0]}.${parsed.parts[1]}`,
      parsed.parts[2],
      keys,
    );
    if (my !== ticket) return;
    if (result.reason === "key" || result.reason === "sig") {
      setPill(t("Chiave", result.reason === "sig" ? "Signature error" : "Key error"), "warn");
      setSeal("idle");
      setHint(result.message);
      setFinding(result.message, "", "");
      return;
    }
    if (result.ok) {
      setPill(t("Valida", "Valid"), "pos");
      setSeal("valid");
      setHint(weak);
      const valid = t(`Firma valida con ${alg}.`, `Valid ${alg} signature.`);
      if (lead && lead.tone) {
        setFinding(`${lead.text}. ${valid}`, lead.text.split(",")[0], lead.tone);
      } else if (lead) {
        setFinding(`${valid} ${lead.text}.`, t("valida", "Valid"), "ok");
      } else {
        setFinding(valid, t("valida", "Valid"), "ok");
      }
      return;
    }
    setPill(t("Non valida", "Invalid"), "neg");
    setSeal("invalid");
    setHint(weak);
    setFinding(t(`Firma non valida con ${alg}.`, `Invalid ${alg} signature.`), t("non valida", "Invalid"), "bad");
  }

  function currentSignature() {
    const parts = tokenEl.value.split(".");
    return parts.length >= 3 ? parts.slice(2).join(".") : "";
  }

  async function resign() {
    const my = ++ticket;
    let header;
    let payload;
    try {
      header = JSON.parse(headerEl.value);
      noteFor(headerNote, "");
    } catch {
      noteFor(headerNote, "JSON dell'header non valido. Il token non è stato aggiornato.", "Invalid header JSON. The token is unchanged.");
      return;
    }
    try {
      payload = JSON.parse(payloadEl.value);
      noteFor(payloadNote, "");
    } catch {
      noteFor(payloadNote, "JSON del payload non valido. Il token non è stato aggiornato.", "Invalid payload JSON. The token is unchanged.");
      return;
    }
    if (header === null || typeof header !== "object" || Array.isArray(header)) {
      noteFor(headerNote, "L'header deve essere un oggetto.", "The header must be a JSON object.");
      return;
    }
    const alg = header.alg == null ? algEl.value : String(header.alg);
    syncAlgSelect(alg);
    const input = `${Jwt.encodeJson(header)}.${Jwt.encodeJson(payload)}`;
    const signed = await Crypto.sign(alg, input, material());
    if (my !== ticket) return;
    const signature = signed.ok ? signed.signature : currentSignature();
    writing = true;
    tokenEl.value = `${input}.${signature}`;
    writing = false;
    paintToken(tokenEl.value);
    if (!signed.ok && signed.reason === "missing") {
      const need = Crypto.isHmac(alg) ? t("il segreto", "the secret") : t("la chiave privata", "the private key");
      showFrame(Jwt.parseToken(tokenEl.value), false);
      setPill(t("Non firmato", "Unsigned"), "");
      setSeal("idle");
      setHint("");
      setFinding(t(`Testo aggiornato. Manca ${need} per firmare.`, `Content updated. Enter ${need} to sign it.`), need, "");
      return;
    }
    if (!signed.ok) {
      setHint(signed.message);
    }
    await verifyCurrent();
  }

  function onToken() {
    if (writing) return;
    const clean = Jwt.normalizeToken(tokenEl.value);
    if (clean !== tokenEl.value) {
      const start = tokenEl.selectionStart || 0;
      const removed = tokenEl.value.length - clean.length;
      writing = true;
      tokenEl.value = clean;
      writing = false;
      const pos = Math.max(0, start - removed);
      tokenEl.setSelectionRange(pos, pos);
    }
    paintToken(tokenEl.value);
    renderShares(tokenEl.value);
    markPart(partIndex(tokenEl.value, tokenEl.selectionStart || 0));
    const parsed = Jwt.parseToken(tokenEl.value);
    if (parsed.empty) {
      writing = true;
      headerEl.value = "";
      payloadEl.value = "";
      writing = false;
      paintJson(headerPaint, "");
      paintJson(payloadPaint, "");
      noteFor(headerNote, "");
      noteFor(payloadNote, "");
      verifyCurrent();
      return;
    }
    if (parsed.headerText != null) {
      writing = true;
      headerEl.value = parsed.headerText;
      writing = false;
      paintJson(headerPaint, parsed.headerText);
      noteFor(headerNote, "");
    }
    if (parsed.payloadText != null) {
      writing = true;
      payloadEl.value = parsed.payloadText;
      writing = false;
      paintJson(payloadPaint, parsed.payloadText);
    }
    noteFor(payloadNote, "");
    if (parsed.ok) {
      noteFor(tokenNote, "");
      syncAlgSelect(parsed.alg);
    }
    verifyCurrent();
  }

  function fillAlgOptions() {
    for (const alg of Jwt.ALGS) {
      const option = document.createElement("option");
      option.value = alg;
      option.textContent = alg;
      algEl.append(option);
    }
    algEl.value = "HS256";
    syncKeyFields();
  }

  async function loadExample() {
    const now = Math.floor(Date.now() / 1000);
    const header = { alg: "HS256", typ: "JWT" };
    const payload = {
      iss: "sigillo",
      sub: t("ada@banco.locale", "ada@example.com"),
      aud: t("banco", "demo"),
      iat: now,
      nbf: now,
      exp: now + 7200,
      jti: randomId(),
      [t("ruolo", "role")]: t("lettura", "read"),
    };
    console.assert(payload.exp - payload.iat === 7200);
    console.assert(payload.nbf === payload.iat);
    const gen = await Crypto.generate("HS256");
    writing = true;
    algEl.value = "HS256";
    secretEl.value = gen.secret;
    b64El.checked = true;
    pubEl.value = "";
    privEl.value = "";
    headerEl.value = Jwt.pretty(header);
    payloadEl.value = Jwt.pretty(payload);
    writing = false;
    paintJson(headerPaint, headerEl.value);
    paintJson(payloadPaint, payloadEl.value);
    noteFor(headerNote, "");
    noteFor(payloadNote, "");
    syncKeyFields();
    await resign();
    markPart(0);
  }

  function randomId() {
    const bytes = crypto.getRandomValues(new Uint8Array(8));
    return [...bytes].map((byte) => {
      const hex = byte.toString(16);
      return hex.length === 1 ? `0${hex}` : hex;
    }).join("");
  }

  function clearToken() {
    writing = true;
    tokenEl.value = "";
    headerEl.value = "";
    payloadEl.value = "";
    writing = false;
    paintToken("");
    paintJson(headerPaint, "");
    paintJson(payloadPaint, "");
    noteFor(tokenNote, "");
    noteFor(headerNote, "");
    noteFor(payloadNote, "");
    markPart(0);
    verifyCurrent();
    tokenEl.focus();
  }

  function clearKeys() {
    secretEl.value = "";
    b64El.checked = false;
    pubEl.value = "";
    privEl.value = "";
    verifyCurrent();
  }

  async function copyToken() {
    const text = tokenEl.value.trim();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      tokenEl.focus();
      tokenEl.select();
      document.execCommand("copy");
    }
    copyBtn.textContent = t("Copiato", "Copied");
    window.setTimeout(() => {
      copyBtn.textContent = t("Copia token", "Copy token");
    }, 1200);
  }

  function selectPart(index) {
    const token = tokenEl.value;
    const parts = token.split(".");
    let start = 0;
    for (let i = 0; i < index; i += 1) start += (parts[i] || "").length + 1;
    const part = parts[index] || "";
    tokenEl.focus();
    tokenEl.setSelectionRange(start, start + part.length);
    markPart(index);
  }

  async function onGenerate() {
    const alg = algEl.value;
    if (!Jwt.isSupported(alg)) return;
    generateBtn.disabled = true;
    generateBtn.textContent = Crypto.isHmac(alg) ? t("Genero il segreto", "Generating secret…") : t("Genero la chiave", "Generating key pair…");
    try {
      const gen = await Crypto.generate(alg);
      if (gen.secret) {
        secretEl.value = gen.secret;
        b64El.checked = true;
      }
      if (gen.publicPem) pubEl.value = gen.publicPem;
      if (gen.privatePem) privEl.value = gen.privatePem;
      if (headerEl.value.trim() && payloadEl.value.trim()) await resign();
      else await verifyCurrent();
    } catch (err) {
      setHint(err && err.message ? err.message : t("Non riesco a generare la chiave in questo browser.", "This browser could not generate the key."));
    } finally {
      generateBtn.disabled = false;
      syncKeyFields();
    }
  }

  const languageLink = document.querySelector(".language-switch");
  // Capture the original Italian labels once, before the editor starts updating.
  const translations = [];
  for (const [key, attr] of [
    ["data-en", "textContent"], ["data-en-label", "ariaLabel"],
    ["data-en-placeholder", "placeholder"], ["data-en-content", "content"],
  ]) {
    for (const el of document.querySelectorAll(`[${key}]`)) {
      const it = el[attr];
      const en = el.getAttribute(key);
      translations.push(() => { el[attr] = t(it, en); });
    }
  }

  function applyLanguage() {
    const english = new URLSearchParams(location.search).get("lang") === "en";
    document.documentElement.lang = english ? "en" : "it";
    for (const translate of translations) translate();
    for (const [el, messages] of notes) el.textContent = t(...messages);
    languageLink.lang = languageLink.hreflang = t("en", "it");
    document.querySelector(".navbar-brand").href = t("./", "?lang=en");
    languageLink.textContent = t("EN", "IT");
    languageLink.setAttribute("aria-label", t("English", "Italiano"));
    languageLink.href = t("?lang=en", "./");
    document.querySelector('link[rel="canonical"]').href = t(
      "https://jwt.echovalue.dev/", "https://jwt.echovalue.dev/?lang=en",
    );
    document.dispatchEvent(new Event("languagechange"));
  }

  languageLink.addEventListener("click", (event) => {
    if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    event.preventDefault();
    history.replaceState(null, "", languageLink.href + location.hash);
    applyLanguage();
    syncKeyFields();
    verifyCurrent();
  });

  applyLanguage();
  fillAlgOptions();
  bindScroll(tokenEl, tokenPaint);
  bindScroll(headerEl, headerPaint);
  bindScroll(payloadEl, payloadPaint);

  tokenEl.addEventListener("input", onToken);
  tokenEl.addEventListener("keyup", () => markPart(partIndex(tokenEl.value, tokenEl.selectionStart || 0)));
  tokenEl.addEventListener("click", () => markPart(partIndex(tokenEl.value, tokenEl.selectionStart || 0)));
  headerEl.addEventListener("input", () => {
    if (writing) return;
    paintJson(headerPaint, headerEl.value);
    resign();
  });
  payloadEl.addEventListener("input", () => {
    if (writing) return;
    paintJson(payloadPaint, payloadEl.value);
    resign();
  });
  algEl.addEventListener("change", () => {
    syncKeyFields();
    if (!headerEl.value.trim()) {
      verifyCurrent();
      return;
    }
    try {
      const header = JSON.parse(headerEl.value);
      if (header && typeof header === "object" && !Array.isArray(header)) {
        header.alg = algEl.value;
        writing = true;
        headerEl.value = Jwt.pretty(header);
        writing = false;
        paintJson(headerPaint, headerEl.value);
      }
    } catch {
      noteFor(headerNote, "JSON dell'header non valido. Il token non è stato aggiornato.", "Invalid header JSON. The token is unchanged.");
      return;
    }
    resign();
  });
  secretEl.addEventListener("input", () => verifyCurrent());
  b64El.addEventListener("change", () => verifyCurrent());
  pubEl.addEventListener("input", () => verifyCurrent());
  privEl.addEventListener("input", () => verifyCurrent());
  document.getElementById("example").addEventListener("click", () => loadExample());
  document.getElementById("clear").addEventListener("click", clearToken);
  document.getElementById("clear-keys").addEventListener("click", clearKeys);
  copyBtn.addEventListener("click", () => copyToken());
  generateBtn.addEventListener("click", () => onGenerate());
  document.querySelectorAll("[data-part]").forEach((button) => {
    button.addEventListener("click", () => selectPart(Number(button.dataset.part)));
  });

  loadExample().catch(() => {
    setFinding(t("Web Crypto non è disponibile in questa pagina.", "Web Crypto is unavailable on this page."), "", "");
    setHint(t("Apri Sigillo da localhost. Su alcuni browser file:// nasconde la firma.", "Open the JWT tool on localhost or over HTTPS to enable signing."));
  });
})();
