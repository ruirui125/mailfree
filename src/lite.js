// Zero-D1, R2-backed lightweight inbox (/lite & /lite/api/*) integrated into mailfree.
// Works 100% independently of D1 (uses env.MAIL_EML R2 bucket under prefix "lite/").

const enc = new TextEncoder();

function getR2(env) {
  return env?.MAIL_EML || env?.MAIL_R2 || null;
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return toHex(sig);
}

function timingSafeEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function getSecret(env) {
  return String(env?.JWT_TOKEN || env?.ADMIN_PASSWORD || "mail-lite-fallback-secret");
}

function parseCookies(cookieHdr) {
  const out = {};
  if (!cookieHdr) return out;
  for (const part of cookieHdr.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

async function makeSessionToken(env, user) {
  const exp = Date.now() + 30 * 86400 * 1000;
  const payload = `${user}|${exp}`;
  const sig = await hmacHex(getSecret(env), payload);
  return `${payload}|${sig}`;
}

async function verifyAuth(req, env) {
  const adminPass = String(env?.ADMIN_PASSWORD || "");
  if (!adminPass) return true;
  const authHdr = req.headers.get("Authorization") || "";
  if (authHdr.startsWith("Bearer ")) {
    const tok = authHdr.slice(7).trim();
    if (timingSafeEq(tok, adminPass)) return true;
  }
  const url = new URL(req.url);
  const qTok = url.searchParams.get("token") || "";
  if (qTok && timingSafeEq(qTok, adminPass)) return true;

  const cookies = parseCookies(req.headers.get("Cookie") || "");
  const sess = cookies.ml_sess || "";
  const parts = sess.split("|");
  if (parts.length !== 3) return false;
  const [user, expStr, sig] = parts;
  const exp = Number(expStr);
  if (!exp || Date.now() > exp) return false;
  const expected = await hmacHex(getSecret(env), `${user}|${expStr}`);
  return timingSafeEq(sig, expected);
}

// --- MIME & RFC 2047 Decoder ---
function decodeBytes(bytes, charset) {
  const cs = (charset || "utf-8").trim().toLowerCase().replace(/^["']|["']$/g, "");
  try {
    return new TextDecoder(cs || "utf-8", { fatal: false }).decode(bytes);
  } catch {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }
}

function b64ToBytes(b64) {
  const clean = b64.replace(/[^A-Za-z0-9+/=]/g, "");
  try {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return new Uint8Array(0);
  }
}

function qpToBytes(qp, underscoreAsSpace = false) {
  const softStripped = qp.replace(/=\r?\n/g, "");
  const out = [];
  for (let i = 0; i < softStripped.length; i++) {
    const ch = softStripped[i];
    if (ch === "=" && i + 2 < softStripped.length) {
      const hex = softStripped.slice(i + 1, i + 3);
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        out.push(parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    if (underscoreAsSpace && ch === "_") {
      out.push(0x20);
    } else {
      out.push(softStripped.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function decodeMimeWords(str) {
  if (!str) return "";
  const joined = str.replace(/\?=[\t ]+\?=/g, "?==?").replace(/(\?=)\s+(=\?)/g, "$1$2");
  return joined.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, cs, mode, data) => {
    const bytes = mode.toUpperCase() === "B" ? b64ToBytes(data) : qpToBytes(data, true);
    return decodeBytes(bytes, cs);
  });
}

function splitHeadersAndBody(rawLatin1) {
  let sepIdx = rawLatin1.indexOf("\r\n\r\n");
  let sepLen = 4;
  const lfIdx = rawLatin1.indexOf("\n\n");
  if (sepIdx === -1 || (lfIdx !== -1 && lfIdx < sepIdx)) {
    sepIdx = lfIdx;
    sepLen = 2;
  }
  if (sepIdx === -1) return { headers: {}, body: rawLatin1 };
  const rawHdr = rawLatin1.slice(0, sepIdx).replace(/\r?\n[ \t]+/g, " ");
  const body = rawLatin1.slice(sepIdx + sepLen);
  const headers = {};
  for (const line of rawHdr.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx > 0) {
      const k = line.slice(0, idx).trim().toLowerCase();
      const v = line.slice(idx + 1).trim();
      headers[k] = headers[k] ? `${headers[k]}, ${v}` : v;
    }
  }
  return { headers, body };
}

function parseParam(headerVal, paramName) {
  if (!headerVal) return "";
  const re = new RegExp(paramName + '\\s*=\\s*(?:"([^"]+)"|([^;\\s]+))', "i");
  const m = headerVal.match(re);
  return m ? (m[1] || m[2] || "").trim() : "";
}

function decodePartBody(bodyLatin1, cte, charset) {
  const encMode = (cte || "").trim().toLowerCase();
  let bytes;
  if (encMode === "base64") {
    bytes = b64ToBytes(bodyLatin1);
  } else if (encMode === "quoted-printable") {
    bytes = qpToBytes(bodyLatin1, false);
  } else {
    bytes = new Uint8Array(bodyLatin1.length);
    for (let i = 0; i < bodyLatin1.length; i++) bytes[i] = bodyLatin1.charCodeAt(i) & 0xff;
  }
  return decodeBytes(bytes, charset);
}

function extractMimeParts(rawLatin1, depth = 0) {
  if (depth > 6) return { text: "", html: "" };
  const { headers, body } = splitHeadersAndBody(rawLatin1);
  const ct = (headers["content-type"] || "text/plain").toLowerCase();
  const disp = (headers["content-disposition"] || "").toLowerCase();
  if (disp.startsWith("attachment")) return { text: "", html: "" };

  if (ct.includes("multipart/")) {
    const boundary = parseParam(headers["content-type"], "boundary");
    if (!boundary) return { text: "", html: "" };
    const delim = `--${boundary}`;
    const chunks = body.split(delim);
    let text = "";
    let html = "";
    for (let i = 1; i < chunks.length; i++) {
      let chunk = chunks[i];
      if (chunk.startsWith("--")) break;
      chunk = chunk.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
      const sub = extractMimeParts(chunk, depth + 1);
      if (sub.text && !text) text = sub.text;
      else if (sub.text) text += "\n" + sub.text;
      if (sub.html && !html) html = sub.html;
      else if (sub.html) html += "\n" + sub.html;
    }
    return { text, html };
  }

  const charset = parseParam(headers["content-type"], "charset") || "utf-8";
  const decoded = decodePartBody(body, headers["content-transfer-encoding"], charset);
  if (ct.includes("text/html")) return { text: "", html: decoded };
  if (ct.includes("text/plain") || !ct.includes("/")) return { text: decoded, html: "" };
  return { text: "", html: "" };
}

function htmlToPlain(html) {
  if (!html) return "";
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|tr|li|h[1-6])>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function extractOtpCode(subject, plainText) {
  const combined = `${subject || ""}\n${(plainText || "").slice(0, 4000)}`;
  const ctxPatterns = [
    /(?:验证码|校验码|确认码|动态码|安全码|verification\s*code|passcode|security\s*code|one[-\s]*time\s*code|login\s*code|auth\s*code|OTP|PIN|code\s*is|code:)[^\dA-Za-z]{0,18}(\d{4,8})\b/i,
    /\b(\d{4,8})[^\S\r\n]{0,6}(?:is\s+your\s+(?:verification|security|login|confirmation)?\s*code|为您的验证码|是您的验证码|是你的验证码)/i,
    /(?:验证码|verification\s*code|passcode|code\s*is|code:)[^A-Za-z0-9]{0,12}\b([A-Z0-9]{6,8})\b/i,
  ];
  for (const re of ctxPatterns) {
    const m = combined.match(re);
    if (m && m[1]) {
      const cand = m[1].trim();
      if (!/^(19|20)\d{2}$/.test(cand) && /[0-9]/.test(cand)) return cand;
    }
  }
  const standalone = combined.match(/(?:^|\n)\s*(\d{6})\s*(?:$|\n)/);
  if (standalone && standalone[1]) return standalone[1];
  const subjSix = (subject || "").match(/\b(\d{6})\b/);
  if (subjSix && subjSix[1]) return subjSix[1];
  return "";
}

function parseRawMime(arrayBuf, fallbackSubject, fallbackFrom) {
  const maxBytes = Math.min(arrayBuf.byteLength, 2 * 1024 * 1024);
  const view = new Uint8Array(arrayBuf, 0, maxBytes);
  let latin1 = "";
  const chunk = 0x8000;
  for (let i = 0; i < view.length; i += chunk) {
    latin1 += String.fromCharCode.apply(null, view.subarray(i, i + chunk));
  }
  const top = splitHeadersAndBody(latin1);
  const subject = decodeMimeWords(top.headers["subject"] || fallbackSubject || "(无主题)");
  const fromHdr = decodeMimeWords(top.headers["from"] || fallbackFrom || "");
  const toHdr = decodeMimeWords(top.headers["to"] || "");
  const parts = extractMimeParts(latin1, 0);
  const plain = (parts.text || htmlToPlain(parts.html) || "").trim();
  const html = (parts.html || "").trim();
  const code = extractOtpCode(subject, plain);
  const snippet = plain.replace(/\s+/g, " ").slice(0, 140);
  return {
    subject,
    from_display: fromHdr,
    to_header: toHdr,
    text: plain.slice(0, 100000),
    html: html.slice(0, 250000),
    code,
    snippet,
  };
}

function invTs(ms) {
  return String(Math.max(0, 9999999999999 - ms)).padStart(13, "0");
}

function jsonResp(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function getActiveDomains(env) {
  if (env?.LITE_DOMAINS) {
    return String(env.LITE_DOMAINS)
      .split(/[,\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
  }
  // Default to the 4 active Cloudflare Email Routing tianjia.* domains
  return ["tianjia.online", "tianjia.shop", "tianjia.chat", "tianjia.xyz"];
}

export async function saveLiteEmailFromBuffer(rawBuf, toAddr, fromAddr, fallbackSubject, fallbackFromHdr, env, tsMs) {
  const r2 = getR2(env);
  if (!r2 || !rawBuf) return null;
  const parsed = parseRawMime(rawBuf, fallbackSubject || "", fallbackFromHdr || fromAddr || "");
  let to = String(toAddr || "").trim().toLowerCase();
  if (!to || !to.includes("@")) {
    const mTo = (parsed.to_header || "").match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
    to = (mTo ? mTo[0] : "unknown@tianjia.online").toLowerCase();
  }
  const now = tsMs || Date.now();
  const id = crypto.randomUUID().replace(/-/g, "").slice(0, 12);
  const inv = invTs(now);
  const boxKey = `lite/box/${to}/${inv}_${id}.json`;
  const recentKey = `lite/recent/${inv}_${id}.json`;

  const fullRecord = {
    id,
    to,
    from: String(fromAddr || parsed.from_display || "").trim(),
    from_display: parsed.from_display || String(fromAddr || "").trim(),
    subject: parsed.subject,
    code: parsed.code,
    snippet: parsed.snippet,
    text: parsed.text,
    html: parsed.html,
    received_at: now,
    box_key: boxKey,
  };
  const briefRecord = {
    id,
    to,
    from: fullRecord.from,
    from_display: fullRecord.from_display,
    subject: parsed.subject,
    code: parsed.code,
    snippet: parsed.snippet,
    received_at: now,
    box_key: boxKey,
  };

  await Promise.all([
    r2.put(boxKey, JSON.stringify(fullRecord), { httpMetadata: { contentType: "application/json" } }),
    r2.put(recentKey, JSON.stringify(briefRecord), { httpMetadata: { contentType: "application/json" } }),
  ]);
  return fullRecord;
}

async function backfillRecentEmlOnce(r2) {
  const markerKey = "lite/_meta/backfilled_v1";
  const already = (await r2.head?.(markerKey).catch(() => null)) || (await r2.get(markerKey));
  if (already) return 0;

  const now = new Date();
  const curPrefix = `${now.getUTCFullYear()}/${String(now.getUTCMonth() + 1).padStart(2, "0")}/`;
  const prevDate = new Date(now.getTime() - 7 * 86400 * 1000);
  const prevPrefix = `${prevDate.getUTCFullYear()}/${String(prevDate.getUTCMonth() + 1).padStart(2, "0")}/`;
  const prefixes = curPrefix === prevPrefix ? [curPrefix] : [curPrefix, prevPrefix];

  const cutoff = Date.now() - 7 * 86400 * 1000;
  const candidates = [];
  for (const pfx of prefixes) {
    let cursor = undefined;
    for (let page = 0; page < 3; page++) {
      const res = await r2.list({ prefix: pfx, limit: 200, cursor });
      for (const o of res.objects || []) {
        if (!o.key.endsWith(".eml")) continue;
        const ts = o.uploaded ? new Date(o.uploaded).getTime() : Date.now();
        if (ts >= cutoff) candidates.push({ key: o.key, ts });
      }
      if (!res.truncated) break;
      cursor = res.cursor;
    }
  }
  candidates.sort((a, b) => b.ts - a.ts);

  let imported = 0;
  for (const c of candidates.slice(0, 25)) {
    const rawObj = await r2.get(c.key);
    if (!rawObj) continue;
    const buf = await rawObj.arrayBuffer();
    const parsed = parseRawMime(buf, "", "");
    // Extract recipient from key YYYY/MM/DD/<safeMailbox>/<file>.eml or To header
    const segs = c.key.split("/");
    let toFromKey = segs.length >= 5 && segs[3].includes("@") ? segs[3] : "";
    const mTo = (parsed.to_header || "").match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
    const to = (toFromKey || (mTo ? mTo[0] : "unknown@tianjia.online")).toLowerCase();
    const id = (await hmacHex("eml-id", c.key)).slice(0, 12);
    const inv = invTs(c.ts || Date.now());
    const boxKey = `lite/box/${to}/${inv}_${id}.json`;
    const recentKey = `lite/recent/${inv}_${id}.json`;
    const fullRecord = {
      id,
      to,
      from: parsed.from_display || "",
      from_display: parsed.from_display || "",
      subject: parsed.subject,
      code: parsed.code,
      snippet: parsed.snippet,
      text: parsed.text,
      html: parsed.html,
      received_at: c.ts || Date.now(),
      box_key: boxKey,
    };
    await Promise.all([
      r2.put(boxKey, JSON.stringify(fullRecord), { httpMetadata: { contentType: "application/json" } }),
      r2.put(
        recentKey,
        JSON.stringify({
          id: fullRecord.id,
          to: fullRecord.to,
          from: fullRecord.from,
          from_display: fullRecord.from_display,
          subject: fullRecord.subject,
          code: fullRecord.code,
          snippet: fullRecord.snippet,
          received_at: fullRecord.received_at,
          box_key: boxKey,
        }),
        { httpMetadata: { contentType: "application/json" } }
      ),
    ]);
    imported++;
  }
  await r2.put(markerKey, JSON.stringify({ imported, at: Date.now() }));
  return imported;
}

const UI_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>轻收信 · 域名验证码收件箱</title>
<style>
  :root {
    --bg: #0b0d12;
    --panel: #131720;
    --panel-2: #191f2c;
    --border: rgba(255,255,255,0.08);
    --text: #eef2f8;
    --muted: #8a94a8;
    --accent: #10b981;
    --accent-bg: rgba(16,185,129,0.14);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font: 13px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  }
  button, input, select { font: inherit; color: inherit; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  #loginWrap {
    min-height: 100vh;
    display: none;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }
  .login-card {
    width: 100%;
    max-width: 360px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 24px;
  }
  .login-card h1 { margin: 0 0 6px; font-size: 18px; }
  .login-card p { margin: 0 0 18px; color: var(--muted); font-size: 12px; }
  .field { margin-bottom: 12px; }
  .field label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
  .inp {
    width: 100%;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    outline: none;
  }
  .inp:focus { border-color: var(--accent); }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    border: 1px solid var(--border);
    background: var(--panel-2);
    padding: 7px 12px;
    border-radius: 8px;
    cursor: pointer;
    white-space: nowrap;
    transition: background 0.15s, border-color 0.15s;
  }
  .btn:hover { border-color: rgba(255,255,255,0.22); }
  .btn-primary {
    background: var(--accent);
    border-color: var(--accent);
    color: #04130d;
    font-weight: 600;
  }
  .btn-primary:hover { filter: brightness(1.08); }
  .btn-danger { color: #fda4af; border-color: rgba(244,63,94,0.35); background: rgba(244,63,94,0.1); }
  #appWrap { display: none; min-height: 100vh; flex-direction: column; }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 16px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 8px; font-weight: 600; font-size: 14px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 8px var(--accent); }
  .gen-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
  .addr-box {
    display: inline-flex;
    align-items: center;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .addr-box input {
    border: 0;
    background: transparent;
    padding: 6px 8px;
    width: 130px;
    outline: none;
  }
  .addr-box span { color: var(--muted); }
  .addr-box select {
    border: 0;
    background: transparent;
    padding: 6px 8px 6px 4px;
    outline: none;
    cursor: pointer;
  }
  .addr-box select option { background: var(--panel); color: var(--text); }
  main {
    flex: 1;
    display: grid;
    grid-template-columns: 250px minmax(300px, 380px) 1fr;
    min-height: calc(100vh - 54px);
  }
  @media (max-width: 980px) {
    main { grid-template-columns: 1fr; }
    .col { border-right: 0 !important; border-bottom: 1px solid var(--border); }
  }
  .col { border-right: 1px solid var(--border); display: flex; flex-direction: column; min-height: 0; }
  .col-hdr {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    font-size: 12px;
    color: var(--muted);
  }
  .list { overflow-y: auto; flex: 1; }
  .box-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
  }
  .box-item:hover { background: rgba(255,255,255,0.03); }
  .box-item.active { background: var(--panel-2); border-left: 2px solid var(--accent); padding-left: 10px; }
  .box-addr { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; }
  .badge {
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 999px;
    background: rgba(255,255,255,0.07);
    color: var(--muted);
  }
  .mail-item {
    padding: 11px 12px;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
  }
  .mail-item:hover { background: rgba(255,255,255,0.03); }
  .mail-item.active { background: var(--panel-2); }
  .mail-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 4px; }
  .mail-from { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .mail-time { font-size: 11px; color: var(--muted); white-space: nowrap; }
  .mail-to { font-size: 11px; color: #38bdf8; margin-bottom: 4px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .mail-subj { font-size: 12.5px; margin-bottom: 4px; word-break: break-word; }
  .otp-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    margin-top: 4px;
    padding: 3px 9px;
    border-radius: 6px;
    background: var(--accent-bg);
    border: 1px solid rgba(16,185,129,0.4);
    color: #34d399;
    font-weight: 600;
    font-size: 12px;
    cursor: pointer;
  }
  .otp-pill:hover { background: rgba(16,185,129,0.24); }
  .viewer { display: flex; flex-direction: column; min-height: 0; background: var(--bg); }
  .view-meta { padding: 14px 18px; border-bottom: 1px solid var(--border); background: var(--panel); }
  .view-subj { font-size: 16px; font-weight: 600; margin: 0 0 8px; }
  .view-sub { font-size: 12px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 14px; }
  .view-body { flex: 1; padding: 0; overflow: auto; }
  .view-body pre { margin: 0; padding: 16px 18px; white-space: pre-wrap; word-break: break-word; font: 13px/1.6 ui-monospace, Consolas, monospace; }
  .view-body iframe { width: 100%; height: 100%; min-height: 480px; border: 0; background: #fff; }
  .empty { padding: 36px 16px; text-align: center; color: var(--muted); font-size: 12px; }
  #toast {
    position: fixed;
    right: 18px;
    top: 16px;
    z-index: 99;
    background: #10b981;
    color: #03150e;
    font-weight: 600;
    padding: 8px 14px;
    border-radius: 8px;
    box-shadow: 0 8px 24px rgba(0,0,0,0.4);
    display: none;
  }
</style>
</head>
<body>
<div id="toast"></div>

<div id="loginWrap">
  <form class="login-card" id="loginForm">
    <h1>轻收信</h1>
    <p>R2 直连零配额锁死 · 支持 tianjia 全后缀实时接码</p>
    <div class="field">
      <label>账号</label>
      <input class="inp" id="userInp" value="admin" autocomplete="username" />
    </div>
    <div class="field">
      <label>密码</label>
      <input class="inp" id="passInp" type="password" placeholder="与原临时邮箱密码相同" autocomplete="current-password" />
    </div>
    <div id="loginErr" style="color:#fda4af;font-size:12px;margin-bottom:10px;display:none;"></div>
    <button class="btn btn-primary" type="submit" style="width:100%;">进入收件箱</button>
  </form>
</div>

<div id="appWrap">
  <header>
    <div class="brand">
      <span class="dot" title="4 秒自动刷新中"></span>
      <span>轻收信</span>
      <span class="badge" id="pollState">实时监听中</span>
    </div>
    <div class="gen-bar">
      <div class="addr-box">
        <input class="mono" id="prefixInp" placeholder="前缀" />
        <span>@</span>
        <select class="mono" id="domainSel"></select>
      </div>
      <button class="btn" type="button" id="randBtn">随机换号</button>
      <button class="btn btn-primary" type="button" id="copyAddrBtn">复制并监听该邮箱</button>
      <button class="btn" type="button" id="refreshBtn">刷新</button>
      <button class="btn" type="button" id="logoutBtn">退出</button>
    </div>
  </header>

  <main>
    <section class="col">
      <div class="col-hdr">
        <span>邮箱筛选</span>
        <button class="btn" type="button" id="clearHistoryBtn" style="padding:2px 7px;font-size:11px;">清本地记录</button>
      </div>
      <div class="list" id="boxList"></div>
    </section>

    <section class="col">
      <div class="col-hdr">
        <span id="listTitle">全部实时收件</span>
        <button class="btn btn-danger" type="button" id="deleteBoxBtn" style="padding:2px 7px;font-size:11px;display:none;">清空该号邮件</button>
      </div>
      <div class="list" id="mailList"></div>
    </section>

    <section class="viewer" id="viewer">
      <div class="empty">点击左侧邮件查看完整内容；识别到的验证码可直接点绿标一键复制</div>
    </section>
  </main>
</div>

<script>
const API_BASE = '/lite/api';
const SAVED_BOXES_KEY = 'ml_saved_boxes_v1';
let domains = ['tianjia.online', 'tianjia.shop', 'tianjia.chat', 'tianjia.xyz'];
let activeBox = '__ALL__';
let savedBoxes = [];
let mails = [];
let activeMailId = '';
let pollTimer = null;

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.style.display = 'none'; }, 2000);
}

function loadSavedBoxes() {
  try {
    savedBoxes = JSON.parse(localStorage.getItem(SAVED_BOXES_KEY) || '[]');
    if (!Array.isArray(savedBoxes)) savedBoxes = [];
  } catch { savedBoxes = []; }
}

function saveBoxLocal(addr) {
  const clean = (addr || '').trim().toLowerCase();
  if (!clean || !clean.includes('@')) return;
  savedBoxes = [clean, ...savedBoxes.filter((x) => x !== clean)].slice(0, 40);
  localStorage.setItem(SAVED_BOXES_KEY, JSON.stringify(savedBoxes));
}

function randPrefix(len = 8) {
  const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
  const arr = new Uint32Array(len);
  crypto.getRandomValues(arr);
  return Array.from(arr, (n) => chars[n % chars.length]).join('');
}

function fmtTime(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  const diff = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diff < 60) return Math.max(1, diff) + '秒前';
  if (diff < 3600) return Math.floor(diff / 60) + '分钟前';
  return d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function esc(s) {
  return String(s || '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function api(path, opts = {}) {
  const res = await fetch(API_BASE + path, { credentials: 'same-origin', ...opts });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || ('HTTP ' + res.status));
    err.status = res.status;
    throw err;
  }
  return data;
}

function currentInputAddr() {
  const p = document.getElementById('prefixInp').value.trim().toLowerCase();
  const d = document.getElementById('domainSel').value;
  return p ? (p.includes('@') ? p : p + '@' + d) : '';
}

function renderDomains() {
  const sel = document.getElementById('domainSel');
  sel.innerHTML = domains.map((d) => '<option value="' + esc(d) + '">' + esc(d) + '</option>').join('');
  if (!document.getElementById('prefixInp').value) {
    document.getElementById('prefixInp').value = randPrefix(8);
  }
}

function renderBoxes(recentCounts) {
  const allBoxes = new Set(savedBoxes);
  Object.keys(recentCounts).forEach((b) => allBoxes.add(b));
  const boxEl = document.getElementById('boxList');
  const totalRecent = Object.values(recentCounts).reduce((a, b) => a + b, 0) || mails.length;
  let html = '<div class="box-item ' + (activeBox === '__ALL__' ? 'active' : '') + '" data-box="__ALL__">' +
    '<span class="box-addr" style="font-weight:600;">全部实时收件（所有后缀）</span>' +
    '<span class="badge">' + totalRecent + '</span></div>';
  for (const b of allBoxes) {
    const cnt = recentCounts[b] || 0;
    html += '<div class="box-item ' + (activeBox === b ? 'active' : '') + '" data-box="' + esc(b) + '">' +
      '<span class="box-addr mono" title="' + esc(b) + '">' + esc(b) + '</span>' +
      (cnt ? '<span class="badge">' + cnt + '</span>' : '') +
      '</div>';
  }
  boxEl.innerHTML = html;
  boxEl.querySelectorAll('.box-item').forEach((el) => {
    el.onclick = () => {
      activeBox = el.getAttribute('data-box');
      if (activeBox !== '__ALL__') {
        const [p, d] = activeBox.split('@');
        if (p) document.getElementById('prefixInp').value = p;
        if (d && domains.includes(d)) document.getElementById('domainSel').value = d;
      }
      refreshMails(true);
    };
  });
}

function renderMails() {
  document.getElementById('listTitle').textContent = activeBox === '__ALL__' ? '全部实时收件' : activeBox;
  document.getElementById('deleteBoxBtn').style.display = activeBox === '__ALL__' ? 'none' : 'inline-flex';
  const el = document.getElementById('mailList');
  if (!mails.length) {
    el.innerHTML = '<div class="empty">暂无邮件（任意发往 *@tianjia.* 的验证码一到会自动弹出，每 4 秒刷新）</div>';
    return;
  }
  el.innerHTML = mails.map((m) => {
    const isAct = m.id === activeMailId;
    return '<div class="mail-item ' + (isAct ? 'active' : '') + '" data-id="' + esc(m.id) + '" data-key="' + esc(m.box_key || '') + '">' +
      '<div class="mail-top"><span class="mail-from">' + esc(m.from_display || m.from || '未知发件人') + '</span>' +
      '<span class="mail-time">' + esc(fmtTime(m.received_at)) + '</span></div>' +
      '<div class="mail-to mono">收件: ' + esc(m.to) + '</div>' +
      '<div class="mail-subj">' + esc(m.subject || '(无主题)') + '</div>' +
      (m.code ? '<button type="button" class="otp-pill mono" data-code="' + esc(m.code) + '">验证码 ' + esc(m.code) + ' · 复制</button>' : '') +
      '</div>';
  }).join('');

  el.querySelectorAll('.otp-pill').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      const c = btn.getAttribute('data-code');
      navigator.clipboard.writeText(c);
      toast('已复制验证码：' + c);
    };
  });

  el.querySelectorAll('.mail-item').forEach((row) => {
    row.onclick = () => openMail(row.getAttribute('data-id'), row.getAttribute('data-key'));
  });
}

async function openMail(id, boxKey) {
  activeMailId = id;
  renderMails();
  const viewer = document.getElementById('viewer');
  viewer.innerHTML = '<div class="empty">正在加载邮件正文…</div>';
  try {
    const data = await api('/message?key=' + encodeURIComponent(boxKey));
    const m = data.message;
    const otpBtn = m.code
      ? '<button type="button" class="otp-pill mono" id="detailOtpBtn" style="margin-left:10px;">验证码 ' + esc(m.code) + ' · 点击复制</button>'
      : '';
    viewer.innerHTML =
      '<div class="view-meta">' +
        '<div class="view-subj">' + esc(m.subject) + otpBtn + '</div>' +
        '<div class="view-sub">' +
          '<span>发件人：' + esc(m.from_display || m.from) + '</span>' +
          '<span class="mono">收件人：' + esc(m.to) + '</span>' +
          '<span>时间：' + esc(new Date(m.received_at).toLocaleString('zh-CN')) + '</span>' +
        '</div>' +
      '</div>' +
      '<div class="view-body" id="viewBody"></div>';
    if (m.code) {
      document.getElementById('detailOtpBtn').onclick = () => {
        navigator.clipboard.writeText(m.code);
        toast('已复制验证码：' + m.code);
      };
    }
    const vb = document.getElementById('viewBody');
    if (m.html) {
      const ifr = document.createElement('iframe');
      ifr.setAttribute('sandbox', 'allow-popups allow-popups-to-escape-sandbox');
      ifr.srcdoc = '<!doctype html><html><head><meta charset="utf-8"><base target="_blank"><style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:16px;color:#111;line-height:1.6;word-break:break-word;}</style></head><body>' + m.html + '</body></html>';
      vb.appendChild(ifr);
    } else {
      const pre = document.createElement('pre');
      pre.textContent = m.text || '(空正文)';
      vb.appendChild(pre);
    }
  } catch (e) {
    viewer.innerHTML = '<div class="empty">加载失败：' + esc(e.message) + '</div>';
  }
}

let recentCountCache = {};
async function refreshMails(manual = false) {
  try {
    const q = activeBox === '__ALL__' ? '/emails' : ('/emails?mailbox=' + encodeURIComponent(activeBox));
    const data = await api(q);
    mails = data.messages || [];
    if (activeBox === '__ALL__') {
      recentCountCache = {};
      for (const m of mails) recentCountCache[m.to] = (recentCountCache[m.to] || 0) + 1;
    } else if (mails.length) {
      recentCountCache[activeBox] = mails.length;
    }
    renderBoxes(recentCountCache);
    renderMails();
    document.getElementById('pollState').textContent = '实时 · ' + new Date().toLocaleTimeString('zh-CN', { hour12: false });
    if (manual) toast('已刷新');
  } catch (e) {
    if (e.status === 401) showLogin();
  }
}

function showLogin() {
  clearInterval(pollTimer);
  document.getElementById('appWrap').style.display = 'none';
  document.getElementById('loginWrap').style.display = 'flex';
}

async function bootApp() {
  loadSavedBoxes();
  const st = await api('/session');
  if (!st.authenticated) {
    showLogin();
    return;
  }
  if (Array.isArray(st.domains) && st.domains.length) domains = st.domains;
  document.getElementById('loginWrap').style.display = 'none';
  document.getElementById('appWrap').style.display = 'flex';
  renderDomains();
  await refreshMails(false);
  clearInterval(pollTimer);
  pollTimer = setInterval(() => refreshMails(false), 4000);
}

document.getElementById('loginForm').onsubmit = async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('loginErr');
  errEl.style.display = 'none';
  try {
    await api('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: document.getElementById('userInp').value.trim(),
        password: document.getElementById('passInp').value,
      }),
    });
    await bootApp();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.style.display = 'block';
  }
};

document.getElementById('randBtn').onclick = () => {
  document.getElementById('prefixInp').value = randPrefix(8);
  const addr = currentInputAddr();
  saveBoxLocal(addr);
  activeBox = addr;
  navigator.clipboard.writeText(addr);
  toast('已生成并复制：' + addr);
  refreshMails(false);
};

document.getElementById('copyAddrBtn').onclick = () => {
  if (!document.getElementById('prefixInp').value.trim()) {
    document.getElementById('prefixInp').value = randPrefix(8);
  }
  const addr = currentInputAddr();
  saveBoxLocal(addr);
  activeBox = addr;
  navigator.clipboard.writeText(addr);
  toast('已复制并监听：' + addr);
  refreshMails(false);
};

document.getElementById('refreshBtn').onclick = () => refreshMails(true);

document.getElementById('clearHistoryBtn').onclick = () => {
  savedBoxes = [];
  localStorage.removeItem(SAVED_BOXES_KEY);
  activeBox = '__ALL__';
  refreshMails(false);
};

document.getElementById('deleteBoxBtn').onclick = async () => {
  if (activeBox === '__ALL__') return;
  await api('/emails?mailbox=' + encodeURIComponent(activeBox), { method: 'DELETE' });
  delete recentCountCache[activeBox];
  toast('已清空 ' + activeBox);
  refreshMails(false);
};

document.getElementById('logoutBtn').onclick = async () => {
  await api('/logout', { method: 'POST' });
  showLogin();
};

bootApp().catch(() => showLogin());
</script>
</body>
</html>`;

export async function handleLiteFetch(req, env) {
  const url = new URL(req.url);
  const path = url.pathname;

  if (path === "/lite" || path === "/lite/") {
    return new Response(UI_HTML, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  if (path === "/lite/api/session") {
    const ok = await verifyAuth(req, env);
    return jsonResp({
      authenticated: ok,
      domains: ok ? getActiveDomains(env) : [],
    });
  }

  if (path === "/lite/api/login" && req.method === "POST") {
    const body = await req.json().catch(() => ({}));
    const adminUser = String(env?.ADMIN_NAME || "admin");
    const adminPass = String(env?.ADMIN_PASSWORD || "");
    if (
      String(body.username || "").trim() !== adminUser ||
      (adminPass && !timingSafeEq(String(body.password || ""), adminPass))
    ) {
      return jsonResp({ error: "账号或密码错误" }, 401);
    }
    const tok = await makeSessionToken(env, adminUser);
    return jsonResp(
      { ok: true },
      200,
      {
        "Set-Cookie": `ml_sess=${encodeURIComponent(tok)}; Path=/; Max-Age=${30 * 86400}; HttpOnly; Secure; SameSite=Lax`,
      }
    );
  }

  if (path === "/lite/api/logout" && req.method === "POST") {
    return jsonResp(
      { ok: true },
      200,
      { "Set-Cookie": "ml_sess=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" }
    );
  }

  if (!(await verifyAuth(req, env))) {
    return jsonResp({ error: "未登录" }, 401);
  }
  const r2 = getR2(env);
  if (!r2) {
    return jsonResp({ error: "未绑定 MAIL_EML 存储桶" }, 500);
  }

  if ((path === "/lite/api/emails" || path === "/lite/api/pickup") && req.method === "GET") {
    const mailbox = (url.searchParams.get("mailbox") || "").trim().toLowerCase();
    const limit = Math.min(50, Math.max(1, Number(url.searchParams.get("limit") || 30)));
    const prefix = mailbox ? `lite/box/${mailbox}/` : "lite/recent/";
    let listed = await r2.list({ prefix, limit });
    if (!mailbox && (!listed.objects || listed.objects.length === 0)) {
      const imp = await backfillRecentEmlOnce(r2).catch(() => 0);
      if (imp > 0) listed = await r2.list({ prefix, limit });
    }
    const items = await Promise.all(
      (listed.objects || []).map(async (obj) => {
        const got = await r2.get(obj.key);
        if (!got) return null;
        const data = await got.json().catch(() => null);
        if (!data) return null;
        return {
          id: data.id,
          to: data.to,
          from: data.from,
          from_display: data.from_display,
          subject: data.subject,
          code: data.code,
          snippet: data.snippet,
          received_at: data.received_at,
          box_key: data.box_key || obj.key,
        };
      })
    );
    const messages = items.filter(Boolean);
    return jsonResp({ ok: true, mailbox: mailbox || "all", count: messages.length, messages });
  }

  if (path === "/lite/api/emails" && req.method === "DELETE") {
    const mailbox = (url.searchParams.get("mailbox") || "").trim().toLowerCase();
    if (!mailbox) return jsonResp({ error: "缺少 mailbox 参数" }, 400);
    const boxPrefix = `lite/box/${mailbox}/`;
    const listed = await r2.list({ prefix: boxPrefix, limit: 200 });
    const toDelete = [];
    for (const o of listed.objects || []) {
      toDelete.push(o.key);
      const suffix = o.key.slice(boxPrefix.length);
      if (suffix) toDelete.push(`lite/recent/${suffix}`);
    }
    if (toDelete.length) await r2.delete(toDelete);
    return jsonResp({ ok: true, deleted: (listed.objects || []).length });
  }

  if (path === "/lite/api/message" && req.method === "GET") {
    const key = url.searchParams.get("key") || "";
    if (!key.startsWith("lite/box/")) {
      return jsonResp({ error: "无效邮件 key" }, 400);
    }
    const got = await r2.get(key);
    if (!got) return jsonResp({ error: "邮件不存在或已清理" }, 404);
    const message = await got.json();
    return jsonResp({ ok: true, message });
  }

  return jsonResp({ error: "Not Found" }, 404);
}
