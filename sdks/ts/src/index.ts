// agentsec PDP client and scoped-credential verifier for Node.js >= 22. No dependencies.
// Every failure to get a clear answer from the PDP is a `block`: the client fails closed.
import { createHash, createPublicKey, verify as edVerify, type KeyObject } from "node:crypto";
import http from "node:http";
import https from "node:https";

export type Action = "allow" | "log" | "ask" | "block";
export type Check = "input" | "tool-call" | "tool-result" | "output";

export interface Decision {
  action: Action;
  reason_code: string | null;
  remediation: string;
  risk: number;
  reasons: string[];
  would_block?: boolean;
  redacted?: string;
  credential?: string;
}

const ACTIONS = new Set<string>(["allow", "log", "ask", "block"]);
const CHECKS = new Set<string>(["input", "tool-call", "tool-result", "output"]);
export const MAX_ANSWER_BYTES = 1 << 20;
export const MAX_TTL_S = 300;

export function unavailable(why: string): Decision {
  return {
    action: "block",
    reason_code: "pdp.unavailable",
    remediation: "Check that the PDP is running and reachable; calls are blocked until it is.",
    risk: 1,
    reasons: [why],
  };
}

/** Whether to proceed with no approver: `ask` counts as `block`. */
export function allowed(d: Decision): boolean {
  return d.action === "allow" || d.action === "log";
}

function isLoopback(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "::1" || /^127\.\d+\.\d+\.\d+$/.test(h);
}

export class PdpClient {
  private readonly base: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly loopback: boolean;

  constructor(url: string, token: string, timeoutMs = 5000) {
    this.token = token;
    this.timeoutMs = timeoutMs;
    const u = new URL(url);
    if (u.protocol !== "https:" && !(u.protocol === "http:" && isLoopback(u.hostname))) {
      throw new Error("PDP URL must be https (http only to a loopback host)");
    }
    if (u.username || u.password || u.search || u.hash) throw new Error("PDP URL must be a plain base URL");
    // Checked here, never quoted: fetch's own error would put the whole token in `reasons`.
    if (!/^[\t\x20-\x7e\x80-\xff]+$/.test(token)) throw new Error("PDP token is empty or not a valid header value");
    this.loopback = isLoopback(u.hostname);
    let end = url.length;
    while (url[end - 1] === "/") end--;
    this.base = url.slice(0, end);
  }

  async check(kind: Check, body: Record<string, unknown>): Promise<Decision> {
    if (!CHECKS.has(kind)) throw new Error(`unknown check ${kind}`);
    try {
      const url = `${this.base}/v1/check/${kind}`;
      const init = {
        method: "POST",
        headers: { authorization: `Bearer ${this.token}`, "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      };
      let raw: string | null;
      if (this.loopback) {
        const res = await postDirect(url, init);
        try {
          if (res.statusCode !== 200) return unavailable(`HTTP ${res.statusCode}`);
          raw = await readCapped(res);
        } finally {
          res.destroy();
        }
      } else {
        const res = await fetch(url, { ...init, redirect: "error" }); // a redirect would replay the token elsewhere
        if (res.status !== 200) return unavailable(`HTTP ${res.status}`);
        raw = await readCapped(res.body as unknown as AsyncIterable<Uint8Array> | null);
      }
      if (raw === null) return unavailable("answer too large");
      const answer = JSON.parse(raw) as Decision;
      duplicateKey(raw);
      if (typeof answer !== "object" || answer === null || !ACTIONS.has(answer.action as string)) {
        return unavailable("malformed answer");
      }
      return answer;
    } catch (e) {
      return unavailable(String(e));
    }
  }
}

/**
 * A POST that no proxy sees: fetch and the global agents follow HTTP_PROXY when Node's proxy
 * support is on (NODE_USE_ENV_PROXY, http.setGlobalProxyFromEnv), and a proxy could read a
 * loopback request's token and answer it. An agent of our own has no proxy. Redirects are not
 * followed.
 */
function postDirect(
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal },
): Promise<http.IncomingMessage> {
  const { body, ...options } = init;
  const node = new URL(url).protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const headers = { ...options.headers, "content-length": String(Buffer.byteLength(body)) };
    const req = node.request(url, { ...options, headers, agent: new node.Agent() }, resolve);
    req.on("error", reject);
    // A 101 answer closes the request with no response, no error and no timeout after it.
    req.on("close", () => reject(new Error("connection closed without an answer")));
    req.end(body);
  });
}

async function readCapped(body: AsyncIterable<Uint8Array> | null): Promise<string | null> {
  if (!body) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of body) {
    size += chunk.length;
    if (size > MAX_ANSWER_BYTES) return null;
    chunks.push(chunk);
  }
  return utf8(Buffer.concat(chunks));
}

const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Bytes as UTF-8; throws on invalid UTF-8 rather than writing U+FFFD, as Python and Java do. */
function utf8(raw: Uint8Array): string {
  return STRICT_UTF8.decode(raw);
}

/** A JSON number's exact decimal value as "<digits>e<exponent>", digits without padding zeros. */
function decimalValue(n: string): string {
  const m = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(n);
  if (!m) throw new Error(`bad number ${n.slice(0, 40)}`);
  const all = (m[2]! + (m[3] ?? "")).replace(/^0+/, "");
  const digits = all.replace(/0+$/, "");
  const exp = BigInt(m[4] ?? 0) - BigInt((m[3] ?? "").length) + BigInt(all.length - digits.length);
  return digits ? `${m[1]}${digits}e${exp}` : "0";
}

/**
 * A tool call's arguments from the raw request bytes. Use it, or pass the bytes straight to
 * verifyCredential: `buf.toString()` turns invalid UTF-8 into U+FFFD, so a credential for
 * "\ufffd" would verify bytes the tool reads differently. A number must be exactly the double
 * it reads as: `9007199254740993` and `1.0000000000000001` read as 2**53 and 1, so a credential
 * for those would verify numbers a big-integer or decimal parser reads differently. Lone
 * surrogates (`"\ud800"`) are refused later, by canonicalJson.
 */
export function parseArgs(raw: Uint8Array): unknown {
  const text = utf8(raw);
  const out = JSON.parse(text, (_k: string, v: unknown, ctx?: { source?: string }) => {
    if (typeof v === "number") {
      // Node >= 21 passes the source text; without it no number can be checked, so none passes.
      const src = ctx?.source;
      // Over 100 characters or a 5-digit exponent is refused in every SDK (Java's BigDecimal
      // takes 40 s on a megabyte of digits).
      if (typeof src === "string" && (src.length > 100 || src.toLowerCase().split("e")[1]?.replace(/^[+-]/, "").length! > 4)) {
        throw new Error(`number ${src.slice(0, 40)} is too long to bind`);
      }
      if (typeof src !== "string" || !Number.isFinite(v) || decimalValue(src) !== decimalValue(String(v))) {
        throw new Error(`number ${String(src).slice(0, 40)} is not exactly a double and cannot be bound`);
      }
    }
    return v;
  });
  duplicateKey(text);
  return out;
}

/**
 * Throws on an object holding one key twice: JSON.parse keeps the last copy, so a tool whose
 * parser keeps the first would run {"a":1,"a":2} as a=1, bound as a=2, and a PDP's answer
 * could hold both "block" and "allow". `text` is valid JSON.
 */
function duplicateKey(text: string): void {
  const stack: (Set<string> | null)[] = []; // a Set per object, null per array
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const keys = stack[stack.length - 1];
      if (keys && expectKey) {
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        if (keys.has(key)) throw new Error("JSON with a duplicate key is refused");
        keys.add(key);
        expectKey = false;
      }
      i = j;
    } else if (ch === "{") {
      stack.push(new Set());
      expectKey = true;
    } else if (ch === "[") {
      stack.push(null);
    } else if (ch === "}" || ch === "]") {
      stack.pop();
    } else if (ch === ",") {
      expectKey = stack[stack.length - 1] != null;
    }
  }
}

// ---------------------------------------------------------------- canonical JSON

function str(s: string): string {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    // Hashed as UTF-8, a lone surrogate would become U+FFFD: two values, one digest.
    if (c >= 0xd800 && c <= 0xdfff) throw new Error("strings with a lone UTF-16 surrogate cannot be bound");
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (c < 0x20) {
      const named: Record<string, string> = { "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t" };
      out += named[ch] ?? "\\u" + c.toString(16).padStart(4, "0");
    } else out += ch;
  }
  return out + '"';
}

/** Canonical JSON (see docs/PDP.md): sorted keys (UTF-16), minimal escapes, ES numbers. */
export function canonicalJson(v: unknown, depth = 0): string {
  if (depth > 64) throw new Error("arguments nest too deeply");
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("NaN and infinity are not JSON");
    // 2**53 + 1 reads as the double 2**53: a credential for 2**53 would verify it. So 2**53 is refused too.
    if (Math.abs(v) >= 2 ** 53) throw new Error("numbers of 2**53 or more cannot be bound to a credential");
    return String(v === 0 ? 0 : v);
  }
  if (typeof v === "string") return str(v);
  if (Array.isArray(v)) return "[" + v.map((x) => canonicalJson(x, depth + 1)).join(",") + "]";
  const proto = typeof v === "object" ? Object.getPrototypeOf(v) : undefined;
  // Only plain objects: an ArrayBuffer, Map or Date has no own keys and would hash as "{}".
  if (proto === Object.prototype || proto === null) {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).sort(); // default sort is UTF-16 code-unit order
    return "{" + keys.map((k) => str(k) + ":" + canonicalJson(o[k], depth + 1)).join(",") + "}";
  }
  throw new Error(`${proto?.constructor?.name ?? typeof v} is not a JSON type`);
}

export function argsDigest(args: unknown): string {
  return createHash("sha256").update(canonicalJson(args), "utf8").digest("hex");
}

// ---------------------------------------------------------------- credentials

export class CredentialError extends Error {}

/** Remembers credential ids until they expire, so each credential works once. */
export class ReplayCache {
  private readonly seen = new Map<string, number>();
  private readonly maxEntries: number;
  constructor(maxEntries = 100_000) {
    this.maxEntries = maxEntries;
  }
  use(jti: string, exp: number, now: number): void {
    if (this.seen.size >= this.maxEntries) for (const [j, e] of this.seen) if (e <= now) this.seen.delete(j);
    if (this.seen.has(jti)) throw new CredentialError("credential already used");
    if (this.seen.size >= this.maxEntries) throw new CredentialError("replay cache full");
    this.seen.set(jti, exp);
  }
}

/** The cache verifyCredential uses when given none. Process-wide. */
export const DEFAULT_REPLAY = new ReplayCache();

export interface VerifyOptions {
  audience?: string;
  /** Default: DEFAULT_REPLAY, so each credential works once. `false` turns replay protection off. */
  replay?: ReplayCache | false;
  nowS?: number;
  leewayS?: number;
}

const B64URL = /^[A-Za-z0-9_-]+$/;

function unb64(s: string): Buffer {
  if (!B64URL.test(s)) throw new CredentialError("credential is not base64url");
  return Buffer.from(s, "base64url");
}

/** A key's id: the first 16 hex characters of SHA-256 over the raw 32-byte Ed25519 public key. */
export function kidFor(key: KeyObject): string {
  const der = key.export({ format: "der", type: "spki" });
  return createHash("sha256").update(der.subarray(der.length - 32)).digest("hex").slice(0, 16);
}

/**
 * The claims if `token` allows `tool(args)` now; else throws CredentialError. `args`: the
 * parsed arguments, or the raw request bytes (parsed with parseArgs).
 */
export function verifyCredential(
  token: string,
  publicKey: string | KeyObject | (string | KeyObject)[],
  tool: string,
  args: unknown,
  opts: VerifyOptions = {},
): Record<string, unknown> {
  const keys = (Array.isArray(publicKey) ? publicKey : [publicKey]).map((k) => (typeof k === "string" ? createPublicKey(k) : k));
  if (keys.length === 0) throw new Error("no verify key");
  for (const k of keys) if (k.asymmetricKeyType !== "ed25519") throw new Error("verify key must be Ed25519");
  const parts = typeof token === "string" ? token.split(".") : [];
  if (parts.length !== 3 || token.length > 8192) throw new CredentialError("credential is not a JWT");
  const [h, b, s] = parts as [string, string, string];
  let header: Record<string, unknown>, claims: Record<string, unknown>;
  try {
    header = JSON.parse(unb64(h).toString("utf8"));
    claims = JSON.parse(unb64(b).toString("utf8"));
  } catch {
    throw new CredentialError("credential is not a JWT");
  }
  if (header?.alg !== "EdDSA" || "crit" in header) throw new CredentialError("credential must be signed with EdDSA");
  // The header's kid picks the key, so a rotation keeps verifying. An unknown kid is refused;
  // a token without one (minted before agentsec 1.0) is tried against every key.
  const kid = header.kid;
  if (kid !== undefined && kid !== null && typeof kid !== "string") throw new CredentialError("credential kid is not a string");
  const candidates = kid == null ? keys : keys.filter((k) => kidFor(k) === kid);
  const signed = Buffer.from(`${h}.${b}`, "ascii");
  const sigBytes = unb64(s);
  if (!candidates.some((k) => edVerify(null, signed, k, sigBytes))) {
    throw new CredentialError("credential signature is invalid");
  }
  if (typeof claims !== "object" || claims === null) throw new CredentialError("credential claims are not an object");
  const now = opts.nowS ?? Date.now() / 1000;
  const leeway = opts.leewayS ?? 5;
  const { iat, exp } = claims;
  if (!Number.isInteger(iat) || !Number.isInteger(exp)) throw new CredentialError("credential lacks iat/exp");
  if ((exp as number) - (iat as number) > MAX_TTL_S || (exp as number) <= (iat as number)) {
    throw new CredentialError("credential lifetime exceeds the maximum");
  }
  // NaN compares false to everything: the expiry checks below would pass.
  if (!Number.isFinite(now) || !(leeway >= 0 && leeway <= MAX_TTL_S)) {
    throw new CredentialError("verifier clock or leeway is not a usable number");
  }
  if (now >= (exp as number) + leeway) throw new CredentialError("credential expired");
  if ((iat as number) > now + leeway) throw new CredentialError("credential issued in the future");
  if (claims.iss !== "agentsec-pdp" || claims.aud !== (opts.audience ?? "agentsec-tools")) {
    throw new CredentialError("credential is for another issuer or audience");
  }
  if (claims.tool !== tool) throw new CredentialError("credential is for another tool");
  let digest: string;
  try {
    digest = argsDigest(args instanceof Uint8Array ? parseArgs(args) : args);
  } catch (e) {
    throw new CredentialError(`arguments cannot be canonicalised: ${e}`);
  }
  if (claims.args_sha256 !== digest) throw new CredentialError("credential is for other arguments");
  if (typeof claims.jti !== "string" || !claims.jti) throw new CredentialError("credential lacks jti");
  if (opts.replay !== false) {
    // Kept for as long as the expiry check above accepts the credential.
    (opts.replay ?? DEFAULT_REPLAY).use(claims.jti, (exp as number) + leeway, now);
  }
  return claims;
}
