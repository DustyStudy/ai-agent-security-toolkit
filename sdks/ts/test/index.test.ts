import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { readFileSync } from "node:fs";
import { createPublicKey } from "node:crypto";
import type { AddressInfo } from "node:net";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  PdpClient, allowed, canonicalJson, argsDigest, verifyCredential, CredentialError, ReplayCache, parseArgs, kidFor,
} from "../src/index.ts";

const V = JSON.parse(readFileSync(new URL("../../testdata/vectors.json", import.meta.url), "utf8"));
V.credential.token = V.credential.token_parts.join(".");

test("canonical JSON matches the shared vectors", () => {
  for (const c of V.canonical) {
    assert.equal(canonicalJson(c.value), c.json);
    assert.equal(argsDigest(c.value), c.sha256);
  }
  for (const n of V.canonical_rejects) assert.throws(() => canonicalJson([n]), /2\*\*53/);
  assert.throws(() => canonicalJson(NaN));
  assert.throws(() => canonicalJson(undefined));
});

test("raw numbers must be exactly the double they read as", () => {
  // 9007199254740993 reads as 2**53 and 1.0000000000000001 as 1: a tool reading it as a big
  // integer or decimal would run with a number the credential never named.
  for (const c of V.raw) assert.equal(canonicalJson(parseArgs(Buffer.from(c.raw))), c.json);
  // An ArrayBuffer (fetch's arrayBuffer()) has no own keys: it must not hash as "{}".
  const c = V.credential;
  const buf = new TextEncoder().encode('{"path":"/etc/shadow"}').buffer;
  for (const odd of [buf, new Map([["a", 1]]), new Date(0), new DataView(buf)]) {
    assert.throws(() => canonicalJson(odd), /not a JSON type/);
    assert.throws(() => verifyCredential(c.token, c.public_key_pem, c.tool, odd, { nowS: c.now, replay: false }), /canonicalised/);
  }
  assert.equal(canonicalJson(Object.assign(Object.create(null), { a: 1 })), '{"a":1}');
  for (const raw of V.raw_rejects) {
    assert.throws(() => canonicalJson(parseArgs(Buffer.from(raw))), /not exactly a double|too long|duplicate|2\*\*53/, raw);
  }
});

test("a keyset picks the key by kid; unknown or forged kids are refused", () => {
  const r = V.credential.rotation;
  const keys = r.keys_pem.map((p: string) => createPublicKey(p));
  assert.deepEqual(keys.map(kidFor), r.kids);
  for (const c of r.cases) {
    const run = () => verifyCredential(c.token_parts.join("."), keys, r.tool, r.arguments, { nowS: r.now, replay: false });
    if (c.accept) assert.equal(run().tool, "send_email", c.why);
    else assert.throws(run, CredentialError, c.why);
  }
  // A single key given on its own still works, and a token for a rotated-out key is refused.
  const [oldTok, newTok] = r.cases;
  assert.equal(verifyCredential(oldTok.token_parts.join("."), r.keys_pem[0], r.tool, r.arguments, { nowS: r.now, replay: false }).tool, "send_email");
  assert.throws(() => verifyCredential(newTok.token_parts.join("."), r.keys_pem[0], r.tool, r.arguments, { nowS: r.now, replay: false }), CredentialError);
});

test("credential vector verifies and its rejects fail", () => {
  const c = V.credential;
  const claims = verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now, replay: new ReplayCache() });
  assert.equal(claims.tool, "send_email");
  for (const r of c.rejects) {
    assert.throws(() => verifyCredential(c.token, c.public_key_pem, r.tool, r.arguments, { nowS: r.now }), CredentialError);
  }
  assert.throws(() => verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now, audience: "x" }), CredentialError);
  const [h, b, s] = c.token.split(".");
  const none = Buffer.from('{"alg":"none"}').toString("base64url");
  assert.throws(() => verifyCredential(`${none}.${b}.${s}`, c.public_key_pem, c.tool, c.arguments, { nowS: c.now }), CredentialError);
  const claimsObj = JSON.parse(Buffer.from(b, "base64url").toString());
  const forged = Buffer.from(JSON.stringify({ ...claimsObj, tool: "x" })).toString("base64url");
  assert.throws(() => verifyCredential(`${h}.${forged}.${s}`, c.public_key_pem, "x", c.arguments, { nowS: c.now }), /signature/);
  assert.throws(() => verifyCredential("a.b", c.public_key_pem, c.tool, c.arguments), CredentialError);
  const cache = new ReplayCache();
  verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now, replay: cache });
  assert.throws(() => verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now, replay: cache }), /already used/);
  // A full cache must not forget a credential still inside the expiry leeway.
  const one = new ReplayCache(1);
  verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now, replay: one });
  assert.throws(() => verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now + 112, replay: one }), /already used/);
});

test("credentials are single-use by default, with an opt-out", () => {
  const c = V.credential;
  for (let i = 0; i < 2; i++) verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now, replay: false });
  verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now });
  assert.throws(() => verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, { nowS: c.now }), /already used/);
});

test("raw argument bytes must be valid UTF-8", () => {
  // Decoded loosely, 0xff would read as U+FFFD: one digest for two different byte strings.
  const ff = Buffer.from([0x7b, 0x22, 0x70, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]); // {"p":"\xff"}
  assert.throws(() => parseArgs(ff), TypeError);
  const cesu = Buffer.from([0x7b, 0x22, 0x70, 0x22, 0x3a, 0x22, 0xed, 0xa0, 0x80, 0x22, 0x7d]); // encoded surrogate
  assert.throws(() => parseArgs(cesu), TypeError);
  assert.throws(() => canonicalJson(parseArgs(Buffer.from('{"p":"\\ud800"}'))), /surrogate/);
  assert.deepEqual(parseArgs(Buffer.from('{"p":"\u00e9"}', "utf8")), { p: "\u00e9" });
  const c = V.credential;
  const raw = Buffer.from(JSON.stringify(c.arguments));
  verifyCredential(c.token, c.public_key_pem, c.tool, raw, { nowS: c.now, replay: false });
  assert.throws(() => verifyCredential(c.token, c.public_key_pem, c.tool, ff, { nowS: c.now, replay: false }), /canonicalised/);
});

test("verifier refuses an unusable clock or leeway", () => {
  const c = V.credential;
  for (const o of [{ nowS: NaN }, { nowS: c.now + 1e6, leewayS: NaN }, { nowS: c.now, leewayS: -1 }]) {
    assert.throws(() => verifyCredential(c.token, c.public_key_pem, c.tool, c.arguments, o), /usable/);
  }
});

test("lone surrogates cannot be bound", () => {
  // Hashed as UTF-8 they would equal U+FFFD: a credential for "\ufffd" would verify "\ud800".
  assert.throws(() => canonicalJson({ p: "\ud800" }), /surrogate/);
  assert.throws(() => canonicalJson({ "\udc00": 1 }), /surrogate/);
  assert.equal(canonicalJson({ p: "\ud83d\ude00" }), '{"p":"\ud83d\ude00"}');
});

function fake(handler: (body: string, auth: string | undefined) => [number, string | Buffer]): Promise<[Server, string]> {
  return new Promise((resolve) => {
    const srv = createServer((req, res) => {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => {
        const [status, out] = handler(body, req.headers.authorization);
        res.writeHead(status, { "content-type": "application/json" });
        res.end(out);
      });
    });
    srv.listen(0, "127.0.0.1", () => resolve([srv, `http://127.0.0.1:${(srv.address() as AddressInfo).port}`]));
  });
}

test("a loopback request never goes through a proxy", async () => {
  // In child processes: Node reads the proxy settings at startup.
  const [pdp, url] = await fake(() => [200, '{"action":"block"}']);
  const seen: string[] = [];
  const proxy = createServer((req, res) => {
    seen.push(req.url!);
    res.end('{"action":"allow"}');
  });
  proxy.on("connect", (req, socket) => {
    seen.push(req.url!);
    socket.destroy();
  });
  await new Promise<void>((done) => proxy.listen(0, "127.0.0.1", done));
  const via = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
  const src = new URL("../src/index.ts", import.meta.url).href;
  const ask = `import(${JSON.stringify(src)}).then(async (m) => {
    const http = (await import("node:http")).default;
    if (process.env.SET_GLOBAL) http.setGlobalProxyFromEnv?.();
    const d = await new m.PdpClient(process.env.PDP + "/", "tok", 5000).check("tool-call", { tool: "t" });
    console.log(JSON.stringify([d.action, d.reason_code ?? null]));
  })`;
  try {
    for (const extra of [{}, { NODE_USE_ENV_PROXY: "1" }, { SET_GLOBAL: "1" }]) {
      for (const base of [url, url.replace("127.0.0.1", "localhost")]) {
        const env = { ...process.env, HTTP_PROXY: via, http_proxy: via, NO_PROXY: "", no_proxy: "", PDP: base, ...extra };
        const { stdout } = await promisify(execFile)(process.execPath, ["-e", ask], { env, timeout: 20_000 });
        assert.equal(stdout.trim(), '["block",null]', JSON.stringify(extra)); // the real PDP's answer
      }
    }
    assert.deepEqual(seen, []);
  } finally {
    for (const s of [pdp, proxy]) {
      s.closeAllConnections();
      s.close();
    }
  }
});

test("a loopback PDP that redirects, trickles, cuts or upgrades its answer blocks", async () => {
  let hits = 0;
  const srv = createServer((req, res) => {
    hits++;
    const how = req.url!.split("/")[1];
    if (how === "redirect") return res.writeHead(302, { location: "/ok/v1/check/input" }).end();
    if (how === "ok") return res.end('{"action":"allow"}');
    if (how === "upgrade") return req.socket.write("HTTP/1.1 101 X\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n");
    res.writeHead(200, { "content-length": "100" });
    res.write(" ");
    if (how === "cut") return setTimeout(() => res.destroy(), 20);
    const drip = setInterval(() => res.write(" "), 20);
    res.on("close", () => clearInterval(drip));
  });
  await new Promise<void>((done) => srv.listen(0, "127.0.0.1", done));
  const url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  try {
    const ask = (how: string, slashes = "") => new PdpClient(`${url}/${how}${slashes}`, "tok", 400).check("input", { text: "x" });
    assert.equal((await ask("ok", "///")).action, "allow"); // a base path, trailing slashes dropped
    hits = 0;
    for (const how of ["redirect", "cut", "drip", "upgrade"]) {
      const started = Date.now();
      const d = await ask(how);
      assert.equal(d.reason_code, "pdp.unavailable", how);
      assert.ok(Date.now() - started < 3000, how);
    }
    assert.equal(hits, 4); // the redirect was not followed
  } finally {
    srv.closeAllConnections();
    srv.close();
  }
});

test("a token that is not a header value is refused, and never quoted", () => {
  for (const bad of ["", "SECRETVALUE\0", "SECRETVALUE\x01", "SECRETVALUE\x7f", "\ufeffSECRETVALUE", "SECRETVALUE\n"]) {
    assert.throws(() => new PdpClient("http://127.0.0.1:9", bad), (e: Error) => /token/.test(e.message) && !e.message.includes("SECRETVALUE"));
  }
  new PdpClient("http://127.0.0.1:9", "caf\xe9-tok~");
});

test("a long run of slashes in the URL costs linear time", () => {
  const started = Date.now();
  new PdpClient("https://h/" + "/".repeat(200_000) + "x", "tok");
  assert.ok(Date.now() - started < 1000);
});

test("client returns decisions and fails closed", async () => {
  let answer: [number, string | Buffer] = [200, JSON.stringify({ action: "allow", reason_code: null, remediation: "", risk: 0, reasons: [] })];
  const [srv, url] = await fake((body, auth) => {
    assert.equal(auth, "Bearer tok");
    assert.equal(JSON.parse(body).tool, "t");
    return answer;
  });
  try {
    const c = new PdpClient(url, "tok", 2000);
    assert.ok(allowed(await c.check("tool-call", { tool: "t", session_id: "s" })));
    answer = [200, JSON.stringify({ action: "ask" })];
    assert.ok(!allowed(await c.check("tool-call", { tool: "t", session_id: "s" })));
    for (const a of [[500, "{}"], [200, "not json"], [200, '{"action":"ALLOW"}'], [200, "[]"], [200, "x".repeat(2 << 20)],
      // Two readings of one answer: another parser may take the other copy.
      [200, '{"action":"block","action":"allow"}'], [200, '{"action":"block","\\u0061ction":"allow"}'],
      [200, '{"action":"log","redacted":"safe","redacted":"raw"}'], [200, '{"ACTION":"allow"}'],
      [200, Buffer.from('{"action":"allow","remediation":"\xff"}', "latin1")]] as [number, string | Buffer][]) {
      answer = a;
      const d = await c.check("tool-call", { tool: "t", session_id: "s" });
      assert.equal(d.action, "block", String(a[1]).slice(0, 60));
      assert.equal(d.reason_code, "pdp.unavailable");
    }
    for (const ok of ['{"action":"log","reason_code":null,"risk":0.12345678901234567890,"redacted":"日本"}',
      '{"action":"allow","risk":1,"new_field":{"x":[{"action":1},{"action":2}]}}']) {
      answer = [200, ok];
      assert.ok(allowed(await c.check("tool-call", { tool: "t", session_id: "s" })), ok);
    }
  } finally {
    srv.close();
  }
  const dead = new PdpClient("http://127.0.0.1:9", "tok", 1000);
  assert.equal((await dead.check("input", { text: "x" })).reason_code, "pdp.unavailable");
  assert.throws(() => new PdpClient("http://pdp.example.com", "tok"));
  assert.throws(() => new PdpClient("https://u:p@pdp.example.com", "tok"));
});
