// Smoke test of the built package: imports it by name, so the exports map and dist/ are what run.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import * as pdp from "@dustystudy/agentsec-pdp";

test("the built package loads and exports the API", () => {
  for (const name of ["PdpClient", "verifyCredential", "canonicalJson", "argsDigest", "ReplayCache", "allowed"]) {
    assert.equal(typeof pdp[name], "function", name);
  }
  assert.equal(pdp.canonicalJson({ b: 1, a: [true, null] }), '{"a":[true,null],"b":1}');
  assert.equal(pdp.allowed(pdp.unavailable("down")), false);
  assert.ok(existsSync(new URL("../dist/index.d.ts", import.meta.url)), "types are built");
});
