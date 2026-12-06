import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalize } from "../src/canonical.js";

test("RFC 8785 section 3.2.4 sample", () => {
  const input = JSON.parse(
    '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}',
  );
  assert.equal(
    canonicalize(input),
    '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
  );
});

test("keys are sorted by UTF-16 code units, not by locale", () => {
  assert.equal(canonicalize({ b: 1, a: 2, "é": 3, Z: 4 }), '{"Z":4,"a":2,"b":1,"é":3}');
});

test("undefined properties are dropped, nested order is stable", () => {
  assert.equal(canonicalize({ y: { d: 1, c: [3, { b: 1, a: 0 }] }, x: undefined }), '{"y":{"c":[3,{"a":0,"b":1}],"d":1}}');
});

test("rejects non-finite numbers", () => {
  assert.throws(() => canonicalize({ n: NaN }));
  assert.throws(() => canonicalize(Infinity));
});
