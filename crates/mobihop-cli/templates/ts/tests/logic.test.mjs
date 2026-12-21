import assert from "node:assert/strict";
import test from "node:test";
import { add, describeEvent } from "../src/logic.js";

test("mock host: pure logic", () => {
  assert.equal(add(2, 3), 5);
  assert.match(describeEvent("peer-up", "{}"), /peer-up/);
});
