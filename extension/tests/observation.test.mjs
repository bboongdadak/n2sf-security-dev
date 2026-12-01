import assert from "node:assert/strict";
import { test } from "node:test";
import { parseObservation } from "../src/observation.mjs";

const origin = "http://n2sf-demo.test:18000";
function receipt(action = "ALLOW", grade = "O", statusCode = 200, outcome = "RECEIVED") {
  return {
    method: "POST", url: origin + "/chat", initiator: origin, frameId: 0, tabId: 7,
    statusCode,
    responseHeaders: [
      { name: "X-N2SF-Action", value: action },
      { name: "x-n2sf-grade", value: grade },
      { name: "x-N2SF-outcome", value: outcome },
    ],
  };
}

test("all four supported observations show the source grade and verified outcome", () => {
  for (const [action, grade, code, outcome, summary] of [
    ["ALLOW", "O", 200, "RECEIVED", "전송 허용 · 원본 권고 등급 O"],
    ["MASK", "C", 200, "RECEIVED", "마스킹 후 전송 · 원본 권고 등급 C"],
    ["BLOCK", "S", 403, "NOT_FORWARDED", "전송 차단 · 원본 권고 등급 S"],
    ["HOLD", "UNRESOLVED", 422, "NOT_FORWARDED", "전송 보류 · 원본 권고 등급 미결정"],
  ]) {
    assert.deepEqual(parseObservation(receipt(action, grade, code, outcome)), {
      action, grade, summary,
    });
  }
});

test("duplicate observation headers are rejected regardless of capitalization or order", () => {
  for (const index of [0, 1, 2]) {
    const event = receipt();
    const same = event.responseHeaders[index];
    event.responseHeaders.unshift({ name: same.name.toUpperCase(), value: same.value });
    assert.equal(parseObservation(event), null);
    event.responseHeaders[0].value = "unexpected";
    assert.equal(parseObservation(event), null);
  }
});

test("unknown, missing or inconsistent receipt fields cannot produce a success notice", () => {
  for (const args of [
    ["UNKNOWN", "O", 200, "RECEIVED"], ["constructor", "O", 200, "RECEIVED"],
    ["ALLOW", "public", 200, "RECEIVED"], ["ALLOW", "O", 403, "RECEIVED"],
    ["ALLOW", "O", 200, "NOT_FORWARDED"], ["MASK", "S", 200, "UNCONFIRMED"],
    ["BLOCK", "C", 200, "NOT_FORWARDED"], ["HOLD", "UNRESOLVED", 422, "RECEIVED"],
  ]) {
    assert.equal(parseObservation(receipt(...args)), null);
  }
  for (const index of [0, 1, 2]) {
    const event = receipt();
    event.responseHeaders.splice(index, 1);
    assert.equal(parseObservation(event), null);
  }
  assert.equal(parseObservation({ ...receipt(), responseHeaders: undefined }), null);
});

test("observations are limited to a top-frame POST to the exact local demo origin and route", () => {
  for (const patch of [
    { initiator: "https://other.example" }, { initiator: "http://n2sf-demo.test" },
    { initiator: undefined }, { frameId: 1 }, { tabId: -1 }, { method: "GET" },
    { url: "http://n2sf-demo.test:18001/chat" }, { url: "https://n2sf-demo.test:18000/chat" },
    { url: "http://n2sf-demo.test.example:18000/chat" }, { url: origin + "/chat?other=1" },
  ]) {
    assert.equal(parseObservation({ ...receipt(), ...patch }), null);
  }
});

test("the stored notice contains only categorical values and a fixed caption", () => {
  const marker = "synthetic-private-fixture";
  const event = {
    ...receipt(), requestBody: { prompt: marker }, responseBody: marker, requestId: marker,
  };
  event.responseHeaders.push({ name: "X-Extra", value: marker });
  assert.deepEqual(parseObservation(event), {
    action: "ALLOW", grade: "O", summary: "전송 허용 · 원본 권고 등급 O",
  });
});
