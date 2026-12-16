/// <reference types="node" />
// Receipt-index detection across verifyReceipt, /verify (HTML + JSON), and MCP tools.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import worker, { type Env } from "../src/index.js";
import { base64UrlEncode, renderVerdict } from "../src/pages/verify.js";
import { explainReceipt } from "../src/verify/explain.js";
import { MAX_POINTER_URL_LENGTH, rebuildOwnVerifyUrl, verifyReceipt } from "../src/verify/receipt.js";
import { receiptString } from "./helpers.js";

const env = {} as Env;
const ctx = { waitUntil: () => undefined, passThroughOnException: () => undefined } as unknown as ExecutionContext;
const req = (path: string, init?: RequestInit) => worker.fetch(new Request(`https://mcp.bernstein.run${path}`, init), env, ctx);

const patefonaIndexBytes = readFileSync(
  join(process.cwd(), "test", "fixtures", "patefona-latest-index-2026-12-02.json"),
  "utf-8",
);
const patefonaExpectedUrl =
  "https://mcp.bernstein.run/verify/7de6dfec6b0af19fc9750564ae0d3e417d62e225bf9ba0cfc9679bc18a1fca33?from=https%3A%2F%2Fpatefona.com%2Fdata%2Fschedule%2Freceipts%2Feu%2F2026-12-01.receipt.json";
const patefonaExpectedMessage = `This is a receipt index, not a receipt → verify the latest receipt: ${patefonaExpectedUrl}`;

describe("receipt index handling (zero outbound fetch)", () => {
  it("recognizes today's patefona latest.json bytes across verifyReceipt, explainReceipt, /verify HTML+JSON, and MCP tools without fetching anything", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    try {
      const v = await verifyReceipt(patefonaIndexBytes);
      expect(v.verdict).toBe("unverifiable");
      expect(v.failing_check).toBe("schema");
      expect(v.checks[0]).toEqual({
        name: "schema",
        outcome: "fail",
        detail: patefonaExpectedMessage,
      });

      const explanation = explainReceipt(v);
      expect(explanation.split("\n")[0]).toBe(patefonaExpectedMessage);
      expect(explanation).toContain("Nothing was fetched or recomputed.");
      expect(explanation).toContain("Pointer read from an unsigned index; open it to verify the receipt bytes.");

      const htmlRes = await req("/verify", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ receipt: patefonaIndexBytes }).toString(),
      });
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers.get("content-security-policy")).not.toContain("connect-src");
      const htmlBody = await htmlRes.text();
      expect(htmlBody).toContain(
        `This is a receipt index, not a receipt → verify the latest receipt: <a href="${patefonaExpectedUrl}">${patefonaExpectedUrl}</a>`,
      );
      expect(htmlBody).toContain("verified in memory · no server fetches");
      expect(htmlBody).toContain("platform logs may include request urls");
      expect(htmlBody).not.toContain("<script>");

      const jsonRes = await req("/verify", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: patefonaIndexBytes,
      });
      expect(jsonRes.status).toBe(200);
      const jsonBody = (await jsonRes.json()) as any;
      expect(jsonBody.verdict).toBe("unverifiable");
      expect(jsonBody.checks[0].detail).toBe(patefonaExpectedMessage);
      expect(jsonBody.verify_url).toBe(`https://mcp.bernstein.run/verify/${jsonBody.receipt_sha256}`);

      const mcpVerifyRes = await req("/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "verify_receipt", arguments: { receipt: patefonaIndexBytes } },
        }),
      });
      const mcpVerify = ((await mcpVerifyRes.json()) as any).result.structuredContent;
      expect(mcpVerify.verdict).toBe("unverifiable");
      expect(mcpVerify.checks[0].detail).toBe(patefonaExpectedMessage);
      expect(mcpVerify.note).toBe(patefonaExpectedMessage);
      expect(mcpVerify.verify_url).toBeNull();

      const mcpExplainRes = await req("/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "explain_receipt", arguments: { receipt: patefonaIndexBytes } },
        }),
      });
      const mcpExplain = ((await mcpExplainRes.json()) as any).result.structuredContent;
      expect(mcpExplain.verdict).toBe("unverifiable");
      expect(mcpExplain.explanation.split("\n")[0]).toBe(patefonaExpectedMessage);

      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("handles verify_url or receipt_url at top level and in scopes.* (picking newest date)", async () => {
    const topVerify = await verifyReceipt(JSON.stringify({ verify_url: "https://mcp.bernstein.run/verify?from=https%3A%2F%2Fexample.com%2Fr.json" }));
    expect(topVerify.checks[0].detail).toBe(
      "This is a receipt index, not a receipt → verify the latest receipt: https://mcp.bernstein.run/verify?from=https%3A%2F%2Fexample.com%2Fr.json",
    );

    const sha = "a".repeat(64);
    const topReceiptWithDigest = await verifyReceipt(
      JSON.stringify({ receipt_url: "https://patefona.com/data/r.json", receipt_sha256: sha }),
    );
    expect(topReceiptWithDigest.checks[0].detail).toBe(
      `This is a receipt index, not a receipt → verify the latest receipt: https://mcp.bernstein.run/verify/${sha}?from=https%3A%2F%2Fpatefona.com%2Fdata%2Fr.json`,
    );

    const scopesOnly = await verifyReceipt(
      JSON.stringify({
        scopes: {
          older: { date: "2026-11-30", verify_url: "https://mcp.bernstein.run/verify?from=https%3A%2F%2Fpatefona.com%2Fold.json" },
          newer: { date: "2026-12-02", receipt_url: "https://patefona.com/new.json" },
        },
      }),
    );
    expect(scopesOnly.checks[0].detail).toBe(
      "This is a receipt index, not a receipt → verify the latest receipt: https://mcp.bernstein.run/verify?from=https%3A%2F%2Fpatefona.com%2Fnew.json",
    );
  });

  it("recognizes schema: patefona.broadcast-receipts/* without https URLs and never echoes non-https URLs", async () => {
    const bareSchema = await verifyReceipt(JSON.stringify({ schema: "patefona.broadcast-receipts/2" }));
    expect(bareSchema.checks[0].detail).toBe("This is a receipt index, not a receipt");

    const unsafeRes = await req("/verify", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        receipt: JSON.stringify({
          schema: "patefona.broadcast-receipts/1",
          verify_url: "javascript:alert(1)",
          receipt_url: "http://insecure.example/r.json",
        }),
      }).toString(),
    });
    const html = await unsafeRes.text();
    expect(html).toContain("This is a receipt index, not a receipt");
    expect(html).not.toContain("javascript:");
    expect(html).not.toContain("insecure.example");
  });

  it("drops off-host or non-verify pointer URLs and falls back to receipt_url when present", async () => {
    const offHostAlone = await verifyReceipt(
      JSON.stringify({
        schema: "patefona.broadcast-receipts/1",
        latest: { verify_url: "https://other.example/verify/abc" },
      }),
    );
    expect(offHostAlone.verdict).toBe("unverifiable");
    expect(offHostAlone.checks[0].detail).toBe("This is a receipt index, not a receipt");
    expect(explainReceipt(offHostAlone)).toBe(
      "This is a receipt index, not a receipt\nNothing was fetched or recomputed.",
    );

    const sha = "b".repeat(64);
    const offHostWithFallback = await verifyReceipt(
      JSON.stringify({
        schema: "patefona.broadcast-receipts/1",
        latest: {
          verify_url: "https://other.example/verify/abc",
          receipt_url: "https://patefona.com/data/r.json",
          receipt_sha256: sha,
        },
      }),
    );
    expect(offHostWithFallback.checks[0].detail).toBe(
      `This is a receipt index, not a receipt → verify the latest receipt: https://mcp.bernstein.run/verify/${sha}?from=https%3A%2F%2Fpatefona.com%2Fdata%2Fr.json`,
    );

    for (const badOwnUrl of [
      "https://mcp.bernstein.run/mcp",
      "https://mcp.bernstein.run/verify/not-64-hex",
      `https://mcp.bernstein.run/verify/${"B".repeat(64)}`,
      "https://mcp.bernstein.run/verify#section",
      "https://mcp.bernstein.run/verify?=",
      "https://mcp.bernstein.run/verify?from=",
      "https://mcp.bernstein.run/verify?r=",
      "https://mcp.bernstein.run/verify?extra=1",
      "https://mcp.bernstein.run/verify?from=http%3A%2F%2Finsecure.example%2Fr.json",
      "https://user:pass@mcp.bernstein.run/verify",
      "https://mcp.bernstein.run:8443/verify",
    ]) {
      expect(rebuildOwnVerifyUrl(badOwnUrl)).toBeNull();
    }

    // Rebuilds from parsed parts rather than echoing raw port or bare-? spelling.
    expect(rebuildOwnVerifyUrl("https://mcp.bernstein.run:443/verify")).toBe("https://mcp.bernstein.run/verify");
    expect(rebuildOwnVerifyUrl("https://mcp.bernstein.run/verify?")).toBe("https://mcp.bernstein.run/verify");
  });

  it("rejects URLs carrying whitespace, newlines, or trailing text across verifyReceipt, explainReceipt, and MCP", async () => {
    for (const payload of [
      { schema: "patefona.broadcast-receipts/1", verify_url: "https://mcp.bernstein.run/verify trailing-text" },
      { schema: "patefona.broadcast-receipts/1", verify_url: "https://mcp.bernstein.run/verify\nsecond-line" },
      { schema: "patefona.broadcast-receipts/1", verify_url: "https://mcp.bernstein.run/verify\ttrailing-tab" },
      {
        schema: "patefona.broadcast-receipts/1",
        verify_url: "https://mcp.bernstein.run/verify?from=https%3A%2F%2Fpatefona.com%2Fr.json%20trailing-text",
      },
      { schema: "patefona.broadcast-receipts/1", receipt_url: "https://patefona.com/r.json \nsecond-line" },
    ]) {
      const raw = JSON.stringify(payload);
      const v = await verifyReceipt(raw);
      expect(v.verdict).toBe("unverifiable");
      expect(v.checks[0].detail).toBe("This is a receipt index, not a receipt");
      expect(explainReceipt(v)).not.toContain("trailing");
      expect(explainReceipt(v)).not.toContain("second-line");

      const mcpRes = await req("/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "verify_receipt", arguments: { receipt: raw } },
        }),
      });
      const mcpOut = ((await mcpRes.json()) as any).result.structuredContent;
      expect(mcpOut.note).toBe("This is a receipt index, not a receipt");
      expect(mcpOut.checks[0].detail).toBe("This is a receipt index, not a receipt");
    }
  });

  it("renders GET /verify?r= safely for both valid own-host pointers and rejected off-host pointers", async () => {
    const sha = "c".repeat(64);
    const validIndex = JSON.stringify({
      schema: "patefona.broadcast-receipts/1",
      latest: {
        verify_url: `https://mcp.bernstein.run/verify/${sha}?from=https%3A%2F%2Fpatefona.com%2Flatest.receipt.json`,
      },
    });
    const okRes = await req(`/verify?r=${base64UrlEncode(validIndex)}`);
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get("content-security-policy")).not.toContain("connect-src");
    const okHtml = await okRes.text();
    const expectedHref = `https://mcp.bernstein.run/verify/${sha}?from=https%3A%2F%2Fpatefona.com%2Flatest.receipt.json`;
    expect(okHtml).toContain(`<a href="${expectedHref}">${expectedHref}</a>`);
    expect(okHtml).not.toContain("<script>");

    const offHostIndex = JSON.stringify({
      schema: "patefona.broadcast-receipts/1",
      latest: { verify_url: "https://other.example/verify/x" },
    });
    const droppedRes = await req(`/verify?r=${base64UrlEncode(offHostIndex)}`);
    expect(droppedRes.status).toBe(200);
    const droppedHtml = await droppedRes.text();
    expect(droppedHtml).toContain("This is a receipt index, not a receipt");
    expect(droppedHtml).not.toContain("other.example");

    // Defense-in-depth in renderVerdict if checks[0].detail were constructed directly.
    const synthetic = await verifyReceipt(offHostIndex);
    synthetic.checks[0].detail = "This is a receipt index, not a receipt → verify the latest receipt: https://other.example/verify/x";
    const syntheticHtml = renderVerdict(offHostIndex, synthetic);
    expect(syntheticHtml).not.toContain('<a href="https://other.example');
  });

  it("drops over-long pointer URLs and omits malformed receipt_sha256 digests", async () => {
    const longVerify = `https://mcp.bernstein.run/verify?from=${encodeURIComponent("https://patefona.com/" + "a".repeat(MAX_POINTER_URL_LENGTH))}`;
    expect(longVerify.length).toBeGreaterThan(MAX_POINTER_URL_LENGTH);
    const vLongVerify = await verifyReceipt(
      JSON.stringify({ schema: "patefona.broadcast-receipts/1", verify_url: longVerify }),
    );
    expect(vLongVerify.checks[0].detail).toBe("This is a receipt index, not a receipt");

    // Raw receipt_url under MAX_POINTER_URL_LENGTH whose encoded ?from= pointer exceeds MAX_POINTER_URL_LENGTH.
    const nearCapReceiptUrl = "https://patefona.com/" + "/seg".repeat(480);
    expect(nearCapReceiptUrl.length).toBeLessThan(MAX_POINTER_URL_LENGTH);
    const vExpandedOverCap = await verifyReceipt(
      JSON.stringify({ schema: "patefona.broadcast-receipts/1", receipt_url: nearCapReceiptUrl }),
    );
    expect(vExpandedOverCap.checks[0].detail).toBe("This is a receipt index, not a receipt");

    for (const badDigest of ["not-a-digest", "A".repeat(64)]) {
      const vBadDigest = await verifyReceipt(
        JSON.stringify({
          receipt_url: "https://patefona.com/data/r.json",
          receipt_sha256: badDigest,
        }),
      );
      expect(vBadDigest.checks[0].detail).toBe(
        "This is a receipt index, not a receipt → verify the latest receipt: https://mcp.bernstein.run/verify?from=https%3A%2F%2Fpatefona.com%2Fdata%2Fr.json",
      );
    }
  });

  it("does not misclassify a real run receipt that carries run_id", async () => {
    const valid = JSON.parse(receiptString("valid-short-with-audit-range"));
    const v = await verifyReceipt(JSON.stringify(valid));
    expect(v.verdict).toBe("valid");
  });
});
