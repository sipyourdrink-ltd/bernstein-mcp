import { describe, expect, it } from "vitest";
import worker, { type Env } from "../src/index.js";
import { receiptString } from "./helpers.js";
import { MAX_BODY_BYTES } from "../src/limits.js";

const ctx = { waitUntil: () => undefined, passThroughOnException: () => undefined } as unknown as ExecutionContext;

async function modernCall(method: string, params: Record<string, unknown> = {}) {
  const response = await worker.fetch(new Request("https://mcp.bernstein.run/mcp", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "MCP-Protocol-Version": "2026-07-28",
      "Mcp-Method": method,
      ...(method === "tools/call" ? { "Mcp-Name": String(params.name) } : {}),
    },
    body: JSON.stringify({
      jsonrpc: "2.0", id: 7, method,
      params: {
        ...params,
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientInfo": { name: "protocol-test", version: "1" },
          "io.modelcontextprotocol/clientCapabilities": {},
        },
      },
    }),
  }), {} as Env, ctx);
  expect(response.status).toBe(200);
  expect(response.headers.get("mcp-session-id")).toBeNull();
  const body = await response.json() as any;
  expect(body.error).toBeUndefined();
  expect(body.id).toBe(7);
  expect(body.result.resultType).toBe("complete");
  if (method === "server/discover" || method === "tools/list") {
    expect(body.result.ttlMs).toBeTypeOf("number");
    expect(body.result.ttlMs).toBeGreaterThanOrEqual(0);
    expect(["private", "public"]).toContain(body.result.cacheScope);
  }
  return body.result;
}

describe("MCP 2026-07-28", () => {
  it.each([
    ["malformed JSON", "{", {}, 400],
    ["oversized body", "{}", { "content-length": String(MAX_BODY_BYTES + 1) }, 413],
  ])("omits an unreadable request id for %s", async (_label, body, extraHeaders, status) => {
    const response = await worker.fetch(new Request("https://mcp.bernstein.run/mcp", {
      method: "POST", body,
      headers: { "content-type": "application/json", "mcp-protocol-version": "2026-07-28", ...extraHeaders },
    }), {} as Env, ctx);
    expect(response.status).toBe(status);
    const result = await response.json() as any;
    expect(result.jsonrpc).toBe("2.0");
    expect(result.error.code).toBeTypeOf("number");
    expect(result).not.toHaveProperty("id");
  });

  it("preserves a readable request id when rejecting excessive depth", async () => {
    const deep = JSON.parse('{"nested":'.repeat(40) + 'null' + '}'.repeat(40));
    const response = await worker.fetch(new Request("https://mcp.bernstein.run/mcp", {
      method: "POST", headers: { "content-type": "application/json", "mcp-protocol-version": "2026-07-28" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 19, method: "tools/list", params: {
        deep, _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" },
      } }),
    }), {} as Env, ctx);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ id: 19, error: { code: -32700 } });
  });

  it("discovers the server without a legacy initialize handshake", async () => {
    const result = await modernCall("server/discover");
    expect(result._meta["io.modelcontextprotocol/serverInfo"].name).toBe("bernstein");
    expect(result.capabilities.tools).toBeDefined();
    expect(result.supportedVersions).toContain("2026-07-28");
  });

  it("serves schemas and server identity on a standalone tools/list", async () => {
    const result = await modernCall("tools/list");
    expect(result._meta["io.modelcontextprotocol/serverInfo"].name).toBe("bernstein");
    expect(result.tools).toHaveLength(12);
    const receipt = result.tools.find((tool: { name: string }) => tool.name === "verify_receipt");
    expect(receipt.inputSchema.properties.receipt.description).toContain("byte-exact");
    expect(receipt.outputSchema.type).toBe("object");
  });

  it("returns the same verified golden receipt through the modern wire", async () => {
    const result = await modernCall("tools/call", {
      name: "verify_receipt", arguments: { receipt: receiptString("valid-short-with-audit-range") },
    });
    expect(result.structuredContent.verdict).toBe("valid");
    expect(result.structuredContent.summary.run_id).toBe("golden-short");
    expect(result._meta["io.modelcontextprotocol/serverInfo"].name).toBe("bernstein");
  });
});
