import { describe, expect, it } from "vitest";
import worker, { type Env } from "../src/index.js";
import { receiptString } from "./helpers.js";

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
