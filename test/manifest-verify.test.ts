/// <reference types="node" />
// Manifest checks against the bundled unsigned examples.

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { verifyAgentManifest } from "../src/verify/manifest/verify.js";
import { validateManifest } from "../src/verify/manifest/schema.js";
import { decodeCosePayload, payloadDigest } from "../src/verify/manifest/canon.js";

function readVector(name: string) {
  return JSON.parse(readFileSync(join(process.cwd(), "vectors", "manifest", `${name}.json`), "utf-8"));
}

describe("schema (vendored agent-manifest.schema.json)", () => {
  it("accepts the upstream example manifests", () => {
    for (const name of ["level0-software-only", "level1-tpm-attested"]) {
      const res = validateManifest(readVector(name));
      expect(res.ok, `${name}: ${JSON.stringify(res.errors[0])}`).toBe(true);
    }
  });

  it("rejects an extra top-level key (additionalProperties: false)", () => {
    const m = { ...readVector("level0-software-only"), extra: 1 };
    const res = validateManifest(m);
    expect(res.ok).toBe(false);
    expect(res.errors[0].path).toBe("#/extra");
  });
});

describe("COSE helpers", () => {
  it("decodeCosePayload throws on non-COSE input", () => {
    expect(() => decodeCosePayload(new TextEncoder().encode("{}"))).toThrow();
  });
});

describe("verifyAgentManifest", () => {
  it("runs the checks in the documented order for JSON object input", async () => {
    const v = await verifyAgentManifest(readVector("level0-software-only"));
    expect(v.checks.map((c) => c.name)).toEqual([
      "parse",
      "cose_structure",
      "protected_header",
      "schema",
      "profile",
      "version",
      "canonicalization",
      "signature",
      "record_cites_manifest",
    ]);
  });

  it.each(["level0-software-only", "level1-tpm-attested"])(
    "%s fails the v0.2 version check while its signature remains unverifiable",
    async (name) => {
      const v = await verifyAgentManifest(readVector(name));
      expect(v.verdict).toBe("invalid");
      expect(v.failing_check).toBe("version");
      expect(v.checks.find((c) => c.name === "signature")?.outcome).toBe("unverifiable");
      expect(v.checks.find((c) => c.name === "schema")?.outcome).toBe("ok");
      expect(v.checks.find((c) => c.name === "profile")?.outcome).toBe("ok");
      expect(v.checks.find((c) => c.name === "version")?.outcome).toBe("fail");
      expect(v.note).toContain("Manifest signature verification is unavailable");
    }
  );

  it("reports why a JSON object cannot supply a COSE signature", async () => {
    const v = await verifyAgentManifest(readVector("level0-software-only"));
    expect(v.checks.find((c) => c.name === "signature")).toMatchObject({
      outcome: "unverifiable",
      detail: expect.stringContaining("no COSE envelope"),
    });
    expect(v.note).toContain("A matching digest cannot authenticate the issuer");
  });

  it("reports the same digest and signature limitation for JSON text and object input", async () => {
    const manifest = readVector("level0-software-only");
    const object = await verifyAgentManifest(manifest);
    const text = await verifyAgentManifest(JSON.stringify(manifest));
    expect(text.manifest_sha256).toBe(object.manifest_sha256);
    expect(text.failing_check).toBe("version");
    expect(text.verdict).toBe("invalid");
    expect(text.note).toBe(object.note);
    expect(text.note).toContain("Manifest signature verification is unavailable");
  });

  it("reports the digest citation separately from the earlier version failure", async () => {
    const manifest = readVector("level0-software-only");
    const manifestSha256 = payloadDigest(manifest, "sha256");

    // Create a trust record that cites this manifest
    const trustRecordCites = {
      references: [
        { rel: "agent-manifest", id: "test", resolver: "test", digest: manifestSha256 }
      ]
    };

    const v1 = await verifyAgentManifest(manifest, trustRecordCites);
    expect(v1.checks.find((c) => c.name === "record_cites_manifest")?.outcome).toBe("ok");
    expect(v1.verdict).toBe("invalid");
    expect(v1.failing_check).toBe("version");
    expect(v1.note).toContain("A matching digest cannot authenticate the issuer");

    // Create a trust record that cites a different manifest
    const trustRecordOther = {
      references: [
        { rel: "agent-manifest", id: "test", resolver: "test", digest: "sha256:" + "a".repeat(64) }
      ]
    };

    const v2 = await verifyAgentManifest(manifest, trustRecordOther);
    expect(v2.checks.find((c) => c.name === "record_cites_manifest")?.outcome).toBe("fail");
    expect(v2.verdict).toBe("invalid");
    expect(v2.failing_check).toBe("version");
  });

  it("body over the limit → the same refusal as verify_trace_record", async () => {
    // Create a manifest that's larger than MAX_BODY_BYTES
    const largeManifest = { ...readVector("level0-software-only") };
    // Add a large field to exceed 1 MiB
    largeManifest.large_field = "x".repeat(1_100_000);
    const v = await verifyAgentManifest(largeManifest);
    expect(v.verdict).toBe("invalid");
    expect(v.failing_check).toBe("parse");
    expect(v.checks.find((c) => c.name === "parse")?.detail).toContain("exceeds");
  });
});
