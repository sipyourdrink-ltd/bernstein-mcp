import { describe, expect, it } from "vitest";
import {
  MANIFEST_CHECK_ORDER,
  manifestVerdict,
  type ManifestCheck,
  type ManifestCheckName,
  type Outcome,
} from "../src/verify/manifest/verdict.js";

// Abstract results only. No keys, signatures or manifest payloads.
function results(overrides: Partial<Record<ManifestCheckName, Outcome>> = {}): ManifestCheck[] {
  return MANIFEST_CHECK_ORDER.map((name) => ({ name, outcome: overrides[name] ?? "ok", detail: "" }));
}

const incomplete = { verdict: "unverifiable", failing_check: null };
const valid = { verdict: "valid", failing_check: null };

describe("manifestVerdict", () => {
  it.each(MANIFEST_CHECK_ORDER)("reports a failed %s check", (name) => {
    expect(manifestVerdict(results({ [name]: "fail" }))).toEqual({ verdict: "invalid", failing_check: name });
  });

  it.each(MANIFEST_CHECK_ORDER)("requires a conclusive result for %s when evaluated", (name) => {
    expect(manifestVerdict(results({ [name]: "unverifiable" }))).toEqual(incomplete);
  });

  it("reports the first failure even with a later failure and an unavailable signature", () => {
    const checks = results({ schema: "fail", signature: "unverifiable", record_cites_manifest: "fail" });
    expect(manifestVerdict(checks)).toEqual({ verdict: "invalid", failing_check: "schema" });
  });

  it("reports a citation failure even after an unavailable signature", () => {
    const checks = results({ signature: "unverifiable", record_cites_manifest: "fail" });
    expect(manifestVerdict(checks)).toEqual({ verdict: "invalid", failing_check: "record_cites_manifest" });
  });

  it.each(["ok", "skipped"] as const)("cannot replace the signature with a citation result of %s", (citation) => {
    const checks = results({ signature: "unverifiable", record_cites_manifest: citation });
    expect(manifestVerdict(checks)).toEqual(incomplete);
  });

  it("keeps a partial parse result unverifiable", () => {
    expect(manifestVerdict([{ name: "parse", outcome: "unverifiable", detail: "" }])).toEqual(incomplete);
  });

  it("retains a signature failure even when another signature check passed", () => {
    const checks = results();
    checks.push({ name: "signature", outcome: "fail", detail: "" });
    expect(manifestVerdict(checks)).toEqual({ verdict: "invalid", failing_check: "signature" });
  });

  it("preserves a canonicalization failure when the signature passes and the citation is skipped", () => {
    const checks = results({ canonicalization: "fail", signature: "ok", record_cites_manifest: "skipped" });
    expect(manifestVerdict(checks)).toEqual({ verdict: "invalid", failing_check: "canonicalization" });
  });

  it("requires every reported signature to pass", () => {
    const checks = results();
    checks.push({ name: "signature", outcome: "unverifiable", detail: "" });
    expect(manifestVerdict(checks)).toEqual(incomplete);
  });

  it("requires positive results from all mandatory checks", () => {
    expect(manifestVerdict([])).toEqual(incomplete);
    expect(manifestVerdict(results().filter((check) => check.name !== "signature"))).toEqual(incomplete);
    expect(manifestVerdict(results({ signature: "skipped" }))).toEqual(incomplete);
    expect(manifestVerdict(results({ schema: "skipped" }))).toEqual(incomplete);
  });

  it("allows all checks to pass with or without an optional citation", () => {
    expect(manifestVerdict(results())).toEqual(valid);
    expect(manifestVerdict(results({ record_cites_manifest: "skipped" }))).toEqual(valid);
    expect(manifestVerdict(results().filter((check) => check.name !== "record_cites_manifest"))).toEqual(valid);
  });
});
