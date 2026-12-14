export const MANIFEST_CHECK_ORDER = [
  "parse",
  "cose_structure",
  "protected_header",
  "schema",
  "profile",
  "version",
  "canonicalization",
  "signature",
  "record_cites_manifest",
] as const;

export type ManifestCheckName = (typeof MANIFEST_CHECK_ORDER)[number];
export type Outcome = "ok" | "fail" | "unverifiable" | "skipped";
export type Verdict = "valid" | "invalid" | "unverifiable";

export interface ManifestCheck {
  name: ManifestCheckName;
  outcome: Outcome;
  detail: string;
}

/** The first failure wins. A digest citation can never replace a signature. */
export function manifestVerdict(
  checks: readonly ManifestCheck[]
): { verdict: Verdict; failing_check: ManifestCheckName | null } {
  const failure = checks.find((check) => check.outcome === "fail");
  if (failure) return { verdict: "invalid", failing_check: failure.name };

  // Only the optional Trust Record may be absent or skipped. Require positive
  // evidence for every other check, including each signature in a COSE_Sign.
  const complete = MANIFEST_CHECK_ORDER.every(
    (name) => name === "record_cites_manifest" || checks.some((check) => check.name === name)
  );
  const passed = checks.every(
    (check) => check.outcome === "ok" || (check.name === "record_cites_manifest" && check.outcome === "skipped")
  );
  return { verdict: complete && passed ? "valid" : "unverifiable", failing_check: null };
}
