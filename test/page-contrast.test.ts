import { describe, expect, it } from "vitest";
import { STYLE } from "../src/pages/shell.js";

// The ledger uses these opaque, in-gamut OKLCH tokens for normal-size text.
// This guards those pairs, not complete page accessibility or browser rendering.
// Conversion: https://www.w3.org/TR/css-color-4/#color-conversion-code
// Contrast: https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html
function luminance(token: string): number {
  const match = STYLE.match(new RegExp(`--${token}:\\s*oklch\\(([\\d.]+)%\\s+([\\d.]+)\\s+([\\d.]+)\\)`));
  if (!match) throw new Error(`Missing opaque OKLCH token: ${token}`);
  const lightness = Number(match[1]) / 100;
  const chroma = Number(match[2]);
  const hue = Number(match[3]) * Math.PI / 180;
  const a = chroma * Math.cos(hue);
  const b = chroma * Math.sin(hue);
  const l = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s = (lightness - 0.0894841775 * a - 1.2914855480 * b) ** 3;
  const red = 4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s;
  const green = -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s;
  const blue = -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s;
  if ([red, green, blue].some((channel) => channel < 0 || channel > 1)) {
    throw new Error(`${token} needs a gamut-mapped contrast check`);
  }
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

describe("normal-size ledger text contrast", () => {
  it.each([
    ["skipped check labels", "ink-faint", "bg-paper"],
    ["unverifiable verdict", "warn", "bg-paper-2"],
  ])("keeps %s at or above 4.5:1", (_label, foreground, background) => {
    const values = [luminance(foreground), luminance(background)].sort((a, b) => a - b);
    const ratio = (values[1]! + 0.05) / (values[0]! + 0.05);
    expect(ratio).toBeGreaterThanOrEqual(4.5);
  });
});
