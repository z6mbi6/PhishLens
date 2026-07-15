import { describe, expect, it } from "vitest";
import { checkThreatPack, createThreatPackFromText, extractThreatHostnames, verifyThreatPack } from "../src/threat-intel";

describe("local threat intelligence", () => {
  it("extracts hostnames without retaining feed paths or query data", () => {
    expect(extractThreatHostnames("# comment\nhttps://bad.example/path?token=secret\n0.0.0.0 malware.test")).toEqual([
      "bad.example",
      "malware.test",
    ]);
  });

  it("creates an integrity-checked pack and matches locally", async () => {
    const pack = await createThreatPackFromText("https://login.bad.example/a", "test-feed", {
      generatedAt: new Date("2026-01-01T00:00:00Z"),
    });
    expect((await verifyThreatPack(pack)).valid).toBe(true);
    expect((await checkThreatPack("login.bad.example", pack)).matched).toBe(true);
    expect(JSON.stringify(pack)).not.toContain("login.bad.example");
  });

  it("rejects a modified pack", async () => {
    const pack = await createThreatPackFromText("bad.example", "test-feed");
    const modified = { ...pack, source: "tampered" };
    expect((await verifyThreatPack(modified)).valid).toBe(false);
  });
});
