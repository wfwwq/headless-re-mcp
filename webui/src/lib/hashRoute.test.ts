import { describe, expect, it } from "vitest";
import { threadHash, threadIdFromHash } from "./hashRoute";

describe("hashRoute", () => {
  it("reads a thread id from the fragment", () => {
    expect(threadIdFromHash("#/thread/abc123")).toBe("abc123");
    expect(threadIdFromHash("#/")).toBeNull();
    expect(threadIdFromHash("")).toBeNull();
    expect(threadIdFromHash("#/thread/")).toBeNull();
  });

  it("writes a fragment that round-trips", () => {
    expect(threadHash("t-1")).toBe("#/thread/t-1");
    expect(threadIdFromHash(threadHash("t-1"))).toBe("t-1");
    expect(threadHash(null)).toBe("#/");
  });
});
