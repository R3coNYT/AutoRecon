import { describe, expect, it } from "vitest";
import { validateNmapArgs, validateTarget } from "./validate";

describe("validateTarget", () => {
  it.each(["10.0.0.12", "acme.example", "192.168.1.0/24", "a-b.acme.example", " acme.example ", "2001:db8::1", "localhost", "SRV-01", "10box"])(
    "accepts %s",
    (value) => expect(validateTarget(value)).toBeNull(),
  );
  it.each(["", "300.1.1.1", "10.0.0.0/33", "https://acme.example/x", "acme example", "-oX", "1.2.3", "42", "acme..example", "localhost/24"])(
    "rejects %s",
    (value) => expect(validateTarget(value)).toBeTruthy(),
  );
  it("suggests the host when given a URL", () => {
    expect(validateTarget("https://acme.example/login")).toContain("acme.example");
  });
});

describe("validateNmapArgs", () => {
  it("accepts no arguments and quoted values", () => {
    expect(validateNmapArgs("")).toBeNull();
    expect(validateNmapArgs('-sV --script "default and safe"')).toBeNull();
  });
  it("rejects an unclosed quote", () => expect(validateNmapArgs('-sV "abc')).toBeTruthy());
  it("rejects an output file, which the engine sets itself", () => {
    expect(validateNmapArgs("-sV -oX out.xml")).toBeTruthy();
    expect(validateNmapArgs("-oA out")).toBeTruthy();
  });
});
