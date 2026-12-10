import { describe, expect, test } from "bun:test";
import { Type } from "typebox";
import { Value } from "typebox/value";
import { manifest } from "../src/manifest";

describe("manifest schemas", () => {
  test("settings are a typebox 1.x object schema", () => {
    expect(Type.IsObject(manifest.settings)).toBe(true);
  });

  test("every implementation's settings are a typebox 1.x object schema", () => {
    for (const implementation of manifest.implements ?? []) {
      expect({
        contract: implementation.contract,
        recognised: Type.IsObject(implementation.settings),
      }).toEqual({ contract: implementation.contract, recognised: true });
    }
  });

  test("worker settings validate with typebox 1.x", () => {
    const settings = manifest.implements?.[0]?.settings;
    expect(settings).toBeDefined();
    if (settings === undefined) return;
    expect(Value.Check(settings, { workerId: "worker-1" })).toBe(true);
    expect(Value.Check(settings, {})).toBe(false);
  });

  test("every tool input is a typebox 1.x object or union schema", () => {
    for (const [name, tool] of Object.entries(manifest.tools ?? {})) {
      expect({
        name,
        recognised: Type.IsObject(tool.input) || Type.IsUnion(tool.input),
      }).toEqual({ name, recognised: true });
    }
  });
});
