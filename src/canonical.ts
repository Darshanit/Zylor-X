/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 *
 * - Object keys are sorted by UTF-16 code units (the default JS string sort).
 * - Numbers use the ECMAScript Number-to-String algorithm, which is exactly what
 *   JSON.stringify produces, so we delegate to it.
 * - Strings use JSON.stringify escaping (minimal escapes, lowercase \u hex).
 */
export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) throw new TypeError("JCS: non-finite number");
      return JSON.stringify(value);
    case "string":
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        return "[" + value.map((v) => canonicalize(v === undefined ? null : v)).join(",") + "]";
      }
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj)
        .filter((k) => obj[k] !== undefined)
        .sort();
      return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(obj[k])).join(",") + "}";
    }
    default:
      throw new TypeError(`JCS: unsupported type ${typeof value}`);
  }
}

export function canonicalBytes(value: unknown): Buffer {
  return Buffer.from(canonicalize(value), "utf8");
}
