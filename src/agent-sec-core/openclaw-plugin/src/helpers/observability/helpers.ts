import type { UnknownRecord } from "./types.js";

export function hasOwnKey<T extends object>(record: T, key: PropertyKey): key is keyof T {
  return Object.prototype.hasOwnProperty.call(record, key);
}

export function getProperty(record: UnknownRecord | undefined, key: string): unknown {
  if (record === undefined) return undefined;
  try {
    return record[key];
  } catch {
    return undefined;
  }
}

export function compactRecord(record: UnknownRecord): UnknownRecord {
  const compacted: UnknownRecord = {};
  for (const [key, value] of Object.entries(record)) {
    if (value !== undefined) {
      compacted[key] = value;
    }
  }
  return compacted;
}

export function asRecord(value: unknown): UnknownRecord | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  return value as UnknownRecord;
}

export function rawString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

export function firstNonEmptyRawString(...values: unknown[]): string | undefined {
  for (const value of values) {
    if (typeof value === "string" && value.trim().length > 0) return value;
  }
  return undefined;
}

export function firstString(...values: unknown[]): string | undefined {
  for (const value of values) {
    if (typeof value === "string" && value.trim()) {
      return value.trim();
    }
  }
  return undefined;
}

export function getNumber(record: UnknownRecord | undefined, key: string): number | undefined {
  const value = getProperty(record, key);
  return typeof value === "number" && Number.isFinite(value) ? (value === 0 ? 0 : value) : undefined;
}

function findNumber(
  record: UnknownRecord | undefined,
  keys: readonly string[],
  predicate: (value: number) => boolean,
): number | undefined {
  for (const key of keys) {
    const value = getNumber(record, key);
    if (value !== undefined && predicate(value)) return value;
  }
  return undefined;
}

export function getNonNegativeNumber(record: UnknownRecord | undefined, ...keys: string[]): number | undefined {
  return findNumber(record, keys, (value) => value >= 0);
}

export function getInteger(record: UnknownRecord | undefined, ...keys: string[]): number | undefined {
  return findNumber(record, keys, Number.isSafeInteger);
}

export function getNonNegativeInteger(record: UnknownRecord | undefined, ...keys: string[]): number | undefined {
  return findNumber(record, keys, (value) => Number.isSafeInteger(value) && value >= 0);
}

export function getBoolean(record: UnknownRecord | undefined, ...keys: string[]): boolean | undefined {
  for (const key of keys) {
    const value = getProperty(record, key);
    if (typeof value === "boolean") return value;
  }
  return undefined;
}

export function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

export function countHistoryMessages(value: unknown): number | undefined {
  const messages = getArray(value);
  return messages === undefined ? undefined : messages.length;
}

export function getArray(value: unknown): unknown[] | undefined {
  return Array.isArray(value) ? value : undefined;
}

export function firstArray(...values: unknown[]): unknown[] | undefined {
  for (const value of values) {
    if (Array.isArray(value)) return value;
  }
  return undefined;
}

export function jsonByteLength(value: unknown): number | undefined {
  if (value === undefined) {
    return undefined;
  }
  try {
    const serialized = JSON.stringify(value);
    return typeof serialized === "string" ? Buffer.byteLength(serialized, "utf8") : undefined;
  } catch {
    return undefined;
  }
}

export function formatSafeError(error: unknown): string {
  if (error === null) return "null";
  let isError = false;
  if (typeof error === "object") {
    try {
      isError = error instanceof Error || Object.prototype.toString.call(error) === "[object Error]";
    } catch {
      isError = false;
    }
  }
  if (isError) {
    try {
      const name = (error as { name?: unknown }).name;
      return typeof name === "string" && name.trim().length > 0 ? name.trim() : "Error";
    } catch {
      return "Error";
    }
  }
  return typeof error;
}
