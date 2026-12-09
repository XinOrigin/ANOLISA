import type { UnknownRecord } from "./types.js";
import {
  asRecord,
  firstNonEmptyRawString,
  firstString,
  getArray,
  getBoolean,
  getInteger,
  getProperty,
} from "./helpers.js";

export function deriveToolResultError(result: unknown, isError?: boolean): string | undefined {
  const resultRecord = asRecord(result);
  const details = asRecord(getProperty(resultRecord, "details"));
  const status = firstString(
    getProperty(details, "status"),
    getProperty(resultRecord, "status"),
  )?.toLowerCase();
  const exitCode =
    getInteger(details, "exitCode", "exit_code") ??
    getInteger(resultRecord, "exitCode", "exit_code");
  const hasErrorStatus =
    isError === true ||
    getBoolean(resultRecord, "isError", "is_error") === true ||
    getBoolean(details, "isError", "is_error") === true ||
    status === "error" ||
    status === "failed" ||
    (exitCode !== undefined && exitCode !== 0);
  if (!hasErrorStatus) {
    return undefined;
  }
  return (
    firstNonEmptyRawString(
      getProperty(details, "error"),
      getProperty(resultRecord, "error"),
      getProperty(details, "aggregated"),
    ) ??
    extractToolResultContentText(resultRecord) ??
    firstNonEmptyRawString(result)
  );
}

function extractToolResultContentText(result: UnknownRecord | undefined): string | undefined {
  const rawContent = getProperty(result, "content");
  const direct = firstNonEmptyRawString(rawContent);
  if (direct !== undefined) {
    return direct;
  }
  const content = getArray(rawContent);
  if (content === undefined) {
    return undefined;
  }
  const text = content
    .map((item) => {
      const record = asRecord(item);
      return firstNonEmptyRawString(item, getProperty(record, "text"), getProperty(record, "content"));
    })
    .filter((item): item is string => item !== undefined)
    .join("\n")
    .trim();
  return text || undefined;
}
