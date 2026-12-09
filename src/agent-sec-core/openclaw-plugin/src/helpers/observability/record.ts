import {
  OPENCLAW_TO_AGENT_SEC_HOOK,
  type AgentSecObservabilityHookName,
  type ObservabilityHookName,
} from "./schema.js";
import type {
  OpenClawObservabilityRecord,
  UnknownRecord,
} from "./types.js";
import {
  asRecord,
  compactRecord,
  firstString,
  getProperty,
  hasOwnKey,
  isNonEmptyString,
} from "./helpers.js";
import { buildMetrics } from "./metrics.js";

export function buildOpenClawObservabilityRecord(
  hookName: ObservabilityHookName,
  event: unknown,
  ctx: unknown,
): OpenClawObservabilityRecord | undefined {
  if (typeof hookName !== "string" || !hasOwnKey(OPENCLAW_TO_AGENT_SEC_HOOK, hookName)) {
    return undefined;
  }
  const agentSecHookName = OPENCLAW_TO_AGENT_SEC_HOOK[hookName];
  const metadata = buildMetadata(event, ctx);
  if (!hasRequiredMetadata(agentSecHookName, metadata)) {
    return undefined;
  }

  const metrics = buildMetrics(hookName, event, ctx);
  if (Object.keys(metrics).length === 0) {
    return undefined;
  }

  return {
    hook: agentSecHookName,
    observedAt: new Date().toISOString(),
    metadata,
    metrics,
  };
}

function buildMetadata(event: unknown, ctx: unknown): UnknownRecord {
  const eventRecord = asRecord(event);
  const ctxRecord = asRecord(ctx);
  const eventTrace = asRecord(getProperty(eventRecord, "trace"));
  const ctxTrace = asRecord(getProperty(ctxRecord, "trace"));
  const primarySources = [eventRecord, ctxRecord] as const;
  const traceSources = [eventRecord, ctxRecord, eventTrace, ctxTrace] as const;
  const runId = firstMetadataValue(primarySources, ["runId", "run_id"]);

  return compactRecord({
    traceId: firstMetadataValue(traceSources, ["traceId", "trace_id"]),
    spanId: firstMetadataValue(traceSources, ["spanId", "span_id"]),
    parentSpanId: firstMetadataValue(traceSources, ["parentSpanId", "parent_span_id"]),
    runId,
    sessionId: firstMetadataValue(primarySources, ["sessionId", "session_id"]),
    sessionKey: firstMetadataValue(primarySources, ["sessionKey", "session_key"]),
    toolCallId: firstMetadataValue(primarySources, ["toolCallId", "tool_call_id", "toolUseId", "tool_use_id"]),
    callId: firstMetadataValue(primarySources, ["callId", "call_id"]),
  });
}

function firstMetadataValue(
  sources: readonly (UnknownRecord | undefined)[],
  keys: readonly string[],
): string | undefined {
  for (const source of sources) {
    for (const key of keys) {
      const value = firstString(getProperty(source, key));
      if (value !== undefined) return value;
    }
  }
  return undefined;
}

function hasRequiredMetadata(
  hookName: AgentSecObservabilityHookName,
  metadata: UnknownRecord,
): boolean {
  if (!isNonEmptyString(metadata.sessionId) || !isNonEmptyString(metadata.runId)) {
    return false;
  }

  if (hookName === "before_tool_call" || hookName === "after_tool_call") {
    return isNonEmptyString(metadata.toolCallId);
  }

  return true;
}
