import type { ObservabilityHookName } from "./schema.js";
import type { UnknownRecord } from "./types.js";
import {
  afterToolCallPiiScanText,
  inboundPiiScanText,
  piiScanInputSha256,
} from "../pii-text.js";
import {
  asRecord,
  compactRecord,
  countHistoryMessages,
  firstArray,
  firstNonEmptyRawString,
  firstString,
  getArray,
  getBoolean,
  getInteger,
  getNonNegativeInteger,
  getNonNegativeNumber,
  getProperty,
  isNonEmptyString,
  jsonByteLength,
} from "./helpers.js";
import { deriveToolResultError } from "./extractors.js";

export function buildMetrics(
  hookName: ObservabilityHookName,
  event: unknown,
  ctx: unknown,
): UnknownRecord {
  switch (hookName) {
    case "llm_input":
      return buildLlmInputMetrics(event, ctx);
    case "model_call_started":
      return buildModelCallStartedMetrics(event, ctx);
    case "model_call_ended":
      return buildModelCallEndedMetrics(event);
    case "llm_output":
      return buildLlmOutputMetrics(event, ctx);
    case "agent_end":
      return buildAgentEndMetrics(event);
    case "before_tool_call":
      return buildBeforeToolCallMetrics(event);
    case "after_tool_call":
      return buildAfterToolCallMetrics(event);
    default:
      return {};
  }
}

function safePiiHash(extractText: () => string): string | undefined {
  try {
    return piiScanInputSha256(extractText());
  } catch {
    return undefined;
  }
}

function buildLlmInputMetrics(event: unknown, ctx: unknown): UnknownRecord {
  const record = asRecord(event);
  const ctxRecord = asRecord(ctx);
  const systemPrompt = firstNonEmptyRawString(record?.systemPrompt, record?.system_prompt);
  const prompt = firstNonEmptyRawString(record?.prompt, record?.llmInput, record?.llm_input);
  const userInput = firstNonEmptyRawString(record?.userInput, record?.user_input, record?.userPrompt, record?.user_prompt);
  const images = getArray(record?.images);

  return compactRecord({
    prompt,
    system_prompt: systemPrompt,
    user_input: userInput,
    pii_scan_input_sha256: safePiiHash(() => inboundPiiScanText(event)),
    history_messages_count:
      getNonNegativeInteger(record, "historyMessagesCount", "history_messages_count") ??
      countHistoryMessages(firstArray(record?.historyMessages, record?.history_messages, record?.messages)),
    model_id: modelId(record, ctxRecord),
    model_provider: modelProvider(record, ctxRecord),
    images_count:
      getNonNegativeInteger(record, "imagesCount", "images_count") ??
      (images === undefined ? undefined : images.length),
    context_window_utilization: getNonNegativeNumber(record, "contextWindowUtilization", "context_window_utilization"),
  });
}

function buildModelCallStartedMetrics(event: unknown, ctx: unknown): UnknownRecord {
  const record = asRecord(event);
  const ctxRecord = asRecord(ctx);
  return compactRecord({
    model_id: modelId(record, ctxRecord),
    model_provider: modelProvider(record, ctxRecord),
    api: firstString(record?.api, record?.modelApi, record?.model_api),
    transport: firstString(record?.transport, record?.networkTransport, record?.network_transport),
  });
}

function buildModelCallEndedMetrics(event: unknown): UnknownRecord {
  const record = asRecord(event);
  return compactRecord({
    latency_ms: getNonNegativeNumber(record, "latencyMs", "latency_ms", "durationMs", "duration_ms"),
    outcome: firstString(record?.outcome),
    error_category: firstString(record?.errorCategory, record?.error_category),
    failure_kind: firstString(record?.failureKind, record?.failure_kind),
    request_payload_bytes: getNonNegativeInteger(record, "requestPayloadBytes", "request_payload_bytes"),
    response_stream_bytes: getNonNegativeInteger(record, "responseStreamBytes", "response_stream_bytes"),
    time_to_first_byte_ms: getNonNegativeNumber(record, "timeToFirstByteMs", "time_to_first_byte_ms"),
    upstream_request_id_hash: firstString(record?.upstreamRequestIdHash, record?.upstream_request_id_hash),
  });
}

function buildLlmOutputMetrics(event: unknown, ctx: unknown): UnknownRecord {
  const record = asRecord(event);
  const assistantTextItems = firstArray(record?.assistantTexts, record?.assistant_texts);
  const assistantTexts = getStringArray(assistantTextItems);
  const lastAssistantRecord = asRecord(record?.lastAssistant) ?? asRecord(record?.last_assistant);
  const response = firstNonEmptyRawString(
    record?.response,
    record?.lastAssistant,
    record?.last_assistant,
    lastNonEmptyString(assistantTexts),
  );
  const stopReason =
    firstString(lastAssistantRecord?.stopReason, lastAssistantRecord?.stop_reason, record?.stopReason, record?.stop_reason) ??
    (response === undefined ? undefined : "stop");
  const toolCalls = extractToolCallSummaries(record, lastAssistantRecord);
  const toolCallsCount = toolCalls.length;

  return compactRecord({
    response,
    output_kind: deriveLlmOutputKind(response, stopReason, toolCallsCount, lastAssistantRecord),
    stop_reason: stopReason,
    assistant_texts_count: assistantTextItems === undefined ? undefined : (assistantTexts ?? []).length,
    tool_calls_count: toolCallsCount === 0 ? undefined : toolCallsCount,
    tool_calls: toolCallsCount === 0 ? undefined : toolCalls,
  });
}

function buildAgentEndMetrics(event: unknown): UnknownRecord {
  const record = asRecord(event);
  return compactRecord({
    success: getBoolean(record, "success"),
    error: firstNonEmptyRawString(record?.error),
    duration_ms: getNonNegativeNumber(record, "durationMs", "duration_ms", "duration"),
    total_api_calls: getNonNegativeInteger(record, "totalApiCalls", "total_api_calls"),
    total_tool_calls: getNonNegativeInteger(record, "totalToolCalls", "total_tool_calls"),
    final_model_id:
      firstString(record?.finalModelId, record?.final_model_id, record?.model, record?.modelId, record?.model_id),
    final_model_provider:
      firstString(
        record?.finalModelProvider,
        record?.final_model_provider,
        record?.provider,
        record?.modelProvider,
        record?.model_provider,
      ),
  });
}

function buildBeforeToolCallMetrics(event: unknown): UnknownRecord {
  const record = asRecord(event);
  return compactRecord({
    tool_name: firstString(record?.toolName, record?.tool_name),
    parameters: record?.params ?? record?.parameters ?? record?.args,
  });
}

function buildAfterToolCallMetrics(event: unknown): UnknownRecord {
  const record = asRecord(event);
  const resultRecord = asRecord(record?.result);
  const details = asRecord(getProperty(resultRecord, "details"));
  const explicitIsError = getBoolean(record, "isError", "is_error");
  const eventStatus = firstString(record?.status, record?.toolStatus, record?.tool_status);
  const eventExitCode = getInteger(record, "exitCode", "exit_code");
  const status = eventStatus ?? firstString(getProperty(details, "status"), getProperty(resultRecord, "status"));
  const exitCode =
    eventExitCode ??
    getInteger(details, "exitCode", "exit_code") ??
    getInteger(resultRecord, "exitCode", "exit_code");
  const normalizedEventStatus = eventStatus?.toLowerCase();
  const hasEventError =
    explicitIsError === true ||
    normalizedEventStatus === "error" ||
    normalizedEventStatus === "failed" ||
    (eventExitCode !== undefined && eventExitCode !== 0);
  const error =
    firstNonEmptyRawString(record?.error) ??
    deriveToolResultError(record?.result, hasEventError ? true : explicitIsError);

  return compactRecord({
    result: record?.result,
    error,
    pii_scan_input_sha256: safePiiHash(() => afterToolCallPiiScanText(event)),
    duration_ms:
      getNonNegativeNumber(record, "durationMs", "duration_ms", "duration") ??
      getNonNegativeNumber(details, "durationMs", "duration_ms"),
    status,
    exit_code: exitCode,
    result_size_bytes:
      getNonNegativeInteger(record, "resultSizeBytes", "result_size_bytes") ??
      jsonByteLength(record?.result),
  });
}

function modelId(record: UnknownRecord | undefined, ctxRecord: UnknownRecord | undefined): string | undefined {
  return firstString(record?.model, record?.modelId, record?.model_id, ctxRecord?.modelId, ctxRecord?.model_id);
}

function modelProvider(record: UnknownRecord | undefined, ctxRecord: UnknownRecord | undefined): string | undefined {
  return firstString(
    record?.provider,
    record?.modelProvider,
    record?.model_provider,
    ctxRecord?.modelProviderId,
    ctxRecord?.model_provider,
  );
}

function getStringArray(value: unknown): string[] | undefined {
  const items = getArray(value);
  if (items === undefined) {
    return undefined;
  }
  const strings = items.filter((item): item is string => typeof item === "string");
  return strings;
}

function lastNonEmptyString(items: string[] | undefined): string | undefined {
  if (items === undefined) return undefined;
  for (let i = items.length - 1; i >= 0; i -= 1) {
    if (items[i].trim().length > 0) return items[i];
  }
  return undefined;
}

function deriveLlmOutputKind(
  response: string | undefined,
  stopReason: string | undefined,
  toolCallsCount: number,
  lastAssistant: UnknownRecord | undefined,
): string {
  if (toolCallsCount > 0 || stopReason === "toolUse" || stopReason === "tool_use" || stopReason === "tool_calls") {
    return "tool_use";
  }
  if (stopReason === "error") {
    return "error";
  }
  if (response !== undefined) {
    return "text";
  }
  if (lastAssistant !== undefined) {
    return "structured";
  }
  return "empty";
}

function extractToolCallSummaries(
  record: UnknownRecord | undefined,
  lastAssistant: UnknownRecord | undefined,
): UnknownRecord[] {
  const candidates = [
    ...(getArray(record?.tool_calls) ?? []),
    ...(getArray(record?.toolCalls) ?? []),
    ...(getArray(lastAssistant?.tool_calls) ?? []),
    ...(getArray(lastAssistant?.toolCalls) ?? []),
    ...(getArray(lastAssistant?.content) ?? []),
  ];

  const summaries: UnknownRecord[] = [];
  const seenToolCallIds = new Set<string>();
  for (const candidate of candidates) {
    const summary = toolCallSummary(candidate);
    if (summary === undefined) {
      continue;
    }
    // The host may echo one logical call in several sources (for example
    // event.tool_calls and lastAssistant.tool_calls). Count it once when it
    // carries an id; id-less entries cannot be matched, so keep them all.
    if (typeof summary.toolCallId === "string") {
      if (seenToolCallIds.has(summary.toolCallId)) {
        continue;
      }
      seenToolCallIds.add(summary.toolCallId);
    }
    summaries.push(summary);
  }
  return summaries;
}

function toolCallSummary(value: unknown): UnknownRecord | undefined {
  const record = asRecord(value);
  if (record === undefined || !isToolCallRecord(record)) {
    return undefined;
  }

  const functionRecord = asRecord(record.function);
  const toolCallId = firstString(
    record.toolCallId,
    record.tool_call_id,
    record.toolUseId,
    record.tool_use_id,
    record.callId,
    record.call_id,
    record.id,
  );
  const toolName = firstString(
    record.toolName,
    record.tool_name,
    record.name,
    functionRecord?.name,
  );
  const parameters =
    parseToolArguments(functionRecord?.arguments) ??
    parseToolArguments(record.arguments) ??
    record.parameters ??
    record.params ??
    record.args ??
    record.input ??
    functionRecord?.parameters ??
    functionRecord?.params ??
    functionRecord?.args;

  const summary = compactRecord({
    toolCallId,
    toolName,
    parameters,
  });
  return Object.keys(summary).length === 0 ? undefined : summary;
}

function isToolCallRecord(record: UnknownRecord): boolean {
  const type = firstString(record.type, record.kind);
  if (type === undefined) {
    return Boolean(
      asRecord(record.function) !== undefined ||
      isNonEmptyString(record.toolName) ||
      isNonEmptyString(record.tool_name) ||
      isNonEmptyString(record.name),
    );
  }
  return [
    "toolCall",
    "toolUse",
    "tool_call",
    "tool_use",
    "functionCall",
    "function_call",
    "function",
  ].includes(type);
}

function parseToolArguments(value: unknown): unknown {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") return value;
  if (!value.trim()) return undefined;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}
