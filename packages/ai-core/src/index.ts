export type {
  AiCallKind,
  AiConfig,
  AiProvider,
  AiProviderKind,
  ChatMessage,
  CompletionOptions,
  CompletionUsage,
  GateSpan,
  ReplyShape,
  SpanProvenance,
} from './types';
export { loadAiConfig } from './types';
export { createAiProvider, createInnerAiProvider } from './factory';
export { NullAiProvider } from './providers/nullProvider';
export { OpenAiCompatibleProvider } from './providers/openaiCompatible';
export { OllamaProvider } from './providers/ollama';
export { AiGateway, GateRefused, scrub, sidecarAllowed } from './gateway/AiGateway';
export type { AiGatewayOptions, FlaggedSpan, GateCallRecord, GateHooks, GateOutcome, GateSettings } from './gateway/AiGateway';
