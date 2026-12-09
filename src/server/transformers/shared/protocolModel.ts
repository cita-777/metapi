export type TransformerProtocol =
  | 'openai/chat'
  | 'anthropic/messages'
  | 'openai/responses'
  | 'gemini/generate-content'
  | 'gemini-cli/generate-content';

export type ProtocolRequestEnvelope<
  TProtocol extends TransformerProtocol = TransformerProtocol,
  TParsed = unknown,
  TMetadata = unknown,
> = {
  protocol: TProtocol;
  model: string;
  stream: boolean;
  rawBody: unknown;
  parsed: TParsed;
  metadata?: TMetadata;
};

export function createProtocolRequestEnvelope<
  TProtocol extends TransformerProtocol,
  TParsed,
  TMetadata = unknown,
>(envelope: ProtocolRequestEnvelope<TProtocol, TParsed, TMetadata>): ProtocolRequestEnvelope<TProtocol, TParsed, TMetadata> {
  return envelope;
}
