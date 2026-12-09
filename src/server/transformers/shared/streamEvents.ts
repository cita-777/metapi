export function buildClaudeMessageId(sourceId: string): string {
  if (sourceId.startsWith('msg_')) return sourceId;
  const sanitized = sourceId.replace(/[^A-Za-z0-9_-]/g, '_');
  return `msg_${sanitized || Date.now()}`;
}

export function ensureClaudeStartEvents(
  streamContext: { id: string; model: string },
  context: { messageStarted: boolean },
): string[] {
  if (context.messageStarted) return [];
  context.messageStarted = true;
  return [
    serializeSse('message_start', {
      type: 'message_start',
      message: {
        id: buildClaudeMessageId(streamContext.id),
        type: 'message',
        role: 'assistant',
        model: streamContext.model,
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: {
          input_tokens: 0,
          output_tokens: 0,
        },
      },
    }),
  ];
}

export function serializeSse(event: string, data: unknown): string {
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  if (event) {
    return `event: ${event}\ndata: ${payload}\n\n`;
  }
  return `data: ${payload}\n\n`;
}
