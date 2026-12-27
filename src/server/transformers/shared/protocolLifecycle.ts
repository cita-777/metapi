type PulledEventBatch<TEvent> = {
  events: TEvent[];
  rest: string;
};

type ProxyStreamReader = {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
  cancel(reason?: unknown): Promise<unknown>;
  releaseLock(): void;
};

type ProxyStreamLifecycleInput<TEvent> = {
  reader: ProxyStreamReader | null | undefined;
  response: { end(): void };
  pullEvents(buffer: string): PulledEventBatch<TEvent>;
  handleEvent(event: TEvent): Promise<boolean | void> | boolean | void;
  onEof?: () => Promise<void> | void;
  onReadError?: (pending: string) => void;
};

export function createProxyStreamLifecycle<TEvent>(input: ProxyStreamLifecycleInput<TEvent>) {
  const flushBuffer = async (buffer: string): Promise<{ rest: string; stop: boolean }> => {
    const pulled = input.pullEvents(buffer);
    for (const event of pulled.events) {
      if (await input.handleEvent(event)) {
        return {
          rest: pulled.rest,
          stop: true,
        };
      }
    }

    return {
      rest: pulled.rest,
      stop: false,
    };
  };

  return {
    async run(): Promise<void> {
      const reader = input.reader;
      if (!reader) {
        try {
          await input.onEof?.();
        } finally {
          input.response.end();
        }
        return;
      }

      const decoder = new TextDecoder();
      let sseBuffer = '';
      let shouldStop = false;
      let completed = false;

      try {
        while (true) {
          let chunk;
          try {
            chunk = await reader.read();
          } catch (error) {
            input.onReadError?.(sseBuffer + decoder.decode());
            throw error;
          }
          const { done, value } = chunk;
          if (done) {
            completed = true;
            break;
          }
          if (!value) continue;

          sseBuffer += decoder.decode(value, { stream: true });
          const flushed = await flushBuffer(sseBuffer);
          sseBuffer = flushed.rest;
          if (!flushed.stop) continue;

          shouldStop = true;
          await reader.cancel().catch((error) => {
            console.warn('[proxy-stream] 取消上游读取失败', error);
          });
          break;
        }

        if (!shouldStop) {
          sseBuffer += decoder.decode();
          if (sseBuffer.trim().length > 0) {
            const flushed = await flushBuffer(`${sseBuffer}\n\n`);
            sseBuffer = flushed.rest;
            shouldStop = flushed.stop;
          }
        }

        if (!shouldStop) {
          await input.onEof?.();
        }
      } catch (error) {
        if (!completed && !shouldStop) {
          await reader.cancel().catch((cancelError) => {
            console.warn('[proxy-stream] 异常退出时取消上游读取失败', cancelError);
          });
        }
        throw error;
      } finally {
        reader.releaseLock();
        input.response.end();
      }
    },
  };
}
