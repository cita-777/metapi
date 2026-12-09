import type { z } from 'zod';

type PayloadParseResult<T> = { success: true; data: T } | { success: false; error: string };

type PayloadParserOptions = {
  formatError: (error: z.ZodError) => string;
  normalizeInput?: (input: unknown) => unknown;
};

function normalizePayloadInput(input: unknown): unknown {
  return input === undefined ? {} : input;
}

export function createPayloadParser<T>(
  schema: z.ZodType<T>,
  { formatError, normalizeInput = normalizePayloadInput }: PayloadParserOptions,
) {
  return (input: unknown): PayloadParseResult<T> => {
    const result = schema.safeParse(normalizeInput(input));
    return result.success ? result : { success: false, error: formatError(result.error) };
  };
}
