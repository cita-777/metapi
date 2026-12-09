import type {
  CanonicalCliProfile,
  CanonicalContinuation,
  CanonicalOperation,
} from './canonical/types.js';

export type ProtocolParseResult<T> =
  | { value: T; error?: never }
  | { value?: never; error: { statusCode: number; payload: unknown } };

export type ProtocolParseContext = {
  cliProfile?: CanonicalCliProfile;
  operation?: CanonicalOperation;
  continuation?: CanonicalContinuation;
  metadata?: Record<string, unknown>;
  passthrough?: Record<string, unknown>;
  defaultEncryptedReasoningInclude?: boolean;
};

export type ProtocolBuildContext = {
  cliProfile?: CanonicalCliProfile;
};
