/**
 * Privacy masking: the gateway's redaction engine.
 *
 * A TypeScript port of Magpie's `internal/redact` (rules only — no local PII
 * model). What leaves the gateway has secrets, personal data and the user's own
 * words swapped for stable placeholders like `{{API_KEY_k3v9x2mq}}`; what the
 * vendor says back has them swapped back, streams included. Values live in
 * memory only.
 *
 * Public entry points:
 *   - `Mask` / `Preview` — mask a string (Preview remembers nothing);
 *   - `MaskJSON` / `RestoreJSON` — mask a request body / restore a response;
 *   - `Restore` — put the values back in a string;
 *   - `Scrub` / `ScrubJSON` / `ScrubHeader` — take secrets out of what is kept;
 *   - `CheckRules`, `RuleKind` — the user's own rules;
 *   - `createStreamRestorer` — put values back in an SSE stream event by event;
 *   - `forget`, `setPlaceholderKey` — test/store controls.
 */
export {
  ByRule, ByYours, ByWord, ByKnown, ActionWarn, ActionBlock,
} from './types.js';
export type {
  Hit, Options, Category, MaskResult, UserRule,
} from './types.js';
export {
  CATEGORIES, RULES, categoryOn, kindCats,
} from './rules.js';
export {
  Mask, Preview, mask, putFor,
} from './engine.js';
export {
  CheckRules, RuleKind, KindName, MAX_RULES, MAX_PREFIX, MIN_PREFIX, MAX_REGEX, MAX_KIND,
  checkAllow, checkActions, MAX_ALLOW, MAX_ALLOW_LEN,
} from './userRules.js';
export {
  Restore, partialTail, jsonEscape,
} from './restore.js';
export {
  MaskJSON, RestoreJSON, walk,
} from './json.js';
export {
  Scrub, ScrubJSON, ScrubHeader, secretName, SCRUBBED,
} from './scrub.js';
export {
  tag, valueOf, hint, forget, heldValues, setPlaceholderKey, placeholderKey,
} from './store.js';
export {
  createStreamRestorer, type StreamRestorer,
} from './stream.js';
export {
  REDACTION_SETTING_KEY, normalizeRedactionSettings, redactionKinds, redactionKindName,
  defaultOptions, defaultRedactionSettings, redactionWanted, optionsFromSettings, knownKindNames,
} from './settings.js';
export type { RedactionSettings } from './settings.js';

