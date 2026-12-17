/**
 * Scrubbing for what is kept (debug traces, proxy logs, probe logs): the same
 * built-in categories as masking *plus* the user's own words and rules, and it
 * never waits for the masking switch. A value in a log is gone for good — no
 * placeholder, no way back.
 */
import { config } from '../config.js';
import { Scrub, ScrubJSON } from '../shared/redaction/index.js';
import type { ScrubExtras } from '../shared/redaction/scrub.js';

/** The user's own words/rules, so a value they asked us to mask never lands in a log. */
export function logScrubExtras(): ScrubExtras {
  const s = config.redaction;
  if (!s) return { words: [], wordsAnyCase: false, rules: [] };
  return { words: s.redactWords, wordsAnyCase: s.redactWordsAnyCase, rules: s.redactRules };
}

export function scrubLogText(text: string): string {
  return Scrub(text, logScrubExtras());
}

export function scrubLogJson(text: string): string {
  return ScrubJSON(text, logScrubExtras());
}
