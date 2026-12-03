import { analyzePrimarySiteUrl } from '../../shared/sitePrimaryUrl.js';
import { stripTrailingSlashes } from './urlNormalization.js';

// A Sub2API primary URL is a deployment base, not an individual API endpoint.
// Strip only known suffixes; /panel (or /panel/anything-else) is not a suffix.
const apiEndpointSuffix = /(?:\/api\/v1(?:\/models)?|\/v1\/(?:models|chat\/completions|responses|messages)|\/v1beta\/models)$/;
const apiVersionSuffix = /\/v1(?:beta)?$/;

export function normalizeSub2ApiPrimaryUrl(input: string, { preserveVersionPrefix = false } = {}): string {
  const { canonicalUrl, matchedPath } = analyzePrimarySiteUrl(input);
  if (!matchedPath) return canonicalUrl;
  const suffix = apiEndpointSuffix.exec(matchedPath)?.[0]
    ?? (preserveVersionPrefix ? undefined : apiVersionSuffix.exec(matchedPath)?.[0]);
  return suffix ? stripTrailingSlashes(canonicalUrl.slice(0, -suffix.length)) : canonicalUrl;
}
