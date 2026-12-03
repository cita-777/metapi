import { analyzePrimarySiteUrl } from '../../shared/sitePrimaryUrl.js';
// A Sub2API primary URL is a deployment base, not an individual API endpoint.
const apiEndpointSuffix = /(?:\/api\/v1(?:\/models)?|\/v1\/(?:models|chat\/completions|responses|messages)|\/v1beta\/models)$/;
const apiVersionSuffix = /\/v1(?:beta)?$/;

export function sub2ApiPrimaryUrlCandidates(input: string): [normalized: string, deployment: string] {
  const { canonicalUrl, matchedPath } = analyzePrimarySiteUrl(input);
  const endpoint = apiEndpointSuffix.exec(matchedPath)?.[0];
  const deployment = endpoint ? canonicalUrl.slice(0, -endpoint.length) : canonicalUrl;
  const version = apiVersionSuffix.exec(endpoint ? matchedPath.slice(0, -endpoint.length) : matchedPath)?.[0];
  return [version ? deployment.slice(0, -version.length) : deployment, deployment];
}
