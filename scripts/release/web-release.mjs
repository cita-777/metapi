import { parseReleaseVersion } from '../runtime/update-contract.mjs';

const webRoots = new Map([[1, 'src/web'], [2, 'src/web/v2g']]);
export const webVersionMetaName = 'metapi-release-version';
// 演示模式（vite --mode demo）固定构建 2.x 管理端，与 package.json 当前主版本无关。
export const demoWebRoot = webRoots.get(2);

export function resolveWebRelease(packageVersion) {
  const parsed = parseReleaseVersion(packageVersion);
  if (!parsed || packageVersion !== parsed.normalized) throw new Error(`Invalid package.json release version: ${packageVersion}`);
  const root = webRoots.get(parsed.major);
  if (!root) throw new Error(`No web entry for Metapi ${packageVersion} (supported release majors: 1, 2)`);
  return { ...parsed, root };
}

export function assertBuiltWebVersion(html, expected) {
  if (!html.includes(`<meta name="${webVersionMetaName}" content="${expected}">`)) {
    throw new Error(`dist/web/index.html does not match package.json version ${expected}. Run npm run build:web.`);
  }
}
