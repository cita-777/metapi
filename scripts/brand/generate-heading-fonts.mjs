import { readFile, mkdir, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";

const root = new URL("../../", import.meta.url);
const output = new URL("docs/.vitepress/theme/fonts/", root);
const files = ["HomePage.vue", "GatewayArchitecture.vue"];
const sources = await Promise.all(files.map(name => readFile(new URL(`docs/.vitepress/theme/${name}`, root), "utf8")));
const headings = sources.flatMap(source => [...source.matchAll(/<h[1-3]\b[^>]*>([\s\S]*?)<\/h[1-3]>/g)].map(match => match[1].replace(/<[^>]*>/g, ""))).join("");
const chinese = [...new Set(headings.match(/[\p{Script=Han}\u3000-\u303f\uff00-\uffefπ]/gu))].sort().join("");
const latin = Array.from({ length: 95 }, (_, index) => String.fromCodePoint(index + 32)).join("");
const fonts = [
  { family: "Source Serif 4", file: "source-serif-4", registry: "sourceserif4", text: latin },
  { family: "Noto Serif SC", file: "noto-serif-sc-headings", registry: "notoserifsc", text: chinese },
];
const headers = { "user-agent": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36" };
async function get(url) {
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(30000) });
  if (!response.ok) throw new Error(`${response.status}: ${url}`);
  return response;
}

// 只在标题变更时手动运行；生产构建与浏览器均使用仓库内字体，不依赖字体 CDN。
const assets = await Promise.all(fonts.map(async font => {
  const query = new URLSearchParams({ family: `${font.family}:wght@400..700`, display: "swap", text: font.text });
  const css = await (await get(`https://fonts.googleapis.com/css2?${query}`)).text();
  const url = css.match(/src:\s*url\((https:\/\/fonts\.gstatic\.com\/[^)]+)\)\s*format\('woff2'\)/)?.[1];
  if (!url) throw new Error(`未收到 ${font.family} 的 WOFF2 字体`);
  const data = Buffer.from(await (await get(url)).arrayBuffer());
  if (data.toString("ascii", 0, 4) !== "wOF2") throw new Error(`字体格式错误：${font.file}`);
  const licenseUrl = `https://raw.githubusercontent.com/google/fonts/main/ofl/${font.registry}/OFL.txt`;
  const license = await (await get(licenseUrl)).text();
  return { ...font, data, license, url, licenseUrl };
}));
await mkdir(output, { recursive: true });
for (const asset of assets) {
  await writeFile(new URL(`${asset.file}.woff2`, output), asset.data);
  await writeFile(new URL(`${asset.file}.OFL.txt`, output), asset.license.replace(/[\t ]+$/gm, ""));
}
await writeFile(new URL("sources.json", output), JSON.stringify(assets.map(({ family, file, text, url, licenseUrl, data }) => ({
  family, file: `${file}.woff2`, characters: text, source: url, license: licenseUrl,
  sha256: createHash("sha256").update(data).digest("hex"), bytes: data.length,
})), null, 2) + "\n");
for (const asset of assets) console.log(`${asset.file}.woff2: ${asset.data.length} bytes`);
