import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import sharp from "sharp";
import { renderPiIcon } from "../../src/brand/pi.js";
import { generateDesktopIconAssets } from "../desktop/generate-icons.mjs";

const root = resolve(import.meta.dirname, "../..");
async function write(path: string, data: string | Buffer) {
  const target = resolve(root, path);
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, data);
}
const png = (size: number) =>
  sharp(Buffer.from(renderPiIcon(size)))
    .png()
    .toBuffer();
const icon = await png(512);
for (const path of ["src/web/public/logo.png", "build/icon.png"])
  await write(path, icon);
await write("src/web/public/logo.svg", renderPiIcon());
for (const base of ["docs/logos", "docs/public/logos"]) {
  await write(`${base}/pi.svg`, renderPiIcon());
  await write(`${base}/logo.png`, await png(256));
  for (const size of [32, 64, 128, 512])
    await write(`${base}/logo-icon-${size}.png`, await png(size));
  // 使用同一角色形成横向字标，透明背景适配文档与 README。
  for (const [name, width, height] of [
    ["logo-full", 600, 272],
    ["logo-full-sm", 300, 136],
    ["logo-banner", 600, 163],
    ["logo-banner-sm", 300, 82],
  ] as const) {
    const scale = width / 600;
    const symbolSize = name.startsWith("logo-full") ? 178 : 140;
    const source = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 600 ${height / scale}"><image href="data:image/svg+xml;base64,${Buffer.from(renderPiIcon()).toString("base64")}" x="25" y="${(height / scale - symbolSize) / 2}" width="${symbolSize}" height="${symbolSize}"/><text x="${symbolSize + 42}" y="${height / scale / 2 + 29}" font-family="Arial, sans-serif" font-size="86" font-weight="700" letter-spacing="-4" fill="#168bd0">Metapi</text></svg>`;
    await write(
      `${base}/${name}.png`,
      await sharp(Buffer.from(source)).png().toBuffer(),
    );
  }
}
const small = await png(32);
const medium = await png(64);
// ICO 的 PNG 图像条目保留透明度；无需增加转换依赖。
const header = Buffer.alloc(22);
header.writeUInt16LE(1, 2);
header.writeUInt16LE(1, 4);
header[6] = 32;
header[7] = 32;
header.writeUInt16LE(1, 10);
header.writeUInt16LE(32, 12);
header.writeUInt32LE(small.length, 14);
header.writeUInt32LE(22, 18);
for (const base of ["src/web/public", "docs/public"]) {
  await write(`${base}/favicon.png`, small);
  await write(`${base}/favicon-64.png`, medium);
  await write(`${base}/favicon.ico`, Buffer.concat([header, small]));
}
await generateDesktopIconAssets({
  sourcePath: resolve(root, "src/web/public/logo.png"),
  buildOutputPath: resolve(root, "build/desktop-icon.png"),
  webOutputPath: resolve(root, "src/web/public/desktop-icon.png"),
  trayTemplateOutputPath: resolve(
    root,
    "src/web/public/desktop-tray-template.png",
  ),
});
console.log("已从统一 π 轮廓生成官网、管理端、README 和桌面图标。");
