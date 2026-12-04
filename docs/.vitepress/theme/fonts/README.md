# Website heading fonts

The website pairs serif headings with sans-serif body text. Latin headings use Adobe Source Serif 4, and Chinese headings use Noto Serif SC. Both are distributed under the included SIL Open Font Licenses. These are independently licensed fonts, not Claude's proprietary font files.

Fonts are bundled locally with `font-display: swap`; the website does not request Google Fonts at runtime. The Latin subset includes printable ASCII, while the Chinese subset includes characters used in homepage and architecture headings. The two WOFF2 files total approximately 69 KB and support weights 400–700. Headings share `--font-display`; body text and diagram labels retain `--font`.

After changing heading text, run from the repository root:

```bash
node scripts/brand/generate-heading-fonts.mjs
npm run docs:build
```

The generation script requests subsets from Google Fonts and retrieves licenses from the google/fonts repository. `sources.json` records source URLs, character ranges, sizes, and SHA-256 hashes. Missing or loading fonts fall back to local Chinese serif fonts and Georgia. Production builds add content hashes to font resource names.
