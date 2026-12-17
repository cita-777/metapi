/**
 * Parity cases ported from Magpie's own redact tests: each table here is one
 * of their tests (code_test.go, git_remote_test.go, userinfo_test.go,
 * filename_test.go, decimal_test.go, ids_test.go, actions_test.go,
 * restore_test.go, shape_test.go). They are the behaviour the port must keep,
 * not invented cases.
 */
import { beforeEach, describe, expect, it } from 'vitest';
import {
  CATEGORIES, Mask, MaskJSON, Restore, RestoreJSON, defaultOptions, forget,
  ActionBlock, ActionWarn, ByWord, ByYours, ByRule, valueOf, Restore as R,
} from './index.js';
import type { Options } from './index.js';

const PH = /\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{8}\}\}/;

function o(extra: Partial<Options> = {}): Options {
  return { ...defaultOptions(), ...extra };
}

function unmarked(s: string): string {
  return s.replace(new RegExp(PH.source, 'g'), '');
}

beforeEach(() => forget());

describe('code is no secret', () => {
  it('leaves code that names a secret and masks a secret written down', () => {
    const keep = [
      '...: string;   readonly signingKey: { readonly secretKey: Uint8Array; readonly publicKey: Uint8Array };   /** The host\'s cu...',
      '...     host_key: details.1,\n      private_key: details.2,              });         }     /// `#send` ...',
      '...     url,     hostKey: pair.hostKey,     privateKey: toBase64Url(device.privateKey),     account: { serverOrigin: clien...',
      '...ataDir, "relay-key");   try {     const secretKey = fromBase64Url((await readFile(path, "utf8")).trim());     if (secr...',
      'type Keys = { apiKey: Base64Str | null }',
      'f({ token: opts.token2 })',
      'const password = sha256Hex (input)',
    ];
    for (const s of keep) expect(Mask(s, o({ secrets: true })).n, s).toBe(0);
    const mask: Array<[string, string]> = [
      ['secretKey: "Uint8Array9x",', 'Uint8Array9x'],
      ['TOKEN=abc123def456', 'abc123def456'],
      ['api_key=abc123def456, user=bob', 'abc123def456'],
      ['password: Passw0rd123\nuser: bob', 'Passw0rd123'],
      ['password: Passw0rd123', 'Passw0rd123'],
      ['{"secretKey": "abcd1234efgh"}', 'abcd1234efgh'],
      ['{\\"private_key\\": \\"abcd1234efgh\\"}', 'abcd1234efgh'],
    ];
    for (const [s, v] of mask) {
      const r = Mask(s, o({ secrets: true }));
      expect(r.n, s).toBe(1);
      expect(unmarked(r.out), s).not.toContain(v);
    }
  });
});

describe('a git remote is no email', () => {
  it('leaves git@host and masks addresses whose name only starts with git', () => {
    const keep = [
      'git@github.com:yetone/magpie.git',
      'git clone git@gitlab.com:group/sub/repo.git',
      'origin\tgit@gitee.com:owner/repo.git (fetch)',
      'ssh -T git@github.com',
      'url = git@git.corp-internal.com:team/svc.git',
      'GIT@GitHub.com:o/r',
    ];
    for (const s of keep) expect(Mask(s, o({ secrets: true, personal: true })).out, s).toBe(s);
    for (const s of ['gitte@fastmail.com', 'git.lee@acme-corp.com', 'github@acme-corp.com']) {
      const r = Mask(`mail ${s} today`, o({ secrets: true, personal: true }));
      expect(r.n, s).toBe(1);
      expect(r.out).not.toContain(s);
    }
    const body = '{"messages":[{"role":"user","content":"push to git@github.com:o/r.git and tell rina.k@fastmail.com"}]}';
    const r = MaskJSON(body, o({ secrets: true, personal: true }));
    expect(r.n).toBe(1);
    expect(r.out).toContain('git@github.com:o/r.git');
    expect(r.out).not.toContain('rina.k@fastmail.com');
  });
});

describe('a URL userinfo is no email', () => {
  it('masks the password, leaves the host, and still masks a real address beside it', () => {
    const ph = (kind: string) => `\\{\\{${kind}_[a-z2-7]{8}\\}\\}`;
    const cases: Array<[string, RegExp]> = [
      ['postgres://app:hunter2pass@db.acme-corp.cn:5432/x', new RegExp(`^postgres://app:${ph('PASSWORD')}@db\\.acme-corp\\.cn:5432/x$`)],
      ['mysql://root:Tr0ub4dor3@mysql.acme-corp.cn/shop', new RegExp(`^mysql://root:${ph('PASSWORD')}@mysql\\.acme-corp\\.cn/shop$`)],
      ['amqp://guest:rabbitPw9@mq.acme-corp.cn:5672/', new RegExp(`^amqp://guest:${ph('PASSWORD')}@mq\\.acme-corp\\.cn:5672/$`)],
      ['mongodb+srv://svc:m0ng0Secret@cluster0.ab1cd.mongodb.net/app?retryWrites=true', new RegExp(`^mongodb\\+srv://svc:${ph('PASSWORD')}@cluster0\\.ab1cd\\.mongodb\\.net/app\\?retryWrites=true$`)],
      ['clone https://deploy:gitPa55word@git.acme-corp.cn/team/repo.git now', new RegExp(`^clone https://deploy:${ph('PASSWORD')}@git\\.acme-corp\\.cn/team/repo\\.git now$`)],
      ['REDIS_URL=redis://:r3disPass@cache.acme-corp.cn:6379/0', new RegExp(`^REDIS_URL=redis://:${ph('PASSWORD')}@cache\\.acme-corp\\.cn:6379/0$`)],
      ['git clone https://yetone@github.com/yetone/magpie.git', /^git clone https:\/\/yetone@github\.com\/yetone\/magpie\.git$/],
      ['ssh://git@gitlab.acme-corp.cn:2222/team/repo.git', /^ssh:\/\/git@gitlab\.acme-corp\.cn:2222\/team\/repo\.git$/],
      ['mail rina.k@fastmail.com today', new RegExp(`^mail ${ph('EMAIL')} today$`)],
      ['<a href="mailto:rina.k@fastmail.com">', new RegExp(`^<a href="mailto:${ph('EMAIL')}">$`)],
      ['https://lists.acme-corp.cn/archive/rina.k@fastmail.com', new RegExp(`^https://lists\\.acme-corp\\.cn/archive/${ph('EMAIL')}$`)],
      ['https://acme-corp.cn/invite?to=rina.k@fastmail.com', new RegExp(`^https://acme-corp\\.cn/invite\\?to=${ph('EMAIL')}$`)],
      ['https://deploy:gitPa55word@git.acme-corp.cn/?cc=rina.k@fastmail.com', new RegExp(`^https://deploy:${ph('PASSWORD')}@git\\.acme-corp\\.cn/\\?cc=${ph('EMAIL')}$`)],
    ];
    for (const [s, want] of cases) {
      expect(Mask(s, o({ secrets: true, personal: true })).out, s).toMatch(want);
    }
    expect(Mask('redis://:r3disOnly7@cache.acme-corp.cn:6379/0', o({ secrets: true })).out)
      .toMatch(new RegExp(`^redis://:${ph('PASSWORD')}@cache\\.acme-corp\\.cn:6379/0$`));
    const body = '{"messages":[{"role":"user","content":"connect to postgres://app:hunter2pass@db.acme-corp.cn:5432/x"}]}';
    const r = MaskJSON(body, o({ secrets: true, personal: true }));
    expect(r.n).toBe(1);
    expect(r.out).not.toContain('hunter2pass');
    expect(r.out).not.toContain('EMAIL_');
    expect(r.out).toContain('@db.acme-corp.cn:5432/x');
  });
});

describe('file names are no email', () => {
  it('leaves image and asset names and masks a real address beside them', () => {
    for (const s of [
      '/Users/vdxz/Pictures/261020_14-16-11@2x.jpg',
      'read assets/icon@3x.png and logo@2x.PNG',
      'open ~/Desktop/scan@1x.pdf',
      'file@2x.png', 'Default@2x~iphone.png', 'icon@3x.webp', 'logo@2x.jpg',
      'screenshot@1.5x.png', 'Assets/AppIcon@2x.PNG', 'banner@final.pdf',
      'intro@2x.mp4', 'strings@base.json', 'icon@2x.zip', 'intro@1.5x.mov',
      '"src": "img/hero@2x.avif"', '![shot](./docs/shot@2x.png)',
    ]) {
      const inText = `see ${s} here`;
      expect(Mask(inText, o({ secrets: true, personal: true })).out, s).toBe(inText);
    }
    const body = '{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01","content":"AppIcon@2x.png\\nintro@2x.mp4\\nicon@2x.zip\\nowner: x@company.ai"}]}]}';
    const r = MaskJSON(body, o({ secrets: true, personal: true }));
    expect(r.n).toBe(1);
    expect(r.out).toContain('AppIcon@2x.png\\nintro@2x.mp4\\nicon@2x.zip\\nowner: {{EMAIL_');
    for (const s of ['a.b@acme-corp.com', 'x@company.ai', 'dev@startup.io', 'me@notes.md', 'ops@files.zip', 'jane@studio.mov', 'sales@2x.com', 'hi@png.dev']) {
      const inText = `mail ${s} now`;
      const masked = Mask(inText, o({ secrets: true, personal: true }));
      expect(masked.n, s).toBe(1);
      expect(unmarked(masked.out), s).not.toContain(s);
    }
  });
});

describe('decimal digits are not personal data', () => {
  it('leaves a decimal whole even where its digits would check', () => {
    const cases = [
      '{"height": 5.13393848347348}',
      '{"lat": 0.13800138000, "lng": -3.13800138000}',
      '{"ratio": 6.4111111111111111e-3}',
      '{"score": 1.110105194912310038}',
      '{"total": 13800138000.5}',
      'the mean was 2.13800138000 over 12.41111111111111113333 runs',
    ];
    for (const s of cases) {
      const r = Mask(s, o({ secrets: true, personal: true }));
      expect(r.n, s).toBe(0);
      expect(r.out, s).toBe(s);
      const body = JSON.stringify({ messages: [{ role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_1', content: s }] }] });
      const json = MaskJSON(body, o({ secrets: true, personal: true }));
      expect(json.n, s).toBe(0);
      expect(json.out, s).toBe(body);
    }
  });
});

describe('ids go as written', () => {
  const ids = [
    '3f2b8c1e-9a4d-4e7b-b2c1-7d6e5f4a3b21',
    '3F2B8C1E-9A4D-4E7B-B2C1-7D6E5F4A3B21',
    '3f2b8c1e-9a4d-4e7b-b2c1-a13800138000',
    'abcd4111-1111-1111-9007-abcdef123456',
    '3f2b8c1e9a4d4e7bb2c1a13800138000',
    '9f8e7d6cabcd4111111111111111900713800138000a',
    '12345678-1234-1234-1234-123456789012',
  ];
  const allCats: Record<string, boolean> = Object.fromEntries(CATEGORIES.map((c) => [c.id, true]));

  it('is never a value of its own, whatever names it', () => {
    const templates = [
      '%s', 'id %s', '{"id":"%s"}', 'request_id: %s', '/users/%s/profile', 'urn:uuid:%s', '{%s}',
      'next_page_token: %s', '"nextPageToken": "%s"', '\\"csrf_token\\": \\"%s\\"', '"token_id": "%s"', 'secret_id: %s',
      '"api_key_id": "%s"', 'access_key_id = %s', '"key": "%s"', 'Idempotency-Key: %s', 'X-Request-Id: %s',
      'trace_token=%s', 'secret_hash: %s', 'sn: %s', 'Serial Number: %s', 'tel: %s',
    ];
    for (const id of ids) {
      for (const tpl of templates) {
        forget();
        const s = tpl.replace('%s', id);
        const r = Mask(s, o({ secrets: true, personal: true, kinds: allCats }));
        expect(r.out, s).toBe(s);
      }
    }
  });

  it('is masked whole in a field named for a credential', () => {
    const credentials = ['password=%s', 'api_key=%s', 'X-Api-Key: %s', 'token: %s', '"refresh_token": "%s"', 'session_token=%s', 'postgres://app:%s@db:5432/x'];
    for (const id of ids.slice(0, 2)) {
      for (const tpl of credentials) {
        forget();
        const s = tpl.replace('%s', id);
        const r = Mask(s, o({ secrets: true, personal: true, kinds: allCats }));
        expect(r.out, s).not.toContain(id);
        expect(r.n, s).toBe(1);
      }
    }
  });
});

describe('actions and allow', () => {
  it('sends a warned kind as written, told with a placeholder no one remembers', () => {
    const key = 'sk-proj-Wn4rT7yQ2mLx9VbK3cZp';
    const mail = 'warned.only@kelvarn.io';
    const hits: Array<{ kind: string; action: string; placeholder: string; head: string; len: number }> = [];
    const oo = o({ secrets: true, personal: true, actions: { EMAIL: ActionWarn }, seen: (h) => hits.push(h) });
    const r = Mask(`key ${key} mail ${mail}`, oo);
    expect(r.out).toContain(mail);
    expect(r.out).not.toContain(key);
    expect(r.n).toBe(1);
    const warned = hits.find((h) => h.kind === 'EMAIL');
    expect(warned?.action).toBe('warn');
    expect(warned?.head).toBe('w');
    expect(warned?.len).toBe(mail.length);
    expect(valueOf(warned!.placeholder)).toBeUndefined();
    expect(r.out).not.toContain(warned!.placeholder);
  });

  it('masks a blocked kind as any other and tells it blocked', () => {
    const key = 'sk-proj-Bl0cKq8Wm3Rt6YxN2vLp';
    const hits: Array<{ kind: string; action: string; placeholder: string }> = [];
    const r = Mask(`key ${key}`, o({ secrets: true, actions: { API_KEY: ActionBlock }, seen: (h) => hits.push(h) }));
    expect(r.out).not.toContain(key);
    expect(r.n).toBe(1);
    expect(hits[0].action).toBe('block');
    expect(valueOf(hits[0].placeholder)).toBe(key);
  });

  it('lets an allowed value go whole and masks a value it is only part of', () => {
    const mail = 'Team.Inbox@kelvarn.io';
    const key = 'sk-proj-Al1oWq8Wm3Rt6YxN2vLp';
    let told = 0;
    const r = Mask(`mail ${mail} key ${key}`, o({ secrets: true, personal: true, allow: [mail.toUpperCase()], seen: () => (told += 1) }));
    expect(r.out).toContain(mail);
    expect(r.n).toBe(1);
    expect(told).toBe(1);
  });
});

describe('restore rewritten placeholders', () => {
  it('puts back every way a model writes one', () => {
    const phone = '13912345678';
    const masked = Mask(`请回拨 ${phone} 谢谢`, o({ personal: true }));
    expect(masked.n).toBe(1);
    const p = masked.out.replace(/^请回拨 /, '').replace(/ 谢谢$/, '');
    const body = p.slice(2, -2);
    const lower = body.toLowerCase();
    const upper = body.slice(0, 6) + body.slice(6).toUpperCase();
    const cases: Array<[string, string]> = [
      [`拨打 ${p} 即可`, `拨打 ${phone} 即可`],
      [`拨打 {{ ${body} }} 即可`, `拨打 ${phone} 即可`],
      [`拨打 {{${body}} 即可`, `拨打 ${phone} 即可`],
      [`拨打 {${body}}} 即可`, `拨打 ${phone} 即可`],
      [`拨打 {${body}} 即可`, `拨打 ${phone} 即可`],
      [`拨打 {{${body} 即可`, `拨打 ${phone} 即可`],
      [`拨打${body}即可`, `拨打${phone}即可`],
      [`phone: \`${body}\``, `phone: \`${phone}\``],
      [`拨打 {{${lower}}} 即可`, `拨打 ${phone} 即可`],
      [`拨打 {{${upper}}} 即可`, `拨打 ${phone} 即可`],
      [`{"to":"${body}"}`, `{"to":"${phone}"}`],
      [`a {${body} b`, `a {${phone} b`],
      [`{{PHONE_zzzzzzzz}} x${body} ${body}x`, `{{PHONE_zzzzzzzz}} x${body} ${body}x`],
    ];
    for (const [input, want] of cases) {
      expect(Restore(input, false), input).toBe(want);
    }
    const maskedSecret = Mask('DB_PASSWORD=hunter2abc1', o({ secrets: true })).out;
    const ph = maskedSecret.slice(maskedSecret.indexOf('=') + 1);
    const got = Restore(`{"env":"{{ ${ph.slice(2, -2).toLowerCase()} }}"}`, true);
    expect(JSON.parse(got)).toEqual({ env: 'hunter2abc1' });
  });
});

describe('shape: a key keeps its form', () => {
  it('sends the same made-up key every time and restores it', () => {
    const key = 'sk_w3axCByTQgK1PxqPhfKTrJOLBqz6sbZv';
    const made = Mask(`OPENAI_API_KEY=${key}`, o({ secrets: true, shape: true })).out.replace('OPENAI_API_KEY=', '');
    expect(made).not.toContain('{{');
    expect(made.length).toBe(key.length);
    expect(made.startsWith('sk_')).toBe(true);
    const again = Mask(`key: ${key}`, o({ secrets: true, shape: true }));
    expect(again.out).toBe(`key: ${made}`);
    expect(Restore(`use ${made} here`, false)).toBe(`use ${key} here`);
  });

  it('keeps a hex key hex of its case, and leaves personal data a placeholder', () => {
    const hex = '9f2c4e1a7b3d5c8e9f2c4e1a7b3d5c8e';
    const f = Mask(`OPENAI_API_KEY=${hex}`, o({ secrets: true, shape: true })).out.replace('OPENAI_API_KEY=', '');
    expect(f).not.toContain('{{');
    expect(f.length).toBe(hex.length);
    expect(f).toMatch(/^[0-9a-f]+$/);
    const mail = Mask('rina.kowalczyk@kowalczyk.pl', o({ personal: true, shape: true }));
    expect(mail.out).toMatch(/\{\{EMAIL_/);
  });
});
