import { beforeEach, describe, expect, it } from 'vitest';
import {
  ActionBlock, ActionWarn, ByKnown, ByRule, ByWord, ByYours,
  CATEGORIES, Mask, MaskJSON, Preview, Restore, RestoreJSON, RuleKind, CheckRules,
  Scrub, ScrubHeader, ScrubJSON, createStreamRestorer, defaultOptions, forget,
  heldValues, hint, tag, valueOf,
} from './index.js';
import type { Hit, Options, UserRule } from './index.js';

const PH = /\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{8}\}\}/;

function opts(extra: Partial<Options> = {}): Options {
  return { ...defaultOptions(), ...extra };
}

/** A value no longer in the output (placeholders removed first: the hash may spell one). */
function gone(out: string, v: string): boolean {
  return !out.replace(new RegExp(PH.source, 'g'), '').includes(v);
}

beforeEach(() => {
  forget();
});

describe('Mask: secrets', () => {
  it('masks API keys of every family', () => {
    const cases = [
      'sk-proj-abcdEFGH1234ijklMNOP5678qrst',
      'sk-ant-api03-abcdefghijklmnop123456',
      'oc_sk_abcdefghijKLMNOP123456',
      'ghp_0123456789abcdefghijABCDEFGHIJ0123',
      'github_pat_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_abcd',
      'glpat-abcdefghij0123456789',
      'AIzaSyB3xQ9mLk2Vr7TpW4nZs8YhC1dFgJ6uKe0',
      'xoxb-1234567890-abcdef',
      'sk_live_abcdefghijklmnopqrstuv',
      'AKIAIOSFODNN7EXAMPLE',
      'hf_abcdefghijklmnopqrstuvwxyz012345',
      'gsk_abcdefghijklmnopqrstuvwxyz0123456789ABCDEF',
      'xai-abcdefghijklmnopqrstuvwxyz0123456789ABCDEF',
      'npm_abcdefghijklmnopqrstuvwxyz0123456789',
      'pypi-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQR',
      `dop_v1_${'a'.repeat(64)}`,
      `SG.${'a'.repeat(22)}.${'B'.repeat(43)}`,
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MjEifQ.x7Hq2LmZ9pVb4WnT8sRc1YeKd6gJ3uFa0oNi5vQwE',
    ];
    for (const v of cases) {
      const r = Mask(`value ${v} end`, opts({ secrets: true }));
      expect(r.n, v).toBe(1);
      expect(gone(r.out, v), v).toBe(true);
    }
    const key = cases[0];
    expect(Mask(key, opts({ secrets: true })).out).toMatch(/^\{\{API_KEY_[a-z2-7]{8}\}\}$/);
    expect(Mask('db password=hunter2hunter2x9', opts({ secrets: true })).out).toContain('{{SECRET_');
    const privateKey = '-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----';
    const rp = Mask(privateKey, opts({ secrets: true }));
    expect(rp.n).toBe(1);
    expect(rp.out).toMatch(/^\{\{PRIVATE_KEY_[a-z2-7]{8}\}\}$/);
  });

  it('leaves code, variables and words that only look like secrets', () => {
    const keep = [
      'password = getPassword()',
      'tokenizer splits words',
      'apiKey: process.env.API_KEY',
      'postgres://app:${DB_PASS}@db/app',
      'const privateKey: Uint8Array;',
      'private_key: details.2,',
      'https://git@gitlab.acme-corp.cn/team/repo.git',
    ];
    for (const s of keep) {
      expect(Mask(s, opts({ secrets: true })).out, s).toBe(s);
    }
  });

  it('masks a URL password and leaves its host', () => {
    const s = 'postgres://app:s3cretPass@db.internal:5432/app';
    const r = Mask(s, opts({ secrets: true }));
    expect(r.n).toBe(1);
    expect(r.out).toContain('postgres://app:{{PASSWORD_');
    expect(r.out).toContain('@db.internal:5432/app');
  });

  it('masks assignments, quoted values and a bare key field', () => {
    expect(Mask('export OPENAI_API_KEY=sk-proj-abcdEFGH1234ijklMNOP5678qrst', opts({ secrets: true })).n).toBe(1);
    expect(Mask('DB_PASSWORD="hunter2hunter2x9"', opts({ secrets: true })).n).toBe(1);
    expect(Mask('{"key": "abcdefghij1234567890"}', opts({ secrets: true })).n).toBe(1);
    expect(Mask('secretName = "hunter2secret"', opts({ secrets: true })).n).toBe(1);
    // an id is never a value of its own, masked only as a credential in a field named for one
    expect(Mask('{"secret_id": "3f2b6c1e-8a4d-4f7e-9b1a-2c3d4e5f6a7b"}', opts({ secrets: true })).n).toBe(0);
    expect(Mask('{"refresh_token": "abcdefgh12345678"}', opts({ secrets: true })).n).toBe(1);
  });

  it('masks passwords and keys named in Chinese, Japanese and Korean', () => {
    expect(Mask('密码：786kih', opts({ secrets: true })).n).toBe(1);
    expect(Mask('密码是 hunter2', opts({ secrets: true })).n).toBe(1);
    expect(Mask('密钥为12231241', opts({ secrets: true })).n).toBe(1);
    expect(Mask('apikey 为 abc123XYZ', opts({ secrets: true })).n).toBe(1);
    expect(Mask('token 是 20261025', opts({ secrets: true })).n).toBe(1);
    // a size or a time is not a key
    expect(Mask('密钥为 2048 位', opts({ secrets: true })).n).toBe(0);
    expect(Mask('令牌 300000 毫秒', opts({ secrets: true })).n).toBe(0);
  });
});

describe('Mask: personal data', () => {
  it('needs Personal on for emails, phones, IDs and cards', () => {
    expect(Mask('mail me: jane.doe@acme.io', opts({ secrets: true })).n).toBe(0);
    const r = Mask('mail me: jane.doe@acme.io or 13812345678', opts({ secrets: true, personal: true }));
    expect(r.n).toBe(2);
    expect(r.out).not.toContain('jane.doe@acme.io');
    expect(r.out).not.toContain('13812345678');
  });

  it('exempts example domains, files and decorators', () => {
    const keep = [
      'user@example.com', 'xxx@Agents.md', 'see repo@CLAUDE.md and x@README.md',
      'x@pytest.fixture', 'def@pytest.mark.parametrize', 'conftest@pytest.mark.asyncio',
      '261020_14-16-11@2x.jpg', 'logo@3x.png', 'intro@2x.mp4', 'git@github.com',
    ];
    for (const s of keep) {
      expect(Mask(`look at ${s} now`, opts({ personal: true })).n, s).toBe(0);
    }
    const mask = [
      'rina.k@fastmail.com', 'dev@startup.io', 'ops@corp.example.co.uk', 'x@company.ai',
      'li.wei@qq.com', 'admin@build.local', 'ops@mail.corp', 'j@Gmail.COM',
    ];
    for (const s of mask) {
      const r = Mask(`mail ${s} today`, opts({ personal: true }));
      expect(r.n, s).toBe(1);
      expect(r.out).not.toContain(s);
    }
  });

  it('checks the Chinese ID, the Luhn digit and the phone bounds', () => {
    const r = Mask('id 11010519491231002X card 4111 1111 1111 1111', opts({ personal: true }));
    expect(r.n).toBe(2);
    expect(Mask('order 4111111111111112', opts({ personal: true })).n).toBe(0);
    expect(Mask('id 110105194912310021', opts({ personal: true })).n).toBe(0);
    // a piece of a decimal or a bare JSON number is not a phone
    expect(Mask('height 5.13800138000', opts({ personal: true })).n).toBe(0);
    expect(Mask('{"ts": 13800138000}', opts({ personal: true })).n).toBe(0);
    expect(Mask('{"phone": "13800138000"}', opts({ personal: true })).n).toBe(1);
    expect(Mask('call 13800138000, thanks', opts({ personal: true })).n).toBe(1);
  });

  it('turns each category on or off, defaulting as Magpie does', () => {
    const on = { ssn: true, passport: true, iban: true, birthday: true, mac: true, serial: true };
    expect(Mask('SSN 457-55-5462', opts({ personal: true })).n).toBe(1);
    expect(Mask('SSN 457-55-5462', opts({ personal: true, kinds: { ssn: false } })).n).toBe(0);
    expect(Mask('SSN 123-45-6789', opts({ personal: true })).n).toBe(0); // an example's
    expect(Mask('DOB: 1990-03-05', opts({ personal: true })).n).toBe(1);
    expect(Mask('1985-07-09', opts({ personal: true })).n).toBe(0); // a date alone is not a birthday
    // and one masked once is masked again wherever it appears later
    expect(Mask('1990-03-05', opts({ personal: true })).n).toBe(1);
    expect(Mask('passport no: AB1234567', opts({ personal: true })).n).toBe(1);
    expect(Mask('IBAN BE68 5390 0754 7034 THEN', opts({ personal: true })).out).toContain('{{IBAN_');
    expect(Mask('serial: SN-ABCDEF12', opts({ personal: true })).n).toBe(1);
    expect(Mask('MAC de:ad:be:ef:00:11', opts({ personal: true })).n).toBe(1);
    expect(Mask('MAC aa:bb:cc:dd:ee:ff', opts({ personal: true })).n).toBe(0);
    // off until turned on
    for (const [s, cat] of [
      ['/Users/wangyifan/projects', 'home'],
      ['ssh deploy@box17', 'userhost'],
      ['IP 47.98.123.45', 'ip'],
      ['s3://my-company-data/backup', 'bucket'],
    ] as const) {
      expect(Mask(s, opts({ personal: true })).n, `${s} off`).toBe(0);
      const r = Mask(s, opts({ personal: true, kinds: { [cat]: true } }));
      expect(r.n, `${s} on`).toBeGreaterThan(0);
    }
    for (const c of CATEGORIES) expect(typeof c.on).toBe('boolean');
    expect(Mask('IT 12', opts({ personal: true, kinds: { ...on } })).n).toBe(0);
  });

  it('respects what is not an address, bucket, host or serial example', () => {
    const o = opts({ personal: true, kinds: { ip: true, bucket: true, userhost: true, home: true } });
    expect(Mask('IP 203.0.113.9', o).n).toBe(0);
    expect(Mask('IP 8.8.8.8', o).n).toBe(0);
    expect(Mask('version 1.2.3.4', o).n).toBe(0);
    expect(Mask('s3://my-bucket/x', o).n).toBe(0);
    expect(Mask('hostname: localhost', o).n).toBe(0);
    expect(Mask('hostname: process.env.HOST', o).n).toBe(0);
    expect(Mask('/Users/Public/x', o).n).toBe(0);
  });

  it('masks JSON IDs nowhere and positive numbers only as strings', () => {
    expect(Mask('commit b855cfee9a1c3d4e5f60718293a4b5c6d7e8f901', opts({ secrets: true })).n).toBe(0);
    expect(Mask('3f2b6c1e-8a4d-4f7e-9b1a-2c3d4e5f6a7b', opts({ secrets: true, personal: true })).n).toBe(0);
    expect(Mask('{"phone":"13800138000"}', opts({ personal: true })).n).toBe(1);
  });
});

describe('Mask: words, user rules, allow, actions', () => {
  it('masks the user words, in any case where asked', () => {
    expect(Mask('Project Nightjar ships', opts({ secrets: true, words: ['Nightjar'] })).n).toBe(1);
    expect(Mask('NIGHTJAR and nightjar', opts({ words: ['Nightjar'], wordsAnyCase: true })).n).toBe(2);
    expect(Mask('NIGHTJAR and nightjar', opts({ words: ['Nightjar'] })).n).toBe(0);
  });

  it('masks with a user rule by prefix or pattern and names the kind', () => {
    const rules: UserRule[] = [
      { kind: 'acme ', prefix: 'acme_sk_' },
      { kind: 'svc key', regex: 'svc_[0-9]{8}' },
    ];
    const r = Mask('acme_sk_abcdefgh1234 and svc_12345678', opts({ secrets: true, rules }));
    expect(r.n).toBe(2);
    expect(r.out).toContain('{{ACME_');
    expect(r.out).toContain('{{SVC_KEY_');
    // user rules are secrets: not masked with secrets off
    expect(Mask('acme_sk_abcdefgh1234', opts({ secrets: false, rules })).n).toBe(0);
  });

  it('lets allowed values go as written, in any case', () => {
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    expect(Mask(`key ${key}`, opts({ secrets: true, allow: [key.toUpperCase()] })).n).toBe(0);
  });

  it('tells Hits with action and hint, and never the value', () => {
    const hits: Hit[] = [];
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    const r = Mask(`key ${key}`, opts({ secrets: true, seen: (h) => hits.push(h) }));
    expect(r.n).toBe(1);
    expect(hits).toHaveLength(1);
    expect(hits[0].kind).toBe('API_KEY');
    expect(hits[0].by).toBe(ByRule);
    expect(hits[0].placeholder).toMatch(PH);
    expect(hits[0].head).toBe('sk-');
    expect(hits[0].len).toBe(key.length);
    expect(hits[0].action).toBe('');
  });

  it('sends a warned kind as written and blocks a blocked one', () => {
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    const warned: Hit[] = [];
    const w = Mask(`key ${key}`, opts({ secrets: true, actions: { API_KEY: 'warn' }, seen: (h) => warned.push(h) }));
    expect(w.n).toBe(0);
    expect(w.out).toBe(`key ${key}`);
    expect(warned[0].action).toBe('warn');
    const blocked: Hit[] = [];
    const b = Mask(`key ${key}`, opts({ secrets: true, actions: { API_KEY: 'block' }, seen: (h) => blocked.push(h) }));
    expect(b.n).toBe(1);
    expect(blocked[0].action).toBe('block');
    expect(ActionWarn).toBe('warn');
    expect(ActionBlock).toBe('block');
  });

  it('checks user rules and normalises their kind', () => {
    expect(RuleKind(' my key ')).toBe('MY_KEY');
    expect(RuleKind('1abc')).toBe('CUSTOM_1ABC');
    expect(RuleKind('')).toBe('CUSTOM');
    expect(CheckRules([{ kind: 'x', prefix: 'acme_' }, { kind: 'x', prefix: 'acme_' }])).toHaveLength(1);
    expect(() => CheckRules([{ kind: 'x', prefix: 'ab' }])).toThrow(/prefix is 3 to 64/);
    expect(() => CheckRules([{ kind: 'x', prefix: 'a', regex: 'b' }])).toThrow(/not both/);
    expect(() => CheckRules([{ kind: 'x', regex: '(' }])).toThrow(/doesn't work/);
    expect(() => CheckRules([{ kind: 'x', regex: 'a*' }])).toThrow(/matches nothing/);
    expect(() => CheckRules(Array.from({ length: 33 }, (_, i) => ({ kind: `K${i}`, prefix: `pre${i}_` })))).toThrow(/at most 32/);
  });
});

describe('placeholders: stable, restored, preview, known', () => {
  it('gives the same value the same placeholder and round-trips', () => {
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    const a = Mask(`k=${key}`, opts({ secrets: true }));
    const b = Mask(`other ${key}`, opts({ secrets: true }));
    const pa = a.out.match(PH)?.[0];
    const pb = b.out.match(PH)?.[0];
    expect(pa).toBeTruthy();
    expect(pb).toBe(pa);
    expect(Restore(a.out, false)).toBe(`k=${key}`);
    expect(valueOf(pa!)).toBe(key);
    expect(tag('API_KEY', key)).toBe(pa);
    expect(heldValues()).toBeGreaterThan(0);
  });

  it('restores placeholders the model wrote loosely: spaces, a dropped brace, other case, no braces', () => {
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    const p = Mask(key, opts({ secrets: true })).out;
    const body = p.slice(2, -2);
    for (const variant of [p, `{{ ${body} }}`, `{${body}}`, `{{${body}}`, `${body}}}`, body, body.toLowerCase()]) {
      expect(Restore(`x ${variant} y`, false), variant).toBe(`x ${key} y`);
    }
    // a single brace alone belongs to the text and stays in front of the value
    expect(Restore(`{${body} y`, false)).toBe(`{${key} y`);
  });

  it('restores escaped values in JSON text', () => {
    const key = '-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----';
    const p = Mask(key, opts({ secrets: true })).out;
    expect(p).toMatch(PH);
    expect(Restore(p, true)).toBe(JSON.stringify(key).slice(1, -1));
  });

  it('previews without remembering', () => {
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    const out = Preview(`key ${key}`, opts({ secrets: true }));
    expect(out).toContain('{{API_KEY_');
    expect(heldValues()).toBe(0);
    expect(Restore(out, false)).toBe(out);
  });

  it('masks a value once masked wherever it appears later', () => {
    const s = 'DB_PASSWORD=hunter2pass';
    const first = Mask(s, opts({ secrets: true }));
    expect(first.out).toContain('{{SECRET_');
    const ph = first.out.slice(first.out.indexOf('{{'));
    // the vendor writes the placeholder in its own words, and the agent sends the value back
    const later = Mask(`the password is ${ph}; also hunter2pass appears bare`, opts({ secrets: true }));
    expect(later.n).toBe(1);
    expect(later.out).toContain(ph);
    expect(later.out).not.toContain('also hunter2pass');
    // a value known from another request is only masked when its kind is covered
    expect(Mask('hunter2pass appears', opts({ secrets: false, personal: false })).n).toBe(0);
  });

  it('reports a value as known and keeps personal kinds out of longer ids', () => {
    // a value a rule found in one request is masked bare in the next
    expect(Mask('DB_PASSWORD=hunter2pass', opts({ secrets: true })).n).toBe(1);
    const hits: Hit[] = [];
    const ahead = Mask('also hunter2pass appears', opts({ secrets: true, seen: (h) => hits.push(h) }));
    expect(ahead.n).toBe(1);
    expect(hits[0].by).toBe(ByKnown);
    expect(hits[0].kind).toBe('SECRET');
    const s = Mask('13800138000', opts({ personal: true }));
    expect(s.out).toMatch(/\{\{PHONE_/);
    // inside a longer number the known phone is not a value of its own
    expect(Mask('call 913800138000 now', opts({ personal: true })).n).toBe(0);
  });

  it('hints only the first character or a key prefix and length', () => {
    expect(hint('API_KEY', 'sk-proj-abcdef123456')).toEqual({ head: 'sk-', len: 20 });
    expect(hint('PHONE', '13800138000')).toEqual({ head: '1', len: 11 });
    expect(hint('X', 'a')).toEqual({ head: '', len: 1 });
  });

  it('finds user words as ByWord and the user rules as ByYours', () => {
    const hits: Hit[] = [];
    Mask('Nightjar acme_sk_abcdefgh1234', opts({
      words: ['Nightjar'],
      rules: [{ kind: 'ACME', prefix: 'acme_sk_' }],
      secrets: true,
      seen: (h) => hits.push(h),
    }));
    expect(hits.map((h) => h.by).sort()).toEqual([ByWord, ByYours]);
  });
});

describe('MaskJSON / RestoreJSON', () => {
  const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';

  it('masks strings, keeps ids/names/sealed values and restores exactly', () => {
    const body = '{"model":"sk-proj-notmasked-because-model-key","messages":[{"role":"user","content":[' +
      `{"type":"text","text":"key: ${key}\\nok"},` +
      `{"type":"thinking","thinking":"hm","signature":"${key}"}]}],"n":1,"stream":true}`;
    const r = MaskJSON(body, opts({ secrets: true }));
    expect(r.n).toBe(1);
    expect(r.out.split(key).length - 1).toBe(1);
    expect(r.out).toContain('"model":"sk-proj-notmasked-because-model-key"');
    expect(r.out).toContain('\\nok"');
    expect(() => JSON.parse(r.out)).not.toThrow();
    expect(RestoreJSON(r.out)).toBe(body);
  });

  it('leaves an untouched body exactly as it came, spacing and all', () => {
    const plain = '{ "a" : [1, 2.5e3, true, null, "xé"] }';
    const r = MaskJSON(plain, opts({ secrets: true }));
    expect(r.n).toBe(0);
    expect(r.out).toBe(plain);
  });

  it('does not mask inside tool definitions or schemas, only their descriptions', () => {
    const o = opts({ words: ['pd'], secrets: true, personal: true });
    const body = JSON.stringify({
      messages: [{ role: 'user', content: 'please pd this' }],
      tools: [{
        name: 't',
        description: 'update it after',
        input_schema: { type: 'object', properties: { mode: { type: 'string', enum: ['update', 'keep'] } }, required: ['mode'] },
      }],
      tool_choice: { type: 'tool', name: 't' },
      stream_options: { include_usage: true, reasoning_summary_delivery: 'sequential' },
    });
    const r = MaskJSON(body, o);
    const parsed = JSON.parse(r.out) as Record<string, unknown>;
    expect(JSON.stringify(parsed.tools)).toContain('"enum":["update","keep"]');
    expect(JSON.stringify(parsed.tools)).toContain('"required":["mode"]');
    // a description is the agent's words; a schema's enum and required list are structure
    expect(JSON.stringify(parsed.tools)).not.toContain('update it after');
    expect(JSON.stringify(parsed.tools)).toContain('{{TERM_');
    expect(JSON.stringify(parsed.stream_options)).toContain('"sequential"');
    expect(JSON.stringify(parsed.messages)).not.toContain('"please pd this"');
  });

  it('masks tool-call arguments without treating their keys as kept', () => {
    const body = JSON.stringify({
      messages: [{
        role: 'assistant',
        content: [{ type: 'tool_use', id: 'toolu_01XkP9qLm2VbT7wZ4nR8sYc3', name: 'run', input: { api_key: key, cmd: `echo ${key}` } }],
      }],
    });
    const r = MaskJSON(body, opts({ secrets: true }));
    expect(r.n).toBeGreaterThan(0);
    expect(r.out).not.toContain(key);
    expect(r.out).toContain('toolu_01XkP9qLm2VbT7wZ4nR8sYc3');
    expect(RestoreJSON(r.out)).toBe(body);
  });

  it('falls back to text masking for a body that is not JSON', () => {
    const r = MaskJSON(`key: ${key}`, opts({ secrets: true }));
    expect(r.n).toBe(1);
    expect(r.out).toMatch(PH);
  });
});

describe('stream restore', () => {
  const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';

  function sse(type: string, index: number, obj: Record<string, unknown>): string {
    return `event: ${type}\ndata: ${JSON.stringify({ type, index, ...obj })}\n\n`;
  }

  it('puts a placeholder split between events back together', () => {
    const masked = Mask(key, opts({ secrets: true })).out;
    const events = [
      sse('content_block_delta', 0, { delta: { type: 'text_delta', text: `use ${masked.slice(0, 5)}` } }),
      sse('content_block_delta', 0, { delta: { type: 'text_delta', text: masked.slice(5, 12) } }),
      sse('content_block_delta', 0, { delta: { type: 'text_delta', text: `${masked.slice(12)} now {` } }),
      sse('content_block_stop', 0, {}),
      sse('content_block_delta', 1, { delta: { type: 'input_json_delta', partial_json: `{"cmd":"echo ${masked.slice(0, 10)}` } }),
      sse('content_block_delta', 1, { delta: { type: 'input_json_delta', partial_json: `${masked.slice(10)}"}` } }),
      'data: [DONE]\n\n',
    ].join('');
    const restorer = createStreamRestorer();
    let out = '';
    for (let i = 0; i < events.length; i += 7) out += restorer.push(events.slice(i, i + 7));
    out += restorer.finish();
    let text = '';
    let json = '';
    for (const ev of out.split('\n\n')) {
      const m = ev.match(/^data: (.*)$/m);
      if (!m || m[1] === '[DONE]') continue;
      const data = JSON.parse(m[1]) as { delta?: { text?: string; partial_json?: string } };
      text += data.delta?.text ?? '';
      json += data.delta?.partial_json ?? '';
    }
    expect(text).toBe(`use ${key} now {`);
    expect(json).toBe(`{"cmd":"echo ${key}"}`);
    expect(restorer.putCounts().size).toBeGreaterThan(0);
  });

  it('passes keepalive comments and unrelated events through unchanged', () => {
    const masked = Mask(key, opts({ secrets: true })).out;
    const restorer = createStreamRestorer();
    const out = restorer.push(': keepalive\n\n') + restorer.push(sse('ping', 0, {})) + restorer.push(sse('content_block_delta', 0, { delta: { text: masked } })) + restorer.finish();
    expect(out.startsWith(': keepalive\n\n')).toBe(true);
    expect(out).toContain(`"text":"${key}"`);
  });

  it('flushes a held event unchanged when the stream ends', () => {
    const restorer = createStreamRestorer();
    const partial = sse('content_block_delta', 0, { delta: { text: 'ends with {{API_KEY_ab' } });
    const out = restorer.push(partial) + restorer.finish();
    expect(out).toBe(partial);
  });
});

describe('scrub (logs, debug traces)', () => {
  it('takes secrets and personal data out for good', () => {
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    const s = Scrub(`Authorization ${key} mail a@b.com`);
    expect(s).not.toContain(key);
    expect(s).toContain('[REDACTED:API_KEY]');
    expect(s).not.toContain('a@b.com');
    expect(s).toContain('[REDACTED:EMAIL]');
  });

  it('scrubs an email followed by sentence punctuation', () => {
    const email = 'rina.k' + '@' + 'fastmail.com';
    const s = `contact ${email}.`;
    const out = Scrub(s);
    expect(out).not.toContain(email);
    expect(out).toContain('[REDACTED:EMAIL].');
  });

  it('scrubs a JSON body string by string and a field named for a secret wholly', () => {
    const body = JSON.stringify({ api_key: 'whatever it is', note: 'key sk-proj-abcdEFGH1234ijklMNOP5678qrst', data: 'data:image/png;base64,AAAA' });
    const out = ScrubJSON(body);
    const parsed = JSON.parse(out) as Record<string, string>;
    expect(parsed.api_key).toBe('[REDACTED]');
    expect(parsed.note).toContain('[REDACTED:API_KEY]');
    expect(parsed.data).toBe('data:image/png;base64,AAAA');
  });

  it('scrubs an SSE stream event by event', () => {
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    const body = `data: {"a":"${key}","b":1}\n\nevent: x\ndata: {"text":"${key}"}\n\n`;
    const out = ScrubJSON(body);
    expect(out).not.toContain(key);
    expect(out).toContain('event: x');
  });

  it('scrubs a header named for a secret or with a bearer value', () => {
    expect(ScrubHeader('Authorization', 'Bearer abcdefghij')).toBe('[REDACTED]');
    expect(ScrubHeader('x-api-key', 'anything')).toBe('[REDACTED]');
    expect(ScrubHeader('X-Note', 'the key sk-proj-abcdEFGH1234ijklMNOP5678qrst')).toContain('[REDACTED:API_KEY]');
  });
});
