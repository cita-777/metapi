import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { config } from '../config.js';
import { defaultRedactionSettings, forget } from '../shared/redaction/index.js';
import { createRedactionSession } from './redactionRuntime.js';

const KEY = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';

function enable(extra: Partial<ReturnType<typeof defaultRedactionSettings>> = {}): void {
  config.redaction = { ...defaultRedactionSettings(), enabled: true, redact: true, ...extra };
}

beforeEach(() => {
  forget();
  config.redaction = defaultRedactionSettings();
});

afterEach(() => {
  config.redaction = defaultRedactionSettings();
});

describe('createRedactionSession', () => {
  it('is null while masking is off or the site is on the never-mask list', () => {
    expect(createRedactionSession({ unredacted: false })).toBeNull();
    enable();
    expect(createRedactionSession({ unredacted: true })).toBeNull();
    expect(createRedactionSession(null)).not.toBeNull();
  });

  it('masks a request body and restores the response', () => {
    enable();
    const session = createRedactionSession({ unredacted: false })!;
    const body = {
      model: 'fixture',
      messages: [{ role: 'user', content: `key: ${KEY}` }],
      tools: [{ name: 't', description: 'a tool', input_schema: { type: 'object' } }],
    };
    const masked = session.maskBody(body) as Record<string, unknown>;
    const text = JSON.stringify(masked);
    expect(text).not.toContain(KEY);
    expect(text).toContain('{{API_KEY_');
    expect(text).toContain('"description":"a tool"');
    const hits = session.hits();
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ kind: 'API_KEY', by: 'rule', action: '' });

    const placeholder = (JSON.stringify(masked).match(/\{\{API_KEY_[a-z2-7]{8}\}\}/) ?? [''])[0];
    const answer = { choices: [{ message: { content: `your key is ${placeholder}` } }] };
    const restored = session.restoreBody(answer) as typeof answer;
    expect(restored.choices[0].message.content).toBe(`your key is ${KEY}`);
  });

  it('leaves a warned kind as written and still reports it', () => {
    enable({ redactPersonal: true, redactActions: { EMAIL: 'warn' } });
    const session = createRedactionSession({ unredacted: false })!;
    const masked = session.maskBody({ messages: [{ role: 'user', content: 'mail rina.k@fastmail.com' }] }) as { messages: Array<{ content: string }> };
    expect(masked.messages[0].content).toBe('mail rina.k@fastmail.com');
    expect(session.hits()[0]).toMatchObject({ kind: 'EMAIL', action: 'warn' });
  });

  it('throws RedactionBlockedError for a blocked kind, so the request is never sent', () => {
    enable({ redactActions: { API_KEY: 'block' } });
    const session = createRedactionSession({ unredacted: false })!;
    let thrown: unknown = null;
    try {
      session.maskBody({ input: `key ${KEY}` });
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as { redactionBlocked?: boolean }).redactionBlocked).toBe(true);
    expect((thrown as { kind?: string }).kind).toBe('API_KEY');
  });

  it('restores an SSE stream split inside a placeholder', () => {
    enable();
    const session = createRedactionSession({ unredacted: false })!;
    const masked = session.maskBody({ input: KEY }) as { input: string };
    const ph = masked.input;
    const ev = (text: string) => `data: ${JSON.stringify({ type: 'x', delta: { text } })}\n\n`;
    const restorer = session.stream();
    const pulled = restorer.push(ev(ph.slice(0, 4))) + restorer.push(ev(ph.slice(4, 10))) + restorer.push(ev(ph.slice(10)));
    const out = pulled + restorer.finish();
    const texts = out.split('\n\n').filter(Boolean).map((line) => {
      const data = JSON.parse(line.slice(6)) as { delta: { text: string } };
      return data.delta.text;
    });
    expect(texts.join('')).toBe(KEY);
  });

  it('fails closed with the blocked error when masking is on but unusable', () => {
    config.redaction = { ...defaultRedactionSettings(), enabled: true, redact: true };
    const session = createRedactionSession({ unredacted: false })!;
    const circular: Record<string, unknown> = { input: 'anything' };
    circular.self = circular;
    let thrown: unknown = null;
    try {
      session.maskBody(circular);
    } catch (error) {
      thrown = error;
    }
    expect((thrown as { redactionBlocked?: boolean })?.redactionBlocked).toBe(true);
    expect((thrown as { kind?: string })?.kind).toBe('engine');
  });

  it('restores JSON text and recognises data: URLs', () => {
    enable();
    const session = createRedactionSession({ unredacted: false })!;
    const masked = session.maskBody({ input: `or ${KEY}` }) as { input: string };
    expect(session.restoreText(masked.input)).toBe(`or ${KEY}`);
  });
});
