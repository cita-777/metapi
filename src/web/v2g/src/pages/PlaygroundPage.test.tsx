// @vitest-environment jsdom
import { rpc } from '@/testing/routeRpc';
import { useState } from 'react';
import { taskStream } from '../../../test-utils/taskEvents';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { chooseOption, copied, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { channel, downstreamKey, route } from '@/testing/records';
import type { MarketplaceModel } from '../../../api';
import PlaygroundPage from './PlaygroundPage';

setupPageTests();

function model(name: string, value: Partial<MarketplaceModel> = {}): MarketplaceModel {
  return {
    name,
    accountCount: 1,
    tokenCount: 0,
    avgLatency: null,
    successRate: null,
    description: null,
    tags: [],
    supportedEndpointTypes: [],
    pricingSources: [],
    accounts: [
      {
        id: 1,
        site: '站点 1',
        status: 'active',
        siteStatus: 'active',
        username: 'user-1',
        latency: null,
        unitCost: null,
        balance: null,
        available: true,
        tokens: [],
      },
    ],
    ...value,
  };
}

const frame = (payload: unknown) => 'data: ' + JSON.stringify({ type: 'event', payload }) + '\n\n';
const sse = (...events: unknown[]) =>
  taskStream(...events.map(frame), 'data: {"type":"end","status":"succeeded"}\n\n');
const outcome = (result: unknown) => ({ status: 'succeeded', result });
const answer = (content: string) => sse({ choices: [{ delta: { content } }] });

function serve(routes: Record<string, unknown> = {}) {
  server.on({
    'GET /api/trpc/catalog.models': { models: [model('chat-model'), model('text-embedding-3')], meta: {} },
    'GET /api/trpc/routes.list': rpc([]),
    'GET /api/trpc/downstreamKeys.list': [],
    'POST /api/trpc/playground.stream': () => answer('收到'),
    ...routes,
  });
}

interface SentBody {
  method: string;
  path: string;
  requestKind: string;
  stream?: boolean;
  jobMode?: boolean;
  rawJsonText?: string;
  downstreamKeyId?: number;
  forcedChannelId?: number;
  multipartFields?: Record<string, string>;
  multipartFiles?: { field: string; name: string }[];
  jsonBody: { messages: { role: string; content: unknown }[] } & Record<string, unknown>;
}
const sent = (path = 'POST /api/trpc/playground.stream') =>
  server.requests(path).map((request) => request.body as SentBody);

const input = () => screen.getByRole<HTMLTextAreaElement>('textbox', { name: '输入消息' });
/** 接口视图里也有一个“发送”，只取输入框旁边的这个。 */
const sendButton = () =>
  within(input().closest('form')!).getByRole<HTMLButtonElement>('button', { name: '发送' });
/** 默认模型填好之后，示例才可以点。 */
const ready = () =>
  waitFor(() =>
    expect(
      screen.getByRole<HTMLButtonElement>('button', { name: '写一个 TypeScript 防抖函数' }).disabled,
    ).toBe(false),
  );
function ask(text: string) {
  fireEvent.change(input(), { target: { value: text } });
  fireEvent.keyDown(input(), { key: 'Enter' });
}
const idle = () => waitFor(() => expect(screen.queryByRole('button', { name: '停止生成' })).toBeNull());

describe('对话', () => {
  it('回车发送并清空输入框，请求用默认的对话模型，没填的参数不带上', async () => {
    serve();
    renderPage(<PlaygroundPage />);
    await ready();
    ask('你好');
    expect(await screen.findByText('收到')).toBeTruthy();
    expect(input().value).toBe('');
    const [request] = sent();
    expect(request!.jsonBody).toMatchObject({
      model: 'chat-model',
      messages: [{ role: 'user', content: '你好' }],
    });
    for (const key of ['temperature', 'top_p', 'max_tokens', 'seed', 'frequency_penalty'])
      expect(request!.jsonBody).not.toHaveProperty(key);
  });

  it('输入法选词和 Shift+回车都不发送，空白内容不能发送', async () => {
    serve();
    renderPage(<PlaygroundPage />);
    await ready();
    fireEvent.change(input(), { target: { value: 'ni hao' } });
    fireEvent.keyDown(input(), { key: 'Enter', isComposing: true });
    fireEvent.keyDown(input(), { key: 'Enter', keyCode: 229 });
    fireEvent.keyDown(input(), { key: 'Enter', shiftKey: true });
    expect(input().value).toBe('ni hao');
    fireEvent.change(input(), { target: { value: '   ' } });
    expect(sendButton().disabled).toBe(true);
    expect(server.writes()).toEqual([]);
  });

  it('点示例直接发送', async () => {
    serve();
    renderPage(<PlaygroundPage />);
    await ready();
    fireEvent.click(screen.getByRole('button', { name: '写一个 TypeScript 防抖函数' }));
    expect(await screen.findByText('收到')).toBeTruthy();
    expect(sent()[0]!.jsonBody.messages).toEqual([
      { role: 'user', content: '写一个 TypeScript 防抖函数' },
    ]);
  });

  it('停止后留下已经收到的内容，之后到达的不再显示', async () => {
    let stream!: ReadableStreamDefaultController<Uint8Array>;
    const push = (content: string) =>
      stream.enqueue(
        new TextEncoder().encode(frame({ choices: [{ delta: { content } }] })),
      );
    serve({
      'POST /api/trpc/playground.stream': () =>
        new Response(new ReadableStream<Uint8Array>({ start: (controller) => void (stream = controller) }), {
          headers: { 'content-type': 'text/event-stream' },
        }),
    });
    renderPage(<PlaygroundPage />);
    await ready();
    ask('讲个长故事');
    await waitFor(() => expect(stream).toBeTruthy());
    push('从前');
    expect(await screen.findByText('从前')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '停止生成' }));
    push('有座山');
    stream.close();
    expect(await screen.findByText('已停止')).toBeTruthy();
    expect(screen.getByText('从前')).toBeTruthy();
    expect(screen.queryByText(/有座山/)).toBeNull();
  });

  it('失败的原因写在回复里；重试不动输入框，失败的回复不带进请求', async () => {
    let failed = true;
    serve({
      'POST /api/trpc/playground.stream': () =>
        failed ? sse({ error: { message: 'No available channels for this model' } }) : answer('好了'),
    });
    renderPage(<PlaygroundPage />);
    await ready();
    ask('第一次');
    expect((await screen.findByRole('alert')).textContent).toContain('这个模型现在没有可用的通道');
    fireEvent.change(input(), { target: { value: '写到一半' } });
    failed = false;
    fireEvent.click(screen.getByRole('button', { name: '重试' }));
    expect(await screen.findByText('好了')).toBeTruthy();
    expect(input().value).toBe('写到一半');
    expect(sent()[1]!.jsonBody.messages).toEqual([{ role: 'user', content: '第一次' }]);
  });

  it('思考过程默认收起，不带进下一次请求', async () => {
    serve({
      'POST /api/trpc/playground.stream': () =>
        sse(
          { choices: [{ delta: { reasoning_content: '先想一想' } }] },
          { choices: [{ delta: { content: '答案' } }] },
        ),
    });
    renderPage(<PlaygroundPage />);
    await ready();
    ask('问题');
    expect(await screen.findByText('答案')).toBeTruthy();
    expect(screen.queryByText('先想一想')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '思考过程' }));
    expect(await screen.findByText('先想一想')).toBeTruthy();
    await idle();
    ask('继续');
    await waitFor(() => expect(sent()).toHaveLength(2));
    expect(sent()[1]!.jsonBody.messages).toEqual([
      { role: 'user', content: '问题' },
      { role: 'assistant', content: '答案' },
      { role: 'user', content: '继续' },
    ]);
    await idle();
  });

  it('修改前面的提问后重新发送，后面的对话跟着重来', async () => {
    let count = 0;
    serve({ 'POST /api/trpc/playground.stream': () => answer(`回复 ${(count += 1)}`) });
    renderPage(<PlaygroundPage />);
    await ready();
    ask('问题一');
    await screen.findByText('回复 1');
    await idle();
    ask('问题二');
    await screen.findByText('回复 2');
    await idle();
    fireEvent.click(screen.getAllByRole('button', { name: '修改消息' })[0]!);
    const editor = screen.getByRole<HTMLTextAreaElement>('textbox', { name: '修改消息' });
    expect(editor.value).toBe('问题一');
    fireEvent.change(editor, { target: { value: '换个问题' } });
    fireEvent.click(screen.getByRole('button', { name: '重新发送' }));
    expect(await screen.findByText('回复 3')).toBeTruthy();
    expect(screen.getByText('换个问题')).toBeTruthy();
    for (const old of ['问题一', '问题二', '回复 1', '回复 2']) expect(screen.queryByText(old)).toBeNull();
    expect(sent()[2]!.jsonBody.messages).toEqual([{ role: 'user', content: '换个问题' }]);
  });

  it('按 Esc 放弃修改，原来的提问不变', async () => {
    serve();
    renderPage(<PlaygroundPage />);
    await ready();
    ask('原来的');
    await screen.findByText('收到');
    await idle();
    fireEvent.click(screen.getByRole('button', { name: '修改消息' }));
    const editor = screen.getByRole('textbox', { name: '修改消息' });
    fireEvent.change(editor, { target: { value: '改过的' } });
    // 取消输入法候选时不关闭。
    fireEvent.keyDown(editor, { key: 'Escape', isComposing: true });
    expect(screen.getByRole<HTMLTextAreaElement>('textbox', { name: '修改消息' }).value).toBe('改过的');
    fireEvent.keyDown(editor, { key: 'Escape' });
    expect(screen.getByText('原来的')).toBeTruthy();
    expect(screen.queryByText('改过的')).toBeNull();
    expect(sent()).toHaveLength(1);
  });

  it('删除一轮对话后，下一次请求不再带上它', async () => {
    serve();
    renderPage(<PlaygroundPage />);
    await ready();
    ask('不要的');
    await screen.findByText('收到');
    await idle();
    fireEvent.click(screen.getByRole('button', { name: '删除这一轮' }));
    expect(screen.queryByText('收到')).toBeNull();
    ask('新的');
    await screen.findByText('收到');
    expect(sent()[1]!.jsonBody.messages).toEqual([{ role: 'user', content: '新的' }]);
  });

  it('复制回复，并写出这次的用量', async () => {
    serve({
      'POST /api/trpc/playground.stream': () =>
        sse(
          { choices: [{ delta: { content: '收到' } }] },
          { usage: { prompt_tokens: 12, completion_tokens: 3, total_tokens: 15 } },
        ),
    });
    renderPage(<PlaygroundPage />);
    await ready();
    ask('你好');
    const usage = await screen.findByRole('link', { name: '输入 12，输出 3 Token' });
    expect(usage.getAttribute('href')).toBe('/logs?q=chat-model');
    fireEvent.click(screen.getByRole('button', { name: '复制回复' }));
    await waitFor(() => expect(copied()).toEqual(['收到']));
  });

  it('附件还在读取时不能发送，读完再发', async () => {
    let finish = () => {};
    vi.stubGlobal(
      'FileReader',
      class {
        result = 'data:image/png;base64,AA';
        onload = () => {};
        readAsDataURL() {
          finish = () => this.onload();
        }
      },
    );
    serve({ 'POST /api/trpc/playground.run': outcome({ id: 'file-1' }) });
    renderPage(<PlaygroundPage />);
    await ready();
    fireEvent.change(input(), { target: { value: '看图' } });
    fireEvent.change(screen.getByLabelText('添加附件', { selector: 'input' }), {
      target: { files: [new File(['png'], '图.png', { type: 'image/png' })] },
    });
    expect(sendButton().disabled).toBe(true);
    fireEvent.keyDown(input(), { key: 'Enter' });
    expect(server.writes()).toEqual([]);
    finish();
    await waitFor(() => expect(sendButton().disabled).toBe(false));
    fireEvent.click(sendButton());
    await screen.findByText('收到');
    expect(JSON.stringify(sent()[0]!.jsonBody.messages)).toContain('file-1');
  });

  it('换了密钥后重新上传附件，密钥没变时不重复上传', async () => {
    let count = 0;
    serve({
      'GET /api/trpc/downstreamKeys.list': [downstreamKey({ id: 3, name: '命令行' })],
      'POST /api/trpc/playground.run': () => outcome({ id: `file-${(count += 1)}` }),
    });
    renderPage(<PlaygroundPage />);
    await ready();
    fireEvent.change(screen.getByLabelText('添加附件', { selector: 'input' }), {
      target: { files: [new File(['png'], '图.png', { type: 'image/png' })] },
    });
    await screen.findByRole('button', { name: '移除 图.png' });
    ask('一');
    await screen.findByText('收到');
    await idle();
    ask('二');
    await waitFor(() => expect(sent()).toHaveLength(2));
    await idle();
    expect(sent('POST /api/trpc/playground.run')).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: '参数' }));
    fireEvent.click(
      within(screen.getByRole('complementary', { name: '参数' })).getByRole('button', { name: '高级设置' }),
    );
    await chooseOption('下游密钥', '命令行');
    ask('三');
    await waitFor(() => expect(sent()).toHaveLength(3));
    await idle();
    expect(sent('POST /api/trpc/playground.run').map((upload) => upload.downstreamKeyId)).toEqual([undefined, 3]);
    const messages = JSON.stringify(sent()[2]!.jsonBody.messages);
    expect(messages).toContain('file-2');
    expect(messages).not.toContain('file-1');
  });

  it('点示例不影响写了一半的内容', async () => {
    serve();
    renderPage(<PlaygroundPage />);
    await ready();
    fireEvent.change(input(), { target: { value: '写了一半' } });
    fireEvent.click(screen.getByRole('button', { name: '写一个 TypeScript 防抖函数' }));
    await screen.findByText('收到');
    expect(input().value).toBe('写了一半');
  });

  function Pages() {
    const [away, setAway] = useState(false);
    return (
      <>
        <button onClick={() => setAway(!away)}>换页面</button>
        {!away && <PlaygroundPage />}
      </>
    );
  }
  const switchPage = () => fireEvent.click(screen.getByRole('button', { name: '换页面' }));

  it('从带模型的地址进来，离开再返回时对话还在', async () => {
    serve();
    const view = renderPage(<Pages />, { path: '/playground?model=gpt-from-link' });
    await ready();
    expect(view.address()).toBe('/playground');
    ask('记住我');
    await screen.findByText('收到');
    await idle();
    switchPage();
    switchPage();
    expect(screen.getByText('记住我')).toBeTruthy();
    ask('继续');
    await waitFor(() => expect(sent()).toHaveLength(2));
    expect(sent()[1]!.jsonBody.model).toBe('gpt-from-link');
    await idle();
  });

  it('返回后数据还没读到就发送，仍然走指定的通道；读到后已经没有的不再使用', async () => {
    const routes = [route({ id: 5, modelPattern: 'chat-*', channels: [channel({ id: 7 })] })];
    serve({ 'GET /api/trpc/routes.list': rpc(routes) });
    renderPage(<Pages />);
    await ready();
    fireEvent.click(screen.getByRole('button', { name: '参数' }));
    fireEvent.click(
      within(screen.getByRole('complementary', { name: '参数' })).getByRole('button', { name: '高级设置' }),
    );
    await chooseOption('指定通道', /user-7/);
    switchPage();
    let load = (_routes: unknown[]) => {};
    server.on({ 'GET /api/trpc/routes.list': async () => rpc(await new Promise((resolve) => (load = resolve))) });
    switchPage();
    ask('一');
    await screen.findByText('收到');
    await idle();
    expect(sent()[0]!.forcedChannelId).toBe(7);
    load([]);
    await waitFor(() => expect(screen.queryByRole('button', { name: '参数，已修改' })).toBeNull());
    ask('二');
    await waitFor(() => expect(sent()).toHaveLength(2));
    expect(sent()[1]).not.toHaveProperty('forcedChannelId');
    await idle();
  });

  it('离开再回来，对话和没发出去的内容还在；清空后回到开始', async () => {
    serve();
    renderPage(<Pages />);
    await ready();
    ask('记住我');
    await screen.findByText('收到');
    await idle();
    fireEvent.change(input(), { target: { value: '草稿' } });
    fireEvent.click(screen.getByRole('button', { name: '换页面' }));
    expect(screen.queryByText('记住我')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '换页面' }));
    expect(screen.getByText('记住我')).toBeTruthy();
    expect(screen.getByText('收到')).toBeTruthy();
    expect(input().value).toBe('草稿');
    fireEvent.click(screen.getByRole('button', { name: '清空会话' }));
    expect(screen.queryByText('记住我')).toBeNull();
    await ready();
  });

  it('重新登录后不带出之前的对话', async () => {
    // 上一条测试留下的对话属于已经退出的会话。
    serve();
    renderPage(<PlaygroundPage />);
    await ready();
    expect(screen.queryByText('记住我')).toBeNull();
    expect(input().value).toBe('');
  });

  it('附件先上传再随消息发送，移除的不上传', async () => {
    serve({ 'POST /api/trpc/playground.run': outcome({ id: 'file-2' }) });
    renderPage(<PlaygroundPage />);
    await ready();
    const picker = screen.getByLabelText('添加附件', { selector: 'input' });
    const png = (name: string) => new File(['png'], name, { type: 'image/png' });
    fireEvent.change(picker, { target: { files: [png('一.png'), png('二.png')] } });
    fireEvent.click(await screen.findByRole('button', { name: '移除 一.png' }));
    fireEvent.click(sendButton());
    expect(await screen.findByText('收到')).toBeTruthy();
    expect(screen.getByText('二.png')).toBeTruthy();
    const uploads = sent('POST /api/trpc/playground.run');
    expect(uploads.map((upload) => [upload.path, upload.multipartFiles?.map((file) => file.name)])).toEqual([
      ['/v1/files', ['二.png']],
    ]);
    expect(JSON.stringify(sent()[0]!.jsonBody.messages)).toContain('file-2');
  });
});

describe('入口', () => {
  it('地址里带模型时直接选好', async () => {
    serve();
    renderPage(<PlaygroundPage />, { path: '/playground?model=gpt-from-link' });
    await ready();
    ask('你好');
    await screen.findByText('收到');
    expect(sent()[0]!.jsonBody.model).toBe('gpt-from-link');
  });

  it('手机上模型选择只显示斜杠后的名称，发送仍用完整模型名', async () => {
    serve({
      'GET /api/trpc/catalog.models': { models: [model('openai/gpt-6-astra')], meta: {} },
    });
    renderPage(<PlaygroundPage />, { width: 390 });
    await ready();
    const picker = within(input().closest('form')!).getByRole<HTMLInputElement>('combobox', {
      name: '选择目标模型',
    });
    expect(picker.placeholder).toBe('gpt-6-astra');
    expect(picker.title).toBe('openai/gpt-6-astra');
    ask('你好');
    await screen.findByText('收到');
    expect(sent()[0]!.jsonBody.model).toBe('openai/gpt-6-astra');
  });

  it('从日志进来时说明对话内容要重新输入', async () => {
    serve();
    renderPage(<PlaygroundPage />, { path: '/playground?model=chat-model&fromLog=9' });
    expect(await screen.findByText(/日志不保存对话内容/)).toBeTruthy();
    await ready();
  });

  it('一个模型都没有时给出添加连接的入口', async () => {
    serve({ 'GET /api/trpc/catalog.models': { models: [], meta: {} } });
    renderPage(<PlaygroundPage />);
    expect(await screen.findByText('还没有可以调用的模型')).toBeTruthy();
    expect(screen.getByText('添加连接').closest('a')?.getAttribute('href')).toContain('/sites');
  });

  it('读不到模型时说明原因，可以重试', async () => {
    serve({ 'GET /api/trpc/catalog.models': reply(500, { message: '服务暂时不可用' }) });
    renderPage(<PlaygroundPage />);
    expect((await screen.findByRole('alert')).textContent).toContain('服务暂时不可用');
    serve();
    fireEvent.click(screen.getByRole('button', { name: '重试' }));
    await ready();
  });
});

describe('参数', () => {
  it('填过的参数随请求发送，恢复默认后不再带上', async () => {
    serve();
    renderPage(<PlaygroundPage />);
    await ready();
    fireEvent.click(screen.getByRole('button', { name: '参数' }));
    fireEvent.change(screen.getByLabelText('采样温度'), { target: { value: '0.4' } });
    ask('一');
    await screen.findByText('收到');
    await idle();
    expect(sent()[0]!.jsonBody.temperature).toBe(0.4);
    fireEvent.click(screen.getByRole('button', { name: '恢复默认' }));
    ask('二');
    await waitFor(() => expect(sent()).toHaveLength(2));
    expect(sent()[1]!.jsonBody).not.toHaveProperty('temperature');
    await idle();
  });
});

describe('高级设置', () => {
  beforeEach(async () => {
    serve({
      'GET /api/trpc/routes.list': rpc([route({ id: 5, modelPattern: 'chat-*', channels: [channel({ id: 7 })] })]),
      'GET /api/trpc/downstreamKeys.list': [
        downstreamKey({ id: 3, name: '命令行' }),
        downstreamKey({ id: 4, name: '旧密钥', enabled: false }),
      ],
    });
    renderPage(<PlaygroundPage />);
    await ready();
    fireEvent.click(screen.getByRole('button', { name: '参数' }));
    fireEvent.click(
      within(screen.getByRole('complementary', { name: '参数' })).getByRole('button', { name: '高级设置' }),
    );
  });

  it('密钥和通道只能选一个', async () => {
    await chooseOption('下游密钥', '命令行');
    ask('一');
    await screen.findByText('收到');
    await idle();
    expect(sent()[0]).toMatchObject({ downstreamKeyId: 3 });
    expect(sent()[0]).not.toHaveProperty('forcedChannelId');
    await chooseOption('指定通道', /user-7/);
    ask('二');
    await waitFor(() => expect(sent()).toHaveLength(2));
    expect(sent()[1]).toMatchObject({ forcedChannelId: 7 });
    expect(sent()[1]).not.toHaveProperty('downstreamKeyId');
    await idle();
  });

  it('下游密钥不列出停用项', async () => {
    fireEvent.click(screen.getByRole('combobox', { name: '下游密钥' }));
    await screen.findByRole('option', { name: '命令行' });
    expect(screen.queryByRole('option', { name: '旧密钥' })).toBeNull();
  });
});

describe('接口', () => {
  const openBench = async () => {
    renderPage(<PlaygroundPage />);
    await ready();
    fireEvent.click(screen.getByRole('button', { name: '接口' }));
  };
  const body = () => screen.getByRole<HTMLTextAreaElement>('textbox', { name: /请求正文/ });
  const submit = (name = '发送') =>
    screen
      .getAllByRole<HTMLButtonElement>('button', { name })
      .find((button) => button.type === 'submit' && button.textContent === name)!;
  const result = () => within(screen.getByRole('region', { name: '响应' }));

  it('来回切换视图，两边填的内容都还在', async () => {
    serve();
    await openBench();
    fireEvent.change(body(), { target: { value: '{"model":"m","input":"保留"}' } });
    fireEvent.click(screen.getByRole('button', { name: '对话' }));
    fireEvent.change(input(), { target: { value: '也保留' } });
    fireEvent.click(screen.getByRole('button', { name: '接口' }));
    expect(body().value).toContain('保留');
    expect(input().value).toBe('也保留');
  });

  it('正文不是有效的 JSON 时不能发送，可以恢复模板', async () => {
    serve({ 'POST /api/trpc/playground.run': outcome({ id: 'resp-1' }) });
    await openBench();
    fireEvent.change(body(), { target: { value: '{"model":' } });
    expect(screen.getByText('不是有效的 JSON 对象')).toBeTruthy();
    expect(submit().disabled).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: '恢复模板' }));
    fireEvent.click(submit());
    expect(await result().findByText(/resp-1/)).toBeTruthy();
    const [request] = sent('POST /api/trpc/playground.run');
    expect(request).toMatchObject({ method: 'POST', path: '/v1/responses', requestKind: 'json' });
    expect(JSON.parse(request!.rawJsonText!)).toEqual({ model: 'chat-model', input: '你好' });
  });

  it('GET 请求不带正文，之前选过格式也一样', async () => {
    serve({ 'POST /api/trpc/playground.run': outcome({ ok: true }) });
    await openBench();
    fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
    fireEvent.click(await screen.findByRole('button', { name: 'JSON' }));
    await chooseOption('HTTP 方法', 'GET');
    expect(screen.queryByRole('textbox', { name: /请求正文/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'JSON' })).toBeNull();
    fireEvent.change(screen.getByRole('textbox', { name: '请求路径' }), {
      target: { value: '/v1/models' },
    });
    fireEvent.click(submit());
    await waitFor(() => expect(sent('POST /api/trpc/playground.run')).toHaveLength(1));
    expect(sent('POST /api/trpc/playground.run')[0]).toMatchObject({
      method: 'GET',
      path: '/v1/models',
      requestKind: 'empty',
    });
    await result().findByText(/true/);
  });

  it('失败时写出上游的原因', async () => {
    serve({ 'POST /api/trpc/playground.run': reply(502, { message: 'Upstream returned HTTP 429: too many requests' }) });
    await openBench();
    fireEvent.click(submit());
    expect((await result().findByRole('alert')).textContent).toBe('上游返回 HTTP 429：请求过于频繁，触发限流，请稍后重试');
  });

  it('上传文件以表单发送，成功后可以接着下载', async () => {
    serve({ 'POST /api/trpc/playground.run': outcome({ id: 'file-9' }) });
    await openBench();
    fireEvent.click(screen.getByRole('tab', { name: '上传文件' }));
    expect(submit().disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('选择文件', { selector: 'input' }), {
      target: { files: [new File(['a'], 'a.txt', { type: 'text/plain' })] },
    });
    await screen.findByText('a.txt');
    fireEvent.click(submit());
    fireEvent.click(await screen.findByRole('button', { name: '下载这个文件' }));
    expect(screen.getByRole<HTMLInputElement>('textbox', { name: '文件 ID' }).value).toBe('file-9');
    expect(sent('POST /api/trpc/playground.run')[0]).toMatchObject({
      path: '/v1/files',
      requestKind: 'multipart',
      multipartFields: { purpose: 'assistants' },
      multipartFiles: [{ field: 'file', name: 'a.txt' }],
    });
  });

  it('视频可以查询，也可以删除', async () => {
    serve({ 'POST /api/trpc/playground.run': outcome({ status: 'done' }) });
    await openBench();
    fireEvent.click(screen.getByRole('tab', { name: '视频查询' }));
    fireEvent.change(screen.getByRole('textbox', { name: '视频 ID' }), { target: { value: 'v/1' } });
    fireEvent.click(submit('查询'));
    await result().findByText(/done/);
    fireEvent.click(screen.getByRole('button', { name: '删除' }));
    await waitFor(() => expect(submit('删除').disabled).toBe(false));
    fireEvent.click(submit('删除'));
    await waitFor(() => expect(sent('POST /api/trpc/playground.run')).toHaveLength(2));
    expect(sent('POST /api/trpc/playground.run').map(({ method, path }) => `${method} ${path}`)).toEqual([
      'GET /v1/videos/v%2F1',
      'DELETE /v1/videos/v%2F1',
    ]);
    await waitFor(() => expect(submit('删除').disabled).toBe(false));
  });

  it('流式输出只对打开它的那类请求生效', async () => {
    serve({ 'POST /api/trpc/playground.run': outcome({ data: [{ url: 'https://img.example.test/a.png' }] }) });
    await openBench();
    fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
    const streaming = () => screen.getAllByRole('switch', { name: '流式输出' }).at(-1)!;
    fireEvent.click(streaming());
    fireEvent.click(submit());
    await result().findByText(/收到/);
    fireEvent.click(screen.getByRole('tab', { name: '图片生成' }));
    const body = screen.getByRole('button', { name: '高级设置' });
    fireEvent.click(body);
    expect(streaming().getAttribute('aria-checked')).toBe('false');
    fireEvent.change(screen.getByRole('textbox', { name: /请求正文/ }), {
      target: { value: '{"model":"image-model","prompt":"猫"}' },
    });
    await waitFor(() => expect(submit().disabled).toBe(false));
    fireEvent.click(submit());
    expect(await result().findByRole('img', { name: '生成结果 1' })).toBeTruthy();
    expect(sent('POST /api/trpc/playground.run')[0]!.stream).toBe(false);
  });

  it('搜索选过模型后可以退回自动选择，正文其他内容不变', async () => {
    serve({ 'POST /api/trpc/playground.run': outcome({ ok: true }) });
    await openBench();
    fireEvent.click(screen.getByRole('tab', { name: '搜索' }));
    fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
    fireEvent.change(body(), { target: { value: '{"query":"新闻","model":"chat-model"}' } });
    fireEvent.click(screen.getByRole('button', { name: '自动选择' }));
    expect(JSON.parse(body().value)).toEqual({ query: '新闻' });
    expect(screen.queryByRole('button', { name: '自动选择' })).toBeNull();
  });

  it('后台任务失败时写出原因，而不是一段 JSON', async () => {
    const jobId = '61f13578-8b3b-47f7-9bbb-f3ad89bda29b';
    const at = '2026-01-01T00:00:00.000Z';
    serve({ 'GET /api/trpc/playground.read': {
      snapshot: { jobId, status: 'failed', revision: 2, createdAt: at, updatedAt: at, expiresAt: at, message: '上游超时' },
    } });
    await openBench();
    fireEvent.click(screen.getByRole('tab', { name: '后台任务' }));
    fireEvent.change(screen.getByRole('textbox', { name: '任务 ID' }), { target: { value: jobId } });
    fireEvent.click(submit('查询'));
    expect((await result().findByRole('alert')).textContent).toBe('上游超时');
  });
});
