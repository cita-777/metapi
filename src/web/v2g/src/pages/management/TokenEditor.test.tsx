// @vitest-environment jsdom
import { act, fireEvent, screen } from '@testing-library/react';
import { chooseOption, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { keyError } from '@/testing/keyRpc';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from "../../../../api";
import { persistAuthSession } from "../../../../authSession";
import { TokenEditor } from "./TokenEditor";
import type { ManagementAccount, ManagementToken } from "./resourceQueries";

const state = vi.hoisted(() => ({ accounts: [] as ManagementAccount[] }));
vi.mock("@/app/domainResources", () => ({
  invalidateDomains: vi.fn(),
  useDomainResource: (domains: string[]) => ({
    data: domains[0] === "accounts" ? { accounts: state.accounts } : [],
    loading: false,
    error: null,
    reload: vi.fn(),
  }),
}));

setupPageTests();

const account = (id: number): ManagementAccount => ({
  id,
  identityRevision: id + 10,
  siteId: 1,
  username: `user-${id}`,
  displayName: `Connection ${id}`,
  note: "",
  status: "active",
  credentialMode: "session",
  isPinned: false,
  sortOrder: 0,
  unitCost: null,
  oauthProvider: null,
  checkinEnabled: false,
  balance: null,
  modelCount: 0,
  lastBalanceRefresh: null,
  capabilities: { canCheckin: true, canRefreshBalance: true, proxyOnly: false },
  runtimeHealth: { state: "unknown", reason: "", checkedAt: null },
  site: {
    id: 1,
    name: "Site",
    platform: "new-api",
    url: "https://site.example",
    status: "active",
  },
  hasProxy: false,
  platformUserId: id,
});
const token: ManagementToken = {
  id: 9,
  accountId: 1,
  name: "Token",
  tokenGroup: "default",
  tokenMasked: "sk-***",
  valueStatus: "ready",
  source: "sync",
  enabled: true,
  isDefault: false,
  revision: 4,
  accountIdentityRevision: 11,
  identityStatus: "active",
  modelAllowlist: ["model-one"],
  createdAt: null, updatedAt: null,
  account: { id: 1, identityRevision: 11, username: "user-1", status: "active" },
  site: {
    id: 1,
    name: "Site",
    platform: "new-api",
  },
};

function field(label: string | RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function press(name: string | RegExp) {
  fireEvent.click(screen.getByRole("button", { name }));
}

async function save() {
  await act(async () => press(/^(保存更改|添加连接|创建令牌)$/));
}

async function target(id: string) {
  const section = screen.getByRole("button", { name: /^更换(令牌或)?所属连接$/ });
  if (section.getAttribute("aria-expanded") === "false") fireEvent.click(section);
  await chooseOption("所属连接", new RegExp("Connection " + id));
}

beforeEach(() => {
  state.accounts = [account(1), account(2), account(3)];
  vi.spyOn(api.accountTokens, "refreshCoverage").mockImplementation(async ({ accountId }) => ({
    refresh: [{ accountId, status: "success" }], rebuild: "success",
  }));
});

describe("token editor committed revisions", () => {
  it.each([true, false])('令牌验证失败后只改名称，重提仍包含所填令牌（新建 %s）', async (create) => {
    const write = create ? 'POST /api/trpc/accountTokens.save' : 'POST /api/trpc/accountTokens.edit';
    state.accounts[0]!.site.platform = 'openrouter';
    const close = vi.fn();
    server.on({ [write]: keyError(422, '令牌归属或可用性验证失败', 'verification_failed') });
    renderPage(<TokenEditor value={create ? undefined : token} connId="1" onClose={close} />);
    press(create ? '填写已有令牌' : '更换令牌或所属连接');
    field(create ? '完整令牌' : '新的令牌', 'replacement-fixture');
    await save();
    expect(screen.getByRole('alert').textContent).toContain('验证失败');
    expect(server.writes()).toEqual([write]);
    const committed = { committed: true, id: 9, accountId: 1, revision: 5 };
    server.on({ [write]: create
      ? { ...committed, coverage: { refresh: [{ accountId: 1, status: 'success' }], rebuild: 'success' } }
      : committed });
    field('令牌名称', 'Edited');
    await save();
    expect(server.writes()).toEqual([write, write]);
    const body = server.requests(write)[1]!.body as { token?: string };
    expect(body.token === 'replacement-fixture').toBe(true);
    expect(close).toHaveBeenCalledOnce();
  });

  it('迁移成功后设置保存结果未确认，只允许核对，不重复迁移或刷新模型', async () => {
    server.on({
      'POST /api/trpc/accountTokens.reassign': { committed: true, disabledChannels: 0, coverage: 'pending', id: 9, revision: 8 },
      'POST /api/trpc/accountTokens.edit': reply(502),
    });
    renderPage(<TokenEditor value={token} onClose={vi.fn()} />);
    await target('2');
    field('新的令牌', 'target-two');
    await save();
    expect(screen.getByRole('alert').textContent).toContain('未能确认操作结果');
    expect(screen.queryByRole('button', { name: /保存更改|继续编辑|刷新模型/ })).toBeNull();
    expect(screen.queryByLabelText('新的令牌')).toBeNull();
    expect(server.writes()).toEqual(['POST /api/trpc/accountTokens.reassign', 'POST /api/trpc/accountTokens.edit']);
  });

  it('明确拒绝后切换管理身份，立即清空替换令牌并关闭编辑器', async () => {
    const close = vi.fn();
    server.on({ 'POST /api/trpc/accountTokens.edit': keyError(422, '令牌验证失败', 'verification_failed') });
    renderPage(<TokenEditor value={token} onClose={close} />);
    press('更换令牌或所属连接');
    field('新的令牌', 'replacement-fixture');
    await save();
    const input = screen.getByLabelText<HTMLInputElement>('新的令牌');
    expect(Boolean(input.value)).toBe(true);
    act(() => { persistAuthSession(undefined, 'test-other'); });
    expect(input.value).toBe('');
    expect(close).toHaveBeenCalledOnce();
    expect(server.writes()).toEqual(['POST /api/trpc/accountTokens.edit']);
  });

  it("uses the displayed revision on ordinary edits and never makes a disabled token the default", async () => {
    const update = vi.spyOn(api.accountTokens, "edit").mockResolvedValue({
      committed: true, id: token.id, accountId: token.accountId, revision: token.revision + 1,
    });
    renderPage(<TokenEditor value={{ ...token, enabled: false, isDefault: true }} onClose={vi.fn()} />);
    const toggle = screen.getByRole<HTMLButtonElement>("switch", { name: /^设为默认令牌/, checked: false });
    expect(toggle.getAttribute("aria-disabled")).toBe("true");
    field("令牌名称", "Edited");
    await save();
    expect(update).toHaveBeenCalledWith(expect.objectContaining({
      id: token.id,
      expectedRevision: token.revision, isDefault: false,
    }), expect.any(Object));
    // 启用和停用在列表里操作，编辑时不能改回打开表单那一刻的状态。
    expect(update.mock.calls[0][0]).not.toHaveProperty("enabled");
  });

  it("uses the revision returned by the metadata update for the next migration", async () => {
    const reassign = vi
      .spyOn(api.accountTokens, "reassign")
      .mockResolvedValueOnce({ committed: true, disabledChannels: 0, coverage: "pending", id: 9, revision: 5 })
      .mockResolvedValueOnce({ committed: true, disabledChannels: 0, coverage: "pending", id: 9, revision: 7 });
    const update = vi.spyOn(api.accountTokens, "edit")
      .mockResolvedValueOnce({
        committed: true,
        id: 9,
        revision: 6,
        accountId: 2,
      })
      .mockResolvedValueOnce({
        committed: true,
        id: 9,
        revision: 8,
        accountId: 3,
      });
    renderPage(<TokenEditor value={token} onClose={vi.fn()} />);
    await target("2");
    field("新的令牌", "target-two");
    await save();
    await target("3");
    field("新的令牌", "target-three");
    await save();
    expect(update.mock.calls.map(([data]) => data.expectedRevision)).toEqual([5, 7]);
    expect(reassign).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        id: 9,
        accountId: 2,
        expectedRevision: 4,
        targetIdentityRevision: 12,
      }),
      expect.any(Object),
    );
    expect(reassign).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({
        id: 9,
        accountId: 3,
        expectedRevision: 6,
        targetIdentityRevision: 13,
      }),
      expect.any(Object),
    );
  });

  it.each([false, true])('迁移后只重提被拒绝的设置，保留启用选择（补全令牌 %s）', async (incomplete) => {
    const reassign = vi
      .spyOn(api.accountTokens, "reassign")
      .mockResolvedValue({ committed: true, disabledChannels: 0, coverage: "pending", id: 9, revision: 5 });
    const update = vi
      .spyOn(api.accountTokens, "edit")
      .mockRejectedValueOnce(new Error("metadata failed"))
      .mockResolvedValue({ committed: true, id: 9, revision: 6, accountId: 2 });
    const close = vi.fn();
    const value = incomplete ? { ...token, enabled: false, valueStatus: 'masked_pending' as const } : token;
    renderPage(<TokenEditor value={value} onClose={close} />);
    await target("2");
    field(incomplete ? "完整令牌" : "新的令牌", "target-two");
    await save();
    expect(close).not.toHaveBeenCalled();
    await save();
    expect(reassign).toHaveBeenCalledOnce();
    expect(update).toHaveBeenCalledTimes(2);
    expect(update.mock.calls.map(([input]) => input.token)).toEqual([undefined, undefined]);
    expect(update.mock.calls.map(([input]) => input.enabled)).toEqual(incomplete ? [true, true] : [undefined, undefined]);
    expect(api.accountTokens.refreshCoverage).toHaveBeenCalledTimes(1);
    expect(update.mock.calls.map(([data]) => data.expectedRevision)).toEqual([5, 5]);
    expect(close).toHaveBeenCalledOnce();
  });

  it("migrates a token already created during a partial result instead of creating it again", async () => {
    const add = vi
      .spyOn(api.accountTokens, "save")
      .mockResolvedValue({
        committed: true,
        id: 12, accountId: 1, revision: 1,
        coverage: { refresh: [{ accountId: 1, status: "success" }], rebuild: "failed" },
      });
    const reassign = vi
      .spyOn(api.accountTokens, "reassign")
      .mockResolvedValue({ committed: true, disabledChannels: 0, coverage: "pending", id: 12, revision: 2 });
    vi.spyOn(api.accountTokens, "edit").mockResolvedValue({
      committed: true,
      id: 12,
      accountId: 2,
      revision: 3,
    });
    const close = vi.fn();
    renderPage(<TokenEditor connId="1" onClose={close} />);
    press("填写已有令牌");
    field("令牌名称", "Created");
    field("完整令牌", "created-token");
    await save();
    expect(close).not.toHaveBeenCalled();
    press("继续编辑");
    await target("2");
    field("新的令牌", "migrated-token");
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(reassign).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 12,
        accountId: 2,
        expectedRevision: 1,
        token: "migrated-token",
      }),
      expect.any(Object),
    );
    expect(close).toHaveBeenCalledOnce();
  });

  it('keeps the upstream creation receipt visible without offering another create', async () => {
    const message = '上游已创建，但无法唯一定位新令牌。请同步并核对后启用，勿重复创建。';
    const add = vi.spyOn(api.accountTokens, "createUpstream").mockResolvedValue({
      committed: true, local: "unconfirmed", id: null, accountId: 1, coverage: null, message,
    });
    const close = vi.fn();
    renderPage(<TokenEditor connId="1" onClose={close} />);
    press("在站点上创建");
    field("令牌名称", "New Token");
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(close).not.toHaveBeenCalled();
    expect(screen.getByRole("alert").textContent).toContain(message);
    expect(screen.queryByRole("button", { name: "创建令牌" })).toBeNull();
    expect(screen.queryByLabelText("令牌名称")).toBeNull();
  });

  it('keeps a successful list sync without a proven token ID out of the save and retry flows', async () => {
    const message = '上游已创建令牌并同步列表，但无法确认对应的本地令牌。请核对列表，勿重复创建。';
    const add = vi.spyOn(api.accountTokens, 'createUpstream').mockResolvedValue({
      committed: true, id: null, coverage: null, accountId: 1, synced: true, local: 'unconfirmed', message,
    });
    const close = vi.fn();
    renderPage(<TokenEditor connId="1" onClose={close} />);
    field('令牌名称', 'New Token');
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(add.mock.calls[0][0]).toMatchObject({ expectedIdentityRevision: 11 });
    expect(add.mock.calls[0][0].isDefault).toBeUndefined();
    expect(add.mock.calls[0][0].modelAllowlist).toBeUndefined();
    expect(close).not.toHaveBeenCalled();
    expect(screen.getAllByText(message).length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: '创建令牌' })).toBeNull();
    expect(screen.queryByText(/未返回已提交代次/)).toBeNull();
  });

  it.each(['creation_pending', 'created_disabled'])('补全 %s 占位时保留模型范围，不替用户启用', async (source) => {
    const update = vi.spyOn(api.accountTokens, 'edit').mockResolvedValue({
      committed: true, id: token.id, accountId: token.accountId, revision: 5,
    });
    renderPage(<TokenEditor value={{
      ...token, enabled: false, valueStatus: 'masked_pending', source,
    }} onClose={vi.fn()} />);
    field('完整令牌', 'sk-complete-fixture');
    await save();
    expect(update.mock.calls[0][0]).toMatchObject({ token: 'sk-complete-fixture', isDefault: false, modelAllowlist: ['model-one'] });
    expect(update.mock.calls[0][0]).not.toHaveProperty('enabled');
  });
});
