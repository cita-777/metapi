// @vitest-environment jsdom
import { taskSnapshot } from '../../../../test-utils/taskEvents';
import { act, fireEvent, screen } from '@testing-library/react';
import { chooseOption, renderPage, setupPageTests } from '@/testing/page';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from "../../../../api";
import { ConnectionEditor } from "./ConnectionEditor";
import type { ManagementAccount, ManagementSite } from "./resourceQueries";
import type { OAuthAuthorizationResult } from "./OAuthAuthorization";

const state = vi.hoisted(() => ({
  sites: [] as ManagementSite[],
  authorization: null as OAuthAuthorizationResult | null,
}));
vi.mock("@/app/domainResources", () => ({
  invalidateDomains: vi.fn(),
  useDomainResource: (domains: string[]) => ({
    data:
      domains[0] === "usage" ? [] : domains[0] === "sites"
        ? state.sites
        : { providers: [{ provider: "codex", label: "Codex", enabled: true }] },
    loading: false,
    error: null,
    reload: vi.fn(),
  }),
}));
vi.mock("./ModelScope", () => ({
  ModelScope: ({ onChange }: { onChange(values: string[]): void }) => (
    <input
      aria-label="manual models"
      onChange={(event) => onChange(event.target.value.split(","))}
    />
  ),
}));
vi.mock("./OAuthAuthorization", () => ({
  OAuthAuthorization: ({
    onAuthorized,
  }: {
    onAuthorized(result: OAuthAuthorizationResult): void;
  }) => (
    <button
      type="button"
      aria-label="complete authorization"
      onClick={() => {
        if (state.authorization) onAuthorized(state.authorization);
      }}
    >
      authorize
    </button>
  ),
}));

setupPageTests();

const site = (id: number): ManagementSite => ({
  id,
  name: `Site ${id}`,
  url: `https://site${id}.example`,
  platform: "new-api",
  status: "active",
  isPinned: false,
  sortOrder: 0,
  globalWeight: 1,
  maxConcurrency: 0,
  useSystemProxy: false,
  externalCheckinUrl: null,
  checkinPreset: "none",
  checkinDetection: null,
  preserveOriginalContent: false,
  customHeadersOverrideRequestHeaders: false,
  postRefreshProbeEnabled: false,
  postRefreshProbeModel: "",
  postRefreshProbeScope: "single",
  postRefreshProbeLatencyThresholdMs: 0,
  apiEndpoints: [],
  accountCount: 1,
  totalBalanceUsd: null,
  subscriptionSummary: null,
  oauthProvider: null,
  oauthAccountCount: 0,
  connectionModes: ['session', 'apikey'],
  hasProxy: false,
  hasCustomHeaders: false,
});
const account = (oauthProvider: string | null = null): ManagementAccount => ({
  id: 7,
  identityRevision: 3,
  siteId: 1,
  username: "alice",
  displayName: "Connection",
  note: "",
  status: "active",
  credentialMode: "session",
  isPinned: false,
  sortOrder: 0,
  unitCost: null,
  oauthProvider,
  checkinEnabled: false,
  balance: null,
  modelCount: 0,
  lastBalanceRefresh: null,
  capabilities: { canCheckin: true, canRefreshBalance: true, proxyOnly: false },
  runtimeHealth: { state: "unknown", reason: "", checkedAt: null },
  site: site(1),
  hasProxy: false,
  platformUserId: 7,
});
const saved = (revision = 4, id = 7) => ({
  success: true as const,
  id,
  identityRevision: revision,
});

function field(label: string | RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function press(name: string | RegExp) {
  fireEvent.click(screen.getByRole("button", { name }));
}

async function save() {
  await act(async () => press(/^(保存更改|添加连接|创建令牌)$/));
}

function authorize(result: OAuthAuthorizationResult) {
  state.authorization = result;
  press("complete authorization");
}

beforeEach(() => {
  state.sites = [site(1), site(2), site(3)];
  state.authorization = null;
  // 身份变更后连接已启用，编辑器会接着读取模型。
  vi.spyOn(api, "refreshAccountCoverage").mockResolvedValue({
    success: true,
    result: { accountId: 7, status: "success", modelCount: 3 },
  });
});

describe("connection editor committed generations", () => {
  it("submits ordinary credentials and metadata once with the opened identity revision", async () => {
    const update = vi
      .spyOn(api, "updateManagementAccount")
      .mockResolvedValue(saved());
    const verify = vi.spyOn(api, "verifyAccount");
    const close = vi.fn();
    renderPage(<ConnectionEditor value={account()} onClose={close} />);
    press("站点和凭据");
    field("连接名称", "Edited");
    field(/^(站点级访问令牌|API Key)/, "replacement");
    await save();
    expect(update).toHaveBeenCalledOnce();
    expect(update).toHaveBeenCalledWith(
      7,
      expect.objectContaining({
        displayName: "Edited",
        accessToken: "replacement",
        expectedIdentityRevision: 3,
      }),
      expect.any(Object),
    );
    expect(verify).not.toHaveBeenCalled();
    expect(close).toHaveBeenCalledOnce();
  });

  it("saves a Sub2API refresh credential even when the access token is left unchanged", async () => {
    state.sites[0] = { ...site(1), platform: "sub2api" };
    const update = vi
      .spyOn(api, "updateManagementAccount")
      .mockResolvedValue(saved());
    renderPage(<ConnectionEditor value={account()} onClose={vi.fn()} />);
    press("站点和凭据");
    field("刷新令牌（可选）", "new-refresh");
    field("Token 到期时间戳", "1900000000000");
    await save();
    expect(update).toHaveBeenCalledWith(
      7,
      expect.objectContaining({
        refreshToken: "new-refresh",
        tokenExpiresAt: 1900000000000,
        expectedIdentityRevision: 3,
      }),
      expect.any(Object),
    );
    expect(update.mock.calls[0][1]).not.toHaveProperty("accessToken");
    field("连接名称", "Metadata only");
    await save();
    expect(update.mock.calls[1][1].expectedIdentityRevision).toBe(4);
    expect(update.mock.calls[1][1]).not.toHaveProperty("refreshToken");
  });

  it("retries metadata with the committed revision without repeating an identity change", async () => {
    const commit = vi
      .spyOn(api, "changeAccountIdentity")
      .mockResolvedValue({ committed: true, resourceId: 7, revision: 4, quarantinedTokens: 0, disabledChannels: 0, detachedOAuthUnits: 0, coverage: "pending" });
    const update = vi
      .spyOn(api, "updateManagementAccount")
      .mockRejectedValueOnce(new Error("metadata failed"))
      .mockResolvedValue(saved());
    const close = vi.fn();
    renderPage(<ConnectionEditor value={account()} onClose={close} />);
    press("站点和凭据");
    await chooseOption("所属站点", "Site 2");
    field(/^(站点级访问令牌|API Key)/, "target-session");
    await save();
    expect(close).not.toHaveBeenCalled();
    await save();
    expect(commit).toHaveBeenCalledOnce();
    expect(update).toHaveBeenCalledTimes(2);
    for (const call of update.mock.calls)
      expect(call[1].expectedIdentityRevision).toBe(4);
    expect(close).toHaveBeenCalledOnce();
  });

  it("uses the already created id and new credentials when the remaining model step is retried", async () => {
    const add = vi
      .spyOn(api, "createAccount")
      .mockResolvedValue({ accountId: 12, identityRevision: 1, status: "active", initialization: { status: "completed" } });
    const update = vi
      .spyOn(api, "updateManagementAccount")
      .mockResolvedValue(saved(2, 12));
    vi.spyOn(api, "verifyAccount").mockResolvedValue({
      verified: true,
      credentialMode: "apikey",
      modelCount: 1,
    });
    vi.spyOn(api, "addAccountAvailableModels")
      .mockRejectedValueOnce(new Error("models failed"))
      .mockResolvedValue({ id: 12 });
    const close = vi.fn();
    renderPage(<ConnectionEditor siteId="1" onClose={close} />);
    press("高级设置");
    field("连接名称", "Created");
    field(/^(站点级访问令牌|API Key)/, "first-key");
    press("补充模型");
    field("manual models", "model-one");
    await save();
    expect(close).not.toHaveBeenCalled();
    field(/^(站点级访问令牌|API Key)/, "second-key");
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(update).toHaveBeenCalledWith(
      12,
      expect.objectContaining({
        apiToken: "second-key",
        expectedIdentityRevision: 1,
      }),
      expect.any(Object),
    );
    expect(close).toHaveBeenCalledOnce();
  });

  it("can migrate again after a committed identity change whose metadata failed", async () => {
    const commit = vi
      .spyOn(api, "changeAccountIdentity")
      .mockResolvedValueOnce({ committed: true, resourceId: 7, revision: 4, quarantinedTokens: 0, disabledChannels: 0, detachedOAuthUnits: 0, coverage: "pending" })
      .mockResolvedValueOnce({ committed: true, resourceId: 7, revision: 5, quarantinedTokens: 0, disabledChannels: 0, detachedOAuthUnits: 0, coverage: "pending" });
    vi.spyOn(api, "updateManagementAccount")
      .mockRejectedValueOnce(new Error("metadata failed"))
      .mockResolvedValue(saved(5));
    renderPage(<ConnectionEditor value={account()} onClose={vi.fn()} />);
    press("站点和凭据");
    await chooseOption("所属站点", "Site 2");
    field(/^(站点级访问令牌|API Key)/, "second-site");
    await save();
    await chooseOption("所属站点", "Site 3");
    field(/^(站点级访问令牌|API Key)/, "third-site");
    await save();
    expect(commit).toHaveBeenNthCalledWith(
      2,
      7,
      expect.objectContaining({
        siteId: 3,
        accessToken: "third-site",
        expectedRevision: 4,
      }),
      expect.any(Object),
    );
  });

  it("does not repeat a prepared OAuth commit after metadata failed", async () => {
    const commit = vi
      .spyOn(api, "commitOAuthIdentity")
      .mockResolvedValue({ committed: true, resourceId: 7, revision: 6 });
    const update = vi
      .spyOn(api, "updateManagementAccount")
      .mockRejectedValueOnce(new Error("metadata failed"))
      .mockResolvedValue(saved(6));
    state.sites[1] = { ...site(2), platform: "codex", oauthProvider: "codex", connectionModes: [] };
    renderPage(<ConnectionEditor oauth value={account("claude")} onClose={vi.fn()} />);
    press("重新授权");
    press("Codex");
    authorize({ accountId: 7, sessionId: "prepared-a", prepared: true });
    await save();
    await save();
    expect(commit).toHaveBeenCalledOnce();
    expect(
      update.mock.calls.map((call) => call[1].expectedIdentityRevision),
    ).toEqual([6, 6]);
  });

  it.each([true, false])(
    "uses a newer OAuth authorization revision after an earlier edit (partial: %s)",
    async (partial) => {
      const update = vi.spyOn(api, "updateManagementAccount");
      if (partial) update.mockRejectedValueOnce(new Error("metadata failed"));
      if (!partial) update.mockResolvedValueOnce(saved(4));
      update.mockResolvedValue(saved(5));
      renderPage(<ConnectionEditor value={account("codex")} onClose={vi.fn()} />);
      field("连接名称", "Edited");
      press("重新授权");
      authorize({
        accountId: 7,
        sessionId: "authorization-a",
        prepared: false,
        identityRevision: 4,
      });
      await save();
      authorize({
        accountId: 7,
        sessionId: "authorization-b",
        prepared: false,
        identityRevision: 5,
      });
      await save();
      expect(
        update.mock.calls.map((call) => call[1].expectedIdentityRevision),
      ).toEqual([4, 5]);
    },
  );

  it("keeps waiting for a queued creation on retry instead of treating the saved snapshot as complete", async () => {
    const add = vi
      .spyOn(api, "createAccount")
      .mockResolvedValue({ accountId: 12, identityRevision: 1, status: "active", initialization: { status: "queued", taskId: "init-12", reused: false } });
    const task = vi
      .spyOn(api, "watchTask")
      .mockResolvedValueOnce(taskSnapshot("init-12", { status: "failed", error: "init failed" }))
      .mockResolvedValueOnce(taskSnapshot("init-12", { status: "succeeded", result: { success: true } }));
    const close = vi.fn();
    renderPage(<ConnectionEditor siteId="1" onClose={close} />);
    press("高级设置");
    field("连接名称", "Created");
    field(/^(站点级访问令牌|API Key)/, "key");
    await save();
    expect(close).not.toHaveBeenCalled();
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(task).toHaveBeenCalledTimes(2);
    expect(close).toHaveBeenCalledOnce();
  });

  it("continues the original initialization task after retrying a failed manual-model step", async () => {
    const add = vi
      .spyOn(api, "createAccount")
      .mockResolvedValue({ accountId: 12, identityRevision: 1, status: "active", initialization: { status: "queued", taskId: "init-12", reused: false } });
    const update = vi.spyOn(api, "updateManagementAccount");
    vi.spyOn(api, "addAccountAvailableModels")
      .mockRejectedValueOnce(new Error("models failed"))
      .mockResolvedValue({ id: 12 });
    const task = vi
      .spyOn(api, "watchTask")
      .mockResolvedValue(taskSnapshot("init-12", { status: "failed", error: "initialization failed" }));
    const close = vi.fn();
    renderPage(<ConnectionEditor siteId="1" onClose={close} />);
    press("高级设置");
    field("连接名称", "Created");
    field(/^(站点级访问令牌|API Key)/, "key");
    press("补充模型");
    field("manual models", "model-one");
    await save();
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(update).not.toHaveBeenCalled();
    expect(task).toHaveBeenCalledOnce();
    expect(close).not.toHaveBeenCalled();
    press("查看原文");
    expect(screen.getByText("initialization failed")).toBeTruthy();
  });
});
