import { act, create, type ReactTestRenderer } from "react-test-renderer";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearAuthSession, persistAuthSession } from "../../../../authSession";
import { api } from "../../../../api";
import { ConnectionEditor } from "./ConnectionEditor";
import { Editor, Field } from "@/components/shared/ManagementUi";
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
      domains[0] === "sites"
        ? state.sites
        : { providers: [{ provider: "codex", label: "Codex", enabled: true }] },
    loading: false,
    error: null,
    reload: vi.fn(),
  }),
}));
vi.mock("@/components/ui/toast", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.mock("@/components/ui/controls", () => ({ Input: "input" }));
vi.mock("@/components/ui/primitives", () => ({ Textarea: "textarea" }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("./ResourceFeedback", () => ({ ResourceFeedback: () => null }));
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
      aria-label="complete authorization"
      onClick={() => {
        if (state.authorization) onAuthorized(state.authorization);
      }}
    >
      authorize
    </button>
  ),
}));
vi.mock("@/components/shared/ManagementUi", () => ({
  Editor: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  Field: ({ children }: { children: ReactNode }) => <label>{children}</label>,
  FormSection: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  Choice: ({
    label,
    value,
    onChange,
  }: {
    label: string;
    value: string;
    onChange(value: string): void;
  }) => (
    <select
      aria-label={label}
      value={value}
      onChange={(event) => onChange(event.target.value)}
    />
  ),
  Toggle: () => null,
}));

let root: ReactTestRenderer | undefined;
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
  totalBalance: 0,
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
async function field(label: string, value: string) {
  await act(async () =>
    root!.root
      .findAllByType(Field)
      .find((node) => node.props.label === label)!
      .findByType("input")
      .props.onChange({ target: { value } }),
  );
}
async function credential(value: string) {
  await act(async () =>
    root!.root
      .findAllByType(Field)
      .find(
        (node) =>
          node.props.label === "API Key" ||
          node.props.label === "站点级访问令牌",
      )!
      .findByType("textarea")
      .props.onChange({ target: { value } }),
  );
}
async function choice(label: string, value: string) {
  await act(async () =>
    root!.root
      .findByProps({ "aria-label": label })
      .props.onChange({ target: { value } }),
  );
}
async function save() {
  await act(async () => {
    root!.root.findByType(Editor).props.onSave();
  });
}
async function authorize(result: OAuthAuthorizationResult) {
  state.authorization = result;
  await act(async () =>
    root!.root
      .findByProps({ "aria-label": "complete authorization" })
      .props.onClick(),
  );
}

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const storage = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  });
  persistAuthSession(undefined, "editor-admin");
  state.sites = [site(1), site(2), site(3)];
  state.authorization = null;
  // 身份变更后连接已启用，编辑器会接着读取模型。
  vi.spyOn(api, "refreshAccountCoverage").mockResolvedValue({
    success: true,
    result: { accountId: 7, status: "success", modelCount: 3 },
  });
});
afterEach(async () => {
  await act(async () => root?.unmount());
  root = undefined;
  clearAuthSession();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("connection editor committed generations", () => {
  it("submits ordinary credentials and metadata once with the opened identity revision", async () => {
    const update = vi
      .spyOn(api, "updateManagementAccount")
      .mockResolvedValue(saved());
    const verify = vi.spyOn(api, "verifyToken");
    const close = vi.fn();
    await act(async () => {
      root = create(<ConnectionEditor value={account()} onClose={close} />);
    });
    await field("连接名称", "Edited");
    await credential("replacement");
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
    await act(async () => {
      root = create(<ConnectionEditor value={account()} onClose={vi.fn()} />);
    });
    await field("刷新令牌（可选）", "new-refresh");
    await field("Token 到期时间戳", "1900000000000");
    await save();
    expect(update).toHaveBeenCalledWith(
      7,
      expect.objectContaining({
        refreshToken: "new-refresh",
        tokenExpiresAt: "1900000000000",
        expectedIdentityRevision: 3,
      }),
      expect.any(Object),
    );
    expect(update.mock.calls[0][1]).not.toHaveProperty("accessToken");
    await field("连接名称", "Metadata only");
    await save();
    expect(update.mock.calls[1][1].expectedIdentityRevision).toBe(4);
    expect(update.mock.calls[1][1]).not.toHaveProperty("refreshToken");
  });

  it("retries metadata with the committed revision without repeating an identity change", async () => {
    const commit = vi
      .spyOn(api, "changeAccountIdentity")
      .mockResolvedValue({ committed: true, resourceId: 7, revision: 4 });
    const update = vi
      .spyOn(api, "updateManagementAccount")
      .mockRejectedValueOnce(new Error("metadata failed"))
      .mockResolvedValue(saved());
    const close = vi.fn();
    await act(async () => {
      root = create(<ConnectionEditor value={account()} onClose={close} />);
    });
    await choice("所属站点", "2");
    await credential("target-session");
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
      .spyOn(api, "addManagementAccount")
      .mockResolvedValue(saved(1, 12));
    const update = vi
      .spyOn(api, "updateManagementAccount")
      .mockResolvedValue(saved(2, 12));
    vi.spyOn(api, "verifyToken").mockResolvedValue({
      success: true,
      tokenType: "apikey",
      modelCount: 1,
    });
    vi.spyOn(api, "addAccountAvailableModels")
      .mockRejectedValueOnce(new Error("models failed"))
      .mockResolvedValue({ success: true });
    const close = vi.fn();
    await act(async () => {
      root = create(<ConnectionEditor siteId="1" onClose={close} />);
    });
    await field("连接名称", "Created");
    await credential("first-key");
    await act(async () =>
      root!.root
        .findByProps({ "aria-label": "manual models" })
        .props.onChange({ target: { value: "model-one" } }),
    );
    await save();
    expect(close).not.toHaveBeenCalled();
    await credential("second-key");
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
      .mockResolvedValueOnce({ committed: true, resourceId: 7, revision: 4 })
      .mockResolvedValueOnce({ committed: true, resourceId: 7, revision: 5 });
    vi.spyOn(api, "updateManagementAccount")
      .mockRejectedValueOnce(new Error("metadata failed"))
      .mockResolvedValue(saved(5));
    await act(async () => {
      root = create(<ConnectionEditor value={account()} onClose={vi.fn()} />);
    });
    await choice("所属站点", "2");
    await credential("second-site");
    await save();
    await choice("所属站点", "3");
    await credential("third-site");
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
    await act(async () => {
      root = create(<ConnectionEditor oauth value={account("claude")} onClose={vi.fn()} />);
    });
    await choice("授权提供商", "codex");
    await authorize({ accountId: 7, state: "prepared-a", prepared: true });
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
      await act(async () => {
        root = create(
          <ConnectionEditor value={account("codex")} onClose={vi.fn()} />,
        );
      });
      await authorize({
        accountId: 7,
        state: "authorization-a",
        prepared: false,
        identityRevision: 4,
      });
      await save();
      await authorize({
        accountId: 7,
        state: "authorization-b",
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
      .spyOn(api, "addManagementAccount")
      .mockResolvedValue({ ...saved(1, 12), queued: true, jobId: "init-12" });
    const task = vi
      .spyOn(api, "getTask")
      .mockResolvedValueOnce({
        success: true,
        task: { status: "failed", error: "init failed" },
      })
      .mockResolvedValueOnce({
        success: true,
        task: { status: "succeeded", result: { success: true } },
      });
    const close = vi.fn();
    await act(async () => {
      root = create(<ConnectionEditor siteId="1" onClose={close} />);
    });
    await field("连接名称", "Created");
    await credential("key");
    await save();
    expect(close).not.toHaveBeenCalled();
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(task).toHaveBeenCalledTimes(2);
    expect(close).toHaveBeenCalledOnce();
  });

  it("continues the original initialization task after retrying a failed manual-model step", async () => {
    const add = vi
      .spyOn(api, "addManagementAccount")
      .mockResolvedValue({ ...saved(1, 12), queued: true, jobId: "init-12" });
    const update = vi.spyOn(api, "updateManagementAccount");
    vi.spyOn(api, "addAccountAvailableModels")
      .mockRejectedValueOnce(new Error("models failed"))
      .mockResolvedValue({ success: true });
    const task = vi
      .spyOn(api, "getTask")
      .mockResolvedValue({
        success: true,
        task: { status: "failed", error: "initialization failed" },
      });
    const close = vi.fn();
    await act(async () => {
      root = create(<ConnectionEditor siteId="1" onClose={close} />);
    });
    await field("连接名称", "Created");
    await credential("key");
    await act(async () =>
      root!.root
        .findByProps({ "aria-label": "manual models" })
        .props.onChange({ target: { value: "model-one" } }),
    );
    await save();
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(update).not.toHaveBeenCalled();
    expect(task).toHaveBeenCalledOnce();
    expect(close).not.toHaveBeenCalled();
    expect(root!.root.findByType(Editor).props.error).toBe(
      "initialization failed",
    );
  });
});
