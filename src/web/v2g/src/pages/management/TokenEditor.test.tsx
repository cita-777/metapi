import { act, create, type ReactTestRenderer } from "react-test-renderer";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearAuthSession, persistAuthSession } from "../../../../authSession";
import { api, ApiError } from "../../../../api";
import { Editor, Field, Toggle } from "@/components/shared/ManagementUi";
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
vi.mock("@/components/ui/toast", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/controls", () => ({ Input: "input" }));
vi.mock("@/components/shared/DateTimeRange", () => ({
  DateTimePicker: () => null,
}));
vi.mock("./ModelScope", () => ({ ModelScope: () => null }));
vi.mock("./ResourceFeedback", () => ({ ResourceFeedback: () => null }));
vi.mock("@/components/shared/ManagementUi", () => ({
  Editor: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  EmptyMessage: () => null,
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
  account: { id: 1, username: "user-1", status: "active" },
  site: {
    id: 1,
    name: "Site",
    url: "https://site.example",
    platform: "new-api",
  },
};
let root: ReactTestRenderer | undefined;
async function field(label: string, value: string) {
  await act(async () =>
    root!.root
      .findAllByType(Field)
      .find((node) => node.props.label === label)!
      .findByType("input")
      .props.onChange({ target: { value } }),
  );
}
async function target(value: string) {
  await act(async () =>
    root!.root
      .findByProps({ "aria-label": "所属连接" })
      .props.onChange({ target: { value } }),
  );
}
async function creationMode(value: "upstream" | "manual") {
  await act(async () =>
    root!.root
      .findByProps({ "aria-label": "创建方式" })
      .props.onChange({ target: { value } }),
  );
}
async function save() {
  await act(async () => {
    root!.root.findByType(Editor).props.onSave();
  });
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const storage = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  });
  persistAuthSession(undefined, "token-admin");
  state.accounts = [account(1), account(2), account(3)];
});
afterEach(async () => {
  await act(async () => root?.unmount());
  root = undefined;
  clearAuthSession();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("token editor committed revisions", () => {
  it("uses the displayed revision on ordinary edits and never makes a disabled token the default", async () => {
    const update = vi.spyOn(api, "updateManagementAccountToken").mockResolvedValue({
      success: true, id: token.id, accountId: token.accountId, revision: token.revision + 1,
    });
    await act(async () => { root = create(<TokenEditor value={{ ...token, enabled: false, isDefault: true }} onClose={vi.fn()} />); });
    const toggle = (label: string) => root!.root.findAllByType(Toggle).find((node) => node.props.label === label)!;
    expect(toggle("设为默认令牌").props).toMatchObject({ checked: false, disabled: true });
    await save();
    expect(update).toHaveBeenCalledWith(token.id, expect.objectContaining({
      expectedRevision: token.revision, isDefault: false,
    }), expect.any(Object));
    // 启用和停用在列表里操作，编辑时不能改回打开表单那一刻的状态。
    expect(update.mock.calls[0][1]).not.toHaveProperty("enabled");
  });

  it("uses the revision returned by the metadata update for the next migration", async () => {
    const reassign = vi
      .spyOn(api, "reassignAccountToken")
      .mockResolvedValueOnce({ committed: true, resourceId: 9, revision: 5 })
      .mockResolvedValueOnce({ committed: true, resourceId: 9, revision: 7 });
    const update = vi.spyOn(api, "updateManagementAccountToken")
      .mockResolvedValueOnce({
        success: true,
        id: 9,
        revision: 6,
        accountId: 2,
      })
      .mockResolvedValueOnce({
        success: true,
        id: 9,
        revision: 8,
        accountId: 3,
      });
    await act(async () => {
      root = create(<TokenEditor value={token} onClose={vi.fn()} />);
    });
    await target("2");
    await field("新的令牌", "target-two");
    await save();
    await target("3");
    await field("新的令牌", "target-three");
    await save();
    expect(update.mock.calls.map(([, data]) => data.expectedRevision)).toEqual([5, 7]);
    expect(reassign).toHaveBeenNthCalledWith(
      1,
      9,
      expect.objectContaining({
        accountId: 2,
        expectedRevision: 4,
        targetIdentityRevision: 12,
      }),
      expect.any(Object),
    );
    expect(reassign).toHaveBeenNthCalledWith(
      2,
      9,
      expect.objectContaining({
        accountId: 3,
        expectedRevision: 6,
        targetIdentityRevision: 13,
      }),
      expect.any(Object),
    );
  });

  it("retries metadata after migration without repeating ownership verification", async () => {
    const reassign = vi
      .spyOn(api, "reassignAccountToken")
      .mockResolvedValue({ committed: true, resourceId: 9, revision: 5 });
    const update = vi
      .spyOn(api, "updateManagementAccountToken")
      .mockRejectedValueOnce(new Error("metadata failed"))
      .mockResolvedValue({ success: true, id: 9, revision: 6, accountId: 2 });
    const close = vi.fn();
    await act(async () => {
      root = create(<TokenEditor value={token} onClose={close} />);
    });
    await target("2");
    await field("新的令牌", "target-two");
    await save();
    expect(close).not.toHaveBeenCalled();
    await save();
    expect(reassign).toHaveBeenCalledOnce();
    expect(update).toHaveBeenCalledTimes(2);
    expect(update.mock.calls.map(([, data]) => data.expectedRevision)).toEqual([5, 5]);
    expect(close).toHaveBeenCalledOnce();
  });

  it("migrates a token already created during a partial result instead of creating it again", async () => {
    const add = vi
      .spyOn(api, "addManagementAccountToken")
      .mockResolvedValue({
        success: true,
        id: 12, accountId: 1, revision: 1,
        coverageRefresh: { rebuild: { success: false } },
      });
    const reassign = vi
      .spyOn(api, "reassignAccountToken")
      .mockResolvedValue({ committed: true, resourceId: 12, revision: 2 });
    vi.spyOn(api, "updateManagementAccountToken").mockResolvedValue({
      success: true,
      id: 12,
      accountId: 2,
      revision: 3,
    });
    const close = vi.fn();
    await act(async () => {
      root = create(<TokenEditor connId="1" onClose={close} />);
    });
    await creationMode("manual");
    await field("令牌名称", "Created");
    await field("完整令牌", "created-token");
    await save();
    expect(close).not.toHaveBeenCalled();
    await target("2");
    await field("新的令牌", "migrated-token");
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(reassign).toHaveBeenCalledWith(
      12,
      expect.objectContaining({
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
    const add = vi.spyOn(api, "addManagementAccountToken").mockRejectedValue(
      new ApiError(409, message, { success: false, committed: true, createdViaUpstream: true, message }),
    );
    const close = vi.fn();
    await act(async () => { root = create(<TokenEditor connId="1" onClose={close} />); });
    await creationMode("upstream");
    await field("令牌名称", "New Token");
    await save();
    expect(add).toHaveBeenCalledOnce();
    expect(close).not.toHaveBeenCalled();
    const editor = root!.root.findByType(Editor);
    expect(editor.props.error).toBe(message);
    expect(editor.props.onSave).toBeUndefined();
    expect(editor.findAllByType("input")).toHaveLength(0);
  });
});
