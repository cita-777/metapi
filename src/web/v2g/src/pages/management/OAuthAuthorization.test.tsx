import { act, create } from "react-test-renderer";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { OAuthAuthorization } from "./OAuthAuthorization";
import { api, type OAuthSessionInfo } from "../../../../api";
import { clearAuthSession, persistAuthSession } from "../../../../authSession";

const state = vi.hoisted(() => ({
  data: null as OAuthSessionInfo | null,
  error: null as Error | null,
  retainData: false,
}));
vi.mock("@/app/domainResources", () => ({
  invalidateDomains: vi.fn(),
  useDomainResource: (
    _domains: unknown,
    _loader: unknown,
    options: { enabled: boolean },
  ) => ({
    data: options.enabled || state.retainData ? state.data : null,
    error: options.enabled ? state.error : null,
    reload: vi.fn(),
  }),
}));
vi.mock("@/components/ui/toast", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/controls", () => ({ Input: "input" }));
vi.mock("@/components/shared/ManagementUi", () => ({ Field: "label" }));

let root: ReturnType<typeof create>;
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const storage = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  });
  persistAuthSession(undefined, "admin-fixture");
  state.data = null;
  state.error = null;
  state.retainData = false;
  vi.spyOn(api, "startOAuthProvider").mockResolvedValue({
    provider: "codex",
    state: "fixture-session",
    authorizationUrl: "https://provider.example.test/authorize",
    instructions: {
      redirectUri: "",
      callbackPort: 0,
      callbackPath: "",
      manualCallbackDelayMs: 0,
    },
  });
});
afterEach(async () => {
  await act(async () => root?.unmount());
  clearAuthSession();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it.each(["success", "error"] as const)(
  "keeps terminal OAuth %s visible after stopping polling",
  async (status) => {
    const authorized = vi.fn();
    const view = () => (
      <OAuthAuthorization
        provider="codex"
        projectId=""
        proxyUrl=""
        onAuthorized={authorized}
      />
    );
    await act(async () => {
      root = create(view());
    });
    await act(async () => root.root.findAllByType("button")[0].props.onClick());
    state.data = {
      provider: "codex",
      state: "fixture-session",
      status,
      accountId: 7,
      identityRevision: 11,
      ...(status === "error"
        ? { error: "provider rejected authorization" }
        : {}),
    };
    await act(async () => {
      root.update(view());
    });
    const output = JSON.stringify(root.toJSON());
    expect(output).toContain(
      status === "success" ? "授权已完成。" : "站点返回了无法识别的错误",
    );
    if (status === "error") {
      const expand = root.root
        .findAllByType("button")
        .find((button) => button.props.children === "查看原文");
      expect(expand).toBeTruthy();
      await act(async () => expand!.props.onClick({ stopPropagation() {} }));
      expect(JSON.stringify(root.toJSON())).toContain(
        "provider rejected authorization",
      );
    }
    expect(authorized).toHaveBeenCalledTimes(status === "success" ? 1 : 0);
    if (status === "success")
      expect(authorized).toHaveBeenCalledWith({
        accountId: 7,
        state: "fixture-session",
        prepared: false,
        identityRevision: 11,
      });
  },
);

it("takes the revision from the latest rebind session and ignores a previous session result", async () => {
  const authorized = vi.fn();
  const instructions = {
    redirectUri: "",
    callbackPort: 0,
    callbackPath: "",
    manualCallbackDelayMs: 0,
  };
  const rebind = vi
    .spyOn(api, "rebindOAuthConnection")
    .mockResolvedValueOnce({
      provider: "codex",
      state: "rebind-one",
      authorizationUrl: "https://provider.example/one",
      instructions,
    })
    .mockResolvedValueOnce({
      provider: "codex",
      state: "rebind-two",
      authorizationUrl: "https://provider.example/two",
      instructions,
    });
  const view = () => (
    <OAuthAuthorization
      provider="codex"
      projectId=""
      proxyUrl=""
      rebindAccountId={7}
      onAuthorized={authorized}
    />
  );
  await act(async () => {
    root = create(view());
  });
  await act(async () => root.root.findAllByType("button")[0].props.onClick());
  state.data = {
    provider: "codex",
    state: "rebind-one",
    status: "success",
    accountId: 7,
    identityRevision: 4,
  };
  await act(async () => root.update(view()));
  await act(async () => root.root.findAllByType("button")[0].props.onClick());
  expect(authorized).toHaveBeenCalledTimes(1);
  state.data = {
    provider: "codex",
    state: "rebind-two",
    status: "success",
    accountId: 7,
    identityRevision: 5,
  };
  await act(async () => root.update(view()));
  expect(rebind).toHaveBeenCalledTimes(2);
  expect(authorized).toHaveBeenLastCalledWith({
    accountId: 7,
    state: "rebind-two",
    prepared: false,
    identityRevision: 5,
  });
  expect(authorized).toHaveBeenCalledTimes(2);
});

it("does not authorize metadata writes when a success session lacks its committed revision", async () => {
  const authorized = vi.fn();
  const view = () => (
    <OAuthAuthorization
      provider="codex"
      projectId=""
      proxyUrl=""
      onAuthorized={authorized}
    />
  );
  await act(async () => {
    root = create(view());
  });
  await act(async () => root.root.findAllByType("button")[0].props.onClick());
  state.data = {
    provider: "codex",
    state: "fixture-session",
    status: "success",
    accountId: 7,
  };
  await act(async () => root.update(view()));
  expect(authorized).not.toHaveBeenCalled();
  expect(JSON.stringify(root.toJSON())).toContain("未返回本次授权的身份代次");
});

it("delivers a retained terminal authorization once even when the parent callback changes", async () => {
  state.retainData = true;
  const authorized = vi.fn();
  await act(async () => {
    root = create(
      <OAuthAuthorization
        provider="codex"
        projectId=""
        proxyUrl=""
        onAuthorized={authorized}
      />,
    );
  });
  await act(async () => root.root.findAllByType("button")[0].props.onClick());
  state.data = {
    provider: "codex",
    state: "fixture-session",
    status: "success",
    accountId: 7,
    identityRevision: 3,
  };
  await act(async () =>
    root.update(
      <OAuthAuthorization
        provider="codex"
        projectId=""
        proxyUrl=""
        onAuthorized={authorized}
      />,
    ),
  );
  const changedCallback = vi.fn();
  await act(async () =>
    root.update(
      <OAuthAuthorization
        provider="codex"
        projectId=""
        proxyUrl=""
        onAuthorized={changedCallback}
      />,
    ),
  );
  expect(authorized).toHaveBeenCalledOnce();
  expect(changedCallback).not.toHaveBeenCalled();
});
