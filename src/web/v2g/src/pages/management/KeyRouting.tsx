import { useMemo } from "react";
import { X } from "lucide-react";
import { useDomainResource } from "@/app/domainResources";
import { Field } from "@/components/shared/ManagementUi";
import { TagPicker } from "@/components/shared/TagPicker";
import { Button } from "@/components/ui/button";
import { Combobox } from "@/components/ui/combobox";
import { Input } from "@/components/ui/controls";
import { resolveConnectionLabel, siteBeside } from "../../../../domain/connectionLabel";
import { ResourceFeedback } from "./ResourceFeedback";
import {
  api,
  hasSiteTokens,
  useAccounts,
  useSites,
  useTokens,
  type ManagementDownstreamKey,
} from "./resourceQueries";

export type KeyRoutingValue = Pick<
  ManagementDownstreamKey,
  | "allowedRouteIds"
  | "siteWeightMultipliers"
  | "excludedSiteIds"
  | "excludedCredentialRefs"
>;
type CredentialRef = KeyRoutingValue["excludedCredentialRefs"][number];

const refKey = (ref: CredentialRef) =>
  `${ref.kind}:${ref.siteId}:${ref.accountId}:${"tokenId" in ref ? ref.tokenId : ""}`;

interface Option<T> {
  key: string;
  label: string;
  value: T;
}

/** TagPicker 只认名称：同名的补上编号，已经选过但不存在的只写编号。 */
function NamedPicker<T>({
  label,
  placeholder,
  options,
  values,
  keyOf,
  missing,
  onChange,
}: {
  label: string;
  placeholder: string;
  options: Option<T>[];
  values: T[];
  keyOf: (value: T) => string;
  missing: (value: T) => string;
  onChange: (values: T[]) => void;
}) {
  const names = useMemo(() => {
    const count = new Map<string, number>();
    for (const { label: name } of options) count.set(name, (count.get(name) ?? 0) + 1);
    const byName = new Map<string, T>();
    const byKey = new Map<string, string>();
    for (const option of options) {
      const name = count.get(option.label) === 1 ? option.label : `${option.label} ${missing(option.value)}`;
      byName.set(name, option.value);
      byKey.set(option.key, name);
    }
    return { byName, byKey };
  }, [missing, options]);
  const chosen = new Map(
    values.map((value) => [names.byKey.get(keyOf(value)) ?? missing(value), value]),
  );
  return (
    <Field group label={label}>
      <TagPicker
        label={label}
        placeholder={placeholder}
        available={[...names.byName.keys()]}
        allowCustom={false}
        values={[...chosen.keys()]}
        onChange={(next) =>
          onChange(
            next.flatMap((name) => {
              const value = chosen.get(name) ?? names.byName.get(name);
              return value === undefined ? [] : [value];
            }),
          )
        }
      />
    </Field>
  );
}

const idKey = String;
const missingId = (id: number) => `#${id}`;
const missingRef = (ref: CredentialRef) => `#${"tokenId" in ref ? ref.tokenId : ref.accountId}`;

/** 限定密钥能用的路由、站点和凭据。放在折叠分组里，展开后才读取可选项。 */
export function KeyRouting({
  value,
  onChange,
}: {
  value: KeyRoutingValue;
  onChange: (change: Partial<KeyRoutingValue>) => void;
}) {
  const routes = useDomainResource(["routes"], (signal) => api.routes.choices({ signal }));
  const sites = useSites();
  const accounts = useAccounts();
  const tokens = useTokens();
  const routeOptions = useMemo(
    () =>
      (routes.data ?? []).map((route) => ({
        key: String(route.id),
        label: route.displayName || route.modelPattern,
        value: route.id,
      })),
    [routes.data],
  );
  const siteOptions = useMemo(
    () => (sites.data ?? []).map((site) => ({ key: String(site.id), label: site.name, value: site.id })),
    [sites.data],
  );
  const credentialOptions = useMemo(() => {
    const list = accounts.data?.accounts ?? [];
    const names = new Map(
      list.map((account) => {
        const { label } = resolveConnectionLabel(account);
        return [account.id, `${label} ${siteBeside(label, account.site.name)}`.trim()];
      }),
    );
    const refs: Option<CredentialRef>[] = [
      ...list
        .filter((account) => !hasSiteTokens(account) && !account.oauthProvider)
        .map((account) => ({
          label: names.get(account.id) ?? "",
          value: { kind: "default_api_key" as const, siteId: account.siteId, accountId: account.id },
        })),
      ...(tokens.data ?? []).map((token) => ({
        label: `${names.get(token.accountId) ?? token.site.name} / ${token.name}`,
        value: { kind: "account_token" as const, siteId: token.site.id, accountId: token.accountId, tokenId: token.id },
      })),
    ].map((option) => ({ ...option, key: refKey(option.value) }));
    return refs;
  }, [accounts.data, tokens.data]);

  const resources = [routes, sites, accounts, tokens];
  const failed = resources.find((resource) => resource.error);
  if (resources.some((resource) => !resource.data))
    return (
      <ResourceFeedback
        loading={!failed}
        error={failed?.error ?? null}
        retry={() => resources.forEach((resource) => void resource.reload())}
      />
    );
  const weights = Object.entries(value.siteWeightMultipliers);
  const nameOf = (id: string) => siteOptions.find((site) => site.key === id)?.label ?? `#${id}`;
  const setWeights = (next: [string, number][]) => onChange({ siteWeightMultipliers: Object.fromEntries(next) });
  return (
    <>
      <NamedPicker
        label="可用路由"
        placeholder="不限"
        options={routeOptions}
        values={value.allowedRouteIds}
        keyOf={idKey}
        missing={missingId}
        onChange={(allowedRouteIds) => onChange({ allowedRouteIds })}
      />
      <NamedPicker
        label="排除站点"
        placeholder="不排除"
        options={siteOptions}
        values={value.excludedSiteIds}
        keyOf={idKey}
        missing={missingId}
        onChange={(excludedSiteIds) => onChange({ excludedSiteIds })}
      />
      <NamedPicker
        label="排除凭据"
        placeholder="不排除"
        options={credentialOptions}
        values={value.excludedCredentialRefs}
        keyOf={refKey}
        missing={missingRef}
        onChange={(excludedCredentialRefs) => onChange({ excludedCredentialRefs })}
      />
      <Field group label="站点权重倍数">
        <Combobox
          aria-label="站点权重倍数"
          translateLabels={false}
          placeholder={weights.length > 0 ? "继续添加" : "默认都是 1"}
          options={siteOptions
            .filter((site) => !(site.key in value.siteWeightMultipliers))
            .map((site) => ({ value: site.key, label: site.label }))}
          value=""
          onValueChange={(id) => setWeights([...weights, [id, 1]])}
        />
        {weights.length > 0 && (
          <ul className="grid gap-2">
            {weights.map(([id, weight]) => (
              <li key={id} className="flex items-center gap-2">
                <span translate="no" className="min-w-0 flex-1 truncate text-sm">{nameOf(id)}</span>
                <Input
                  required
                  type="number"
                  min="0.01"
                  step="any"
                  className="w-24"
                  aria-label={`${nameOf(id)} 的权重倍数`}
                  // 清空时保留空框，由表单校验提示必填。
                  value={Number.isNaN(weight) ? "" : weight}
                  onChange={(event) =>
                    setWeights(weights.map((entry) => (entry[0] === id ? [id, event.target.valueAsNumber] : entry)))
                  }
                />
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={`移除 ${nameOf(id)}`}
                  onClick={() => setWeights(weights.filter((entry) => entry[0] !== id))}
                >
                  <X />
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Field>
    </>
  );
}
