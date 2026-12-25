import { useDomainResource } from "@/app/domainResources";
import { ModelScope } from "./ModelScope";
import { ResourceFeedback } from "./ResourceFeedback";
import { api, modelNames } from "./resourceQueries";

/** 站点的禁用模型。values 为 null 时还没有改动，显示服务器上的值。 */
export function DisabledModels({
  siteId,
  values,
  onChange,
}: {
  siteId?: number;
  values: string[] | null;
  onChange: (models: string[]) => void;
}) {
  const details = useDomainResource(
    ["sites", "models"],
    async (signal) => {
      if (siteId === undefined) return { disabled: [], available: [] };
      const [disabled, available] = await Promise.all([
        api.getSiteDisabledModels(siteId, { signal }),
        api.getSiteAvailableModels(siteId, { signal }),
      ]);
      return {
        disabled: modelNames(disabled),
        available: modelNames(available),
      };
    },
    { resourceKey: siteId ?? "new" },
  );
  return (
    <>
      <ResourceFeedback
        loading={details.loading}
        error={details.error}
        retry={() => {
          void details.reload();
        }}
      />
      {(values || details.data) && (
        <ModelScope
          label="不参与路由的模型"
          values={values ?? details.data?.disabled ?? []}
          available={details.data?.available}
          onChange={onChange}
        />
      )}
    </>
  );
}
