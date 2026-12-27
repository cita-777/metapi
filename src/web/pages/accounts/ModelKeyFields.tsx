import { formInputStyle } from '../../components/formStyles.js';

export function ModelKeyFields({ create, limit, onCreate, onLimit }: {
  create: boolean;
  limit: string;
  onCreate?: (value: boolean) => void;
  onLimit: (value: string) => void;
}) {
  return (
    <div style={{ gridColumn: '1 / -1', display: 'grid', gap: 8 }}>
      {onCreate && <label>
        <input type="checkbox" checked={create} onChange={(event) => onCreate(event.target.checked)} /> 自动创建模型 Key
      </label>}
      {create ? (
        <>
          <label>消费限额（USD）
            <input type="number" step="any" min={0} placeholder="留空不限" value={limit}
              onChange={(event) => onLimit(event.target.value)} style={formInputStyle} />
          </label>
          <div className="info-tip">保存后会在你的 OpenRouter 账号中新建一个模型 Key</div>
        </>
      ) : <div className="info-tip">还没有可用于转发的模型 Key，请到令牌页新建或粘贴</div>}
    </div>
  );
}
