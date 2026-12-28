import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { Field } from '@/components/shared/ManagementUi';
import { TagPicker } from '@/components/shared/TagPicker';

/** 模型名列表。知道有哪些模型时可以搜索选择，两种情况都能直接输入。 */
export function ModelScope({
  values,
  onChange,
  label = '允许使用的模型',
  placeholder = '输入模型名',
  hint,
  available,
  bare = false,
}: {
  values: string[];
  onChange: (values: string[]) => void;
  label?: string;
  /** 还没有添加模型时显示，例如“不限”。 */
  placeholder?: string;
  hint?: string;
  available?: string[];
  /** 折叠段的标题已经写了是什么，里面不再写一遍。 */
  bare?: boolean;
}) {
  return (
    <Field group bare={bare} label={label} hint={hint}>
      <TagPicker
        label={label}
        values={values}
        onChange={onChange}
        placeholder={placeholder}
        available={available}
        icon={(name) => <BrandAvatar model={name} size={14} />}
      />
    </Field>
  );
}
