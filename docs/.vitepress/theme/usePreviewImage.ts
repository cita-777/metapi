import { onScopeDispose, ref, shallowRef } from "vue";

const decodeImage = async (source: string) => {
  const image = new Image();
  image.src = source;
  await image.decode();
};

/** 下一张完成解码后再过渡；快速切换和页面卸载均使旧结果失效。 */
export function usePreviewImage<T extends { src: string }>(initial: T, decode = decodeImage) {
  const selected = shallowRef(initial);
  const displayed = shallowRef(initial);
  const error = ref("");
  let generation = 0;
  let disposed = false;
  onScopeDispose(() => { disposed = true; generation += 1; });

  async function select(image: T) {
    if (disposed || image === selected.value) return;
    const request = ++generation;
    selected.value = image;
    error.value = "";
    if (image === displayed.value) return;
    try {
      await decode(image.src);
      if (!disposed && request === generation) displayed.value = image;
    } catch {
      if (disposed || request !== generation) return;
      selected.value = displayed.value;
      error.value = "截图暂时未加载，请重试";
    }
  }
  return { selected, displayed, error, select };
}
