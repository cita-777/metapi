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
  const error = ref(false);
  const revision = ref(0);
  let generation = 0;
  let disposed = false;
  onScopeDispose(() => { disposed = true; generation += 1; });

  async function select(image: T) {
    if (disposed || (image === selected.value && !error.value)) return;
    const retry = error.value;
    const request = ++generation;
    selected.value = image;
    error.value = false;
    if (image === displayed.value && !retry) return;
    try {
      await decode(image.src);
      if (!disposed && request === generation) {
        error.value = false;
        displayed.value = image;
        revision.value += 1;
      }
    } catch {
      if (disposed || request !== generation) return;
      selected.value = displayed.value;
      error.value = true;
    }
  }
  const failed = (source: string) => {
    if (!disposed && source === displayed.value.src) error.value = true;
  };
  return { selected, displayed, error, revision, failed, select };
}
