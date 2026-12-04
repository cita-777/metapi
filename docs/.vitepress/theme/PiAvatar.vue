<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { withBase } from "vitepress";
import type { PiState } from "../../../src/brand/pi";
import type { MountedPi } from "../../../src/brand/piDom";

const props = withDefaults(
  defineProps<{ state?: PiState; followPointer?: boolean; label: string }>(),
  {
    state: "idle",
    followPointer: false,
  },
);
const host = ref<HTMLElement>();
const ready = ref(false);
let disposed = false;
let avatar: MountedPi | undefined;
onMounted(async () => {
  try {
    const { mountPi } = await import("../../../src/brand/piDom");
    if (disposed || !host.value) return;
    avatar = mountPi(host.value, {
      state: props.state,
      followPointer: props.followPointer,
    });
    ready.value = true;
  } catch {
    /* 静态图像是首次加载与初始化失败时的完整回退。 */
  }
});
watch(
  () => props.state,
  (state) => avatar?.update({ state }),
);
onBeforeUnmount(() => {
  disposed = true;
  avatar?.destroy();
});
</script>

<template>
  <div class="pi-avatar" role="img" :aria-label="label">
    <img
      v-show="!ready"
      :src="withBase('/logos/pi.svg')"
      alt=""
      width="320"
      height="320"
    />
    <div ref="host" class="pi-canvas" aria-hidden="true" />
  </div>
</template>

<style scoped>
.pi-avatar {
  position: relative;
  aspect-ratio: 1;
}
.pi-avatar img,
.pi-canvas {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
}
</style>
