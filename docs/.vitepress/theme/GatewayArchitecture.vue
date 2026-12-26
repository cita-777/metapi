<script setup lang="ts">
import { computed, ref } from "vue";
import { useSiteLocale } from "./useSiteLocale";
import PiAvatar from "./PiAvatar.vue";
import claudeCodeIcon from "./icons/claude-code.svg";
import codexIcon from "./icons/codex.svg";
import cursorIcon from "./icons/cursor.svg";
import openWebUiIcon from "./icons/open-webui.svg";

const { t, docLink } = useSiteLocale();

const active = ref<string | null>(null);
const clients = [
  { id: "claude", name: "Claude Code", icon: claudeCodeIcon, href: "/client-integration#claude-code" },
  { id: "codex", name: "Codex", icon: codexIcon, href: "/client-integration#codex-cli" },
  { id: "cursor", name: "Cursor", icon: cursorIcon, href: "/client-integration#cursor" },
  { id: "webui", name: "Open WebUI", icon: openWebUiIcon, href: "/client-integration#open-webui" },
];
const upstreams = computed(() => [
  { id: "relay", name: t("relayName"), detail: "New API · AnyRouter · Sub2API", icon: "layers", href: "/upstream-integration#📦-中转聚合平台接入" },
  { id: "api", name: t("apiName"), detail: "OpenAI · Claude · Gemini", icon: "globe", href: "/upstream-integration" },
  { id: "oauth", name: t("oauthName"), detail: t("oauthDetail"), icon: "key", href: "/oauth" },
]);
const icons: Record<string, string> = {
  layers: "M3 7l9-4 9 4-9 4z M3 12l9 4 9-4 M3 17l9 4 9-4",
  globe: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0 M3 12h18 M12 3c-5 5-5 13 0 18 5-5 5-13 0-18z",
  key: "M14 14a6 6 0 1 0-4-4L3 17v4h4v-3h3z M16 7h.01",
};
const branches = [
  ...clients.map((node, index) => ({
    id: node.id,
    path: `M230 ${106 + index * 80} C310 ${106 + index * 80} 300 226 380 226`,
  })),
  ...upstreams.value.map((node, index) => ({
    id: node.id,
    path: `M620 226 C700 226 690 ${134 + index * 106} 770 ${134 + index * 106}`,
  })),
];
</script>

<template>
  <figure class="architecture" :aria-label="t('architectureLabel')">
    <div class="architecture-stage">
      <svg class="architecture-wires" viewBox="0 0 1000 420" preserveAspectRatio="none" aria-hidden="true" data-reveal data-reveal-order="2">
        <g v-for="branch in branches" :key="branch.id" :class="{ 'wire-active': active === branch.id }">
          <path class="wire-base" :d="branch.path" />
          <path class="wire-highlight" :d="branch.path" />
        </g>
        <g class="wire-ports">
          <circle cx="380" cy="226" r="4" /><circle cx="620" cy="226" r="4" />
        </g>
        <path class="wire-direction" d="m348 222 4 4-4 4 m300-8 4 4-4 4" />
      </svg>

      <div class="architecture-side architecture-clients" data-reveal>
        <h3><span>01</span>{{ t('clientsHeading') }}</h3>
        <div class="architecture-node-list">
          <a
            v-for="node in clients" :key="node.id" class="architecture-node client-node"
            :href="docLink(node.href)"
            @mouseenter="active = node.id" @mouseleave="active = null"
            @focus="active = node.id" @blur="active = null"
          >
            <img
              class="client-logo" :class="{ 'client-logo--monochrome': node.id !== 'claude' }"
              :src="node.icon" width="24" height="24" alt="" aria-hidden="true" draggable="false"
            />
            <span>{{ node.name }}</span>
            <span class="node-arrow" aria-hidden="true">↗</span>
          </a>
        </div>
      </div>

      <div class="architecture-center" data-reveal data-reveal-order="1">
        <h3><span>02</span>{{ t('gatewayHeading') }}</h3>
        <div class="architecture-core">
          <PiAvatar class="architecture-pi" :label="t('piLabel')" />
          <strong>Metapi</strong>
          <span class="core-subtitle">{{ t('coreTagline') }}</span>
          <div class="core-functions"><span>{{ t('protocols') }}</span><span>{{ t('smartRouting') }}</span></div>
        </div>
        <span class="architecture-support">{{ t('architectureSupport') }}</span>
      </div>

      <div class="architecture-side architecture-upstreams" data-reveal data-reveal-order="2">
        <h3><span>03</span>{{ t('upstreamsHeading') }}</h3>
        <div class="architecture-node-list">
          <a
            v-for="node in upstreams" :key="node.id" class="architecture-node upstream-node"
            :href="docLink(node.href)"
            @mouseenter="active = node.id" @mouseleave="active = null"
            @focus="active = node.id" @blur="active = null"
          >
            <svg viewBox="0 0 24 24" aria-hidden="true"><path :d="icons[node.icon]" /></svg>
            <span class="upstream-copy"><b>{{ node.name }}</b><small>{{ node.detail }}</small></span>
            <span class="node-arrow" aria-hidden="true">↗</span>
          </a>
        </div>
      </div>
    </div>
    <figcaption data-reveal>
      <span>{{ t('architectureCaption') }}</span>
      <a :href="docLink('/client-integration')">{{ t('clientGuide') }} <span aria-hidden="true">↗</span></a>
    </figcaption>
  </figure>
</template>

<style scoped>
.architecture {
  margin: 44px 0 0;
  padding: 12px 0 0;
}
.architecture-stage {
  position: relative;
  height: 420px;
  width: 100%;
}
.architecture-stage h3 {
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 0;
  height: 30px;
  font-family: var(--font);
  font-size: 13px;
  font-weight: 500;
  color: var(--muted);
}
.architecture-stage h3 > span {
  font-size: 10px;
  font-variant-numeric: tabular-nums;
  color: var(--blue);
  opacity: 0.8;
}
.architecture-side, .architecture-center { position: absolute; top: 0; }
.architecture-clients { left: 0; width: 23%; }
.architecture-upstreams { right: 0; width: 23%; }
.architecture-center { left: 38%; width: 24%; text-align: center; }
.architecture-center h3 { justify-content: center; }
.architecture-upstreams h3 { justify-content: flex-start; }
.architecture-node-list { display: flex; flex-direction: column; }
.architecture-clients .architecture-node-list { gap: 16px; margin-top: 44px; }
.architecture-upstreams .architecture-node-list { gap: 22px; margin-top: 62px; }
.architecture-node {
  position: relative;
  display: flex;
  align-items: center;
  gap: 13px;
  width: 100%;
  padding: 0 18px;
  border-radius: 15px;
  color: var(--ink);
  background: var(--surface);
  box-shadow: 0 0 0 1px var(--line), 0 4px 9px #16314704, 0 12px 25px #16314704;
  text-decoration: none;
  transition: transform 180ms ease-out, box-shadow 180ms ease-out;
}
.client-node { height: 64px; font-size: 15px; font-weight: 500; }
.client-logo { width: 24px; height: 24px; flex: none; object-fit: contain; }
.dark .client-logo--monochrome { filter: invert(1); }
.upstream-node { height: 84px; }
.architecture-node > svg {
  width: 24px;
  height: 24px;
  flex: none;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.5;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.upstream-node > svg { color: var(--blue); }
.upstream-copy { display: flex; flex-direction: column; min-width: 0; gap: 5px; }
.upstream-copy b { font-weight: 550; font-size: 14px; }
.upstream-copy small { font-size: 10px; line-height: 1.5; color: var(--muted); }
.node-arrow { margin-left: auto; font-size: 13px; color: var(--muted); opacity: 0.5; }
.architecture-node:focus-visible, figcaption a:focus-visible {
  outline: 2px solid var(--blue);
  outline-offset: 5px;
}
@media (hover: hover) {
  .architecture-node:hover { transform: translateY(-2px); box-shadow: 0 0 0 1px var(--blue), 0 8px 22px #168bd014; }
  figcaption a:hover { text-decoration: underline; text-underline-offset: 4px; }
}
.architecture-core {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  height: 236px;
  margin-top: 78px;
  border: 1px solid color-mix(in srgb, var(--blue) 30%, var(--line));
  border-radius: 28px;
  background: var(--surface);
  box-shadow: 0 8px 18px #16314706, 0 25px 60px #168bd014, inset 0 -3px 0 var(--soft);
}
.architecture-pi { width: 91px; flex: none; margin-top: -5px; }
.architecture-core strong {
  margin-top: 1px;
  font-family: var(--font-display);
  font-size: 34px;
  line-height: 1.15;
  font-weight: 500;
  letter-spacing: -1px;
}
.core-subtitle { margin-top: 6px; font-size: 12px; color: var(--muted); }
.core-functions {
  display: flex;
  justify-content: center;
  gap: 20px;
  margin-top: 19px;
  padding-top: 12px;
  width: calc(100% - 38px);
  border-top: 1px solid var(--line);
  color: var(--blue);
  font-size: 11px;
}
.architecture-support { display: block; margin-top: 25px; font-size: 11px; color: var(--muted); }
.architecture-wires { position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none; overflow: visible; }
.architecture-wires path { fill: none; stroke-width: 1.25; vector-effect: non-scaling-stroke; }
.wire-base { stroke: color-mix(in srgb, var(--blue) 22%, var(--line)); }
.wire-highlight { stroke: var(--blue); opacity: 0; transition: opacity 180ms ease-out; }
.wire-active .wire-highlight { opacity: 1; }
.wire-ports { fill: var(--surface); stroke: var(--blue); stroke-width: 1.25; }
.wire-direction { stroke: var(--blue); stroke-linecap: round; stroke-linejoin: round; }
figcaption {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
  margin-top: 18px;
  padding: 22px 0;
  border-top: 1px solid var(--line);
  font-size: 13px;
  color: var(--muted);
}
figcaption a { display: inline-flex; align-items: center; gap: 10px; min-height: 32px; color: var(--blue); text-decoration: none; }
.dark .architecture-node { box-shadow: 0 0 0 1px var(--line); }
.dark .architecture-core { background: color-mix(in srgb, var(--surface) 90%, var(--blue)); }
@media (min-width: 781px) and (max-width: 1050px) {
  .architecture-node { padding: 0 12px; gap: 8px; }
  .client-node { font-size: 13px; }
  .architecture-node > svg, .client-logo { width: 20px; height: 20px; }
  .upstream-copy b { font-size: 12px; }
  .upstream-copy small { font-size: 10px; }
  .node-arrow { display: none; }
  .architecture-support { font-size: 10px; }
}
@media (max-width: 780px) {
  .architecture { margin-top: 32px; }
  .architecture-stage { display: flex; flex-direction: column; align-items: center; height: auto; }
  .architecture-wires { display: none; }
  .architecture-side, .architecture-center { position: relative; inset: auto; width: 100%; }
  .architecture-stage h3 { justify-content: center; }
  .architecture-clients .architecture-node-list { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 18px; }
  .client-node { height: 58px; padding: 0 13px; gap: 9px; font-size: 13px; }
  .client-logo { width: 20px; height: 20px; }
  .client-node .node-arrow { display: none; }
  .architecture-center { margin-top: 53px; max-width: 258px; }
  .architecture-center::before, .architecture-upstreams::before { content: ""; position: absolute; width: 1px; height: 30px; background: var(--blue); top: -42px; left: 50%; opacity: 0.5; }
  .architecture-center::after, .architecture-upstreams::after { content: ""; position: absolute; width: 6px; height: 6px; border-bottom: 1px solid var(--blue); border-right: 1px solid var(--blue); transform: rotate(45deg); top: -18px; left: calc(50% - 2.5px); }
  .architecture-core { margin-top: 16px; height: 230px; }
  .architecture-support { margin-top: 16px; }
  .architecture-upstreams { margin-top: 58px; }
  .architecture-upstreams .architecture-node-list { gap: 12px; margin-top: 18px; }
  .upstream-node { height: 76px; gap: 16px; }
  .upstream-copy small { font-size: 11px; }
  figcaption { flex-direction: column; gap: 4px; text-align: center; margin-top: 28px; padding: 20px 0; font-size: 12px; }
}
@media (prefers-reduced-motion: reduce) {
  .architecture-node, .wire-highlight { transition: none; }
  .architecture-node:hover { transform: none; }
}
</style>
