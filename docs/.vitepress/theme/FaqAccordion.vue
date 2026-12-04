<script setup lang="ts">
const items = [
  {
    question: "Metapi 本身提供模型额度吗？",
    answer: "Metapi 是聚合网关。你需要自行接入上游站点、接口密钥或受支持的 OAuth 账号；额度和调用费用由对应上游决定。",
  },
  {
    question: "可以在自己的设备上运行吗？",
    answer: "可以。支持 Docker / Compose 自托管，也提供桌面客户端。部署方式和系统支持范围见部署文档与最新发布版本。",
  },
  {
    question: "毛绒 π 的表情能代替监控告警吗？",
    answer: "它用于快速识别当前操作或检查结果。具体原因、检查时间与处理入口会同时保留；未知或过期数据不会显示为正常。",
  },
];
</script>

<template>
  <div class="faq-body">
    <details v-for="(item, index) in items" :key="item.question" class="faq-item" data-reveal :data-reveal-order="index">
      <summary class="faq-trigger">
        {{ item.question }}
        <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M4 8l6 6 6-6" /></svg>
      </summary>
      <div class="faq-answer"><p>{{ item.answer }}</p></div>
    </details>
  </div>
</template>

<style scoped>
.faq-item { border-bottom: 1px solid var(--line); }
.faq-trigger {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  padding: 24px 0;
  width: 100%;
  min-height: 64px;
  text-align: left;
  list-style: none;
  color: var(--ink);
  font-family: var(--font);
  font-size: 17px;
  line-height: 1.6;
  font-weight: 550;
  cursor: pointer;
}
.faq-trigger::-webkit-details-marker { display: none; }
.faq-item:first-child .faq-trigger { padding-top: 8px; }
.faq-trigger:focus-visible { outline: 2px solid var(--blue); outline-offset: 4px; border-radius: 5px; }
.faq-trigger svg { width: 18px; height: 18px; flex: none; fill: none; stroke: var(--muted); stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; transition: transform 320ms var(--motion-ease), stroke 200ms ease; }
.faq-item[open] .faq-trigger svg { transform: rotate(180deg); stroke: var(--blue); }
.faq-answer p { margin: 0; padding: 0 30px 24px 0; color: var(--muted); font-size: 15px; line-height: 1.9; }
/* 原生 details 保留无脚本与旧浏览器行为；支持时增强展开和收拢过程。 */
@supports (interpolate-size: allow-keywords) and selector(::details-content) {
  .faq-item { interpolate-size: allow-keywords; }
  .faq-item::details-content {
    block-size: 0;
    opacity: 0;
    overflow: clip;
    transition: block-size 420ms var(--motion-ease), opacity 260ms ease, content-visibility 420ms allow-discrete;
  }
  .faq-item[open]::details-content { block-size: auto; opacity: 1; }
}
@media (max-width: 780px) { .faq-trigger { font-size: 15px; gap: 16px; } .faq-answer p { font-size: 14px; padding-right: 0; } }
@media (prefers-reduced-motion: reduce) { .faq-item::details-content { transition: none; } }
</style>
