<script setup lang="ts">
import { computed } from "vue";
import { useSiteLocale } from "./useSiteLocale";
const { t } = useSiteLocale();
const items = computed(() => [
  { question: t("faqQuestion1"), answer: t("faqAnswer1") },
  { question: t("faqQuestion2"), answer: t("faqAnswer2") },
  { question: t("faqQuestion3"), answer: t("faqAnswer3") },
]);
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
