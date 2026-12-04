<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { withBase } from "vitepress";
import type { PiState } from "../../../src/brand/pi";
import PiAvatar from "./PiAvatar.vue";
import GatewayArchitecture from "./GatewayArchitecture.vue";
import FaqAccordion from "./FaqAccordion.vue";
import { mountLandingMotion } from "./landingMotion";
import { usePreviewImage } from "./usePreviewImage";
import dashboard from "../../screenshots/dashboard.png";
import routes from "../../screenshots/routes.png";
import models from "../../screenshots/model-marketplace.png";
import playground from "../../screenshots/playground.png";

const shots = [
  { name: "仪表盘", src: dashboard },
  { name: "智能路由", src: routes },
  { name: "模型广场", src: models },
  { name: "模型操练场", src: playground },
];
const { selected: shot, displayed: displayedShot, error: shotError, select: selectShot } = usePreviewImage(shots[0]);
const home = ref<HTMLElement>();
let stopMotion: (() => void) | undefined;
onMounted(() => { if (home.value) stopMotion = mountLandingMotion(home.value); });
onBeforeUnmount(() => stopMotion?.());
const states: Array<{
  id: PiState;
  label: string;
  heading: string;
}> = [
  {
    id: "idle",
    label: "待命",
    heading: "准备好，等你的下一次请求。",
  },
  {
    id: "working",
    label: "处理中",
    heading: "这次请求，正在认真处理。",
  },
  {
    id: "success",
    label: "已完成",
    heading: "收到了，这次请求已完成。",
  },
  {
    id: "warning",
    label: "需留意",
    heading: "有些记录，值得你留意。",
  },
  {
    id: "error",
    label: "请求失败",
    heading: "这次没有完成，一起看看原因。",
  },
  {
    id: "unknown",
    label: "状态未知",
    heading: "暂时看不到最新状态。",
  },
];
const state = ref<PiState>("idle");
const currentState = computed(
  () => states.find((item) => item.id === state.value)!,
);
</script>

<template>
  <div ref="home" class="metapi-home">
    <div class="page-scroll-progress" aria-hidden="true" />
    <section class="hero" aria-labelledby="brand-title">
      <div class="hero-brand" data-reveal>
        <h1 id="brand-title">Metapi</h1>
        <PiAvatar
          class="mascot-main"
          follow-pointer
          label="蓝色毛绒 π 吉祥物"
        />
      </div>
      <h2 data-reveal data-reveal-order="1">中转站的中转站，<span>让连接简单一点。</span></h2>
      <div data-reveal data-reveal-order="2">
        <p class="lede">
          汇聚多个 AI 中转站、账号与模型。<br />一个入口，连接你熟悉的工具。
        </p>
        <div class="actions">
          <a class="button primary" :href="withBase('/getting-started')"
            >开始使用</a
          >
          <a class="button" href="https://github.com/cita-777/metapi/releases"
            >下载桌面版</a
          >
        </div>
      </div>
      <div class="protocols" data-reveal data-reveal-order="3">
        <span>连接你正在使用的工具</span>
        <span>Claude Code</span>
        <span>Codex</span>
        <span>Cursor</span>
        <span>Open WebUI</span>
      </div>
    </section>
    <section class="wrap product-section" id="product">
      <div class="preview-frame" data-reveal :aria-busy="shot !== displayedShot">
        <div class="frame-bar">
          <span class="frame-dots" aria-hidden="true">
            <i> </i>
            <i> </i>
            <i> </i>
          </span>
          <b>Metapi · {{ displayedShot.name }}</b>
          <span :role="shotError ? 'status' : undefined">{{ shotError || '产品界面预览' }}</span>
        </div>
        <div class="shot-viewport">
          <Transition name="shot-swap">
            <img :key="displayedShot.name" :src="displayedShot.src" :alt="`Metapi ${displayedShot.name}界面`" width="1440" height="900" loading="lazy" />
          </Transition>
        </div>
      </div>
      <div class="pill-tabs" aria-label="产品界面" data-reveal data-reveal-order="1">
        <button
          v-for="item in shots"
          :key="item.name"
          type="button"
          :aria-pressed="shot === item"
          @click="selectShot(item)"
        >
          {{ item.name }}
        </button>
      </div>
    </section>
    <section
      class="wrap capabilities"
      id="features"
      aria-labelledby="capabilities-title"
    >
      <div class="section-head" data-reveal>
        <div>
          <span class="kicker">Metapi 能做什么</span>
          <h2 id="capabilities-title">分散的能力，<br />在这里连接。</h2>
        </div>
        <p>一个入口，管理多个上游。<br />把时间留给真正想做的事。</p>
      </div>
      <GatewayArchitecture />
      <div class="capability-grid">
        <article class="capability routing" data-reveal>
          <div class="route-visual" aria-hidden="true">
            <div><span>模型请求</span><b>智能路由</b></div>
            <div class="route-options">
              <span>成本</span><span>余额</span><span>使用情况</span>
            </div>
          </div>
          <div class="capability-copy">
            <h3>把合适的路，交给 Metapi。</h3>
            <p>
              按策略选择通道，在请求失败时尝试可用通道。调用记录与用量汇总，让每一步都有据可查。
            </p>
            <a :href="withBase('/configuration')"
              >查看路由配置 <span aria-hidden="true">↗</span></a
            >
          </div>
        </article>
        <article class="capability local" data-reveal data-reveal-order="1">
          <div class="local-symbol" aria-hidden="true">⌘</div>
          <div class="capability-copy">
            <span class="kicker">运行在你自己的环境</span>
            <h3>你的网关，你来掌控。</h3>
            <p>
              MIT
              开源。支持桌面与服务器部署，按自己的需要管理账号、配置与调用记录。
            </p>
            <a :href="withBase('/deployment')"
              >选择部署方式 <span aria-hidden="true">↗</span></a
            >
          </div>
        </article>
      </div>
    </section>
    <section class="wrap states" id="companion">
      <div class="states-layout">
        <div class="state-stage" data-reveal data-reveal-order="1">
          <PiAvatar
            class="state-mascot"
            :state="state"
            :label="`π 当前演示：${currentState.label}`"
          />
          <div class="state-label">
            <i aria-hidden="true"> </i>
            <span>{{ currentState.label }}</span>
          </div>
          <div class="state-meta">状态演示 · 未连接真实实例</div>
        </div>
        <div class="state-content" data-reveal>
          <h2>这只 π，<br />有状态，也有表情。</h2>
          <div
            class="state-options"
            role="group"
            aria-label="切换 π 的演示状态"
          >
            <button
              v-for="item in states"
              :key="item.id"
              type="button"
              :aria-pressed="state === item.id"
              @click="state = item.id"
            >
              {{ item.label }}
            </button>
          </div>
          <div class="state-explanation" aria-live="polite">
            <Transition name="state-copy" mode="out-in">
              <strong :key="state">{{ currentState.heading }}</strong>
            </Transition>
          </div>
          <p class="demo-note">
            选择一种状态，看看 π
            如何回应。具体原因与处理入口，会在管理端与表情一同展示。
          </p>
        </div>
      </div>
    </section>
    <section class="setup" id="start">
      <div class="wrap">
        <div class="section-head" data-reveal>
          <div>
            <span class="kicker">从这里，开始连接</span>
            <h2>三步，把 π 接回家。</h2>
          </div>
          <p>从第一次启动，到第一条请求。<br />每一步都有文档相伴。</p>
        </div>
        <div class="steps">
          <div class="step" data-reveal>
            <small>部署</small>
            <h3>选你习惯的方式</h3>
            <p>使用 Docker 自托管，或下载适合你系统的桌面客户端。</p>
            <a :href="withBase('/deployment')">查看部署指南</a>
          </div>
          <div class="step" data-reveal data-reveal-order="1">
            <small>连接</small>
            <h3>带上你的上游</h3>
            <p>添加中转站、兼容接口或 OAuth 账号，发现可用模型。</p>
            <a :href="withBase('/upstream-integration')">了解上游接入</a>
          </div>
          <div class="step" data-reveal data-reveal-order="2">
            <small>开始</small>
            <h3>给工具一个新入口</h3>
            <p>配置接口地址与下游密钥，发出你的第一条请求。</p>
            <a :href="withBase('/client-integration')">连接你的客户端</a>
          </div>
        </div>
      </div>
    </section>
    <section class="wrap faq">
      <div class="faq-heading" data-reveal>
        <span class="kicker">常见问题</span>
        <h2>还有疑问？<br />从这里了解。</h2>
        <p>关于部署、费用与状态的简短回答。</p>
        <a :href="withBase('/faq')">查看完整常见问题 ↗</a>
      </div>
      <FaqAccordion />
    </section>
    <section class="wrap downloads" id="download">
      <div class="section-head" data-reveal>
        <div>
          <span class="kicker">开始使用</span>
          <h2>选你习惯的方式，<br />把 π 接回家。</h2>
        </div>
        <p>本地桌面，或自己的服务器。<br />同一个 Metapi，一样顺手。</p>
      </div>
      <div class="download-options">
        <a href="https://github.com/cita-777/metapi/releases" data-reveal
          ><span class="download-symbol" aria-hidden="true">↓</span>
          <h3>桌面客户端</h3>
          <p>macOS · Windows · Linux</p>
          <strong>查看最新发布版本 ↗</strong></a
        >
        <a :href="withBase('/deployment')" data-reveal data-reveal-order="1"
          ><span class="download-symbol" aria-hidden="true">⌁</span>
          <h3>服务器部署</h3>
          <p>Docker 与自托管部署</p>
          <strong>阅读部署指南 ↗</strong></a
        >
      </div>
    </section>
    <section class="closing">
      <h2 data-reveal>下一次连接，从这里开始。</h2>
      <p data-reveal data-reveal-order="1">让工具回归顺手，让 AI 回归创造。</p>
      <div class="actions" data-reveal data-reveal-order="2">
        <a class="button primary" :href="withBase('/getting-started')"
          >开始使用 Metapi</a
        >
        <a class="button" href="https://github.com/cita-777/metapi"
          >参与开源贡献</a
        >
      </div>
    </section>

    <div class="resource-footer wrap" data-reveal>
      <div>
        <strong>Metapi</strong>
        <p>中转站的中转站。<br />开源、开放，让连接简单一点。</p>
      </div>
      <div>
        <b>开始</b><a :href="withBase('/getting-started')">快速上手</a
        ><a :href="withBase('/deployment')">部署指南</a
        ><a href="https://github.com/cita-777/metapi/releases">发布版本</a>
      </div>
      <div>
        <b>使用文档</b><a :href="withBase('/upstream-integration')">上游接入</a
        ><a :href="withBase('/client-integration')">客户端接入</a
        ><a :href="withBase('/configuration')">配置说明</a>
      </div>
      <div>
        <b>开源与帮助</b><a href="https://github.com/cita-777/metapi">源代码</a
        ><a :href="withBase('/faq')">常见问题</a
        ><a :href="withBase('/README')">参与文档维护</a>
      </div>
    </div>
  </div>
</template>

<style scoped>
* {
  box-sizing: border-box;
}
.metapi-home {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font-family: var(--font);
  line-height: 1.6;
}
.metapi-home h1,
.metapi-home h2,
.metapi-home h3 {
  font-family: var(--font-display);
  font-weight: 500;
}
a {
  color: inherit;
  text-decoration: none;
}
button {
  font: inherit;
  cursor: pointer;
}
button:focus-visible,
a:focus-visible,
summary:focus-visible {
  outline: 3px solid var(--blue);
  outline-offset: 5px;
}
::selection {
  background: #94d8fb;
  color: #142a3b;
}
.hero h2 span {
  color: var(--blue);
}
.actions {
  display: flex;
  justify-content: center;
  gap: 12px;
  margin: 27px 0 0;
}
.button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 48px;
  padding: 11px 24px;
  border: 1px solid var(--line);
  border-radius: 999px;
  background: transparent;
  color: var(--ink);
  font-size: 15px;
  font-weight: 550;
  transition:
    transform 0.2s,
    background 0.2s;
}
.button:hover {
  transform: translateY(-2px);
  background: var(--soft);
}
.button.primary {
  background: var(--ink);
  color: var(--paper);
  border-color: var(--ink);
}
.button.primary:hover {
  background: var(--blue);
  border-color: var(--blue);
  color: #fff;
}
.protocols span:first-child {
  color: var(--muted);
  font-size: 12px;
  font-weight: 400;
}
.section-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-end;
  gap: 30px;
  margin-bottom: 36px;
}
.section-head h2,
.story h2 {
  font-size: clamp(27px, 3vw, 40px);
  line-height: 1.3;
  letter-spacing: -1px;
  font-weight: 550;
  margin: 7px 0 0;
}
.section-head p {
  color: var(--muted);
  max-width: 350px;
  font-size: 15px;
  margin: 0;
}
.kicker {
  font-size: 12px;
  letter-spacing: 1.6px;
  color: var(--blue);
  font-weight: 600;
}
.frame-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 13px 20px;
  border-bottom: 1px solid var(--line);
  font-size: 12px;
  color: var(--muted);
}
.frame-bar b {
  color: var(--ink);
  font-size: 13px;
  font-weight: 550;
}
.frame-dots {
  display: flex;
  gap: 5px;
}
.frame-dots i {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--line);
}
.pill-tabs {
  display: flex;
  gap: 10px;
  justify-content: center;
  margin: 24px 0 0;
  flex-wrap: wrap;
}
.pill-tabs button {
  font-size: 13px;
  border: 1px solid transparent;
  padding: 8px 16px;
  border-radius: 999px;
  color: var(--muted);
  background: transparent;
}
.pill-tabs button[aria-pressed="true"] {
  background: var(--soft);
  color: var(--blue);
  border-color: var(--line);
}
.states-layout {
  display: grid;
  grid-template-columns: 1fr 1.1fr;
  gap: 80px;
  align-items: center;
}
.state-stage {
  position: relative;
  display: flex;
  align-items: center;
  flex-direction: column;
  min-width: 0;
  background: radial-gradient(ellipse at 50% 50%, var(--soft), transparent 67%);
  padding: 10px 0;
}
.state-mascot {
  width: min(320px, 100%);
  aspect-ratio: 1;
}
.state-label {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 14px;
  font-weight: 550;
  margin-top: 10px;
}
.state-label i {
  width: 7px;
  height: 7px;
  background: var(--blue);
  border-radius: 50%;
}
.state-meta {
  font-size: 12px;
  color: var(--muted);
  margin-top: 5px;
}
.state-options {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 8px;
  margin: 23px 0;
}
.state-options button {
  border: 1px solid var(--line);
  background: transparent;
  color: var(--muted);
  border-radius: 10px;
  font-size: 14px;
  padding: 11px 8px;
}
.state-options button[aria-pressed="true"] {
  background: var(--ink);
  color: var(--paper);
  border-color: var(--ink);
}
.state-explanation {
  border-top: 1px solid var(--line);
  padding-top: 20px;
  min-height: 50px;
}
.state-explanation strong {
  display: block;
  font-size: 16px;
  font-weight: 550;
  margin-bottom: 6px;
}
.states h2 {
  font-size: 38px;
  line-height: 1.35;
  font-weight: 550;
  letter-spacing: -1px;
  margin: 8px 0 0;
}
.demo-note {
  color: var(--muted);
  font-size: 12px;
  line-height: 1.7;
  margin-top: 18px;
}
.steps {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 46px;
  margin-top: 42px;
}
.step h3 {
  font-size: 20px;
  font-weight: 550;
  margin: 13px 0 10px;
}
.step p {
  font-size: 14px;
  color: var(--muted);
  margin: 0;
}
.step small {
  font-size: 12px;
  color: var(--blue);
  font-weight: 600;
}
.step a {
  display: inline-block;
  font-size: 14px;
  font-weight: 550;
  border-bottom: 1px solid var(--blue);
  color: var(--blue);
  margin-top: 18px;
}
.closing h2 {
  font-size: clamp(27px, 3vw, 38px);
  font-weight: 550;
  letter-spacing: -1px;
  margin: 0 0 13px;
}
.closing p {
  font-size: 15px;
  color: var(--muted);
  margin: 0;
}
@media (max-width: 780px) {
  .hero {
    min-height: calc(100svh - 65px);
    padding-top: 25px;
  }
  .hero-brand {
    min-height: 200px;
  }
  .hero h1 {
    font-size: clamp(56px, 14vw, 88px);
  }
  .mascot-main {
    width: 165px;
    margin-left: -9px;
  }
  .hero h2 {
    font-size: 28px;
    letter-spacing: -0.6px;
  }
  .lede {
    font-size: 15px;
    max-width: 330px;
  }
  .protocols {
    gap: 16px;
    font-size: 13px;
    margin-top: 31px;
  }
  .protocols span:first-child {
    width: 100%;
  }
  .wrap {
    padding: 62px 22px;
  }
  .section-head {
    display: block;
  }
  .section-head p {
    margin-top: 17px;
  }
  .states-layout {
    grid-template-columns: 1fr;
    gap: 15px;
  }
  .state-stage {
    order: 1;
  }
  .state-content {
    order: 0;
  }
  .state-mascot {
    width: 240px;
  }
  .states h2 {
    font-size: 29px;
  }
  .state-explanation {
    min-height: 50px;
  }
  .steps {
    grid-template-columns: 1fr;
    gap: 30px;
  }
  .step h3 {
    margin-top: 6px;
  }
  .step a {
    margin-top: 10px;
  }
  .setup {
    padding: 50px 0;
  }
  .faq h2 {
    font-size: 28px;
  }
  .closing {
    padding: 48px 22px;
  }
  .actions {
    gap: 9px;
  }
  .button {
    padding: 11px 20px;
    font-size: 14px;
  }
  .frame-bar {
    padding: 10px 12px;
  }
  .frame-bar > span {
    font-size: 10px;
  }
}
@media (max-width: 420px) {
  .hero h1 {
    font-size: clamp(40px, calc(33.333vw - 66.667px), 74px);
  }
  .mascot-main {
    width: 140px;
  }
  .hero-brand {
    min-height: 180px;
  }
  .hero h2 {
    font-size: 25px;
  }
}
@media (prefers-reduced-motion: reduce) {
  html {
    scroll-behavior: auto;
  }
  *,
  *:before,
  *:after {
    animation: none !important;
    transition: none !important;
  }
}

/* OpenBot 的内容层次：居中品牌首屏 → 产品大图 → 能力分区 → 问答与下载。 */
.hero {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-direction: column;
  text-align: center;
  min-height: 0;
  padding: 78px 24px 40px;
  overflow: visible;
}
.hero::before {
  content: "";
  position: absolute;
  z-index: 0;
  inset: 0;
  pointer-events: none;
  background-image:
    linear-gradient(var(--line) 1px, transparent 1px),
    linear-gradient(90deg, var(--line) 1px, transparent 1px);
  background-size: 48px 48px;
  opacity: 0.35;
  mask-image: radial-gradient(ellipse at center, #000, transparent 72%);
}
.hero > * {
  position: relative;
}
.hero-brand {
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 260px;
  margin: 12px 0 5px;
  gap: 8px;
}
.hero h1 {
  letter-spacing: -0.055em;
  line-height: 1;
  margin: 0;
  position: relative;
  z-index: 1;
  font-size: clamp(90px, 12vw, 160px);
  font-weight: 400;
}
.mascot-main {
  aspect-ratio: 1;
  position: relative;
  flex: none;
  margin-left: 4px;
  width: 260px;
  margin: 0;
  transform: rotate(-4deg);
}
.hero h2 {
  font-weight: 550;
  letter-spacing: -1px;
  line-height: 1.3;
  font-size: clamp(24px, 2.3vw, 30px);
  margin: 0 0 17px;
}
.lede {
  color: var(--muted);
  margin: 0 auto;
  max-width: 690px;
  font-size: 18px;
  line-height: 1.8;
}
.protocols {
  display: flex;
  justify-content: center;
  gap: 28px;
  align-items: center;
  font-weight: 550;
  flex-wrap: wrap;
  margin-top: 28px;
  font-size: 13px;
}
.wrap {
  margin: auto;
  max-width: 1240px;
  padding: 96px 30px 0;
}
.product-section {
  padding-top: 42px;
}
.preview-frame {
  background: var(--surface);
  border: 1px solid var(--line);
  overflow: hidden;
  border-radius: 18px;
  box-shadow:
    0 0 65px #168bd016,
    0 24px 60px #1631470a;
}
.preview-frame img {
  display: block;
  width: 100%;
  aspect-ratio: auto;
  height: auto;
}
.section-head h2,
.states h2,
.faq h2 {
  font-size: clamp(34px, 4.4vw, 54px);
  line-height: 1.2;
  letter-spacing: -1.5px;
}
.capability-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 24px;
  margin-top: 28px;
}
.capability {
  min-width: 0;
  border: 1px solid var(--line);
  border-radius: 24px;
  overflow: hidden;
  background: var(--surface);
}
.capability-copy {
  padding: 30px;
}
.capability h3 {
  font-size: 23px;
  font-weight: 550;
  line-height: 1.4;
  margin: 0;
  letter-spacing: -0.5px;
}
.capability p {
  color: var(--muted);
  font-size: 15px;
  line-height: 1.8;
  margin: 13px 0 0;
}
.capability a {
  display: inline-block;
  margin-top: 18px;
  font-size: 14px;
  color: var(--blue);
}
.route-visual {
  margin: 30px 30px 0;
  padding: 20px;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--paper);
  font-size: 13px;
}
.route-visual > div {
  display: flex;
  justify-content: space-between;
  gap: 10px;
}
.route-visual b {
  color: var(--blue);
  font-weight: 550;
}
.route-visual .route-options {
  border-top: 1px solid var(--line);
  margin-top: 15px;
  padding-top: 15px;
  color: var(--muted);
}
.local {
  background: var(--soft);
  display: flex;
  flex-direction: row-reverse;
  align-items: center;
}
.local .capability-copy {
  flex: 1;
}
.local .kicker {
  display: block;
  margin-bottom: 10px;
  letter-spacing: 0;
}
.local-symbol {
  color: var(--blue);
  opacity: 0.4;
  font-size: 78px;
  padding-right: 26px;
}
.states {
  padding-top: 100px;
  padding-bottom: 96px;
}
.setup {
  background: var(--soft);
  margin-top: 0;
  padding: 70px 0;
}
.setup .wrap {
  padding-bottom: 0;
  padding-top: 0;
}
.faq {
  max-width: 1240px;
  display: grid;
  grid-template-columns: 5fr 7fr;
  gap: 80px;
}
.faq-heading p {
  font-size: 15px;
  color: var(--muted);
}
.faq-heading a {
  display: inline-block;
  margin-top: 22px;
  color: var(--blue);
  font-size: 14px;
}
.faq h2 {
  font-size: 34px;
  font-weight: 550;
  letter-spacing: -1px;
  margin: 12px 0 20px;
}
.download-options {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 18px;
}
.download-options > a {
  border: 1px solid var(--line);
  border-radius: 22px;
  background: var(--surface);
  padding: 28px 32px;
}
.download-options > a:hover {
  border-color: var(--blue);
}
.download-symbol {
  color: var(--blue);
  font-size: 32px;
}
.download-options h3 {
  font-size: 24px;
  font-weight: 550;
  margin: 12px 0;
}
.download-options p {
  color: var(--muted);
  font-size: 14px;
  margin: 0 0 24px;
}
.download-options strong {
  font-size: 14px;
  color: var(--blue);
  font-weight: 550;
}
.closing {
  text-align: center;
  border-top: 1px solid var(--line);
  margin-top: 96px;
  padding: 80px 24px;
}
.resource-footer {
  display: grid;
  grid-template-columns: 2fr 1fr 1fr 1fr;
  gap: 40px;
  padding-top: 45px;
  padding-bottom: 45px;
  border-top: 1px solid var(--line);
}
.resource-footer strong {
  font-size: 30px;
  letter-spacing: -1px;
}
.resource-footer p,
.resource-footer a {
  color: var(--muted);
  font-size: 13px;
  line-height: 1.8;
}
.resource-footer b {
  font-size: 13px;
  font-weight: 550;
  margin-bottom: 18px;
  display: block;
}
.resource-footer a {
  display: block;
  margin-top: 10px;
}
.resource-footer a:hover {
  color: var(--blue);
}
@media (max-width: 780px) {
  .protocols { gap: 16px; }
  .hero {
    padding: 38px 20px 20px;
  }
  .hero-brand {
    min-height: 200px;
    gap: 0;
  }
  .hero h1 {
    font-size: clamp(56px, 14vw, 88px);
  }
  .mascot-main {
    width: 165px;
  }
  .hero h2 {
    font-size: 23px;
    line-height: 1.5;
  }
  .hero h2 span {
    display: block;
  }
  .lede {
    font-size: 15px;
  }
  .wrap {
    padding: 65px 22px 0;
  }
  .product-section {
    padding-top: 25px;
  }
  .capability-grid {
    grid-template-columns: 1fr;
    margin-top: 30px;
  }
  .capability-copy {
    padding: 24px;
  }
  .capability h3 {
    font-size: 21px;
  }
  .route-visual {
    margin: 24px 24px 0;
  }
  .local-symbol {
    font-size: 55px;
    padding-right: 18px;
  }
  .states {
    padding-bottom: 60px;
  }
  .setup .wrap {
    padding-top: 0;
  }
  .faq {
    grid-template-columns: 1fr;
    gap: 30px;
  }
  .faq-heading a {
    margin-top: 10px;
  }
  .download-options {
    grid-template-columns: 1fr;
  }
  .closing {
    margin-top: 65px;
    padding: 55px 22px;
  }
  .resource-footer {
    grid-template-columns: repeat(2, 1fr);
    gap: 30px;
    padding: 40px 22px;
  }
  .resource-footer > div:first-child {
    grid-column: 1/-1;
  }
}
@media (max-width: 420px) {
  .hero h1 {
    font-size: clamp(40px, calc(33.333vw - 66.667px), 74px);
  }
  .mascot-main {
    width: 140px;
  }
}
</style>
