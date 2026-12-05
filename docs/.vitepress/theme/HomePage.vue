<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import type { PiState } from "../../../src/brand/pi";
import PiAvatar from "./PiAvatar.vue";
import GatewayArchitecture from "./GatewayArchitecture.vue";
import FaqAccordion from "./FaqAccordion.vue";
import { mountLandingMotion } from "./landingMotion";
import { usePreviewImage } from "./usePreviewImage";
import { useSiteLocale } from "./useSiteLocale";
import dashboard from "../../screenshots/dashboard.png";
import routes from "../../screenshots/routes.png";
import models from "../../screenshots/model-marketplace.png";
import playground from "../../screenshots/playground.png";

const { locale, t, docLink } = useSiteLocale();
const shots = [
  { id: "dashboard", src: dashboard },
  { id: "routes", src: routes },
  { id: "models", src: models },
  { id: "playground", src: playground },
] as const;
const { selected: shot, displayed: displayedShot, error: shotError, revision: shotRevision, failed: shotFailed, select: selectShot } = usePreviewImage<(typeof shots)[number]>(shots[0]);
const home = ref<HTMLElement>();
const previewImage = ref<HTMLImageElement>();
let stopMotion: (() => void) | undefined;
onMounted(() => {
  if (home.value) stopMotion = mountLandingMotion(home.value);
  if (previewImage.value?.complete && !previewImage.value.naturalWidth) {
    shotFailed(previewImage.value.getAttribute('src') || '');
  }
});
onBeforeUnmount(() => stopMotion?.());
const stateIds: PiState[] = ["idle", "working", "success", "warning", "error", "unknown"];
const states = computed(() => stateIds.map(id => ({ id, label: t(`state.${id}`), heading: t(`stateHeading.${id}`) })));
const state = ref<PiState>("idle");
const currentState = computed(() => states.value.find(item => item.id === state.value)!);
</script>

<template>
  <div ref="home" class="metapi-home" :lang="locale">
    <div class="page-scroll-progress" aria-hidden="true" />
    <section class="hero" aria-labelledby="brand-title">
      <div class="hero-brand" data-reveal>
        <h1 id="brand-title">Metapi</h1>
        <PiAvatar class="mascot-main" follow-pointer :label="t('mascotLabel')" />
      </div>
      <h2 data-reveal data-reveal-order="1">{{ t('heroTitle') }}<span>{{ t('heroAccent') }}</span></h2>
      <div data-reveal data-reveal-order="2">
        <p class="lede">{{ t('heroDescription') }}<br />{{ t('heroDescriptionEnd') }}</p>
        <div class="actions">
          <a class="button primary" :href="docLink('/getting-started')">{{ t('getStarted') }}</a>
          <a class="button" href="https://github.com/cita-777/metapi/releases">{{ t('downloadDesktop') }}</a>
        </div>
      </div>
      <div class="protocols" data-reveal data-reveal-order="3">
        <span>{{ t('toolsLabel') }}</span><span>Claude Code</span><span>Codex</span><span>Cursor</span><span>Open WebUI</span>
      </div>
    </section>
    <section class="wrap product-section" id="product">
      <div class="preview-frame" data-reveal :aria-busy="shot !== displayedShot">
        <div class="frame-bar">
          <span class="frame-dots" aria-hidden="true"><i></i><i></i><i></i></span>
          <b>Metapi · {{ t(displayedShot.id) }}</b>
          <span :role="shotError ? 'status' : undefined">{{ shotError ? t('imageError') : t('productPreview') }}</span>
        </div>
        <div class="shot-viewport">
          <Transition name="shot-swap">
            <img ref="previewImage" :key="`${displayedShot.id}-${shotRevision}`" :src="displayedShot.src" :alt="`Metapi ${t(displayedShot.id)} ${t('screenshotSuffix')}`" width="1440" height="900" loading="lazy" @error="shotFailed(($event.currentTarget as HTMLImageElement).getAttribute('src') || '')" />
          </Transition>
        </div>
      </div>
      <div class="pill-tabs" :aria-label="t('productTabs')" data-reveal data-reveal-order="1">
        <button v-for="item in shots" :key="item.id" type="button" :aria-pressed="shot === item" @click="selectShot(item)">{{ t(item.id) }}</button>
      </div>
    </section>
    <section class="wrap capabilities" id="features" aria-labelledby="capabilities-title">
      <div class="section-head" data-reveal>
        <div><span class="kicker">{{ t('featuresKicker') }}</span><h2 id="capabilities-title">{{ t('featuresTitle') }}<br />{{ t('featuresTitleEnd') }}</h2></div>
        <p>{{ t('featuresDescription') }}<br />{{ t('featuresDescriptionEnd') }}</p>
      </div>
      <GatewayArchitecture />
      <div class="capability-grid">
        <article class="capability routing" data-reveal>
          <div class="route-visual" aria-hidden="true">
            <div><span>{{ t('request') }}</span><b>{{ t('smartRouting') }}</b></div>
            <div class="route-options"><span>{{ t('cost') }}</span><span>{{ t('balance') }}</span><span>{{ t('usage') }}</span></div>
          </div>
          <div class="capability-copy">
            <h3>{{ t('routingTitle') }}</h3><p>{{ t('routingDescription') }}</p>
            <a :href="docLink('/configuration')">{{ t('routingLink') }} <span aria-hidden="true">↗</span></a>
          </div>
        </article>
        <article class="capability local" data-reveal data-reveal-order="1">
          <div class="local-symbol" aria-hidden="true">⌘</div>
          <div class="capability-copy">
            <span class="kicker">{{ t('localKicker') }}</span><h3>{{ t('localTitle') }}</h3><p>{{ t('localDescription') }}</p>
            <a :href="docLink('/deployment')">{{ t('deploymentLink') }} <span aria-hidden="true">↗</span></a>
          </div>
        </article>
      </div>
    </section>
    <section class="wrap states" id="companion">
      <div class="states-layout">
        <div class="state-stage" data-reveal data-reveal-order="1">
          <PiAvatar class="state-mascot" :state="state" :label="t('stateDemoLabel') + currentState.label" />
          <div class="state-label"><i aria-hidden="true"></i><span>{{ currentState.label }}</span></div>
          <div class="state-meta">{{ t('stateDemoMeta') }}</div>
        </div>
        <div class="state-content" data-reveal>
          <h2>{{ t('companionTitle') }}<br />{{ t('companionTitleEnd') }}</h2>
          <div class="state-options" role="group" :aria-label="t('stateOptions')">
            <button v-for="item in states" :key="item.id" type="button" :aria-pressed="state === item.id" @click="state = item.id">{{ item.label }}</button>
          </div>
          <div class="state-explanation" aria-live="polite"><Transition name="state-copy" mode="out-in"><strong :key="state">{{ currentState.heading }}</strong></Transition></div>
          <p class="demo-note">{{ t('demoNote') }}</p>
        </div>
      </div>
    </section>
    <section class="setup" id="start">
      <div class="wrap">
        <div class="section-head" data-reveal>
          <div><span class="kicker">{{ t('setupKicker') }}</span><h2>{{ t('setupTitle') }}</h2></div>
          <p>{{ t('setupDescription') }}<br />{{ t('setupDescriptionEnd') }}</p>
        </div>
        <div class="steps">
          <div class="step" data-reveal><small>{{ t('stepDeploy') }}</small><h3>{{ t('stepDeployTitle') }}</h3><p>{{ t('stepDeployDescription') }}</p><a :href="docLink('/deployment')">{{ t('deploymentGuide') }}</a></div>
          <div class="step" data-reveal data-reveal-order="1"><small>{{ t('stepConnect') }}</small><h3>{{ t('stepConnectTitle') }}</h3><p>{{ t('stepConnectDescription') }}</p><a :href="docLink('/upstream-integration')">{{ t('upstreamGuide') }}</a></div>
          <div class="step" data-reveal data-reveal-order="2"><small>{{ t('stepStart') }}</small><h3>{{ t('stepStartTitle') }}</h3><p>{{ t('stepStartDescription') }}</p><a :href="docLink('/client-integration')">{{ t('clientGuide') }}</a></div>
        </div>
      </div>
    </section>
    <section class="wrap faq">
      <div class="faq-heading" data-reveal><span class="kicker">{{ t('faqKicker') }}</span><h2>{{ t('faqTitle') }}<br />{{ t('faqTitleEnd') }}</h2><p>{{ t('faqDescription') }}</p><a :href="docLink('/faq')">{{ t('faqLink') }} ↗</a></div>
      <FaqAccordion />
    </section>
    <section class="wrap downloads" id="download">
      <div class="section-head" data-reveal>
        <div><span class="kicker">{{ t('getStarted') }}</span><h2>{{ t('downloadTitle') }}<br />{{ t('downloadTitleEnd') }}</h2></div>
        <p>{{ t('downloadDescription') }}<br />{{ t('downloadDescriptionEnd') }}</p>
      </div>
      <div class="download-options">
        <a href="https://github.com/cita-777/metapi/releases" data-reveal><span class="download-symbol" aria-hidden="true">↓</span><h3>{{ t('desktopTitle') }}</h3><p>macOS · Windows · Linux</p><strong>{{ t('latestRelease') }} ↗</strong></a>
        <a :href="docLink('/deployment')" data-reveal data-reveal-order="1"><span class="download-symbol" aria-hidden="true">⌁</span><h3>{{ t('serverTitle') }}</h3><p>{{ t('serverDescription') }}</p><strong>{{ t('readDeployment') }} ↗</strong></a>
      </div>
    </section>
    <section class="closing">
      <h2 data-reveal>{{ t('closingTitle') }}</h2><p data-reveal data-reveal-order="1">{{ t('closingDescription') }}</p>
      <div class="actions" data-reveal data-reveal-order="2"><a class="button primary" :href="docLink('/getting-started')">{{ t('startMetapi') }}</a><a class="button" href="https://github.com/cita-777/metapi">{{ t('contribute') }}</a></div>
    </section>
    <div class="resource-footer wrap" data-reveal>
      <div><strong>Metapi</strong><p>{{ t('footerTagline') }}<br />{{ t('footerDescription') }}</p></div>
      <div><b>{{ t('footerStart') }}</b><a :href="docLink('/getting-started')">{{ t('quickStart') }}</a><a :href="docLink('/deployment')">{{ t('deployment') }}</a><a href="https://github.com/cita-777/metapi/releases">{{ t('releases') }}</a></div>
      <div><b>{{ t('docs') }}</b><a :href="docLink('/upstream-integration')">{{ t('upstreams') }}</a><a :href="docLink('/client-integration')">{{ t('clients') }}</a><a :href="docLink('/configuration')">{{ t('configuration') }}</a></div>
      <div><b>{{ t('footerHelp') }}</b><a href="https://github.com/cita-777/metapi">{{ t('source') }}</a><a :href="docLink('/faq')">{{ t('faq') }}</a><a :href="docLink('/README')">{{ t('editDocs') }}</a></div>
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
.metapi-home:lang(en) .hero h2 span { display: block; }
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
