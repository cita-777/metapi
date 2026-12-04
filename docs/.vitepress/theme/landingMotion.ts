const REVEAL_SELECTOR = "[data-reveal]";

/** 首页装饰动效的唯一生命周期 owner；保留浏览器原生滚动和惯性。 */
export function mountLandingMotion(root: HTMLElement): () => void {
  const document = root.ownerDocument;
  const view = document.defaultView;
  if (!view) return () => {};
  const reduced = view.matchMedia("(prefers-reduced-motion: reduce)");
  const elements = [...root.querySelectorAll<HTMLElement>(REVEAL_SELECTOR)];
  const animations = new Map<Element, Animation>();
  const pending = new Set(elements);
  let disposed = false;
  let frame = 0;
  let lastY = view.scrollY;
  let lastTime = view.performance.now();
  let speed = 0;
  let observer: IntersectionObserver | undefined;

  const reveal = (element: HTMLElement, animate = true) => {
    if (!pending.delete(element)) return;
    element.dataset.revealState = "shown";
    if (!animate || reduced.matches || typeof element.animate !== "function") {
      observer?.unobserve(element);
      return;
    }
    // 快速滚动时减少位移、延迟与时长，避免读者已经到达而内容仍在等待。
    const quick = view.performance.now() - lastTime < 160 ? Math.min(1, speed / 2.5) : 0;
    const duration = 720 - quick * 300;
    const distance = 26 - quick * 12;
    const order = Math.max(0, Math.min(4, Number(element.dataset.revealOrder) || 0));
    const animation = element.animate([
      { opacity: 0, translate: `0 ${distance}px` },
      { opacity: 1, translate: "0 0" },
    ], {
      duration, delay: order * 75 * (1 - quick),
      easing: "cubic-bezier(0.22, 1, 0.36, 1)", fill: "backwards",
    });
    animations.set(element, animation);
    if (document.hidden) animation.pause();
    const finished = () => { animations.delete(element); observer?.unobserve(element); };
    void animation.finished.then(finished, finished);
  };
  const updateScroll = () => {
    frame = 0;
    if (disposed) return;
    const now = view.performance.now();
    const elapsed = now - lastTime;
    const sample = Math.abs(view.scrollY - lastY) / Math.max(16, elapsed);
    speed = elapsed > 160 ? sample : speed * 0.35 + sample * 0.65;
    lastY = view.scrollY;
    lastTime = now;
    const total = document.documentElement.scrollHeight - view.innerHeight;
    const progress = total > 0 ? Math.max(0, Math.min(1, view.scrollY / total)) : 0;
    root.style.setProperty("--scroll-progress", String(progress));
  };
  const scheduleScroll = () => {
    if (!frame && !document.hidden) frame = view.requestAnimationFrame(updateScroll);
  };
  const visibilityChanged = () => {
    if (document.hidden) {
      view.cancelAnimationFrame(frame);
      frame = 0;
      for (const animation of animations.values()) animation.pause();
    } else {
      lastY = view.scrollY;
      lastTime = view.performance.now();
      speed = 0;
      for (const animation of animations.values()) animation.play();
      scheduleScroll();
    }
  };
  const showAll = () => {
    observer?.disconnect();
    for (const animation of animations.values()) animation.cancel();
    animations.clear();
    for (const element of pending) element.dataset.revealState = "shown";
    pending.clear();
  };
  const preferenceChanged = () => { if (reduced.matches) showAll(); };
  const focusChanged = (event: FocusEvent) => {
    if (!(event.target instanceof view.Element)) return;
    // 鼠标按下后不能突然结束位移动画，否则节点会在按下与抬起之间移走。
    if (!event.target.matches(":focus-visible")) return;
    // Tab 或锚点导航不等待装饰动画，包含嵌套的 reveal 容器。
    for (const element of pending) if (element.contains(event.target)) reveal(element, false);
    for (const [element, animation] of animations) if (element.contains(event.target)) animation.finish();
  };

  if (reduced.matches || !view.IntersectionObserver || !view.Element.prototype.animate) {
    showAll();
  } else {
    observer = new view.IntersectionObserver(entries => {
      if (disposed) return;
      for (const entry of entries) {
        if (entry.isIntersecting) reveal(entry.target as HTMLElement);
        else animations.get(entry.target)?.cancel();
      }
    }, { threshold: 0, rootMargin: "0px 0px -8% 0px" });
    for (const element of elements) {
      const rect = element.getBoundingClientRect();
      if (rect.top < view.innerHeight && rect.bottom > 0) { observer.observe(element); reveal(element); }
      else if (rect.bottom <= 0) reveal(element, false);
      else {
        element.dataset.revealState = "pending";
        observer.observe(element);
      }
    }
  }
  updateScroll();
  view.addEventListener("scroll", scheduleScroll, { passive: true });
  view.addEventListener("resize", scheduleScroll, { passive: true });
  document.addEventListener("visibilitychange", visibilityChanged);
  root.addEventListener("focusin", focusChanged);
  reduced.addEventListener("change", preferenceChanged);

  return () => {
    if (disposed) return;
    disposed = true;
    showAll();
    view.cancelAnimationFrame(frame);
    view.removeEventListener("scroll", scheduleScroll);
    view.removeEventListener("resize", scheduleScroll);
    document.removeEventListener("visibilitychange", visibilityChanged);
    root.removeEventListener("focusin", focusChanged);
    reduced.removeEventListener("change", preferenceChanged);
    root.style.removeProperty("--scroll-progress");
    for (const element of elements) delete element.dataset.revealState;
  };
}
