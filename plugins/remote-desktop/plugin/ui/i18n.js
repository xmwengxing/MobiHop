/* 远程桌面插件静态页面双语切换：默认中文，跟随宿主 host.locale 或 mhop.locale 切到英文。
 * 只替换带 data-en / data-en-html / data-en-placeholder 的静态 HTML 文本；
 * 不触碰 DOM id、class、data-* 与 app.js 动态生成的业务文案。 */
(() => {
  "use strict";
  const origText = new WeakMap();
  const origHtml = new WeakMap();
  const origAttrs = new WeakMap();

  function normalizeLocale(locale) {
    return /^en(?:-|$)/i.test(String(locale || "")) ? "en-US" : "zh-CN";
  }

  function apply(locale) {
    const lang = normalizeLocale(locale);
    document.documentElement.lang = lang === "en-US" ? "en" : "zh-CN";
    document.querySelectorAll("[data-en]").forEach((el) => {
      if (!origText.has(el)) origText.set(el, el.textContent);
      el.textContent = lang === "en-US" ? el.getAttribute("data-en") || "" : origText.get(el);
    });
    document.querySelectorAll("[data-en-html]").forEach((el) => {
      if (!origHtml.has(el)) origHtml.set(el, el.innerHTML);
      el.innerHTML = lang === "en-US" ? el.getAttribute("data-en-html") || "" : origHtml.get(el);
    });
    document.querySelectorAll("[data-en-placeholder]").forEach((el) => {
      let attrs = origAttrs.get(el);
      if (!attrs) {
        attrs = {};
        origAttrs.set(el, attrs);
      }
      if (!("placeholder" in attrs)) attrs.placeholder = el.getAttribute("placeholder") || "";
      el.setAttribute("placeholder", lang === "en-US" ? el.getAttribute("data-en-placeholder") || "" : attrs.placeholder);
    });
  }

  let current = "zh-CN";
  try {
    current = localStorage.getItem("mhop.locale") || navigator.language || current;
  } catch (_) {
    // 沙箱 iframe 禁用 localStorage 时仍可由 host.locale 切换。
  }

  function boot() {
    apply(current);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();

  window.addEventListener("message", (event) => {
    if (window.parent === window || event.source !== window.parent) return;
    const data = event.data;
    if (!data || typeof data !== "object" || data.method !== "host.locale") return;
    current = data.params && data.params.locale;
    apply(current);
  });

  window.MrdI18n = {
    apply,
    getLocale: () => normalizeLocale(current),
    setLocale: (locale) => {
      current = locale;
      apply(current);
    },
  };
})();
