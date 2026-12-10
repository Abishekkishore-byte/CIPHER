// Motion for the landing pages: reveals as you scroll, a cursor light on cards, the tour that
// plays itself, and the nav following the section you are in. Decoration only: everything works
// without it, and a visitor who asks for reduced motion gets none of it.
"use strict";
(() => {
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---- reveal as it scrolls in, staggered across siblings ----------------------------------
  const TARGETS = [
    "main section:not(.hero) .kicker", "main section:not(.hero) h2", "main section:not(.hero) .sub",
    ".stage", ".fx", ".tour", ".app-facts li", ".dl-option", ".faq details", ".faq-help", ".lab",
    ".install-steps > li", ".verify-row", ".ticker-label",
  ].join(",");
  if (!still && "IntersectionObserver" in window) {
    const fold = window.innerHeight;
    const seen = new IntersectionObserver((entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        e.target.classList.add("in");
        seen.unobserve(e.target);
      }
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    for (const el of document.querySelectorAll(TARGETS)) {
      // Only what is still below the fold is hidden first, so nothing on screen blinks out.
      if (el.getBoundingClientRect().top < fold) continue;
      const siblings = [...el.parentElement.children].filter((c) => c.matches(TARGETS));
      el.style.transitionDelay = `${Math.min(siblings.indexOf(el), 6) * 70}ms`;
      el.classList.add("reveal");
      seen.observe(el);
    }
  }

  // ---- a soft light that follows the pointer across cards -----------------------------------
  if (!still && matchMedia("(hover: hover)").matches) {
    for (const card of document.querySelectorAll(".fx, .dl-option, .stage, .lab")) {
      card.classList.add("spot");
      card.addEventListener("pointermove", (e) => {
        const r = card.getBoundingClientRect();
        card.style.setProperty("--mx", `${e.clientX - r.left}px`);
        card.style.setProperty("--my", `${e.clientY - r.top}px`);
      });
    }
  }

  // ---- the tour plays itself until someone takes over ---------------------------------------
  // Each step's progress line is a CSS animation; when it ends, the next step is shown. Hovering
  // pauses it, and a click or key on the tabs hands control to the visitor for good.
  const tour = document.querySelector(".tour");
  if (tour && !still) {
    const tabs = [...tour.querySelectorAll(".tour-tabs [role=tab]")];
    let mine = true;
    // It starts playing when it comes into view, so a visitor arrives at step one.
    const start = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting) && mine) { tour.classList.add("auto"); start.disconnect(); }
    }, { threshold: 0.35 });
    start.observe(tour);
    const stop = () => { mine = false; start.disconnect(); tour.classList.remove("auto"); };
    for (const t of tabs) {
      t.addEventListener("pointerdown", stop);
      t.addEventListener("keydown", stop);
      t.addEventListener("animationend", (e) => {
        if (!mine || e.animationName !== "tour-bar" || t.getAttribute("aria-selected") !== "true") return;
        tabs[(tabs.indexOf(t) + 1) % tabs.length].click();
      });
    }
  }

  // ---- the nav underlines the section you are reading ---------------------------------------
  const links = [...document.querySelectorAll('.nav nav a[href^="#"]')];
  const sections = links.map((a) => document.querySelector(a.getAttribute("href"))).filter(Boolean);
  if (sections.length && "IntersectionObserver" in window) {
    const spy = new IntersectionObserver((entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        for (const a of links) a.classList.toggle("here", a.getAttribute("href") === `#${e.target.id}`);
      }
    }, { rootMargin: "-45% 0px -50% 0px" });
    sections.forEach((s) => spy.observe(s));
  }
})();
