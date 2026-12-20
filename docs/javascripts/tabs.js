const tabMotion = window.matchMedia("(prefers-reduced-motion: no-preference)");
let previousPage;

document$.subscribe(() => {
  const tabs = document.querySelector(".md-tabs");
  const active = tabs?.querySelector(".md-tabs__item--active .md-tabs__link");
  const current = { path: window.location.pathname, tab: active?.href };
  const previous = previousPage;
  previousPage = current;

  if (!tabMotion.matches) {
    return;
  }

  if (previous && previous.path !== current.path) {
    document.querySelector(".md-content__inner")?.classList.add("md-content__inner--entering");
  }

  if (!tabs || !active) {
    return;
  }

  if (!previous) {
    tabs.classList.add("md-tabs--entering");
    return;
  }

  if (!previous.tab || previous.tab === current.tab) {
    return;
  }

  const links = Array.from(tabs.querySelectorAll(".md-tabs__link"));
  const oldPosition = links.find((link) => link.href === previous.tab)?.getBoundingClientRect();
  const newPosition = active.getBoundingClientRect();

  if (oldPosition?.width && newPosition.width) {
    active.style.setProperty("--rd-tab-offset", `${oldPosition.left - newPosition.left}px`);
    active.style.setProperty("--rd-tab-scale", oldPosition.width / newPosition.width);
    active.classList.add("md-tabs__link--sliding");
  }
});
