{
  const base = document.body.dataset.base;
  const root = document.documentElement;

  // Theme

  document.querySelector(".theme-toggle").addEventListener("click", () => {
    const dark = root.dataset.theme
      ? root.dataset.theme === "dark"
      : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    try {
      localStorage.setItem("theme", root.dataset.theme);
    } catch {}
  });

  // Code and tables

  for (const block of document.querySelectorAll(".highlight:has(pre)")) {
    if (block.closest(".doc-signature")) continue;

    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy";
    button.textContent = "Copy";
    button.addEventListener("click", async () => {
      const text = block.querySelector("pre").textContent;
      const lines = text.trimEnd().split("\n");
      // Copy only the input of a Python console example.
      const source = lines[0].startsWith(">>> ")
        ? lines.filter((line) => /^(>>>|\.\.\.)/.test(line)).map((line) => line.slice(4))
        : lines;
      try {
        await navigator.clipboard.writeText(source.join("\n"));
        button.textContent = "Copied";
      } catch {
        button.textContent = "Copy failed";
      }
      setTimeout(() => (button.textContent = "Copy"), 1500);
    });
    block.append(button);
  }

  // Let the keyboard scroll code that is wider than its box.
  for (const pre of document.querySelectorAll(".highlight pre")) {
    if (pre.scrollWidth > pre.clientWidth) pre.tabIndex = 0;
  }

  for (const table of document.querySelectorAll(".prose table")) {
    const wrapper = document.createElement("div");
    wrapper.className = "table";
    table.replaceWith(wrapper);
    wrapper.append(table);
  }

  // Tabs on the home page

  for (const group of document.querySelectorAll("[data-tabs]")) {
    const tabs = Array.from(group.querySelectorAll('[role="tab"]'));
    const select = (tab) => {
      for (const other of tabs) {
        const selected = other === tab;
        other.setAttribute("aria-selected", selected);
        other.tabIndex = selected ? 0 : -1;
        document.getElementById(other.getAttribute("aria-controls")).hidden = !selected;
      }
    };

    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => select(tab));
      tab.addEventListener("keydown", (event) => {
        const next = {
          ArrowRight: tabs[(index + 1) % tabs.length],
          ArrowLeft: tabs.at(index - 1),
          Home: tabs[0],
          End: tabs.at(-1),
        }[event.key];
        if (next) {
          event.preventDefault();
          select(next);
          next.focus();
        }
      });
    });
  }

  // Table of contents

  const toc = document.querySelector(".toc");
  if (toc) {
    const entries = Array.from(toc.querySelectorAll("a"), (link) => ({
      link,
      heading: document.getElementById(decodeURIComponent(link.hash.slice(1))),
    })).filter(({ heading }) => heading);
    let active;

    const update = () => {
      const line = Number.parseFloat(getComputedStyle(root).scrollPaddingTop) + 8;
      const atEnd = innerHeight + scrollY >= root.scrollHeight - 2 && scrollY > 0;
      const passed = entries.filter(({ heading }) => heading.getBoundingClientRect().top <= line);
      const current = (atEnd ? entries : passed).at(-1)?.link;
      if (current === active) return;
      active?.classList.remove("active");
      current?.classList.add("active");
      active = current;
      if (current) {
        const top = current.getBoundingClientRect().top - toc.getBoundingClientRect().top;
        if (top < 60 || top > toc.clientHeight - 60) {
          toc.scrollTop += top - toc.clientHeight / 2;
        }
      }
    };
    addEventListener("scroll", update, { passive: true });
    update();
  }

  document.querySelector(".side [aria-current]")?.scrollIntoView({ block: "nearest" });

  // Dialogs

  const menu = document.querySelector("dialog.menu");
  const search = document.querySelector("dialog.search");
  const input = search.querySelector("input");
  const list = search.querySelector("ul");
  const status = search.querySelector(".search-status");

  for (const dialog of [menu, search]) {
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog || event.target.closest("a")) dialog.close();
    });
  }
  document.querySelector(".menu-open").addEventListener("click", () => menu.showModal());

  // Search

  const plain = (html) =>
    new DOMParser().parseFromString(html, "text/html").body.textContent.replace(/\s+/g, " ").trim();

  let index;
  let results = [];
  let selected = 0;

  function loadIndex() {
    index ??= fetch(`${base}/search/search_index.json`)
      .then((response) => {
        if (!response.ok) throw new Error(response.statusText);
        return response.json();
      })
      .then(({ docs }) => {
        const pages = new Map();
        return docs.map(({ location, title, text }) => {
          const [path, hash] = location.split("#");
          const name = plain(title).replace("¶", "");
          if (!hash) pages.set(path, name);
          const body = plain(text).replaceAll("¶", "");
          return {
            location,
            title: name,
            text: body.startsWith(name) ? body.slice(name.length).trim() : body,
            page: hash ? pages.get(path) : "",
          };
        });
      })
      .catch((error) => {
        index = undefined;
        throw error;
      });
    return index;
  }

  function score(entry, words) {
    const title = entry.title.toLowerCase();
    const text = entry.text.toLowerCase();
    let total = entry.page ? 0 : 4;

    for (const word of words) {
      if (title === word) total += 40;
      else if (title.startsWith(word)) total += 24;
      else if (title.split(/[\s.]+/).some((part) => part.startsWith(word))) total += 16;
      else if (title.includes(word)) total += 5;
      else if (entry.page?.toLowerCase().includes(word)) total += 6 + (text.includes(word) ? 2 : 0);
      else if (text.includes(word)) total += 2 + Math.min(3, text.split(word).length - 2);
      else return 0;
    }
    return total;
  }

  // Page text is added as text nodes, never as markup.
  function marked(text, words) {
    const fragment = document.createDocumentFragment();
    const lower = text.toLowerCase();
    let at = 0;
    while (at < text.length) {
      const [start, word] = words
        .map((word) => [lower.indexOf(word, at), word])
        .filter(([found]) => found >= 0)
        .sort((a, b) => a[0] - b[0] || b[1].length - a[1].length)[0] ?? [text.length, ""];
      fragment.append(text.slice(at, start));
      if (word) {
        const mark = document.createElement("mark");
        mark.textContent = text.slice(start, start + word.length);
        fragment.append(mark);
      }
      at = start + word.length;
    }
    return fragment;
  }

  function choose(next) {
    list.children[selected]?.setAttribute("aria-selected", "false");
    selected = next;
    const option = list.children[selected];
    if (option) {
      option.setAttribute("aria-selected", "true");
      option.scrollIntoView({ block: "nearest" });
      input.setAttribute("aria-activedescendant", option.id);
    } else {
      input.removeAttribute("aria-activedescendant");
    }
  }

  async function run() {
    const query = input.value;
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    // Match HTTP/3 when someone types http3.
    const versions = words.map((word) => word.replace(/^http(?=[123])/, "http/"));
    const highlighted = [...new Set([...words, ...versions])];
    let entries;
    try {
      entries = await loadIndex();
    } catch {
      status.textContent = "Search could not load. Check your connection and try again.";
      return;
    }
    if (query !== input.value) return;

    results = words.length
      ? entries
          .map((entry) => ({ entry, points: Math.max(score(entry, words), score(entry, versions)) }))
          .filter(({ points }) => points)
          .sort((a, b) => b.points - a.points)
          .slice(0, 20)
          .map(({ entry }) => entry)
      : entries.filter(({ page, location }) => !page && location);

    status.textContent = !words.length
      ? "All pages"
      : results.length
        ? `${results.length === 20 ? "Top 20" : results.length} ${results.length === 1 ? "result" : "results"}`
        : `Nothing matches “${query.trim()}”`;

    list.replaceChildren(
      ...results.map((entry, position) => {
        const item = document.createElement("li");
        item.id = `search-result-${position}`;
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", "false");
        const link = document.createElement("a");
        link.href = `${base}/${entry.location}`;
        link.tabIndex = -1;
        const title = document.createElement("b");
        title.append(marked(entry.title, highlighted));
        if (entry.page) {
          const page = document.createElement("span");
          page.textContent = ` in ${entry.page}`;
          title.append(page);
        }
        link.append(title);
        const found = highlighted.map((word) => entry.text.toLowerCase().indexOf(word)).find((at) => at >= 0) ?? 0;
        const from = found > 40 ? entry.text.indexOf(" ", found - 30) + 1 : 0;
        const excerpt = entry.text.slice(from, from + 140);
        if (excerpt) {
          const small = document.createElement("small");
          small.append(from ? "… " : "", marked(excerpt, highlighted));
          link.append(small);
        }
        item.append(link);
        item.addEventListener("pointermove", () => selected !== position && choose(position));
        return item;
      }),
    );
    list.scrollTop = 0;
    selected = 0;
    choose(0);
  }

  function openSearch() {
    if (menu.open) menu.close();
    search.showModal();
    input.select();
    run();
  }

  document.querySelector(".search-open").addEventListener("click", openSearch);
  input.addEventListener("input", run);
  input.addEventListener("keydown", (event) => {
    if (event.isComposing) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const step = event.key === "ArrowDown" ? 1 : -1;
      if (results.length) choose((selected + step + results.length) % results.length);
    } else if (event.key === "Enter") {
      event.preventDefault();
      list.children[selected]?.querySelector("a").click();
    }
  });
  document.addEventListener("keydown", (event) => {
    const typing = event.target.closest("input, textarea, select, [contenteditable]");
    const shortcut =
      (event.key === "/" && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) ||
      (event.key.toLowerCase() === "k" && (event.ctrlKey || event.metaKey));
    if (shortcut && !search.open) {
      event.preventDefault();
      openSearch();
    }
  });
}
