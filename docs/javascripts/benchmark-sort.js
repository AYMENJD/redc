let selectedBenchmarkLoop = "asyncio";

function enableBenchmarkSorting(table) {
  const headers = Array.from(table.tHead.rows[0].cells).slice(1);
  const body = table.tBodies[0];
  const ranked = Array.from(body.rows, (row) => ({
    row,
    metrics: Array.from(row.cells).slice(1).map((cell) =>
      Number.parseFloat(cell.textContent.replaceAll(",", ""))
    ),
  })).filter(({ metrics }) => metrics.every(Number.isFinite));

  const throughputFirst = headers[0].textContent.endsWith("/s");
  let active = headers[0];
  active.setAttribute("aria-sort", throughputFirst ? "descending" : "ascending");

  headers.forEach((header, index) => {
    const button = document.createElement("button");
    button.className = "benchmark-sort";
    button.type = "button";
    button.textContent = header.textContent;

    const arrow = document.createElement("span");
    arrow.setAttribute("aria-hidden", "true");
    button.append(arrow);
    header.replaceChildren(button);

    button.addEventListener("click", () => {
      const previous = header.getAttribute("aria-sort");
      const ascending = previous ? previous === "descending" : index !== 0 || !throughputFirst;
      const direction = ascending ? 1 : -1;
      const sorted = ranked.slice().sort((a, b) => direction * (a.metrics[index] - b.metrics[index]));

      active.removeAttribute("aria-sort");
      active = header;
      active.setAttribute("aria-sort", ascending ? "ascending" : "descending");
      body.prepend(...sorted.map(({ row }) => row));
    });
  });
}

document$.subscribe(() => {
  document.querySelectorAll(".benchmark-results table").forEach((table) => {
    if (!table.querySelector(".benchmark-sort")) {
      enableBenchmarkSorting(table);
    }
  });

  const control = document.querySelector(".benchmark-loop");
  const panels = document.querySelectorAll("[data-benchmark-loop]");
  if (!control || !document.querySelector('.benchmark-results [data-benchmark-loop="uvloop"]')) {
    return;
  }

  function showLoop(loop) {
    selectedBenchmarkLoop = loop;
    for (const panel of panels) {
      panel.hidden = panel.dataset.benchmarkLoop !== loop;
    }
  }

  if (control.hidden) {
    control.querySelector(`[value="${selectedBenchmarkLoop}"]`).checked = true;
    control.addEventListener("change", (event) => showLoop(event.target.value));
    showLoop(selectedBenchmarkLoop);
    control.hidden = false;
  }
});
