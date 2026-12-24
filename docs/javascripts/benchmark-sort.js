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

document.querySelectorAll(".benchmark-results table").forEach((table) => {
  const cells = Array.from(table.tBodies[0].rows, (row) => row.cells[1]);
  const values = cells.map((cell) => Number.parseFloat(cell.textContent.replaceAll(",", "")));
  const largest = Math.max(...values.filter(Number.isFinite));

  cells.forEach((cell, index) => {
    if (Number.isFinite(values[index])) {
      const [median, range] = cell.textContent.split(" (");
      if (range) {
        const small = document.createElement("small");
        small.textContent = `(${range}`;
        cell.replaceChildren(`${median} `, small);
      }
      cell.style.setProperty("--size", values[index] / largest);
    }
  });
  enableBenchmarkSorting(table);
});

const loopControl = document.querySelector(".benchmark-loop");

if (loopControl && document.querySelector('.benchmark-results [data-benchmark-loop="uvloop"]')) {
  const panels = document.querySelectorAll("[data-benchmark-loop]");
  const showLoop = (loop) => {
    for (const panel of panels) {
      panel.hidden = panel.dataset.benchmarkLoop !== loop;
    }
  };

  // The browser restores the checked option after a reload.
  loopControl.addEventListener("change", (event) => showLoop(event.target.value));
  showLoop(loopControl.querySelector(":checked").value);
  loopControl.hidden = false;
}
