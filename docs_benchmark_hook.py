import json
from pathlib import Path
from statistics import median
from textwrap import indent

from markdown import markdown as render_markdown

from benchmark.report import render_tables
from benchmark.workloads import WORKLOADS


def loop_panels(panels, *, markdown=True):
    sections = []
    markdown_attr = ' markdown="1"' if markdown else ""

    for loop, content in panels.items():
        hidden = " hidden" if loop == "uvloop" else ""
        sections.append(
            f'<div data-benchmark-loop="{loop}"{hidden}{markdown_attr}>\n\n'
            f"{content}\n\n</div>"
        )

    return "\n\n".join(sections)


def render_summary(result):
    cards = []
    rounds = result["settings"]["rounds"]

    for scenario, client, label in (
        ("h1", "redc-threaded", "RedC threaded · HTTP/1.1 · 64 in flight"),
        ("h2", "redc-asyncio", "RedC asyncio · HTTP/2 · 64 in flight"),
        ("h3", "redc-asyncio", "RedC asyncio · HTTP/3 · 64 in flight"),
    ):
        rates = [
            sample["req_s"]
            for sample in result["samples"]
            if sample["scenario"] == scenario
            and sample["client"] == client
            and "failure" not in sample
        ]
        value = (
            f"**{median(rates):,.0f}** requests/s"
            if len(rates) == rounds
            else "Incomplete"
        )
        cards.append(f'<div markdown="1">\n\n{value}<br>\n{label}\n\n</div>')

    return (
        '<div class="results-summary" markdown="1">\n\n'
        + "\n\n".join(cards)
        + "\n\n</div>"
    )


def render_workloads(runs, realtime=False):
    statuses = {}

    for loop, (filename, run) in runs.items():
        settings = run["settings"]
        rounds = settings["rounds"]
        planned = rounds * len(settings["pairs"])
        completed = [sample for sample in run["samples"] if "failure" not in sample]
        status = (
            f"{len(completed)} of {planned} trials completed across {rounds} rounds."
        )
        if realtime:
            events = sum(sample.get("events", 0) for sample in completed)
            status += f" The completed SSE trials delivered {events:,} events in order."

        statuses[loop] = (
            f"{status} [Raw samples and dependency versions](data/{filename})"
        )

    _, default = runs["asyncio"]
    scenarios = {scenario for scenario, _ in default["settings"]["pairs"]}
    sections = []

    for scenario in WORKLOADS:
        if scenario not in scenarios:
            continue

        workload = WORKLOADS[scenario]
        body = f"{workload.description}\n\nbenchmark-table-{scenario}"
        sections.append(f'=== "{workload.label}"\n\n{indent(body, "    ")}')

    tabs = "\n\n".join(sections)
    return (
        f'{loop_panels(statuses)}\n\n<div class="benchmark-results" markdown="1">'
        f"\n\n{tabs}\n\n</div>"
    )


def load_runs(config):
    data = Path(config.docs_dir) / "benchmarks" / "data"
    filenames = {
        "asyncio": ("results.json", "realtime.json"),
        "uvloop": ("results-uvloop.json", "realtime-uvloop.json"),
    }
    http = {}
    realtime = {}

    for loop, paths in filenames.items():
        if loop == "uvloop" and not all((data / path).is_file() for path in paths):
            continue

        for runs, filename in zip((http, realtime), paths, strict=True):
            runs[loop] = (
                filename,
                json.loads((data / filename).read_text(encoding="utf-8")),
            )

    return http, realtime


def on_page_markdown(markdown, page, config, files):
    if page.file.src_path != "benchmarks/index.md":
        return markdown

    http, realtime = load_runs(config)
    summary = loop_panels(
        {loop: render_summary(run) for loop, (_, run) in http.items()}
    )
    return (
        markdown.replace("<!-- benchmark-summary -->", summary)
        .replace("<!-- benchmark-http -->", render_workloads(http))
        .replace(
            "<!-- benchmark-realtime -->", render_workloads(realtime, realtime=True)
        )
    )


def on_page_content(html, page, config, files):
    if page.file.src_path != "benchmarks/index.md":
        return html

    # Render the tables after Markdown has grouped the workload tabs.
    for runs in load_runs(config):
        tables = {loop: render_tables(run) for loop, (_, run) in runs.items()}
        for scenario in tables["asyncio"]:
            panels = {
                loop: render_markdown(table[scenario], extensions=["tables"])
                for loop, table in tables.items()
            }
            html = html.replace(
                f"<p>benchmark-table-{scenario}</p>",
                loop_panels(panels, markdown=False),
            )

    return html
