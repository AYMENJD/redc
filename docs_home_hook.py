"""Fill the home page with runnable samples, their output and the benchmark race."""

import html
import json
from pathlib import Path
from statistics import median

from properdocs.plugins import event_priority
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import PythonLexer

from benchmark.workloads import CLIENTS, WORKLOADS

SAMPLES = (
    ("request", "Request", "first-request.py"),
    ("concurrent", "Concurrent", "concurrent-requests.py"),
    ("stream", "Stream", "stream-response.py"),
    ("websocket", "WebSocket", "websocket-echo.py"),
    ("sse", "SSE", "server-sent-events.py"),
)
OUTPUT_LINES = 5
RACES = (
    ("h1", "HTTP/1.1", "results.json", "req_s", "requests per second over HTTP/1.1"),
    ("h2", "HTTP/2", "results.json", "req_s", "requests per second over HTTP/2"),
    ("h3", "HTTP/3", "results.json", "req_s", "requests per second over HTTP/3"),
    (
        "websocket",
        "WebSocket",
        "realtime.json",
        "messages_s",
        "WebSocket messages per second",
    ),
)


@event_priority(100)
def on_config(config):
    # mkdocstrings picks its templates by theme name, and this theme has none.
    config.theme.name = "material"
    return config


def tabs(name, label, panels):
    buttons = []
    bodies = []
    for index, (key, title, body) in enumerate(panels):
        selected = index == 0
        focus = "" if selected else ' tabindex="-1"'
        buttons.append(
            f'<button type="button" role="tab" id="{name}-tab-{key}" '
            f'aria-controls="{name}-{key}" aria-selected="{str(selected).lower()}"'
            f"{focus}>{title}</button>"
        )
        bodies.append(
            f'<div role="tabpanel" id="{name}-{key}" '
            f'aria-labelledby="{name}-tab-{key}"{"" if selected else " hidden"}>'
            f"{body}</div>"
        )
    return (
        f'<div class="{name}" data-tabs><div class="tablist" role="tablist" '
        f'aria-label="{label}">{"".join(buttons)}</div>{"".join(bodies)}</div>'
    )


def render_output(lines):
    shown = lines[:OUTPUT_LINES]
    if len(lines) > OUTPUT_LINES:
        shown = [*lines[: OUTPUT_LINES - 1], f"… {len(lines) - OUTPUT_LINES + 1} more"]
    text = html.escape("\n".join(shown))
    return f'<div class="output"><p>Output</p><pre tabindex="0">{text}</pre></div>'


def render_samples(docs):
    outputs = json.loads((docs / "snippets/outputs.json").read_text(encoding="utf-8"))
    panels = []
    for key, title, filename in SAMPLES:
        source = (docs / "snippets" / filename).read_text(encoding="utf-8")
        code = highlight(source, PythonLexer(), HtmlFormatter(cssclass="highlight"))
        panels.append((key, title, code + render_output(outputs[filename])))
    return f'<div class="demo">{tabs("samples", "Code samples", panels)}</div>'


def render_race(docs):
    panels = []
    for scenario, title, filename, metric, unit in RACES:
        run = json.loads(
            (docs / "benchmarks/data" / filename).read_text(encoding="utf-8")
        )
        rounds = run["settings"]["rounds"]
        rates = {}
        for sample in run["samples"]:
            if sample["scenario"] == scenario and "failure" not in sample:
                rates.setdefault(sample["client"], []).append(sample[metric])

        ranked = sorted(
            (
                (median(values), client)
                for client, values in rates.items()
                if len(values) == rounds
            ),
            reverse=True,
        )
        fastest = ranked[0][0]
        best = max(rate for rate, client in ranked if client.startswith("redc-"))
        rows = []
        for rate, client in ranked:
            ours = client.startswith("redc-")
            label = CLIENTS[client].label
            if scenario == "websocket" and ours:
                label = "RedC"
            css = ' class="ours"' if ours else ""
            rows.append(
                f"<li{css}><span>{html.escape(label)}</span>"
                f'<i style="--size:{rate / fastest:.4f}"></i><b>{rate:,.0f}</b></li>'
            )
        body = (
            f'<p class="figure"><strong>{best:,.0f}</strong> {unit}</p>'
            f"<ol>{''.join(rows)}</ol>"
            f"<p>{html.escape(WORKLOADS[scenario].description)} "
            f"Median of {rounds} rounds on the default asyncio loop.</p>"
        )
        panels.append((scenario, title, body))
    return tabs("race", "Protocol", panels)


def on_page_content(content, page, config, files):
    if not page.is_homepage:
        return content
    docs = Path(config.docs_dir)
    return content.replace("<!-- home-samples -->", render_samples(docs)).replace(
        "<!-- home-race -->", render_race(docs)
    )
