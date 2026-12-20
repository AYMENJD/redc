import argparse
import json
from collections import defaultdict
from pathlib import Path
from statistics import median
from textwrap import indent

if __package__:
    from .workloads import CLIENTS, WORKLOADS
else:
    from workloads import CLIENTS, WORKLOADS


def render_tables(result):
    grouped = defaultdict(list)
    for sample in result["samples"]:
        if "failure" not in sample:
            grouped[sample["scenario"], sample["client"]].append(sample)

    planned = set(map(tuple, result["settings"]["pairs"]))
    rounds = result["settings"]["rounds"]
    tables = {}

    for scenario, workload in WORKLOADS.items():
        clients = [client for client in CLIENTS if (scenario, client) in planned]
        if not clients:
            continue

        sse = workload.listener == "sse"
        websocket = workload.listener == "websocket"
        metric = "messages_s" if websocket else workload.throughput_key
        cpu_unit = "event" if sse else "msg" if websocket else "req"
        columns = ["Client", f"CPU (µs/{cpu_unit})", "p99 (ms)"]
        if not sse:
            unit = {
                "messages_s": "Messages/s",
                "mib_s": "MiB/s",
                "req_s": "Requests/s",
            }[metric]
            columns.insert(1, unit)

        rows = []
        incomplete = []

        for client in clients:
            samples = grouped[scenario, client]
            label = (
                "RedC"
                if websocket and client == "redc-asyncio"
                else CLIENTS[client].label
            )
            if client.startswith("redc-"):
                label = f"**{label}**"
            if len(samples) != rounds:
                incomplete.append(
                    f"| {label} | Incomplete ({len(samples)}/{rounds}) |"
                    + " |" * (len(columns) - 2)
                )
                continue

            cpu = median(sample["cpu_us"] for sample in samples)
            p99 = median(sample["p99_ms"] for sample in samples)
            latency = f"{p99:,.3f}" if sse or websocket else f"{p99:,.2f}"
            if sse:
                rows.append((-cpu, f"| {label} | {cpu:,.1f} | {latency} |"))
            else:
                values = [sample[metric] for sample in samples]
                middle = median(values)
                throughput = f"{middle:,.0f} ({min(values):,.0f}–{max(values):,.0f})"
                rows.append(
                    (middle, f"| {label} | {throughput} | {cpu:,.1f} | {latency} |")
                )

        tables[scenario] = "\n".join(
            [
                "| " + " | ".join(columns) + " |",
                "| --- |" + " ---: |" * (len(columns) - 1),
                *(line for _, line in sorted(rows, reverse=True)),
                *incomplete,
            ]
        )

    return tables


def render(result, tabs=False):
    sections = []

    for scenario, table in render_tables(result).items():
        workload = WORKLOADS[scenario]
        body = f"{workload.description}\n\n{table}"
        section = (
            f'=== "{workload.label}"\n\n{indent(body, "    ")}'
            if tabs
            else f"## {workload.label}\n\n{body}"
        )
        sections.append(section)

    return "\n\n".join(sections)


def render_summary(result):
    system = result["system"]
    settings = result["settings"]
    samples = result["samples"]
    expected = len(settings["pairs"]) * settings["rounds"]
    completed = sum("failure" not in sample for sample in samples)
    go_version = system.get("go", "unavailable").removeprefix("go")
    lines = [
        f"- Platform: {system['platform']} · {system['cpu']}",
        f"- {system['implementation']} {system['python']} · {system['loop']} · Go {go_version}",
        f"- Successful trials: **{completed}/{expected}** · Rounds: **{settings['rounds']}**",
    ]

    if redc_version := system["packages"].get("redc"):
        lines.insert(0, f"- RedC: **{redc_version}**")

    if completed != expected:
        lines.append(
            "- Incomplete client results are unranked. See the raw samples and job log."
        )

    return "\n".join(lines) + "\n\n" + render(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Regenerate benchmark tables from a run's JSON file."
    )
    parser.add_argument("results", type=Path)
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument(
        "--tabs", action="store_true", help="generate Material for MkDocs content tabs"
    )
    formats.add_argument(
        "--summary",
        action="store_true",
        help="include the benchmark environment and completion count",
    )
    args = parser.parse_args()

    data = json.loads(args.results.read_text(encoding="utf-8"))
    if data.get("schema") != 1:
        parser.error("unsupported results format")
    print(render_summary(data) if args.summary else render(data, tabs=args.tabs))
