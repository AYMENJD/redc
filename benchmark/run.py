import argparse
import json
import math
import os
import platform
import random
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, distributions, version
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from report import render
from workloads import CLIENTS, WORKLOADS


ROOT = Path(__file__).resolve().parent


def positive_seconds(text):
    seconds = float(text)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError(
            "expected a finite number of seconds greater than zero"
        )
    return seconds


def cpu_list(text):
    cpus = set()
    for part in text.split(","):
        limits = part.split("-")
        if len(limits) not in (1, 2) or not all(value.isdecimal() for value in limits):
            raise argparse.ArgumentTypeError(
                "expected CPU numbers or ranges, for example 2,4-6"
            )
        first, last = int(limits[0]), int(limits[-1])
        if first > last or last - first > 4096:
            raise argparse.ArgumentTypeError("invalid CPU range")
        cpus.update(range(first, last + 1))
    return cpus


def affinity(cpus):
    return ["taskset", "-c", ",".join(str(cpu) for cpu in sorted(cpus))] if cpus else []


def parse_args():
    parser = argparse.ArgumentParser(
        description="Compare async HTTP, WebSocket, and SSE clients on local loopback."
    )
    parser.add_argument("--clients", nargs="+", choices=CLIENTS, default=list(CLIENTS))
    parser.add_argument(
        "--scenarios", nargs="+", choices=WORKLOADS, default=list(WORKLOADS)
    )
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--loop", choices=("asyncio", "uvloop"), default="asyncio")
    parser.add_argument(
        "--warmup", type=positive_seconds, default=0.4, help="warmup seconds per run"
    )
    parser.add_argument(
        "--duration", type=positive_seconds, default=1.0, help="target seconds per run"
    )
    parser.add_argument("--seed", type=int, default=3132026)
    parser.add_argument("--output", type=Path, default=Path("benchmark-results.json"))
    parser.add_argument(
        "--server-cpus", type=cpu_list, help="Linux taskset CPUs for the Go server"
    )
    parser.add_argument(
        "--client-cpus",
        type=cpu_list,
        help="Linux taskset CPUs for each client process",
    )
    parser.add_argument(
        "--redc-revision", help="optional source revision of the installed RedC build"
    )
    args = parser.parse_args()

    if args.rounds < 1:
        parser.error("--rounds must be positive")
    if args.output.exists():
        parser.error(f"{args.output} already exists; choose another --output path")
    if not shutil.which("go"):
        parser.error(
            "Go 1.26 or a Go installation with automatic toolchain selection is required"
        )

    if args.server_cpus or args.client_cpus:
        if not sys.platform.startswith("linux") or not shutil.which("taskset"):
            parser.error("CPU pinning requires Linux and taskset")
        allowed = os.sched_getaffinity(0)
        if not ((args.server_cpus or set()) | (args.client_cpus or set())) <= allowed:
            parser.error("selected CPUs must be available to this process")
        if (
            args.server_cpus
            and args.client_cpus
            and args.server_cpus & args.client_cpus
        ):
            parser.error("server and client CPU sets must be disjoint")

    scenarios = dict.fromkeys(args.scenarios)
    clients = dict.fromkeys(args.clients)
    pairs = [
        (scenario, client)
        for scenario in scenarios
        for client in clients
        if WORKLOADS[scenario].listener in CLIENTS[client].listeners
    ]
    if not pairs:
        parser.error(
            "the selected clients and scenarios have no supported combinations"
        )

    missing = set()
    packages = {CLIENTS[client].package for _, client in pairs}
    packages.update(
        CLIENTS[client].transport for _, client in pairs if CLIENTS[client].transport
    )
    if args.loop == "uvloop":
        if sys.platform == "win32":
            parser.error("uvloop is unavailable on Windows")
        packages.add("uvloop")

    for package in packages:
        try:
            version(package)
        except PackageNotFoundError:
            missing.add(package)
    if missing:
        parser.error(
            f"missing packages: {', '.join(sorted(missing))}. See benchmark/README.md."
        )

    return args, pairs


def cpu_name():
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text().splitlines():
            if line.startswith("model name"):
                return line.partition(":")[2].strip()
    return platform.processor() or platform.machine()


def wait_for_server(server, state_path):
    ready = state_path / "ready.json"
    deadline = monotonic() + 10

    while monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError(
                f"benchmark server exited with status {server.returncode}"
            )
        if ready.is_file():
            return json.loads(ready.read_text())
        sleep(0.05)

    raise RuntimeError("benchmark server did not become ready")


def run_worker(args, origin, ca, scenario, client, env):
    command = [
        *affinity(args.client_cpus),
        sys.executable,
        str(ROOT / "worker.py"),
        client,
        scenario,
        origin,
        str(ca),
        str(args.warmup),
        str(args.duration),
        args.loop,
    ]
    try:
        result = subprocess.run(
            command,
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=args.warmup + args.duration + 30,
        )
        if result.returncode:
            return {
                "failure": result.stderr.strip()
                or f"worker exited with status {result.returncode}"
            }
        return json.loads(result.stdout.splitlines()[-1])
    except subprocess.TimeoutExpired:
        return {"failure": "worker took longer than its time limit"}
    except (ValueError, IndexError):
        return {"failure": "worker did not emit a valid result"}


def run_matrix(args, pairs, state_path, result):
    executable = state_path / (
        "bench-server.exe" if os.name == "nt" else "bench-server"
    )
    subprocess.run(
        ["go", "build", "-mod=readonly", "-o", str(executable), "."],
        cwd=ROOT / "server",
        check=True,
    )
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.lower().endswith("_proxy")
        and key not in ("PYTHONPATH", "PYTHONHOME")
    }
    env.update(NO_PROXY="*", PYTHONHASHSEED="0")
    if args.server_cpus:
        env["GOMAXPROCS"] = str(len(args.server_cpus))

    with (state_path / "server.log").open("w+") as log:
        with subprocess.Popen(
            [*affinity(args.server_cpus), str(executable), str(state_path)],
            env=env,
            stdout=log,
            stderr=log,
        ) as server:
            try:
                state = wait_for_server(server, state_path)
                result["system"]["go"] = state["go"]
                rng = random.Random(args.seed)
                for index in range(1, args.rounds + 1):
                    order = pairs.copy()
                    rng.shuffle(order)
                    print(
                        f"Round {index}/{args.rounds} ({len(order)} workloads)",
                        file=sys.stderr,
                        flush=True,
                    )
                    for scenario, client in order:
                        origin = state[WORKLOADS[scenario].listener]
                        sample = run_worker(
                            args, origin, state_path / "ca.pem", scenario, client, env
                        )
                        result["samples"].append(
                            dict(
                                round=index, scenario=scenario, client=client, **sample
                            )
                        )
                        if "failure" in sample:
                            message = sample["failure"].splitlines()[-1]
                            print(
                                f"{scenario} / {client}: {message}",
                                file=sys.stderr,
                                flush=True,
                            )
            except RuntimeError:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()


def main():
    args, pairs = parse_args()
    loop_name = args.loop
    if args.loop == "asyncio":
        loop_name = (
            "asyncio SelectorEventLoop"
            if sys.platform == "win32"
            else "asyncio default"
        )

    result = {
        "schema": 1,
        "system": {
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "platform": platform.platform(),
            "cpu": cpu_name(),
            "logical_cpus": os.cpu_count(),
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "loop": loop_name,
            "packages": dict(
                sorted(
                    (dist.metadata["Name"], dist.version) for dist in distributions()
                )
            ),
            "redc_revision": args.redc_revision,
        },
        "settings": {
            "rounds": args.rounds,
            "warmup_s": args.warmup,
            "duration_s": args.duration,
            "seed": args.seed,
            "server_cpus": sorted(args.server_cpus or []),
            "client_cpus": sorted(args.client_cpus or []),
            "pairs": pairs,
        },
        "samples": [],
    }

    with (
        args.output.open("x", encoding="utf-8") as output,
        TemporaryDirectory(prefix="redc-bench-") as directory,
    ):
        try:
            run_matrix(args, pairs, Path(directory), result)
        except (RuntimeError, OSError, subprocess.CalledProcessError) as error:
            print(f"Benchmark stopped: {error}", file=sys.stderr)
        except KeyboardInterrupt:
            print("Benchmark interrupted", file=sys.stderr)
        finally:
            json.dump(result, output, indent=2, allow_nan=False)
            output.write("\n")

    print(render(result))
    print(f"Raw samples and environment: {args.output}", file=sys.stderr)
    expected = args.rounds * len(pairs)
    return int(
        len(result["samples"]) != expected
        or any("failure" in row for row in result["samples"])
    )


if __name__ == "__main__":
    sys.exit(main())
