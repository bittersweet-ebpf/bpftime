#!/usr/bin/env python3
"""Run vanilla / kernel eBPF / bpftime / aegean micro-benchmarks.

On the host this re-execs itself inside the toolchain container with the
bpftime tree bind-mounted at /bpftime and the runtime tree at /runtime.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import signal
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
BPFTIME_ROOT = SCRIPT_DIR.parent
WORKSPACE_ROOT = BPFTIME_ROOT.parent.parent
RUNTIME_ROOT = Path(os.environ.get("AEGEAN_RUNTIME", WORKSPACE_ROOT / "runtime"))
IMAGE = os.environ.get("AEGEAN_BPFTIME_IMAGE", "aegean-bpftime:ubuntu24.04")
RESULTS_BASE = SCRIPT_DIR / "results"

AGENT_SO = BPFTIME_ROOT / "target/release/libbpftime-agent.so"
SYSCALL_SERVER_SO = BPFTIME_ROOT / "target/release/libbpftime-syscall-server.so"
TRANSFORMER_SO = BPFTIME_ROOT / "target/release/libbpftime-agent-transformer.so"
TEST_BIN = BPFTIME_ROOT / "benchmark/test"
UPROBE_BIN = BPFTIME_ROOT / "benchmark/uprobe/uprobe"
SYSCALL_BIN = BPFTIME_ROOT / "benchmark/syscall/syscall"
VICTIM_BIN = BPFTIME_ROOT / "benchmark/syscall/victim"
AEGEAN_HOOK_SO = SCRIPT_DIR / "build/libaegean_hook_user.so"
AEGEAN_POLICY_SO = SCRIPT_DIR / "build/libaegean_bench_policy.so"
SYSTEMS = ("vanilla", "ebpf", "bpftime", "aegean")

UPROBE_METRICS = [
    "__bench_uprobe",
    "__bench_uretprobe",
    "__bench_uprobe_uretprobe",
    "__bench_read",
    "__bench_write",
    "__bench_array_map_update",
    "__bench_array_map_lookup",
    "__bench_array_map_delete",
    "__bench_hash_map_update",
    "__bench_hash_map_lookup",
    "__bench_hash_map_delete",
    "__bench_per_cpu_array_map_update",
    "__bench_per_cpu_array_map_lookup",
    "__bench_per_cpu_array_map_delete",
    "__bench_per_cpu_hash_map_update",
    "__bench_per_cpu_hash_map_lookup",
    "__bench_per_cpu_hash_map_delete",
]


def in_container() -> bool:
    return Path("/.dockerenv").exists() or os.environ.get("AEGEAN_IN_CONTAINER") == "1"


def docker_bin() -> list[str]:
    if shutil.which("docker") and subprocess.run(
        ["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).returncode == 0:
        return ["docker"]
    return ["sudo", "docker"]


def reexec_in_container(argv: list[str]) -> None:
    inspect = subprocess.run(
        docker_bin() + ["image", "inspect", IMAGE],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if inspect.returncode != 0:
        sys.exit(f"[bench] image {IMAGE} missing; run {SCRIPT_DIR}/env.sh first")

    if not (RUNTIME_ROOT / "hook/user/user_tramp.c").exists():
        sys.exit(f"[bench] runtime tree missing: {RUNTIME_ROOT}")

    cmd = docker_bin() + [
        "run",
        "--rm",
        "--privileged",
        "--security-opt",
        "seccomp=unconfined",
        "-e",
        "AEGEAN_IN_CONTAINER=1",
        "-e",
        "AEGEAN_RUNTIME=/runtime",
        "-v",
        f"{BPFTIME_ROOT}:/bpftime",
        "-v",
        f"{RUNTIME_ROOT}:/runtime:ro",
        "-v",
        "/sys/kernel/btf:/sys/kernel/btf:ro",
        "-v",
        "/sys/kernel/debug:/sys/kernel/debug",
        "-v",
        "/sys/kernel/tracing:/sys/kernel/tracing",
        "-v",
        "/sys/fs/bpf:/sys/fs/bpf",
        "-v",
        "/lib/modules:/lib/modules:ro",
        "-w",
        "/bpftime",
        IMAGE,
        "python3",
        "-u",
        "/bpftime/aegean/bench.py",
        *argv,
    ]
    raise SystemExit(subprocess.call(cmd))


def mean(xs: list[float]) -> float:
    return statistics.fmean(xs) if xs else float("nan")


def parse_uprobe_output(text: str) -> dict[str, float]:
    lines = text.splitlines()
    out: dict[str, float] = {}
    i = 0
    while i < len(lines):
        if lines[i].startswith("Benchmarking ") and i + 1 < len(lines):
            name = lines[i].split()[1]
            nxt = lines[i + 1]
            if "Average time usage" in nxt:
                out[name] = float(nxt.split()[3])
            i += 2
            continue
        i += 1
    return out


def parse_syscall_output(text: str) -> float | None:
    for line in text.splitlines():
        if "Average time usage" in line:
            for tok in line.replace("ns,", " ").split():
                try:
                    return float(tok)
                except ValueError:
                    continue
    return None


def wait_ready(proc: subprocess.Popen, needle: str, timeout: float = 15.0) -> str:
    deadline = time.time() + timeout
    buf = []
    assert proc.stdout is not None
    while time.time() < deadline:
        line = proc.stdout.readline()
        if line:
            buf.append(line)
            if needle in line:
                return "".join(buf)
        elif proc.poll() is not None:
            break
        else:
            time.sleep(0.05)
    raise RuntimeError(
        f"server did not become ready ({needle}):\n{''.join(buf)}\n"
        f"rc={proc.poll()}"
    )


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 300) -> str:
    p = subprocess.run(
        cmd,
        cwd=BPFTIME_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed rc={p.returncode}:\n{p.stdout}")
    return p.stdout


def start_server(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.Popen:
    proc = subprocess.Popen(
        cmd,
        cwd=BPFTIME_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait_ready(proc, "Successfully started!")
    except Exception:
        stop_proc(proc)
        raise
    time.sleep(1)
    return proc


def require_artifacts(systems: list[str], exp: str) -> None:
    missing = []
    if exp in ("uprobe", "all", "table3"):
        for p in (TEST_BIN,):
            if not p.exists():
                missing.append(str(p))
        if "ebpf" in systems or "bpftime" in systems:
            if not UPROBE_BIN.exists():
                missing.append(str(UPROBE_BIN))
        if "bpftime" in systems:
            for p in (
                AGENT_SO,
                SYSCALL_SERVER_SO,
                BPFTIME_ROOT / "target/release/libbpftime-syscall-backends.so",
            ):
                if not p.exists():
                    missing.append(str(p))
        if "aegean" in systems:
            for p in (AEGEAN_HOOK_SO, AEGEAN_POLICY_SO):
                if not p.exists():
                    missing.append(str(p))
    if exp in ("syscall", "all", "table3"):
        if not VICTIM_BIN.exists():
            missing.append(str(VICTIM_BIN))
        if "ebpf" in systems and not SYSCALL_BIN.exists():
            missing.append(str(SYSCALL_BIN))
        if "bpftime" in systems:
            for p in (SYSCALL_BIN, SYSCALL_SERVER_SO, AGENT_SO, TRANSFORMER_SO):
                if not p.exists():
                    missing.append(str(p))
    if missing:
        raise SystemExit(
            "[bench] missing artifacts; run compile.sh first:\n  " + "\n  ".join(missing)
        )


def run_uprobe(systems: list[str], iterations: int, uprobe_iters: int) -> dict:
    data: dict[str, dict[str, list[float]]] = {s: {} for s in systems}

    for system in systems:
        server = None
        try:
            if system == "ebpf":
                print("[bench] starting kernel uprobe loader")
                server = start_server([str(UPROBE_BIN)])
            elif system == "bpftime":
                print("[bench] starting bpftime uprobe loader")
                env = os.environ.copy()
                env["LD_PRELOAD"] = str(SYSCALL_SERVER_SO)
                server = start_server([str(UPROBE_BIN)], env=env)
            elif system == "aegean":
                print("[bench] using aegean userspace trampoline policy")

            for i in range(iterations):
                env = os.environ.copy()
                if system == "bpftime":
                    env["LD_PRELOAD"] = str(AGENT_SO)
                elif system == "aegean":
                    env["LD_PRELOAD"] = str(AEGEAN_HOOK_SO)
                    env["AEGEAN_USER_POLICY"] = str(AEGEAN_POLICY_SO)
                print(f"[bench] uprobe/{system} run {i + 1}/{iterations}")
                out = run_cmd(
                    [str(TEST_BIN), "1", str(uprobe_iters)],
                    env=env,
                )
                parsed = parse_uprobe_output(out)
                if not parsed:
                    raise RuntimeError(f"failed to parse uprobe output:\n{out}")
                for k, v in parsed.items():
                    data[system].setdefault(k, []).append(v)
                print(
                    "  uprobe={:.2f} uretprobe={:.2f} both={:.2f} ns".format(
                        parsed.get("__bench_uprobe", float("nan")),
                        parsed.get("__bench_uretprobe", float("nan")),
                        parsed.get("__bench_uprobe_uretprobe", float("nan")),
                    )
                )
        finally:
            stop_proc(server)
    return data


def run_syscall(systems: list[str], iterations: int) -> dict:
    data: dict[str, list[float]] = {s: [] for s in systems}

    for system in systems:
        server = None
        try:
            if system == "ebpf":
                print("[bench] starting kernel syscall tracepoint loader")
                proc = subprocess.Popen(
                    [str(SYSCALL_BIN)],
                    cwd=BPFTIME_ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                time.sleep(2)
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    raise RuntimeError(
                        f"kernel syscall loader exited immediately:\n{out}"
                    )
                server = proc
            elif system == "bpftime":
                print("[bench] starting bpftime syscall server")
                env = os.environ.copy()
                env["LD_PRELOAD"] = str(SYSCALL_SERVER_SO)
                proc = subprocess.Popen(
                    [str(SYSCALL_BIN)],
                    cwd=BPFTIME_ROOT,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                time.sleep(2)
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    raise RuntimeError(
                        f"bpftime syscall server exited immediately:\n{out}"
                    )
                server = proc
            elif system == "aegean":
                print("[bench] aegean runtime has no syscall hook yet; skip")
                data[system] = []
                continue

            for i in range(iterations):
                env = os.environ.copy()
                if system == "bpftime":
                    env["LD_PRELOAD"] = f"{TRANSFORMER_SO}:{AGENT_SO}"
                print(f"[bench] syscall/{system} run {i + 1}/{iterations}")
                out = run_cmd([str(VICTIM_BIN)], env=env, timeout=120)
                val = parse_syscall_output(out)
                if val is None:
                    raise RuntimeError(f"failed to parse syscall output:\n{out}")
                data[system].append(val)
                print(f"  {val:.2f} ns")
        finally:
            stop_proc(server)
    return data


def write_uprobe_report(path: Path, raw: dict, systems: list[str]) -> None:
    rows = []
    lines = [
        "# vanilla / eBPF / bpftime / aegean uprobe microbenchmark",
        "",
        f"- Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Kernel: `{os.uname().release}`",
        f"- Systems: `{','.join(systems)}`",
        "",
        "| Operation | "
        + " | ".join(f"{s} (ns)" for s in systems)
        + " | eBPF/bpftime | eBPF/aegean |",
        "|-----------|"
        + "|".join(["------------:"] * len(systems))
        + "|-------------:|------------:|",
    ]
    for metric in UPROBE_METRICS:
        vals = {s: mean(raw.get(s, {}).get(metric, [])) for s in systems}
        def ratio(num: str, den: str) -> float:
            if (
                num in vals
                and den in vals
                and vals[den]
                and vals[den] == vals[den]
                and vals[num] == vals[num]
            ):
                return vals[num] / vals[den]
            return float("nan")

        r_bpftime = ratio("ebpf", "bpftime")
        r_aegean = ratio("ebpf", "aegean")
        cells = " | ".join(
            f"{vals[s]:.2f}" if vals[s] == vals[s] else "n/a" for s in systems
        )
        r_bpftime_s = f"{r_bpftime:.2f}x" if r_bpftime == r_bpftime else "n/a"
        r_aegean_s = f"{r_aegean:.2f}x" if r_aegean == r_aegean else "n/a"
        lines.append(f"| `{metric}` | {cells} | {r_bpftime_s} | {r_aegean_s} |")
        row = {"operation": metric}
        row.update({s: vals[s] for s in systems})
        row["ebpf_over_bpftime"] = r_bpftime
        row["ebpf_over_aegean"] = r_aegean
        rows.append(row)

    (path / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with (path / "results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    (path / "results.json").write_text(
        json.dumps({"systems": systems, "raw": raw, "summary": rows}, indent=2),
        encoding="utf-8",
    )


def write_syscall_report(path: Path, raw: dict, systems: list[str]) -> None:
    vals = {s: mean(raw.get(s, [])) for s in systems}
    lines = [
        "# vanilla / eBPF / bpftime / aegean syscall microbenchmark",
        "",
        f"- Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Kernel: `{os.uname().release}`",
        "",
        "| Metric | " + " | ".join(f"{s} (ns)" for s in systems) + " |",
        "|--------|" + "|".join(["------------:"] * len(systems)) + "|",
        "| `write_dev_null` | "
        + " | ".join(f"{vals[s]:.2f}" if vals[s] == vals[s] else "n/a" for s in systems)
        + " |",
    ]
    (path / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with (path / "results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["system", "ns"])
        for s in systems:
            w.writerow([s, vals[s]])
    (path / "results.json").write_text(
        json.dumps({"systems": systems, "raw": raw, "mean": vals}, indent=2),
        encoding="utf-8",
    )


def per_helper(batch_ns: float, uprobe_ns: float) -> float:
    # Paper Table 3 amortizes a 1000-op helper batch and subtracts the
    # matching uprobe entry cost: (batch - uprobe) / 1000.
    return (batch_ns - uprobe_ns) / 1000.0


def write_table3_report(path: Path, collected: dict, systems: list[str]) -> None:
    uprobe = collected.get("uprobe", {})
    syscall = collected.get("syscall", {})

    def uprobe_mean(system: str, metric: str) -> float:
        return mean(uprobe.get(system, {}).get(metric, []))

    rows = []
    spec = [
        ("Uprobe", "raw", "__bench_uprobe"),
        ("Uretprobe", "raw", "__bench_uretprobe"),
        ("Syscall Tracepoint", "syscall", None),
        ("User memory read", "helper", "__bench_read"),
        ("User memory write", "helper", "__bench_write"),
        ("hash_map_update", "helper", "__bench_hash_map_update"),
        ("hash_map_delete", "helper", "__bench_hash_map_delete"),
        ("hash_map_lookup", "helper", "__bench_hash_map_lookup"),
    ]

    paper = {
        "Uprobe": (2561.57, 190.02),
        "Uretprobe": (3019.45, 187.10),
        "Syscall Tracepoint": (151.0, 232.0),
        "User memory read": (23.3, 1.5),
        "User memory write": (23.9, 1.4),
        "hash_map_update": (50.8, 23.8),
        "hash_map_delete": (19.5, 10.1),
        "hash_map_lookup": (9.8, 22.0),
    }

    lines = [
        "# Table 3: Microbenchmark comparison of eBPF, bpftime and aegean",
        "",
        f"- Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Kernel: `{os.uname().release}`",
        "- Unit: ns, lower is better",
        "- Helper/map rows use `(batch_1000 - uprobe) / 1000`",
        "- Syscall Tracepoint uses overhead over vanilla `write(/dev/null)`",
        "- aegean uses the runtime `user` trampoline and native C callbacks",
        "",
        "| Bench Type | eBPF(ns) | bpftime (ns) | aegean (ns) | Paper eBPF | Paper bpftime |",
        "|---|---:|---:|---:|---:|---:|",
    ]

    vanilla_sys = mean(syscall.get("vanilla", []))

    def sys_uprobe(system: str, metric: str) -> float:
        if system not in systems:
            return float("nan")
        return uprobe_mean(system, metric)

    def sys_helper(system: str, metric: str) -> float:
        if system not in systems:
            return float("nan")
        return per_helper(uprobe_mean(system, metric), uprobe_mean(system, "__bench_uprobe"))

    def sys_syscall(system: str) -> float:
        if system not in systems:
            return float("nan")
        vals = syscall.get(system, [])
        if not vals or vanilla_sys != vanilla_sys:
            return float("nan")
        return mean(vals) - vanilla_sys

    for name, kind, metric in spec:
        if kind == "raw":
            ebpf = sys_uprobe("ebpf", metric)
            bpftime = sys_uprobe("bpftime", metric)
            aegean = sys_uprobe("aegean", metric)
        elif kind == "helper":
            ebpf = sys_helper("ebpf", metric)
            bpftime = sys_helper("bpftime", metric)
            aegean = sys_helper("aegean", metric)
        else:
            ebpf = sys_syscall("ebpf")
            bpftime = sys_syscall("bpftime")
            aegean = sys_syscall("aegean")
        p_ebpf, p_bpftime = paper[name]

        def fmt(v: float) -> str:
            return f"{v:.2f}" if v == v else "n/a"

        lines.append(
            f"| {name} | {fmt(ebpf)} | {fmt(bpftime)} | {fmt(aegean)} | {p_ebpf:.2f} | {p_bpftime:.2f} |"
        )
        rows.append(
            {
                "bench": name,
                "ebpf": ebpf,
                "bpftime": bpftime,
                "aegean": aegean,
                "paper_ebpf": p_ebpf,
                "paper_bpftime": p_bpftime,
            }
        )

    (path / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with (path / "results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    (path / "results.json").write_text(
        json.dumps({"rows": rows, "raw": collected}, indent=2),
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--exp",
        choices=("uprobe", "syscall", "all", "table3"),
        default="table3",
    )
    parser.add_argument("--systems", default="vanilla,ebpf,bpftime,aegean")
    parser.add_argument("--iterations", type=int, default=10)
    parser.add_argument("--uprobe-iters", type=int, default=100000)
    args = parser.parse_args()

    if not in_container():
        reexec_in_container(sys.argv[1:])

    systems = [s.strip() for s in args.systems.split(",") if s.strip()]
    for s in systems:
        if s not in SYSTEMS:
            raise SystemExit(f"unknown system: {s}")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.exp in ("all", "table3"):
        exps = ("uprobe", "syscall")
    else:
        exps = (args.exp,)

    collected: dict[str, dict] = {}
    last_out = None
    for exp in exps:
        require_artifacts(systems, exp)
        out = RESULTS_BASE / f"{stamp}_{exp}"
        out.mkdir(parents=True, exist_ok=True)
        last_out = out
        print(f"[bench] experiment={exp} systems={systems} -> {out}")
        if exp == "uprobe":
            raw = run_uprobe(systems, args.iterations, args.uprobe_iters)
            write_uprobe_report(out, raw, systems)
        else:
            raw = run_syscall(systems, args.iterations)
            write_syscall_report(out, raw, systems)
        collected[exp] = raw
        print((out / "summary.md").read_text(encoding="utf-8"))

    if args.exp in ("all", "table3") and last_out is not None:
        table_dir = RESULTS_BASE / f"{stamp}_table3"
        table_dir.mkdir(parents=True, exist_ok=True)
        write_table3_report(table_dir, collected, systems)
        print((table_dir / "summary.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
