#!/usr/bin/env python3
"""
benchmark_suite.py - Empirical Kernel Filtering Benchmark & Profiler
Compares Baseline (unfiltered), iptables, nftables, and Pure-Rust XDP
across an isolated veth network namespace testbed.

Key methodology improvements:
  - Uses a high-rate C flood generator (hping3 TCP SYN flood by default, or UDP)
    rather than a sender-limited Python socket loop.
  - Runs for a fixed wall-clock duration (default >= 10s) for reliable /proc/stat
    CPU jiffy sampling.
  - Measures receiver-side counters (veth-host RX sysfs + kernel filter counters)
    separately from sender-side offered load (veth-guest TX sysfs).
  - Pins sender and receiver workloads to separate CPU cores (via taskset and
    optional RPS) and records both aggregate and receiver-core SoftIRQ metrics.
  - Repeats each mechanism N times and reports median, min, and max.
"""

import argparse
import datetime
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

NS_NAME = "xdp_attacker_ns"
VETH_HOST = "veth-host"
VETH_GUEST = "veth-guest"
HOST_IP = "192.168.200.1"
ATTACKER_IP = "192.168.200.2"
SUBNET_MASK = "24"
PIN_DIR = "/sys/fs/bpf/my_filter"
BINARY_PATH = "./target/release/my-filter"


def run_cmd(cmd, check=True, capture=True):
    res = subprocess.run(cmd, shell=True, text=True, capture_output=capture)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed [{res.returncode}]: {cmd}\nOutput: {res.stdout}\nError: {res.stderr}"
        )
    return res


def read_proc_stat():
    """Reads /proc/stat and returns aggregate and per-CPU metrics in jiffies."""
    stats = {}
    with open("/proc/stat", "r", encoding="utf-8") as f:
        for line in f:
            if not line.startswith("cpu"):
                continue
            parts = line.strip().split()
            key = parts[0]
            values = [int(p) for p in parts[1:]]
            user = values[0]
            nice = values[1]
            system = values[2]
            idle = values[3]
            iowait = values[4] if len(values) > 4 else 0
            irq = values[5] if len(values) > 5 else 0
            softirq = values[6] if len(values) > 6 else 0
            total = sum(values)
            stats[key] = {
                "user": user + nice,
                "system": system,
                "idle": idle + iowait,
                "irq": irq,
                "softirq": softirq,
                "total": total,
            }
    return stats


def calc_cpu_pct(before, after):
    total_delta = max(after["total"] - before["total"], 1)
    user_delta = max(0, after["user"] - before["user"])
    system_delta = max(0, after["system"] - before["system"])
    softirq_delta = max(0, after["softirq"] - before["softirq"])
    idle_delta = max(0, after["idle"] - before["idle"])
    return {
        "total_percent": max(0.0, 100.0 * (total_delta - idle_delta) / total_delta),
        "system_percent": max(0.0, 100.0 * system_delta / total_delta),
        "softirq_percent": max(0.0, 100.0 * softirq_delta / total_delta),
        "user_percent": max(0.0, 100.0 * user_delta / total_delta),
    }


def calculate_cpu_usage(before, after, sender_cpu, receiver_cpu):
    agg = calc_cpu_pct(before["cpu"], after["cpu"])
    rx_key = f"cpu{receiver_cpu}"
    tx_key = f"cpu{sender_cpu}"
    rx_cpu = calc_cpu_pct(before[rx_key], after[rx_key]) if rx_key in before and rx_key in after else agg
    tx_cpu = calc_cpu_pct(before[tx_key], after[tx_key]) if tx_key in before and tx_key in after else agg
    return {
        **agg,
        "sender_cpu_id": sender_cpu,
        "sender_total_percent": tx_cpu["total_percent"],
        "receiver_cpu_id": receiver_cpu,
        "receiver_total_percent": rx_cpu["total_percent"],
        "receiver_softirq_percent": rx_cpu["softirq_percent"],
    }


def read_iface_counters(iface, netns=None):
    prefix = f"ip netns exec {netns} " if netns else ""
    rx_p = int(run_cmd(f"{prefix}cat /sys/class/net/{iface}/statistics/rx_packets").stdout.strip())
    rx_b = int(run_cmd(f"{prefix}cat /sys/class/net/{iface}/statistics/rx_bytes").stdout.strip())
    tx_p = int(run_cmd(f"{prefix}cat /sys/class/net/{iface}/statistics/tx_packets").stdout.strip())
    tx_b = int(run_cmd(f"{prefix}cat /sys/class/net/{iface}/statistics/tx_bytes").stdout.strip())
    return {"rx_packets": rx_p, "rx_bytes": rx_b, "tx_packets": tx_p, "tx_bytes": tx_b}


def cleanup():
    run_cmd(f"ip link del {VETH_HOST} 2>/dev/null || true", check=False)
    run_cmd(f"ip netns del {NS_NAME} 2>/dev/null || true", check=False)
    run_cmd(f"iptables -D INPUT -s {ATTACKER_IP} -j DROP 2>/dev/null || true", check=False)
    run_cmd("nft delete table inet benchmark_tbl 2>/dev/null || true", check=False)
    run_cmd("killall -9 my-filter 2>/dev/null || true", check=False)
    run_cmd("killall -9 hping3 2>/dev/null || true", check=False)
    run_cmd(f"rm -rf {PIN_DIR} 2>/dev/null || true", check=False)


def configure_rps(receiver_cpu):
    rps_path = Path(f"/sys/class/net/{VETH_HOST}/queues/rx-0/rps_cpus")
    if rps_path.exists():
        mask = format(1 << receiver_cpu, "x")
        try:
            rps_path.write_text(mask, encoding="utf-8")
            return True
        except OSError:
            return False
    return False


def setup_testbed(receiver_cpu):
    cleanup()
    run_cmd("mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf", check=False)
    run_cmd(f"ip netns add {NS_NAME}")
    run_cmd(f"ip link add {VETH_HOST} type veth peer name {VETH_GUEST}")
    run_cmd(f"ip link set {VETH_GUEST} netns {NS_NAME}")
    run_cmd(f"ip addr add {HOST_IP}/{SUBNET_MASK} dev {VETH_HOST}")
    run_cmd(f"ip link set {VETH_HOST} up")
    run_cmd(f"ip netns exec {NS_NAME} ip addr add {ATTACKER_IP}/{SUBNET_MASK} dev {VETH_GUEST}")
    run_cmd(f"ip netns exec {NS_NAME} ip link set {VETH_GUEST} up")
    run_cmd(f"ip netns exec {NS_NAME} ip link set lo up")
    rps_enabled = configure_rps(receiver_cpu)

    res = run_cmd(f"ip netns exec {NS_NAME} ping -c 1 -W 1 {HOST_IP}")
    if res.returncode != 0:
        raise RuntimeError("Testbed setup failed: baseline ping failed")
    return rps_enabled


def generate_flood(duration_sec, traffic_type, sender_cpu):
    """Runs a fixed-duration flood from inside NS_NAME pinned to sender_cpu."""
    if traffic_type == "syn":
        gen_cmd = f"hping3 --flood -S -p 80 {HOST_IP}"
    elif traffic_type == "udp":
        gen_cmd = f"hping3 --flood --udp -p 9999 {HOST_IP}"
    else:
        raise ValueError(f"Unsupported traffic type: {traffic_type}")

    cmd = f"timeout -s INT {duration_sec:.2f}s ip netns exec {NS_NAME} taskset -c {sender_cpu} {gen_cmd}"
    t0 = time.perf_counter()
    # timeout returns 124 when duration expires (expected)
    subprocess.run(cmd, shell=True, text=True, capture_output=True)
    elapsed = time.perf_counter() - t0
    # Brief settle window so in-flight veth packets drain before reading counters
    time.sleep(0.15)
    return elapsed


def compute_run_metrics(elapsed, guest_before, guest_after, host_before, host_after, dropped_packets, cpu_metrics):
    offered_packets = max(0, guest_after["tx_packets"] - guest_before["tx_packets"])
    rx_packets = max(0, host_after["rx_packets"] - host_before["rx_packets"])
    rx_bytes = max(0, host_after["rx_bytes"] - host_before["rx_bytes"])

    offered_pps = offered_packets / elapsed if elapsed > 0 else 0.0
    rx_pps = rx_packets / elapsed if elapsed > 0 else 0.0
    drop_pps = dropped_packets / elapsed if elapsed > 0 else 0.0
    rx_mbps = (rx_bytes * 8) / (elapsed * 1_000_000) if elapsed > 0 else 0.0

    denom = rx_packets if rx_packets > 0 else offered_packets
    drop_rate_pct = min(100.0, (dropped_packets / denom) * 100.0) if denom > 0 else 0.0
    mean_service_us = (1_000_000.0 / drop_pps) if drop_pps > 0 else ((1_000_000.0 / rx_pps) if rx_pps > 0 else 0.0)

    return {
        "elapsed_sec": elapsed,
        "offered_packets": offered_packets,
        "offered_pps": offered_pps,
        "rx_packets": rx_packets,
        "rx_bytes": rx_bytes,
        "rx_pps": rx_pps,
        "rx_mbps": rx_mbps,
        "packets_dropped": dropped_packets,
        "drop_pps": drop_pps,
        "drop_rate_pct": drop_rate_pct,
        "mean_service_time_us": mean_service_us,
        "cpu": cpu_metrics,
    }


def run_baseline_once(duration_sec, traffic_type, sender_cpu, receiver_cpu):
    guest_before = read_iface_counters(VETH_GUEST, netns=NS_NAME)
    host_before = read_iface_counters(VETH_HOST)
    cpu_before = read_proc_stat()

    elapsed = generate_flood(duration_sec, traffic_type, sender_cpu)

    cpu_after = read_proc_stat()
    guest_after = read_iface_counters(VETH_GUEST, netns=NS_NAME)
    host_after = read_iface_counters(VETH_HOST)
    cpu_metrics = calculate_cpu_usage(cpu_before, cpu_after, sender_cpu, receiver_cpu)
    return compute_run_metrics(elapsed, guest_before, guest_after, host_before, host_after, 0, cpu_metrics)


def run_iptables_once(duration_sec, traffic_type, sender_cpu, receiver_cpu):
    run_cmd(f"iptables -A INPUT -s {ATTACKER_IP} -j DROP")
    try:
        guest_before = read_iface_counters(VETH_GUEST, netns=NS_NAME)
        host_before = read_iface_counters(VETH_HOST)
        cpu_before = read_proc_stat()

        elapsed = generate_flood(duration_sec, traffic_type, sender_cpu)

        cpu_after = read_proc_stat()
        guest_after = read_iface_counters(VETH_GUEST, netns=NS_NAME)
        host_after = read_iface_counters(VETH_HOST)

        res = run_cmd("iptables -L INPUT -v -x -n")
        dropped = 0
        for line in res.stdout.splitlines():
            if ATTACKER_IP in line and "DROP" in line:
                dropped = int(line.split()[0])
                break
    finally:
        run_cmd(f"iptables -D INPUT -s {ATTACKER_IP} -j DROP", check=False)

    cpu_metrics = calculate_cpu_usage(cpu_before, cpu_after, sender_cpu, receiver_cpu)
    return compute_run_metrics(elapsed, guest_before, guest_after, host_before, host_after, dropped, cpu_metrics)


def run_nftables_once(duration_sec, traffic_type, sender_cpu, receiver_cpu):
    run_cmd("nft add table inet benchmark_tbl")
    run_cmd("nft 'add chain inet benchmark_tbl input { type filter hook input priority 0; policy accept; }'")
    run_cmd(f"nft add rule inet benchmark_tbl input ip saddr {ATTACKER_IP} counter drop")
    try:
        guest_before = read_iface_counters(VETH_GUEST, netns=NS_NAME)
        host_before = read_iface_counters(VETH_HOST)
        cpu_before = read_proc_stat()

        elapsed = generate_flood(duration_sec, traffic_type, sender_cpu)

        cpu_after = read_proc_stat()
        guest_after = read_iface_counters(VETH_GUEST, netns=NS_NAME)
        host_after = read_iface_counters(VETH_HOST)

        res = run_cmd("nft list table inet benchmark_tbl")
        dropped = 0
        for line in res.stdout.splitlines():
            if "counter packets" in line:
                parts = line.split()
                for i, p in enumerate(parts):
                    if p == "packets":
                        dropped = int(parts[i + 1])
                        break
    finally:
        run_cmd("nft delete table inet benchmark_tbl", check=False)

    cpu_metrics = calculate_cpu_usage(cpu_before, cpu_after, sender_cpu, receiver_cpu)
    return compute_run_metrics(elapsed, guest_before, guest_after, host_before, host_after, dropped, cpu_metrics)


def parse_xdp_dropped_stats():
    res = run_cmd(f"{BINARY_PATH} stats")
    dropped = 0
    for line in res.stdout.splitlines():
        if "Filtered (Dropped) Packets" in line:
            parts = [p.strip() for p in line.split("║") if p.strip()]
            if len(parts) >= 2:
                dropped = int(parts[1])
                break
    return dropped


def run_xdp_once(duration_sec, traffic_type, xdp_mode, sender_cpu, receiver_cpu):
    loader_proc = subprocess.Popen(
        ["taskset", "-c", str(receiver_cpu), BINARY_PATH, "attach", "--iface", VETH_HOST, "--mode", xdp_mode],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        blocklist_pin = Path(PIN_DIR) / "BLOCKLIST"
        for _ in range(50):
            if blocklist_pin.exists():
                break
            if loader_proc.poll() is not None:
                out, err = loader_proc.communicate()
                raise RuntimeError(f"XDP attach failed ({xdp_mode}): {out}\n{err}")
            time.sleep(0.1)

        if not blocklist_pin.exists():
            raise RuntimeError(f"XDP BLOCKLIST map was not pinned in time ({xdp_mode})")

        run_cmd(f"{BINARY_PATH} block {ATTACKER_IP}")

        guest_before = read_iface_counters(VETH_GUEST, netns=NS_NAME)
        host_before = read_iface_counters(VETH_HOST)
        cpu_before = read_proc_stat()

        elapsed = generate_flood(duration_sec, traffic_type, sender_cpu)

        cpu_after = read_proc_stat()
        guest_after = read_iface_counters(VETH_GUEST, netns=NS_NAME)
        host_after = read_iface_counters(VETH_HOST)
        dropped = parse_xdp_dropped_stats()
    finally:
        loader_proc.kill()
        loader_proc.wait(timeout=5)
        run_cmd(f"rm -rf {PIN_DIR} 2>/dev/null || true", check=False)

    cpu_metrics = calculate_cpu_usage(cpu_before, cpu_after, sender_cpu, receiver_cpu)
    return compute_run_metrics(elapsed, guest_before, guest_after, host_before, host_after, dropped, cpu_metrics)


def summarize_metric(values):
    return {
        "median": statistics.median(values),
        "min": min(values),
        "max": max(values),
    }


def summarize_mechanism(name, xdp_mode, traffic_type, runs):
    return {
        "name": name,
        "xdp_mode": xdp_mode,
        "traffic_type": traffic_type,
        "runs_count": len(runs),
        "summary": {
            "elapsed_sec": summarize_metric([r["elapsed_sec"] for r in runs]),
            "offered_pps": summarize_metric([r["offered_pps"] for r in runs]),
            "rx_pps": summarize_metric([r["rx_pps"] for r in runs]),
            "drop_pps": summarize_metric([r["drop_pps"] for r in runs]),
            "rx_mbps": summarize_metric([r["rx_mbps"] for r in runs]),
            "drop_rate_pct": summarize_metric([r["drop_rate_pct"] for r in runs]),
            "mean_service_time_us": summarize_metric([r["mean_service_time_us"] for r in runs]),
            "cpu_total_percent": summarize_metric([r["cpu"]["total_percent"] for r in runs]),
            "cpu_softirq_percent": summarize_metric([r["cpu"]["softirq_percent"] for r in runs]),
            "receiver_softirq_percent": summarize_metric([r["cpu"]["receiver_softirq_percent"] for r in runs]),
        },
        "runs": runs,
    }


def run_series(name, xdp_mode, traffic_type, num_runs, fn):
    print(f"[*] Benchmarking {name} ({num_runs} run(s), traffic={traffic_type})...")
    runs = []
    for i in range(1, num_runs + 1):
        m = fn()
        print(
            f"    Run {i}/{num_runs}: offered={m['offered_pps']:,.0f} pps | "
            f"rx={m['rx_pps']:,.0f} pps | drop={m['drop_pps']:,.0f} pps ({m['drop_rate_pct']:.2f}%) | "
            f"cpu={m['cpu']['total_percent']:.1f}% | rx_softirq={m['cpu']['receiver_softirq_percent']:.1f}%"
        )
        runs.append(m)
    return summarize_mechanism(name, xdp_mode, traffic_type, runs)


def parse_args():
    cpu_count = os.cpu_count() or 1
    parser = argparse.ArgumentParser(description="XDP-Sentry Empirical Kernel Filtering Benchmark")
    parser.add_argument("--duration", type=float, default=10.0, help="Flood duration per run in seconds (default: 10.0)")
    parser.add_argument("--runs", type=int, default=3, help="Repetitions per mechanism (default: 3)")
    parser.add_argument("--traffic", choices=["syn", "udp"], default="syn", help="Flood traffic type (default: syn)")
    parser.add_argument("--mode", choices=["skb", "drv", "both"], default="skb", help="XDP attachment mode(s) to benchmark (default: skb)")
    parser.add_argument("--sender-cpu", type=int, default=0, help="CPU core for flood generator (default: 0)")
    parser.add_argument("--receiver-cpu", type=int, default=1 if cpu_count > 1 else 0, help="CPU core for receiver/XDP (default: 1 if multi-core)")
    parser.add_argument("--output", default="docs/benchmark_results.json", help="Output JSON path")
    parser.add_argument("--min-drop-rate", type=float, default=None, help="Fail if any filtering mechanism drop rate %% is below threshold")
    parser.add_argument("--skip-baselines", action="store_true", help="Skip Baseline/iptables/nftables and benchmark XDP only")
    return parser.parse_args()


def main():
    os.chdir(Path(__file__).resolve().parent.parent)
    args = parse_args()

    if os.geteuid() != 0:
        print("[-] Error: benchmark_suite.py must be run as root (sudo)")
        sys.exit(1)

    if shutil.which("hping3") is None:
        print("[-] Error: hping3 is required for flood benchmarks (sudo apt-get install -y hping3)")
        sys.exit(1)

    if not Path(BINARY_PATH).exists():
        print(f"[-] Error: {BINARY_PATH} not found. Build release binaries first.")
        sys.exit(1)

    print("================================================================================")
    print(" XDP-Sentry: Kernel Filtering Benchmark (Receiver-Measured, Fixed-Duration)")
    print("================================================================================")
    rps_enabled = setup_testbed(args.receiver_cpu)

    modes = ["skb", "drv"] if args.mode == "both" else [args.mode]
    mechanisms = []

    try:
        if not args.skip_baselines:
            mechanisms.append(
                run_series(
                    "Baseline (No Filter)",
                    None,
                    args.traffic,
                    args.runs,
                    lambda: run_baseline_once(args.duration, args.traffic, args.sender_cpu, args.receiver_cpu),
                )
            )
            mechanisms.append(
                run_series(
                    "iptables (DROP)",
                    None,
                    args.traffic,
                    args.runs,
                    lambda: run_iptables_once(args.duration, args.traffic, args.sender_cpu, args.receiver_cpu),
                )
            )
            mechanisms.append(
                run_series(
                    "nftables (DROP)",
                    None,
                    args.traffic,
                    args.runs,
                    lambda: run_nftables_once(args.duration, args.traffic, args.sender_cpu, args.receiver_cpu),
                )
            )

        for mode in modes:
            label = (
                "Pure-Rust XDP (Generic/SKB Mode)"
                if mode == "skb"
                else "Pure-Rust XDP (Native/veth Driver Mode)"
            )
            mechanisms.append(
                run_series(
                    label,
                    mode,
                    args.traffic,
                    args.runs,
                    lambda m=mode: run_xdp_once(args.duration, args.traffic, m, args.sender_cpu, args.receiver_cpu),
                )
            )
    finally:
        cleanup()

    print("\n" + "=" * 116)
    print(
        f" {'Mechanism':<38} | {'Offered (med)':<14} | {'RX/Drop (med)':<14} | {'Drop %':<8} | {'CPU %':<7} | {'RX SoftIRQ%':<11}"
    )
    print("=" * 116)
    for m in mechanisms:
        s = m["summary"]
        rate = s["drop_pps"]["median"] if m["name"] != "Baseline (No Filter)" else s["rx_pps"]["median"]
        print(
            f" {m['name']:<38} | {s['offered_pps']['median']:>10,.0f} pps | {rate:>10,.0f} pps | "
            f"{s['drop_rate_pct']['median']:>6.2f}% | {s['cpu_total_percent']['median']:>5.1f}% | "
            f"{s['receiver_softirq_percent']['median']:>9.1f}%"
        )
    print("=" * 116)

    payload = {
        "metadata": {
            "traffic_type": "tcp_syn_flood" if args.traffic == "syn" else "udp_flood",
            "generator": "hping3 --flood",
            "duration_sec": args.duration,
            "runs_per_mechanism": args.runs,
            "xdp_modes": modes,
            "kernel_version": platform.release(),
            "architecture": platform.machine(),
            "cpu_count": os.cpu_count(),
            "sender_cpu": args.sender_cpu,
            "receiver_cpu": args.receiver_cpu,
            "rps_configured": rps_enabled,
            "interface_type": "veth",
            "drv_physical_nic_measured": False,
            "note": (
                "Measured on an isolated veth pair; generic SKB mode runs after sk_buff allocation, "
                "and veth native drv mode uses virtual software queues rather than physical NIC DMA rings."
            ),
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        },
        "results": mechanisms,
    }

    out_file = Path(args.output)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\n[✓] Benchmark telemetry saved to {out_file}")

    if args.min_drop_rate is not None:
        for m in mechanisms:
            if m["name"] == "Baseline (No Filter)":
                continue
            med_drop = m["summary"]["drop_rate_pct"]["median"]
            if med_drop < args.min_drop_rate:
                print(
                    f"[-] Assertion failed: {m['name']} median drop rate {med_drop:.2f}% < {args.min_drop_rate:.2f}%"
                )
                sys.exit(1)
        print(f"[✓] Drop-rate assertion passed (>= {args.min_drop_rate:.2f}% across all filters)")


if __name__ == "__main__":
    main()
