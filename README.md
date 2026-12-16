# Pure-Rust XDP Packet Filter & Telemetry Engine

[![CI - Pure-Rust XDP Filter](https://github.com/DGP2020/xdp-sentry/actions/workflows/ci.yml/badge.svg)](https://github.com/DGP2020/xdp-sentry/actions/workflows/ci.yml)\
[![Language](https://img.shields.io/badge/Language-Pure%20Rust%20(no__std)-orange.svg)](https://www.rust-lang.org/)
[![eBPF Framework](https://img.shields.io/badge/eBPF%20Framework-Aya-blue.svg)](https://aya-rs.dev/)
[![Hook](https://img.shields.io/badge/Kernel%20Hook-XDP%20(eXpress%20Data%20Path)-green.svg)](https://docs.kernel.org/networking/af_xdp.html)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An ultra-low-latency, zero-copy packet filtering and security telemetry engine written in **100% safe, pure Rust** using **eBPF** and **XDP (eXpress Data Path)**.

```
╔═══════════════════════════════════════════════════════════════════════════╗
║            PURE-RUST XDP PACKET FILTER & TELEMETRY ENGINE                 ║
╠═══════════════════════════════════════════════════════════════════════════╣
║  [Wire / NIC] ──> [XDP Hook (Kernel)] ──> [O(1) eBPF Map] ──> [XDP_DROP]  ║
║                                  │                                        ║
║                            [XDP_PASS] ──> [Linux TCP/IP Stack]            ║
╚═══════════════════════════════════════════════════════════════════════════╝
```

---

## Key Highlights

- **Early Kernel-Level Packet Processing Architecture**: In **Native Driver Mode (`--mode drv`)**, XDP intercepts raw Ethernet frames in the physical NIC driver DMA poll loop (`napi_poll`) prior to `sk_buff` allocation. In **Generic / SKB Mode (`--mode skb`)**—used on virtual Ethernet (`veth`), WSL2, and CI environments without physical XDP NICs—the eBPF hook runs in `do_xdp_generic()` *after* `sk_buff` allocation, still dropping malicious traffic before Netfilter, `conntrack`, and IP routing. *(Note: Unlike user-space bypass like DPDK, XDP remains inside the Linux kernel security model and cooperative stack.)*
- **Pure Rust in Kernel & User Space**: Written entirely with the [Aya](https://aya-rs.dev/) eBPF framework in `no_std` Rust. No C dependencies, Clang runtime, or BCC toolchain required.
- **Mathematical Bounds Checking for the BPF Verifier**: Custom zero-copy packet parsing abstraction (`ptr_at`) that proves to the Linux eBPF verifier that memory accesses can never exceed the packet buffer.
- **Lock-Free Multi-Core Telemetry**: Utilizes eBPF `PerCpuArray` maps for zero-contention metrics aggregation across all CPU cores and `RingBuffer` for streaming high-throughput, low-latency drop alerts to user space.
- **Dynamic Policy Enforcement**: Real-time CLI allows inserting or removing IP blocks via shared memory eBPF `HashMap` (with Phase 3 `LpmTrie` support for CIDR subnets) without recompiling or reloading the kernel hook.

---

## System Architecture

```mermaid
flowchart TD
    subgraph KernelSpace["Linux Kernel Data Plane (my-filter-ebpf)"]
        NIC["NIC / veth (Raw Frame)"] --> XDP["XDP Driver Hook"]
        XDP --> BoundsCheck["Zero-Copy Bounds Check (ptr_at)"]
        BoundsCheck --> Dissect["Dissect: Eth to IPv4 to TCP/UDP"]
        Dissect --> PolicyCheck{"IP in Blocklist?"}
        
        PolicyCheck -->|"Match Found"| DropAction["Update Per-CPU Stats<br/>Emit RingBuf Alert<br/>XDP_DROP (Drop in nanoseconds)"]
        PolicyCheck -->|"No Match"| PassAction["Update Ingress Stats<br/>XDP_PASS (Continue to Kernel Stack)"]
    end

    subgraph SharedMemory["eBPF Maps (Shared Kernel/User Space)"]
        BlockMap[("BLOCKLIST Map<br/>HashMap(u32, BlockRule)")]
        MetricsMap[("METRICS Map<br/>PerCpuArray(TrafficStats)")]
        AlertsMap[("EVENTS Map<br/>RingBuf(PacketAlert)")]
    end

    subgraph UserSpace["User-Space Control Plane (my-filter CLI)"]
        CLI["my-filter CLI (Clap)"]
        Aya["Aya BPF Loader"]
        TUI["Real-Time Monitor"]
        
        CLI --> Aya
    end

    %% Cross-subgraph edges (must stay at root level to prevent Dagre layout hangs)
    PolicyCheck -.->|"O(1) Lookup"| BlockMap
    DropAction -.->|"Lock-free Increment"| MetricsMap
    DropAction -.->|"Push Event"| AlertsMap

    Aya -->|"Load ELF and Attach"| XDP
    CLI -->|"Add / Remove Rule"| BlockMap
    TUI -->|"Poll Alerts"| AlertsMap
    TUI -->|"Read Counters"| MetricsMap
```
## Workspace Structure

```text
pure-rust-xdp-filter/
├── Cargo.toml                      # Workspace root configuration
├── my-filter-common/               # Shared no_std types (ABI-stable structs, zero-copy parser)
│   ├── Cargo.toml
│   ├── src/
│   │   ├── lib.rs                  # BlockRule, TrafficStats, PacketAlert, LpmKey
│   │   └── parse.rs                # Bounds-checked zero-copy parser
│   └── tests/
│       └── packet_parsing_tests.rs # Unit tests verifying zero-copy parsing & ABI
├── my-filter-ebpf/                 # Kernel-space eBPF program (no_std, bpfel target)
│   ├── Cargo.toml
│   ├── rust-toolchain.toml         # Pins nightly channel for eBPF compiler
│   └── src/
│       └── main.rs                 # XDP hook entry point (#[xdp], verifier-safe)
├── my-filter/                      # User-space CLI application (Control Plane)
│   ├── Cargo.toml
│   ├── src/
│   │   ├── main.rs                 # CLI entry point
│   │   ├── cli.rs                  # Clap command specifications
│   │   ├── simulator.rs            # Cross-platform simulation & verification engine
│   │   └── lib.rs
│   └── tests/
│       ├── cli_tests.rs            # CLI argument and IP parsing tests
│       └── simulation_tests.rs     # Drop simulation and telemetry tests
├── xtask/                          # Automation build runner
│   ├── Cargo.toml
│   └── src/main.rs                 # `cargo xtask build-ebpf`
├── scripts/
│   ├── setup_wsl.sh                # Automated WSL2 / Ubuntu dependency installer
│   ├── test_veth.sh                # Automated network namespace veth E2E testbed
│   ├── test_malformed_packets.py   # Live AF_PACKET malformed frame & fuzz testbed
│   ├── benchmark_drop.sh           # Standalone hping3 SYN flood drop helper
│   └── benchmark_suite.py          # Multi-run receiver-measured benchmark suite
└── .github/workflows/
    └── ci.yml                      # Unit tests, Clippy, eBPF build, kernel veth E2E, benchmark smoke
```

---

## Quickstart

### 1. Cross-Platform Simulation (Runs Anywhere - Windows / macOS / Linux)

You can run the built-in packet simulator directly on your machine without needing root privileges or a Linux kernel:

```bash
# Run 10 synthetic packets blocking IP 198.51.100.50
cargo run --package my-filter -- simulate --count 10 --block-ip 198.51.100.50
```

Sample output:
```text
╔═══════════════════════════════════════════════════════════════╗
║            PURE-RUST XDP ZERO-COPY ENGINE DEMO                ║
╚═══════════════════════════════════════════════════════════════╝
[+] Initialized eBPF HashMap blocklist with: 198.51.100.50
[+] Generating 10 synthetic network frames...

 -------- | ---------------- | ---------------- | ---------- | --------
 Packet#  | Source IP        | Dest IP          | Protocol   | Action  
 -------- | ---------------- | ---------------- | ---------- | --------
 #1       | 192.168.1.2      | 10.0.0.1         | TCP        | XDP_PASS
 #2       | 198.51.100.50    | 10.0.0.1         | TCP        | XDP_DROP
 #3       | 192.168.1.4      | 10.0.0.1         | TCP        | XDP_PASS
 #4       | 198.51.100.50    | 10.0.0.1         | TCP        | XDP_DROP
 ...
```

### 2. Run All Tests
```bash
cargo test --workspace
```

---

## WSL2 & Linux Kernel Live Deployment

### Automated One-Step Setup (WSL2 / Ubuntu)
Inside your WSL2 terminal:
```bash
# 1. Clone and enter directory
cd /path/to/pure-rust-xdp-filter

# 2. Run automated dependency setup (installs clang, llvm, nightly rust, bpf-linker)
chmod +x scripts/*.sh
./scripts/setup_wsl.sh
```

### Automated Kernel Testbed (`veth` Pair)
The provided `scripts/test_veth.sh` automates creating isolated network namespaces, generating traffic, attaching XDP, and verifying that blocked traffic incurs 100% packet loss at the NIC hook:

```bash
sudo ./scripts/test_veth.sh
```

### CLI Command Reference
```bash
# Attach XDP hook to interface eth0
sudo ./target/release/my-filter attach --iface eth0 --mode skb

# Add IP to dynamic kernel blocklist
sudo ./target/release/my-filter block 192.168.1.100

# Remove IP from blocklist
sudo ./target/release/my-filter unblock 192.168.1.100

# View active rules and drop counters
sudo ./target/release/my-filter list

# Display per-CPU telemetry
sudo ./target/release/my-filter stats

# Stream real-time alerts from RingBuffer
sudo ./target/release/my-filter monitor
```

---

## Empirical Performance Benchmarks & TCP SYN-Flood Mitigation

To evaluate filtering efficiency without enterprise NIC hardware, **XDP-Sentry** was benchmarked on a standard WSL2 workstation (`6.6.87.2-microsoft-standard-WSL2`, 8 vCPUs) against Linux Netfilter baselines (`iptables`, `nftables`, and unfiltered traffic) across an isolated virtual Ethernet (`veth`) pair using `scripts/benchmark_suite.py`.

### Methodology & Caveats

- **Traffic Generator**: `hping3 --flood -S -p 80` (TCP SYN flood) pinned to CPU 0 (`taskset -c 0`) inside an isolated network namespace (`xdp_attacker_ns`).
- **Duration & Repetitions**: **3 runs × 10 seconds** per mechanism (~30 s total per filter), reporting **median (min–max)** rather than short sub-second bursts.
- **Receiver-Side Measurement**: Throughput is derived from receiver interface RX counters (`/sys/class/net/veth-host/statistics/rx_packets`) and filter drop counters (`iptables`, `nftables`, `my-filter stats`), separately from sender TX (`veth-guest`).
- **CPU & SoftIRQ Accounting**: Sampled from `/proc/stat` across each 10 s window; receiver/XDP pinned to CPU 1 (`taskset -c 1`) with RPS enabled (`rps_cpus=2`).
- **Honest Mode Caveats**:
  - **Generic/SKB Mode (`--mode skb`)** runs in `do_xdp_generic()` *after* `sk_buff` allocation and is not wire-rate; on `veth`, its single-sender throughput is comparable to Netfilter because `sk_buff` is already allocated and the single-core `hping3` sender saturates CPU 0 (~97%).
  - **Native `veth` Driver Mode (`--mode drv`)** attaches to `veth`'s NAPI XDP hook (`xdp` rather than `xdpgeneric`), exercising the driver-mode eBPF path on `veth`; however, `veth` uses virtual software queues rather than physical NIC DMA rings. True zero-allocation pre-`sk_buff` wire drops require a supported physical/SR-IOV NIC (`drv` on physical hardware was not measured here).

### 1. Consumer Testbed Results (TCP SYN Flood, 10 s × 3 Runs, `veth`)

| Mechanism | Offered / RX (Median pps) | Drop Rate (Median pps) | Min–Max Drop (pps) | Drop Ratio | Total CPU (Med) | Aggregate SoftIRQ (Med) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Baseline (No Filter)** | 125,701 pps | 0 pps | — | 0.00% | 18.7% | 6.76% *(71.3% on RX CPU 1)* |
| **`iptables` (`-j DROP`)** | 90,364 pps | 90,364 pps | 81,670–93,820 | 100.00% | 14.4% | 6.05% *(14.4% on RX CPU 1)* |
| **`nftables` (`counter drop`)** | 78,463 pps | 78,463 pps | 78,199–89,684 | 100.00% | 13.1% | 6.32% *(7.0% on RX CPU 1)* |
| **Pure-Rust XDP (`--mode skb`)** | 84,594 pps | 84,594 pps | 81,210–90,814 | 100.00% | 13.5% | 6.44% *(8.9% on RX CPU 1)* |
| **Pure-Rust XDP (`--mode drv` on `veth`)** | **147,372 pps** | **147,372 pps** | 145,318–147,877 | **100.00%** | **11.9%** | **1.98%** *(0.0% on RPS CPU 1)* |

*(All values directly exported to [`docs/benchmark_results.json`](docs/benchmark_results.json).)*

#### Key Takeaways from Empirical Data:
1. **Why Baseline Has 71.3% RX-Core SoftIRQ**: Unfiltered TCP SYNs traverse the full IP/TCP stack and generate RST-ACK replies. Every kernel filter eliminates that reply path.
2. **SKB Mode vs. Netfilter**: Generic XDP (`skb`) drops packets before Netfilter/conntrack, achieving 100% drop accuracy at ~84.6K pps median—within run-to-run variance of `iptables` (90.4K pps) and `nftables` (78.5K pps) when `sk_buff` allocation and single-core `hping3` overhead dominate.
3. **Native `veth` Driver Mode (`drv`)**: Switching to `--mode drv` increases measured TCP SYN drop throughput to **147,372 pps** median (+63% over `iptables`, +88% over `nftables`, +74% over SKB mode) while cutting aggregate SoftIRQ CPU load to **1.98%** (down 70.7% vs. Baseline and 67.3% vs. `iptables`) and total CPU to **11.9%**.

---

### 2. CI/CD Verification Coverage

GitHub Actions (`.github/workflows/ci.yml`) runs five verification stages on every push and pull request:
- **`unit-and-integration-tests`**: `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
- **`build-ebpf-target`**: Compiles `my-filter-ebpf` (`bpfel-unknown-none`) and the Linux release `my-filter` binary.
- **`simulator-check`**: Cross-platform userspace simulation smoke check (`my-filter simulate`).
- **`kernel-xdp-e2e`**: Real Linux kernel `veth` + `netns` integration suite (`scripts/test_veth.sh` verifying selective drop + unblocked pass + dynamic unblock, and `scripts/test_malformed_packets.py` injecting 16 malformed + 500 fuzzed wire frames).
- **`benchmark-smoke`**: Short `benchmark_suite.py` run asserting `>= 99%` drop rate in kernel space (without noisy pps gating on shared runners).

---

### 3. Reproducing the Benchmarks

To execute the automated benchmark suite inside Linux or WSL2:

```bash
# 1. Run the 10s x 3-run TCP SYN-flood benchmark across SKB and veth DRV modes
sudo python3 ./scripts/benchmark_suite.py --duration 10 --runs 3 --mode both

# 2. Or run a quick UDP flood comparison
sudo python3 ./scripts/benchmark_suite.py --duration 10 --runs 3 --traffic udp --mode skb

# 3. Or run the standalone hping3 SYN-flood helper
sudo ./scripts/benchmark_drop.sh
```
