# Suricata offline replay experiments

Implementation and measurement scripts for Hyeongyeom Kim's thesis on packet throughput in Suricata. The measured implementation consists of the complete changes in `suricata-8.0.3.patch` applied to the OISF `suricata-8.0.3` release. Upstream source and modifications to it are subject to the upstream license. The patch implements adaptive packet supply, batched queue delivery and return, temporary allocation, and reuse of static header decisions. The header recheck instrumentation is optional. Leave SHARED_HEADER_AUDIT undefined for throughput runs.

## Inspect the implementation

    git clone --branch suricata-8.0.3 --depth 1 https://github.com/OISF/suricata.git
    cd suricata
    git apply --check ../suricata-8.0.3.patch
    git apply ../suricata-8.0.3.patch

Use the same toolchain, configuration and Hyperscan support to build a clean checkout and the patched checkout according to the Suricata build instructions. Assembly can vary across toolchains. source-hashes.json identifies the source files used for the benchmark.

## Recalculate reported measurements

Run `python3 summary.py` on the supplied paired measurements. Each condition fixes a PCAP, a rule set and a network configuration. The primary statistic is the median of six within-pair throughput changes.

## Replay on Linux

Python 3.11+, taskset, libpcap development headers, Suricata 8.0.3, Hyperscan 5.4.2, the original rule snapshots and PCAPs are required. The condition manifest records SHA-256 values. The SID lists in ../measurements/ identify rule revisions. Obtain the packet captures and rules separately; the benchmark checks their hashes before replay. inputs/ contains the archived CICIDS2017 window and packet-selection utilities. HTTP Archive inputs are reconstructed plaintext HTTP/1.1 PCAPs, not network captures.

    cc -O2 -fPIC -shared timer.c -o timer.so -ldl
    python3 replay.py --stock /path/to/stock/suricata --combined /path/to/patched/suricata --pcaps /path/to/pcaps --hs /path/to/libhs.so.5.4.2 --timer ./timer.so --rules512 /path/to/mixed.rules --rules22361 /path/to/http.rules --output ./new-replays

Set the classification and reference configuration paths in ../measurements/benchmark.yaml for the local installation. Output must be a new directory. The driver preserves trial order and warms/reuses a compiled MPM cache across runs; pass an existing warm cache with --cache for matched timings. The Linux interposer measures CLOCK_MONOTONIC from the first pcap_next_ex call until fclose of eve.json returns successfully. Wall time and summed CPU time have different endpoints. These are offline replay results, not live network rates.

## Data sources

- [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
- [HTTP Archive](https://httparchive.org/), 2020-09-08 desktop and mobile archive data
- [Suricata source](https://github.com/OISF/suricata/tree/suricata-8.0.3)

## Files to inspect

- src/source-pcap-file-helper.c and src/tmqh-packetpool.c control PCAP reads, object supply and returns.
- src/tmqh-flow.c implements batched delivery to the flow worker queues.
- src/detect-engine-build.c groups equivalent static headers at load time. src/detect.c handles reuse and the original rule order at run time.
- src/ contains the ten modified files. The patch applies the complete implementation to the upstream release.
- inputs/http_archive.py reconstructs the HTTP Archive replay from the recorded, hash-checked JSONL input. Usage: python3 inputs/http_archive.py /path/to/requests.jsonl.gz /new/output/directory
- summary.py recalculates the main paired results from the local TSV measurement files. replay.py is a portable driver for new measurements. The original packet captures and third-party rules are separately obtained inputs.

## Local measurements
The code directory contains the source, patches and scripts. The sibling measurements directory contains the benchmark configuration, rule revision lists and paired measurement tables. Both replay.py and summary.py accept --measurements /path/to/measurements. Store reconstructed inputs outside both directories. Compile the code from an upstream checkout with the patch, not directly from the ten-file src directory.

## Research prompts

[PROMPTS.md](PROMPTS.md) contains four excerpts of the user instructions that guided the design and validation. The prompts are documented research inputs. They are not runtime dependencies.
