# Sentinel-CC: Policy-Carrying Code Research

**Compiler-Assisted Linux Syscall Policy Generation & Runtime Enforcement**

**Sentinel-CC** is an experimental compiler-kernel co-designed security architecture investigating how compile-time information can be used to construct runtime syscall execution policies.

The project explores a semantic connection between what a compiler identifies in a program and what the Linux kernel observes during execution. It uses an LLVM pass to identify selected syscall-related operations, custom ELF metadata to describe execution sites, a userspace loader to configure runtime policy maps, and eBPF fentry programs to inspect selected syscall entry points.

> [!IMPORTANT]
> **Core Concept: Policy-Carrying Code (PCC)**
>
> Traditional runtime enforcement mechanisms commonly depend on externally authored syscall policies. Sentinel-CC investigates an alternative: generating syscall-site metadata during compilation and using it as an input to runtime policy construction.
>
> 1. **Compiler-Generated Metadata:** An LLVM pass identifies selected syscall instructions and known syscall-related library wrappers.
> 2. **Embedded Policy:** The compiler generates a custom ELF section, `.llvm.syscall.bounds`, containing execution-site and syscall-number information.
> 3. **Runtime Policy Construction:** A userspace loader parses executable metadata, inspects process memory mappings and populates BPF policy maps.
> 4. **Kernel-Side Inspection:** eBPF fentry programs inspect selected syscall entry points, resolve execution addresses and evaluate loaded policies.
>
> **Research boundary:** The compiler currently emits `.llvm.syscall.bounds`, while the runtime loader searches for `.sentinel`. This metadata-format mismatch means the compiler-to-loader pipeline is not yet fully integrated.

## Architecture & Policy Flow

The intended architecture connects compiler-generated metadata to runtime policy enforcement.

```mermaid
graph LR
    A[Source Code] --> B[LLVM Compiler Pass]
    B --> C[".llvm.syscall.bounds"]
    C --> D[Userspace Loader]
    D --> E[BPF Policy Maps]
    E --> F[eBPF fentry Enforcer]
    F --> G[Selected Syscall Entry Points]
    F --> H[Audit Ring Buffer]
    D -. "Metadata format integration required" .-> I[Policy Parser]
```

### Architecture Components

* **Compiler:** `SentinelPass.cpp` identifies selected inline assembly syscall patterns and known library wrappers. It generates `.llvm.syscall.bounds` with a metadata header and policy entries.
* **Policy Inspector:** `sentinel_dump.c` reads the compiler-generated section and displays syscall-site metadata in human-readable or JSON format.
* **Runtime Loader:** `loader.c` inspects ELF binaries, synchronizes process startup using ptrace, resolves selected executable memory mappings and configures BPF maps.
* **Enforcer:** `sentinel.bpf.c` contains 15 x86-64 fentry hooks that inspect selected syscall entry points and perform policy lookups.
* **Auditor:** A 256 KB BPF ring buffer carries structured enforcement events to the userspace loader.

The intended compiler-to-kernel policy flow is the central research objective. Several parts of this flow still require integration and validation.

## Enforcement Algorithm (eBPF Runtime)

The current BPF implementation uses a shared policy-checking function for its general syscall hooks.

The implemented decision path is:

```text
syscall entry (fentry hook)
│
├─ target_pid_map[TGID] exists?
│   NO  → PASS (not a monitored process)
│   YES ↓
│
├─ cgroup_filter enabled?
│   YES → cgroup_map[cgroup_id] exists?
│          NO  → PASS
│          YES ↓
│   NO  ↓
│
├─ Obtain current task registers
│
├─ Extract user RIP
│   syscall_site = RIP - 2
│
├─ vma_map LPM lookup(syscall_site)
│   MISS → Emit BLOCK event + configured signal
│   HIT  → module_id, base_addr
│          ↓
│
├─ Calculate module-relative offset
│   offset = syscall_site - base_addr
│
├─ policy_registry[module_id]
│   MISS → Emit BLOCK event + configured signal
│   HIT  → inner policy map
│          ↓
│
├─ inner_policy_map[offset]
│   MISS → Emit BLOCK event + configured signal
│   HIT  → policy_value
│          ↓
│
├─ CHECK_NR flag present?
│   YES → actual syscall number == expected syscall number?
│          NO  → NR_MISMATCH + configured signal
│          YES ↓
│   NO  ↓ (wildcard policy)
│
├─ cfi_policy[offset] exists?
│   YES → Obtain user stack using bpf_get_stack()
│          |
│          ├─ Caller address inside configured range?
│          │    YES → Continue
│          │    NO  → CFI_FAIL + configured signal
│          |
│          └─ Stack retrieval failure
│               → CFI_FAIL + configured signal
│   NO  ↓ (no CFI constraint)
│
└─ ALLOW (emit audit event when audit_mode is enabled)
```

### Key Implementation Properties

- **Process Tracking:** A TGID hash map identifies monitored processes. Threads belonging to the tracked process share its TGID.
- **Address Resolution:** An LPM trie maps syscall instruction addresses to module identifiers and base addresses.
- **Policy Lookup:** An array-of-maps connects module identifiers to module-specific syscall-site policy maps.
- **Syscall Number Binding:** The policy can optionally include an expected syscall number, checked against the number associated with the active fentry hook.
- **Caller Validation:** An optional CFI map associates syscall offsets with permitted caller ranges. The current BPF implementation requests four user-stack entries and examines the second entry when sufficient stack data is available.
- **Audit Events:** The allow path can emit structured events when audit mode is enabled. Without audit mode, it avoids allow-event ring-buffer emission, but still executes the BPF hook and policy lookups.
- **Violation Handling:** The current implementation uses `bpf_send_signal()` to signal a monitored process. It does not directly replace the syscall's return value. Consequently, syscall-side-effect prevention has not been established.

## Repository Structure

```text
sentinel-cc/
├── src/
│   ├── compiler/
│   │   ├── SentinelPass.cpp       # LLVM syscall-site metadata generation
│   │   └── CMakeLists.txt
│   │
│   ├── common/
│   │   └── sentinel_shared.h      # Shared BPF/userspace structures
│   │
│   ├── kernel/
│   │   └── sentinel.bpf.c         # eBPF runtime enforcer
│   │
│   └── runtime/
│       ├── loader.c               # ELF inspection and BPF loader
│       └── sentinel_dump.c        # ELF policy inspector
│
├── tests/
│   ├── victim.c                   # Inline syscall test
│   ├── victim_phase2.c            # Dynamically linked test
│   ├── victim_cfi.c               # CFI test workload
│   ├── victim_threaded.c          # Multithreading workload
│   ├── victim_fork.c              # Fork workload
│   ├── victim_bench.c             # Syscall microbenchmark
│   ├── attack_shellcode.c         # Executable memory workload
│   ├── attack_wxorx.c              # W^X test workload
│   ├── attack_rop.c                # ROP test workload
│   ├── attack_hidden_syscall.c     # Syscall detection workload
│   ├── attack_ptrace.c             # Ptrace test workload
│   ├── attack_memfd.c              # memfd_create workload
│   ├── attack_vm_writev.c          # Cross-process memory workload
│   ├── attack_seccomp.c            # Seccomp test workload
│   ├── attack_sendmsg.c            # Descriptor passing workload
│   ├── attack_dup2.c               # Descriptor duplication workload
│   ├── real_httpd.c                # HTTP server workload
│   └── run_all.sh                  # Experimental test runner
│
├── benchmarks/                    # Benchmark source trees
│
├── eval/
│   ├── comparative.sh
│   ├── exp1_opt_stability.py
│   ├── exp2_ground_truth.py
│   ├── exp4_scale.sh
│   ├── exp4_scale_rigorous.py
│   └── scale_results.json
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── BENCHMARK_METHODOLOGY.md
│   ├── EVALUATION_PLAN.md
│   ├── EXPERIMENT_RESULTS.md
│   ├── LIMITATIONS.md
│   ├── api-reference.md
│   ├── architecture.md
│   ├── semantic_contract.md
│   └── threat-model.md
│
├── Makefile
└── cloudlab_setup.sh
```

## Building & Running

> [!NOTE]
> **Build Requirements**
>
> * Clang and LLVM development libraries
> * CMake and Make
> * bpftool
> * libbpf
> * libelf
> * Linux kernel BTF information
> * A compatible Linux kernel with the required eBPF fentry, map and ring-buffer support

### 1. Check Kernel BTF

The build generates `vmlinux.h` from the running kernel's BTF information.

```bash
ls -l /sys/kernel/btf/vmlinux
```

### 2. Build the Project

The root Makefile defines the default targets for the compiler pass, example binaries, BPF enforcer, runtime loader and policy inspector.

```bash
make clean
make
```

The build includes:

- LLVM compiler pass.
- `victim` and `victim_phase2` example binaries.
- BPF object and generated skeleton.
- Runtime loader.
- ELF policy inspector.

### 3. Inspect Compiler-Generated Metadata

Once an instrumented binary has been produced, inspect its metadata:

```bash
./sentinel-dump ./victim
```

JSON output:

```bash
./sentinel-dump --json ./victim
```

The inspector reads `.llvm.syscall.bounds`, including its metadata header and policy entries.

### 4. Runtime Loader Experiment

The runtime loader can be invoked using:

```bash
sudo ./loader ./victim
```

Audit mode:

```bash
sudo ./loader --audit ./victim
```

**Important:** These commands exercise the experimental loader. The current compiler/loader section mismatch must be resolved before the resulting runtime policy can be considered an integrated, verified execution policy. The loader also uses ptrace during initial process synchronization; the project is therefore not currently a ptrace-free runtime.

## Features & Implementation Scope

### 1. Compiler-Assisted Syscall Identification

The LLVM pass identifies selected syscall-related operations before machine-code execution.

Supported recognition patterns include:

- Inline `syscall` assembly.
- Selected `int $0x80` assembly strings.
- ARM-style `svc` assembly strings.
- Selected `.byte` encodings of the x86-64 syscall instruction.
- Known POSIX and GNU libc wrapper names.

The pass maintains a wrapper-to-syscall-number mapping for supported functions. It also attempts to extract compile-time syscall numbers from inline assembly register constraints.

Unresolved syscall numbers receive wildcard metadata rather than a falsely precise number.

**Limitation:** This is LLVM IR-level recognition using a hardcoded wrapper list and assembly-string heuristics. It is not a complete syscall discovery mechanism for arbitrary binaries.

### 2. ELF Policy Metadata

The compiler generates `.llvm.syscall.bounds`.

Its current format contains:

| Field | Description |
|---|---|
| Magic | Identifies the metadata format |
| Version | Metadata format version |
| Count | Number of policy entries |
| Site address | Basic-block address associated with the operation |
| Function address | Enclosing function address |
| Syscall number | Encoded expected number or wildcard |

The section is retained through `llvm.used` to prevent ordinary compiler stripping.

**Integration issue:** The loader currently looks for `.sentinel` and reads entries using a different layout. The policy inspector and compiler agree on `.llvm.syscall.bounds`; the loader needs to be updated to consume the same format.

### 3. Multi-Syscall eBPF Inspection

The current BPF implementation contains **15 x86-64 fentry hooks**.

| Hook | Syscall | Number | Current behavior |
|---|---|---:|---|
| `fentry/__x64_sys_write` | `write` | 1 | General policy check |
| `fentry/__x64_sys_read` | `read` | 0 | General policy check |
| `fentry/__x64_sys_openat` | `openat` | 257 | General policy check |
| `fentry/__x64_sys_execve` | `execve` | 59 | General policy check |
| `fentry/__x64_sys_mmap` | `mmap` | 9 | General policy check |
| `fentry/__x64_sys_mprotect` | `mprotect` | 10 | General policy check |
| `fentry/__x64_sys_connect` | `connect` | 42 | General policy check |
| `fentry/__x64_sys_memfd_create` | `memfd_create` | 319 | General policy check |
| `fentry/__x64_sys_process_vm_writev` | `process_vm_writev` | 311 | Signal-based unconditional violation for tracked TGIDs |
| `fentry/__x64_sys_prctl` | `prctl` | 157 | General policy check |
| `fentry/__x64_sys_sendmsg` | `sendmsg` | 46 | General policy check |
| `fentry/__x64_sys_dup2` | `dup2` | 33 | General policy check |
| `fentry/__x64_sys_close` | `close` | 3 | General policy check |
| `fentry/__x64_sys_ioctl` | `ioctl` | 16 | General policy check |
| `fentry/__x64_sys_seccomp` | `seccomp` | 317 | Signal-based unconditional violation for tracked TGIDs |

The BPF source does not currently contain the previously documented `ptrace`, `bpf`, `unshare` or `setns` hooks. It also does not contain the advertised five fexit hooks or a fork tracepoint.

### 4. Configurable Violation Signals

The BPF implementation has three enforcement modes:

| Mode | Behavior |
|---|---|
| Kill | Sends `SIGKILL` |
| Permissive | Emits the violation event without sending a signal |
| Term | Sends `SIGTERM` |

The runtime loader exposes the following recognized mode arguments:

```bash
sudo ./loader --enforce=kill ./victim
sudo ./loader --enforce=permissive ./victim
sudo ./loader --enforce=term ./victim
```

The default mode is Kill.

These modes describe signal behavior, not direct replacement of the syscall's return value. The current implementation does not establish that a violating syscall is prevented from producing kernel-side effects.

### 5. Audit Ring Buffer

A 256 KB BPF ring buffer carries structured events from the kernel to userspace.

The shared `audit_event` structure contains:

- Timestamp in nanoseconds.
- TGID and TID.
- Syscall instruction address.
- Module-relative offset.
- Module identifier.
- Syscall number.
- Event action.

Supported event labels include:

| Event | Meaning |
|---|---|
| `ALLOW` | Policy check passed |
| `BLOCK` | Policy lookup failed |
| `CFI_OK` | Caller range accepted |
| `CFI_FAIL` | Caller validation failed |
| `NR_MISMATCH` | Expected syscall number did not match |
| `FORK_TRACK` | Defined event identifier; fork tracking is not currently attached |

The current userspace audit callback prints text events. The JSON and syslog output paths advertised in earlier documentation are not implemented in the current loader.

### 6. Policy Inspector (`sentinel-dump`)

The policy inspector reads `.llvm.syscall.bounds` and displays the embedded metadata.

Human-readable output:

```bash
./sentinel-dump ./victim
```

JSON output:

```bash
./sentinel-dump --json ./victim
```

This tool is useful for independently examining the compiler pass's output and checking whether the expected policy entries are present.

### 7. ELF and Shared-Library Inspection

The runtime loader contains ELF and process-map inspection code for:

- Reading executable ELF sections.
- Resolving selected process mappings through `/proc/PID/maps`.
- Locating libc and the dynamic linker.
- Scanning executable ELF sections for syscall instruction byte patterns.
- Registering module address ranges in the BPF LPM trie.
- Creating per-module policy maps.

The loader also contains call-graph analysis code for shared-library syscall-site discovery.

However, the compiler currently does not serialize the collected external-import set into `.sentinel_imports`. The loader's multi-library path also falls back to full-text syscall-site scanning. Consequently, the README should not claim that current runtime enforcement consistently achieves per-application reachable-call-graph filtering.

## Policy and Runtime Data Structures

The shared header, `src/common/sentinel_shared.h`, defines the data structures exchanged between the BPF program and userspace.

| Structure or map | Purpose |
|---|---|
| `sentinel_header` | Compiler metadata header |
| `policy_entry` | Syscall-site metadata |
| `audit_event` | Kernel-to-userspace audit event |
| `vma_key` | LPM trie lookup key |
| `vma_value` | Module identity and base address |
| `cfi_range` | Permitted caller address range |
| `policy_registry` | Module-to-policy-map registry |
| `target_pid_map` | Monitored process tracking |
| `vma_map` | Executable address-to-module resolution |
| `cfi_policy` | Optional caller-range metadata |
| `audit_ringbuf` | Structured enforcement events |

Additional maps for learning, cgroup, system-wide fallback and library tracking are declared in the BPF source. Their presence alone does not establish that the corresponding runtime features are operational. Several associated configuration paths are not currently wired into the loader.

## Testing

The repository contains test workloads covering:

- Inline syscall identification.
- Dynamically linked applications.
- Multithreaded processes.
- Fork-related behavior.
- Executable memory permissions.
- ROP-related test scenarios.
- `memfd_create`.
- Cross-process memory operations.
- Seccomp operations.
- File-descriptor duplication and message passing.

The source files are under `tests/`.

### Test Suite Status

The existing `tests/run_all.sh` is an experimental test runner and is not fully synchronized with the current Makefile.

It expects binaries and artifacts such as `victim_cfi`, `victim_threaded`, `victim_fork` and `sign_tool`, as well as `.signature` sections and a signing workflow that the current default build does not provide.

Therefore, its historical PASS/FAIL output should not be treated as proof that the current compiler-to-kernel pipeline passes end-to-end validation.

### Validation Priorities

Before treating Sentinel-CC as a complete research artifact, the following tests need to be made reproducible:

1. Compiler metadata generation and ELF section inspection.
2. Loader parsing of the exact compiler-generated section format.
3. Correct runtime address calculations with PIE and ASLR.
4. Policy-map population and syscall-site matching.
5. Violation behavior and syscall-side-effect analysis.
6. Process lifecycle and fork behavior.
7. CFI metadata generation and caller validation.
8. Regression tests across compiler optimization levels.

## Project Status

> [!IMPORTANT]
> **Current Source Snapshot: 4.5.0-research**
>
> The root Makefile identifies the project as `4.5.0-research`. This is a research snapshot, not evidence that every feature previously associated with v4.5.0 is implemented.
>
> | Component | Status |
> |---|---|
> | LLVM syscall-site identification | Implemented prototype |
> | `.llvm.syscall.bounds` generation | Implemented |
> | ELF policy inspector | Implemented |
> | eBPF fentry inspection | Implemented prototype |
> | Runtime ELF and map setup | Partial |
> | Compiler-to-loader metadata integration | Requires correction |
> | Runtime signature verification | Not implemented in current loader |
> | Compiler-generated CFI section | Not serialized |
> | Fork inheritance | Not implemented in current BPF source |
> | End-to-end enforcement validation | Incomplete |

### Historical Feature Development

Earlier documentation described several additional capabilities. They should be treated as historical development claims or proposed work until their implementation and tests are restored and verified.

These include:

- Ed25519 signing and signature verification.
- Linux Kernel Keyring and TPM-backed trust.
- Key revocation and certificate-revocation-list management.
- `.sentinel_cfi` and `.sentinel_imports` serialization.
- Five fexit hooks and fork tracepoint tracking.
- Shadow-stack CFI.
- Per-thread syscall policies.
- System-wide fallback enforcement.
- Runtime policy learning.
- Cgroup-scoped enforcement.
- JSON and syslog audit output.
- Runtime `dlopen()` policy updates.
- Terminal dashboard and unified CLI.
- Systemd installation and man pages.

The current root tree contains neither the advertised signing utility nor the TUI, unified `scc` CLI, man-page directory or systemd unit. These are not presented as current deliverables.

## Benchmark Results & Evaluation

Sentinel-CC contains two distinct types of evaluation material: compilation/metadata measurements and previously documented runtime measurements.

They should not be combined into one general performance claim.

### Experiment 1: Compilation and Metadata Scaling

The repository includes `eval/exp4_scale_rigorous.py`, which performs five build runs for each configured application using the Sentinel LLVM pass.

The checked-in `eval/scale_results.json` records:

| Application | Pass-enabled build time | Standard deviation | Metadata size | Recorded sites |
|---|---:|---:|---:|---:|
| BusyBox | 29.32 s | 0.04 s | 69,036 bytes | 2,665 |
| curl | 11.97 s | 0.04 s | 8,952 bytes | 319 |
| Redis | 44.00 s | 11.63 s | 19,287 bytes | 732 |

These measurements describe pass-enabled compilation runs and the resulting metadata. They do not, by themselves, quantify the additional compilation overhead against an equivalent vanilla-Clang baseline.

The Redis result also has substantial run-to-run variation.

### Experiment 2: Historical Runtime Microbenchmarks

`docs/EXPERIMENT_RESULTS.md` contains previously recorded runtime measurements on CloudLab, with Ubuntu 22.04 LTS and kernel 6.5.0.

The document reports the following values:

| Operation | Native (ops/sec) | Sentinel (ops/sec) | Reported overhead |
|---|---:|---:|---:|
| `getpid` | 2,544,839 ± 16,386 | 2,559,465 ± 11,819 | -0.57% |
| `write` | 2,257,370 ± 6,984 | 1,770,564 ± 4,944 | 21.57% |
| `read` | 2,262,415 ± 9,220 | 1,785,194 ± 12,765 | 21.09% |
| `openat+close` | 520,946 ± 1,467 | 462,549 ± 627 | 11.21% |
| `mmap+mprotect` | 525,156 ± 1,640 | 468,314 ± 2,276 | 10.82% |

The same historical document reports a SQLite macrobenchmark with 24.19% overhead.

> [!WARNING]
> These values are retained as historical repository results, not as validated performance claims for the current source snapshot. The documented benchmark configuration and enforcement description need to be reconciled with the current loader, which still uses ptrace during initial synchronization. Reproduce the full experiments before using these figures in a publication or performance comparison.

### Evaluation Methodology

The intended evaluation methodology is documented in `docs/BENCHMARK_METHODOLOGY.md`.

It calls for:

- Repeated benchmark execution.
- Mean and standard-deviation reporting.
- Hardware and kernel-version recording.
- LLVM and compiler-flag recording.
- Raw measurement retention.

The current research direction should additionally include confidence intervals, comparable native baselines and explicit confirmation that the intended enforcement path was active during each measurement.

## Comparative Analysis

Sentinel-CC investigates a different policy-generation approach from conventional Linux security mechanisms.

| Mechanism | Policy source | Primary enforcement model |
|---|---|---|
| Sentinel-CC | Experimental compiler-generated metadata | eBPF syscall-site inspection |
| Seccomp-BPF | Developer/admin-defined syscall rules | Syscall-number and argument filtering |
| AppArmor | Administrator-defined profiles | Path and resource access control |
| SELinux | Administrator-defined security policy | Mandatory access control |
| Landlock | Application-defined restrictions | Filesystem and supported resource access control |

The intended research distinction is compiler-assisted policy construction.

Rather than only describing which syscall numbers an application may use, Sentinel-CC investigates whether syscall execution locations can also be represented in metadata and inspected at runtime.

This is a research hypothesis, not a demonstrated security advantage over the mechanisms listed above.

### What Sentinel-CC Investigates

1. **Compiler-Assisted Policy Generation:** Extracting syscall-related information from LLVM IR.
2. **Execution-Site Metadata:** Representing selected execution locations in an ELF section.
3. **Runtime Address Resolution:** Mapping executable locations to module-relative addresses.
4. **Kernel-Side Policy Inspection:** Performing selected instruction-pointer and syscall-number checks using eBPF.
5. **Compiler-Kernel Co-Design:** Studying how compile-time information can complement existing syscall and LSM-based controls.

## Limitations & Known Constraints

### 1. Compiler and Loader Metadata Mismatch

The compiler writes `.llvm.syscall.bounds`. The loader looks for `.sentinel` and expects a different layout.

This is the most important integration issue in the current source snapshot. It must be corrected before the generated policy can reliably flow from the LLVM pass into runtime enforcement.

### 2. Cryptographic Trust

Earlier documentation described Ed25519 signatures, key revocation, Linux Kernel Keyring integration and TPM-backed trust.

The current loader source explicitly proceeds without signature verification. The current Makefile also builds without a signing utility or cryptographic verification stage.

Therefore, binary integrity verification and a cryptographic root of trust are not current capabilities.

### 3. CFI Metadata

The LLVM pass collects CFI-related information internally, but does not serialize the advertised `.sentinel_cfi` section.

The loader contains a CFI parsing path and a fallback implementation that uses specific test symbols, `do_write` and `safe_caller`.

This is not a generalized compiler-generated CFI pipeline.

### 4. Shared Libraries and Dynamic Loading

The loader contains ELF symbol-resolution, executable mapping and syscall-site scanning code.

However:

- The compiler does not currently emit the external-import metadata required by the advertised per-application call-graph pipeline.
- The multi-library path falls back to scanning executable sections for syscall instruction bytes.
- Runtime library discovery and policy updates should not be treated as fully validated.

### 5. JIT and Dynamic Code Generation

Code produced dynamically at runtime is not necessarily represented in compile-time metadata.

JIT engines, dynamically generated executable pages and self-modifying code require additional support before their syscall execution sites can be incorporated into a reliable policy.

### 6. Process Lifecycle

The current runtime records the launched process in `target_pid_map`. The BPF source does not contain the previously advertised fork tracepoint for automatic child-process policy inheritance.

Forked child processes therefore require additional lifecycle and policy-tracking work.

### 7. Enforcement Semantics

The current BPF implementation signals a process after detecting a policy violation. It does not directly override the syscall return value.

This distinction matters when evaluating whether a potentially dangerous operation is prevented before kernel-side effects occur.

### 8. Architecture Coupling

The current implementation uses x86-64 syscall entry functions such as `__x64_sys_write` and extracts syscall instruction locations using the x86-64 two-byte `syscall` instruction convention.

The LLVM pass recognizes some non-x86 assembly strings, but this does not constitute a complete ARM64 enforcement implementation.

### 9. Kernel Requirements

The implementation depends on compatible kernel support for:

- BTF.
- eBPF and BPF syscall access.
- fentry/trampoline program attachment.
- Required BPF maps, including map-of-maps and LPM trie.
- BPF ring buffers.
- The helpers used by the current enforcer.

A specific distribution or kernel version should be considered supported only after a successful build, load and functional test on that environment.

## Future Work

### Near-Term: Pipeline Correctness

- Align compiler metadata generation and loader parsing.
- Validate metadata headers, versions and entry counts.
- Correct PIE and ASLR address calculations.
- Establish a reliable process and module-policy lifecycle.
- Build end-to-end regression tests for the complete metadata path.

### Medium-Term: Enforcement Semantics

- Investigate a mechanism for rejecting operations before their side effects.
- Strengthen syscall-site identity and caller validation.
- Implement compiler-generated CFI metadata.
- Improve process and fork inheritance tracking.
- Reconcile shared-library metadata and runtime-loaded code.

### Long-Term: Research Evaluation

- Reproducible performance comparisons against native Linux.
- Comparisons against conventional Seccomp-BPF policies.
- Compiler-optimization stability evaluation.
- Precision and recall evaluation of syscall-site identification.
- Adversarial validation of policy completeness.
- Formal modeling of the relationship between compiler metadata and runtime execution.

### Broader Research Direction

The longer-term objective is to investigate compiler-assisted kernel security mechanisms that combine program-level information with runtime enforcement.

Potential extensions include:

- Integration with Linux Security Modules.
- More precise runtime memory and execution policies.
- Support for additional compiler toolchains and architectures.
- Research into combining syscall-site policies with conventional Seccomp and LSM controls.

## Citation

```bibtex
@software{sentinelcc2026,
  author      = {Nevin Shine},
  title       = {Sentinel-CC: Compiler-Assisted Linux Syscall Policy Research},
  year        = {2026},
  version     = {4.5.0-research},
  url         = {https://github.com/nevinshine/sentinel-cc}
}
```

---

**Nevin Shine**  
Linux Kernel & Operating System Security Research

[GitHub Repository](https://github.com/nevinshine/sentinel-cc)
