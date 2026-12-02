# qbstrace - A quick, BPF-based syscall tracer

An experimental Linux syscall tracer built with **eBPF** and **libbpf (CO-RE)**, designed for low-overhead kernel-to-user-space event streaming across multiple architectures and kernel versions.

## Key Features
* **Low-Overhead Tracing:** Attaches directly to `raw_tracepoint/sys_enter` and `raw_tracepoint/sys_exit` to capture PIDs, TIDs, syscall IDs, timestamps, and return values without kernel-side formatting overhead.
* **Dynamic Kernel Feature Detection:** Probes BTF (`bpf_core_enum_value_exists`) at load time to detect `BPF_MAP_TYPE_RINGBUF` support (Linux 5.8+) and transparently falls back to `BPF_MAP_TYPE_PERF_EVENT_ARRAY` + per-CPU storage on older kernels.
* **Multi-Architecture CO-RE:** Uses `BPF_CORE_READ` and bundled `vmlinux.h` headers for `x86`, `arm64`, `arm`, `riscv`, `powerpc`, `s390`, `mips`, `sparc`, and `arc`.
* **Race-Free Process Spawning:** Synchronizes child process startup via `fork()` + `ptrace` (`PTRACE_TRACEME` / `PTRACE_O_TRACEEXEC`) to configure `.rodata` PID filters before detaching and letting the target execute.

## Status
The core eBPF kernel probes, CO-RE feature detection, and user-space event loop are complete and functional. Full `strace`-style syscall argument decoding and pretty-printing remain unimplemented.

## License
Licensed under the [BSD Zero Clause License](LICENSE) (`0BSD`).
