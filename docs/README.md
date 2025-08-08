# eBPF Telemetry

A modular eBPF telemetry collection framework with multiple monitoring programs.

## Project Structure

```
ebpf_telemetry/
├── cmd/                          # Command-line applications
│   ├── hello/                   # Hello World eBPF program
│   └── iptables-monitor/        # Iptables monitoring program
├── pkg/                         # Shared Go packages
│   ├── events/                  # Event types and interfaces
│   └── common/                  # Common utilities (logging, etc.)
├── configs/                     # Configuration files
│   ├── hello.yaml              # Hello World config
│   └── iptables.yaml           # Iptables monitor config
├── scripts/                     # Setup and utility scripts
│   ├── setup.sh                # Dependency installation
│   └── verify-deps.sh          # Dependency verification
├── examples/                    # Example usage and demo scripts
│   └── demo.py                 # Python demo script
├── docs/                        # Documentation
│   └── README.md               # This file
├── include/                     # Auto-generated BPF headers
├── .output/                     # Build artifacts
└── libbpf/                     # Git submodule for BPF headers
```

## Programs

### Hello World (`cmd/hello/`)
- **Purpose**: Simple eBPF program demonstrating basic concepts
- **Monitors**: Python process write syscalls
- **Output**: `hello_events.log`

### Iptables Monitor (`cmd/iptables-monitor/`)
- **Purpose**: Track iptables rule additions and deletions
- **Monitors**: iptables commands and netfilter operations
- **Output**: `iptables_events.log`

## Building

```bash
# Install dependencies
./scripts/setup.sh

# Verify dependencies
./scripts/verify-deps.sh

# Build all programs
make

# Build individual programs
make hello
make iptables-monitor

# Clean build
make clean
```

## Usage

```bash
# Run hello world monitor
sudo ./cmd/hello/hello

# Run iptables monitor
sudo ./cmd/iptables-monitor/iptables-monitor

# Test with demo script
python3 examples/demo.py
```

## Configuration

Programs can be configured via YAML files in `configs/`:
- `hello.yaml` - Hello World program settings
- `iptables.yaml` - Iptables monitor settings

## Development

### Adding New Programs

1. Create directory in `cmd/new-program/`
2. Add eBPF program: `new-program.bpf.c`
3. Add Go userspace: `main.go`
4. Update `Makefile` with build rules
5. Add configuration in `configs/`

### Shared Code

- `pkg/events/` - Common event types and interfaces
- `pkg/common/` - Shared utilities (logging, configuration)

## Architecture

- **eBPF Programs**: Kernel-space monitoring (`.bpf.c` files)
- **Go Userspace**: Event processing and logging (`main.go` files)
- **Ring Buffers**: Efficient kernel-to-userspace communication
- **Modular Design**: Shared packages for common functionality

## Requirements

- CentOS 8
- Go 1.19+
- Kernel 4.18+ (eBPF support)
- Root privileges (for loading eBPF programs)

See `scripts/setup.sh` for detailed dependency installation. 