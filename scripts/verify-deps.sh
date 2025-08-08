#!/bin/bash

# Dependency verification script for eBPF Hello World (CentOS 8)
# This script checks if all required tools and dependencies are available

set -e

echo "Verifying eBPF Hello World dependencies on CentOS 8..."
echo

# Function to check if a command exists
check_command() {
    local cmd=$1
    local description=$2
    
    if command -v "$cmd" &> /dev/null; then
        echo "OK $cmd - $description"
        if [[ "$cmd" == "go" ]]; then
            echo "   Version: $(go version)"
        elif [[ "$cmd" == "clang" ]]; then
            echo "   Version: $(clang --version | head -n1)"
        fi
    else
        echo "MISSING $cmd - $description (NOT FOUND)"
        return 1
    fi
}

# Track if any dependencies are missing
missing_deps=0

# Check essential tools
echo "Essential build tools:"
check_command "make" "Build system" || missing_deps=$((missing_deps + 1))
check_command "clang" "C compiler for eBPF" || missing_deps=$((missing_deps + 1))
check_command "llvm-strip" "LLVM strip utility" || missing_deps=$((missing_deps + 1))
check_command "go" "Go compiler (1.19+ required)" || missing_deps=$((missing_deps + 1))
echo

# Check eBPF-specific tools
echo "eBPF-specific tools:"
check_command "bpftool" "eBPF debugging tool" || missing_deps=$((missing_deps + 1))
echo

# Check kernel headers
echo "Kernel headers:"
kernel_version=$(uname -r)
header_paths=(
    "/usr/src/linux-headers-$kernel_version"
    "/usr/src/kernels/$kernel_version"
    "/lib/modules/$kernel_version/build"
)

header_found=false
for path in "${header_paths[@]}"; do
    if [[ -d "$path" ]]; then
        echo "OK Kernel headers found at: $path"
        header_found=true
        break
    fi
done

if [[ "$header_found" == false ]]; then
    echo "MISSING Kernel headers not found for kernel $kernel_version"
    echo "   Looked in: ${header_paths[*]}"
    missing_deps=$((missing_deps + 1))
fi
echo

# Check Go version
echo "Go version check:"
if command -v go &> /dev/null; then
    go_version=$(go version | grep -oE 'go[0-9]+\.[0-9]+' | sed 's/go//')
    major=$(echo "$go_version" | cut -d. -f1)
    minor=$(echo "$go_version" | cut -d. -f2)
    
    if [[ $major -gt 1 ]] || [[ $major -eq 1 && $minor -ge 19 ]]; then
        echo "OK Go version $go_version meets requirement (1.19+)"
    else
        echo "MISSING Go version $go_version is too old (need 1.19+)"
        missing_deps=$((missing_deps + 1))
    fi
else
    echo "MISSING Go not found"
    missing_deps=$((missing_deps + 1))
fi
echo

# Check git submodules
echo "Git submodules:"
if [[ -d "libbpf/.git" ]]; then
    echo "OK libbpf submodule initialized"
else
    echo "WARNING libbpf submodule not initialized (run 'git submodule update --init')"
fi
echo

# Final result
echo "=================================="
if [[ $missing_deps -eq 0 ]]; then
    echo "OK All dependencies are available!"
    echo "You can now run 'make' to build the project."
else
    echo "MISSING $missing_deps dependencies are missing."
    echo "Please run './setup.sh' to install missing dependencies."
    exit 1
fi 