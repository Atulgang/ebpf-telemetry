#!/bin/bash

# eBPF Hello World Setup Script for CentOS 8
# This script installs the necessary dependencies for building and running eBPF programs

set -e

echo "Setting up eBPF development environment for CentOS 8..."

# Install dependencies using yum
echo "Installing dependencies..."
sudo yum install -y \
    gcc \
    clang \
    llvm \
    kernel-headers \
    kernel-devel \
    make

# Check if bpftool is available
if ! command -v bpftool &> /dev/null; then
    echo "bpftool not found. Installing it..."
    sudo yum install -y bpftool
fi

# Initialize and update git submodules
echo "Initializing git submodules..."
git submodule update --init --recursive

echo "Setup complete!"
echo ""
echo "To build the project, run: make"
echo "To run the program, run: sudo ./hello"
echo "To see the eBPF output, run in another terminal: sudo cat /sys/kernel/debug/tracing/trace_pipe" 