#!/usr/bin/env python3
"""
eBPF Hello World Demo Script

This script demonstrates the eBPF hello world program by performing various
file operations that trigger the sys_enter_write tracepoint.

Usage:
    python3 demo.py [--interval SECONDS] [--count NUM]

Make sure to run the eBPF program first:
    sudo ./hello

Then check the log file to see captured events:
    cat ebpf_events.log

Finally, run this demo script to see the eBPF program in action.
"""

import os
import sys
import time
import argparse
import tempfile
import random
from pathlib import Path

class EBPFDemo:
    def __init__(self, interval=1.0, count=10):
        self.interval = interval
        self.count = count
        self.demo_dir = Path("/tmp/ebpf_demo")
        self.demo_files = []
        
    def setup(self):
        """Create demo directory and files"""
        print(f"Setting up demo environment in {self.demo_dir}")
        self.demo_dir.mkdir(exist_ok=True)
        
        # Create some demo files
        demo_content = [
            "Hello from eBPF demo file 1!",
            "This is demo file 2 for eBPF tracing.",
            "Demo file 3 - eBPF is awesome!",
            "File 4: Kernel tracing with eBPF",
            "Last demo file - file 5"
        ]
        
        for i, content in enumerate(demo_content, 1):
            file_path = self.demo_dir / f"demo_file_{i}.txt"
            file_path.write_text(content)
            self.demo_files.append(file_path)
        
        print(f"Created {len(self.demo_files)} demo files")
    
    def cleanup(self):
        """Clean up demo files"""
        print("Cleaning up demo files...")
        for file_path in self.demo_files:
            try:
                file_path.unlink()
            except FileNotFoundError:
                pass
        
        try:
            self.demo_dir.rmdir()
        except OSError:
            pass
        
        print("Cleanup complete")
    
    def demo_file_operations(self):
        """Perform various file operations to trigger eBPF program"""
        operations = [
            self.read_file_operation,
            self.write_file_operation,
            self.stat_file_operation,
            self.list_directory_operation,
            self.create_temp_file_operation
        ]
        
        print(f"Starting eBPF demo - performing {self.count} operations")
        print(f"Interval between operations: {self.interval} seconds")
        print("Watch the trace output to see eBPF messages!")
        print("-" * 50)
        
        for i in range(self.count):
            # Choose a random operation
            operation = random.choice(operations)
            
            try:
                print(f"Operation {i+1}/{self.count}: ", end="", flush=True)
                operation()
                time.sleep(self.interval)
            except KeyboardInterrupt:
                print("\nDemo interrupted by user")
                break
            except Exception as e:
                print(f"Error in operation: {e}")
                time.sleep(self.interval)
        
        print("-" * 50)
        print("Demo completed!")
    
    def read_file_operation(self):
        """Read from a random demo file"""
        file_path = random.choice(self.demo_files)
        print(f"Reading {file_path.name}", end="")
        
        with open(file_path, 'r') as f:
            content = f.read()
        
        print(f" ({len(content)} bytes)")
    
    def write_file_operation(self):
        """Write to a new file"""
        timestamp = int(time.time() * 1000)
        file_path = self.demo_dir / f"write_test_{timestamp}.txt"
        content = f"Written at {time.ctime()} - PID {os.getpid()}"
        
        print(f"Writing to {file_path.name}", end="")
        
        with open(file_path, 'w') as f:
            f.write(content)
        
        # Clean up immediately
        file_path.unlink()
        print(f" ({len(content)} bytes)")
    
    def stat_file_operation(self):
        """Get file statistics"""
        file_path = random.choice(self.demo_files)
        print(f"Stat-ing {file_path.name}", end="")
        
        stat_info = file_path.stat()
        print(f" (size: {stat_info.st_size} bytes)")
    
    def list_directory_operation(self):
        """List directory contents"""
        directories = ["/tmp", "/etc", "/usr/bin"]
        dir_path = random.choice(directories)
        
        print(f"Listing {dir_path}", end="")
        
        try:
            entries = list(Path(dir_path).iterdir())[:5]  # Limit to first 5 entries
            print(f" ({len(entries)} entries shown)")
        except PermissionError:
            print(" (permission denied)")
        except Exception as e:
            print(f" (error: {e})")
    
    def create_temp_file_operation(self):
        """Create and delete a temporary file"""
        print("Creating temp file", end="")
        
        with tempfile.NamedTemporaryFile(mode='w', delete=True, prefix='ebpf_demo_') as tmp:
            tmp.write(f"Temporary file created at {time.ctime()}")
            tmp.flush()
            print(f" ({tmp.name})")

def main():
    parser = argparse.ArgumentParser(
        description="Demo script for eBPF Hello World program",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    python3 demo.py                    # Run with default settings
    python3 demo.py --count 20         # Perform 20 operations
    python3 demo.py --interval 0.5     # 0.5 second interval
    python3 demo.py --count 5 --interval 2  # 5 operations, 2 second interval

Make sure to:
1. Start the eBPF program: sudo ./hello
2. Watch trace output: sudo cat /sys/kernel/debug/tracing/trace_pipe
3. Run this demo script to generate activity
        """
    )
    
    parser.add_argument(
        '--interval', '-i',
        type=float,
        default=1.0,
        help='Interval between operations in seconds (default: 1.0)'
    )
    
    parser.add_argument(
        '--count', '-c',
        type=int,
        default=10,
        help='Number of operations to perform (default: 10)'
    )
    
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Reduce output verbosity'
    )
    
    args = parser.parse_args()
    
    if not args.quiet:
        print("eBPF Hello World Demo Script")
        print("=" * 40)
        print(f"Process ID: {os.getpid()}")
        print(f"Operations: {args.count}")
        print(f"Interval: {args.interval}s")
        print()
        print("This script will perform file operations that trigger")
        print("   the eBPF program attached to sys_enter_write tracepoint.")
        print()
        print("Make sure you have:")
        print("   1. Built the project: make")
        print("   2. Started eBPF program: sudo ./hello")
        print("   3. Check log file: cat ebpf_events.log")
        print("   4. (Optional) Watch kernel trace: sudo cat /sys/kernel/debug/tracing/trace_pipe")
        print()
        input("Press Enter to start the demo...")
        print()
    
    demo = EBPFDemo(interval=args.interval, count=args.count)
    
    try:
        demo.setup()
        demo.demo_file_operations()
    except KeyboardInterrupt:
        print("\nDemo interrupted")
    finally:
        demo.cleanup()

if __name__ == "__main__":
    main() 