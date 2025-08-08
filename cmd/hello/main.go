package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:embed hello.bpf.o
var bpfProgram []byte

// Event structure matching the eBPF program
type Event struct {
	PID       uint32
	Timestamp uint64
	Comm      [16]byte
}

func main() {
	// Remove memory limit for eBPF
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Failed to remove memory limit: %v", err)
	}

	// Load the eBPF program from embedded bytecode
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfProgram))
	if err != nil {
		log.Fatalf("Failed to load eBPF program spec: %v", err)
	}

	// Load the eBPF program into the kernel
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("Failed to create eBPF collection: %v", err)
	}
	defer coll.Close()

	// Get the program from the collection
	prog := coll.Programs["hello_world"]
	if prog == nil {
		log.Fatalf("Program 'hello_world' not found in collection")
	}

	// Attach the program to the tracepoint
	l, err := link.Tracepoint("syscalls", "sys_enter_write", prog, nil)
	if err != nil {
		log.Fatalf("Failed to attach to tracepoint: %v", err)
	}
	defer l.Close()

	// Get the ring buffer map
	eventsMap := coll.Maps["events"]
	if eventsMap == nil {
		log.Fatalf("Map 'events' not found in collection")
	}

	// Create ring buffer reader
	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		log.Fatalf("Failed to create ring buffer reader: %v", err)
	}
	defer rd.Close()

	// Create or open log file
	logFile, err := os.OpenFile("ebpf_events.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		log.Fatalf("Failed to open log file: %v", err)
	}
	defer logFile.Close()

	// Create a logger for the file
	fileLogger := log.New(logFile, "", log.LstdFlags)

	fmt.Println("eBPF Hello World program loaded and attached!")
	fmt.Println("Events are being logged to: ebpf_events.log")
	fmt.Println("Run the following command in another terminal to see kernel trace output:")
	fmt.Println("   sudo cat /sys/kernel/debug/tracing/trace_pipe")
	fmt.Println()
	fmt.Println("Or run the Python demo script:")
	fmt.Println("   python3 demo.py")
	fmt.Println()
	fmt.Println("Program is running... Press Ctrl+C to stop")

	// Set up signal handling for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Start reading events in a goroutine
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				record, err := rd.Read()
				if err != nil {
					if ctx.Err() == nil {
						log.Printf("Error reading from ring buffer: %v", err)
					}
					continue
				}

				// Parse the event
				if len(record.RawSample) < int(unsafe.Sizeof(Event{})) {
					log.Printf("Invalid event size: %d", len(record.RawSample))
					continue
				}

				var event Event
				err = binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event)
				if err != nil {
					log.Printf("Failed to parse event: %v", err)
					continue
				}

				// Convert timestamp to human readable time
				timestamp := time.Unix(0, int64(event.Timestamp))

				// Extract process name (null-terminated string)
				comm := string(bytes.TrimRight(event.Comm[:], "\x00"))

				// Log to file
				logMessage := fmt.Sprintf("Hello World from eBPF! PID: %d, COMM: %s, TIME: %s",
					event.PID, comm, timestamp.Format("2006-01-02 15:04:05.000"))
				fileLogger.Println(logMessage)

				// Also print to console
				fmt.Printf("Logged: PID=%d COMM=%s TIME=%s\n",
					event.PID, comm, timestamp.Format("15:04:05.000"))
			}
		}
	}()

	// Keep the program running and show periodic status
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			fmt.Println("\nReceived shutdown signal, cleaning up...")
			cancel()
			time.Sleep(100 * time.Millisecond) // Give goroutine time to finish
			return
		case <-ticker.C:
			fmt.Printf("eBPF program still running... (%s)\n", time.Now().Format("15:04:05"))
		case <-ctx.Done():
			return
		}
	}
}
