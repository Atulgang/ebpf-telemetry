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

//go:embed iptables_monitor.bpf.o
var bpfProgram []byte

const (
	OperationAdd     = 0
	OperationDelete  = 1
	OperationReplace = 2
)

// IptablesEvent structure matching the eBPF program
type IptablesEvent struct {
	PID        uint32
	Timestamp  uint64
	Comm       [16]byte
	TableName  [32]byte
	ChainName  [32]byte
	TargetName [32]byte
	Operation  uint32
	Hook       uint32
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

	// Attach multiple programs
	links := make([]link.Link, 0)

	// Attach execve tracepoint
	if prog := coll.Programs["monitor_iptables_execve"]; prog != nil {
		l, err := link.Tracepoint("syscalls", "sys_enter_execve", prog, nil)
		if err != nil {
			log.Printf("Warning: Failed to attach execve tracepoint: %v", err)
		} else {
			links = append(links, l)
		}
	}

	// Attach kprobes (may fail if symbols don't exist)
	if prog := coll.Programs["monitor_nf_newrule"]; prog != nil {
		l, err := link.Kprobe("nf_tables_newrule", prog, nil)
		if err != nil {
			log.Printf("Warning: Failed to attach nf_tables_newrule kprobe: %v", err)
		} else {
			links = append(links, l)
		}
	}

	if prog := coll.Programs["monitor_nf_delrule"]; prog != nil {
		l, err := link.Kprobe("nf_tables_delrule", prog, nil)
		if err != nil {
			log.Printf("Warning: Failed to attach nf_tables_delrule kprobe: %v", err)
		} else {
			links = append(links, l)
		}
	}

	// Clean up links on exit
	defer func() {
		for _, l := range links {
			l.Close()
		}
	}()

	// Get the ring buffer map
	eventsMap := coll.Maps["iptables_events"]
	if eventsMap == nil {
		log.Fatalf("Map 'iptables_events' not found in collection")
	}

	// Create ring buffer reader
	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		log.Fatalf("Failed to create ring buffer reader: %v", err)
	}
	defer rd.Close()

	// Create or open log file
	logFile, err := os.OpenFile("iptables_events.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		log.Fatalf("Failed to open log file: %v", err)
	}
	defer logFile.Close()

	// Create a logger for the file
	fileLogger := log.New(logFile, "", log.LstdFlags)

	fmt.Println("eBPF Iptables Monitor loaded and attached!")
	fmt.Println("Events are being logged to: iptables_events.log")
	fmt.Printf("Attached %d probes successfully\n", len(links))
	fmt.Println("Run the following command to see kernel trace output:")
	fmt.Println("   sudo cat /sys/kernel/debug/tracing/trace_pipe")
	fmt.Println()
	fmt.Println("Test by running safe iptables commands like:")
	fmt.Println("   sudo iptables -A INPUT -p tcp --dport 9999 -j DROP")
	fmt.Println("   sudo iptables -D INPUT -p tcp --dport 9999 -j DROP")
	fmt.Println("   sudo iptables -A INPUT -s 192.0.2.1 -j DROP  # RFC5737 test IP")
	fmt.Println("   sudo iptables -D INPUT -s 192.0.2.1 -j DROP")
	fmt.Println("   sudo iptables -I INPUT 1 -p icmp --icmp-type 8 -j ACCEPT")
	fmt.Println("   sudo iptables -D INPUT -p icmp --icmp-type 8 -j ACCEPT")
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
				if len(record.RawSample) < int(unsafe.Sizeof(IptablesEvent{})) {
					log.Printf("Invalid event size: %d", len(record.RawSample))
					continue
				}

				var event IptablesEvent
				err = binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event)
				if err != nil {
					log.Printf("Failed to parse event: %v", err)
					continue
				}

				// Convert timestamp to human readable time
				timestamp := time.Unix(0, int64(event.Timestamp))

				// Extract null-terminated strings
				comm := string(bytes.TrimRight(event.Comm[:], "\x00"))
				tableName := string(bytes.TrimRight(event.TableName[:], "\x00"))
				chainName := string(bytes.TrimRight(event.ChainName[:], "\x00"))
				targetName := string(bytes.TrimRight(event.TargetName[:], "\x00"))

				// Determine operation type
				var opStr string
				switch event.Operation {
				case OperationAdd:
					opStr = "ADD"
				case OperationDelete:
					opStr = "DELETE"
				case OperationReplace:
					opStr = "REPLACE"
				default:
					opStr = "UNKNOWN"
				}

				// Log to file
				logMessage := fmt.Sprintf("IPTABLES %s: PID=%d, COMM=%s, TABLE=%s, CHAIN=%s, TARGET=%s, TIME=%s",
					opStr, event.PID, comm, tableName, chainName, targetName, timestamp.Format("2006-01-02 15:04:05.000"))
				fileLogger.Println(logMessage)

				// Also print to console
				fmt.Printf("IPTABLES %s: PID=%d COMM=%s TABLE=%s CHAIN=%s TIME=%s\n",
					opStr, event.PID, comm, tableName, chainName, timestamp.Format("15:04:05.000"))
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
			fmt.Printf("Iptables monitor still running... (%s)\n", time.Now().Format("15:04:05"))
		case <-ctx.Done():
			return
		}
	}
}
