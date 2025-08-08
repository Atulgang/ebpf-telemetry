#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

// Structure to hold event data
struct event {
    __u32 pid;
    __u64 timestamp;
    char comm[16];  // Process name
};

// Ring buffer map to send events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tp/syscalls/sys_enter_write")
int hello_world(void *ctx)
{
    struct event *e;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    char comm[16];
    
    // Get process name
    bpf_get_current_comm(&comm, sizeof(comm));
    
    // Only log Python processes (for demo.py)
    if (!(comm[0] == 'p' && comm[1] == 'y' && comm[2] == 't' && comm[3] == 'h' && comm[4] == 'o' && comm[5] == 'n')) {
        return 0;
    }
    
    // Reserve space in the ring buffer
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    // Fill the event data
    e->pid = pid;
    e->timestamp = bpf_ktime_get_ns();
    __builtin_memcpy(&e->comm, &comm, sizeof(e->comm));
    
    // Submit the event to userspace
    bpf_ringbuf_submit(e, 0);
    
    // Also keep the kernel trace for debugging
    bpf_printk("Hello World from eBPF! PID: %d, COMM: %s\n", pid, comm);
    
    return 0;
} 