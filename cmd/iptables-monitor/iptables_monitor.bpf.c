#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_TABLE_NAME 32
#define MAX_CHAIN_NAME 32
#define MAX_TARGET_NAME 32

// Event structure for iptables operations
struct iptables_event {
    __u32 pid;
    __u64 timestamp;
    char comm[16];
    char table_name[MAX_TABLE_NAME];
    char chain_name[MAX_CHAIN_NAME];
    char target_name[MAX_TARGET_NAME];
    __u32 operation; // 0=add, 1=delete, 2=replace
    __u32 hook;      // netfilter hook number
};

// Ring buffer map to send events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} iptables_events SEC(".maps");

// Hook into iptables command execution via execve
SEC("tp/syscalls/sys_enter_execve")
int monitor_iptables_execve(void *ctx)
{
    struct iptables_event *e;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    char comm[16];
    
    // Get process name
    bpf_get_current_comm(&comm, sizeof(comm));
    
    // Only monitor iptables and iptables-related commands
    if (!(comm[0] == 'i' && comm[1] == 'p' && comm[2] == 't' && comm[3] == 'a' && comm[4] == 'b' && comm[5] == 'l' && comm[6] == 'e' && comm[7] == 's')) {
        return 0;
    }
    
    // Reserve space in the ring buffer
    e = bpf_ringbuf_reserve(&iptables_events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    // Fill the event data
    e->pid = pid;
    e->timestamp = bpf_ktime_get_ns();
    __builtin_memcpy(&e->comm, &comm, sizeof(e->comm));
    
    // Initialize with default values (will be parsed from args in userspace)
    __builtin_memset(e->table_name, 0, sizeof(e->table_name));
    __builtin_memset(e->chain_name, 0, sizeof(e->chain_name));
    __builtin_memset(e->target_name, 0, sizeof(e->target_name));
    e->operation = 0; // Default to add
    e->hook = 0;
    
    // Submit the event to userspace
    bpf_ringbuf_submit(e, 0);
    
    // Also log to kernel trace for debugging
    bpf_printk("iptables command detected: PID=%d, COMM=%s\n", pid, comm);
    
    return 0;
}

// Monitor netfilter table operations (kernel-level)
SEC("kprobe/nf_tables_newrule")
int monitor_nf_newrule(struct pt_regs *ctx)
{
    struct iptables_event *e;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    
    // Reserve space in the ring buffer
    e = bpf_ringbuf_reserve(&iptables_events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    // Fill the event data
    e->pid = pid;
    e->timestamp = bpf_ktime_get_ns();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    // Mark as rule addition
    e->operation = 0; // ADD
    __builtin_memcpy(e->table_name, "filter", 7); // Default table
    __builtin_memcpy(e->chain_name, "unknown", 8);
    __builtin_memset(e->target_name, 0, sizeof(e->target_name));
    e->hook = 0;
    
    // Submit the event to userspace
    bpf_ringbuf_submit(e, 0);
    
    bpf_printk("netfilter rule added: PID=%d\n", pid);
    
    return 0;
}

// Monitor netfilter table operations (kernel-level)
SEC("kprobe/nf_tables_delrule")
int monitor_nf_delrule(struct pt_regs *ctx)
{
    struct iptables_event *e;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    
    // Reserve space in the ring buffer
    e = bpf_ringbuf_reserve(&iptables_events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    
    // Fill the event data
    e->pid = pid;
    e->timestamp = bpf_ktime_get_ns();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    
    // Mark as rule deletion
    e->operation = 1; // DELETE
    __builtin_memcpy(e->table_name, "filter", 7); // Default table
    __builtin_memcpy(e->chain_name, "unknown", 8);
    __builtin_memset(e->target_name, 0, sizeof(e->target_name));
    e->hook = 0;
    
    // Submit the event to userspace
    bpf_ringbuf_submit(e, 0);
    
    bpf_printk("netfilter rule deleted: PID=%d\n", pid);
    
    return 0;
} 