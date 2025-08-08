# SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
OUTPUT := .output
CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool
GO ?= go
LIBBPF_SRC := $(abspath ./libbpf/src)
INCLUDES := -I$(OUTPUT) -I./include -I$(LIBBPF_SRC) -I$(LIBBPF_SRC)/build/usr/include
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/' | sed 's/ppc64le/powerpc/' | sed 's/mips.*/mips/')

# Applications
HELLO_APP = cmd/hello/hello
IPTABLES_APP = cmd/iptables-monitor/iptables-monitor

# Get Clang's default includes on this system
CLANG_BPF_SYS_INCLUDES = $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-I\1|p }')

ifeq ($(V),1)
	Q =
	msg =
else
	Q = @
	msg = @printf '  %-8s %s%s\n'					\
		      "$(1)"						\
		      "$(patsubst $(abspath $(OUTPUT))/%,%,$(2))"	\
		      "$(if $(3), $(3))";
	MAKEFLAGS += --no-print-directory
endif

.PHONY: all clean rebuild hello iptables-monitor
all: hello iptables-monitor

.PHONY: rebuild
rebuild: clean all

.PHONY: clean
clean:
	$(call msg,CLEAN)
	$(Q)rm -rf $(OUTPUT) $(HELLO_APP) $(IPTABLES_APP) include/bpf/

$(OUTPUT):
	$(call msg,MKDIR,$@)
	$(Q)mkdir -p $@

# Setup BPF headers from libbpf submodule
$(OUTPUT)/bpf_headers_ready: | $(OUTPUT)
	$(call msg,SETUP-HEADERS,include/bpf/)
	$(Q)mkdir -p include/bpf
	$(Q)cp $(LIBBPF_SRC)/bpf_helpers.h $(LIBBPF_SRC)/bpf_helper_defs.h $(LIBBPF_SRC)/bpf_tracing.h $(LIBBPF_SRC)/bpf_core_read.h $(LIBBPF_SRC)/bpf_endian.h include/bpf/
	$(Q)touch $@

# Build BPF code
$(OUTPUT)/%.bpf.o: cmd/*/%.bpf.c $(OUTPUT)/bpf_headers_ready | $(OUTPUT)
	$(call msg,BPF,$@)
	$(Q)$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES) $(CLANG_BPF_SYS_INCLUDES) -c $< -o $@
	$(Q)$(LLVM_STRIP) -g $@ # strip useless DWARF info

# Hello World application
hello: $(HELLO_APP)
$(HELLO_APP): cmd/hello/hello.bpf.c $(OUTPUT)/bpf_headers_ready go.mod go.sum cmd/hello/main.go | $(OUTPUT)
	$(call msg,BPF,$(OUTPUT)/hello.bpf.o)
	$(Q)$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES) $(CLANG_BPF_SYS_INCLUDES) -c cmd/hello/hello.bpf.c -o $(OUTPUT)/hello.bpf.o
	$(Q)$(LLVM_STRIP) -g $(OUTPUT)/hello.bpf.o
	$(call msg,GO-BUILD,$@)
	$(Q)cp $(OUTPUT)/hello.bpf.o cmd/hello/
	$(Q)cd cmd/hello && $(GO) build -o ../../$@ main.go
	$(Q)rm -f cmd/hello/hello.bpf.o

# Iptables Monitor application  
iptables-monitor: $(IPTABLES_APP)
$(IPTABLES_APP): cmd/iptables-monitor/iptables_monitor.bpf.c $(OUTPUT)/bpf_headers_ready go.mod go.sum cmd/iptables-monitor/main.go | $(OUTPUT)
	$(call msg,BPF,$(OUTPUT)/iptables_monitor.bpf.o)
	$(Q)$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES) $(CLANG_BPF_SYS_INCLUDES) -c cmd/iptables-monitor/iptables_monitor.bpf.c -o $(OUTPUT)/iptables_monitor.bpf.o
	$(Q)$(LLVM_STRIP) -g $(OUTPUT)/iptables_monitor.bpf.o
	$(call msg,GO-BUILD,$@)
	$(Q)cp $(OUTPUT)/iptables_monitor.bpf.o cmd/iptables-monitor/
	$(Q)cd cmd/iptables-monitor && $(GO) build -o ../../$@ main.go
	$(Q)rm -f cmd/iptables-monitor/iptables_monitor.bpf.o

# delete failed targets
.DELETE_ON_ERROR:

# keep intermediate (.bpf.o, etc) targets
.SECONDARY: 