# SPDX-License-Identifier: BSD-2-Clause
OUTPUT     := .output
OUTPUT_ABS := $(abspath $(OUTPUT))
PREFIX     ?= /usr/local
BINDIR     := $(PREFIX)/bin

LIBBPF_SRC        := libbpf/src
LIBBPF_SRC_ABS    := $(abspath $(LIBBPF_SRC))
LIBBPF_OUTPUT     := $(OUTPUT)/libbpf
LIBBPF_OUTPUT_ABS := $(abspath $(LIBBPF_OUTPUT))
LIBBPF_STATIC_LIB := $(LIBBPF_OUTPUT)/libbpf.a

BPFTOOL_SRC        := bpftool/src
BPFTOOL_OUTPUT     := $(OUTPUT)/bpftool
BPFTOOL_OUTPUT_ABS := $(abspath $(BPFTOOL_OUTPUT))
BPFTOOL_BINARY     := $(BPFTOOL_OUTPUT)/bootstrap/bpftool

INCLUDE_OUTPUT     := $(OUTPUT)/include
INCLUDE_OUTPUT_ABS := $(abspath $(INCLUDE_OUTPUT))

BPFCC   ?= clang
BPFTOOL ?= $(BPFTOOL_BINARY)
INSTALL ?= install
OBJCOPY ?= objcopy

DEBUG       ?=
INCLUDES    := -I$(abspath libbpf/include/uapi) -I$(abspath include) -I$(LIBBPF_OUTPUT_ABS)/include
BASE_CFLAGS := -g -Wall -Wextra -Werror
CFLAGS      ?= -O$(if $(DEBUG),0,2)

ARCH ?= $(shell uname -m			\
		| sed 's/x86_64/x86/'		\
		| sed 's/i686/x86/'		\
		| sed 's/aarch64/arm64/'	\
		| sed 's/ppc64le/powerpc/'	\
		| sed 's/riscv64/riscv/'	\
		| sed 's/s390x/s390/'		\
	)

ifeq ($(wildcard vmlinux/$(ARCH)),)
$(error Architecture $(ARCH) is not supported yet.)
endif

ifeq ($(V),1)
	Q =
	msg =
else
	Q = @
	msg = @printf '  %-8s %s%s\n'				\
		      "$(1)"					\
		      "$(patsubst $(OUTPUT_ABS)/%,%,$(2))"	\
		      "$(if $(3), $(3))";
	MAKEFLAGS += --no-print-directory
endif

OBJ_FILES := $(OUTPUT)/test_features.user.o \
	     $(OUTPUT)/tracer.user.o \
	     $(OUTPUT)/util.o \
	     $(OUTPUT)/main.o

SHARED_INCLUDES := include/packet_types.h \
		   include/tracing_args.h

.PHONY: all
all: qbstrace

.PHONY: clean
clean:
	$(call msg,CLEAN)
	$(Q)rm -f qbstrace qbstrace.dbg
	$(Q)rm -rf $(OUTPUT)

.PHONY: cleanout
cleanout:
	$(call msg,CLEANOUT)
	$(Q)rm -f qbstrace qbstrace.dbg $(wildcard $(OUTPUT)/*.o) $(wildcard $(OUTPUT)/*.bpfo)
	$(Q)rm -rf $(INCLUDE_OUTPUT)

.PHONY: mostlyclean
mostlyclean:
	$(call msg,MTYCLEAN)
	$(Q)rm -rf $(OUTPUT)

.PHONY: install
install: all
	$(call msg,INSTALL)
	$(Q)mkdir -p $(DESTDIR)$(bindir)/
	$(Q)$(INSTALL) -pt $(DESTDIR)$(bindir)/ qbstrace

# Checkout submodules
$(LIBBPF_SRC) $(BPFTOOL_SRC):
	$(call msg,SUBMOD,$(patsubst %/,%,$(dir $@)))
	$(Q)git submodule update --init -- $(dir $@)

# Create output directories
$(OUTPUT) $(LIBBPF_OUTPUT)/include $(BPFTOOL_OUTPUT)/bootstrap $(INCLUDE_OUTPUT):
	$(call msg,MKDIR,$@)
	$(Q)mkdir -p $@

# Build libbpf
$(LIBBPF_STATIC_LIB): $(LIBBPF_SRC) | $(LIBBPF_OUTPUT)/include
	$(call msg,LIBBPF,$@)
	$(Q)$(MAKE) -C $(LIBBPF_SRC) BUILD_STATIC_ONLY=1			\
		    OBJDIR=$(LIBBPF_OUTPUT_ABS)/obj				\
		    DESTDIR=$(LIBBPF_OUTPUT_ABS) INCLUDEDIR= LIBDIR=		\
		    UAPIDIR= EXTRA_CFLAGS="-g -O$(if $(DEBUG),0,2) -Wno-error"	\
		    install
	$(Q)mv $(LIBBPF_OUTPUT_ABS)/bpf $(LIBBPF_OUTPUT_ABS)/include

# Build bpftool
$(BPFTOOL_BINARY): $(BPFTOOL_SRC) $(LIBBPF_STATIC_LIB) | $(BPFTOOL_OUTPUT)/bootstrap
	$(call msg,BPFTOOL,$@)
	$(Q)$(MAKE) ARCH= CROSS_COMPILE= BPF_DIR=$(LIBBPF_SRC_ABS)		\
		    OUTPUT=$(BPFTOOL_OUTPUT_ABS)/ EXTRA_CFLAGS="-Wno-error"	\
		    -C $(BPFTOOL_SRC) bootstrap

# Build BPF object files
$(OUTPUT)/%.bpf.o: bpf/%.bpf.c $(SHARED_INCLUDES) $(LIBBPF_STATIC_LIB) | $(OUTPUT)
	$(call msg,BPFCC,$@)
	$(Q)$(BPFCC) $(BASE_CFLAGS) -O2 -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES)	\
		     -Ivmlinux/$(ARCH) -c $(filter %.c,$^) -o $@

# Link together BPF object files and generate BPF skeleton
$(INCLUDE_OUTPUT)/%.skel.h: $(OUTPUT)/%.bpf.o | $(INCLUDE_OUTPUT) $(BPFTOOL)
	$(call msg,BPFOBJ,$(^:.bpf.o=.bpfo))
	$(Q)$(BPFTOOL) gen object $(^:.bpf.o=.bpfo) $^
	$(call msg,BPFSKEL,$@)
	$(Q)$(BPFTOOL) gen skeleton $(^:.bpf.o=.bpfo) name $(notdir $*_bpf) > $@

# Build userspace-side code that interfaces directly with BPF
$(OUTPUT)/%.user.o: user/%.user.c $(INCLUDE_OUTPUT)/%.skel.h include/%.h \
		     $(SHARED_INCLUDES) | $(OUTPUT)
	$(call msg,CC,$@)
	$(Q)$(CC) $(BASE_CFLAGS) $(CFLAGS) $(INCLUDES) -I$(INCLUDE_OUTPUT_ABS)	\
		  -c $(filter %.c,$^) -o $@

# Build application object files
$(OUTPUT)/%.o: src/%.c $(wildcard include/*.h) | $(OUTPUT)
	$(call msg,CC,$@)
	$(Q)$(CC) $(BASE_CFLAGS) $(CFLAGS) $(INCLUDES) -I$(INCLUDE_OUTPUT_ABS)	\
		  -c $(filter %.c,$^) -o $@

# Build qbstrace application binary
qbstrace: $(OBJ_FILES) $(LIBBPF_STATIC_LIB)
	$(call msg,BINARY,$@)
	$(Q)$(CC) $^ -pthread -lelf -lz -o $@
	$(call msg,DEBUGSYM,$@.dbg)
	$(Q)$(OBJCOPY) --only-keep-debug $@ $@.dbg
	$(call msg,STRIPDBG,$@)
	$(Q)$(OBJCOPY) --strip-debug $@
	$(call msg,DBGLINK,$@)
	$(Q)$(OBJCOPY) --add-gnu-debuglink=$@.dbg $@

# Delete failed targets
.DELETE_ON_ERROR:

# Keep intermediate (.skel.h, .bpf.o, etc) targets
.SECONDARY:
