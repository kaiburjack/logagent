# logagent: a lightweight, Kubernetes-native log agent
#
#   make                 build $(BUILD)/logagent
#   make test            build + run unit tests
#   make itest           build + run integration tests
#   make analyze         static analysis: GCC's analyzer, clang, cppcheck, tidy
#   make fuzz            build + run the fuzz targets (needs clang)
#   make valgrind        run the unit tests under memcheck
#   make ASAN=1 test     build + run under AddressSanitizer + UBSan
#   make UBSAN=1 test    build + run under UBSan only
#   make TSAN=1 test     build + run under ThreadSanitizer
#   make static          static musl binaries, amd64 + arm64 (toolchain image)
#   make TLS=0           build without TLS (https sinks then fail to start)
#   make clean

# The version a build reports: the last release from release-please's
# manifest, with -dev appended. A release build sets its own version with
# `make VERSION=1.2.3`. .github/workflows/release.yml passes it from the tag.
VERSION  := $(shell sed -nE 's/^ *"\.": *"([^"]+)".*/\1/p' .release-please-manifest.json)-dev
# clang builds everything: the agent, the tests, the fuzzers and the release
# binaries. The toolchain image has GCC only for its analyzer, which
# `make analyze` runs next to clang's (see GCC below). CC is set only while it
# has make's built-in default. `?=` would not work, because make treats its
# built-in CC as already set and would keep `cc`. A CC from the environment or
# the command line still takes precedence.
ifeq ($(origin CC),default)
  CC := clang
endif

# The build directory name includes the mode, because the objects depend on
# it. No build rule depends on ASAN, UBSAN, TSAN or TLS. They only change
# flags. With one shared directory, `make ASAN=1 test` would find older
# uninstrumented objects up to date, run them, and report a clean sanitizer
# run on code that was never instrumented. The cross-builds also use their
# own directories.
BUILD_MODE :=
ifeq ($(ASAN),1)
  BUILD_MODE := $(BUILD_MODE)-asan
endif
ifeq ($(UBSAN),1)
  BUILD_MODE := $(BUILD_MODE)-ubsan
endif
ifeq ($(TSAN),1)
  BUILD_MODE := $(BUILD_MODE)-tsan
endif
ifeq ($(TLS),0)
  BUILD_MODE := $(BUILD_MODE)-notls
endif
BUILD    ?= build$(BUILD_MODE)

BIN      := $(BUILD)/logagent
SRC      := $(sort $(wildcard src/*.c))
OBJ      := $(patsubst src/%.c,$(BUILD)/%.o,$(SRC))
OBJ_LIB  := $(filter-out $(BUILD)/main.o,$(OBJ))

HARNESS_OBJ := $(BUILD)/tests/harness.o $(BUILD)/tests/snappy_ref.o $(BUILD)/tests/lz4_ref.o

# TLS comes from a vendored Mbed TLS, which has two trees: the TLS and X.509
# library, and under tf-psa-crypto the cryptography it uses. Each tree has
# our configuration header next to it: third_party/logagent_mbedtls_config.h
# and logagent_crypto_config.h. Both trees are built with their own flags,
# because our warning set is for code we write and maintain. Turning a
# third-party library's style into build errors would mean patching it on
# every upgrade.
TLS            ?= 1
MBEDTLS_DIR    := third_party/mbedtls
MBEDTLS_CRYPTO := $(MBEDTLS_DIR)/tf-psa-crypto

# HTTP/2 comes from a vendored nghttp2, which the Cloud Logging sink's gRPC
# transport uses. It is built like Mbed TLS above and for the same reason,
# with its own flags and its headers behind -isystem. HAVE_CONFIG_H is left
# undefined on purpose, so that nghttp2_net.h takes its "no generated config"
# branch. The library then builds from the release tarball's sources alone,
# without an autotools step.
H2           ?= 1
NGHTTP2_DIR  := third_party/nghttp2

UNIT_SRC := $(sort $(wildcard tests/unit/*.c))
UNIT_OBJ := $(patsubst tests/%.c,$(BUILD)/tests/%.o,$(UNIT_SRC))
UNIT_BIN := $(BUILD)/unit_tests

ITEST_SRC := $(sort $(wildcard tests/integration/*.c))
ITEST_OBJ := $(patsubst tests/%.c,$(BUILD)/tests/%.o,$(ITEST_SRC))
ITEST_BIN := $(BUILD)/itest

DEP      := $(OBJ:.o=.d) $(UNIT_OBJ:.o=.d) $(ITEST_OBJ:.o=.d) $(HARNESS_OBJ:.o=.d) \
            $(BUILD)/tests/memstat_faults.d $(BUILD)/tests/mono_fake.d

CPPFLAGS += -D_GNU_SOURCE -DLOGAGENT_VERSION='"$(VERSION)"' -Isrc -MMD -MP

ifeq ($(TLS),1)
  # Every source file in these directories of both trees, as upstream's own
  # build uses them. Objects keep their path under the tree, because two of
  # these directories could contain files with the same name.
  MBEDTLS_SRC := $(sort $(wildcard $(MBEDTLS_DIR)/library/*.c \
                                   $(MBEDTLS_CRYPTO)/core/*.c \
                                   $(MBEDTLS_CRYPTO)/drivers/builtin/src/*.c \
                                   $(MBEDTLS_CRYPTO)/extras/*.c \
                                   $(MBEDTLS_CRYPTO)/platform/*.c \
                                   $(MBEDTLS_CRYPTO)/utilities/*.c))
  MBEDTLS_OBJ := $(patsubst $(MBEDTLS_DIR)/%.c,$(BUILD)/mbedtls/%.o,$(MBEDTLS_SRC))
  # Upstream's private include directories. Only the library's own sources
  # use them.
  MBEDTLS_PRIVATE := -I$(MBEDTLS_DIR)/library -I$(MBEDTLS_CRYPTO)/core \
                     -I$(MBEDTLS_CRYPTO)/drivers/builtin/src -I$(MBEDTLS_CRYPTO)/dispatch \
                     -I$(MBEDTLS_CRYPTO)/extras -I$(MBEDTLS_CRYPTO)/platform \
                     -I$(MBEDTLS_CRYPTO)/utilities
  # -isystem, not -I, because we do not keep a vendored library's headers free
  # of warnings. With -I, its declarations would trigger -Wredundant-decls and
  # -Wundef warnings that we would have to suppress by hand.
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=1 -isystem $(MBEDTLS_DIR)/include \
                 -isystem $(MBEDTLS_CRYPTO)/include \
                 -isystem $(MBEDTLS_CRYPTO)/drivers/builtin/include \
                 -isystem $(MBEDTLS_CRYPTO)/drivers/pqcp/include -isystem third_party \
                 -DMBEDTLS_CONFIG_FILE='"logagent_mbedtls_config.h"' \
                 -DTF_PSA_CRYPTO_CONFIG_FILE='"logagent_crypto_config.h"'
  DEP         += $(MBEDTLS_OBJ:.o=.d)
else
  # Always defined, to 0 or 1, because the code tests it with #if. -Wundef
  # warns about an undefined macro in #if, because a typo in the name would
  # silently select the wrong branch.
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=0
endif

ifeq ($(H2),1)
  # Every file in lib/ except nghttp2_hd.c, the HPACK coder.
  # third_party/logagent_nghttp2_hd.c builds that file instead, with the
  # longest decoded header field raised to the agent's limit.
  NGHTTP2_SRC := $(filter-out $(NGHTTP2_DIR)/lib/nghttp2_hd.c,$(sort $(wildcard $(NGHTTP2_DIR)/lib/*.c)))
  NGHTTP2_OBJ := $(patsubst $(NGHTTP2_DIR)/lib/%.c,$(BUILD)/nghttp2/%.o,$(NGHTTP2_SRC)) \
                 $(BUILD)/nghttp2/logagent_nghttp2_hd.o
  CPPFLAGS    += -DLOGAGENT_HAVE_H2=1 -isystem $(NGHTTP2_DIR)/lib/includes
  DEP         += $(NGHTTP2_OBJ:.o=.d)
else
  CPPFLAGS    += -DLOGAGENT_HAVE_H2=0
endif

# The warning set. It is a variable because the cross-builds at the bottom
# need exactly the same set. A flag used only in the host build would find
# problems on a workstation but not in the release.
#
# -Wconversion and -Wsign-conversion cost nothing here, because the code
# writes every narrowing conversion as an explicit cast. They stay on so that
# this remains true.
WARNINGS := -Wall -Wextra -Wshadow -Wstrict-prototypes -Wmissing-prototypes \
            -Wmissing-variable-declarations -Wpointer-arith -Wwrite-strings -Wvla \
            -Wformat=2 -Wconversion -Wsign-conversion -Wcast-qual -Wdouble-promotion \
            -Wold-style-definition -Wnull-dereference -Walloca \
            -Wundef -Wredundant-decls -Wunused-macros -Wfloat-equal -Wstack-protector \
            -Wimplicit-fallthrough

# Warnings that only one of the two compilers has. clang builds the code, so
# GCC's extra warnings are used only in its analyzer pass. clang would only
# warn that it does not know them.
#
# -Wno-deprecated-octal-literals: C2y deprecates octal literals without the
# 0o prefix, and clang warns about each one under -std=c2y. That includes
# every O_CLOEXEC and O_NONBLOCK in musl's headers, about forty warnings per
# static build, all in the sysroot and none in this tree. The only octal
# literals in this tree are the tests' mkdir and open modes, and they use
# the 0o prefix.
WARNINGS_GCC   := -Wformat-signedness -Wcast-align=strict -Wduplicated-cond \
                  -Wduplicated-branches -Wlogical-op -Wtrampolines \
                  -Wstringop-overflow=4 -Wimplicit-fallthrough=5 -Wshift-overflow=2
WARNINGS_CLANG := -Wcast-align -Wcomma -Wloop-analysis -Wshadow-all -Wshift-overflow \
                  -Wno-deprecated-octal-literals

# The toolchain image installs LLVM under /usr/lib/llvm-<major>, the layout
# apt.llvm.org uses. A machine that also has a distribution LLVM would have
# that one's unversioned names in PATH. This matters for the analyzers,
# because every LLVM release moves checks out of "experimental", and an older
# clang misses bugs that a newer one finds.
#
# la-newest picks the highest version (sort -V, so that 24 sorts above 9). It
# falls back to the unversioned binary on a machine with a normal install.
la-newest = $(firstword $(shell ls -1 /usr/lib/llvm-*/bin/$(1) 2>/dev/null | sort -rV) \
                        $(shell command -v $(1) 2>/dev/null) $(1))

CLANG           ?= $(call la-newest,clang)
CLANG_TIDY      ?= $(call la-newest,clang-tidy)
LLVM_SYMBOLIZER ?= $(call la-newest,llvm-symbolizer)
GCC             ?= gcc

IS_CLANG := $(shell $(CC) -E -dM -x c /dev/null 2>/dev/null | grep -c __clang__)
ifeq ($(IS_CLANG),0)
  WARNINGS += $(WARNINGS_GCC)
else
  WARNINGS += $(WARNINGS_CLANG)
endif

# Link-time optimization, written the way each compiler wants it. With
# `auto`, GCC picks the parallelism. For clang, which builds everything here,
# only thin LTO is worth using.
ifeq ($(IS_CLANG),0)
  LTO := -flto=auto
else
  LTO := -flto=thin
  # Thin LTO passes bitcode to the linker. lld reads it. GNU ld would need a
  # plugin that the toolchain image does not build.
  override LDFLAGS += -fuse-ld=lld
endif

# -O3 and thin LTO. Measured with scripts/allocdrill.sh over 1.6M lines with
# clang 24: -O2 and -O3 are equal within the drill's noise, 0.45 s of CPU
# either way with the same RSS, and -O3 makes the code 1% larger. LTO is what
# helps, by about 5%. The agent has thirty-odd translation units that call
# each other constantly, and without LTO nothing is inlined across them.
#
# There is no -march on purpose. -mcpu=native measured no change on this
# workload. The hot paths are libc's string functions, which already pick
# the best version for the CPU at runtime, and byte-by-byte parsing that the
# vectorizer does not touch. It would also be wrong in an image. The binary
# is built once and runs on any node, and a node with an older CPU than the
# builder would get SIGILL instead of a slowdown.
CFLAGS   ?= -O3 -g $(LTO)

# -ffunction-sections and -fdata-sections put every function and object in
# its own section, so that --gc-sections below can drop the unused ones. This
# saves tens of kilobytes of .text in the static binary, mostly in Mbed TLS.
# Its unused algorithms are already disabled in the two configuration
# headers, but it still has functions that no client path calls.
#
# -std=c2y. Every compiler that reads this tree comes from one image,
# deploy/dev/toolchain/Containerfile: LLVM main (its clang builds, tests and
# analyzes the tree and cross-compiles both release binaries), GCC master
# (for its analyzer) and cppcheck main. Each is pinned to a commit there, so
# each set of pins fixes what C2y means. Moving the pins raises the minimum.
# The tree uses _Countof for every array length, the 0o prefix for octal,
# and C23's #embed for the PEM bundle in src/cacerts.pem. cppcheck accepts
# the dialect, but its preprocessor knows neither _Countof nor #embed. It
# treats _Countof as an unknown function and #embed as an empty initializer,
# which is enough for its checks.
#
# override, so that the warning set stays when CFLAGS is given on the command
# line. The cross-builds below do that to choose a different -O.
override CFLAGS += -std=c2y $(WARNINGS) -fno-common -ffunction-sections -fdata-sections

# The sanitizer blocks below must use `override` too. CFLAGS has the override
# origin from the line above, and GNU make ignores a plain assignment to such
# a variable. With a plain `CFLAGS :=`, these blocks would run without an
# error and silently produce a build without sanitizers.
ifeq ($(ASAN),1)
  # -fno-sanitize-recover: a sanitizer that reports and continues turns a
  # failure into a log line that nobody reads. Failing the run makes it a
  # test.
  #
  # -fsanitize-address-use-after-scope catches the use of a pointer to a
  # block-scoped local after its block has ended. About half of the
  # borrowed-pointer rules in this tree are about this case.
  override CFLAGS := $(filter-out -O2 -O3 -flto=%,$(CFLAGS)) -O1 -fno-omit-frame-pointer \
                     -fsanitize=address,undefined -fno-sanitize-recover=all \
                     -fsanitize-address-use-after-scope
  override LDFLAGS += -fsanitize=address,undefined
endif
ifeq ($(UBSAN),1)
  override CFLAGS += -fsanitize=undefined -fno-sanitize-recover=all
  override LDFLAGS += -fsanitize=undefined
endif
# ThreadSanitizer. The agent runs one event loop on one thread, plus a second
# thread that resolves names (src/resolver.c). This build checks what the two
# threads share: memory accessed from both without a common lock, and locks
# taken in two different orders. It is a separate build, because its runtime
# and AddressSanitizer's each need their own address space layout. Only our
# sources are instrumented, because only the loop's thread calls the vendored
# libraries.
ifeq ($(TSAN),1)
  ifeq ($(ASAN),1)
    $(error TSAN=1 and ASAN=1 are two builds: each runtime wants the address space to itself)
  endif
  override CFLAGS := $(filter-out -O2 -O3 -flto=%,$(CFLAGS)) -O1 -fno-omit-frame-pointer \
                     -fsanitize=thread
  override LDFLAGS += -fsanitize=thread
endif

# Modules that no log line passes through are compiled for size: startup and
# configuration, the sandbox, the apiserver and control-plane clients, the
# control plane's server, page and stores, and the metrics listener. They are
# over a third of our code and run when something changes, not per line.
# -Oz takes 70 to 85 KB off the static binary. Its cost per line was measured
# three ways under callgrind: allocdrill.sh's bare and SHAPE=gke columns, the
# bare one again with twice the lines, and trickledrill.sh, where each loop
# pass reads one or a few lines. The only cost was a few thousand
# instructions at startup. Not on the list: the modules a line passes
# through, and memstat.c, whose wrappers run on every allocation and free.
# metrics.c is small and is not on the list either.
#
# Not used under ASan, which uses -O1 for better reports.
SIZE_MODULES := config yaml main sandbox cpstore cpserver cpclient lcstore \
                k8s podcache gcemeta server cpustat
ifneq ($(ASAN),1)
$(patsubst %,$(BUILD)/%.o,$(SIZE_MODULES)): override CFLAGS += -Oz
endif

# Sanitizer runtime options, for every target that runs an instrumented
# binary. Most of them are off by default, and each catches a class of bug
# this code can have:
#
#   detect_leaks            the main reason to run ASan here
#   detect_stack_use_after_return   a returned pointer into a dead stack
#                           frame. The "borrowed, and invalid once the call
#                           returns" comments in this tree describe this case.
#   strict_string_checks    str* functions that read past the terminator
#   check_initialization_order / strict_init_order   a static read before its
#                           translation unit was initialized. This bug is
#                           silent and platform dependent.
#   detect_invalid_pointer_pairs=2  comparing or subtracting pointers into
#                           different objects, which the ring and buffer
#                           arithmetic could get wrong
#   halt_on_error           stop at the first error
#
# max_leaks is not set, so that a run that leaks in fifty places reports all
# fifty, not only the first ten.
ASAN_RUNTIME_OPTIONS := detect_leaks=1:detect_stack_use_after_return=1:\
strict_string_checks=1:check_initialization_order=1:strict_init_order=1:\
detect_invalid_pointer_pairs=2:halt_on_error=1:print_stats=0:\
allocator_may_return_null=0
UBSAN_RUNTIME_OPTIONS := print_stacktrace=1:halt_on_error=1
# TSan ends the process with a core dump at the first report, so that a race
# in a spawned agent fails its scenario. second_deadlock_stack reports both
# places of a lock-order inversion.
TSAN_RUNTIME_OPTIONS := halt_on_error=1:abort_on_error=1:second_deadlock_stack=1
SAN_ENV := ASAN_OPTIONS='$(ASAN_RUNTIME_OPTIONS)' UBSAN_OPTIONS='$(UBSAN_RUNTIME_OPTIONS)' \
           TSAN_OPTIONS='$(TSAN_RUNTIME_OPTIONS)'

# The agent counts its own allocations by having the linker redirect them.
# Every reference from our objects to malloc becomes a reference to
# __wrap_malloc, and __real_malloc is the original. In a dynamic link only
# our objects are redirected, not libc's internal calls. That is why strdup
# is wrapped separately from the malloc it calls inside libc.
#
# The define and the flags must match. src/memstat.c compiles the wrappers
# only when the link wraps, because otherwise __real_malloc is undefined.
comma       := ,
WRAP_SYMS   := malloc calloc realloc free strdup strndup
WRAP_LDFLAGS := $(addprefix -Wl$(comma)--wrap=,$(WRAP_SYMS))
# WRAP sets the define and the link flags together, because a link without
# the wrap flags cannot resolve __real_malloc. WRAP=0 leaves the allocator
# unwrapped. memstat.c then compiles a fallback that counts nothing, and the
# allocation gauges read zero. The static images count too. On the musl
# build this costs 0.7% of a Loki run's instructions: one extra call and two
# increments around each allocation and free that a line needs. Counting
# bytes as well, through malloc_usable_size, measured 4%, so the agent does
# not do it. `override`, because the static targets pass LDFLAGS on the
# command line, which would otherwise replace it instead of adding to it.
WRAP ?= 1
ifeq ($(WRAP),1)
  # The compiler assumes that malloc, calloc, realloc and free do not touch
  # memory the program can see. So it may merge a counter read before an
  # allocation with one after it. With the allocator wrapped, each of these
  # calls writes memstat.c's counters, so the assumption is wrong. The linker
  # renames the calls only after the optimizer has used the assumption. So
  # this build turns these builtins off. That loses only the few
  # optimizations based on the assumption, and nothing the agent needs.
  override CFLAGS += -DLOGAGENT_WRAP_MALLOC -fno-builtin-malloc -fno-builtin-calloc \
                     -fno-builtin-realloc -fno-builtin-free
  override LDFLAGS += $(WRAP_LDFLAGS)
endif

# src/aesgcm.c encrypts TLS records where it can, instead of the library's
# own AEAD driver (see __wrap_mbedtls_psa_aead_encrypt in src/conn.c). The
# link can redirect the call because the driver is called from a different
# object of the library. The define and the flag must match for the same
# reason as WRAP's: the wrapper calls __real_mbedtls_psa_aead_encrypt, which
# only the wrapping link defines. `override` for the same reason as WRAP's
# too, because the static targets pass LDFLAGS on the command line.
ifeq ($(TLS),1)
  AEAD_WRAP := -Wl,--wrap=mbedtls_psa_aead_encrypt
  override CPPFLAGS += -DLOGAGENT_WRAP_AEAD
  override LDFLAGS += $(AEAD_WRAP)
endif

# Drops every unreferenced section. This works because the objects are
# compiled with one section per function (see CFLAGS above).
override LDFLAGS += -Wl,--gc-sections

# relro makes the loader mark relocated data read-only after relocating it.
# now makes the loader bind every symbol at startup instead of at its first
# call, so that the table of bound addresses becomes read-only too. The
# static binaries have no loader, so main() protects their relocated data.
# scripts/hardening-check.sh checks what a built binary actually has.
override LDFLAGS += -Wl,-z,relro,-z,now

# c11, while our own sources use C2y. These are upstream's files, built here
# but not maintained here, and their C standard is upstream's choice. A newer
# standard gives them nothing. It could only turn an idiom of a future
# release (an identifier named `bool`, a K&R declaration) into a build
# failure that we would have to patch instead of just updating.
#
# -Os, because neither library is on a log line's path. They do no work per
# line, because src/aesgcm.c encrypts the records. Per connection they do the
# handshake, where -Os costs about two million instructions once, on a
# connection that is kept for hours. The binary is 40 to 65 KB smaller
# (tools/perf/bench/size/variants.sh, allocdrill's SHAPE=gke TLS=1 column
# under callgrind, and cgdiff.sh for where the difference is). -Oz was
# measured too and costs half a percent in that column.
MBEDTLS_CFLAGS ?= -Os -std=c11 -Wall -fno-common
# The section flags are appended after the ASan block below replaces the
# variable, and with override, so that an MBEDTLS_CFLAGS from the command
# line still gets them. Most of the dead code that --gc-sections removes is
# in this library, and it can only remove code that has its own section.
# LIB_CFLAGS holds the flags that the release builds add to both libraries
# (see RELEASE_MAKE).
ifeq ($(ASAN),1)
  # AddressSanitizer yes, because we want to find buffer bugs inside a TLS
  # library. UBSan no, because the bignum code wraps unsigned arithmetic on
  # purpose and -fno-sanitize-recover would abort on it.
  MBEDTLS_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer -fsanitize=address
endif
override MBEDTLS_CFLAGS += -ffunction-sections -fdata-sections $(LIB_CFLAGS)

NGHTTP2_CFLAGS ?= -Os -std=c11 -Wall -fno-common
ifeq ($(ASAN),1)
  # The same split as for Mbed TLS. ASan on a protocol library's buffer
  # arithmetic is useful. We build the library but do not maintain it, so its
  # style does not cause build errors here.
  NGHTTP2_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer -fsanitize=address
endif
override NGHTTP2_CFLAGS += -ffunction-sections -fdata-sections $(LIB_CFLAGS)

.PHONY: all test itest analyze analyze-all analyze-gcc analyze-clang analyze-cppcheck \
        analyze-tidy fuzz fuzz-build fuzz-merge fuzz-regress valgrind leakdrill \
        static static-amd64 static-arm64 test-amd64 test-arm64 test-noh2 native-static clean

all: $(BIN) $(BUILD)/loggen

$(BIN): $(OBJ) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# The development cluster's log line generator, deploy/dev/loggen. It is one
# file and uses none of the agent's code. It is built with the agent because
# the dev cluster runs it from this tree like the agent, so that a node's
# build/loggen is as current as its build/logagent. It is compiled with the
# agent's warnings.
#
# It links with the agent's LDFLAGS, minus the wrap and sanitizer flags, so
# that it uses the same linker and target as the agent. Otherwise a cross
# build's compiler driver would use the distribution's ld, which supports
# only one architecture.
LOGGEN_LDFLAGS = $(filter-out $(WRAP_LDFLAGS) $(AEAD_WRAP) -fsanitize=%,$(LDFLAGS))
$(BUILD)/loggen: deploy/dev/loggen/loggen.c
	@mkdir -p $(@D)
	$(CC) -D_GNU_SOURCE -std=c2y -O2 -g $(WARNINGS) $(LOGGEN_LDFLAGS) -o $@ $<

$(BUILD)/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/mbedtls/%.o: $(MBEDTLS_DIR)/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(MBEDTLS_PRIVATE) $(MBEDTLS_CFLAGS) -c -o $@ $<

# The compiler finds the two configuration headers through -isystem, and
# -MMD leaves such headers out of the dependency file. They are listed here so
# that an edit to either one rebuilds the objects that use them. Otherwise the
# library would keep the options it was last compiled with.
$(MBEDTLS_OBJ) $(BUILD)/conn.o $(BUILD)/tests/unit/test_cacerts.o \
    $(BUILD)/tests/unit/test_tlscrypto.o: \
    third_party/logagent_mbedtls_config.h third_party/logagent_crypto_config.h

# The four platform macros that nghttp2's sources check, defined here instead
# of in a generated config.h. The library tests exactly these four
# (HAVE_ARPA_INET_H, HAVE_NETINET_IN_H, HAVE_CLOCK_GETTIME and
# HAVE_DECL_CLOCK_MONOTONIC) plus two for Windows. The agent is Linux-only, so
# defining them here is shorter and clearer than an autotools step. They are
# not in CPPFLAGS, because they describe nghttp2's build, not ours.
NGHTTP2_DEFS := -DHAVE_ARPA_INET_H=1 -DHAVE_NETINET_IN_H=1 \
                -DHAVE_CLOCK_GETTIME=1 -DHAVE_DECL_CLOCK_MONOTONIC=1

$(BUILD)/nghttp2/%.o: $(NGHTTP2_DIR)/lib/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(NGHTTP2_DEFS) -I$(NGHTTP2_DIR)/lib $(NGHTTP2_CFLAGS) -c -o $@ $<

$(BUILD)/nghttp2/logagent_nghttp2_hd.o: third_party/logagent_nghttp2_hd.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(NGHTTP2_DEFS) -I$(NGHTTP2_DIR)/lib $(NGHTTP2_CFLAGS) -c -o $@ $<

# The tests use the same warnings as the code, except -Wcast-qual. execv
# takes `char *const argv[]`, so every command an integration case starts is
# a list of string literals cast to char *. A fake pod_identity cannot be
# const-correct either, because the real one owns strings that it frees
# later. Both are expected in tests and are not defects.
TEST_CFLAGS := $(filter-out -Wcast-qual,$(CFLAGS))

$(BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(TEST_CFLAGS) -Itests -c -o $@ $<

# The unit tests link a second build of src/memstat.c that can fail
# allocations on demand (see memstat.h), and a build of src/mono.c with a
# clock they can stop (see mono.h). The agent's own build has neither.
UNIT_LIB := $(filter-out $(BUILD)/memstat.o $(BUILD)/mono.o,$(OBJ_LIB)) \
            $(BUILD)/tests/memstat_faults.o $(BUILD)/tests/mono_fake.o

$(BUILD)/tests/memstat_faults.o: src/memstat.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DLOGAGENT_ALLOC_FAULTS -c -o $@ $<

$(BUILD)/tests/mono_fake.o: src/mono.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DLOGAGENT_MONO_FAKE -c -o $@ $<

# The unit tests also wrap one C library call. The watcher's suite makes
# inotify_add_watch fail with an error that the test chooses
# (test_watcher.c). The linker wraps it, instead of the test defining its own
# inotify_add_watch, because a static libc has this call in the same object
# as the other inotify calls that the watcher uses.
UNIT_WRAP := -Wl,--wrap=inotify_add_watch

$(UNIT_BIN): $(UNIT_OBJ) $(HARNESS_OBJ) $(UNIT_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) $(UNIT_WRAP) -o $@ $^ $(LDLIBS)

test: $(UNIT_BIN)
	$(SAN_ENV) $(UNIT_BIN)

$(ITEST_BIN): $(ITEST_OBJ) $(HARNESS_OBJ) $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

itest: $(BIN) $(ITEST_BIN)
	@# The harness runs the binary directly, so the environment is the only
	@# way to pass the sanitizer options to the spawned agents.
	$(SAN_ENV) $(ITEST_BIN) $(BIN)

# ------------------------------------------------------------------ analyze --
#
# Static analysis. It runs on demand, not on every build, because a cold pass
# takes a minute of CPU. To keep it cheap enough to run, every analyzer below
# writes a stamp file per source file. A warm `make analyze` checks only what
# changed, and the target runs in parallel without a -j from the caller.
#
# `make analyze` must be clean before a release. Every finding is fixed or
# suppressed with a reason next to it. An analyzer with a backlog of known
# noise looks the same as one that reports a new bug.
ANALYZE_DIR   := $(BUILD)/analyze
ANALYZE_GCC   := $(patsubst src/%.c,$(ANALYZE_DIR)/%.gcc,$(SRC))
ANALYZE_CLANG := $(patsubst src/%.c,$(ANALYZE_DIR)/%.clang,$(SRC))
ANALYZE_TIDY  := $(patsubst src/%.c,$(ANALYZE_DIR)/%.tidy,$(SRC))

# CPPFLAGS has -MMD for the build's own objects. -MMD derives the dependency
# file name from -o, which is /dev/null here. So -MMD is removed, and each
# stamp rule names its dependency file itself. The .d files make a header
# edit re-analyze exactly the files that include the header.
ANALYZE_CPPFLAGS := $(filter-out -MMD -MP,$(CPPFLAGS))
ANALYZE_DEP := $(ANALYZE_GCC:.gcc=.gcc.d) $(ANALYZE_CLANG:.clang=.clang.d) \
               $(ANALYZE_TIDY:.tidy=.tidy.d)

# Recursive on purpose. The analyzers are independent and each has per-file
# rules, so one -j here turns a serial minute into full use of the machine.
# NPROC is the number of processors available, with a container's CPU limit
# taken into account (scripts/cpus.sh). nproc ignores that limit.
NPROC := $(shell sh scripts/cpus.sh 2>/dev/null || echo 4)
analyze:
	@$(MAKE) --no-print-directory -j$(NPROC) analyze-all

analyze-all: analyze-gcc analyze-clang analyze-cppcheck analyze-tidy

# GCC's analyzer. It is path-sensitive and interprocedural, so it considers
# what a caller did instead of looking at one function at a time.
#
# -Werror on purpose, because a finding that does not fail the target gets
# overlooked.
analyze-gcc: $(ANALYZE_GCC)
	@echo "analyze-gcc: clean"

$(ANALYZE_DIR)/%.gcc: src/%.c
	@mkdir -p $(@D)
	$(GCC) $(ANALYZE_CPPFLAGS) $(GCC_ANALYZE_FLAGS) -MMD -MP -MF $(@:.gcc=.gcc.d) -MT $@ \
	    -fanalyzer -Werror -c -o /dev/null $<
	@touch $@

# clang checks each file twice: once with the clang static analyzer, and
# once as a compile at the same warning level GCC uses. clang disagrees with
# GCC often enough to be worth the minute. For example, clang knows that a
# "fall through" comment is not an annotation.
#
# -analyzer-werror, because --analyze exits with 0 even when it reports
# findings. Without it, the target would print a division-by-zero report and
# then say it is clean.
CLANG_ANALYZE_FLAGS := $(ANALYZE_CPPFLAGS) -std=c2y -O2 $(WARNINGS_CLANG) \
                       $(filter-out $(WARNINGS_GCC),$(WARNINGS))

# GCC's analyzer runs at the warning level GCC would build with. clang builds
# the code, so this level is written only here: the shared set plus GCC's
# extras, minus clang's. It uses -O3, the level the tree is built at, because
# what the analyzer sees depends on inlining. At -O2 it reports a false leak
# in the Loki sink's label loop, where the frees are one level up.
# LOGAGENT_GCC_ANALYZER makes util.h use the out-of-line appends for this
# pass. util.h explains why.
GCC_ANALYZE_FLAGS := -std=c2y -O3 -DLOGAGENT_GCC_ANALYZER $(WARNINGS_GCC) \
                     $(filter-out $(WARNINGS_CLANG),$(WARNINGS))

ifneq ($(shell command -v $(CLANG) 2>/dev/null),)
analyze-clang: $(ANALYZE_CLANG)
	@echo "analyze-clang: clean"

$(ANALYZE_DIR)/%.clang: src/%.c
	@mkdir -p $(@D)
	$(CLANG) $(CLANG_ANALYZE_FLAGS) --analyze -Xanalyzer -analyzer-output=text \
	    -Xanalyzer -analyzer-werror $< -o /dev/null
	$(CLANG) $(CLANG_ANALYZE_FLAGS) -MMD -MP -MF $(@:.clang=.clang.d) -MT $@ \
	    -Werror -c -o /dev/null $<
	@touch $@
else
analyze-clang:
	@echo "analyze: no $(CLANG); skipping"
endif

# cppcheck finds things the other two do not, mostly unused struct members
# and dead conditions. For example, it finds a 4 KB scratch buffer that
# nothing reads.
#
# --check-level=exhaustive takes longer and finds more, and the build
# directory makes a second run cheap. The build directory also lets the
# unusedFunction check run under -j at all. That check finds helpers that
# nothing calls.
#
# missingIncludeSystem is off because cppcheck has no system headers, and a
# report about that for every file says nothing new. unmatchedSuppression is
# off because which suppressions match depends on whether this is a TLS
# build.
CPPCHECK ?= cppcheck
analyze-cppcheck:
	@command -v $(CPPCHECK) >/dev/null || { echo "analyze: no $(CPPCHECK); skipping"; exit 0; }
	@mkdir -p $(ANALYZE_DIR)/cppcheck
	$(CPPCHECK) --quiet --error-exitcode=1 --std=c2y --enable=all --inconclusive \
	    --check-level=exhaustive --cppcheck-build-dir=$(ANALYZE_DIR)/cppcheck \
	    --suppress=missingIncludeSystem --suppress=checkersReport \
	    --suppress=unmatchedSuppression --suppressions-list=.cppcheck-suppressions \
	    -D_GNU_SOURCE -DLOGAGENT_HAVE_TLS=1 -DLOGAGENT_HAVE_H2=1 -DLOGAGENT_VERSION='"$(VERSION)"' \
	    -Isrc -Itests -isystem $(NGHTTP2_DIR)/lib/includes -j$(NPROC) src/ tests/
	@echo "analyze-cppcheck: clean"

# clang-tidy. Its check list is in .clang-tidy, with a reason next to every
# disabled check. It needs a compile database. Ours is generated instead of
# recorded, because every file in src/ is built with the same flags, and a
# thirty-line JSON file is simpler than a dependency on bear.
#
# The clang-analyzer-* checks overlap with analyze-clang above but stay on.
# clang-tidy runs them with this project's configuration instead of the
# defaults, and the overlap costs only seconds.
# clang-tidy writes no dependency file, so a preprocessor pass writes one.
# That pass is fast compared to the second that clang-tidy spends on each
# file, and it makes the stamp reliable.
ifneq ($(shell command -v $(CLANG_TIDY) 2>/dev/null),)
analyze-tidy: $(ANALYZE_TIDY)
	@echo "analyze-tidy: clean"

$(ANALYZE_DIR)/%.tidy: src/%.c $(ANALYZE_DIR)/compile_commands.json
	@mkdir -p $(@D)
	@$(CC) $(ANALYZE_CPPFLAGS) -MM -MP -MT $@ -MF $(@:.tidy=.tidy.d) $<
	$(CLANG_TIDY) -p $(ANALYZE_DIR) --warnings-as-errors='*' --quiet $<
	@touch $@
else
analyze-tidy:
	@echo "analyze: no $(CLANG_TIDY); skipping"
endif

# Uses the "arguments" form, one JSON string per flag, instead of "command"
# with the whole command line in one string. Some of our flags contain quotes,
# such as -DLOGAGENT_VERSION='"0.1.0-dev"'. In a single string they need
# quotes escaped inside quotes inside make, and that produced a database that
# clang-tidy rejected as malformed YAML on every file. With one string per
# argument, the shell removes the outer quotes and one sed escapes the rest.
$(ANALYZE_DIR)/compile_commands.json: Makefile
	@mkdir -p $(@D)
	@{ printf '[\n'; sep=''; \
	   for f in $(SRC); do \
	     printf '%s {"directory": "%s", "file": "%s", "arguments": [' "$$sep" "$(CURDIR)" "$$f"; \
	     asep=''; \
	     for a in cc $(CPPFLAGS) $(CFLAGS) -c "$$f"; do \
	       esc=$$(printf '%s' "$$a" | sed 's/\\/\\\\/g; s/"/\\"/g'); \
	       printf '%s"%s"' "$$asep" "$$esc"; \
	       asep=', '; \
	     done; \
	     printf ']}\n'; sep=','; \
	   done; printf ']\n'; } > $@

# --------------------------------------------------------------------- fuzz --
#
# Every parser in this agent reads bytes that a container on the node chose.
# The unit tests cover the inputs someone thought of, and fuzzing covers the
# rest.
#
#   make fuzz                       10 seconds per target, a smoke test
#   make fuzz FUZZ_SECONDS=600      10 minutes per target, a real run
#   make fuzz FUZZ_TARGET=text      one target
#   make fuzz-merge                 keep only corpus inputs that add coverage
#
# A finding is written to tests/fuzz/corpus/<target>/ as a file named after
# its hash. So a crash becomes a corpus entry that reproduces it on every
# later run. To run one by hand:
#
#   build/fuzz/fuzz_text tests/fuzz/corpus/text/crash-...
#
# TLS is off in this build. Mbed TLS is not under test here and is fuzzed
# upstream. Leaving it out removes about 130 files from a build that
# otherwise takes seconds.
FUZZ_CC      ?= $(CLANG)
FUZZ_SECONDS ?= 10
FUZZ_TARGET  ?=
FUZZ_DIR     := $(BUILD)/fuzz
FUZZ_CORPUS  := tests/fuzz/corpus
# Inputs that found a bug. They are committed and replayed on every check.
# The working corpus is about twenty megabytes of libFuzzer's own data and is
# not committed, because it can be regenerated and a repository is not a
# cache.
FUZZ_REGRESS := tests/fuzz/regressions

# fuzz_sink.c holds a definition that all harnesses share. It is not a target.
FUZZ_SRC := $(filter-out tests/fuzz/fuzz_sink.c,$(sort $(wildcard tests/fuzz/fuzz_*.c)))
FUZZ_BIN := $(patsubst tests/fuzz/%.c,$(FUZZ_DIR)/%,$(FUZZ_SRC))

FUZZ_LIB_SRC := $(filter-out src/main.c,$(SRC))
FUZZ_LIB_OBJ := $(patsubst src/%.c,$(FUZZ_DIR)/obj/%.o,$(FUZZ_LIB_SRC))

# The library is instrumented for coverage but does not get libFuzzer's main.
# Only the target does. -O1, because -O2 folds away the length checks that are
# being tested. -fno-sanitize-recover, so that an overflow stops the run
# instead of being counted.
FUZZ_CPPFLAGS := -D_GNU_SOURCE -DLOGAGENT_VERSION='"$(VERSION)-fuzz"' -DLOGAGENT_HAVE_TLS=0 \
                 -DLOGAGENT_HAVE_H2=0 -Isrc -Itests/fuzz
FUZZ_CFLAGS   := -std=c2y -O1 -g -fno-omit-frame-pointer -fno-sanitize-recover=all
FUZZ_SAN_LIB  := -fsanitize=fuzzer-no-link,address,undefined
FUZZ_SAN_BIN  := -fsanitize=fuzzer,address,undefined

# -print_funcs=0 matters for speed. At its default of 2, libFuzzer
# symbolizes every newly covered function to print a "NEW_FUNC" line, and each
# one is a round trip to an external symbolizer process. On this tree that
# turned a 19 ms run of two thousand inputs into 98 seconds, all spent
# printing lines nobody reads. Coverage is still tracked. Only the message is
# gone.
#
# A target uses one process on one core for its whole run, so the targets run
# in parallel, as many as there are processors (FUZZ_JOBS). FUZZ_SECONDS is
# the time for each target, not a share of it. -O keeps each target's output
# together, in the order the targets finish.
FUZZ_NAMES := $(patsubst $(FUZZ_DIR)/fuzz_%,%,$(FUZZ_BIN))
FUZZ_JOBS  ?= $(NPROC)

fuzz: fuzz-build
	@command -v $(FUZZ_CC) >/dev/null || { echo "fuzz: no $(FUZZ_CC); skipping"; exit 0; }
	@$(MAKE) --no-print-directory -k -j$(FUZZ_JOBS) -Otarget \
	    $(addprefix fuzz-one-,$(if $(FUZZ_TARGET),$(FUZZ_TARGET),$(FUZZ_NAMES))) && \
	    echo "fuzz: nothing found"

fuzz-one-%:
	@name=$*; \
	mkdir -p $(FUZZ_CORPUS)/$$name $(FUZZ_REGRESS)/$$name; \
	if out=$$(ASAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) \
	          UBSAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) \
	          $(FUZZ_DIR)/fuzz_$$name $(FUZZ_CORPUS)/$$name $(FUZZ_REGRESS)/$$name \
	          -max_total_time=$(FUZZ_SECONDS) \
	          -max_len=65536 -print_funcs=0 -print_final_stats=1 \
	          -artifact_prefix=$(FUZZ_CORPUS)/$$name/ 2>&1); then \
	    printf 'fuzz: %-10s %s\n' "$$name" "$$(echo "$$out" | \
	        sed -nE 's/^#([0-9]+).*DONE.*cov: ([0-9]+).*corp: ([0-9]+).*/\1 execs, \2 edges, \3 inputs/p' | \
	        tail -1)"; \
	else \
	    printf 'fuzz: %-10s FOUND SOMETHING\n' "$$name"; \
	    echo "$$out" | tail -40; \
	    exit 1; \
	fi

# The compiler check is in the prerequisite list, not in the recipe. make
# builds prerequisites before it runs a recipe, so on a fresh checkout a check
# in the recipe would come too late. make would first try to build the
# objects with the missing compiler.
HAVE_FUZZ_CC := $(shell command -v $(FUZZ_CC) 2>/dev/null)

fuzz-build: $(if $(HAVE_FUZZ_CC),$(FUZZ_BIN))
	@$(if $(HAVE_FUZZ_CC),:,echo "fuzz: no $(FUZZ_CC); skipping")

$(FUZZ_DIR)/obj/%.o: src/%.c
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_LIB) -MMD -MP -c -o $@ $<

$(FUZZ_DIR)/%: tests/fuzz/%.c tests/fuzz/fuzz_sink.c $(FUZZ_LIB_OBJ)
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -o $@ \
	    $< tests/fuzz/fuzz_sink.c $(FUZZ_LIB_OBJ)

# The compressor's target decodes its output with the test harness's
# reference decoder. That is the only source outside the library it needs.
$(FUZZ_DIR)/fuzz_snappy: tests/fuzz/fuzz_snappy.c tests/fuzz/fuzz_sink.c tests/snappy_ref.c \
                         $(FUZZ_LIB_OBJ)
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -Itests -o $@ \
	    $< tests/fuzz/fuzz_sink.c tests/snappy_ref.c $(FUZZ_LIB_OBJ)

$(FUZZ_DIR)/fuzz_lz4: tests/fuzz/fuzz_lz4.c tests/fuzz/fuzz_sink.c tests/lz4_ref.c \
                      $(FUZZ_LIB_OBJ)
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -Itests -o $@ \
	    $< tests/fuzz/fuzz_sink.c tests/lz4_ref.c $(FUZZ_LIB_OBJ)

# The response framing is file-static and only the client calls it, so its
# target includes http.c instead of linking it. The target leaves http.o out
# of the link, because the included http.c also provides the client's other
# symbols that the rest of the library needs.
HTTP_OBJ := $(FUZZ_DIR)/obj/http.o

$(FUZZ_DIR)/fuzz_httpresp: tests/fuzz/fuzz_httpresp.c tests/fuzz/fuzz_sink.c src/http.c \
                           $(filter-out $(HTTP_OBJ),$(FUZZ_LIB_OBJ))
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -o $@ \
	    $< tests/fuzz/fuzz_sink.c $(filter-out $(HTTP_OBJ),$(FUZZ_LIB_OBJ))

# Reduces each target's working corpus to the inputs that add coverage
# (libFuzzer's -merge=1). The nightly workflow does this before it saves the
# corpus for the next night and for CI. A corpus that contains a finding is
# left alone, because the merge would drop the crash along with every other
# input that adds no coverage. Move a finding to tests/fuzz/regressions/
# first.
fuzz-merge: fuzz-build
	@test -n "$(HAVE_FUZZ_CC)" || { echo "fuzz-merge: no $(FUZZ_CC); skipping"; exit 0; }
	@set -e; for b in $(if $(FUZZ_TARGET),$(FUZZ_DIR)/fuzz_$(FUZZ_TARGET),$(FUZZ_BIN)); do \
	    name=$${b##*/fuzz_}; \
	    dir=$(FUZZ_CORPUS)/$$name; \
	    [ -d $$dir ] || continue; \
	    if find $$dir -name 'crash-*' -o -name 'leak-*' -o -name 'timeout-*' -o -name 'oom-*' \
	        | grep . >/dev/null; then \
	        echo "fuzz-merge: $$dir holds a finding; move it to $(FUZZ_REGRESS)/$$name first"; exit 1; \
	    fi; \
	    rm -rf $$dir.merge; mkdir -p $$dir.merge; \
	    out=$$($$b -merge=1 -max_len=65536 -print_funcs=0 $$dir.merge $$dir 2>&1) \
	        || { echo "$$out" | tail -40; rm -rf $$dir.merge; exit 1; }; \
	    before=$$(find $$dir -type f | wc -l); \
	    rm -rf $$dir; mv $$dir.merge $$dir; \
	    echo "fuzz-merge: $$name -- $$before input(s), $$(find $$dir -type f | wc -l) kept"; \
	done

# Replays the corpus and exits. There is no mutation and no time limit. Every
# kept input runs once. It is cheap enough for `devpod.sh check`, so that a
# crash found once is caught again without a new fuzzing run.
fuzz-regress: fuzz-build
	@test -n "$(HAVE_FUZZ_CC)" || { echo "fuzz-regress: no $(FUZZ_CC); skipping"; exit 0; }
	@$(MAKE) --no-print-directory -k -j$(FUZZ_JOBS) -Otarget \
	    $(addprefix fuzz-replay-,$(FUZZ_NAMES)) && \
	    echo "fuzz-regress: clean"

fuzz-replay-%:
	@name=$*; dirs=""; \
	[ -d $(FUZZ_REGRESS)/$$name ] && dirs="$$dirs $(FUZZ_REGRESS)/$$name"; \
	[ -d $(FUZZ_CORPUS)/$$name ] && dirs="$$dirs $(FUZZ_CORPUS)/$$name"; \
	[ -n "$$dirs" ] || exit 0; \
	out=$$(ASAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) $(FUZZ_DIR)/fuzz_$$name -runs=0 \
	       -print_funcs=0 $$dirs 2>&1) || { echo "$$out" | tail -40; exit 1; }; \
	echo "fuzz-regress: $$name -- $$(find $$dirs -type f | wc -l) input(s) replayed"

DEP += $(FUZZ_LIB_OBJ:.o=.d)

# ----------------------------------------------------------------- runtime --

# Valgrind finds what the sanitizers miss: uninitialized reads, which ASan
# does not see, and leaks with a full allocation trace instead of a summary.
# It is about twenty times slower, so it runs the unit tests and not the
# integration suite, which mostly waits anyway.
VALGRIND ?= valgrind
# Measures the redactor's cost per line in nanoseconds, at the release
# optimization level. Built from sources instead of $(OBJ_LIB), so that a
# sanitizer build directory cannot give it instrumented objects.
bench-redact: tests/bench/bench_redact.c src/redact.c src/util.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_redact $^
	$(BUILD)/bench_redact

# Measures the compressor that the OTLP sink applies to every request. Built
# from sources like bench-redact, so that it is measured on its own and not
# with whatever a build directory contains.
bench-gzip: tests/bench/bench_gzip.c src/deflate.c src/util.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_gzip $^
	$(BUILD)/bench_gzip

# Measures the cost of protobuf length prefixes. Built from sources like
# bench-redact, for the same reason.
bench-proto: tests/bench/bench_proto.c src/proto.c src/util.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_proto $^
	$(BUILD)/bench_proto

# Links the integration stub, which is the only real HTTP/2 server in this
# tree. It is not a test. It reports a number and checks nothing.
bench-grpc: tests/bench/bench_grpc.c tests/integration/itlib.c $(OBJ_LIB) $(MBEDTLS_OBJ) \
            $(NGHTTP2_OBJ)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(filter-out -Wcast-qual,$(CFLAGS)) -Itests -o $(BUILD)/bench_grpc $^ \
	    $(LDLIBS)
	$(BUILD)/bench_grpc

# Runs one line of every supported format through its parser. It links the
# build's own objects, so run it from a plain build, not an ASAN one.
bench-text: tests/bench/bench_text.c $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(LDFLAGS) -o $(BUILD)/bench_text $< \
	    $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ) $(LDLIBS)
	$(BUILD)/bench_text

valgrind: $(UNIT_BIN)
	@command -v $(VALGRIND) >/dev/null || { echo "valgrind: not installed; skipping"; exit 0; }
	@# Inside a container the descriptor limit is often a billion. valgrind
	@# preallocates for that limit and fails with "Private file creation
	@# failed". Lowering it for this one process is safe, because the unit
	@# tests open only a few files.
	@# All leak kinds count, not only definite ones. "Still reachable" is
	@# a leak in a daemon that frees what it owns at shutdown. This one
	@# does, so there is no reason to accept any.
	@#
	@# --track-fds catches a descriptor left open. A log agent opens a file
	@# per container, so this is the leak that takes a node down.
	@#
	@# The sandbox test forks a child and applies the sandbox there. Under
	@# valgrind the sandbox cannot be applied, because valgrind does not
	@# support Landlock or seccomp. The child exits with _exit and still
	@# holds what it inherited: the parent's live heap and descriptors.
	@# That is not a leak, so valgrind does not report it. The child's exit
	@# status would still count it, so the test reads the child's result
	@# from a pipe.
	@#
	@# Each suite runs as a new start of the unit binary
	@# (tests/unit/main.c). valgrind follows into each one, so each suite
	@# is checked at its own exit. It does not follow into what a test runs
	@# through system(), because a shell and rm are not this program.
	ulimit -n 1024 2>/dev/null || true; \
	$(VALGRIND) --error-exitcode=1 --leak-check=full --show-leak-kinds=all \
	    --errors-for-leak-kinds=all --track-origins=yes --track-fds=yes \
	    --child-silent-after-fork=yes \
	    --trace-children=yes --trace-children-skip='/bin/*,/sbin/*,/usr/*' \
	    --num-callers=40 --expensive-definedness-checks=yes \
	    --partial-loads-ok=no $(UNIT_BIN)

# The lifecycle drill: one agent runs under valgrind through a sequence of
# configuration changes. Each suite covers one configuration. This drill
# covers the changes between them, where a table is rebuilt and the old one
# can leak.
leakdrill: $(BIN)
	@command -v $(VALGRIND) >/dev/null || { echo "leakdrill: valgrind not installed; skipping"; exit 0; }
	sh scripts/leakdrill.sh $(BIN)

# Release: fully static musl binaries for both architectures, cross-compiled
# with the toolchain image's clang (deploy/dev/toolchain/Containerfile) on any
# machine. The image contains each target's Alpine sysroot next to the
# compiler, so `scripts/devpod.sh run make static` builds both. Containerfile
# does the same for the image it ships.
static: static-amd64 static-arm64

# The cross-compiler: clang with the target and the path to the target's
# libc. lld links, because the distribution's ld supports only its own
# architecture. The runtime library is libgcc from the sysroot, which Alpine's
# own GCC also links natively. There is no unwinder, because C does not throw
# exceptions.
SYSROOT_DIR ?= /opt/sysroot
cross-cc = $(CLANG) --target=$(1)-alpine-linux-musl \
           --sysroot=$(SYSROOT_DIR)/$(1)-alpine-linux-musl
CROSS_LDFLAGS := -static-pie -s -fuse-ld=lld -rtlib=libgcc --unwindlib=none \
                 -Wl,-z,pack-relative-relocs

# -s strips the release binaries. Debug information is about ten times
# larger than the code and is never copied into the FROM scratch image.
# RELEASE_OPT is a variable, not a literal, so that both architectures are
# compiled the same way. With different optimization levels, a bug could
# show up in one release binary and not in the other. No -g, because these
# link with -s. The LTO is clang's thin LTO, through lld.
#
# The release binaries also have no unwind tables, neither ours nor the
# libraries' (LIB_CFLAGS). The tables are a hundred kilobytes that only a
# debugger or a stack-walking profiler reads. Nothing in the process reads
# them, because no unwinder is linked, and with -s there are no symbols to
# name the frames anyway. The builds that profile set their own RELEASE_OPT
# and CROSS_LDFLAGS (scripts/allocdrill.sh).
# -z pack-relative-relocs stores the relocations that a position-independent
# binary applies to itself at startup as a bitmap (RELR), which musl's
# static-pie start code reads. This saves 30 KB, because the old format used
# 24 bytes per relocated pointer.
NO_UNWIND   := -fno-asynchronous-unwind-tables -fno-unwind-tables
RELEASE_OPT ?= -O3 $(LTO) $(NO_UNWIND)
# The flags that every release build passes down, so that a static binary
# and the unit suite built next to it in the same directory are compiled the
# same way.
RELEASE_MAKE = CFLAGS="$(RELEASE_OPT)" LDFLAGS="$(CROSS_LDFLAGS)" LIB_CFLAGS="$(NO_UNWIND)"

# -static-pie: self-contained, with no interpreter and no shared objects
# (Containerfile checks this), and loaded at a random address.
static-amd64: musl-is-x86_64
	$(MAKE) BUILD=$(BUILD)/amd64 CC="$(call cross-cc,x86_64)" $(RELEASE_MAKE) all

static-arm64: musl-is-aarch64
	$(MAKE) BUILD=$(BUILD)/arm64 CC="$(call cross-cc,aarch64)" $(RELEASE_MAKE) all

# A release binary contains the sysroot's musl, and third_party/musl/VERSION
# names its version. scripts/vendored-sbom.sh uses that file to describe the
# binary to a vulnerability scanner. If the sysroot has a different musl
# version, the release build stops until the file is updated.
musl-is-%:
	@want=$$(cat third_party/musl/VERSION); \
	got=$$(strings -a $(SYSROOT_DIR)/$*-alpine-linux-musl/usr/lib/libc.a | \
	       grep -x -E '[0-9]+\.[0-9]+\.[0-9]+' | sort -u | tr '\n' ' '); \
	[ "$$got" = "$$want " ] || { \
	    echo "musl in $(SYSROOT_DIR)/$*-alpine-linux-musl is '$$got', third_party/musl/VERSION says '$$want'" >&2; \
	    exit 1; }

# Builds the unit suite like a release binary, for either architecture, and
# runs it. `make test` runs it only for the builder's own architecture, and
# some code is specific to one processor. For example, the gzip checksum is
# one instruction on arm64 and uses carry-less multiplication on x86-64.
# Without these targets, the code for the other architecture would be
# compiled and shipped but never run. Needs a kernel that can run the other
# architecture's binaries (binfmt_misc with an emulator, which podman's
# machine and Docker Desktop both set up). Takes about ten seconds under
# emulation.
test-amd64:
	$(MAKE) BUILD=$(BUILD)/amd64 CC="$(call cross-cc,x86_64)" $(RELEASE_MAKE) test

test-arm64:
	$(MAKE) BUILD=$(BUILD)/arm64 CC="$(call cross-cc,aarch64)" $(RELEASE_MAKE) test

# The build without HTTP/2, which no other target compiles. It builds the
# agent and both test suites, and runs the unit suite, in a directory of its
# own. H2=0 leaves out nghttp2 and with it gRPC, and the rest must build
# without the test code that uses them.
test-noh2:
	$(MAKE) BUILD=$(BUILD)/noh2 H2=0 $(BUILD)/noh2/logagent $(BUILD)/noh2/itest test

clean:
	rm -rf $(BUILD)

-include $(DEP)
-include $(ANALYZE_DEP)
