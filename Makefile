# logagent -- lightweight Kubernetes-native log agent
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
#   make static          cross-build static musl binaries for amd64 + arm64 (in the toolchain image)
#   make TLS=0           build without TLS (https sinks then refuse to start)
#   make clean

# What a build calls itself: the release it follows, from release-please's
# manifest, marked -dev. A release is built with its own -- `make
# VERSION=1.2.3`, which .github/workflows/release.yml passes from the tag.
VERSION  := $(shell sed -nE 's/^ *"\.": *"([^"]+)".*/\1/p' .release-please-manifest.json)-dev
# clang builds everything: the agent, the tests, the fuzzers and the release
# binaries. GCC is in the toolchain image for one thing, its analyzer, which
# `make analyze` runs beside clang's; see GCC below. Assigned on make's own
# default rather than with ?=, which would see the built-in CC as already set
# and leave it at `cc`; the environment and the command line still win.
ifeq ($(origin CC),default)
  CC := clang
endif

# The build directory carries the mode, because the objects in it do. Nothing
# else in a build rule mentions ASAN, UBSAN or TLS -- they only change flags --
# so a shared directory let `make ASAN=1 test` find yesterday's uninstrumented
# objects up to date and run them, reporting a clean sanitizer pass on code no
# sanitizer had ever seen. The cross-builds already worked this way.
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

# TLS comes from a vendored Mbed TLS, which is two trees: the TLS and X.509
# library, and under tf-psa-crypto the cryptography it sits on. Each has a
# configuration of ours beside the tree -- third_party/logagent_mbedtls_config.h
# and logagent_crypto_config.h. They are built with their own flags: our
# warning set is tuned for code we wrote and maintain, and turning a
# third-party library's style choices into build errors would just mean
# patching it on every upgrade.
TLS            ?= 1
MBEDTLS_DIR    := third_party/mbedtls
MBEDTLS_CRYPTO := $(MBEDTLS_DIR)/tf-psa-crypto

# HTTP/2 comes from a vendored nghttp2, which the Cloud Logging sink's gRPC
# transport speaks. Built the same way and for the same reason as mbedTLS
# above -- its own flags, its headers behind -isystem -- with one addition:
# HAVE_CONFIG_H is deliberately left undefined, so nghttp2_net.h takes its
# "no generated config" branch and the library builds from the release
# tarball's sources alone, with no autotools step to reproduce.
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
  # Every source file of both trees, as upstream's own build takes them: the
  # directories are the list. Objects keep their path under the tree, since
  # nothing promises two of these directories will never share a file name.
  MBEDTLS_SRC := $(sort $(wildcard $(MBEDTLS_DIR)/library/*.c \
                                   $(MBEDTLS_CRYPTO)/core/*.c \
                                   $(MBEDTLS_CRYPTO)/drivers/builtin/src/*.c \
                                   $(MBEDTLS_CRYPTO)/extras/*.c \
                                   $(MBEDTLS_CRYPTO)/platform/*.c \
                                   $(MBEDTLS_CRYPTO)/utilities/*.c))
  MBEDTLS_OBJ := $(patsubst $(MBEDTLS_DIR)/%.c,$(BUILD)/mbedtls/%.o,$(MBEDTLS_SRC))
  # What the library's own sources include from each other and nobody else
  # may: the directories upstream keeps private.
  MBEDTLS_PRIVATE := -I$(MBEDTLS_DIR)/library -I$(MBEDTLS_CRYPTO)/core \
                     -I$(MBEDTLS_CRYPTO)/drivers/builtin/src -I$(MBEDTLS_CRYPTO)/dispatch \
                     -I$(MBEDTLS_CRYPTO)/extras -I$(MBEDTLS_CRYPTO)/platform \
                     -I$(MBEDTLS_CRYPTO)/utilities
  # -isystem, not -I: a vendored library's headers are not ours to keep warning
  # clean, and with -I every one of its declarations is a -Wredundant-decls or
  # a -Wundef we would have to suppress by hand.
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=1 -isystem $(MBEDTLS_DIR)/include \
                 -isystem $(MBEDTLS_CRYPTO)/include \
                 -isystem $(MBEDTLS_CRYPTO)/drivers/builtin/include \
                 -isystem $(MBEDTLS_CRYPTO)/drivers/pqcp/include -isystem third_party \
                 -DMBEDTLS_CONFIG_FILE='"logagent_mbedtls_config.h"' \
                 -DTF_PSA_CRYPTO_CONFIG_FILE='"logagent_crypto_config.h"'
  DEP         += $(MBEDTLS_OBJ:.o=.d)
else
  # Defined either way, not defined-or-absent: the code tests it with #if, and
  # -Wundef is right that a build whose behaviour turns on a macro nobody
  # defined is one typo away from silently taking the wrong branch.
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=0
endif

ifeq ($(H2),1)
  # Less one, built from third_party/logagent_nghttp2_hd.c instead: the HPACK
  # coder, with the longest header field it decodes raised to ours.
  NGHTTP2_SRC := $(filter-out $(NGHTTP2_DIR)/lib/nghttp2_hd.c,$(sort $(wildcard $(NGHTTP2_DIR)/lib/*.c)))
  NGHTTP2_OBJ := $(patsubst $(NGHTTP2_DIR)/lib/%.c,$(BUILD)/nghttp2/%.o,$(NGHTTP2_SRC)) \
                 $(BUILD)/nghttp2/logagent_nghttp2_hd.o
  CPPFLAGS    += -DLOGAGENT_HAVE_H2=1 -isystem $(NGHTTP2_DIR)/lib/includes
  DEP         += $(NGHTTP2_OBJ:.o=.d)
else
  CPPFLAGS    += -DLOGAGENT_HAVE_H2=0
endif

# The warning set, in a variable because the cross-builds at the bottom need
# exactly the same one: a flag that applies only to the host build is a flag
# that finds problems on a workstation and not in the release.
#
# The two expensive-looking ones, -Wconversion and -Wsign-conversion, are free
# here -- this code already writes out every narrowing conversion as a cast, so
# they were silent from the day they were switched on. Keeping them on is what
# makes that stay true.
WARNINGS := -Wall -Wextra -Wshadow -Wstrict-prototypes -Wmissing-prototypes \
            -Wmissing-variable-declarations -Wpointer-arith -Wwrite-strings -Wvla \
            -Wformat=2 -Wconversion -Wsign-conversion -Wcast-qual -Wdouble-promotion \
            -Wold-style-definition -Wnull-dereference -Walloca \
            -Wundef -Wredundant-decls -Wunused-macros -Wfloat-equal -Wstack-protector \
            -Wimplicit-fallthrough

# Warnings only one of the two frontends has. clang builds, so GCC's extras
# reach only its analyzer pass; asking clang for them would produce a warning
# about the warning and nothing else.
#
# -Wno-deprecated-octal-literals: C2y deprecates octal literals without the
# 0o prefix, and under -std=c2y clang reports each one -- including every
# O_CLOEXEC and O_NONBLOCK that musl's headers spell that way, forty times a
# static build, in the sysroot's musl rather than in this tree. The octal
# this tree writes itself is the tests' mkdir and open modes, and those carry
# the 0o prefix.
WARNINGS_GCC   := -Wformat-signedness -Wcast-align=strict -Wduplicated-cond \
                  -Wduplicated-branches -Wlogical-op -Wtrampolines \
                  -Wstringop-overflow=4 -Wimplicit-fallthrough=5 -Wshift-overflow=2
WARNINGS_CLANG := -Wcast-align -Wcomma -Wloop-analysis -Wshadow-all -Wshift-overflow \
                  -Wno-deprecated-octal-literals

# The toolchain image installs its LLVM under /usr/lib/llvm-<major>, the
# layout apt.llvm.org uses, and a machine with a distribution LLVM beside it
# would have that one's unversioned names in PATH. The analyzers are the
# reason to care: every LLVM release moves checks out of "experimental", and
# running an older clang means finding this year's bugs with last year's
# tools.
#
# Highest version wins, sort -V so that 9 does not beat 24, and the
# unversioned binary as the fallback for a machine with a normal install.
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

# Link-time optimisation, spelled the way each compiler wants it. `auto` lets
# GCC pick the parallelism; thin is the only LTO worth having from clang, which
# is what builds everything here.
ifeq ($(IS_CLANG),0)
  LTO := -flto=auto
else
  LTO := -flto=thin
  # Thin LTO hands the linker bitcode, which lld reads and GNU ld does not
  # without a plugin the toolchain image does not build.
  override LDFLAGS += -fuse-ld=lld
endif

# -O3 and thin LTO. Measured on scripts/allocdrill.sh over 1.6M lines with
# clang 24: -O2 and -O3 are the same to within the drill's repeatability,
# 0.45s of CPU either way with RSS unchanged, and -O3 is one percent more
# code. The LTO is what pays -- this agent is thirty-odd translation units
# that call each other constantly, and nothing could be inlined across them
# before it -- and it was worth about 5% when it came in.
#
# What is deliberately absent is -march. The obvious next step is not one: on
# this workload -mcpu=native measured as no change at all, because the hot
# paths are libc's string functions -- already dispatched at runtime to the
# best version for the actual CPU -- and byte-serial parsing the vectoriser
# does not touch. It would also be wrong in an image: the binary is built once
# and runs on whatever nodes exist, and one older than the builder gets SIGILL
# rather than a slowdown.
CFLAGS   ?= -O3 -g $(LTO)

# -ffunction-sections and -fdata-sections give every function and object its
# own section, which is what lets --gc-sections below drop the ones nothing
# reaches. Worth tens of kilobytes of .text on the static binary -- mostly
# inside Mbed TLS, whose unused algorithms are already off in the two
# configuration headers beside it but which still carries functions no client
# path calls.
#
# -std=c2y, and what that means here. Every compiler that reads this tree
# comes out of one image, deploy/dev/toolchain/Containerfile: LLVM's main,
# whose clang builds and tests it, analyses it and cross-compiles both
# release binaries; GCC's master, for its analyzer; and cppcheck's main.
# Each is pinned to a commit there, so what C2y is has one
# answer per pin, and moving the pins is how the floor moves. What the tree
# uses of it: _Countof for every array length, the 0o prefix on octal, and
# C23's #embed for the PEM bundle in src/cacerts.pem. cppcheck reads the
# dialect but its preprocessor knows neither: it takes _Countof for a
# function it has not seen and #embed for an empty initializer, and both are
# enough for what it is asked.
#
# override, so that the warning set survives a CFLAGS given on the command line
# -- including the one the cross-builds below pass to pick a different -O.
override CFLAGS += -std=c2y $(WARNINGS) -fno-common -ffunction-sections -fdata-sections

# `override` again, and not optional: CFLAGS carries an override origin from the
# line above, and GNU make ignores an ordinary assignment to such a variable.
# Written as plain `CFLAGS :=`, these two blocks parse, run, and quietly produce
# a build with no sanitiser in it.
ifeq ($(ASAN),1)
  # -fno-sanitize-recover: a sanitiser that reports and carries on turns a
  # failure into a line in a log nobody greps. Failing the run is what makes it
  # a test.
  #
  # -fsanitize-address-use-after-scope catches a pointer to a block-scoped
  # local outliving its block, which is exactly the shape of half the
  # borrowed-pointer rules in this tree.
  override CFLAGS := $(filter-out -O2 -O3 -flto=%,$(CFLAGS)) -O1 -fno-omit-frame-pointer \
                     -fsanitize=address,undefined -fno-sanitize-recover=all \
                     -fsanitize-address-use-after-scope
  override LDFLAGS += -fsanitize=address,undefined
endif
ifeq ($(UBSAN),1)
  override CFLAGS += -fsanitize=undefined -fno-sanitize-recover=all
  override LDFLAGS += -fsanitize=undefined
endif
# ThreadSanitizer. The agent is one event loop on one thread and one more
# thread that looks names up (src/resolver.c); this is the build that watches
# what the two share: an access to the same memory from both with no lock
# held in common, a lock taken in two orders. A build of its own, since its
# runtime and AddressSanitizer's each lay out the address space for
# themselves. Our sources only: the vendored libraries are called from the
# loop's thread alone.
ifeq ($(TSAN),1)
  ifeq ($(ASAN),1)
    $(error TSAN=1 and ASAN=1 are two builds: each runtime wants the address space to itself)
  endif
  override CFLAGS := $(filter-out -O2 -O3 -flto=%,$(CFLAGS)) -O1 -fno-omit-frame-pointer \
                     -fsanitize=thread
  override LDFLAGS += -fsanitize=thread
endif

# The modules no log line passes through, compiled for size: startup and the
# configuration, the sandbox, the apiserver and control-plane clients, the
# control plane's server, page and stores, and the metrics listener. They are
# over a third of our code, run when something changes rather than when a
# line is read, and -Oz takes 70 to 85 KB off the static binary. What it costs
# a line was measured three ways under callgrind -- allocdrill.sh's bare and
# SHAPE=gke columns, the bare one again with twice the lines, and
# trickledrill.sh, where each pass of the loop reads a line or a few -- and is
# nothing beyond startup's few thousand instructions. Not on the list: what a
# line does pass through, and memstat.c, whose wrappers sit around every
# allocation and free; metrics.c is small and stays with it.
#
# Not under ASan, whose -O1 is chosen for its reports.
SIZE_MODULES := config yaml main sandbox cpui cpstore cpserver cpclient lcstore \
                k8s podcache gcemeta server cpustat
ifneq ($(ASAN),1)
$(patsubst %,$(BUILD)/%.o,$(SIZE_MODULES)): override CFLAGS += -Oz
endif

# What the sanitiser runtimes are told, for every target that runs an
# instrumented binary. Each of these is off by default and each is a class of
# bug this codebase can have:
#
#   detect_leaks            the whole point of running it here
#   detect_stack_use_after_return   a returned pointer into a dead frame, which
#                           is the failure mode the "borrowed, and invalid once
#                           the call returns" comments in this tree describe
#   strict_string_checks    str* functions reading past a terminator
#   check_initialization_order / strict_init_order   a static read before its
#                           translation unit ran, which is silent and platform
#                           dependent
#   detect_invalid_pointer_pairs=2  comparing or subtracting pointers into
#                           different objects, which the ring and buffer
#                           arithmetic could get wrong
#   abort_on_error          a core rather than an exit code, so a failure in a
#                           spawned agent leaves something to look at
#
# max_leaks is left unset: a run that leaks in fifty places should say so fifty
# times rather than the first ten.
ASAN_RUNTIME_OPTIONS := detect_leaks=1:detect_stack_use_after_return=1:\
strict_string_checks=1:check_initialization_order=1:strict_init_order=1:\
detect_invalid_pointer_pairs=2:halt_on_error=1:print_stats=0:\
allocator_may_return_null=0
UBSAN_RUNTIME_OPTIONS := print_stacktrace=1:halt_on_error=1
# The first report ends the process, as a core: a spawned agent that raced
# is then a scenario that failed. second_deadlock_stack names both places of
# a lock order that was taken both ways.
TSAN_RUNTIME_OPTIONS := halt_on_error=1:abort_on_error=1:second_deadlock_stack=1
SAN_ENV := ASAN_OPTIONS='$(ASAN_RUNTIME_OPTIONS)' UBSAN_OPTIONS='$(UBSAN_RUNTIME_OPTIONS)' \
           TSAN_OPTIONS='$(TSAN_RUNTIME_OPTIONS)'

# Counting the agent's own allocations means getting in front of them, which
# the linker will do: every reference from our objects to malloc becomes a
# reference to __wrap_malloc, and __real_malloc is the original. Only our
# objects -- libc's internal calls are not redirected, which is why strdup is
# wrapped separately from the malloc it makes inside libc.
#
# The define and the flags have to agree: src/memstat.c compiles the wrappers
# only when told the link is wrapping, because __real_malloc is an undefined
# symbol otherwise.
comma       := ,
WRAP_SYMS   := malloc calloc realloc free strdup strndup
WRAP_LDFLAGS := $(addprefix -Wl$(comma)--wrap=,$(WRAP_SYMS))
# One switch for both halves, because they must agree: a link without the
# wrap flags cannot resolve __real_malloc. WRAP=0 leaves the allocator
# unwrapped: memstat.c compiles its not-counting fallback and the allocation
# gauges read zero. The static images count too, at a price measured on the
# musl build as 0.7% of a Loki run's instructions -- a call layer and two
# increments around each of the allocation and the free a line costs; a
# byte count on top of it, through malloc_usable_size, measured 4% and is
# not done. `override` because the static targets pass LDFLAGS on the
# command line, which would otherwise replace rather than add.
WRAP ?= 1
ifeq ($(WRAP),1)
  # The compiler knows malloc, calloc, realloc and free, and among what it
  # knows is that they touch no memory the program can see -- so a read of
  # a counter before an allocation and one after it are the same read, and
  # it keeps the first. With the allocator wrapped, every one of those calls
  # writes memstat.c's counters, and the knowledge is wrong; the linker only
  # renames the calls after the optimiser has acted on it. So they are not
  # builtins in this build, which costs the few folds that knowledge buys
  # and nothing the agent does.
  override CFLAGS += -DLOGAGENT_WRAP_MALLOC -fno-builtin-malloc -fno-builtin-calloc \
                     -fno-builtin-realloc -fno-builtin-free
  override LDFLAGS += $(WRAP_LDFLAGS)
endif

# Records are sealed by src/aesgcm.c where it can, in front of the library's
# own AEAD driver: see __wrap_mbedtls_psa_aead_encrypt in src/conn.c. The
# driver is called from another of the library's objects, which is what lets
# the link redirect the call. The define and the flag agree for the reason
# WRAP's do: the wrapper names __real_mbedtls_psa_aead_encrypt, which only
# the wrapping link defines. `override` for the same reason as there, since
# the static targets pass LDFLAGS on the command line.
ifeq ($(TLS),1)
  AEAD_WRAP := -Wl,--wrap=mbedtls_psa_aead_encrypt
  override CPPFLAGS += -DLOGAGENT_WRAP_AEAD
  override LDFLAGS += $(AEAD_WRAP)
endif

# Drops every section nothing references, which is only possible because the
# objects were compiled one section per function. See the CFLAGS above.
override LDFLAGS += -Wl,--gc-sections

# What the loader relocates is read-only once it has (relro), and it binds
# every symbol when the program starts rather than at its first call (now),
# so that the table of bound addresses is part of what becomes read-only.
# The static binaries have no loader: main() protects theirs. What a built
# binary ended up with is scripts/hardening-check.sh's to say.
override LDFLAGS += -Wl,-z,relro,-z,now

# c11, where our own sources are c23: these are upstream's files, built here
# but not maintained here, and the standard they are written against is
# upstream's decision. A newer one buys them nothing and can only turn some
# future release's idiom -- an identifier named `bool`, a K&R declaration --
# into a build failure in code we would then have to patch rather than update.
#
# -Os: neither library is on the path a log line takes. What they do per line
# is nothing -- the records are sealed by src/aesgcm.c -- and what they do per
# connection is the handshake, where -Os costs about two million instructions
# once against a connection kept for hours, and the binary is 40 to 65 KB
# smaller (tools/perf/bench/size/variants.sh; allocdrill's SHAPE=gke TLS=1
# column under callgrind, cgdiff.sh for where the difference sits). -Oz was
# measured too and is not free: half a percent of that column.
MBEDTLS_CFLAGS ?= -Os -std=c11 -Wall -fno-common
# Appended after the sanitiser block below rewrites the variable, and with
# override so that a command-line MBEDTLS_CFLAGS still gets them: the dead code
# --gc-sections removes is mostly in here, and it can only remove what was
# compiled into its own section. LIB_CFLAGS is what the release builds add to
# both libraries (see static-amd64).
ifeq ($(ASAN),1)
  # AddressSanitizer, yes: a buffer bug inside a TLS library is exactly the
  # kind we want to hear about. UBSan, no: the bignum code wraps unsigned
  # arithmetic on purpose and -fno-sanitize-recover would abort on it.
  MBEDTLS_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer -fsanitize=address
endif
override MBEDTLS_CFLAGS += -ffunction-sections -fdata-sections $(LIB_CFLAGS)

NGHTTP2_CFLAGS ?= -Os -std=c11 -Wall -fno-common
ifeq ($(ASAN),1)
  # Same split as mbedTLS: ASan over a protocol library's buffer arithmetic is
  # exactly what we want to hear about, and the library is ours to build but
  # not to fix, so its style is not a build error here.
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

# The development cluster's log line generator, deploy/dev/loggen: one file
# and none of the agent's. Built with the agent because it is run the way the
# development agents are, out of this tree, so that a node's build/loggen is
# as current as its build/logagent; and under the agent's warnings.
#
# Linked by the linker and for the target the agent is, and with none of what
# the agent's own link wraps: a cross build's compiler driver reaches for the
# distribution's ld, which knows one architecture.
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

# The two configuration headers reach the compiler through -isystem, and a
# header found there is one -MMD leaves out of the dependency file. Unnamed
# here, an edit to either rebuilds nothing: the library keeps the options it
# was last compiled with, and the binary goes on behaving as it did.
$(MBEDTLS_OBJ) $(BUILD)/conn.o $(BUILD)/tests/unit/test_cacerts.o \
    $(BUILD)/tests/unit/test_tlscrypto.o: \
    third_party/logagent_mbedtls_config.h third_party/logagent_crypto_config.h

# The four platform facts nghttp2's sources ask about, answered directly
# rather than through a generated config.h. There are exactly four -- the
# library tests HAVE_ARPA_INET_H, HAVE_NETINET_IN_H, HAVE_CLOCK_GETTIME,
# HAVE_DECL_CLOCK_MONOTONIC and two Windows ones -- and this is a Linux-only
# agent, so answering them here is shorter and more honest than reproducing
# an autotools step. Not passed through CPPFLAGS: they are true of nghttp2's
# build, not of ours.
NGHTTP2_DEFS := -DHAVE_ARPA_INET_H=1 -DHAVE_NETINET_IN_H=1 \
                -DHAVE_CLOCK_GETTIME=1 -DHAVE_DECL_CLOCK_MONOTONIC=1

$(BUILD)/nghttp2/%.o: $(NGHTTP2_DIR)/lib/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(NGHTTP2_DEFS) -I$(NGHTTP2_DIR)/lib $(NGHTTP2_CFLAGS) -c -o $@ $<

$(BUILD)/nghttp2/logagent_nghttp2_hd.o: third_party/logagent_nghttp2_hd.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(NGHTTP2_DEFS) -I$(NGHTTP2_DIR)/lib $(NGHTTP2_CFLAGS) -c -o $@ $<

# The tests build with the same warnings as the code, minus one. -Wcast-qual
# is unusable here: execv takes `char *const argv[]`, so every command an
# integration case spawns is a row of string literals cast to char *, and a
# fabricated pod_identity is const-incorrect by construction because the real
# one owns strings it later frees. Both are the test's business, not a defect.
TEST_CFLAGS := $(filter-out -Wcast-qual,$(CFLAGS))

$(BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(TEST_CFLAGS) -Itests -c -o $@ $<

# The unit tests link src/memstat.c built once more, with allocation failures
# on demand (see memstat.h), and src/mono.c with a clock they can stop (see
# mono.h); the agent's own build has neither.
UNIT_LIB := $(filter-out $(BUILD)/memstat.o $(BUILD)/mono.o,$(OBJ_LIB)) \
            $(BUILD)/tests/memstat_faults.o $(BUILD)/tests/mono_fake.o

$(BUILD)/tests/memstat_faults.o: src/memstat.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DLOGAGENT_ALLOC_FAULTS -c -o $@ $<

$(BUILD)/tests/mono_fake.o: src/mono.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DLOGAGENT_MONO_FAKE -c -o $@ $<

# And they stand before one call of the C library's: the watcher's suite
# refuses inotify watches with the error a test names (test_watcher.c).
# Wrapped by the linker, and not defined over the library's own: a static
# libc has the call in one object with the rest of inotify, which the
# watcher's other calls bring in.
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
	@# The options reach the spawned agents through the environment, which
	@# is the only channel there is: the harness execs the binary directly.
	$(SAN_ENV) $(ITEST_BIN) $(BIN)

# ------------------------------------------------------------------ analyze --
#
# Static analysis, run on demand rather than on every build: a cold pass is a
# minute of CPU, and a check nobody can afford to run is a check nobody runs.
# Which is why every analyzer below leaves a stamp per file: a warm `make
# analyze` re-examines what changed and nothing else, and the target
# parallelizes itself -- no -j to remember.
#
# The rule is that `make analyze` is clean before a release. Everything here is
# a real finding or a suppression with a reason next to it -- an analyzer with
# a backlog of known-noise reports the same as an analyzer with a new bug.
ANALYZE_DIR   := $(BUILD)/analyze
ANALYZE_GCC   := $(patsubst src/%.c,$(ANALYZE_DIR)/%.gcc,$(SRC))
ANALYZE_CLANG := $(patsubst src/%.c,$(ANALYZE_DIR)/%.clang,$(SRC))
ANALYZE_TIDY  := $(patsubst src/%.c,$(ANALYZE_DIR)/%.tidy,$(SRC))

# CPPFLAGS carries -MMD for the build's own objects, whose dependency file is
# derived from -o -- which is /dev/null here. Strip it and have each stamp say
# where its dependency file goes instead: the .d files are what lets a header
# edit re-analyze exactly the files that include it.
ANALYZE_CPPFLAGS := $(filter-out -MMD -MP,$(CPPFLAGS))
ANALYZE_DEP := $(ANALYZE_GCC:.gcc=.gcc.d) $(ANALYZE_CLANG:.clang=.clang.d) \
               $(ANALYZE_TIDY:.tidy=.tidy.d)

# Recursive on purpose: the analyzers are independent and everything under
# them is a per-file rule, so one -j here is the whole difference between a
# serial minute and a busy machine. NPROC is the processors there are to run
# on, a container's CPU limit included (scripts/cpus.sh), which nproc is not.
NPROC := $(shell sh scripts/cpus.sh 2>/dev/null || echo 4)
analyze:
	@$(MAKE) --no-print-directory -j$(NPROC) analyze-all

analyze-all: analyze-gcc analyze-clang analyze-cppcheck analyze-tidy

# GCC's own analyzer: path-sensitive and interprocedural, so it reasons about
# what a caller did rather than one function at a time.
#
# -Werror on purpose: a finding that does not fail the target is a finding
# somebody scrolls past.
analyze-gcc: $(ANALYZE_GCC)
	@echo "analyze-gcc: clean"

$(ANALYZE_DIR)/%.gcc: src/%.c
	@mkdir -p $(@D)
	$(GCC) $(ANALYZE_CPPFLAGS) $(GCC_ANALYZE_FLAGS) -MMD -MP -MF $(@:.gcc=.gcc.d) -MT $@ \
	    -fanalyzer -Werror -c -o /dev/null $<
	@touch $@

# A second frontend, run twice over each file: once as the clang static
# analyzer, once as a compile at the same warning level GCC uses. clang
# disagrees with GCC often enough to be worth the minute -- it is the one that
# knows a "fall through" comment is not an annotation.
#
# -analyzer-werror, because --analyze reports its findings and exits zero
# regardless: without it the target prints a division-by-zero report and then
# says it is clean.
CLANG_ANALYZE_FLAGS := $(ANALYZE_CPPFLAGS) -std=c2y -O2 $(WARNINGS_CLANG) \
                       $(filter-out $(WARNINGS_GCC),$(WARNINGS))

# GCC's analyzer runs at the warning level GCC would build with, which, since
# clang builds, is spelled nowhere else: the shared set plus GCC's extras,
# minus clang's. At -O3, the level the tree is built at: what the analyzer
# can see follows the inlining, and at -O2 it reports a leak in the Loki
# sink's label loop whose frees it can see one level up.
# LOGAGENT_GCC_ANALYZER: util.h gives this pass the out-of-line appends;
# the reason is written there.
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

# cppcheck reaches conclusions the other two do not -- unused struct members
# and dead conditions, mostly, which is how a 4 KB scratch buffer nobody reads
# gets noticed.
#
# --check-level=exhaustive costs time and finds more, and the build directory
# makes a second run cheap -- it is also what lets the unusedFunction check run
# at all under -j, which is the one that notices a helper nothing calls.
#
# missingInclude* is off because cppcheck has no system header set and saying
# so once per file is not information. unmatchedSuppression is off because
# which suppressions fire depends on whether this is a TLS build.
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

# clang-tidy, whose check list lives in .clang-tidy with a reason beside every
# exclusion. It needs a compile database; ours is generated rather than
# recorded, because every file in src/ is built with the same flags and a
# thirty-line JSON file that says so beats a dependency on bear.
#
# The clang-analyzer-* checks overlap analyze-clang above and are kept anyway:
# clang-tidy runs them with this project's configuration rather than the
# defaults, and the duplicate costs seconds.
# clang-tidy generates no dependency file of its own, so a preprocessor pass
# writes one; against the second of grinding through a file's checks it is
# nothing, and it is what lets the stamp trust itself.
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

# The "arguments" form, one JSON string per flag, rather than "command" with
# the whole line in one string. Two of our flags carry embedded quotes --
# -DLOGAGENT_VERSION='"0.1.0-dev"' -- and squeezing those through a single
# string means escaping quotes inside quotes inside make, which produced a
# database clang-tidy rejected as malformed YAML on every file. Per-argument,
# the shell strips the outer quoting and one sed escapes what is left.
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
# Every parser in this agent is fed bytes that a container on the node chose.
# The unit tests cover the shapes somebody thought of; these cover the rest.
#
#   make fuzz                       ten seconds per target, which is a smoke test
#   make fuzz FUZZ_SECONDS=600      ten minutes per target, which is a real run
#   make fuzz FUZZ_TARGET=text      one target
#   make fuzz-merge                 the corpus cut down to what adds coverage
#
# A find is written into tests/fuzz/corpus/<target>/ as a file named for its
# hash, so a crash arrives as a corpus entry that reproduces it on the next
# run and forever after. Run one by hand with:
#
#   build/fuzz/fuzz_text tests/fuzz/corpus/text/crash-...
#
# TLS is off in this build. mbedTLS is not what is under test, it fuzzes itself
# upstream, and leaving it out takes a hundred and thirty files out of a build
# that is otherwise seconds.
FUZZ_CC      ?= $(CLANG)
FUZZ_SECONDS ?= 10
FUZZ_TARGET  ?=
FUZZ_DIR     := $(BUILD)/fuzz
FUZZ_CORPUS  := tests/fuzz/corpus
# Inputs that once found something, committed and replayed on every check. The
# working corpus beside it is twenty-odd megabytes of libFuzzer's own workings
# and is not: it regenerates, and a repository is not a cache.
FUZZ_REGRESS := tests/fuzz/regressions

# fuzz_sink.c holds the one definition the harnesses share; it is not a target.
FUZZ_SRC := $(filter-out tests/fuzz/fuzz_sink.c,$(sort $(wildcard tests/fuzz/fuzz_*.c)))
FUZZ_BIN := $(patsubst tests/fuzz/%.c,$(FUZZ_DIR)/%,$(FUZZ_SRC))

FUZZ_LIB_SRC := $(filter-out src/main.c,$(SRC))
FUZZ_LIB_OBJ := $(patsubst src/%.c,$(FUZZ_DIR)/obj/%.o,$(FUZZ_LIB_SRC))

# The library is instrumented for coverage but does not get libFuzzer's main;
# only the target does. -O1, because -O2 folds the length checks that are the
# point, and -fno-sanitize-recover so that an overflow stops rather than being
# counted.
FUZZ_CPPFLAGS := -D_GNU_SOURCE -DLOGAGENT_VERSION='"$(VERSION)-fuzz"' -DLOGAGENT_HAVE_TLS=0 \
                 -DLOGAGENT_HAVE_H2=0 -Isrc -Itests/fuzz
FUZZ_CFLAGS   := -std=c2y -O1 -g -fno-omit-frame-pointer -fno-sanitize-recover=all
FUZZ_SAN_LIB  := -fsanitize=fuzzer-no-link,address,undefined
FUZZ_SAN_BIN  := -fsanitize=fuzzer,address,undefined

# -print_funcs=0 is not cosmetic. At its default of 2, libFuzzer symbolizes
# every newly covered function so it can print a "NEW_FUNC" line, and each one
# is a round trip to an external symbolizer process. On this tree that turned a
# 19 millisecond run of two thousand inputs into ninety-eight seconds, all of
# it spent printing lines nobody reads. Coverage is still tracked; only the
# announcement is gone.
#
# A target is one process on one core for the whole of its time, so the
# targets run side by side, as many as there are processors (FUZZ_JOBS):
# FUZZ_SECONDS is what each of them gets, not a share of it. -O keeps each
# target's lines together; they come in the order the targets finish.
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

# Gated on the prerequisite list, not inside the recipe. make builds
# prerequisites before it enters a recipe, so a guard in the body could never
# run on a fresh checkout: the objects would be built first, and the compiler
# that is missing is the one that builds them.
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

# The compressor's target decodes what it wrote with the reference decoder
# the test harness has, which is the one source outside the library it needs.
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

# The response framing is file-static and has no caller outside the client, so
# its target includes http.c instead of linking it -- and leaves the object out
# of the link, which everything else in the library still needs for the rest of
# the client's symbols.
HTTP_OBJ := $(FUZZ_DIR)/obj/http.o

$(FUZZ_DIR)/fuzz_httpresp: tests/fuzz/fuzz_httpresp.c tests/fuzz/fuzz_sink.c src/http.c \
                           $(filter-out $(HTTP_OBJ),$(FUZZ_LIB_OBJ))
	@mkdir -p $(@D)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_CFLAGS) $(FUZZ_SAN_BIN) -o $@ \
	    $< tests/fuzz/fuzz_sink.c $(filter-out $(HTTP_OBJ),$(FUZZ_LIB_OBJ))

# Cuts each target's working corpus down to the inputs that add coverage
# (libFuzzer's -merge=1), as the nightly workflow does before it keeps the
# corpus for the next night and for CI. A corpus that holds a finding is left
# alone: the merge would drop the crash with everything else that adds no
# coverage, and a finding belongs in tests/fuzz/regressions/ first.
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

# Replays the corpus and exits: no mutation, no time limit, just every input
# ever kept run once. Cheap enough for `devpod.sh check`, which is the point --
# a crash somebody found in June should not need a fuzzing run to catch again
# in July.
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

# Valgrind finds what the sanitisers do not: uninitialised reads that ASan is
# blind to, and leaks with a full allocation trace rather than a summary.
# Slow -- twenty times slower -- so it runs the unit tests and not the
# integration suite, which is mostly waiting anyway.
VALGRIND ?= valgrind
# How much a line costs the redactor, in nanoseconds, at the optimisation
# level the release build uses. Built from sources rather than $(OBJ_LIB) so
# a sanitised build directory cannot quietly hand it instrumented objects.
bench-redact: tests/bench/bench_redact.c src/redact.c src/util.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_redact $^
	$(BUILD)/bench_redact

# One line of every supported format through its parser. Linked against the
# build's own objects, so run it from a plain build, not an ASAN one.
# Built from sources, like bench-redact above and for the same reason: a
# sanitised build directory must not be able to hand it instrumented objects.
# The compressor the OTLP sink puts in front of every request. Built from
# sources for the same reason as the two above: it is measured on its own, not
# as part of a build that happens to have it.
bench-gzip: tests/bench/bench_gzip.c src/deflate.c src/util.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_gzip $^
	$(BUILD)/bench_gzip

bench-proto: tests/bench/bench_proto.c src/proto.c src/util.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c2y -O3 $(WARNINGS) -o $(BUILD)/bench_proto $^
	$(BUILD)/bench_proto

# Links the integration stub, which is the only real HTTP/2 server this tree
# has. Not a test: it reports a number and asserts nothing.
bench-grpc: tests/bench/bench_grpc.c tests/integration/itlib.c $(OBJ_LIB) $(MBEDTLS_OBJ) \
            $(NGHTTP2_OBJ)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(filter-out -Wcast-qual,$(CFLAGS)) -Itests -o $(BUILD)/bench_grpc $^ \
	    $(LDLIBS)
	$(BUILD)/bench_grpc

bench-text: tests/bench/bench_text.c $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) $(LDFLAGS) -o $(BUILD)/bench_text $< \
	    $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ) $(LDLIBS)
	$(BUILD)/bench_text

valgrind: $(UNIT_BIN)
	@command -v $(VALGRIND) >/dev/null || { echo "valgrind: not installed; skipping"; exit 0; }
	@# The descriptor limit inside a container is often a billion, and valgrind
	@# preallocates against it and dies with "Private file creation failed".
	@# Lowering it for this one process costs nothing: the unit tests open a
	@# handful of files.
	@# Every kind, not just the definite ones. "Still reachable" is a leak in a
	@# daemon that is meant to free what it owns at shutdown -- and this one
	@# does, so there is no reason to accept any.
	@#
	@# --track-fds catches a descriptor left open, which on a log agent that
	@# opens a file per container is the leak that actually takes a node down.
	@#
	@# A child a test forks (the sandbox's, which valgrind cannot sandbox:
	@# it has no Landlock or seccomp) leaves with _exit and with what it
	@# inherited -- the parent's live heap and descriptors -- which is not a
	@# leak of anything's, so it is not reported on. Its exit status still
	@# counts those; the test reads the child's result from a pipe instead.
	@#
	@# Each suite is the unit binary started again (tests/unit/main.c), and
	@# valgrind goes with it into every one, so each is checked at its own
	@# exit. Not into what a test runs through system(): a shell and rm are
	@# not this program.
	ulimit -n 1024 2>/dev/null || true; \
	$(VALGRIND) --error-exitcode=1 --leak-check=full --show-leak-kinds=all \
	    --errors-for-leak-kinds=all --track-origins=yes --track-fds=yes \
	    --child-silent-after-fork=yes \
	    --trace-children=yes --trace-children-skip='/bin/*,/sbin/*,/usr/*' \
	    --num-callers=40 --expensive-definedness-checks=yes \
	    --partial-loads-ok=no $(UNIT_BIN)

# The lifecycle drill: one agent under valgrind through a sequence of
# configuration changes. The suites cover a single configuration each; this
# covers the transitions between them, which is where a table gets rebuilt and
# the old one can be left behind.
leakdrill: $(BIN)
	@command -v $(VALGRIND) >/dev/null || { echo "leakdrill: valgrind not installed; skipping"; exit 0; }
	sh scripts/leakdrill.sh $(BIN)

# Release: fully static musl binaries for both architectures, cross-compiled
# by the toolchain image's clang -- deploy/dev/toolchain/Containerfile -- on
# whatever machine runs it. Each target's Alpine sysroot sits in that image
# beside the compiler, so `scripts/devpod.sh run make static` builds both, and
# Containerfile does the same for the image it ships.
static: static-amd64 static-arm64

# The cross-compiler: clang, told the target and where that target's libc is.
# lld links, since the distribution's ld knows only its own architecture;
# libgcc from the sysroot is the runtime, which is what Alpine's own GCC links
# the same binary against natively; and no unwinder, since C does not throw.
SYSROOT_DIR ?= /opt/sysroot
cross-cc = $(CLANG) --target=$(1)-alpine-linux-musl \
           --sysroot=$(SYSROOT_DIR)/$(1)-alpine-linux-musl
CROSS_LDFLAGS := -static-pie -s -fuse-ld=lld -rtlib=libgcc --unwindlib=none \
                 -Wl,-z,pack-relative-relocs

# -s strips the release binaries: debug information is an order of magnitude
# larger than the code and never reaches the FROM scratch image anyway.
# RELEASE_OPT rather than a literal, so that both architectures are compiled
# the same way: two release binaries built at different optimisation levels
# is the setup where a bug reproduces on one and not the other. No -g: these
# link with -s. The LTO is clang's thin LTO, through lld.
#
# Nor do they carry unwind tables, ours or the libraries' (LIB_CFLAGS): a
# hundred kilobytes that only a debugger or a profiler walking the stack
# reads. Nothing in the process does -- no unwinder is linked -- and with -s
# there are no symbols to name the frames by anyway; the builds that profile
# set RELEASE_OPT and CROSS_LDFLAGS of their own (scripts/allocdrill.sh).
# -z pack-relative-relocs stores the relocations a position-independent
# binary applies to itself at startup as a bitmap (RELR), which musl's
# static-pie start code reads: 30 KB that were 24 bytes a pointer.
NO_UNWIND   := -fno-asynchronous-unwind-tables -fno-unwind-tables
RELEASE_OPT ?= -O3 $(LTO) $(NO_UNWIND)
# What every release build passes down, so that a static binary and the unit
# suite built beside it in the same directory are compiled alike.
RELEASE_MAKE = CFLAGS="$(RELEASE_OPT)" LDFLAGS="$(CROSS_LDFLAGS)" LIB_CFLAGS="$(NO_UNWIND)"

# -static-pie: self-contained -- no interpreter, no shared object, which is
# what Containerfile checks -- and the code at a random address.
static-amd64: musl-is-x86_64
	$(MAKE) BUILD=$(BUILD)/amd64 CC="$(call cross-cc,x86_64)" $(RELEASE_MAKE) all

static-arm64: musl-is-aarch64
	$(MAKE) BUILD=$(BUILD)/arm64 CC="$(call cross-cc,aarch64)" $(RELEASE_MAKE) all

# The C library a release binary is made of is the sysroot's, and
# third_party/musl/VERSION is where the tree says which: by that file
# scripts/vendored-sbom.sh describes the binary to a vulnerability scanner.
# A sysroot with another musl stops the release build until the file names it.
musl-is-%:
	@want=$$(cat third_party/musl/VERSION); \
	got=$$(strings -a $(SYSROOT_DIR)/$*-alpine-linux-musl/usr/lib/libc.a | \
	       grep -x -E '[0-9]+\.[0-9]+\.[0-9]+' | sort -u | tr '\n' ' '); \
	[ "$$got" = "$$want " ] || { \
	    echo "musl in $(SYSROOT_DIR)/$*-alpine-linux-musl is '$$got', third_party/musl/VERSION says '$$want'" >&2; \
	    exit 1; }

# The unit suite built as a release binary is, for either architecture, and
# run. `make test` runs it as the builder's own architecture only, and some
# code exists for one processor: the gzip checksum is one instruction on
# arm64 and carry-less multiplication on x86-64, and whichever the builder is
# not would otherwise be compiled, shipped and never once executed. Needs a
# kernel that runs the other architecture's binaries -- binfmt_misc with an
# emulator, which podman's machine and Docker Desktop both set up -- and
# takes about ten seconds under one.
test-amd64:
	$(MAKE) BUILD=$(BUILD)/amd64 CC="$(call cross-cc,x86_64)" $(RELEASE_MAKE) test

test-arm64:
	$(MAKE) BUILD=$(BUILD)/arm64 CC="$(call cross-cc,aarch64)" $(RELEASE_MAKE) test

# The build without HTTP/2, which nothing else compiles: the agent, and both
# suites built and the unit suite run, in a tree of their own. H2=0 leaves
# out nghttp2 and with it gRPC, and what is left has to build without the
# parts of the tests that speak it.
test-noh2:
	$(MAKE) BUILD=$(BUILD)/noh2 H2=0 $(BUILD)/noh2/logagent $(BUILD)/noh2/itest test

clean:
	rm -rf $(BUILD)

-include $(DEP)
-include $(ANALYZE_DEP)
