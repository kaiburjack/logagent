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
#   make static          cross-build static musl binaries for amd64 + arm64 (needs zig)
#   make native-static   one static binary for this machine (what the image uses)
#   make TLS=0           build without TLS (https sinks then refuse to start)
#   make clean

VERSION  := 0.1.0-dev
CC       ?= cc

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
ifeq ($(TLS),0)
  BUILD_MODE := $(BUILD_MODE)-notls
endif
BUILD    ?= build$(BUILD_MODE)
ZIG      ?= zig

BIN      := $(BUILD)/logagent
SRC      := $(sort $(wildcard src/*.c))
OBJ      := $(patsubst src/%.c,$(BUILD)/%.o,$(SRC))
OBJ_LIB  := $(filter-out $(BUILD)/main.o,$(OBJ))

HARNESS_OBJ := $(BUILD)/tests/harness.o

# TLS comes from a vendored mbedTLS, configured by third_party/logagent_mbedtls_config.h.
# It is built with its own flags: our warning set is tuned for code we wrote and
# maintain, and turning a third-party library's style choices into build errors
# would just mean patching it on every upgrade.
TLS         ?= 1
MBEDTLS_DIR := third_party/mbedtls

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

DEP      := $(OBJ:.o=.d) $(UNIT_OBJ:.o=.d) $(ITEST_OBJ:.o=.d) $(HARNESS_OBJ:.o=.d)

CPPFLAGS += -D_GNU_SOURCE -DLOGAGENT_VERSION='"$(VERSION)"' -Isrc -MMD -MP

ifeq ($(TLS),1)
  MBEDTLS_SRC := $(sort $(wildcard $(MBEDTLS_DIR)/library/*.c))
  MBEDTLS_OBJ := $(patsubst $(MBEDTLS_DIR)/library/%.c,$(BUILD)/mbedtls/%.o,$(MBEDTLS_SRC))
  # -isystem, not -I: a vendored library's headers are not ours to keep warning
  # clean, and with -I every one of its declarations is a -Wredundant-decls or
  # a -Wundef we would have to suppress by hand.
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=1 -isystem $(MBEDTLS_DIR)/include -isystem third_party \
                 -DMBEDTLS_CONFIG_FILE='"logagent_mbedtls_config.h"'
  DEP         += $(MBEDTLS_OBJ:.o=.d)
else
  # Defined either way, not defined-or-absent: the code tests it with #if, and
  # -Wundef is right that a build whose behaviour turns on a macro nobody
  # defined is one typo away from silently taking the wrong branch.
  CPPFLAGS    += -DLOGAGENT_HAVE_TLS=0
endif

ifeq ($(H2),1)
  NGHTTP2_SRC := $(sort $(wildcard $(NGHTTP2_DIR)/lib/*.c))
  NGHTTP2_OBJ := $(patsubst $(NGHTTP2_DIR)/lib/%.c,$(BUILD)/nghttp2/%.o,$(NGHTTP2_SRC))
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

# Warnings only one of the two frontends has. zig cc builds the release
# binaries and is clang underneath, so asking it for GCC's extras produces a
# warning about the warning and nothing else.
#
# -Wno-deprecated-octal-literals: C2y deprecates octal literals without the
# 0o prefix, and under -std=c2y clang reports each one -- including every
# O_CLOEXEC and O_NONBLOCK that musl's headers spell that way, forty times a
# static build, in zig's copy of musl rather than in this tree. The octal
# this tree writes itself is the tests' mkdir and open modes, which say what
# they mean and stay as they are.
WARNINGS_GCC   := -Wformat-signedness -Wcast-align=strict -Wduplicated-cond \
                  -Wduplicated-branches -Wlogical-op -Wtrampolines \
                  -Wstringop-overflow=4 -Wimplicit-fallthrough=5 -Wshift-overflow=2
WARNINGS_CLANG := -Wcast-align -Wcomma -Wloop-analysis -Wshadow-all -Wshift-overflow \
                  -Wno-deprecated-octal-literals

# apt.llvm.org installs versioned binaries -- clang-22, clang-tidy-22 -- and
# leaves the unversioned names pointing at whatever the distribution shipped,
# which is usually several releases behind. The analyzers are the reason to
# care: every LLVM release moves checks out of "experimental", and running the
# distribution's clang means finding this year's bugs with last year's tools.
#
# Highest version wins, sort -V so that 9 does not beat 22, and the
# unversioned binary as the fallback for a machine with a normal install.
la-newest = $(firstword $(shell ls -1 /usr/lib/llvm-*/bin/$(1) 2>/dev/null | sort -rV) \
                        $(shell command -v $(1) 2>/dev/null) $(1))

CLANG           ?= $(call la-newest,clang)
CLANG_TIDY      ?= $(call la-newest,clang-tidy)
LLVM_SYMBOLIZER ?= $(call la-newest,llvm-symbolizer)

IS_CLANG := $(shell $(CC) -E -dM -x c /dev/null 2>/dev/null | grep -c __clang__)
ifeq ($(IS_CLANG),0)
  WARNINGS += $(WARNINGS_GCC)
else
  WARNINGS += $(WARNINGS_CLANG)
endif

# Link-time optimisation, spelled the way each compiler wants it. `auto` lets
# GCC pick the parallelism; thin is the only LTO worth having from clang, which
# is what `zig cc` is.
ifeq ($(IS_CLANG),0)
  LTO := -flto=auto
else
  LTO := -flto=thin
endif

# -O3 and LTO together, measured on scripts/allocdrill.sh over a fixed corpus:
# 0.735s -> 0.690s of CPU for 1.6M lines, about 5%, with RSS unchanged and two
# seconds more build time. Almost all of it is the LTO -- this agent is
# thirty-odd translation units that call each other constantly, and nothing
# could be inlined across them before.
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
# reaches. Worth 79 KB of .text on the static binary -- mostly inside mbedTLS,
# whose unused algorithms are already off in logagent_mbedtls_config.h but
# which still carries functions no client path calls.
#
# -std=c2y, and the floor that implies. The oldest compiler in the set is the
# one the shipping image is built with -- Alpine 3.24's GCC 15.2, pinned by
# Containerfile -- and everything this tree uses is what GCC 15 already
# implements under that dialect: the whole of C23 -- the [[...]] attributes,
# constexpr, nullptr, bool as a keyword, enums with a fixed underlying type --
# and nothing of C2y that a later compiler alone has. The dev builder
# (GCC 16), the analyzers (clang 23) and the release cross-build (zig's
# clang 21) all take the dialect and are further ahead, so none of them is
# the constraint; Alpine is, and `podman build .` is what notices when that
# stops being true. cppcheck is the one tool with no C2y mode and reads the
# tree as C23, which is the subset it uses.
#
# The floor has #embed -- GCC 15 implements it -- which could replace the
# generated byte array in src/cacerts.c with the PEM bundle itself and retire
# scripts/mkcacerts.sh. That swap has not been made.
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
  LDFLAGS += -fsanitize=address,undefined
endif
ifeq ($(UBSAN),1)
  override CFLAGS += -fsanitize=undefined -fno-sanitize-recover=all
  LDFLAGS += -fsanitize=undefined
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
SAN_ENV := ASAN_OPTIONS='$(ASAN_RUNTIME_OPTIONS)' UBSAN_OPTIONS='$(UBSAN_RUNTIME_OPTIONS)'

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
# wrap flags cannot resolve __real_malloc. WRAP=0 exists for zig's linker,
# which refuses --wrap outright; memstat.c compiles its not-counting
# fallback and the allocation gauges read zero rather than the build
# failing. `override` because the static targets pass LDFLAGS on the
# command line, which would otherwise replace rather than add.
WRAP ?= 1
ifeq ($(WRAP),1)
  override CFLAGS += -DLOGAGENT_WRAP_MALLOC
  override LDFLAGS += $(WRAP_LDFLAGS)
endif

# Drops every section nothing references, which is only possible because the
# objects were compiled one section per function. See the CFLAGS above.
override LDFLAGS += -Wl,--gc-sections

# c11, where our own sources are c23: these are upstream's files, built here
# but not maintained here, and the standard they are written against is
# upstream's decision. A newer one buys them nothing and can only turn some
# future release's idiom -- an identifier named `bool`, a K&R declaration --
# into a build failure in code we would then have to patch rather than update.
MBEDTLS_CFLAGS ?= -O2 -std=c11 -Wall -fno-common
# Appended after the sanitiser block below rewrites the variable, and with
# override so that a command-line MBEDTLS_CFLAGS still gets them: the dead code
# --gc-sections removes is mostly in here, and it can only remove what was
# compiled into its own section.
ifeq ($(ASAN),1)
  # AddressSanitizer, yes: a buffer bug inside a TLS library is exactly the
  # kind we want to hear about. UBSan, no: the bignum code wraps unsigned
  # arithmetic on purpose and -fno-sanitize-recover would abort on it.
  MBEDTLS_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer -fsanitize=address
endif
override MBEDTLS_CFLAGS += -ffunction-sections -fdata-sections

NGHTTP2_CFLAGS ?= -O2 -std=c11 -Wall -fno-common
ifeq ($(ASAN),1)
  # Same split as mbedTLS: ASan over a protocol library's buffer arithmetic is
  # exactly what we want to hear about, and the library is ours to build but
  # not to fix, so its style is not a build error here.
  NGHTTP2_CFLAGS := -O1 -std=c11 -Wall -fno-common -fno-omit-frame-pointer -fsanitize=address
endif
override NGHTTP2_CFLAGS += -ffunction-sections -fdata-sections

.PHONY: all test itest analyze analyze-all analyze-gcc analyze-clang analyze-cppcheck \
        analyze-tidy fuzz fuzz-build fuzz-regress valgrind leakdrill \
        static static-amd64 static-arm64 native-static clean

all: $(BIN)

$(BIN): $(OBJ) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD)/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(BUILD)/mbedtls/%.o: $(MBEDTLS_DIR)/library/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) -I$(MBEDTLS_DIR)/library $(MBEDTLS_CFLAGS) -c -o $@ $<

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

# The tests build with the same warnings as the code, minus one. -Wcast-qual
# is unusable here: execv takes `char *const argv[]`, so every command an
# integration case spawns is a row of string literals cast to char *, and a
# fabricated pod_identity is const-incorrect by construction because the real
# one owns strings it later frees. Both are the test's business, not a defect.
TEST_CFLAGS := $(filter-out -Wcast-qual,$(CFLAGS))

$(BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(TEST_CFLAGS) -Itests -c -o $@ $<

$(UNIT_BIN): $(UNIT_OBJ) $(HARNESS_OBJ) $(OBJ_LIB) $(MBEDTLS_OBJ) $(NGHTTP2_OBJ)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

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
# serial minute and a busy machine.
NPROC := $(shell nproc 2>/dev/null || echo 4)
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
	$(CC) $(ANALYZE_CPPFLAGS) $(CFLAGS) -MMD -MP -MF $(@:.gcc=.gcc.d) -MT $@ \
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
	$(CPPCHECK) --quiet --error-exitcode=1 --std=c23 --enable=all --inconclusive \
	    --check-level=exhaustive --cppcheck-build-dir=$(ANALYZE_DIR)/cppcheck \
	    --suppress=missingIncludeSystem --suppress=checkersReport \
	    --suppress=unmatchedSuppression --suppressions-list=.cppcheck-suppressions \
	    -D_GNU_SOURCE -DLOGAGENT_HAVE_TLS=1 -DLOGAGENT_HAVE_H2=1 -DLOGAGENT_VERSION='"$(VERSION)"' \
	    -Isrc -Itests -isystem $(NGHTTP2_DIR)/lib/includes -j$(shell nproc 2>/dev/null || echo 4) src/ tests/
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
fuzz: fuzz-build
	@command -v $(FUZZ_CC) >/dev/null || { echo "fuzz: no $(FUZZ_CC); skipping"; exit 0; }
	@rc=0; for b in $(if $(FUZZ_TARGET),$(FUZZ_DIR)/fuzz_$(FUZZ_TARGET),$(FUZZ_BIN)); do \
	    name=$${b##*/fuzz_}; \
	    mkdir -p $(FUZZ_CORPUS)/$$name $(FUZZ_REGRESS)/$$name; \
	    printf 'fuzz: %-10s ' "$$name"; \
	    if out=$$(ASAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) \
	              UBSAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) \
	              $$b $(FUZZ_CORPUS)/$$name $(FUZZ_REGRESS)/$$name \
	              -max_total_time=$(FUZZ_SECONDS) \
	              -max_len=65536 -print_funcs=0 -print_final_stats=1 \
	              -artifact_prefix=$(FUZZ_CORPUS)/$$name/ 2>&1); then \
	        echo "$$out" | sed -nE 's/^#([0-9]+).*DONE.*cov: ([0-9]+).*corp: ([0-9]+).*/\1 execs, \2 edges, \3 inputs/p' \
	            | tail -1; \
	    else \
	        echo "FOUND SOMETHING"; \
	        echo "$$out" | tail -40; \
	        rc=1; \
	    fi; \
	done; \
	[ $$rc -eq 0 ] && echo "fuzz: nothing found"; \
	exit $$rc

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

# Replays the corpus and exits: no mutation, no time limit, just every input
# ever kept run once. Cheap enough for `devpod.sh check`, which is the point --
# a crash somebody found in June should not need a fuzzing run to catch again
# in July.
fuzz-regress: fuzz-build
	@test -n "$(HAVE_FUZZ_CC)" || { echo "fuzz-regress: no $(FUZZ_CC); skipping"; exit 0; }
	@set -e; for b in $(FUZZ_BIN); do \
	    name=$${b##*/fuzz_}; \
	    dirs=""; \
	    [ -d $(FUZZ_REGRESS)/$$name ] && dirs="$$dirs $(FUZZ_REGRESS)/$$name"; \
	    [ -d $(FUZZ_CORPUS)/$$name ] && dirs="$$dirs $(FUZZ_CORPUS)/$$name"; \
	    [ -n "$$dirs" ] || continue; \
	    out=$$(ASAN_SYMBOLIZER_PATH=$(LLVM_SYMBOLIZER) $$b -runs=0 -print_funcs=0 \
	           $$dirs 2>&1) || { echo "$$out" | tail -40; exit 1; }; \
	    echo "fuzz-regress: $$name -- $$(find $$dirs -type f | wc -l) input(s) replayed"; \
	done
	@echo "fuzz-regress: clean"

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
	$(CC) $(CPPFLAGS) -O3 $(WARNINGS) -o $(BUILD)/bench_redact $^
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
	$(CC) $(CPPFLAGS) -O3 $(WARNINGS) -o $(BUILD)/bench_gzip $^
	$(BUILD)/bench_gzip

bench-proto: tests/bench/bench_proto.c src/proto.c src/util.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -O3 $(WARNINGS) -o $(BUILD)/bench_proto $^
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
	ulimit -n 1024 2>/dev/null || true; \
	$(VALGRIND) --error-exitcode=1 --leak-check=full --show-leak-kinds=all \
	    --errors-for-leak-kinds=all --track-origins=yes --track-fds=yes \
	    --num-callers=40 --expensive-definedness-checks=yes \
	    --partial-loads-ok=no $(UNIT_BIN)

# The lifecycle drill: one agent under valgrind through a sequence of
# configuration changes. The suites cover a single configuration each; this
# covers the transitions between them, which is where a table gets rebuilt and
# the old one can be left behind.
leakdrill: $(BIN)
	@command -v $(VALGRIND) >/dev/null || { echo "leakdrill: valgrind not installed; skipping"; exit 0; }
	sh scripts/leakdrill.sh $(BIN)

# Release: fully static musl binaries, cross-built with zig (works from any host).
static: static-amd64 static-arm64

# -s strips the release binaries: debug information is an order of magnitude
# larger than the code and never reaches the FROM scratch image anyway.
# RELEASE_OPT rather than a literal, so that the cross-builds, native-static
# and therefore the image are all compiled the same way. Two release binaries
# built at different optimisation levels is the setup where a bug reproduces on
# one architecture and not the other. No -g: these link with -s.
#
# The LTO here is clang's, through zig, and is not exercised by any local
# target -- there is no zig in the dev builder. It fails at the link if it
# fails at all.
RELEASE_OPT ?= -O3 $(LTO)

static-amd64:
	$(MAKE) WRAP=0 BUILD=$(BUILD)/amd64 CC="$(ZIG) cc -target x86_64-linux-musl" \
	        CFLAGS="$(RELEASE_OPT)" LDFLAGS="-static -s" all

static-arm64:
	$(MAKE) WRAP=0 BUILD=$(BUILD)/arm64 CC="$(ZIG) cc -target aarch64-linux-musl" \
	        CFLAGS="$(RELEASE_OPT)" LDFLAGS="-static -s" all

# The image is built from this: one statically linked binary for whatever
# architecture the build is running on. `docker buildx` runs it once per
# platform, natively, which is why there is no cross-compiler in the
# Dockerfile -- and why this differs from `static`, which cross-builds both
# from a workstation with zig.
native-static:
	$(MAKE) BUILD=$(BUILD)/static CFLAGS="$(RELEASE_OPT)" LDFLAGS="-static -s" all

clean:
	rm -rf $(BUILD)

-include $(DEP)
-include $(ANALYZE_DEP)
