# Raicho build. The library needs nothing but a C11 compiler:  cc src/*/*.c ...
B       ?= build
CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O2
WARN    ?= -ffp-contract=off -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare
LDLIBS  ?= -ldl -lpthread -lm
CSTD    := -std=c11
INC     := -Iinclude -Isrc
ALL_CFLAGS = $(CSTD) $(WARN) $(INC) $(CFLAGS)

# HOST=windows selects the Win32 host (e.g. with CC=x86_64-w64-mingw32-gcc); by default it follows uname.
UNAME_S := $(shell uname -s 2>/dev/null || echo Windows)
ifeq ($(HOST),windows)
HOSTSRC := host/windows.c
B := build-win
LDLIBS  := -lm
EXE := .exe
else ifeq ($(UNAME_S),Linux)
HOSTSRC := host/linux.c
else ifeq ($(UNAME_S),Darwin)
HOSTSRC := host/macos.c
else
HOSTSRC := host/windows.c
LDLIBS  := -lm
EXE := .exe
endif

LIBSRC  := $(wildcard src/core/*.c src/ir/*.c src/verify/*.c src/opt/*.c \
             src/isel/*.c src/ra/*.c src/target/*.c src/target/*/*.c \
             src/obj/*.c src/jit/*.c src/interp/*.c) $(HOSTSRC)
LIBOBJ  := $(patsubst %.c,$(B)/%.o,$(LIBSRC))
DEPS    := $(LIBOBJ:.o=.d)

TOOLSRC := tools/raicho.c tools/rch_link.c
TOOLOBJ := $(patsubst %.c,$(B)/%.o,$(TOOLSRC))

.PHONY: all clean check gen aliases
all: $(B)/raicho$(EXE)

$(B)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -MMD -MP -c $< -o $@

$(B)/libraicho.a: $(LIBOBJ)
	@rm -f $@
	$(AR) rcs $@ $^

# Windows-style name for the same archive (also built with WINLIB=1)
ifneq (,$(or $(WINLIB),$(findstring Windows,$(OS))))
all: $(B)/raicho.lib
$(B)/raicho.lib: $(B)/libraicho.a
	cp $< $@
endif

$(B)/raicho$(EXE): $(TOOLOBJ) $(B)/libraicho.a
	$(CC) $(ALL_CFLAGS) $(TOOLOBJ) $(B)/libraicho.a -o $@ $(LDLIBS)

# rchgen turns the .rsl target descriptions into checked-in C tables.
# Only needed when a rule file changes.
$(B)/rchgen: tools/rchgen.c
	@mkdir -p $(B)
	$(CC) $(ALL_CFLAGS) tools/rchgen.c -o $@

gen: $(B)/rchgen
	sh tools/gen_targets.sh

aliases:
	sh tools/genaliases.sh

check: $(B)/raicho$(EXE)
	sh tests/multi.sh ret2
	sh tests/multi.sh salloc
	sh tests/run.sh
	sh tests/native.sh
	sh tests/native_a64.sh
	sh tests/native_rv64.sh
	sh tests/interop.sh
	sh tests/jit.sh
	sh tests/coff.sh
	sh tests/exe.sh
	sh tests/exe_cross.sh
	sh tests/host_win.sh
	sh tests/vararg_cross.sh
	sh tests/roundtrip.sh
	sh tests/macho.sh
	sh tests/codeview.sh
	sh samples/run.sh
	sh tests/os.sh

clean:
	rm -rf build

-include $(DEPS)
