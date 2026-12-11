# Raicho build. The library needs nothing but a C11 compiler:  cc src/*/*.c ...
CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O2
WARN    ?= -ffp-contract=off -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare
LDLIBS  ?= -ldl -lpthread -lm
CSTD    := -std=c11
INC     := -Iinclude -Isrc
ALL_CFLAGS = $(CSTD) $(WARN) $(INC) $(CFLAGS)

UNAME_S := $(shell uname -s 2>/dev/null || echo Windows)
ifeq ($(UNAME_S),Linux)
HOSTSRC := host/linux.c
else ifeq ($(UNAME_S),Darwin)
HOSTSRC := host/macos.c
else
HOSTSRC := host/windows.c
endif

LIBSRC  := $(wildcard src/core/*.c src/ir/*.c src/verify/*.c src/opt/*.c \
             src/isel/*.c src/ra/*.c src/target/*.c src/target/*/*.c \
             src/obj/*.c src/jit/*.c src/interp/*.c) $(HOSTSRC)
LIBOBJ  := $(patsubst %.c,build/%.o,$(LIBSRC))
DEPS    := $(LIBOBJ:.o=.d)

TOOLSRC := tools/raicho.c tools/rch_link.c
TOOLOBJ := $(patsubst %.c,build/%.o,$(TOOLSRC))

.PHONY: all clean check gen aliases
all: build/raicho

build/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -MMD -MP -c $< -o $@

build/libraicho.a: $(LIBOBJ)
	@rm -f $@
	$(AR) rcs $@ $^

build/raicho: $(TOOLOBJ) build/libraicho.a
	$(CC) $(ALL_CFLAGS) $(TOOLOBJ) build/libraicho.a -o $@ $(LDLIBS)

# rchgen turns the .rsl target descriptions into checked-in C tables.
# Only needed when a rule file changes.
build/rchgen: tools/rchgen.c
	@mkdir -p build
	$(CC) $(ALL_CFLAGS) tools/rchgen.c -o $@

gen: build/rchgen
	sh tools/gen_targets.sh

aliases:
	sh tools/genaliases.sh

check: build/raicho
	sh tests/run.sh
	sh tests/native.sh
	sh tests/native_a64.sh
	sh tests/native_rv64.sh
	sh tests/interop.sh
	sh tests/jit.sh
	sh tests/coff.sh
	sh tests/exe.sh
	sh tests/exe_cross.sh
	sh samples/run.sh
	sh tests/os.sh

clean:
	rm -rf build

-include $(DEPS)
