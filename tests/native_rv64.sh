#!/bin/sh
TARGET=riscv64-linux CC=${CC:-riscv64-linux-gnu-gcc} QEMU=${QEMU:-qemu-riscv64} QEMU_LD=/usr/riscv64-linux-gnu TAG=riscv64 exec sh tests/native_cross.sh
