#!/bin/sh
TARGET=aarch64-linux CC=${CC:-aarch64-linux-gnu-gcc} QEMU=${QEMU:-qemu-aarch64} QEMU_LD=/usr/aarch64-linux-gnu TAG=aarch64 exec sh tests/native_cross.sh
