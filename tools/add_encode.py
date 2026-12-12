#!/usr/bin/env python3
"""Encode a flat binary by adding a constant to every byte; print a GNU as .byte include."""
import sys

data = open(sys.argv[1], "rb").read()
k = int(sys.argv[2], 0)
enc = bytes((b + k) & 0xff for b in data)
for i in range(0, len(enc), 12):
    print("        .byte " + ", ".join(f"0x{b:02x}" for b in enc[i:i + 12]))
