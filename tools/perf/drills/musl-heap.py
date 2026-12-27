#!/usr/bin/env python3
import argparse
import collections
import os
import struct
import subprocess
import sys

UNIT = 16
PAGE = 4096
CLASSES = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 15, 18, 20, 25, 31, 36, 42, 50, 63, 72, 84, 102, 127,
           146, 170, 204, 255, 292, 340, 409, 511, 584, 682, 818, 1023, 1169, 1364, 1637, 2047,
           2340, 2730, 3276, 4095, 4680, 5460, 6552, 8191]
AREA_LIST = struct.calcsize("<QiiQQQQQ")
META = struct.Struct("<QQQiiQ")
Group = collections.namedtuple("Group", "memory free slots size_class pages")


def symbol(binary, name):
    for line in subprocess.run(["llvm-nm", binary], capture_output=True, text=True,
                               check=True).stdout.splitlines():
        parts = line.split()
        if parts[-1] == name:
            return int(parts[0], 16)
    sys.exit(f"{binary} has no symbol {name}: it must be the unstripped static build")


class Process:
    def __init__(self, pid):
        self.memory = open(f"/proc/{pid}/mem", "rb", 0)
        self.pagemap = open(f"/proc/{pid}/pagemap", "rb", 0)
        image = os.readlink(f"/proc/{pid}/exe")
        with open(f"/proc/{pid}/maps") as maps:
            self.base = next(int(line.split("-")[0], 16) for line in maps if image in line)

    def read(self, address, size):
        self.memory.seek(address)
        return self.memory.read(size)

    def resident(self, address, size):
        first, last = address // PAGE, (address + size - 1) // PAGE
        self.pagemap.seek(first * 8)
        entries = self.pagemap.read((last - first + 1) * 8)
        return {first + i for i, (entry,) in enumerate(struct.iter_unpack("<Q", entries))
                if entry >> 63}


def groups(process, context):
    area, = struct.unpack("<Q", process.read(context + AREA_LIST, 8))
    while area:
        _, following, slots = struct.unpack("<QQi", process.read(area, 20))
        for _, _, memory, avail, freed, bits in META.iter_unpack(
                process.read(area + 24, slots * META.size)):
            if memory:
                last = bits & 31
                yield Group(memory, (avail | freed) & ((2 << last) - 1), last + 1,
                            bits >> 6 & 63, bits >> 12)
        area = following


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pid", type=int)
    parser.add_argument("binary", help="the unstripped static build the process was started from")
    parser.add_argument("--slots", type=int, help="also print the blocks in use of this size")
    args = parser.parse_args()
    process = Process(args.pid)
    found = list(groups(process, process.base + symbol(args.binary, "__malloc_context")))
    small = [g for g in found if g.size_class < len(CLASSES)]
    seen = set()
    table = collections.defaultdict(lambda: [0] * 5)
    for g in sorted(small, key=lambda g: -g.size_class):
        stride = CLASSES[g.size_class] * UNIT
        if g.pages and g.slots == 1:
            stride = g.pages * PAGE - UNIT
        unused = g.free.bit_count()
        pages = process.resident(g.memory, stride * g.slots + UNIT) - seen
        seen |= pages
        for i, n in enumerate((1, g.slots, g.slots - unused, stride * unused, len(pages) * PAGE)):
            table[CLASSES[g.size_class] * UNIT][i] += n
    print(f"{len(found)} groups, {sum(row[4] for row in table.values()) // 1024} KiB resident, "
          f"{sum(g.pages * PAGE for g in found if g.size_class >= len(CLASSES)) // 1024} KiB "
          "mapped for single large blocks")
    print("  size groups blocks in use  free KiB resident KiB")
    for size, (count, slots, used, unused, resident) in sorted(table.items()):
        print(f"{size:6d} {count:6d} {slots:6d} {used:6d} {unused / 1024:9.1f} {resident // 1024:12d}")
    for g in small:
        stride = CLASSES[g.size_class] * UNIT
        for slot in range(g.slots) if stride == args.slots else ():
            if not g.free >> slot & 1:
                data = process.read(g.memory + UNIT + slot * stride, 96)
                print(f"{g.memory + UNIT + slot * stride:#x} "
                      + "".join(chr(c) if 32 <= c < 127 else "." for c in data))


if __name__ == "__main__":
    main()
