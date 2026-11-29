import re, subprocess, sys
# usage: callers.py <callgrind.out> <function-substring> [n]
out, want = sys.argv[1], sys.argv[2]
n = int(sys.argv[3]) if len(sys.argv) > 3 else 12
text = subprocess.run(["callgrind_annotate", "--tree=caller", "--inclusive=yes", out],
                      capture_output=True, text=True).stdout.splitlines()
block = []
for line in text:
    if re.search(r"\s<\s", line):
        block.append(line)
    elif re.search(r"\s\*\s", line):
        if re.search(r"[:]" + re.escape(want) + r"(\s|\'|\[|$)", line.split("*", 1)[1]):
            callers = []
            for c in block:
                m = re.match(r"\s*([\d,]+)", c)
                if m:
                    callers.append((int(m.group(1).replace(",", "")), c.strip()))
            callers.sort(reverse=True)
            print(line.strip())
            for v, c in callers[:n]:
                print("   ", c[:150])
            print()
        block = []
    else:
        block = []
