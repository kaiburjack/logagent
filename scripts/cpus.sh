#!/bin/sh
# Prints the number of CPUs available to this process. This is the number
# the affinity mask allows (nproc), capped by the CPU quota of this process's
# cgroup and of every cgroup above it. A container's CPU limit is such a
# quota, and nproc ignores it. For example, the dev builder pod sees sixteen
# CPUs but may use only six.
#
#   make -j"$(sh scripts/cpus.sh)" ...
#
# Reads cgroup v2 only. Without a cgroup, or with cgroup v1, prints what nproc
# prints.
n=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
case $n in '' | *[!0-9]* | 0) n=1 ;; esac

dir=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)
dir=${dir%/}
while [ -n "$dir" ]; do
    if [ -r "$dir/cpu.max" ] && read -r quota period < "$dir/cpu.max"; then
        case $quota$period in
        *[!0-9]*) ;; # "max" means no quota at this level
        *)
            if [ "$period" -gt 0 ]; then
                limit=$(( (quota + period - 1) / period ))
                if [ "$limit" -ge 1 ] && [ "$limit" -lt "$n" ]; then
                    n=$limit
                fi
            fi
            ;;
        esac
    fi
    [ "$dir" = /sys/fs/cgroup ] && break
    dir=${dir%/*}
done
echo "$n"
