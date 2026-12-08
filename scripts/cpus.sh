#!/bin/sh
# The processors there are to run on: what the affinity mask allows (nproc),
# and no more than the CPU quota of the cgroup this runs in or of any cgroup
# above it. A container's CPU limit is such a quota, and nproc does not know
# about it: the dev builder pod sees sixteen processors and may use six.
#
#   make -j"$(sh scripts/cpus.sh)" ...
#
# cgroup v2 only; anywhere else -- no cgroup, or v1 -- what nproc says.
n=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
case $n in '' | *[!0-9]* | 0) n=1 ;; esac

dir=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)
dir=${dir%/}
while [ -n "$dir" ]; do
    if [ -r "$dir/cpu.max" ] && read -r quota period < "$dir/cpu.max"; then
        case $quota$period in
        *[!0-9]*) ;; # "max": no quota at this level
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
