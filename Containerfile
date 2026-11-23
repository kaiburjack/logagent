# logagent's shipping image: one static binary in an empty filesystem.
#
#   podman build --platform linux/amd64 -t logagent:0.1.0 .
#   podman build --platform linux/arm64 -t logagent:0.1.0 .
#
# The binary is cross-compiled, not emulated. The build stage runs on the
# machine's own architecture, and its clang targets whichever platform was
# asked for against that platform's Alpine sysroot; both live in the toolchain
# image, deploy/dev/toolchain/Containerfile, which has to have been built on
# this machine first. The result links against musl, statically, which is what
# makes a FROM scratch image possible at all -- and takes seconds where a
# compile under emulation took a quarter of an hour.
ARG TOOLCHAIN=localhost/logagent-toolchain:2026-11-23
FROM --platform=$BUILDPLATFORM $TOOLCHAIN AS build
WORKDIR /src
COPY . .
ARG TARGETARCH
# Two things prove the binary needs nothing from a filesystem it will not
# have: no interpreter, and no shared object to load. -V runs it, under the
# machine's emulation when the architecture is not its own.
RUN make static-$TARGETARCH && \
    ./build/$TARGETARCH/logagent -V && \
    ! readelf -l ./build/$TARGETARCH/logagent | grep -q INTERP && \
    ! readelf -d ./build/$TARGETARCH/logagent | grep -q NEEDED

# Nothing else. No shell to exec into, no package manager to update, no libc
# on the host to keep in step -- and nothing to scan for vulnerabilities but
# the binary itself.
FROM scratch
ARG TARGETARCH
COPY --from=build /src/build/$TARGETARCH/logagent /logagent
ENTRYPOINT ["/logagent"]
