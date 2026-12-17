# logagent's shipping image: one static binary in an empty filesystem.
#
#   podman build --platform linux/amd64 -t logagent:dev .
#   podman build --platform linux/arm64 -t logagent:dev .
#
# TOOLCHAIN names the toolchain image to build with (CI passes the one it
# published, see deploy/dev/toolchain/Containerfile). VERSION is the version
# the binary reports: a release's version, or else the Makefile's.
#
# The binary is cross-compiled, not built under emulation. The build stage
# runs on the machine's own architecture, and its clang compiles for the
# requested platform against that platform's Alpine sysroot. Both are in the
# toolchain image (deploy/dev/toolchain/Containerfile), which must be on this
# machine first, built or pulled. The binary is statically linked against
# musl, which makes a FROM scratch image possible. The build takes seconds,
# where a compile under emulation takes about fifteen minutes.
ARG TOOLCHAIN=localhost/logagent-toolchain:2026-12-14
FROM --platform=$BUILDPLATFORM $TOOLCHAIN AS build
WORKDIR /src
COPY . .
ARG TARGETARCH
ARG VERSION
# Two checks prove that the binary needs nothing from a filesystem it will
# not have: it has no interpreter and no shared object to load. -V runs it,
# under the machine's emulation when the architecture differs. The last line
# checks the binary's hardening. It fails a binary that is not position
# independent, has an executable stack, or does not mark its relocated data
# read-only.
RUN make static-$TARGETARCH ${VERSION:+VERSION=$VERSION} && \
    ./build/$TARGETARCH/logagent -V && \
    readelf -lW ./build/$TARGETARCH/logagent > /tmp/program-headers && \
    readelf -dW ./build/$TARGETARCH/logagent > /tmp/dynamic-section && \
    ! grep -q INTERP /tmp/program-headers && \
    ! grep -q NEEDED /tmp/dynamic-section && \
    sh scripts/hardening-check.sh ./build/$TARGETARCH/logagent
# The licenses of the binary's parts: the agent's own, and those of the
# libraries linked into it, which require their text to ship with it. They
# go into one directory, and every entry gets the epoch as its date. A
# release clamps the image's file times to its commit's time
# (SOURCE_DATE_EPOCH, rewrite-timestamp). Files copied unchanged from the
# context would get a different date in every release, so their layer would
# be a new blob each time. The clamp does not change files dated before any
# commit. So the layer stays the same blob until a license changes, and a
# node that runs the last release pulls only the binary.
RUN mkdir -p /out/licenses/logagent /out/licenses/mbedtls /out/licenses/nghttp2 \
             /out/licenses/musl && \
    cp LICENSE /out/licenses/logagent/LICENSE && \
    cp third_party/mbedtls/LICENSE /out/licenses/mbedtls/LICENSE && \
    cp third_party/nghttp2/COPYING /out/licenses/nghttp2/COPYING && \
    cp third_party/musl/COPYRIGHT /out/licenses/musl/COPYRIGHT && \
    find /out -exec touch -h -d @0 {} +

# Nothing else: no shell to exec into, no package manager to update, no libc
# to keep updated, and nothing to scan for vulnerabilities except the binary.
# The licenses are copied first, because their layer does not change. The
# contents of /out are copied, not /out/licenses, so that the directory entry
# keeps its date.
FROM scratch
ARG TARGETARCH
COPY --from=build /out/ /
COPY --from=build /src/build/$TARGETARCH/logagent /logagent
# Runs unprivileged by default, which is enough for the control plane and
# for a configuration check (-t). The agents read the kubelet's
# /var/log/pods (owned by root, mode 0640), so their pods request uid 0
# (runAsUser: 0, as the Helm chart and deploy/ do), with every capability
# dropped.
USER 65532:65532
ENTRYPOINT ["/logagent"]
