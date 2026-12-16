# logagent's shipping image: one static binary in an empty filesystem.
#
#   podman build --platform linux/amd64 -t logagent:dev .
#   podman build --platform linux/arm64 -t logagent:dev .
#
# TOOLCHAIN names the toolchain image to build with (CI passes the one it
# published, see deploy/dev/toolchain/Containerfile) and VERSION what the
# binary calls itself (a release's version; the Makefile's otherwise).
#
# The binary is cross-compiled, not emulated. The build stage runs on the
# machine's own architecture, and its clang targets whichever platform was
# asked for against that platform's Alpine sysroot; both live in the toolchain
# image, deploy/dev/toolchain/Containerfile, which has to be on this machine
# first, built or pulled. The result links against musl, statically, which is
# what makes a FROM scratch image possible at all -- and takes seconds where a
# compile under emulation took a quarter of an hour.
ARG TOOLCHAIN=localhost/logagent-toolchain:2026-12-14
FROM --platform=$BUILDPLATFORM $TOOLCHAIN AS build
WORKDIR /src
COPY . .
ARG TARGETARCH
ARG VERSION
# Two things prove the binary needs nothing from a filesystem it will not
# have: no interpreter, and no shared object to load. -V runs it, under the
# machine's emulation when the architecture is not its own. The last line
# reads what the binary is protected by, and refuses one that is not
# position independent, has an executable stack or leaves what its start
# relocated unmarked.
RUN make static-$TARGETARCH ${VERSION:+VERSION=$VERSION} && \
    ./build/$TARGETARCH/logagent -V && \
    readelf -lW ./build/$TARGETARCH/logagent > /tmp/program-headers && \
    readelf -dW ./build/$TARGETARCH/logagent > /tmp/dynamic-section && \
    ! grep -q INTERP /tmp/program-headers && \
    ! grep -q NEEDED /tmp/dynamic-section && \
    sh scripts/hardening-check.sh ./build/$TARGETARCH/logagent
# The licences of what the binary is made of: the agent's, and those of the
# libraries linked into it, which ask for their text to travel with it. One
# directory, and every entry in it dated to the epoch. A release clamps the
# image's file times to its commit's (SOURCE_DATE_EPOCH, rewrite-timestamp),
# so files copied from the context as they are come out dated differently in
# every release, and their layer is a new blob each time. Dated before any
# commit, the clamp leaves them alone: the layer is the same blob until a
# licence changes, and a node that runs the last release pulls only the
# binary.
RUN mkdir -p /out/licenses/logagent /out/licenses/mbedtls /out/licenses/nghttp2 \
             /out/licenses/musl && \
    cp LICENSE /out/licenses/logagent/LICENSE && \
    cp third_party/mbedtls/LICENSE /out/licenses/mbedtls/LICENSE && \
    cp third_party/nghttp2/COPYING /out/licenses/nghttp2/COPYING && \
    cp third_party/musl/COPYRIGHT /out/licenses/musl/COPYRIGHT && \
    find /out -exec touch -h -d @0 {} +

# Nothing else. No shell to exec into, no package manager to update, no libc
# on the host to keep in step -- and nothing to scan for vulnerabilities but
# the binary itself. The licences first, the layer that does not change; the
# contents of /out rather than /out/licenses, so that the directory entry
# itself keeps its date.
FROM scratch
ARG TARGETARCH
COPY --from=build /out/ /
COPY --from=build /src/build/$TARGETARCH/logagent /logagent
# Unprivileged unless told otherwise, which is all the control plane and a
# configuration check (-t) need. The agents read the kubelet's /var/log/pods
# (root, mode 0640), so their pods ask for uid 0 (runAsUser: 0, as the Helm
# chart and deploy/ do), with every capability dropped.
USER 65532:65532
ENTRYPOINT ["/logagent"]
