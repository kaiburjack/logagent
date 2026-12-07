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
ARG TOOLCHAIN=localhost/logagent-toolchain:2026-12-07
FROM --platform=$BUILDPLATFORM $TOOLCHAIN AS build
WORKDIR /src
COPY . .
ARG TARGETARCH
ARG VERSION
# Two things prove the binary needs nothing from a filesystem it will not
# have: no interpreter, and no shared object to load. -V runs it, under the
# machine's emulation when the architecture is not its own.
RUN make static-$TARGETARCH ${VERSION:+VERSION=$VERSION} && \
    ./build/$TARGETARCH/logagent -V && \
    readelf -lW ./build/$TARGETARCH/logagent > /tmp/program-headers && \
    readelf -dW ./build/$TARGETARCH/logagent > /tmp/dynamic-section && \
    ! grep -q INTERP /tmp/program-headers && \
    ! grep -q NEEDED /tmp/dynamic-section

# Nothing else. No shell to exec into, no package manager to update, no libc
# on the host to keep in step -- and nothing to scan for vulnerabilities but
# the binary itself.
FROM scratch
ARG TARGETARCH
COPY --from=build /src/build/$TARGETARCH/logagent /logagent
# The licences of what the binary is made of: the agent's, and those of the
# libraries linked into it, which ask for their text to travel with it.
COPY LICENSE /licenses/logagent/LICENSE
COPY third_party/mbedtls/LICENSE /licenses/mbedtls/LICENSE
COPY third_party/nghttp2/COPYING /licenses/nghttp2/COPYING
COPY third_party/musl/COPYRIGHT /licenses/musl/COPYRIGHT
# Unprivileged unless told otherwise, which is all the control plane and a
# configuration check (-t) need. The agents read the kubelet's /var/log/pods
# (root, mode 0640), so their pods ask for uid 0 (runAsUser: 0, as the Helm
# chart and deploy/ do), with every capability dropped.
USER 65532:65532
ENTRYPOINT ["/logagent"]
