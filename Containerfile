# logagent's shipping image: one static binary in an empty filesystem.
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t logagent:0.1.0 .
#   podman build -t localhost/logagent:dev .          # this machine only
#
# There is no cross-compiler here on purpose. buildx runs the build stage once
# per target platform, natively, so the toolchain is whatever that platform's
# Alpine ships -- and the result links against musl, which is what makes a
# FROM scratch image possible at all.
FROM docker.io/library/alpine:3.24 AS build
RUN apk add --no-cache build-base
WORKDIR /src
COPY . .
# Two things prove the binary needs nothing from a filesystem it will not
# have: no interpreter, and no shared object to load. Alpine 3.24's GCC links
# -static as a static-PIE -- self-relocating, so the code lands at a random
# address -- which musl's ldd loads and reports as if it were dynamic, so ldd
# is not the test; the program headers are.
RUN make native-static && \
    ./build/static/logagent -V && \
    ! readelf -l ./build/static/logagent | grep -q INTERP && \
    ! readelf -d ./build/static/logagent | grep -q NEEDED

# Nothing else. No shell to exec into, no package manager to update, no libc
# on the host to keep in step -- and nothing to scan for vulnerabilities but
# the binary itself.
FROM scratch
COPY --from=build /src/build/static/logagent /logagent
ENTRYPOINT ["/logagent"]
