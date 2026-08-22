# logagent's shipping image: one static binary in an empty filesystem.
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t logagent:0.1.0 .
#   podman build -t localhost/logagent:dev .          # this machine only
#
# There is no cross-compiler here on purpose. buildx runs the build stage once
# per target platform, natively, so the toolchain is whatever that platform's
# Alpine ships -- and the result links against musl, which is what makes a
# FROM scratch image possible at all.
FROM docker.io/library/alpine:3.21 AS build
RUN apk add --no-cache build-base
WORKDIR /src
COPY . .
RUN make native-static && \
    ./build/static/logagent -V && \
    ! ldd ./build/static/logagent 2>/dev/null

# Nothing else. No shell to exec into, no package manager to update, no libc
# on the host to keep in step -- and nothing to scan for vulnerabilities but
# the binary itself.
FROM scratch
COPY --from=build /src/build/static/logagent /logagent
ENTRYPOINT ["/logagent"]
