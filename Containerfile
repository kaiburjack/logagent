ARG TOOLCHAIN=localhost/logagent-toolchain:2026-12-14
FROM --platform=$BUILDPLATFORM $TOOLCHAIN AS build
WORKDIR /src
COPY . .
ARG TARGETARCH
ARG VERSION
RUN make static-$TARGETARCH ${VERSION:+VERSION=$VERSION} && \
    ./build/$TARGETARCH/logagent -V && \
    readelf -lW ./build/$TARGETARCH/logagent > /tmp/program-headers && \
    readelf -dW ./build/$TARGETARCH/logagent > /tmp/dynamic-section && \
    ! grep -q INTERP /tmp/program-headers && \
    ! grep -q NEEDED /tmp/dynamic-section && \
    sh scripts/hardening-check.sh ./build/$TARGETARCH/logagent
RUN mkdir -p /out/licenses/logagent /out/licenses/mbedtls /out/licenses/nghttp2 \
             /out/licenses/musl && \
    cp LICENSE /out/licenses/logagent/LICENSE && \
    cp third_party/mbedtls/LICENSE /out/licenses/mbedtls/LICENSE && \
    cp third_party/nghttp2/COPYING /out/licenses/nghttp2/COPYING && \
    cp third_party/musl/COPYRIGHT /out/licenses/musl/COPYRIGHT && \
    find /out -exec touch -h -d @0 {} +

FROM scratch
ARG TARGETARCH
COPY --from=build /out/ /
COPY --from=build /src/build/$TARGETARCH/logagent /logagent
USER 65532:65532
ENTRYPOINT ["/logagent"]
