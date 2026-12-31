# libcoap with OSCORE and OpenSSL (DTLS/TLS), used as the CoAP/OSCORE reference peer.
#
#   docker build -t kcoap/libcoap interop/libcoap
#   docker run --rm --network host kcoap/libcoap coap-server -v 7
#
# The examples land in /usr/local/bin: coap-client, coap-server, coap-rd and oscore-interop-server, the server of
# the OSCORE interop test specification, whose contexts are in /usr/local/share/oscore-interop. LIBCOAP_REF pins the
# version every interop run uses.

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        autoconf automake build-essential ca-certificates git libssl-dev libtool pkg-config \
    && rm -rf /var/lib/apt/lists/*

ARG LIBCOAP_REF=v4.3.5b
# The commit of that tag: a tag can be moved.
ARG LIBCOAP_COMMIT=851533c3cf63d16984d370ce39d586ecb3694971
RUN git clone --depth 1 --branch "${LIBCOAP_REF}" https://github.com/obgm/libcoap.git /src/libcoap \
    && test "$(git -C /src/libcoap rev-parse HEAD)" = "${LIBCOAP_COMMIT}"

WORKDIR /src/libcoap
RUN ./autogen.sh \
    && ./configure \
        --enable-oscore --enable-tcp --enable-websockets --enable-server-mode --enable-client-mode \
        --enable-proxy-code --with-openssl --enable-examples \
        --disable-doxygen --disable-manpages --enable-tests=no \
    && make -j"$(nproc)" \
    && make install \
    && ldconfig

# libcoap builds it for `make check` only.
RUN make -C examples oscore-interop-server \
    && ./libtool --mode=install install examples/oscore-interop-server /usr/local/bin/ \
    && cp -r examples/interop /usr/local/share/oscore-interop

WORKDIR /work
CMD ["coap-server", "-v", "7"]
