# Eclipse Californium (Java) with EDHOC, from the `edhoc` branch that a co-author of RFC 9668 keeps: a CoAP, OSCORE and
# EDHOC peer for kcoap with every method and the cipher suites 0 to 3, credentials by kid, by value, x5t and x5chain,
# and the EDHOC + OSCORE request.
#
#   docker build -t kcoap/californium:fbc0c39 interop/californium
#   docker run --rm --network host -v "$PWD:/conf" kcoap/californium:fbc0c39 server 5683 /conf/server.cbor
#                                                                                      (see peer/Peer.java)
#
# Released Californium has no EDHOC. The source is pinned by commit, the base images by digest and the libraries by
# hash; javac builds the five modules the peer needs in a few seconds, where Maven would download its plugins first.

FROM eclipse-temurin:21-jdk-alpine@sha256:c07bb82e004a166b5d3d63b84ad70e2e822f228505e2e0c0b8dfdc2890d22f13 AS build

RUN apk add --no-cache git

# git checks what it fetched against the commit id.
ARG CALIFORNIUM_REF=fbc0c397a9954deb6fdcf750ff43f02425addc36
RUN git init -q /src && cd /src \
    && git fetch -q --depth 1 https://github.com/rikard-sics/californium.git "${CALIFORNIUM_REF}" \
    && git checkout -q FETCH_HEAD

ARG CENTRAL=https://repo1.maven.org/maven2
ADD --checksum=sha256:415630df447588834ac747800a6b7fac67ff8b8092862f4e3f5283f568bfc2ec \
    ${CENTRAL}/com/upokecenter/cbor/4.5.6/cbor-4.5.6.jar /jars/
ADD --checksum=sha256:ed894dcb68b9aa22320d6813950d8321d4f82c2c78e68770a443df33e36bdd4e \
    ${CENTRAL}/com/github/peteroupc/numbers/1.8.2/numbers-1.8.2.jar /jars/
ADD --checksum=sha256:9afa371db3083782216e63e706d83a50d19c7e8db74af47e7339c419380f82bb \
    ${CENTRAL}/com/github/peteroupc/datautilities/1.1.0/datautilities-1.1.0.jar /jars/
ADD --checksum=sha256:a7cb1b85c16e2f0730b9204106929a1d9aaae1df728adc7041a8b8b605692140 \
    ${CENTRAL}/net/i2p/crypto/eddsa/0.2.0/eddsa-0.2.0.jar /jars/
ADD --checksum=sha256:fa0041a36f9f20af3c6b8dbf6eb49a969e2c9cc029049d61acc526ba3247b3ef \
    ${CENTRAL}/org/bouncycastle/bcprov-jdk15on/1.67/bcprov-jdk15on-1.67.jar /jars/
ADD --checksum=sha256:7b751d952061954d5abfed7181c1f645d336091b679891591d63329c622eb832 \
    ${CENTRAL}/org/slf4j/slf4j-api/2.0.17/slf4j-api-2.0.17.jar /jars/
ADD --checksum=sha256:ddfea59ac074c6d3e24ac2c38622d2d963895e17f70b38ed4bdae4d780be6964 \
    ${CENTRAL}/org/slf4j/slf4j-simple/2.0.17/slf4j-simple-2.0.17.jar /jars/

COPY peer /src/peer
RUN cd /src && find peer element-connector/src/main californium-core/src/main scandium-core/src/main \
        cf-oscore/src/main cf-edhoc/src/main -name '*.java' > /sources.txt \
    && javac -nowarn -d /classes -cp '/jars/*' @/sources.txt

FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70

COPY --from=build /jars /jars
COPY --from=build /classes /classes

# 15 minutes at most: a test that was killed leaves no container behind.
ENTRYPOINT ["timeout", "900", "java", "-Xmx128m", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-cp", "/classes:/jars/*", "Peer"]
