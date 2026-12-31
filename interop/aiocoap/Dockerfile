# aiocoap (Python) with EDHOC through lakers (Rust), the second CoAP and OSCORE peer of kcoap and the one that runs
# EDHOC over CoAP and the EDHOC + OSCORE request (RFC 9528 Appendix A.2, RFC 9668).
#
#   docker build -t kcoap/aiocoap:0.4.18 interop/aiocoap
#   docker run --rm --network host kcoap/aiocoap:0.4.18 server --port 5683   (see peer/server.py and peer/client.py)
#
# The base image is pinned by digest and every package by version and hash (requirements.txt), so a build is the same
# everywhere. aiocoap and lakers are the pure releases of PyPI; the two peer programs use their public interface.

FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7

COPY requirements.txt /requirements.txt
RUN pip install --no-cache-dir --no-deps --require-hashes -r /requirements.txt

COPY peer /peer
# Plain UDP and TCP; the test names the address, and its credentials choose OSCORE.
ENV AIOCOAP_SERVER_TRANSPORT=oscore:udp6:tcpserver AIOCOAP_CLIENT_TRANSPORT=oscore:udp6:tcpclient PYTHONUNBUFFERED=1

ENTRYPOINT ["/peer/run"]
CMD ["server"]
