# Only for the disposable mesh lab. Never installed with the scanner.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache curl tcpdump tshark libcap-utils \
    && setcap cap_net_raw=ep "$(command -v tcpdump)"
COPY observe.sh /usr/local/bin/observe
RUN chmod 0555 /usr/local/bin/observe
ENV HOME=/tmp
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s CMD test -x /usr/local/bin/observe && test -w /tmp && tcpdump --version >/dev/null && tshark --version >/dev/null
CMD ["sleep", "1800"]
