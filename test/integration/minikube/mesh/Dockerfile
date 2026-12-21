# Only for the disposable mesh lab. Never installed with the scanner.
FROM alpine:3.25
RUN apk add --no-cache curl tcpdump tshark libcap-utils \
    && setcap cap_net_raw=ep "$(command -v tcpdump)"
COPY observe.sh /usr/local/bin/observe
RUN chmod 0555 /usr/local/bin/observe
ENV HOME=/tmp
USER 65532:65532
CMD ["sleep", "1800"]
