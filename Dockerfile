# syntax=docker/dockerfile:1
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY version.txt ./
COPY cmd ./cmd
COPY internal ./internal
RUN VERSION="$(tr -d '\r\n' < version.txt)" \
	&& CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.buildVersion=${VERSION}" -o /out/kubepqc ./cmd/kubepqc \
	&& CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.buildVersion=${VERSION}" -o /out/kubepqc-tls-demo ./cmd/kubepqc-tls-demo

# Includes the system CA bundle required for ordinary certificate validation.
FROM gcr.io/distroless/base-debian12:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.version=$VERSION
COPY --from=build /out/kubepqc /kubepqc
COPY --from=build /out/kubepqc-tls-demo /kubepqc-tls-demo
USER 65532:65532
ENTRYPOINT ["/kubepqc"]
