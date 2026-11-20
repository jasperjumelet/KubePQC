# syntax=docker/dockerfile:1
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/pqc-audit ./cmd/pqc-audit \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/pqc-tls-demo ./cmd/pqc-tls-demo

# Includes the system CA bundle required for ordinary certificate validation.
FROM gcr.io/distroless/base-debian12:nonroot
COPY --from=build /out/pqc-audit /pqc-audit
COPY --from=build /out/pqc-tls-demo /pqc-tls-demo
USER 65532:65532
ENTRYPOINT ["/pqc-audit"]
