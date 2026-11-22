# syntax=docker/dockerfile:1
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/kubelattice ./cmd/kubelattice \
	&& CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/kubelattice-tls-demo ./cmd/kubelattice-tls-demo

# Includes the system CA bundle required for ordinary certificate validation.
FROM gcr.io/distroless/base-debian12:nonroot
COPY --from=build /out/kubelattice /kubelattice
COPY --from=build /out/kubelattice-tls-demo /kubelattice-tls-demo
USER 65532:65532
ENTRYPOINT ["/kubelattice"]
