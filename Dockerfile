FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS console
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci --ignore-scripts
COPY web/build.mjs ./
COPY web/src ./src
COPY docs/assets/mark.svg /src/docs/assets/mark.svg
RUN npm run build

FROM golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY version.txt ./
COPY cmd ./cmd
COPY --from=console /src/cmd/kubepqc/ui ./cmd/kubepqc/ui
COPY internal ./internal
RUN VERSION="$(tr -d '\r\n' < version.txt)" \
	&& CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.buildVersion=${VERSION}" \
		-o /out/ ./cmd/kubepqc ./cmd/kubepqc-tls-demo

# Both binaries are static. Keep the system CA bundle for peer verification.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS demo
COPY --from=build /out/kubepqc-tls-demo /kubepqc-tls-demo
USER 65532:65532
ENTRYPOINT ["/kubepqc-tls-demo"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION=dev
LABEL org.opencontainers.image.version=$VERSION
COPY --from=build /out/kubepqc /kubepqc
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s CMD ["/kubepqc", "--healthcheck"]
ENTRYPOINT ["/kubepqc"]
