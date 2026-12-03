# The agent's container image, for the Kubernetes DaemonSet in
# deploy/kubernetes. The eBPF objects are committed, so no clang is needed.
#   docker build -t ariadne:dev .
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS TARGETARCH VERSION=0.1.0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /ariadne ./cmd/ariadne

# Runs as root: loading eBPF programs and reading other processes' /proc
# entries need it, with the capabilities the DaemonSet grants.
FROM gcr.io/distroless/static-debian12
COPY --from=build /ariadne /usr/bin/ariadne
ENTRYPOINT ["/usr/bin/ariadne"]
CMD ["run", "--quiet", "--jsonl", "-"]
