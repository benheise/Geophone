# Test target for ci/smoke-test.sh only; never published.
# CI passes the build image by the digest whose signature it verified
# (ci/resolve-bases.sh).
ARG GO_IMAGE=cgr.dev/chainguard/go:latest

FROM ${GO_IMAGE} AS build
ENV CGO_ENABLED=0
COPY . /src
WORKDIR /src
RUN go vet ./... && go build -trimpath -ldflags="-s -w" -o /out/target .

FROM scratch
COPY --from=build /out/target /target
USER 65532:65532
EXPOSE 8080 8443 8444 8445 8446 9443
ENTRYPOINT ["/target"]
