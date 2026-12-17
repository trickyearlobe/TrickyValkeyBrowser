# Build
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/trickyvalkeybrowser ./cmd/trickyvalkeybrowser

# Runtime: distroless static, non-root. Writes nothing to disk, so a read-only
# root filesystem works.
FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/trickyvalkeybrowser /trickyvalkeybrowser
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/trickyvalkeybrowser"]
