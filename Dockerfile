# Base images are pinned by digest (Dependabot keeps them current).

# Build: cross-compiles on the build platform, so no emulation is needed.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/trickyvalkeybrowser ./cmd/trickyvalkeybrowser

# Runtime: distroless static, non-root. Writes nothing to disk, so a read-only
# root filesystem works.
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/trickyvalkeybrowser /trickyvalkeybrowser
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/trickyvalkeybrowser"]
