# syntax=docker/dockerfile:1

# ---- build stage ----
FROM --platform=$BUILDPLATFORM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X github.com/fitbeard/radosgw-pod-identity-webhook/internal/buildinfo.Version=${VERSION} -X github.com/fitbeard/radosgw-pod-identity-webhook/internal/buildinfo.Commit=${COMMIT} -X github.com/fitbeard/radosgw-pod-identity-webhook/internal/buildinfo.Date=${DATE}" \
    -o /out/radosgw-pod-identity-webhook ./cmd/radosgw-pod-identity-webhook

# ---- runtime stage ----
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/radosgw-pod-identity-webhook /usr/bin/radosgw-pod-identity-webhook
EXPOSE 8443 9090
USER nonroot:nonroot
ENTRYPOINT ["/usr/bin/radosgw-pod-identity-webhook"]
