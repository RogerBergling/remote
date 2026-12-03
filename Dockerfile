# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

RUN mkdir -p /out/data && touch /out/data/.keep

ARG VERSION=0.1.0-dev
ARG COMMIT=local
ARG BUILD_DATE=

RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w \
      -X github.com/RogerBergling/remote/internal/version.Version=${VERSION} \
      -X github.com/RogerBergling/remote/internal/version.Commit=${COMMIT} \
      -X github.com/RogerBergling/remote/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/remote ./cmd/remote

RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w \
      -X github.com/RogerBergling/remote/internal/version.Version=${VERSION} \
      -X github.com/RogerBergling/remote/internal/version.Commit=${COMMIT} \
      -X github.com/RogerBergling/remote/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/remote-agent ./cmd/agent

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="remote" \
      org.opencontainers.image.description="Self-hosted remote support broker" \
      org.opencontainers.image.source="https://github.com/RogerBergling/support" \
      org.opencontainers.image.licenses="TBD"

COPY --from=build /out/remote /usr/local/bin/remote
COPY --from=build /out/remote-agent /usr/local/bin/remote-agent
COPY --from=build --chown=nonroot:nonroot /out/data /data

USER nonroot:nonroot
EXPOSE 8080 8081 8082
ENTRYPOINT ["/usr/local/bin/remote"]
