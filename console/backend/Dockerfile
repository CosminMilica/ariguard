# AriGuard Console backend: Go API + SQLite, one static binary.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETARCH
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH go build -o /console .

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk upgrade --no-cache && mkdir -p /data && chown 65532:65532 /data
COPY --from=build /console /usr/local/bin/console
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["console"]
CMD ["--addr", ":8080", "--db", "/data/ariguard-console.db"]
