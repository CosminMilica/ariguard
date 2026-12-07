# AriGuard Console backend: Go API + SQLite, one static binary.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETARCH
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH go build -o /console .

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN mkdir -p /data && chown 65532:65532 /data
COPY --from=build /console /usr/local/bin/console
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["console"]
CMD ["--addr", ":8080", "--db", "/data/ariguard-console.db"]
