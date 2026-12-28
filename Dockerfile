FROM golang:1.27.5-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/api \
    ./cmd/api

FROM alpine:3.23.6

RUN apk upgrade --no-cache

RUN addgroup -S app && adduser -S -G app app

WORKDIR /app
COPY --from=build /out/api /usr/local/bin/api

USER app
ENV APP_ENV=production \
    SERVER_ADDR=:8080 \
    LOG_FORMAT=json

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
    CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/api"]