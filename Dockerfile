FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hunter ./cmd/hunter

FROM alpine:3.22
RUN apk add --no-cache ca-certificates curl tzdata
COPY --from=build /out/hunter /usr/local/bin/hunter
ENV HUNTER_DATA_DIR=/data \
    HUNTER_LISTEN=0.0.0.0:8788
VOLUME ["/data"]
EXPOSE 8788
ENTRYPOINT ["hunter"]
