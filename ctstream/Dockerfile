FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -o /ctstream .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 1000 ctuser
COPY --from=build /ctstream /usr/local/bin/ctstream
USER ctuser
ENTRYPOINT ["/usr/local/bin/ctstream"]
