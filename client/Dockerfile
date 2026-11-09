FROM alpine:latest AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /build
COPY main.c .
RUN gcc -static main.c -o mycli
FROM alpine:latest
WORKDIR /app
COPY --from=builder /build/mycli .
ENTRYPOINT ["./mycli"]