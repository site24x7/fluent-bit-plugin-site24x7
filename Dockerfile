# Build stage: compile the Go output plugin as a shared library
FROM golang:1.22 AS builder
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN go build -trimpath -buildmode=c-shared -o /out_site24x7.so .

# Runtime stage: official Fluent Bit image with the plugin preloaded
FROM fluent/fluent-bit:3.1
COPY --from=builder /out_site24x7.so /fluent-bit/lib/out_site24x7.so
COPY examples/fluent-bit.conf /fluent-bit/etc/fluent-bit.conf

ENTRYPOINT ["/fluent-bit/bin/fluent-bit"]
CMD ["-e", "/fluent-bit/lib/out_site24x7.so", "-c", "/fluent-bit/etc/fluent-bit.conf"]
