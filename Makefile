PLUGIN = out_site24x7.so

.PHONY: all build test clean docker

all: build

build:
	go build -trimpath -buildmode=c-shared -o $(PLUGIN) .

test:
	go test ./pkg/...

clean:
	rm -f $(PLUGIN) out_site24x7.h

docker:
	docker build -t site24x7/fluent-bit-site24x7 .
