BINARY := rootcheck
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

.PHONY: all build test install clean

all: build

build:
	go build -o $(BINARY) .

test:
	go test ./...

install: build
	install -d $(BINDIR)
	install $(BINARY) $(BINDIR)/$(BINARY)

clean:
	rm -f $(BINARY)
