.PHONY: all build build-gui test clean run

BINARY_NAME=HeX_Editor_agy.exe
CMD_PATH=./cmd/hex-editor-agy

all: test build-gui

build:
	go build -o $(BINARY_NAME) $(CMD_PATH)

build-gui:
	go build -ldflags="-s -w -H=windowsgui" -o $(BINARY_NAME) $(CMD_PATH)

test:
	go test -v ./internal/... ./pkg/...

run:
	go run $(CMD_PATH)

clean:
	del /Q $(BINARY_NAME) 2>nul || true
