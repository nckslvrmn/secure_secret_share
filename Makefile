.PHONY: all clean deps wasm wasm-build server client fmt fmt-check test lint check

all: clean wasm deps server

deps:
	@go mod download

wasm-build:
	cd wasm && cargo build --locked --release --target wasm32-unknown-unknown

wasm: wasm-build
	PATH="$(HOME)/.cargo/bin:$(PATH)" wasm-bindgen --target web --no-typescript --force-enable-abort-handler --out-name crypto \
		--out-dir web/static/ \
		wasm/target/wasm32-unknown-unknown/release/whisper_crypto.wasm
	@if command -v wasm-opt >/dev/null 2>&1; then \
		wasm-opt --enable-exception-handling -Os web/static/crypto_bg.wasm -o web/static/crypto_bg.wasm; \
	fi
	@gzip -9 -k -f web/static/crypto_bg.wasm
	@if command -v brotli >/dev/null 2>&1; then \
		brotli -9 -k -f web/static/crypto_bg.wasm; \
	fi
	@echo "WASM build complete. Size: $$(ls -lh web/static/crypto_bg.wasm | awk '{print $$5}')"

server: deps
	@echo "Building server..."
	@CGO_ENABLED=1 go build -o whisper ./cmd/server
	@echo "Server build complete"

client: deps
	@echo "Building Go client..."
	@go build -o whisper-client ./cmd/client
	@echo "Client build complete"

fmt:
	gofmt -w cmd internal pkg
	cd wasm && cargo fmt

fmt-check:
	@files=$$(gofmt -l cmd internal pkg) || exit 1; \
		if [ -n "$$files" ]; then echo "$$files"; echo "Run make fmt"; exit 1; fi
	cd wasm && cargo fmt --check

test:
	CGO_ENABLED=1 go test -race ./...
	cd wasm && cargo test --locked --release --lib

lint:
	go vet ./...
	cd wasm && cargo clippy --locked --all-targets -- -D warnings

check: fmt-check lint test wasm-build

clean:
	rm -f whisper whisper-client
	rm -f web/static/crypto_bg.wasm*
	rm -f web/static/crypto.js
	rm -f web/static/wasm_exec.js
	rm -f web/static/*.br
	rm -f web/static/*.gz
