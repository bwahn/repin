.PHONY: build test test-race vet lint demo-up demo-down demo-walkthrough demo-walkthrough-nginx demo-walkthrough-apache

build:
	CGO_ENABLED=0 go build -o bin/repin-agent ./cmd/repin-agent

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed; falling back to go vet" >&2; \
		go vet ./...; \
	fi

demo-up:
	docker compose -f deploy/demo/docker-compose.yml up -d --build

demo-down:
	docker compose -f deploy/demo/docker-compose.yml down

demo-walkthrough:
	bash deploy/demo/walkthrough.sh

demo-walkthrough-nginx:
	bash deploy/demo/nginx-walkthrough.sh

demo-walkthrough-apache:
	bash deploy/demo/apache-walkthrough.sh
