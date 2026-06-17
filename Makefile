APP_NAME := fs290
VERSION  := $(shell cat .version)

.PHONY: build run clean docker rpm

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
	  -buildvcs=false \
	  -ldflags "-s -w -extldflags=-static -X main.version=$(VERSION)" \
	  -o $(APP_NAME) .

run:
	go run . --config config.yaml

clean:
	rm -f $(APP_NAME)
	rm -rf bin/

docker:
	docker build \
	  --build-arg VERSION=$(VERSION) \
	  --build-arg BUILD_DATE=$(shell date -u +"%Y-%m-%dT%H:%M:%SZ") \
	  -t $(APP_NAME):$(VERSION) \
	  -t $(APP_NAME):latest \
	  .

rpm: clean
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
	  -buildvcs=false \
	  -ldflags "-s -w -extldflags=-static -X main.version=$(VERSION)" \
	  -o bin/$(APP_NAME) .
	VERSION=$(VERSION) nfpm package --packager rpm
	rm -rf bin/
