.PHONY: all build test race vet fmt fmt-check lint clean linux release check coverage bench integration oracle fixtures

GO      ?= go
BIN     ?= powguard
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS ?= -s -w -X main.version=$(VERSION)
COVERAGE_PROFILE ?= coverage.out

all: build

## 本机构建
build:
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/powguard
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o capsolve ./tools/capsolve

## 生产构建：静态、无 CGO、Linux amd64
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/powguard-linux-amd64 ./cmd/powguard
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/capsolve-linux-amd64 ./tools/capsolve
	@file dist/powguard-linux-amd64
	@sha256sum dist/powguard-linux-amd64 | tee dist/powguard-linux-amd64.sha256

release: linux
	@echo "产物：dist/powguard-linux-amd64（静态二进制，可直接 scp 到服务器）"

test:
	$(GO) test ./... -count=1

## 并发安全与数据竞争
race:
	$(GO) test -race ./... -count=1

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w cmd internal web tools

## 只读格式检查：make check 不得改动工作区文件
fmt-check:
	@out=$$(gofmt -l cmd internal web tools) || exit $$?; \
	if [ -n "$$out" ]; then \
		echo "以下文件未格式化（运行 make fmt）：" >&2; \
		echo "$$out" >&2; \
		exit 1; \
	fi
	@echo "fmt-check 通过"

coverage:
	$(GO) test -covermode=atomic -coverprofile=$(COVERAGE_PROFILE) ./... -count=1
	$(GO) tool cover -func=$(COVERAGE_PROFILE)

bench:
	$(GO) test -run '^$$' -bench=. -benchmem ./... -count=1

## 进程/恢复集成测试（含 TestIntegrationEventPipeline）
integration:
	$(GO) test -tags=integration -count=1 -run '^Test(GracefulShutdown|RestartAfterLastSiteDeleted|RestoreScript|StartupRejectsMismatchedMasterKey|OpsRoundTrip|OnlineBackupIncludesWAL|OpsRequireExistingDatabase|BackupPreservesV1|Integration.*)$$' ./cmd/powguard ./internal/api/admin

## 协议互操作（官方 → Go / Go → 官方）：默认在临时目录生成并验证，不覆盖仓库 testdata
oracle:
	@if [ ! -d tools/oracle/node_modules/@cap.js/server ] || [ ! -d tools/oracle/node_modules/capjs-core ]; then \
		echo "缺少 tools/oracle 依赖：cd tools/oracle && npm ci --ignore-scripts" >&2; \
		exit 1; \
	fi
	@set -eu; \
	tmp="$$(mktemp -d "$${TMPDIR:-/tmp}/powguard-oracle.XXXXXX")"; \
	trap 'rm -rf "$$tmp"' EXIT HUP INT TERM; \
	echo "oracle：临时 fixture 目录 $$tmp"; \
	( cd tools/oracle && node gen-fixtures.mjs --out "$$tmp" ); \
	log="$$tmp/go-test.log"; \
	if ! POWGUARD_FIXTURE_DIR="$$tmp" POWGUARD_REQUIRE_ORACLE=1 \
		$(GO) test -v -count=1 ./internal/protocol/... >"$$log" 2>&1; then \
		cat "$$log"; \
		exit 1; \
	fi; \
	cat "$$log"; \
	passes="$$(grep -c '^--- PASS: TestGoToOfficialDirection ' "$$log" || true)"; \
	skips="$$(grep -c '^--- SKIP: TestGoToOfficialDirection ' "$$log" || true)"; \
	if [ "$$passes" -ne 2 ] || [ "$$skips" -ne 0 ]; then \
		echo "oracle 失败：format1/format2 GoToOfficialDirection 必须都实际执行（PASS=$$passes SKIP=$$skips）" >&2; \
		exit 1; \
	fi; \
	echo "oracle 通过：format1 + format2 GoToOfficialDirection 均实际执行"

## 显式重写仓库 testdata fixtures
fixtures:
	@if [ ! -d tools/oracle/node_modules/@cap.js/server ] || [ ! -d tools/oracle/node_modules/capjs-core ]; then \
		echo "缺少 tools/oracle 依赖：cd tools/oracle && npm ci --ignore-scripts" >&2; \
		exit 1; \
	fi
	cd tools/oracle && node gen-fixtures.mjs --out ../../testdata

check: fmt-check vet race
	@echo "check 通过（fmt-check + vet + race）"

clean:
	rm -rf dist $(BIN) capsolve
