P4C ?= p4c-bm2-ss
PYTHON ?= $(CURDIR)/.venv/bin/python
GO ?= go
SUDO ?= sudo

override BUILD_DIR := build
P4_SOURCE := p4/qos.p4
P4_JSON := $(BUILD_DIR)/qos.json
P4INFO := $(BUILD_DIR)/qos.p4info.txtpb
CONTROLLER := $(BUILD_DIR)/qos-controller
CONTROLLER_SOURCES := $(wildcard controller/*.go)

.PHONY: build test test-unit test-integration run clean

build: $(P4_JSON) $(P4INFO) $(CONTROLLER)

$(P4_JSON) $(P4INFO) &: $(P4_SOURCE) Makefile
	mkdir -p $(BUILD_DIR)
	$(P4C) --std p4-16 --Werror \
		--p4runtime-files $(P4INFO) --p4runtime-format text \
		-o $(P4_JSON) $(P4_SOURCE)

$(CONTROLLER): $(CONTROLLER_SOURCES) go.mod go.sum
	mkdir -p $(BUILD_DIR)
	$(GO) build -o $(CONTROLLER) ./controller

test: test-unit test-integration

test-unit: build
	$(GO) test ./...
	$(GO) vet ./...
	"$(PYTHON)" -m unittest discover -s tests -p 'test_structure.py' -v
	"$(PYTHON)" -m unittest discover -s tests -p 'test_meter_timing.py' -v
	"$(PYTHON)" -m py_compile lab/qos_topology.py tests/*.py

test-integration: build
	$(SUDO) "$(PYTHON)" -B tests/test_forwarding.py -v

run: build
	$(SUDO) "$(PYTHON)" -B lab/qos_topology.py \
		--controller $(CONTROLLER) --p4info $(P4INFO) \
		--device-config $(P4_JSON)

clean:
	$(RM) -r -- build
	find lab tests -type d \
		\( -name '__pycache__' -o -name '.pytest_cache' \
		-o -name '.mypy_cache' -o -name '.ruff_cache' \) \
		-prune -exec $(RM) -r -- {} +
	find lab tests -type f \
		\( -name '*.pyc' -o -name '*.pyo' \) \
		-exec $(RM) -- {} +
