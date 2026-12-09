PYTHON ?= python3

.PHONY: build validate check

build:
	$(PYTHON) scripts/build.py

validate:
	$(PYTHON) scripts/validate.py

check: validate
