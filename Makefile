PYTHON ?= python3

.PHONY: build validate validate-remote check

build:
	$(PYTHON) scripts/build.py

validate:
	$(PYTHON) scripts/validate.py

validate-remote:
	$(PYTHON) scripts/validate.py --verify-remote

check: validate
