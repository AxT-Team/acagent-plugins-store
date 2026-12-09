PYTHON ?= python3

.PHONY: build sign validate validate-remote check

build:
	$(PYTHON) scripts/build.py

sign:
	$(PYTHON) scripts/build.py --sign

validate:
	$(PYTHON) scripts/validate.py

validate-remote:
	$(PYTHON) scripts/validate.py --verify-remote

check: validate
