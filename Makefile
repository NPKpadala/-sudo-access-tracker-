PYTHON ?= python3
SAMPLE_ROOT := examples/sample-host
BUILD := build

.PHONY: help test sample report lint clean check-safety install

help:
	@echo "make test     - run the 115 unit tests (no root, no network)"
	@echo "make sample   - regenerate the sample log and build a sample report"
	@echo "make lint     - pyflakes, if available"
	@echo "make clean    - remove generated files"
	@echo "make install  - install to /opt/sudo-access-tracker (needs root)"

test:
	$(PYTHON) -m unittest discover -s tests -v

sample: report

report:
	@mkdir -p $(BUILD)
	$(PYTHON) examples/generate_sample_log.py
	$(PYTHON) -m sudotracker \
	    --root $(SAMPLE_ROOT) \
	    --hostname app-prod-web01 \
	    --output $(BUILD)/sample-report.html \
	    --json $(BUILD)/sample-report.json
	@echo "open $(BUILD)/sample-report.html"

lint:
	@$(PYTHON) -m pyflakes sudotracker tests examples 2>/dev/null \
	    || echo "pyflakes not installed; skipping"
	@$(PYTHON) -m compileall -q sudotracker tests examples >/dev/null && echo "syntax ok"

check-safety:
	$(PYTHON) -m unittest tests.test_analysis.SafetyTests -v

install:
	install -d -m 0755 /opt/sudo-access-tracker/bin
	cp -r sudotracker /opt/sudo-access-tracker/
	install -m 0755 bin/sudo-access-tracker /opt/sudo-access-tracker/bin/
	install -d -m 0750 /var/lib/sudo-access-tracker
	install -m 0644 packaging/sudo-access-tracker.service /etc/systemd/system/
	install -m 0644 packaging/sudo-access-tracker.timer /etc/systemd/system/
	@echo "installed. enable with: systemctl enable --now sudo-access-tracker.timer"

clean:
	rm -rf $(BUILD)
	find . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
	find . -name '*.pyc' -delete
