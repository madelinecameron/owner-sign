# `make verify` answers "is this change shippable": exit 0 means yes. It never
# prompts, and writes .verify/summary.md (one row per step) with each step's log
# beside it, on a failing run too.

VERIFY_DIR ?= .verify
VERIFY_SUMMARY := $(VERIFY_DIR)/summary.md

CONVENTIONS_UPSTREAM ?= origin/main

# conventions is defined first; plain make still runs verify.
.DEFAULT_GOAL := verify

.PHONY: verify verify-full conventions conventions-baseline

# $(call verify_step,name,command): run command with its output in
# .verify/<name>.log, add a summary row, and stop on failure.
define verify_step
	@start=$$(date +%s); \
	if ( $(2) ) >$(VERIFY_DIR)/$(1).log 2>&1 </dev/null; then res=pass; else res=fail; fi; \
	printf '| %s | %s | %ss |\n' '$(1)' "$$res" "$$(( $$(date +%s) - start ))" >>$(VERIFY_SUMMARY); \
	echo "$$res  $(1)"; \
	if [ "$$res" = fail ]; then \
		tail -n 60 $(VERIFY_DIR)/$(1).log; \
		echo "verify: step '$(1)' failed; log in $(VERIFY_DIR)/$(1).log, summary in $(VERIFY_SUMMARY)"; \
		exit 1; \
	fi
endef

define verify_reset
	@rm -rf $(VERIFY_DIR) && mkdir -p $(VERIFY_DIR)
	@printf '| step | result | time |\n| --- | --- | --- |\n' >$(VERIFY_SUMMARY)
endef

define verify_fast
	$(call verify_step,syntax,bash -n owner-sign)
	$(call verify_step,test,python3 -B -m unittest discover -s tests -v)
endef

# Pinned ast-grep (requirements-conventions.txt) in .tools/venv/, reinstalled when the pin changes.
conventions_deps = cmp -s requirements-conventions.txt .tools/venv/requirements-conventions.txt || \
	{ python3 -m venv .tools/venv && .tools/venv/bin/pip install -q -r requirements-conventions.txt && \
	cp requirements-conventions.txt .tools/venv/; }

# ast-grep fails on findings not in .conventions-baseline; qlty smells only reports.
conventions_run = $(conventions_deps) && \
	printf '== ast-grep (rules/, baseline .conventions-baseline)\n' && \
	.tools/venv/bin/ast-grep scan --json=compact | python3 scripts/conventions_baseline.py .conventions-baseline && \
	printf '== qlty smells vs %s (report only)\n' '$(CONVENTIONS_UPSTREAM)' && \
	{ { [ -x .tools/qlty ] || sh scripts/install-qlty; } && .tools/qlty smells --upstream $(CONVENTIONS_UPSTREAM) || \
	printf 'qlty smells did not finish; it only reports, so the step goes on\n'; }

## conventions: ast-grep rules against the baseline, then qlty smells; writes .verify/conventions.log
conventions:
	$(verify_reset)
	$(call verify_step,conventions,$(conventions_run))

## conventions-baseline: rewrite .conventions-baseline from the current ast-grep findings
conventions-baseline:
	$(conventions_deps)
	.tools/venv/bin/ast-grep scan --json=compact | python3 scripts/conventions_baseline.py .conventions-baseline --write

## verify: conventions, shell syntax check and unit tests; writes .verify/summary.md
verify: conventions
	$(verify_fast)
	@echo "verify passed; summary in $(VERIFY_SUMMARY)"

## verify-full: everything verify runs (what CI runs)
verify-full: conventions
	$(verify_fast)
	@echo "verify-full passed; summary in $(VERIFY_SUMMARY)"
