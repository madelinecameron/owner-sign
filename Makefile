# `make verify` answers "is this change shippable": exit 0 means yes. It never
# prompts, and writes .verify/summary.md (one row per step) with each step's log
# beside it, on a failing run too.

VERIFY_DIR ?= .verify
VERIFY_SUMMARY := $(VERIFY_DIR)/summary.md

.PHONY: verify verify-full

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

## verify: shell syntax check and unit tests; writes .verify/summary.md
verify:
	$(verify_reset)
	$(verify_fast)
	@echo "verify passed; summary in $(VERIFY_SUMMARY)"

## verify-full: everything verify runs (what CI runs)
verify-full:
	$(verify_reset)
	$(verify_fast)
	@echo "verify-full passed; summary in $(VERIFY_SUMMARY)"
