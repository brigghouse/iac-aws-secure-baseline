# Local equivalents of the CI jobs. Each target needs the matching tool on
# PATH (versions pinned in .github/workflows/ci.yml).

ROOTS := modules/kms modules/logging modules/network modules/iam modules/detect environments/dev environments/org
PLAN_DIR ?= .plans

.PHONY: all fmt validate test tflint checkov trivy policy mutation actionlint clean

all: fmt validate test tflint checkov trivy policy mutation actionlint

fmt:
	terraform fmt -check -recursive -diff

validate:
	@set -e; for d in $(ROOTS); do \
	  echo "== validate $$d"; \
	  terraform -chdir=$$d init -backend=false -input=false >/dev/null; \
	  terraform -chdir=$$d validate; \
	done

test: validate
	@set -e; for d in $(ROOTS); do echo "== test $$d"; terraform -chdir=$$d test; done

tflint:
	tflint --init
	tflint --recursive --config "$(CURDIR)/.tflint.hcl" --format compact

checkov:
	checkov --directory . --framework terraform --quiet --compact

trivy:
	trivy config --severity HIGH,CRITICAL --exit-code 1 --skip-dirs '**/.terraform' --skip-dirs '$(PLAN_DIR)' .

policy:
	opa fmt --list --fail policy
	opa check --strict policy
	opa test policy
	./scripts/plan-json.sh environments/dev $(PLAN_DIR)/dev.json
	./scripts/plan-json.sh environments/org $(PLAN_DIR)/org.json
	conftest test --all-namespaces --policy policy $(PLAN_DIR)/dev.json $(PLAN_DIR)/org.json

mutation:
	python3 scripts/mutation_check.py

actionlint:
	actionlint

clean:
	rm -rf $(PLAN_DIR)
	find . -type d -name .terraform -prune -exec rm -rf {} +
