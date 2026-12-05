# One-command evaluation: `make run` (offline, deterministic, < 3 min). Exits non-zero on failure.
UV ?= uv
SEED ?= 20261205


.PHONY: run test check bench-day bench-concurrency s2s-clips s2s audit-s2s dashboard eval-gemini docker-build docker-run clean

run:            ## sample evaluation end-to-end (no network, no model downloads)
	$(UV) sync --frozen --quiet
	$(UV) run --frozen python -m sentinel.eval.harness --seed $(SEED)

test:           ## automated invariant / adversarial / integration tests
	$(UV) sync --frozen --quiet
	$(UV) run --frozen pytest

check: test run

eval-gemini:    ## optional: evaluation with the Gemini semantic auditor (needs GEMINI_API_KEY)
	$(UV) run --frozen python -m sentinel.eval.harness --seed $(SEED) --semantic gemini

s2s-clips:      ## optional: synthesize customer audio clips (needs GEMINI_API_KEY)
	$(UV) run --frozen python scripts/s2s/make_clips.py

s2s:            ## optional: Gemini Live speech-to-speech experiment (needs GEMINI_API_KEY)
	$(UV) run --frozen python scripts/s2s/run_live.py

audit-s2s:      ## audit recorded S2S calls with Sentinel
	$(UV) run --frozen python -m sentinel.eval.audit_file reports/s2s/*.events.jsonl --db reports/s2s_audit.db

dashboard:      ## evidence dashboard on http://127.0.0.1:8000 (run `make run` first)
	SENTINEL_DB=reports/sentinel.db $(UV) run --frozen uvicorn sentinel.api.app:app --port 8000

bench-day:      ## 100,000-call day: realistic overlap, scored per call (~15-20 min, ~4 GB temp disk)
	$(UV) run --frozen python scripts/bench/day.py --calls 100000

bench-concurrency: ## K concurrent interleaved calls, short and long, at 2,000 ev/s
	$(UV) run --frozen python scripts/bench/concurrency.py 2000

docker-build:
	docker build -t sentinel:0.1 .

docker-run:
	docker run --rm sentinel:0.1

clean:
	rm -rf reports/*.db* reports/report.* .pytest_cache
