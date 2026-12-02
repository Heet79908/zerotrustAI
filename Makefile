.PHONY: demo test bronze audit dashboard

# Replay bronze, the four decisions, hot reload, and tamper detection.
demo:
	bash scripts/demo.sh

test:
	uv run pytest

bronze:
	uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze

audit:
	uv run ztbroker-audit verify audit/audit.jsonl

dashboard:
	uv run --group dashboard streamlit run dashboard/app.py
