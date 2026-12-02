.PHONY: demo test bronze audit dashboard

# One command: tools, broker, bronze, four decisions, tamper check.
demo:
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts/demo.ps1

test:
	uv run pytest

bronze:
	uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze

audit:
	uv run ztbroker-audit verify audit/audit.jsonl

dashboard:
	uv run --group dashboard streamlit run dashboard/app.py
