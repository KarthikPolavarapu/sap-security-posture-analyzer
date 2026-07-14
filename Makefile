.PHONY: install test validate rules scan sarif graph benchmark build web streamlit clean

install:
	python -m pip install -e ".[dev]"

test:
	python -m pytest -q

validate:
	sap-analyzer validate-rules

rules:
	sap-analyzer rules lint
	sap-analyzer rules test --require-all-triggered

scan:
	sap-analyzer scan --connector mock --db /tmp/sap-scans.db --output reports/sample.json --format json

sarif:
	sap-analyzer scan --connector mock --db /tmp/sap-scans.db --output reports/sample.sarif --format sarif

graph:
	sap-analyzer graph --connector mock --output reports/authorization-graph.json

benchmark:
	sap-analyzer benchmark --connector mock --runs 3 --output reports/benchmark.json

build:
	python -m build

web:
	uvicorn sap_security_analyzer.web.server:app --reload --host 127.0.0.1 --port 8000

streamlit:
	streamlit run sap_security_analyzer/dashboard/app.py

clean:
	rm -rf .pytest_cache build dist *.egg-info reports artifacts
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
