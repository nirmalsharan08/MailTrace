.PHONY: dev-backend dev-frontend dev test samples train clean lint format lint-fix verify purge

# Backend development
dev-backend:
	uvicorn app.main:app --reload --app-dir backend --host 0.0.0.0 --port 8000

# Frontend development
dev-frontend:
	cd frontend && npm run dev

# Run both (shows instructions)
dev:
	@echo "Run two terminals:"
	@echo "  Terminal 1: make dev-backend"
	@echo "  Terminal 2: make dev-frontend"

# Tests
test:
	cd backend && python -m pytest -v --tb=short

# Coverage
coverage:
	cd backend && python -m pytest --cov=app --cov-report=term-missing

# Generate sample emails
samples:
	python scripts/make_samples.py

# Train ML model
train:
	python ml/train.py

# Purge expired data (retention policy)
purge:
	python -m app.maintenance purge

# Lint check
lint:
	cd backend && ruff check

# Format
format:
	cd backend && ruff format

# Lint with auto-fix
lint-fix:
	cd backend && ruff check --fix

# Verify audit chain
verify:
	python -c "from app.forensics.custody import verify_audit_chain; import json; print(json.dumps(verify_audit_chain(), indent=2))"

# Run full verification (tests + lint)
verify-all: lint test

# Clean build artifacts
clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf frontend/dist frontend/node_modules
	rm -f data/mailtrace.db