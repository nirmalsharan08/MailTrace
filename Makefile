.PHONY: dev-backend dev-frontend dev test samples train clean

dev-backend:
	uvicorn app.main:app --reload --app-dir backend --host 0.0.0.0 --port 8000

dev-frontend:
	cd frontend && npm run dev

dev:
	@echo "Run two terminals: make dev-backend && make dev-frontend"

test:
	cd backend && python -m pytest -q

samples:
	python scripts/make_samples.py

train:
	python ml/train.py

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	rm -rf frontend/dist frontend/node_modules