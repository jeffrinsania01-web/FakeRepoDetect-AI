.PHONY: install dev test lint format clean docker-up docker-down

install:
	cd backend && pip install -r requirements.txt
	cd frontend && npm install

dev:
	docker-compose up

dev-backend:
	cd backend && uvicorn app.main:app --reload --port 8000

dev-frontend:
	cd frontend && npm run dev

test:
	cd backend && pytest -v
	cd frontend && npm test

lint:
	cd backend && ruff check .
	cd backend && mypy app/
	cd frontend && npm run lint

format:
	cd backend && ruff format .
	cd frontend && npm run format

clean:
	cd backend && ruff check . --fix
	find . -type d -name __pycache__ -exec rm -rf {} +
	rm -rf frontend/node_modules/.cache

docker-up:
	docker-compose up --build -d

docker-down:
	docker-compose down
