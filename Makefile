.PHONY: setup run-backend run-frontend test benchmark

setup:
	pip install -r requirements.txt
	pip install fastapi uvicorn sqlalchemy python-multipart pymupdf python-docx reportlab matplotlib httpx

run-backend:
	uvicorn backend.main:app --reload --port 8000

run-frontend:
	cd frontend && npm run dev

test:
	python -m pytest tests/ -v

benchmark:
	python -m parallel_processing.run_pdc_experiments