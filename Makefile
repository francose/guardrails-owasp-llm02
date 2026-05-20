dev:
	pip install -e ".[dev]"

lint:
	ruff check .

format:
	ruff format .

type:
	pyright validator

test:
	pytest ./tests -v

qa:
	make lint
	make type
	make test
