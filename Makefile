PYTHON ?= python

.PHONY: test run bench docker

test:
	$(PYTHON) -m unittest discover -s tests -v

run:
	$(PYTHON) -m src.main --num-calls 100000

bench:
	$(PYTHON) -m src.main --num-calls 100000

docker:
	docker build -t yubi-voice-safety .
	docker run --rm yubi-voice-safety
