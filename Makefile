# BankShield tasks. Run from the repo root (Git Bash, WSL, or Linux CI).
PY ?= $(if $(wildcard backend/.venv-win/Scripts/python.exe),backend/.venv-win/Scripts/python.exe,$(if $(wildcard backend/.venv/bin/python),backend/.venv/bin/python,python))

.PHONY: test run sim lab eval reproduce reproduce-full thesis lint-frontend build-frontend

test:
	cd backend && ../$(PY) -m pytest tests/ -v

run:
	cd backend && ../$(PY) -m uvicorn app.main:app --reload

sim:
	cd backend && ../$(PY) ../scripts/run_all_simulations.py

lab:
	$(PY) -m lab.run_campaigns --campaigns all --speed fast --seed 1 --replay offline

eval:
	$(PY) -m eval.run_eval

# About 2 minutes; the full one about 35. Neither changes a stored result.
reproduce:
	$(PY) scripts/reproduce.py

reproduce-full:
	$(PY) scripts/reproduce.py --full

thesis:
	$(PY) scripts/thesis.py pdf

lint-frontend:
	cd frontend && npm run lint

build-frontend:
	cd frontend && npm run build
