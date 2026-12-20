PYTHON ?= python3
TEX := pdflatex -halt-on-error -interaction=nonstopmode -output-directory=out

.PHONY: all verify test study paper preview model
all: verify test paper

verify:
	lake build
	mkdir -p out
	lake env lean Audit.lean > out/axioms.txt
	$(PYTHON) audit.py

test:
	$(PYTHON) -m unittest -v

study:
	$(PYTHON) study.py

paper: study
	$(TEX) paper.tex > out/typeset.txt
	$(TEX) paper.tex > out/typeset.txt

model:
	npm run build

preview: model
	mkdir -p out/public
	cp lab.html out/public/index.html
	$(PYTHON) -m http.server 8765 --bind 127.0.0.1 --directory out/public
