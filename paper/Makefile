TECTONIC ?= tectonic
TEX = nmep-paper.tex
PDF = nmep-paper.pdf

.PHONY: all pdf clean

all: $(PDF)

$(PDF): $(TEX)
	$(TECTONIC) -X compile $(TEX)

clean:
	rm -f *.aux *.bbl *.bcf *.blg *.fdb_latexmk *.fls *.idx *.ilg *.ind \
	      *.lof *.log *.lot *.nav *.out *.run.xml *.snm *.synctex.gz *.toc *.xdv
