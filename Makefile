.PHONY: install dev lint init update stats example clean

install:
	python3 -m pip install -e .

dev:
	python3 -m pip install -r requirements-dev.txt

lint:
	ruff check .

init:
	iocdb init

update:
	iocdb update --prune

stats:
	iocdb stats

example:
	iocdb check-file examples/wordlist.txt -o results.csv

clean:
	rm -f *.db *.sqlite *.sqlite3 *.log results*.csv malicious_*.txt all_iocs.txt
