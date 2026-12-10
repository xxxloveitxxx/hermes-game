.PHONY: scan report clean

scan:
	bash bin/scan.sh . out

report:
	python3 bin/report.py --out out --target . --top 5

clean:
	rm -rf out
