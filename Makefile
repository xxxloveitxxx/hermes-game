.PHONY: scan report test test-integration clean

scan:
	bash bin/scan.sh . out

report:
	python3 bin/report.py --out out --target . --top 5

test:
	python3 -m unittest discover -s tests -p 'test_*.py' -v

test-integration:
	bash tests/integration_scan_list.sh

clean:
	rm -rf out out-batch
