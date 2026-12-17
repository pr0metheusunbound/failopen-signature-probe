run:
	python3 check_fail_open_sig.py --url "$$URL" --dry-run

test:
	python3 tests/test_fail_open_sig.py

check:
	python3 -m py_compile check_fail_open_sig.py tests/test_fail_open_sig.py
	@echo ok
