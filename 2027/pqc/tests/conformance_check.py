"""Conformance check: ACVP vectors plus cryptography and liboqs checks.

Run with: python3 tests/conformance_check.py

Calls RunChecks() in the three check modules in this
directory: acvp_check.py (NIST ACVP vectors, 240 tests),
cryptography_check.py (cross-check vs the cryptography library,
768/1024) and liboqs_check.py (deterministic comparison with liboqs,
512/768/1024). Prints PASS and exits 0 when no part failed; an
unavailable optional library part is reported as skipped, not failed.
"""

import acvp_check
import cryptography_check
import liboqs_check


def Main():
	print("\n")
	try:
		acvp_check.RunChecks()
	except Exception as Error:
		print("FAIL: ACVP conformance check failed: %s" % Error)
		exit(1)
	print("PASS: ACVP conformance check (240 vectors)")

	try:
		CryptographyStatus = cryptography_check.RunChecks()
	except Exception as Error:
		print("FAIL: cryptography check failed: %s" % Error)
		exit(1)
	if (CryptographyStatus == "passed"):
		print("PASS: cryptography check (ML-KEM-768/1024)")

	try:
		LiboqsStatus = liboqs_check.RunChecks()
	except Exception as Error:
		print("FAIL: liboqs check failed: %s" % Error)
		exit(1)
	if (LiboqsStatus == "passed"):
		print("PASS: liboqs check (ML-KEM-512/768/1024)")

	print("PASS: conformance check (ACVP vectors: passed; cryptography library: %s; liboqs library: %s)" % (CryptographyStatus, LiboqsStatus))
	print("\n")
	exit(0)


if (__name__ == "__main__"):
	Main()
