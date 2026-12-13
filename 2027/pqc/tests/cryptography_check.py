"""Cryptography-library check: cross-check against the ``cryptography`` package.

Run with: python3 tests/cryptography_check.py

Compares this implementation against the existing OpenSSL-backed ML-KEM
in the third-party ``cryptography`` package (ML-KEM-768/1024) in both
directions. Prints PASS and exits 0 on success, prints SKIP (exit 0)
when the library/backend is unavailable, and prints FAIL with exit 1
on a mismatch.
"""

import os
import secrets
import sys

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "code")))

import keygen
import encap
import decap

try:
	from cryptography.hazmat.primitives.asymmetric import mlkem as MLKEM
except Exception:
	MLKEM = None


def ProbeLibrary():
	PrivateClass = getattr(MLKEM, "MLKEM768PrivateKey", None)
	PublicClass = getattr(MLKEM, "MLKEM768PublicKey", None)
	if ((PrivateClass is None) or (PublicClass is None)):
		return False
	try:
		Seed = PrivateClass.generate().private_bytes_raw()
	except Exception:
		return False
	return (len(Seed) == 64)


def CheckProductionEncapsulation(ParameterSet):
	PrivateKey = getattr(MLKEM, "MLKEM%dPrivateKey" % ParameterSet).generate()
	Seed = PrivateKey.private_bytes_raw()
	Ek, Dk = keygen.ML_KEM_KeyGen(ParameterSet, Seed[:32], Seed[32:])
	if (Ek != PrivateKey.public_key().public_bytes_raw()):
		raise AssertionError("seed expansion mismatch for ML-KEM-%d" % ParameterSet)
	SharedSecret, Ct = PrivateKey.public_key().encapsulate()
	if (decap.ML_KEM_Decaps(Dk, Ct, ParameterSet) != SharedSecret):
		raise AssertionError("production encapsulation mismatch for ML-KEM-%d" % ParameterSet)


def CheckOurEkInProduction(ParameterSet):
	Ek, Dk = keygen.ML_KEM_KeyGen(ParameterSet)
	PublicKey = getattr(MLKEM, "MLKEM%dPublicKey" % ParameterSet).from_public_bytes(Ek)
	SharedSecret, Ct = PublicKey.encapsulate()
	if (decap.ML_KEM_Decaps(Dk, Ct, ParameterSet) != SharedSecret):
		raise AssertionError("our-ek-in-production mismatch for ML-KEM-%d" % ParameterSet)


def CheckOurEncapsulation(ParameterSet):
	D = secrets.token_bytes(32)
	Z = secrets.token_bytes(32)
	Ek, _ = keygen.ML_KEM_KeyGen(ParameterSet, D, Z)
	SharedSecret, Ct = encap.ML_KEM_Encaps(Ek, ParameterSet)
	ProductionPrivateKey = getattr(MLKEM, "MLKEM%dPrivateKey" % ParameterSet).from_seed_bytes(D + Z)
	if (ProductionPrivateKey.decapsulate(Ct) != SharedSecret):
		raise AssertionError("our-encapsulation mismatch for ML-KEM-%d" % ParameterSet)


def RunChecks():
	if (MLKEM is None):
		print("SKIP: cryptography check (ML-KEM not available)")
		return "skipped"
	if (not ProbeLibrary()):
		print("SKIP: cryptography check (ML-KEM backend unavailable)")
		return "skipped"
	for ParameterSet in (768, 1024):
		CheckProductionEncapsulation(ParameterSet)
		CheckOurEkInProduction(ParameterSet)
		CheckOurEncapsulation(ParameterSet)
		print("Cryptography checks passed for ML-KEM-%d." % ParameterSet)
	return "passed"


def Main():
	print("\n")
	try:
		Status = RunChecks()
	except Exception as Error:
		print("FAIL: cryptography check failed: %s" % Error)
		exit(1)
	if (Status == "passed"):
		print("PASS: cryptography check (ML-KEM-768/1024)")
	print("\n")
	exit(0)


if (__name__ == "__main__"):
	Main()
