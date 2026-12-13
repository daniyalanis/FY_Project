"""Liboqs check: deterministic comparison against the liboqs library.

Run with: python3 tests/liboqs_check.py

Compares this implementation byte-for-byte against liboqs (the Open
Quantum Safe C library, via its ``liboqs-python`` bindings) for
ML-KEM-512/768/1024, using liboqs deterministic seed APIs for both
key generation and encapsulation. Prints PASS and exits 0 on success,
prints SKIP (exit 0) when liboqs or its native shared library is
unavailable, and prints FAIL with exit 1 on a mismatch.

The native liboqs shared library must be installed separately (e.g.
``brew install liboqs``); LoadOQS checks for it before importing the
bindings, whose import would otherwise trigger an automatic source build.
"""

import ctypes.util
import importlib.util
import os
import secrets
import sys

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "code")))

import keygen
import encap


def LoadOQS():
	if (importlib.util.find_spec("oqs") is None):
		return None
	if (ctypes.util.find_library("oqs") is None):
		return None
	try:
		import oqs
		return oqs
	except Exception:
		return None


OQS = LoadOQS()


def ProbeLibrary():
	try:
		with OQS.KeyEncapsulation("ML-KEM-512") as Kem:
			Kem.generate_keypair_seed(bytes(64))
	except Exception:
		return False
	return True


def CheckDeterministic(ParameterSet):
	D = secrets.token_bytes(32)
	Z = secrets.token_bytes(32)
	M = secrets.token_bytes(32)
	Ek, Dk = keygen.ML_KEM_KeyGen(ParameterSet, D, Z)
	with OQS.KeyEncapsulation("ML-KEM-%d" % ParameterSet) as Kem:
		EkLiboqs = Kem.generate_keypair_seed(D + Z)
		DkLiboqs = Kem.export_secret_key()
		CtLiboqs, KLiboqs = Kem.encap_secret_seed(Ek, M)
	if (Ek != EkLiboqs):
		raise AssertionError("seed expansion ek mismatch for ML-KEM-%d" % ParameterSet)
	if (Dk != DkLiboqs):
		raise AssertionError("seed expansion dk mismatch for ML-KEM-%d" % ParameterSet)
	K, C = encap.ML_KEM_Encaps_Internal(Ek, ParameterSet, M)
	if (C != CtLiboqs):
		raise AssertionError("deterministic encapsulation ct mismatch for ML-KEM-%d" % ParameterSet)
	if (K != KLiboqs):
		raise AssertionError("deterministic encapsulation K mismatch for ML-KEM-%d" % ParameterSet)


def RunChecks():
	if (OQS is None):
		print("SKIP: liboqs check (liboqs-python/native liboqs not available)")
		return "skipped"
	if (not ProbeLibrary()):
		print("SKIP: liboqs check (liboqs ML-KEM unavailable)")
		return "skipped"
	for ParameterSet in (512, 768, 1024):
		CheckDeterministic(ParameterSet)
		print("Liboqs checks passed for ML-KEM-%d." % ParameterSet)
	return "passed"


def Main():
	print("\n")
	try:
		Status = RunChecks()
	except Exception as Error:
		print("FAIL: liboqs check failed: %s" % Error)
		exit(1)
	if (Status == "passed"):
		print("PASS: liboqs check (ML-KEM-512/768/1024)")
	print("\n")
	exit(0)


if (__name__ == "__main__"):
	Main()
