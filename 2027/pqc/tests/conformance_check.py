"""Conformance check: NIST ACVP vectors plus cryptography-library check.

Run with: python3 tests/conformance_check.py 

Part 1 checks this implementation against the full official NIST ACVP
FIPS 203 vector corpus vendored in ``vectors/`` (240 tests).
Part 2 compares against the existing OpenSSL-backed
implementation in the third-party ``cryptography`` package
(ML-KEM-768/1024) in both directions.

Prints PASS and exits 0 on success. 
Prints FAIL and exits 1 on any mismatch.
"""

import json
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

VECTOR_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")


def LoadVectors(FileName):
	with open(os.path.join(VECTOR_DIR, FileName)) as VectorFile:
		return json.load(VectorFile)


def ParameterSet(Group):
	return int(Group["parameterSet"].split("-")[2])


def GroupsWithFunction(Data, Function):
	return [Group for Group in Data["testGroups"] if (Group.get("function") == Function)]


def RequireEqual(Actual, Expected, Label):
	if (Actual != Expected):
		raise AssertionError("%s mismatch" % Label)


def CheckVectorCompleteness():
	"""Guard against vacuous passes: the corpus must be exactly as upstream."""
	KeyGenData = LoadVectors("acvp_keygen.json")
	ExpectedKeyGen = {512: list(range(1, 26)), 768: list(range(26, 51)), 1024: list(range(51, 76))}
	ActualKeyGen = {ParameterSet(Group): [Test["tcId"] for Test in Group["tests"]] for Group in KeyGenData["testGroups"]}
	RequireEqual(ActualKeyGen, ExpectedKeyGen, "ACVP keyGen tcIds")
	RequireEqual(len(KeyGenData["testGroups"]), 3, "ACVP keyGen group count")

	Data = LoadVectors("acvp_encapdecap.json")
	ExpectedEncapDecap = {
		("encapsulation", 512): list(range(1, 26)),
		("encapsulation", 768): list(range(26, 51)),
		("encapsulation", 1024): list(range(51, 76)),
		("decapsulation", 512): list(range(76, 86)),
		("decapsulation", 768): list(range(86, 96)),
		("decapsulation", 1024): list(range(96, 106)),
		("decapsulationKeyCheck", 512): list(range(106, 116)),
		("decapsulationKeyCheck", 768): list(range(126, 136)),
		("decapsulationKeyCheck", 1024): list(range(146, 156)),
		("encapsulationKeyCheck", 512): list(range(116, 126)),
		("encapsulationKeyCheck", 768): list(range(136, 146)),
		("encapsulationKeyCheck", 1024): list(range(156, 166)),
	}
	ActualEncapDecap = {(Group.get("function"), ParameterSet(Group)): [Test["tcId"] for Test in Group["tests"]] for Group in Data["testGroups"]}
	RequireEqual(ActualEncapDecap, ExpectedEncapDecap, "ACVP encapDecap tcIds")
	RequireEqual(len(Data["testGroups"]), 12, "ACVP encapDecap group count")

	Total = sum(len(Ids) for Ids in ActualKeyGen.values()) + sum(len(Ids) for Ids in ActualEncapDecap.values())
	RequireEqual(Total, 240, "ACVP total vector count")


def CheckKeyGenVectors():
	"""Fixed d/z seeds must reproduce NIST's ek/dk exactly (75 vectors)."""
	Data = LoadVectors("acvp_keygen.json")
	for Group in Data["testGroups"]:
		Set = ParameterSet(Group)
		for Test in Group["tests"]:
			Ek, Dk = keygen.ML_KEM_KeyGen(Set, bytes.fromhex(Test["d"]), bytes.fromhex(Test["z"]))
			RequireEqual(Ek.hex().upper(), Test["ek"], "ML-KEM-%d tcId %d ek" % (Set, Test["tcId"]))
			RequireEqual(Dk.hex().upper(), Test["dk"], "ML-KEM-%d tcId %d dk" % (Set, Test["tcId"]))


def CheckEncapsulationVectors():
	"""Fixed ek/m must reproduce NIST's K/c exactly (75 vectors)."""
	Data = LoadVectors("acvp_encapdecap.json")
	for Group in GroupsWithFunction(Data, "encapsulation"):
		Set = ParameterSet(Group)
		for Test in Group["tests"]:
			K, C = encap.ML_KEM_Encaps_Internal(bytes.fromhex(Test["ek"]), Set, bytes.fromhex(Test["m"]))
			RequireEqual(K.hex().upper(), Test["k"], "ML-KEM-%d tcId %d k" % (Set, Test["tcId"]))
			RequireEqual(C.hex().upper(), Test["c"], "ML-KEM-%d tcId %d c" % (Set, Test["tcId"]))


def CheckDecapsulationVectors():
	"""dk/c must recover NIST's K, including implicit-rejection cases (30)."""
	Data = LoadVectors("acvp_encapdecap.json")
	for Group in GroupsWithFunction(Data, "decapsulation"):
		Set = ParameterSet(Group)
		for Test in Group["tests"]:
			K = decap.ML_KEM_Decaps(bytes.fromhex(Test["dk"]), bytes.fromhex(Test["c"]), Set)
			RequireEqual(K.hex().upper(), Test["k"], "ML-KEM-%d tcId %d k" % (Set, Test["tcId"]))


def CheckEncapsulationKeyChecks():
	"""Public Encaps acceptance must match NIST testPassed for each ek (30)."""
	Data = LoadVectors("acvp_encapdecap.json")
	for Group in GroupsWithFunction(Data, "encapsulationKeyCheck"):
		Set = ParameterSet(Group)
		for Test in Group["tests"]:
			try:
				encap.ML_KEM_Encaps(bytes.fromhex(Test["ek"]), Set)
				Passed = True
			except ValueError:
				Passed = False
			RequireEqual(Passed, Test["testPassed"], "ML-KEM-%d tcId %d encapsulationKeyCheck" % (Set, Test["tcId"]))


def CheckDecapsulationKeyChecks():
	"""Public Decaps acceptance must match NIST testPassed for each dk (30).

	A dummy all-zero ciphertext of the correct length is used; the
	length/hash checks run before any decryption, which is exactly the
	decapsulationKeyCheck semantics.
	"""
	Data = LoadVectors("acvp_encapdecap.json")
	for Group in GroupsWithFunction(Data, "decapsulationKeyCheck"):
		Set = ParameterSet(Group)
		Params = keygen.PARAMETER_SETS[Set]
		Ct = bytes(32 * (Params["du"] * Params["k"] + Params["dv"]))
		for Test in Group["tests"]:
			try:
				decap.ML_KEM_Decaps(bytes.fromhex(Test["dk"]), Ct, Set)
				Passed = True
			except ValueError:
				Passed = False
			RequireEqual(Passed, Test["testPassed"], "ML-KEM-%d tcId %d decapsulationKeyCheck" % (Set, Test["tcId"]))


def PrivateKeyClass(ParameterSet):
	return getattr(MLKEM, "MLKEM%dPrivateKey" % ParameterSet, None)


def PublicKeyClass(ParameterSet):
	return getattr(MLKEM, "MLKEM%dPublicKey" % ParameterSet, None)


def ProbeParameterSet(ParameterSet):
	PrivateClass = PrivateKeyClass(ParameterSet)
	PublicClass = PublicKeyClass(ParameterSet)
	if ((PrivateClass is None) or (PublicClass is None)):
		return False
	try:
		ProbeSeed = PrivateClass.generate().private_bytes_raw()
		if (len(ProbeSeed) != 64):
			return False
	except Exception:
		return False
	return True


def CheckProductionEncapsulation(ParameterSet):
	"""Our keygen from their seed, and their encapsulation decapsulated here."""
	PrivateKey = PrivateKeyClass(ParameterSet).generate()
	Seed = PrivateKey.private_bytes_raw()
	Ek, Dk = keygen.ML_KEM_KeyGen(ParameterSet, Seed[:32], Seed[32:])
	if (Ek != PrivateKey.public_key().public_bytes_raw()):
		raise AssertionError("seed expansion mismatch for ML-KEM-%d" % ParameterSet)
	SharedSecret, Ct = PrivateKey.public_key().encapsulate()
	if (decap.ML_KEM_Decaps(Dk, Ct, ParameterSet) != SharedSecret):
		raise AssertionError("production encapsulation mismatch for ML-KEM-%d" % ParameterSet)


def CheckOurEkInProduction(ParameterSet):
	"""Our public key imported by the library must encapsulate for us."""
	Ek, Dk = keygen.ML_KEM_KeyGen(ParameterSet)
	PublicKey = PublicKeyClass(ParameterSet).from_public_bytes(Ek)
	SharedSecret, Ct = PublicKey.encapsulate()
	if (decap.ML_KEM_Decaps(Dk, Ct, ParameterSet) != SharedSecret):
		raise AssertionError("our-ek-in-production mismatch for ML-KEM-%d" % ParameterSet)


def CheckOurEncapsulation(ParameterSet):
	"""Our encapsulation must decapsulate in the library."""
	D = secrets.token_bytes(32)
	Z = secrets.token_bytes(32)
	Ek, Dk = keygen.ML_KEM_KeyGen(ParameterSet, D, Z)
	SharedSecret, Ct = encap.ML_KEM_Encaps(Ek, ParameterSet)
	ProductionPrivateKey = PrivateKeyClass(ParameterSet).from_seed_bytes(D + Z)
	if (ProductionPrivateKey.decapsulate(Ct) != SharedSecret):
		raise AssertionError("our-encapsulation mismatch for ML-KEM-%d" % ParameterSet)


def Main():
	"""Run the ACVP conformance checks and the cryptography-library checks."""
	print("\n")

	try:
		CheckVectorCompleteness()
		print("ACVP vector completeness passed (240 vectors).")
		CheckKeyGenVectors()
		print("ACVP keyGen vectors passed (75).")
		CheckEncapsulationVectors()
		print("ACVP encapsulation vectors passed (75).")
		CheckDecapsulationVectors()
		print("ACVP decapsulation vectors passed (30).")
		CheckEncapsulationKeyChecks()
		CheckDecapsulationKeyChecks()
		print("ACVP key-check vectors passed (60).")
	except Exception as Error:
		print("FAIL: ACVP conformance check failed: %s" % Error)
		exit(1)

	LibraryStatus = "library skipped"
	if (MLKEM is None):
		print("SKIP: cryptography check (ML-KEM not available)")
	else:
		Available = []
		for ParameterSet in (768, 1024):
			if (ProbeParameterSet(ParameterSet)):
				Available.append(ParameterSet)
			else:
				print("SKIP: ML-KEM-%d (cryptography backend unavailable)" % ParameterSet)
		if (len(Available) == 0):
			print("SKIP: cryptography check (ML-KEM backend unavailable)")
		else:
			try:
				for ParameterSet in Available:
					CheckProductionEncapsulation(ParameterSet)
					CheckOurEkInProduction(ParameterSet)
					CheckOurEncapsulation(ParameterSet)
					print("Cryptography checks passed for ML-KEM-%d." % ParameterSet)
			except Exception as Error:
				print("FAIL: cryptography check failed: %s" % Error)
				exit(1)
			LibraryStatus = "library passed"

	print("PASS: conformance check (ACVP 240 vectors; %s)" % LibraryStatus)
	print("\n")
	exit(0)


if (__name__ == "__main__"):
	Main()
