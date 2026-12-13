"""NIST ACVP conformance check for the ML-KEM implementation.

Run with: python3 tests/acvp_check.py

Checks this implementation against the full official NIST ACVP
FIPS 203 vector corpus vendored in ``vectors/`` (240 tests; each JSON
file's ``source`` field is the upstream repo link at the pinned commit).
Prints PASS and exits 0 on success, FAIL and exits 1 on any mismatch.
Uses only the Python standard library.
"""

import json
import os
import sys

sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "code")))

import keygen
import encap
import decap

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


def CheckVectorCompleteness(KeyGenData, Data):
	# Flattened tcId sequences must be exactly 1..75 and 1..165 in file
	# order; raw group counts additionally catch duplicate groups.
	RequireEqual(len(KeyGenData["testGroups"]), 3, "ACVP keyGen group count")
	KeyGenIds = [Test["tcId"] for Group in KeyGenData["testGroups"] for Test in Group["tests"]]
	RequireEqual(KeyGenIds, list(range(1, 76)), "ACVP keyGen tcIds")
	RequireEqual(len(Data["testGroups"]), 12, "ACVP encapDecap group count")
	EncapDecapIds = [Test["tcId"] for Group in Data["testGroups"] for Test in Group["tests"]]
	RequireEqual(EncapDecapIds, list(range(1, 166)), "ACVP encapDecap tcIds")


def CheckKeyGenVectors(Data):
	for Group in Data["testGroups"]:
		Set = ParameterSet(Group)
		for Test in Group["tests"]:
			Ek, Dk = keygen.ML_KEM_KeyGen(Set, bytes.fromhex(Test["d"]), bytes.fromhex(Test["z"]))
			RequireEqual(Ek, bytes.fromhex(Test["ek"]), "ML-KEM-%d tcId %d ek" % (Set, Test["tcId"]))
			RequireEqual(Dk, bytes.fromhex(Test["dk"]), "ML-KEM-%d tcId %d dk" % (Set, Test["tcId"]))


def CheckEncapsulationVectors(Data):
	for Group in GroupsWithFunction(Data, "encapsulation"):
		Set = ParameterSet(Group)
		for Test in Group["tests"]:
			K, C = encap.ML_KEM_Encaps_Internal(bytes.fromhex(Test["ek"]), Set, bytes.fromhex(Test["m"]))
			RequireEqual(K, bytes.fromhex(Test["k"]), "ML-KEM-%d tcId %d k" % (Set, Test["tcId"]))
			RequireEqual(C, bytes.fromhex(Test["c"]), "ML-KEM-%d tcId %d c" % (Set, Test["tcId"]))


def CheckDecapsulationVectors(Data):
	for Group in GroupsWithFunction(Data, "decapsulation"):
		Set = ParameterSet(Group)
		for Test in Group["tests"]:
			K = decap.ML_KEM_Decaps(bytes.fromhex(Test["dk"]), bytes.fromhex(Test["c"]), Set)
			RequireEqual(K, bytes.fromhex(Test["k"]), "ML-KEM-%d tcId %d k" % (Set, Test["tcId"]))


def CheckKeyChecks(Data):
	for Function in ("encapsulationKeyCheck", "decapsulationKeyCheck"):
		for Group in GroupsWithFunction(Data, Function):
			Set = ParameterSet(Group)
			Params = keygen.PARAMETER_SETS[Set]
			DummyCt = bytes(32 * (Params["du"] * Params["k"] + Params["dv"]))
			for Test in Group["tests"]:
				try:
					if (Function == "encapsulationKeyCheck"):
						encap.ML_KEM_Encaps(bytes.fromhex(Test["ek"]), Set)
					else:
						decap.ML_KEM_Decaps(bytes.fromhex(Test["dk"]), DummyCt, Set)
					Passed = True
				except ValueError:
					Passed = False
				RequireEqual(Passed, Test["testPassed"], "ML-KEM-%d tcId %d %s" % (Set, Test["tcId"], Function))


def RunChecks():
	KeyGenData = LoadVectors("acvp_keygen.json")
	Data = LoadVectors("acvp_encapdecap.json")
	CheckVectorCompleteness(KeyGenData, Data)
	print("ACVP vector completeness passed (240 vectors).")
	CheckKeyGenVectors(KeyGenData)
	print("ACVP keyGen vectors passed (75).")
	CheckEncapsulationVectors(Data)
	print("ACVP encapsulation vectors passed (75).")
	CheckDecapsulationVectors(Data)
	print("ACVP decapsulation vectors passed (30).")
	CheckKeyChecks(Data)
	print("ACVP key-check vectors passed (60).")


def Main():
	print("\n")
	try:
		RunChecks()
	except Exception as Error:
		print("FAIL: ACVP conformance check failed: %s" % Error)
		exit(1)
	print("PASS: ACVP conformance check (240 vectors)")
	print("\n")
	exit(0)


if (__name__ == "__main__"):
	Main()
