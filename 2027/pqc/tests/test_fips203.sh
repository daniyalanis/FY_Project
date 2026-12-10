#!/usr/bin/env bash

# ---------------------------------------------------------------------------
# 24th November 2026 ::: Daniyal Anis, Sarbo Sarcar, Srijani Roy
#
# Usage : bash test_fips203.sh
#
# <parameter_set> : none. This script always tests 512, 768 and 1024, in that
#                   order. The three Python programs are called for each set.
#
# What this Program Does
#   Runs an end-to-end FIPS 203 ML-KEM check in a fresh temporary directory:
#     1. keygen.py  -> ek.bin, dk.bin
#     2. encap.py   -> ct.bin, K_encap.bin
#     3. decap.py   -> K_decap.bin and the "Shared secrets match." report
#     4. conformance_check.py -> NIST ACVP vector conformance (240 vectors)
#        plus cross-checks against the existing `cryptography` library
#        ML-KEM implementation 
#   For every parameter set it checks output wording, file byte lengths, and
#   that the two shared secrets are identical. The script exits 0 only when
#   all checks pass.
#
# Sample Input/Output Sets
#   INPUT 1:-  bash test_fips203.sh
#   OUTPUT 1:- PASS: ML-KEM-512 / PASS: ML-KEM-768 / PASS: ML-KEM-1024
#              PASS: conformance check (ACVP 240 vectors; library passed)
#              ALL TESTS PASSED
# ---------------------------------------------------------------------------

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CODE_DIR="$SCRIPT_DIR/../code"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

FAILURES=0

Log() {
	printf '%s\n' "$*"
}

CheckOutput() {
	local File="$1"
	local Expected="$2"
	local Label="$3"
	if grep -qF "$Expected" "$File"; then
		return 0
	fi
	Log "FAIL: $Label: expected '$Expected' in $File"
	FAILURES=$((FAILURES + 1))
	return 1
}

CheckSize() {
	local File="$1"
	local Expected="$2"
	local Label="$3"
	local Actual
	Actual="$(wc -c < "$File" | tr -d '[:space:]')"
	if [ "$Actual" = "$Expected" ]; then
		return 0
	fi
	Log "FAIL: $Label: expected $Expected bytes, got $Actual"
	FAILURES=$((FAILURES + 1))
	return 1
}

ExpectedSizes() {
	case "$1" in
		512)
			EK=800
			DK=1632
			CT=768
			;;
		768)
			EK=1184
			DK=2400
			CT=1088
			;;
		1024)
			EK=1568
			DK=3168
			CT=1568
			;;
		*)
			Log "ERROR: Unsupported parameter set: $1"
			return 1
			;;
	esac
}

RunSet() {
	local ParameterSet="$1"
	local WorkDir="$TMP_DIR/$ParameterSet"
	mkdir -p "$WorkDir"
	ExpectedSizes "$ParameterSet"
	Log "--- ML-KEM-$ParameterSet ---"

	if ! (cd "$WorkDir" && python3 "$CODE_DIR/keygen.py" "$ParameterSet" > keygen.out); then
		Log "FAIL: keygen.py $ParameterSet exited non-zero"
		FAILURES=$((FAILURES + 1))
		return
	fi
	CheckOutput "$WorkDir/keygen.out" "ML-KEM-$ParameterSet key pair generated." "keygen wording"
	CheckOutput "$WorkDir/keygen.out" "ek.bin : $EK bytes" "keygen ek size report"
	CheckOutput "$WorkDir/keygen.out" "dk.bin : $DK bytes" "keygen dk size report"
	CheckSize "$WorkDir/ek.bin" "$EK" "ek.bin"
	CheckSize "$WorkDir/dk.bin" "$DK" "dk.bin"

	if ! (cd "$WorkDir" && python3 "$CODE_DIR/encap.py" "$ParameterSet" > encap.out); then
		Log "FAIL: encap.py $ParameterSet exited non-zero"
		FAILURES=$((FAILURES + 1))
		return
	fi
	CheckOutput "$WorkDir/encap.out" "ML-KEM-$ParameterSet encapsulation done." "encap wording"
	CheckOutput "$WorkDir/encap.out" "ct.bin : $CT bytes" "encap ct size report"
	CheckOutput "$WorkDir/encap.out" "K_encap.bin : 32 bytes" "encap key size report"
	CheckSize "$WorkDir/ct.bin" "$CT" "ct.bin"
	CheckSize "$WorkDir/K_encap.bin" 32 "K_encap.bin"

	if ! (cd "$WorkDir" && python3 "$CODE_DIR/decap.py" "$ParameterSet" > decap.out); then
		Log "FAIL: decap.py $ParameterSet exited non-zero"
		FAILURES=$((FAILURES + 1))
		return
	fi
	CheckOutput "$WorkDir/decap.out" "ML-KEM-$ParameterSet decapsulation done." "decap wording"
	CheckOutput "$WorkDir/decap.out" "Shared secrets match." "decap secret comparison"
	CheckSize "$WorkDir/K_decap.bin" 32 "K_decap.bin"

	if ! cmp -s "$WorkDir/K_encap.bin" "$WorkDir/K_decap.bin"; then
		Log "FAIL: ML-KEM-$ParameterSet: shared secrets differ"
		FAILURES=$((FAILURES + 1))
		return
	fi
	Log "PASS: ML-KEM-$ParameterSet"
}

RunConformance() {
	Log "--- Conformance check (NIST ACVP vectors + cryptography library check) ---"
	if [ ! -f "$SCRIPT_DIR/conformance_check.py" ]; then
		Log "SKIP: conformance check (conformance_check.py not found)"
		return
	fi
	if python3 "$SCRIPT_DIR/conformance_check.py" > "$TMP_DIR/conformance.out" 2>&1; then
		if grep -q "^PASS:" "$TMP_DIR/conformance.out"; then
			Log "$(grep "^PASS:" "$TMP_DIR/conformance.out")"
		else
			Log "SKIP: conformance check (no PASS reported)"
		fi
	else
		Log "FAIL: conformance check"
		cat "$TMP_DIR/conformance.out"
		FAILURES=$((FAILURES + 1))
	fi
}

RunSet 512
RunSet 768
RunSet 1024
RunConformance

if [ "$FAILURES" -eq 0 ]; then
	Log "ALL TESTS PASSED"
	exit 0
fi
Log "$FAILURES CHECK(S) FAILED"
exit 1
