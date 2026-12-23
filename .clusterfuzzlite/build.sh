#!/bin/bash -eu
cd "$SRC/backend-go"
go get github.com/AdamKorcz/go-118-fuzz-build/testing@a70c2aa677fa
mod=github.com/passtuck/backend-go/internal
compile_native_go_fuzzer $mod/telegram FuzzVerifyInitData fuzz_verify_init_data
compile_native_go_fuzzer $mod/telegram FuzzInitDataRoundTrip fuzz_init_data_round_trip
compile_native_go_fuzzer $mod/security FuzzParseClientData fuzz_parse_client_data
compile_native_go_fuzzer $mod/security FuzzParsePasskeyKey fuzz_parse_passkey_key
compile_native_go_fuzzer $mod/security FuzzVerifyAssertion fuzz_verify_assertion
compile_native_go_fuzzer $mod/security FuzzCheckTOTP fuzz_check_totp
compile_native_go_fuzzer $mod/security FuzzSignerVerify fuzz_signer_verify
compile_native_go_fuzzer $mod/httpx FuzzNormalizeEmail fuzz_normalize_email
compile_native_go_fuzzer $mod/httpx FuzzValidators fuzz_validators
