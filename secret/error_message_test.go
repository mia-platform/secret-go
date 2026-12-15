// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// knownValue is the secret held by the variable or the file of every failing case below. It is not
// valid base64, and it is not valid JSON or INI on its own.
const knownValue = "known-secret-value!"

// requireNoValue fails when the text of err holds knownValue, or a recognisable form of it.
func requireNoValue(t *testing.T, err error) {
	t.Helper()

	require.Error(t, err)
	message := err.Error()
	for _, text := range []string{
		knownValue,
		strings.TrimSuffix(knownValue, "!"),
		hex.EncodeToString([]byte(knownValue)),
		base64.StdEncoding.EncodeToString([]byte(knownValue)),
	} {
		require.NotContains(t, message, text)
	}
}

func TestErrorMessagesNeverHoldTheValue(t *testing.T) {
	t.Setenv("MY_TOKEN", knownValue)

	file := func(name, content string) string {
		return writeTestFile(t, name, content)
	}
	reference := func(fields map[string]string) string {
		input, err := json.Marshal(fields)
		require.NoError(t, err)
		return string(input)
	}
	fileReference := func(path, key, encoding string) string {
		fields := map[string]string{fieldType: string(SecretTypeFile), fieldPath: path}
		if key != "" {
			fields[fieldKey] = key
		}
		if encoding != "" {
			fields[fieldEncoding] = encoding
		}
		return reference(fields)
	}

	tests := []struct {
		name     string
		input    string
		expected error
		options  []ResolveOption
		// secretSucceeds marks the cases that only fail for a Ref, because of an option.
		secretSucceeds bool
	}{
		{
			name:     "env bad base64",
			input:    `{"type":"env","key":"MY_TOKEN","encoding":"base64"}`,
			expected: ErrDecodeFailed,
		},
		{
			name:     "file bad base64",
			input:    fileReference(file("token.txt", knownValue), "", string(EncodingBase64)),
			expected: ErrDecodeFailed,
		},
		{
			name:     "JSON key bad base64",
			input:    fileReference(file("secrets.json", `{"token":"`+knownValue+`"}`), "token", string(EncodingBase64)),
			expected: ErrDecodeFailed,
		},
		{
			name:     "INI key bad base64",
			input:    fileReference(file("secrets.ini", "token="+knownValue+"\n"), "token", string(EncodingBase64)),
			expected: ErrDecodeFailed,
		},
		{
			name:     "JSON missing key",
			input:    fileReference(file("secrets.json", `{"token":"`+knownValue+`"}`), "missing", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "JSON key is an object",
			input:    fileReference(file("secrets.json", `{"token":{"value":"`+knownValue+`"}}`), "token", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "JSON index into an object",
			input:    fileReference(file("secrets.json", `{"token":{"value":"`+knownValue+`"}}`), "token.[0]", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "JSON index out of bounds",
			input:    fileReference(file("secrets.json", `{"tokens":["`+knownValue+`"]}`), "tokens.[1]", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "JSON key inside a string",
			input:    fileReference(file("secrets.json", `{"token":"`+knownValue+`"}`), "token.value", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "malformed JSON",
			input:    fileReference(file("secrets.json", `{"token":`+knownValue), "token", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "JSON file holding only the value",
			input:    fileReference(file("secrets.json", knownValue), "token", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "INI missing key",
			input:    fileReference(file("secrets.ini", "token="+knownValue+"\n"), "missing", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "INI line without a delimiter",
			input:    fileReference(file("secrets.ini", knownValue+"\n"), "token", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "INI unclosed section",
			input:    fileReference(file("secrets.ini", "token="+knownValue+"\n["+knownValue+"\n"), "token", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "INI unclosed quote",
			input:    fileReference(file("secrets.ini", "token=`"+knownValue+"\n"), "token", ""),
			expected: ErrExtractKeyFailed,
		},
		{
			name:     "file over the default limit",
			input:    fileReference(file("token.txt", strings.Repeat(knownValue, int(DefaultMaxFileSize)/len(knownValue)+1)), "", ""),
			expected: ErrFileTooLarge,
		},
		{
			name:           "file over the chosen limit",
			input:          fileReference(file("token.txt", knownValue), "", ""),
			expected:       ErrFileTooLarge,
			options:        []ResolveOption{MaxFileSize(4)},
			secretSucceeds: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ref := decodeRef(t, test.input)
			err := ref.Resolve(test.options...)
			require.ErrorIs(t, err, test.expected)
			requireNoValue(t, err)

			var secret Secret
			err = json.Unmarshal([]byte(test.input), &secret)
			if test.secretSucceeds {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, test.expected)
			requireNoValue(t, err)
		})
	}
}

// A value written where a reference is expected is not echoed by the decoding error either.
func TestDecodingErrorsNeverHoldTheValue(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "array", input: `["` + knownValue + `"]`},
		{name: "object without type", input: `{"value":"` + knownValue + `"}`},
		{name: "unknown field", input: `{"type":"env","key":"MY_TOKEN","value":"` + knownValue + `"}`},
		{name: "plain type in an object", input: `{"type":"plain","value":"` + knownValue + `"}`},
		{name: "key not a string", input: `{"type":"env","key":["` + knownValue + `"]}`},
		{name: "path not a string", input: `{"type":"file","path":{"value":"` + knownValue + `"}}`},
		{name: "unterminated string", input: `"` + knownValue},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var ref Ref
			requireNoValue(t, ref.UnmarshalJSON([]byte(test.input)))

			var secret Secret
			requireNoValue(t, secret.UnmarshalJSON([]byte(test.input)))
		})
	}
}

func TestMarshalErrorNeverHoldsTheValue(t *testing.T) {
	_, err := json.Marshal(decodeRef(t, `"`+knownValue+`"`))
	require.ErrorIs(t, err, ErrMarshalLiteral)
	requireNoValue(t, err)
}
