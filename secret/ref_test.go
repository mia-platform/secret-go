// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const unsetVariable = "SECRET_GO_TEST_UNSET_VARIABLE"

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func decodeRef(t *testing.T, input string) Ref {
	t.Helper()

	var ref Ref
	require.NoError(t, json.Unmarshal([]byte(input), &ref))
	return ref
}

func TestRefUnmarshalShapes(t *testing.T) {
	base64Enc := EncodingBase64

	tests := []struct {
		name     string
		input    string
		expected Ref
		literal  bool
		value    string
	}{
		{
			name:     "plain string",
			input:    `"my-secret-value"`,
			expected: Ref{Type: SecretTypePlain},
			literal:  true,
			value:    "my-secret-value",
		},
		{
			name:     "empty plain string",
			input:    `""`,
			expected: Ref{Type: SecretTypePlain},
			literal:  true,
		},
		{
			name:     "env",
			input:    `{"type":"env","key":"MY_TOKEN"}`,
			expected: Ref{Type: SecretTypeEnv, Key: "MY_TOKEN"},
		},
		{
			name:     "env with encoding",
			input:    `{"type":"env","key":"MY_TOKEN","encoding":"base64"}`,
			expected: Ref{Type: SecretTypeEnv, Key: "MY_TOKEN", Encoding: &base64Enc},
		},
		{
			name:     "file",
			input:    `{"type":"file","path":"/run/secrets/example-token"}`,
			expected: Ref{Type: SecretTypeFile, Path: "/run/secrets/example-token"},
		},
		{
			name:     "file with key and encoding",
			input:    `{"type":"file","path":"/run/secrets/example.json","key":"a.b","encoding":"base64"}`,
			expected: Ref{Type: SecretTypeFile, Path: "/run/secrets/example.json", Key: "a.b", Encoding: &base64Enc},
		},
		{
			name:     "file with empty key",
			input:    `{"type":"file","path":"/run/secrets/example-token","key":""}`,
			expected: Ref{Type: SecretTypeFile, Path: "/run/secrets/example-token"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ref := decodeRef(t, test.input)

			require.Equal(t, test.expected.Type, ref.Type)
			require.Equal(t, test.expected.Key, ref.Key)
			require.Equal(t, test.expected.Path, ref.Path)
			require.Equal(t, test.expected.Encoding, ref.Encoding)
			require.Equal(t, test.literal, ref.IsLiteral())
			require.Equal(t, test.literal, ref.IsResolved(), "only a plain Ref has its value after decoding")
			require.False(t, ref.IsZero())
			require.Equal(t, test.value, ref.Read())
		})
	}
}

func TestRefUnmarshalHasNoSideEffects(t *testing.T) {
	_, set := os.LookupEnv(unsetVariable)
	require.False(t, set, "the test needs %s to be unset", unsetVariable)
	missingPath := filepath.Join(t.TempDir(), "missing.txt")

	t.Run("env variable is not looked up", func(t *testing.T) {
		ref := decodeRef(t, `{"type":"env","key":"`+unsetVariable+`"}`)
		require.Empty(t, ref.Read())

		t.Setenv(unsetVariable, "set-after-decode")
		require.NoError(t, ref.Resolve())
		require.Equal(t, "set-after-decode", ref.Read())
	})

	t.Run("file is not read", func(t *testing.T) {
		ref := decodeRef(t, `{"type":"file","path":"`+missingPath+`","key":"MY_KEY","encoding":"base64"}`)
		require.Empty(t, ref.Read())

		encoded := base64.StdEncoding.EncodeToString([]byte("written-after-decode"))
		require.NoError(t, os.WriteFile(missingPath, []byte("MY_KEY="+encoded+"\n"), 0o600))
		require.NoError(t, ref.Resolve())
		require.Equal(t, "written-after-decode", ref.Read())
	})
}

func TestRefUnmarshalNullIsNoOp(t *testing.T) {
	ref := decodeRef(t, `"my-secret-value"`)
	require.NoError(t, json.Unmarshal([]byte(`null`), &ref))
	require.Equal(t, "my-secret-value", ref.Read())

	var config struct {
		Token Ref `json:"token"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"token":null}`), &config))
	require.Equal(t, Ref{}, config.Token)
	require.True(t, config.Token.IsZero())
}

// A null or omitted optional field gives a zero Ref, which a caller can tell from a secret that
// was given, while Secret decodes null as an empty plain secret.
func TestRefOptionalField(t *testing.T) {
	type config struct {
		Token Ref    `json:"token"`
		Other Secret `json:"other"`
	}

	for _, input := range []string{`{}`, `{"token":null}`} {
		var decoded config
		require.NoError(t, json.Unmarshal([]byte(input), &decoded))
		require.True(t, decoded.Token.IsZero(), input)
		require.False(t, decoded.Token.IsResolved(), input)
		require.False(t, decoded.Token.IsLiteral(), input)
	}

	var decoded config
	require.NoError(t, json.Unmarshal([]byte(`{"token":"","other":null}`), &decoded))
	require.False(t, decoded.Token.IsZero(), "an empty string is a plain Ref, not a missing one")
	require.True(t, decoded.Token.IsResolved())
	require.Equal(t, SecretTypePlain, decoded.Other.Type, "Secret decodes null as an empty plain secret")
	require.Empty(t, decoded.Other.Read())
}

func TestRefUnmarshalErrors(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []error
	}{
		{name: "array", input: `[]`, expected: []error{ErrUnmarshallSecret}},
		{name: "number", input: `123`, expected: []error{ErrUnmarshallSecret}},
		{name: "boolean", input: `true`, expected: []error{ErrUnmarshallSecret}},
		{name: "missing type", input: `{"key":"MY_TOKEN"}`, expected: []error{ErrInvalidSecretType}},
		{name: "type not a string", input: `{"type":123}`, expected: []error{ErrInvalidSecretType}},
		{name: "type null", input: `{"type":null,"key":"MY_TOKEN"}`, expected: []error{ErrInvalidSecretType}},
		{name: "unknown type", input: `{"type":"vault","key":"MY_TOKEN"}`, expected: []error{ErrInvalidSecretType}},
		{name: "plain type in object", input: `{"type":"plain"}`, expected: []error{ErrInvalidSecretType}},
		{
			name:     "env without key",
			input:    `{"type":"env"}`,
			expected: []error{ErrUnmarshallEnv, ErrInvalidKeyPath},
		},
		{
			name:     "env with empty key",
			input:    `{"type":"env","key":""}`,
			expected: []error{ErrUnmarshallEnv, ErrInvalidKeyPath},
		},
		{
			name:     "env key not a string",
			input:    `{"type":"env","key":123}`,
			expected: []error{ErrUnmarshallEnv, ErrInvalidKeyPath},
		},
		{
			name:     "env unsupported encoding",
			input:    `{"type":"env","key":"MY_TOKEN","encoding":"rot13"}`,
			expected: []error{ErrUnmarshallEnv, ErrUnsupportedEncoding},
		},
		{
			name:     "env encoding not a string",
			input:    `{"type":"env","key":"MY_TOKEN","encoding":64}`,
			expected: []error{ErrUnmarshallEnv, ErrUnsupportedEncoding},
		},
		{
			name:     "env encoding null",
			input:    `{"type":"env","key":"MY_TOKEN","encoding":null}`,
			expected: []error{ErrUnmarshallEnv, ErrUnsupportedEncoding},
		},
		{
			name:     "env unknown key",
			input:    `{"type":"env","key":"MY_TOKEN","encodng":"base64"}`,
			expected: []error{ErrUnmarshallEnv},
		},
		{
			name:     "env with path",
			input:    `{"type":"env","key":"MY_TOKEN","path":"/run/secrets/example-token"}`,
			expected: []error{ErrUnmarshallEnv},
		},
		{
			name:     "file without path",
			input:    `{"type":"file"}`,
			expected: []error{ErrUnmarshallFile, ErrInvalidKeyPath},
		},
		{
			name:     "file with empty path",
			input:    `{"type":"file","path":""}`,
			expected: []error{ErrUnmarshallFile, ErrInvalidKeyPath},
		},
		{
			name:     "file path not a string",
			input:    `{"type":"file","path":123}`,
			expected: []error{ErrUnmarshallFile, ErrInvalidKeyPath},
		},
		{
			name:     "file key not a string",
			input:    `{"type":"file","path":"/run/secrets/example-token","key":["a"]}`,
			expected: []error{ErrUnmarshallFile, ErrInvalidKeyPath},
		},
		{
			name:     "file unsupported encoding",
			input:    `{"type":"file","path":"/run/secrets/example-token","encoding":"hex"}`,
			expected: []error{ErrUnmarshallFile, ErrUnsupportedEncoding},
		},
		{
			name:     "file misspelled path",
			input:    `{"type":"file","pth":"/run/secrets/example-token"}`,
			expected: []error{ErrUnmarshallFile},
		},
		{
			name:     "file unknown key",
			input:    `{"type":"file","path":"/run/secrets/example-token","format":"ini"}`,
			expected: []error{ErrUnmarshallFile},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ref := decodeRef(t, `"previous-value"`)

			err := json.Unmarshal([]byte(test.input), &ref)
			require.Error(t, err)
			for _, expected := range test.expected {
				require.ErrorIs(t, err, expected)
			}
			require.Equal(t, "previous-value", ref.Read(), "a failed decode must leave the Ref unchanged")
		})
	}
}

func TestRefUnmarshalUnknownKeysAreNamed(t *testing.T) {
	var ref Ref
	err := json.Unmarshal([]byte(`{"type":"file","pth":"/run/secrets/example-token","kye":"a"}`), &ref)
	require.ErrorIs(t, err, ErrUnmarshallFile)
	require.ErrorContains(t, err, `unknown field "kye", "pth"`)
}

func TestRefUnmarshalReusedTarget(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value")

	ref := decodeRef(t, `{"type":"file","path":"/run/secrets/example-token","key":"a","encoding":"base64"}`)
	require.NoError(t, json.Unmarshal([]byte(`{"type":"env","key":"MY_TOKEN"}`), &ref))
	require.Equal(t, Ref{Type: SecretTypeEnv, Key: "MY_TOKEN"}, ref)

	require.NoError(t, ref.Resolve())
	require.Equal(t, "env-value", ref.Read())

	require.NoError(t, json.Unmarshal([]byte(`{"type":"env","key":"MY_OTHER_TOKEN"}`), &ref))
	require.Empty(t, ref.Read(), "decoding a new reference must drop the value read before")
}

func TestRefMarshalJSON(t *testing.T) {
	base64Enc := EncodingBase64

	tests := []struct {
		name     string
		ref      Ref
		expected string
	}{
		{name: "zero", ref: Ref{}, expected: `null`},
		{name: "env", ref: Ref{Type: SecretTypeEnv, Key: "MY_TOKEN"}, expected: `{"type":"env","key":"MY_TOKEN"}`},
		{
			name:     "env with encoding",
			ref:      Ref{Type: SecretTypeEnv, Key: "MY_TOKEN", Encoding: &base64Enc},
			expected: `{"type":"env","key":"MY_TOKEN","encoding":"base64"}`,
		},
		{
			name:     "file",
			ref:      Ref{Type: SecretTypeFile, Path: "/run/secrets/example-token"},
			expected: `{"type":"file","path":"/run/secrets/example-token"}`,
		},
		{
			name:     "file with key and encoding",
			ref:      Ref{Type: SecretTypeFile, Path: "/run/secrets/example.json", Key: "a", Encoding: &base64Enc},
			expected: `{"type":"file","path":"/run/secrets/example.json","key":"a","encoding":"base64"}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(test.ref)
			require.NoError(t, err)
			require.JSONEq(t, test.expected, string(data))

			pointerData, err := json.Marshal(&test.ref)
			require.NoError(t, err)
			require.Equal(t, data, pointerData)
		})
	}
}

func TestRefMarshalJSONNeverWritesValue(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value")
	path := writeTestFile(t, "token.txt", "file-value")

	config := struct {
		Env  Ref  `json:"env"`
		File *Ref `json:"file"`
	}{
		Env: decodeRef(t, `{"type":"env","key":"MY_TOKEN"}`),
	}
	file := decodeRef(t, `{"type":"file","path":"`+path+`"}`)
	config.File = &file
	require.NoError(t, config.Env.Resolve())
	require.NoError(t, config.File.Resolve())

	data, err := json.Marshal(config)
	require.NoError(t, err)
	for _, value := range []string{"env-value", "file-value"} {
		require.NotContains(t, string(data), value)
	}
	require.JSONEq(t, `{"env":{"type":"env","key":"MY_TOKEN"},"file":{"type":"file","path":"`+path+`"}}`, string(data))
}

// A plain Ref has no reference to write: marshalling it fails instead of writing its value or a
// placeholder that would decode to a different secret.
func TestRefMarshalJSONPlainFails(t *testing.T) {
	plain := decodeRef(t, `"plain-value"`)

	tests := []struct {
		name  string
		value any
	}{
		{name: "value", value: plain},
		{name: "pointer", value: &plain},
		{name: "struct field", value: struct {
			Token Ref `json:"token"`
		}{Token: plain}},
		{name: "map", value: map[string]Ref{"token": plain}},
		{name: "hand-built", value: Ref{Type: SecretTypePlain}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(test.value)
			require.ErrorIs(t, err, ErrMarshalLiteral)
			require.Empty(t, data)
			require.NotContains(t, err.Error(), "plain-value")
		})
	}
}

func TestRefMarshalJSONInvalidType(t *testing.T) {
	_, err := json.Marshal(Ref{Type: "vault"})
	require.ErrorIs(t, err, ErrInvalidSecretType)
}

func TestRefZeroValue(t *testing.T) {
	var ref Ref
	require.Empty(t, ref.Read())
	require.False(t, ref.IsLiteral())
	require.True(t, ref.IsZero())
	require.False(t, ref.IsResolved())

	require.False(t, Ref{Type: SecretTypePlain}.IsZero())
	require.False(t, Ref{Type: SecretTypeEnv, Key: "MY_TOKEN"}.IsZero())
	require.False(t, Ref{Type: "vault"}.IsZero())
	require.False(t, Ref{Type: "vault"}.IsResolved())
}
