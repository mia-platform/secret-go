// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// requireSecret checks the exported fields and the value of secret. A Secret that holds a value
// cannot be compared as a whole: it holds a function.
func requireSecret(t *testing.T, expected Secret, value string, secret Secret) {
	t.Helper()

	require.Equal(t, expected.Type, secret.Type)
	require.Equal(t, expected.Key, secret.Key)
	require.Equal(t, expected.Path, secret.Path)
	require.Equal(t, expected.Encoding, secret.Encoding)
	require.Equal(t, value, secret.Read())
}

// Decoding into a Secret that was decoded before replaces it as a whole.
func TestSecretUnmarshalReplacesPreviousSecret(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value")
	encoded := base64.StdEncoding.EncodeToString([]byte("file-value"))
	path := writeTestFile(t, "secrets.json", `{"token":"`+encoded+`"}`)
	fileInput := `{"type":"file","path":"` + path + `","key":"token","encoding":"base64"}`

	decodeFile := func(t *testing.T) Secret {
		t.Helper()

		var secret Secret
		require.NoError(t, json.Unmarshal([]byte(fileInput), &secret))
		require.Equal(t, "file-value", secret.Read())
		require.NotNil(t, secret.Encoding)
		return secret
	}

	t.Run("file then env", func(t *testing.T) {
		secret := decodeFile(t)

		require.NoError(t, json.Unmarshal([]byte(`{"type":"env","key":"MY_TOKEN"}`), &secret))
		require.Equal(t, SecretTypeEnv, secret.Type)
		require.Equal(t, "MY_TOKEN", secret.Key)
		require.Empty(t, secret.Path)
		require.Nil(t, secret.Encoding, "the encoding of the previous secret must not be applied")
		require.Equal(t, "env-value", secret.Read())
	})

	t.Run("file then plain", func(t *testing.T) {
		secret := decodeFile(t)

		require.NoError(t, json.Unmarshal([]byte(`"plain-value"`), &secret))
		requireSecret(t, Secret{Type: SecretTypePlain}, "plain-value", secret)
	})

	t.Run("file with key then file without key", func(t *testing.T) {
		secret := decodeFile(t)
		whole := writeTestFile(t, "token.txt", "whole-value")

		require.NoError(t, json.Unmarshal([]byte(`{"type":"file","path":"`+whole+`"}`), &secret))
		requireSecret(t, Secret{Type: SecretTypeFile, Path: whole}, "whole-value", secret)
	})

	t.Run("in a reused configuration", func(t *testing.T) {
		var config struct {
			Token Secret `json:"token"`
		}
		require.NoError(t, json.Unmarshal([]byte(`{"token":`+fileInput+`}`), &config))
		require.NoError(t, json.Unmarshal([]byte(`{"token":{"type":"env","key":"MY_TOKEN"}}`), &config))
		requireSecret(t, Secret{Type: SecretTypeEnv, Key: "MY_TOKEN"}, "env-value", config.Token)
	})
}

func TestSecretUnmarshalFailureKeepsPreviousSecret(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value")
	t.Setenv("MY_BAD_BASE64", "!!!")

	failing := []struct {
		name  string
		input string
	}{
		{name: "not a string or an object", input: `[]`},
		{name: "missing type", input: `{"key":"MY_TOKEN"}`},
		{name: "unknown type", input: `{"type":"vault","key":"MY_TOKEN"}`},
		{name: "env without key", input: `{"type":"env"}`},
		{name: "env variable not set", input: `{"type":"env","key":"` + unsetVariable + `"}`},
		{name: "env bad base64", input: `{"type":"env","key":"MY_BAD_BASE64","encoding":"base64"}`},
		{name: "file without path", input: `{"type":"file","key":"token"}`},
		{name: "missing file", input: `{"type":"file","path":"` + t.TempDir() + `/missing.txt","key":"token"}`},
	}

	for _, test := range failing {
		t.Run(test.name, func(t *testing.T) {
			var secret Secret
			require.NoError(t, json.Unmarshal([]byte(`{"type":"env","key":"MY_TOKEN"}`), &secret))

			require.Error(t, json.Unmarshal([]byte(test.input), &secret))
			requireSecret(t, Secret{Type: SecretTypeEnv, Key: "MY_TOKEN"}, "env-value", secret)
		})
	}
}

// encoding/json calls MarshalJSON, a pointer method, only where it can take the address of the
// Secret: elsewhere it writes the exported fields, which never hold the value.
func TestSecretMarshalJSONByValueAndByPointer(t *testing.T) {
	var secret Secret
	require.NoError(t, json.Unmarshal([]byte(`"plain-value"`), &secret))

	type config struct {
		Token Secret `json:"token"`
	}

	tests := []struct {
		name     string
		value    any
		expected string
	}{
		{name: "pointer", value: &secret, expected: `"plain-value"`},
		{name: "value", value: secret, expected: `{"type":"plain"}`},
		{name: "field of a struct pointer", value: &config{Token: secret}, expected: `{"token":"plain-value"}`},
		{name: "field of a struct value", value: config{Token: secret}, expected: `{"token":{"type":"plain"}}`},
		{name: "slice", value: []Secret{secret}, expected: `["plain-value"]`},
		{name: "map", value: map[string]Secret{"token": secret}, expected: `{"token":{"type":"plain"}}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(test.value)
			require.NoError(t, err)
			require.JSONEq(t, test.expected, string(data))
		})
	}
}
