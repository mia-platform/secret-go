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

func TestPlainSecret(t *testing.T) {
	input := `"my-secret-value"`

	var secret Secret
	err := json.Unmarshal([]byte(input), &secret)
	require.NoError(t, err, "failed to unmarshal")

	require.Equal(t, SecretTypePlain, secret.Type(), "expected type Plain")
	require.Equal(t, "my-secret-value", secret.Read(), "expected content 'my-secret-value'")
}

func TestEnvSecret(t *testing.T) {
	// Set up environment variable
	t.Setenv("MY_SECRET_INFO", "my-secret-value")

	input := `{
		"type": "env",
		"key": "MY_SECRET_INFO"
	}`

	var secret Secret
	err := json.Unmarshal([]byte(input), &secret)
	require.NoError(t, err, "failed to unmarshal")

	require.Equal(t, SecretTypeEnv, secret.Type(), "expected type Env")
	require.Equal(t, "MY_SECRET_INFO", secret.Key(), "expected key 'MY_SECRET_INFO'")
	require.Equal(t, "my-secret-value", secret.Read(), "expected content 'my-secret-value'")
}

func TestEnvSecretWithBase64Encoding(t *testing.T) {
	// Set up environment variable with base64 encoded value
	encoded := base64.StdEncoding.EncodeToString([]byte("decoded-secret"))
	t.Setenv("MY_ENCODED_SECRET", encoded)

	input := `{
		"type": "env",
		"key": "MY_ENCODED_SECRET",
		"encoding": "base64"
	}`

	var secret Secret
	err := json.Unmarshal([]byte(input), &secret)
	require.NoError(t, err, "failed to unmarshal")

	require.Equal(t, "decoded-secret", secret.Read(), "expected content 'decoded-secret'")
}

func TestFileSecretFullContent(t *testing.T) {
	// Create temporary file
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "secret.txt")

	content := "my-file-secret\n"
	err := os.WriteFile(tmpFile, []byte(content), 0644)
	require.NoError(t, err, "failed to create temp file")

	input := `{
		"type": "file",
		"path": "` + tmpFile + `"
	}`

	var secret Secret
	err = json.Unmarshal([]byte(input), &secret)
	require.NoError(t, err, "failed to unmarshal")

	require.Equal(t, SecretTypeFile, secret.Type(), "expected type File")
	require.Equal(t, content, secret.Read(), "expected content")
}

func TestFileSecretWithKeyINI(t *testing.T) {
	// Create temporary INI file
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "secrets.ini")
	content := "MY_SECRET=hello_there\n"

	err := os.WriteFile(tmpFile, []byte(content), 0644)
	require.NoError(t, err, "failed to create temp file")

	input := `{
		"type": "file",
		"path": "` + tmpFile + `",
		"key": "MY_SECRET"
	}`

	var secret Secret
	err = json.Unmarshal([]byte(input), &secret)
	require.NoError(t, err, "failed to unmarshal")

	secretRead := secret.Read()
	require.Equal(t, "hello_there", secretRead, "expected content 'hello_there', got "+secretRead)
}

func TestFileSecretWithKeyJSON(t *testing.T) {
	// Create temporary JSON file
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "secrets.json")
	content := `{"MY_SECRET":"hello_there"}`

	err := os.WriteFile(tmpFile, []byte(content), 0644)
	require.NoError(t, err, "failed to create temp file")

	input := `{
		"type": "file",
		"path": "` + tmpFile + `",
		"key": "MY_SECRET"
	}`

	var secret Secret
	err = json.Unmarshal([]byte(input), &secret)

	require.NoError(t, err, "failed to unmarshal: %v", err)
	require.Equal(t, "hello_there", secret.Read(), "expected content 'hello_there', got '%s'", secret.Read())
}

func TestFileSecretWithNestedJSONPath(t *testing.T) {
	// Create temporary JSON file
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "secrets.json")

	content := `{"key1":[{"MY_SECRET":"hello_there"}]}`
	err := os.WriteFile(tmpFile, []byte(content), 0644)
	require.NoError(t, err, "failed to create temp file")

	input := `{
		"type": "file",
		"path": "` + tmpFile + `",
		"key": "key1.[0].MY_SECRET"
	}`

	var secret Secret
	err = json.Unmarshal([]byte(input), &secret)
	require.NoError(t, err, "failed to unmarshal")

	require.Equal(t, "hello_there", secret.Read(), "expected content 'hello_there'")
}

func TestSecretMarshalJSON(t *testing.T) {
	tests := []struct {
		name     string
		secret   Secret
		expected string
	}{
		{
			name:     "plain secret",
			secret:   newTestSecret(reference{secretType: SecretTypePlain}, valueOf("my-secret")),
			expected: `"my-secret"`,
		},
		{
			name:     "env secret",
			secret:   newTestSecret(reference{secretType: SecretTypeEnv, key: "MY_VAR"}, nil),
			expected: `{"key":"MY_VAR","type":"env"}`,
		},
		{
			name:     "file secret",
			secret:   newTestSecret(reference{secretType: SecretTypeFile, path: "/path/to/file"}, nil),
			expected: `{"path":"/path/to/file","type":"file"}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(&test.secret)
			require.NoError(t, err)

			// Compare as JSON to ignore key ordering
			var expected, actual any
			json.Unmarshal([]byte(test.expected), &expected)
			json.Unmarshal(data, &actual)

			expectedJSON, err := json.Marshal(expected)
			require.NoError(t, err)
			actualJSON, err := json.Marshal(actual)
			require.NoError(t, err)

			require.JSONEq(t, string(expectedJSON), string(actualJSON))
		})
	}
}

func TestSecretString(t *testing.T) {
	tests := []struct {
		name     string
		secret   Secret
		expected string
	}{
		{
			name:     "plain secret",
			secret:   newTestSecret(reference{secretType: SecretTypePlain}, valueOf("my-secret")),
			expected: "[REDACTED]",
		},
		{
			name:     "env secret",
			secret:   newTestSecret(reference{secretType: SecretTypeEnv, key: "MY_VAR"}, nil),
			expected: "[REDACTED]",
		},
		{
			name:     "file secret",
			secret:   newTestSecret(reference{secretType: SecretTypeFile, key: "MY_KEY", path: "/path/to/file"}, nil),
			expected: "[REDACTED]",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := test.secret.String()
			require.Equal(t, test.expected, result, "expected %s, got %s", test.expected, result)
		})
	}
}

func TestSecretInConfig(t *testing.T) {
	// Set up environment variables for the test
	t.Setenv("DB_PASSWORD", "my-db-password")

	// Create temporary file for API key
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "secrets.json")
	fileContent := `{"api_key":"secret-api-key-123"}`
	err := os.WriteFile(tmpFile, []byte(fileContent), 0644)
	require.NoError(t, err, "failed to create temp file")

	// Example configuration with different secret types
	type DatabaseConfig struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password Secret `json:"password"`
	}

	type APIConfig struct {
		Endpoint string `json:"endpoint"`
		APIKey   Secret `json:"api_key"`
	}

	type AppConfig struct {
		Database DatabaseConfig `json:"database"`
		API      APIConfig      `json:"api"`
		Token    Secret         `json:"token"`
	}

	// JSON configuration with all three secret types
	configJSON := `{
		"database": {
			"host": "localhost",
			"port": 5432,
			"username": "admin",
			"password": {
				"type": "env",
				"key": "DB_PASSWORD"
			}
		},
		"api": {
			"endpoint": "https://api.example.com",
			"api_key": {
				"type": "file",
				"path": "` + tmpFile + `",
				"key": "api_key"
			}
		},
		"token": "plain-text-token-value"
	}`

	var config AppConfig
	err = json.Unmarshal([]byte(configJSON), &config)
	require.NoError(t, err, "failed to unmarshal config")

	// Verify database password from env
	require.Equal(t, "my-db-password", config.Database.Password.Read(), "expected DB password 'my-db-password'")
	require.Equal(t, SecretTypeEnv, config.Database.Password.Type(), "expected DB password type Env")

	// Verify API key from file
	require.Equal(t, "secret-api-key-123", config.API.APIKey.Read(), "expected API key 'secret-api-key-123'")
	require.Equal(t, SecretTypeFile, config.API.APIKey.Type(), "expected API key type File")

	// Verify plain token
	require.Equal(t, "plain-text-token-value", config.Token.Read(), "expected token 'plain-text-token-value'")
	require.Equal(t, SecretTypePlain, config.Token.Type(), "expected token type Plain")

	// Test that non-secret fields still work
	require.Equal(t, "localhost", config.Database.Host, "expected host 'localhost'")
	require.Equal(t, 5432, config.Database.Port, "expected port 5432")
}

func TestAllSecretVariationsInConfig(t *testing.T) {
	// Example showing all possible ways to define secrets in a JSON config
	type Config struct {
		// Plain text secret - simplest form
		PlainSecret Secret `json:"plain_secret"`

		// Environment variable without encoding
		EnvSecret Secret `json:"env_secret"`

		// Environment variable with base64 encoding
		EnvSecretEncoded Secret `json:"env_secret_encoded"`

		// File secret - full content
		FileSecretFull Secret `json:"file_secret_full"`

		// File secret - INI key extraction
		FileSecretINI Secret `json:"file_secret_ini"`

		// File secret - JSON key extraction
		FileSecretJSON Secret `json:"file_secret_json"`
	}

	// Set up test data
	t.Setenv("MY_ENV_VAR", "env-value")
	t.Setenv("MY_ENCODED_VAR", base64.StdEncoding.EncodeToString([]byte("decoded-value")))

	tmpDir := t.TempDir()

	// Create full content file
	fullFile := filepath.Join(tmpDir, "full.txt")
	os.WriteFile(fullFile, []byte("full-file-content"), 0644)

	// Create INI file
	iniFile := filepath.Join(tmpDir, "secrets.ini")
	os.WriteFile(iniFile, []byte("MY_KEY=ini-value\n"), 0644)

	// Create JSON file
	jsonFile := filepath.Join(tmpDir, "secrets.json")
	os.WriteFile(jsonFile, []byte(`{"nested":{"key":"json-value"}}`), 0644)

	configJSON := `{
		"plain_secret": "plain-text-value",
		"env_secret": {
			"type": "env",
			"key": "MY_ENV_VAR"
		},
		"env_secret_encoded": {
			"type": "env",
			"key": "MY_ENCODED_VAR",
			"encoding": "base64"
		},
		"file_secret_full": {
			"type": "file",
			"path": "` + fullFile + `"
		},
		"file_secret_ini": {
			"type": "file",
			"path": "` + iniFile + `",
			"key": "MY_KEY"
		},
		"file_secret_json": {
			"type": "file",
			"path": "` + jsonFile + `",
			"key": "nested.key"
		}
	}`

	var config Config
	err := json.Unmarshal([]byte(configJSON), &config)
	require.NoError(t, err, "failed to unmarshal config")

	// Verify all secrets
	tests := []struct {
		name     string
		secret   Secret
		expected string
	}{
		{"plain_secret", config.PlainSecret, "plain-text-value"},
		{"env_secret", config.EnvSecret, "env-value"},
		{"env_secret_encoded", config.EnvSecretEncoded, "decoded-value"},
		{"file_secret_full", config.FileSecretFull, "full-file-content"},
		{"file_secret_ini", config.FileSecretINI, "ini-value"},
		{"file_secret_json", config.FileSecretJSON, "json-value"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.expected, test.secret.Read(), "expected content")
		})
	}
}

func TestSecretUnmarshalInvalidJSON(t *testing.T) {
	var secret Secret
	err := json.Unmarshal([]byte("{"), &secret)
	require.Error(t, err)
}

func TestSecretUnmarshalNonObjectJSON(t *testing.T) {
	var secret Secret
	err := json.Unmarshal([]byte(`[]`), &secret)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrUnmarshallSecret)
}

func TestSecretUnmarshalInvalidOrMissingType(t *testing.T) {
	tests := []string{
		`{"key":"MY_KEY"}`,
		`{"type":123}`,
	}

	for _, input := range tests {
		var secret Secret
		err := json.Unmarshal([]byte(input), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrInvalidSecretType)
	}
}

func TestSecretUnmarshalUnknownType(t *testing.T) {
	var secret Secret
	err := json.Unmarshal([]byte(`{"type":"unknown"}`), &secret)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrInvalidSecretType)
}

func TestEnvSecretErrors(t *testing.T) {
	t.Run("missing key", func(t *testing.T) {
		var secret Secret
		err := json.Unmarshal([]byte(`{"type":"env"}`), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallEnv)
	})

	t.Run("key wrong type", func(t *testing.T) {
		var secret Secret
		err := json.Unmarshal([]byte(`{"type":"env","key":123}`), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallEnv)
	})

	t.Run("missing env var", func(t *testing.T) {
		var secret Secret
		err := json.Unmarshal([]byte(`{"type":"env","key":"DOES_NOT_EXIST"}`), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallEnv)
		require.ErrorIs(t, err, ErrInvalidEnv)
	})
}

func TestEnvSecretDecodingErrors(t *testing.T) {
	t.Run("invalid base64", func(t *testing.T) {
		t.Setenv("BAD_B64", "!!!")

		var secret Secret
		err := json.Unmarshal([]byte(`{"type":"env","key":"BAD_B64","encoding":"base64"}`), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallEnv)
		require.ErrorContains(t, err, ErrDecodeFailed.Error())
	})

	t.Run("unsupported encoding", func(t *testing.T) {
		t.Setenv("WEIRD_ENCODING", "value")

		var secret Secret
		err := json.Unmarshal([]byte(`{"type":"env","key":"WEIRD_ENCODING","encoding":"rot13"}`), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallEnv)
		require.ErrorContains(t, err, ErrUnsupportedEncoding.Error())
	})
}

func TestFileSecretErrors(t *testing.T) {
	t.Run("missing path", func(t *testing.T) {
		var secret Secret
		err := json.Unmarshal([]byte(`{"type":"file"}`), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallFile)
	})

	t.Run("path wrong type", func(t *testing.T) {
		var secret Secret
		err := json.Unmarshal([]byte(`{"type":"file","path":123}`), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallFile)
	})

	t.Run("missing file", func(t *testing.T) {
		missingPath := filepath.Join(t.TempDir(), "missing.txt")
		var secret Secret
		input := `{"type":"file","path":"` + missingPath + `"}`
		err := json.Unmarshal([]byte(input), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallFile)
	})
}

func TestFileSecretKeyExtractionErrors(t *testing.T) {
	t.Run("ini key missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		tmpFile := filepath.Join(tmpDir, "secrets.ini")
		err := os.WriteFile(tmpFile, []byte("OTHER=1\n"), 0644)
		require.NoError(t, err)

		input := `{"type":"file","path":"` + tmpFile + `","key":"MISSING"}`
		var secret Secret
		err = json.Unmarshal([]byte(input), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorContains(t, err, ErrExtractKeyFailed.Error())
	})

	t.Run("json key missing", func(t *testing.T) {
		tmpDir := t.TempDir()
		tmpFile := filepath.Join(tmpDir, "secrets.json")
		err := os.WriteFile(tmpFile, []byte(`{"a":1}`), 0644)
		require.NoError(t, err)

		input := `{"type":"file","path":"` + tmpFile + `","key":"missing"}`
		var secret Secret
		err = json.Unmarshal([]byte(input), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorContains(t, err, ErrExtractKeyFailed.Error())
	})
}

func TestFileSecretDecodingErrors(t *testing.T) {
	t.Run("invalid base64", func(t *testing.T) {
		tmpDir := t.TempDir()
		tmpFile := filepath.Join(tmpDir, "secret.txt")
		err := os.WriteFile(tmpFile, []byte("!!!"), 0644)
		require.NoError(t, err)

		input := `{"type":"file","path":"` + tmpFile + `","encoding":"base64"}`
		var secret Secret
		err = json.Unmarshal([]byte(input), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorContains(t, err, ErrDecodeFailed.Error())
	})

	t.Run("unsupported encoding", func(t *testing.T) {
		tmpDir := t.TempDir()
		tmpFile := filepath.Join(tmpDir, "secret.txt")
		err := os.WriteFile(tmpFile, []byte("value"), 0644)
		require.NoError(t, err)

		input := `{"type":"file","path":"` + tmpFile + `","encoding":"rot13"}`
		var secret Secret
		err = json.Unmarshal([]byte(input), &secret)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorContains(t, err, ErrUnsupportedEncoding.Error())
	})
}

func TestSecretMarshalJSONWithEncoding(t *testing.T) {
	base64Enc := EncodingBase64
	tests := []struct {
		name     string
		secret   Secret
		expected string
	}{
		{
			name:     "env with encoding",
			secret:   newTestSecret(reference{secretType: SecretTypeEnv, key: "MY_VAR", encoding: &base64Enc}, nil),
			expected: `{"key":"MY_VAR","type":"env","encoding":"base64"}`,
		},
		{
			name:     "file with key and encoding",
			secret:   newTestSecret(reference{secretType: SecretTypeFile, key: "MY_KEY", path: "/path/to/file", encoding: &base64Enc}, nil),
			expected: `{"path":"/path/to/file","type":"file","key":"MY_KEY","encoding":"base64"}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(&test.secret)
			require.NoError(t, err)
			require.JSONEq(t, test.expected, string(data))
		})
	}
}

func TestSecretMarshalJSONInvalidType(t *testing.T) {
	secret := newTestSecret(reference{secretType: "nope"}, nil)
	_, err := json.Marshal(&secret)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrInvalidSecretType)
}

func TestSecretStringEdgeCases(t *testing.T) {
	fileSecret := newTestSecret(reference{secretType: SecretTypeFile, path: "/path/to/file"}, nil)
	require.Equal(t, "[REDACTED]", fileSecret.String())

	unknownSecret := newTestSecret(reference{secretType: "unknown"}, nil)
	require.Equal(t, "[REDACTED]", unknownSecret.String())
}

func TestGetKeyFromJSONPathVariants(t *testing.T) {
	value, err := getKeyFromJSON(`{"a":{"b":"v"}}`, "a.['b']")
	require.NoError(t, err)
	require.Equal(t, "v", value)

	_, err = getKeyFromJSON(`{`, "a")
	require.Error(t, err)
	require.ErrorContains(t, err, "failed to parse as JSON")

	_, err = getKeyFromJSON(`{"arr":[1]}`, "arr.[1]")
	require.Error(t, err)
	require.ErrorContains(t, err, "out of bounds")

	_, err = getKeyFromJSON(`{"arr":[1]}`, "arr.[nope]")
	require.Error(t, err)
	require.ErrorContains(t, err, "expected array index")

	_, err = getKeyFromJSON(`{"arr":[1]}`, "arr.key")
	require.Error(t, err)
	require.ErrorContains(t, err, "expected array index")

	_, err = getKeyFromJSON(`{"obj":{"a":1}}`, "obj.[0]")
	require.Error(t, err)
	require.ErrorContains(t, err, "expected object")

	_, err = getKeyFromJSON(`{"a":1}`, "a")
	require.Error(t, err)
	require.ErrorContains(t, err, "final value is not a string")

	_, err = getKeyFromJSON(`{"a":1}`, "a.b")
	require.Error(t, err)
	require.ErrorContains(t, err, "cannot traverse non-object/non-array type")
}

func TestGetKeyFromINIParseError(t *testing.T) {
	_, err := getKeyFromINI("key=value\n[broken\nother=value", "key")
	require.Error(t, err)
	require.ErrorContains(t, err, "failed to parse as INI")
}

func TestSecretZeroValueRead(t *testing.T) {
	var secret Secret
	require.Empty(t, secret.Read())
}

func TestSecretUnmarshalReusedTarget(t *testing.T) {
	t.Setenv("REUSE_ENV", "reuse-value")

	var secret Secret
	err := json.Unmarshal([]byte(`{"type":"env","key":"REUSE_ENV"}`), &secret)
	require.NoError(t, err)
	require.Equal(t, SecretTypeEnv, secret.Type())
	require.Equal(t, "reuse-value", secret.Read())

	err = json.Unmarshal([]byte(`"plain-value"`), &secret)
	require.NoError(t, err)
	require.Equal(t, SecretTypePlain, secret.Type())
	require.Equal(t, "plain-value", secret.Read())
	require.Equal(t, "[REDACTED]", secret.String())
}

func TestParseKeyPath(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []keyPathPart
	}{
		{
			name:  "simple dot path",
			input: "a.b.c",
			expected: []keyPathPart{
				{value: "a", isIndex: false},
				{value: "b", isIndex: false},
				{value: "c", isIndex: false},
			},
		},
		{
			name:  "array index",
			input: "arr.[0].value",
			expected: []keyPathPart{
				{value: "arr", isIndex: false},
				{value: "0", isIndex: true},
				{value: "value", isIndex: false},
			},
		},
		{
			name:  "quoted key in brackets",
			input: "obj.['weird_key']",
			expected: []keyPathPart{
				{value: "obj", isIndex: false},
				{value: "weird_key", isIndex: false},
			},
		},
		{
			name:  "double-quoted key in brackets",
			input: `obj.["name"]`,
			expected: []keyPathPart{
				{value: "obj", isIndex: false},
				{value: "name", isIndex: false},
			},
		},
		{
			name:  "spaced parts",
			input: " a . [ 1 ] . b ",
			expected: []keyPathPart{
				{value: "a", isIndex: false},
				{value: "1", isIndex: true},
				{value: "b", isIndex: false},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := parseKeyPath(test.input)
			require.Equal(t, test.expected, parts)
		})
	}
}
