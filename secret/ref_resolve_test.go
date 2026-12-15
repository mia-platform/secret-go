// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRefResolve(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value")
	t.Setenv("MY_ENCODED_TOKEN", base64.StdEncoding.EncodeToString([]byte("decoded-value")))
	t.Setenv("MY_EMPTY_TOKEN", "")

	wholeFile := writeTestFile(t, "token.txt", "file-value\n")
	jsonFile := writeTestFile(t, "secrets.json", `{"nested":[{"token":"json-value"}]}`)
	iniFile := writeTestFile(t, "secrets.ini", "MY_KEY=ini-value\n")
	encodedFile := writeTestFile(t, "token.b64", base64.StdEncoding.EncodeToString([]byte("decoded-file-value")))

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "plain", input: `"plain-value"`, expected: "plain-value"},
		{name: "env", input: `{"type":"env","key":"MY_TOKEN"}`, expected: "env-value"},
		{name: "env set to empty", input: `{"type":"env","key":"MY_EMPTY_TOKEN"}`, expected: ""},
		{
			name:     "env with base64",
			input:    `{"type":"env","key":"MY_ENCODED_TOKEN","encoding":"base64"}`,
			expected: "decoded-value",
		},
		{name: "file whole content", input: `{"type":"file","path":"` + wholeFile + `"}`, expected: "file-value\n"},
		{
			name:     "file with JSON key",
			input:    `{"type":"file","path":"` + jsonFile + `","key":"nested.[0].token"}`,
			expected: "json-value",
		},
		{
			name:     "file with INI key",
			input:    `{"type":"file","path":"` + iniFile + `","key":"MY_KEY"}`,
			expected: "ini-value",
		},
		{
			name:     "file with base64",
			input:    `{"type":"file","path":"` + encodedFile + `","encoding":"base64"}`,
			expected: "decoded-file-value",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ref := decodeRef(t, test.input)
			require.Equal(t, ref.IsLiteral(), ref.IsResolved())

			require.NoError(t, ref.Resolve())
			require.True(t, ref.IsResolved())
			require.Equal(t, test.expected, ref.Read())

			var secret Secret
			require.NoError(t, json.Unmarshal([]byte(test.input), &secret))
			require.Equal(t, secret.Read(), ref.Read(), "Ref and Secret must read the same value")
		})
	}
}

func TestRefResolveErrors(t *testing.T) {
	t.Setenv("MY_BAD_BASE64", "!!!")
	missingFile := filepath.Join(t.TempDir(), "missing.txt")
	badBase64File := writeTestFile(t, "token.b64", "!!!")
	iniFile := writeTestFile(t, "secrets.ini", "OTHER=1\n")

	tests := []struct {
		name     string
		input    string
		expected []error
		message  string
	}{
		{
			name:     "missing env variable",
			input:    `{"type":"env","key":"` + unsetVariable + `"}`,
			expected: []error{ErrUnmarshallEnv, ErrInvalidEnv},
		},
		{
			name:     "env bad base64",
			input:    `{"type":"env","key":"MY_BAD_BASE64","encoding":"base64"}`,
			expected: []error{ErrUnmarshallEnv, ErrDecodeFailed},
		},
		{
			name:     "missing file",
			input:    `{"type":"file","path":"` + missingFile + `"}`,
			expected: []error{ErrUnmarshallFile, os.ErrNotExist},
		},
		{
			name:     "file bad base64",
			input:    `{"type":"file","path":"` + badBase64File + `","encoding":"base64"}`,
			expected: []error{ErrUnmarshallFile, ErrDecodeFailed},
		},
		{
			name:     "file missing key",
			input:    `{"type":"file","path":"` + iniFile + `","key":"MISSING"}`,
			expected: []error{ErrUnmarshallFile, ErrExtractKeyFailed},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ref := decodeRef(t, test.input)

			err := ref.Resolve()
			require.Error(t, err)
			for _, expected := range test.expected {
				require.ErrorIs(t, err, expected)
			}
			require.Empty(t, ref.Read())
			require.False(t, ref.IsResolved())

			var secret Secret
			secretErr := json.Unmarshal([]byte(test.input), &secret)
			require.Error(t, secretErr)
			require.EqualError(t, err, secretErr.Error(), "Ref and Secret must fail the same way")
		})
	}
}

func TestRefResolveInvalidType(t *testing.T) {
	var zero Ref
	err := zero.Resolve()
	require.ErrorIs(t, err, ErrInvalidSecretType)
	require.EqualError(t, err, "missing or invalid secret type: the Ref is empty")
	require.False(t, zero.IsResolved())

	unknown := Ref{Type: "vault"}
	err = unknown.Resolve()
	require.ErrorIs(t, err, ErrInvalidSecretType)
	require.EqualError(t, err, "missing or invalid secret type: vault")
	require.False(t, unknown.IsResolved())
}

// Resolve changes the Ref it is called on: ranging over a slice by value resolves copies.
func TestRefResolveOnCopies(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value")

	refs := []Ref{
		decodeRef(t, `{"type":"env","key":"MY_TOKEN"}`),
		decodeRef(t, `{"type":"env","key":"MY_TOKEN"}`),
	}

	for _, ref := range refs {
		require.NoError(t, ref.Resolve())
		require.True(t, ref.IsResolved())
	}
	for _, ref := range refs {
		require.False(t, ref.IsResolved(), "the Refs in the slice were not resolved")
		require.Empty(t, ref.Read())
	}

	for i := range refs {
		require.NoError(t, refs[i].Resolve())
	}
	for _, ref := range refs {
		require.True(t, ref.IsResolved())
		require.Equal(t, "env-value", ref.Read())
	}
}

func TestRefResolveRereads(t *testing.T) {
	path := writeTestFile(t, "token.txt", "first")
	ref := decodeRef(t, `{"type":"file","path":"`+path+`"}`)

	require.NoError(t, ref.Resolve())
	require.Equal(t, "first", ref.Read())

	require.NoError(t, os.WriteFile(path, []byte("second"), 0o600))
	require.NoError(t, ref.Resolve())
	require.Equal(t, "second", ref.Read())

	require.NoError(t, os.Remove(path))
	require.ErrorIs(t, ref.Resolve(), ErrUnmarshallFile)
	require.Equal(t, "second", ref.Read(), "a failed Resolve must keep the previous value")
	require.True(t, ref.IsResolved())
}

func TestRefResolvePlainIsNoOp(t *testing.T) {
	ref := decodeRef(t, `"plain-value"`)
	require.NoError(t, ref.Resolve(TrimNewline()))
	require.Equal(t, "plain-value", ref.Read())

	withNewline := decodeRef(t, `"plain-value\n"`)
	require.NoError(t, withNewline.Resolve(TrimNewline(), nil))
	require.Equal(t, "plain-value\n", withNewline.Read())
}

func TestRefResolveTrimNewline(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value\n")

	tests := []struct {
		name     string
		content  string
		fileName string
		key      string
		encoding string
		expected string
	}{
		{name: "line feed", content: "value\n", expected: "value"},
		{name: "carriage return and line feed", content: "value\r\n", expected: "value"},
		{name: "only one newline removed", content: "a\n\n", expected: "a\n"},
		{name: "only one CRLF removed", content: "a\r\n\r\n", expected: "a\r\n"},
		{name: "lone carriage return kept", content: "a\r", expected: "a\r"},
		{name: "no newline", content: "value", expected: "value"},
		{name: "empty file", content: "", expected: ""},
		{
			name:     "file with key unaffected",
			content:  `{"token":"value\n"}`,
			fileName: "secrets.json",
			key:      "token",
			expected: "value\n",
		},
		{
			name:     "base64 content with trailing newline",
			content:  base64.StdEncoding.EncodeToString([]byte("decoded\n")) + "\n",
			encoding: "base64",
			expected: "decoded\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fileName := test.fileName
			if fileName == "" {
				fileName = "token.txt"
			}
			path := writeTestFile(t, fileName, test.content)

			ref := Ref{Type: SecretTypeFile, Path: path, Key: test.key}
			if test.encoding != "" {
				encoding := Encoding(test.encoding)
				ref.Encoding = &encoding
			}

			require.NoError(t, ref.Resolve(TrimNewline()))
			require.Equal(t, test.expected, ref.Read())
		})
	}

	t.Run("base64 decoding ignores line endings without the option", func(t *testing.T) {
		content := base64.StdEncoding.EncodeToString([]byte("decoded")) + "\r\n"
		path := writeTestFile(t, "token.b64", content)
		ref := decodeRef(t, `{"type":"file","path":"`+path+`","encoding":"base64"}`)

		require.NoError(t, ref.Resolve())
		require.Equal(t, "decoded", ref.Read())
	})

	t.Run("env unaffected", func(t *testing.T) {
		ref := decodeRef(t, `{"type":"env","key":"MY_TOKEN"}`)
		require.NoError(t, ref.Resolve(TrimNewline()))
		require.Equal(t, "env-value\n", ref.Read())
	})
}

func TestRefResolveFileSystemErrors(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		ref := Ref{Type: SecretTypeFile, Path: filepath.Join(t.TempDir(), "missing.txt")}

		err := ref.Resolve()
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})

	t.Run("unreadable file", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("file permissions do not stop this user from reading the file")
		}

		path := writeTestFile(t, "token.txt", "value")
		require.NoError(t, os.Chmod(path, 0o000))
		ref := Ref{Type: SecretTypeFile, Path: path}

		err := ref.Resolve()
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorIs(t, err, fs.ErrPermission)
	})
}
