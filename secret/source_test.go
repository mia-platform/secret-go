// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// decodeFileSecret decodes a Secret that reads the file at path, as a whole or by key.
func decodeFileSecret(path, key string) (Secret, error) {
	input, err := json.Marshal(map[string]string{fieldType: string(SecretTypeFile), fieldPath: path, fieldKey: key})
	if err != nil {
		return Secret{}, err
	}

	var secret Secret
	err = json.Unmarshal(input, &secret)
	return secret, err
}

func TestFileSizeLimit(t *testing.T) {
	atLimit := strings.Repeat("a", int(DefaultMaxFileSize))

	t.Run("content at the default limit is read", func(t *testing.T) {
		path := writeTestFile(t, "token.txt", atLimit)

		secret, err := decodeFileSecret(path, "")
		require.NoError(t, err)
		require.Len(t, secret.Read(), int(DefaultMaxFileSize))

		ref := Ref{Type: SecretTypeFile, Path: path}
		require.NoError(t, ref.Resolve())
		require.Len(t, ref.Read(), int(DefaultMaxFileSize))
	})

	t.Run("one byte over the default limit is rejected", func(t *testing.T) {
		path := writeTestFile(t, "token.txt", atLimit+"a")

		_, err := decodeFileSecret(path, "")
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorIs(t, err, ErrFileTooLarge)
		require.ErrorContains(t, err, path)

		ref := Ref{Type: SecretTypeFile, Path: path}
		refErr := ref.Resolve()
		require.ErrorIs(t, refErr, ErrUnmarshallFile)
		require.ErrorIs(t, refErr, ErrFileTooLarge)
		require.False(t, ref.IsResolved())
		require.EqualError(t, refErr, err.Error(), "Ref and Secret must fail the same way")
	})

	t.Run("the limit applies before a key is extracted", func(t *testing.T) {
		path := writeTestFile(t, "secrets.ini", "MY_KEY=value\nOTHER="+atLimit+"\n")

		_, err := decodeFileSecret(path, "MY_KEY")
		require.ErrorIs(t, err, ErrFileTooLarge)
	})
}

func TestRefResolveMaxFileSize(t *testing.T) {
	path := writeTestFile(t, "token.txt", "12345678")
	ref := Ref{Type: SecretTypeFile, Path: path}

	t.Run("content at the limit is read", func(t *testing.T) {
		require.NoError(t, ref.Resolve(MaxFileSize(8)))
		require.Equal(t, "12345678", ref.Read())
	})

	t.Run("one byte over the limit is rejected", func(t *testing.T) {
		err := ref.Resolve(MaxFileSize(7))
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorIs(t, err, ErrFileTooLarge)
		require.ErrorContains(t, err, "longer than 7 bytes")
		require.Equal(t, "12345678", ref.Read(), "a failed Resolve must keep the previous value")
	})

	t.Run("a larger limit than the default", func(t *testing.T) {
		large := writeTestFile(t, "large.txt", strings.Repeat("a", int(DefaultMaxFileSize)+1))
		largeRef := Ref{Type: SecretTypeFile, Path: large}

		require.ErrorIs(t, largeRef.Resolve(), ErrFileTooLarge)
		require.NoError(t, largeRef.Resolve(MaxFileSize(2*DefaultMaxFileSize)))
		require.Len(t, largeRef.Read(), int(DefaultMaxFileSize)+1)
	})

	t.Run("the largest limit", func(t *testing.T) {
		require.NoError(t, ref.Resolve(MaxFileSize(math.MaxInt64)))
		require.Equal(t, "12345678", ref.Read())
	})

	t.Run("zero or less keeps the default", func(t *testing.T) {
		for _, limit := range []int64{0, -1} {
			require.NoError(t, ref.Resolve(MaxFileSize(limit)))
			require.Equal(t, "12345678", ref.Read())
		}
	})

	t.Run("the limit applies before the trailing newline is removed", func(t *testing.T) {
		withNewline := Ref{Type: SecretTypeFile, Path: writeTestFile(t, "token.txt", "1234\n")}

		require.ErrorIs(t, withNewline.Resolve(MaxFileSize(4), TrimNewline()), ErrFileTooLarge)
		require.NoError(t, withNewline.Resolve(MaxFileSize(5), TrimNewline()))
		require.Equal(t, "1234", withNewline.Read())
	})

	t.Run("no effect on env and plain", func(t *testing.T) {
		t.Setenv("MY_TOKEN", "a-long-env-value")

		env := decodeRef(t, `{"type":"env","key":"MY_TOKEN"}`)
		require.NoError(t, env.Resolve(MaxFileSize(1)))
		require.Equal(t, "a-long-env-value", env.Read())

		plain := decodeRef(t, `"a-long-plain-value"`)
		require.NoError(t, plain.Resolve(MaxFileSize(1)))
		require.Equal(t, "a-long-plain-value", plain.Read())
	})
}

func TestFileMustBeRegular(t *testing.T) {
	t.Run("directory", func(t *testing.T) {
		path := t.TempDir()

		_, err := decodeFileSecret(path, "")
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorIs(t, err, ErrNotRegularFile)
		require.ErrorContains(t, err, path)

		ref := Ref{Type: SecretTypeFile, Path: path}
		refErr := ref.Resolve()
		require.ErrorIs(t, refErr, ErrUnmarshallFile)
		require.ErrorIs(t, refErr, ErrNotRegularFile)
		require.EqualError(t, refErr, err.Error(), "Ref and Secret must fail the same way")
	})

	t.Run("symbolic link to a regular file is followed", func(t *testing.T) {
		target := writeTestFile(t, "target.txt", "linked-value")
		link := filepath.Join(t.TempDir(), "link.txt")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symbolic links cannot be created here: %v", err)
		}

		secret, err := decodeFileSecret(link, "")
		require.NoError(t, err)
		require.Equal(t, "linked-value", secret.Read())

		ref := Ref{Type: SecretTypeFile, Path: link}
		require.NoError(t, ref.Resolve())
		require.Equal(t, "linked-value", ref.Read())
	})

	t.Run("symbolic link to a directory", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(t.TempDir(), link); err != nil {
			t.Skipf("symbolic links cannot be created here: %v", err)
		}

		ref := Ref{Type: SecretTypeFile, Path: link}
		require.ErrorIs(t, ref.Resolve(), ErrNotRegularFile)
	})

	t.Run("dangling symbolic link", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "link.txt")
		if err := os.Symlink(filepath.Join(t.TempDir(), "missing.txt"), link); err != nil {
			t.Skipf("symbolic links cannot be created here: %v", err)
		}

		ref := Ref{Type: SecretTypeFile, Path: link}
		err := ref.Resolve()
		require.ErrorIs(t, err, ErrUnmarshallFile)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

// The value of an INI key is the text written after the delimiter, without the surrounding white
// space: nothing in it is a comment, a quote to remove, a continuation or a variable to expand.
func TestINIValuesAreReadAsWritten(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		expected string
	}{
		{name: "comment characters", content: "MY_KEY=ab#cd;ef\n", expected: "ab#cd;ef"},
		{name: "comment characters after a space", content: "MY_KEY=ab #cd ;ef\n", expected: "ab #cd ;ef"},
		{name: "double quotes", content: "MY_KEY=\"quoted\"\n", expected: `"quoted"`},
		{name: "single quotes", content: "MY_KEY='quoted'\n", expected: "'quoted'"},
		{name: "reference to another key", content: "other=expanded\nMY_KEY=a%(other)sb\n", expected: "a%(other)sb"},
		{name: "reference to itself", content: "MY_KEY=a%(MY_KEY)sb\n", expected: "a%(MY_KEY)sb"},
		{name: "trailing backslash", content: "MY_KEY=abc\\\nother=next\n", expected: `abc\`},
		{name: "surrounding white space", content: "MY_KEY =  value  \n", expected: "value"},
		{
			name:     "whole-line comments are ignored",
			content:  "# MY_KEY=commented\n; MY_KEY=commented-too\nMY_KEY=value\n# trailing comment\n",
			expected: "value",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := writeTestFile(t, "secrets.ini", test.content)

			secret, err := decodeFileSecret(path, "MY_KEY")
			require.NoError(t, err)
			require.Equal(t, test.expected, secret.Read())

			ref := Ref{Type: SecretTypeFile, Path: path, Key: "MY_KEY"}
			require.NoError(t, ref.Resolve())
			require.Equal(t, test.expected, ref.Read())
		})
	}

	t.Run("the line after a trailing backslash is its own key", func(t *testing.T) {
		path := writeTestFile(t, "secrets.ini", "MY_KEY=abc\\\nother=next\n")

		secret, err := decodeFileSecret(path, "other")
		require.NoError(t, err)
		require.Equal(t, "next", secret.Read())
	})
}
