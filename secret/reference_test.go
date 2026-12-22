// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// referencer is what Ref and Secret have in common: the methods that return their reference.
type referencer interface {
	Type() SecretType
	Key() string
	Path() string
	Encoding() *Encoding
}

// requireSameReference checks that actual has the reference of expected. A Ref or a Secret that is
// not zero cannot be compared as a whole: it holds functions.
func requireSameReference(t *testing.T, expected, actual referencer) {
	t.Helper()

	require.Equal(t, expected.Type(), actual.Type())
	require.Equal(t, expected.Key(), actual.Key())
	require.Equal(t, expected.Path(), actual.Path())
	require.Equal(t, expected.Encoding(), actual.Encoding())
}

// newTestRef builds a Ref with any reference, such as an unknown type that neither decoding nor
// the constructors produce.
func newTestRef(ref reference) Ref {
	return Ref{reference: referenceOf(ref)}
}

// newTestSecret builds a Secret with any reference and value, without reading anything.
func newTestSecret(ref reference, value func() string) Secret {
	return Secret{reference: referenceOf(ref), value: value}
}

// encodeBase64 returns value encoded as EncodingBase64 expects.
func encodeBase64(value string) string {
	return base64.StdEncoding.EncodeToString([]byte(value))
}

func TestNewRefMatchesDecodedRef(t *testing.T) {
	tests := []struct {
		name  string
		built Ref
		input string
	}{
		{name: "env", built: NewEnvRef("MY_TOKEN"), input: `{"type":"env","key":"MY_TOKEN"}`},
		{
			name:  "env with encoding",
			built: NewEnvRef("MY_TOKEN", WithEncoding(EncodingBase64)),
			input: `{"type":"env","key":"MY_TOKEN","encoding":"base64"}`,
		},
		{
			name:  "env ignores the key option",
			built: NewEnvRef("MY_TOKEN", WithKey("my_key")),
			input: `{"type":"env","key":"MY_TOKEN"}`,
		},
		{
			name:  "file",
			built: NewFileRef("/run/secrets/example-token"),
			input: `{"type":"file","path":"/run/secrets/example-token"}`,
		},
		{
			name:  "file with key and encoding",
			built: NewFileRef("/run/secrets/example.json", WithKey("a.b"), WithEncoding(EncodingBase64)),
			input: `{"type":"file","path":"/run/secrets/example.json","key":"a.b","encoding":"base64"}`,
		},
		{
			name:  "nil options are skipped",
			built: NewFileRef("/run/secrets/example-token", nil, WithKey("a"), nil),
			input: `{"type":"file","path":"/run/secrets/example-token","key":"a"}`,
		},
		{
			name:  "last option wins",
			built: NewFileRef("/run/secrets/example-token", WithKey("a"), WithKey("b")),
			input: `{"type":"file","path":"/run/secrets/example-token","key":"b"}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decoded := decodeRef(t, test.input)
			requireSameReference(t, decoded, test.built)

			require.False(t, test.built.IsZero())
			require.False(t, test.built.IsLiteral())
			require.False(t, test.built.IsResolved())
			require.Empty(t, test.built.Read())

			builtJSON, err := json.Marshal(test.built)
			require.NoError(t, err)
			decodedJSON, err := json.Marshal(decoded)
			require.NoError(t, err)
			require.JSONEq(t, string(decodedJSON), string(builtJSON))
		})
	}
}

func TestNewRefResolves(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value")
	path := writeTestFile(t, "secrets.json", `{"token":"`+encodeBase64("file-value")+`"}`)

	env := NewEnvRef("MY_TOKEN")
	require.NoError(t, env.Resolve())
	require.True(t, env.IsResolved())
	require.Equal(t, "env-value", env.Read())

	file := NewFileRef(path, WithKey("token"), WithEncoding(EncodingBase64))
	require.NoError(t, file.Resolve())
	require.True(t, file.IsResolved())
	require.Equal(t, "file-value", file.Read())
}

// The arguments of the constructors are not checked: Resolve reports them, with the errors of a
// decoded Ref that cannot be read.
func TestNewRefInvalidArgumentsFailOnResolve(t *testing.T) {
	t.Setenv("MY_TOKEN", "env-value")

	tests := []struct {
		name     string
		ref      Ref
		expected []error
	}{
		{name: "empty env key", ref: NewEnvRef(""), expected: []error{ErrUnmarshallEnv, ErrInvalidEnv}},
		{
			name:     "unsupported env encoding",
			ref:      NewEnvRef("MY_TOKEN", WithEncoding("rot13")),
			expected: []error{ErrUnmarshallEnv, ErrUnsupportedEncoding},
		},
		{name: "empty file path", ref: NewFileRef(""), expected: []error{ErrUnmarshallFile}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.ref.Resolve()
			for _, expected := range test.expected {
				require.ErrorIs(t, err, expected)
			}
			require.False(t, test.ref.IsResolved())
		})
	}
}

func TestReferenceAccessors(t *testing.T) {
	t.Setenv("MY_TOKEN", encodeBase64("env-value"))
	path := writeTestFile(t, "secrets.ini", "MY_KEY=file-value\n")
	base64Enc := EncodingBase64

	tests := []struct {
		name       string
		input      string
		secretType SecretType
		key        string
		path       string
		encoding   *Encoding
	}{
		{name: "plain", input: `"plain-value"`, secretType: SecretTypePlain},
		{
			name:       "env",
			input:      `{"type":"env","key":"MY_TOKEN","encoding":"base64"}`,
			secretType: SecretTypeEnv,
			key:        "MY_TOKEN",
			encoding:   &base64Enc,
		},
		{
			name:       "file",
			input:      `{"type":"file","path":"` + path + `","key":"MY_KEY"}`,
			secretType: SecretTypeFile,
			key:        "MY_KEY",
			path:       path,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var secret Secret
			require.NoError(t, json.Unmarshal([]byte(test.input), &secret))

			for _, value := range []referencer{decodeRef(t, test.input), secret} {
				require.Equal(t, test.secretType, value.Type())
				require.Equal(t, test.key, value.Key())
				require.Equal(t, test.path, value.Path())
				require.Equal(t, test.encoding, value.Encoding())
			}
		})
	}

	t.Run("zero", func(t *testing.T) {
		for _, value := range []referencer{Ref{}, Secret{}} {
			require.Empty(t, value.Type())
			require.Empty(t, value.Key())
			require.Empty(t, value.Path())
			require.Nil(t, value.Encoding())
		}
	})
}

func TestEncodingReturnsACopy(t *testing.T) {
	t.Setenv("MY_TOKEN", encodeBase64("env-value"))

	var secret Secret
	require.NoError(t, json.Unmarshal([]byte(`{"type":"env","key":"MY_TOKEN","encoding":"base64"}`), &secret))

	values := []referencer{
		NewEnvRef("MY_TOKEN", WithEncoding(EncodingBase64)),
		decodeRef(t, `{"type":"env","key":"MY_TOKEN","encoding":"base64"}`),
		secret,
	}
	for _, value := range values {
		first := value.Encoding()
		require.NotNil(t, first)
		*first = "rot13"

		second := value.Encoding()
		require.Equal(t, EncodingBase64, *second, "changing the returned encoding must not change the reference")
		require.NotSame(t, first, second)
	}

	t.Run("the reference still resolves", func(t *testing.T) {
		ref := NewEnvRef("MY_TOKEN", WithEncoding(EncodingBase64))
		*ref.Encoding() = "rot13"
		require.NoError(t, ref.Resolve())
		require.Equal(t, "env-value", ref.Read())

		var secret Secret
		require.NoError(t, json.Unmarshal([]byte(`{"type":"env","key":"MY_TOKEN","encoding":"base64"}`), &secret))
		*secret.Encoding() = "rot13"
		data, err := json.Marshal(&secret)
		require.NoError(t, err)
		require.JSONEq(t, `{"type":"env","key":"MY_TOKEN","encoding":"base64"}`, string(data))
	})
}

// Every field of Ref and Secret must be a function: reflection, which printers and diff tools use
// when they do not call the methods of a value, cannot see the variables a closure captures, so a
// field of any other kind would expose the reference or the value.
func TestOnlyFunctionFields(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[Ref](), reflect.TypeFor[Secret]()} {
		fields := reflect.VisibleFields(typ)
		require.NotEmpty(t, fields, typ.String())
		for _, field := range fields {
			require.Equal(t, reflect.Func, field.Type.Kind(), typ.String()+"."+field.Name)
			require.False(t, field.IsExported(), typ.String()+"."+field.Name)
		}
	}
}
