// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var printVerbs = []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"}

const (
	plainValue  = "plain-literal-value"
	envVariable = "MY_REDACTION_TOKEN"
	envValue    = "env-literal-value"
	fileKey     = "my_file_key"
	fileValue   = "file-literal-value"
)

// redactionFixture holds resolved secrets of every kind, and every string that printing must hide.
type redactionFixture struct {
	plainSecret, envSecret, fileSecret Secret
	plainRef, envRef, fileRef          Ref
	values                             []string
	references                         []string
}

func newRedactionFixture(t *testing.T) redactionFixture {
	t.Helper()

	t.Setenv(envVariable, envValue)
	path := writeTestFile(t, "redaction.json", `{"`+fileKey+`":"`+fileValue+`"}`)

	plainJSON := `"` + plainValue + `"`
	envJSON := `{"type":"env","key":"` + envVariable + `"}`
	fileJSON := `{"type":"file","path":"` + path + `","key":"` + fileKey + `"}`

	var fixture redactionFixture
	require.NoError(t, json.Unmarshal([]byte(plainJSON), &fixture.plainSecret))
	require.NoError(t, json.Unmarshal([]byte(envJSON), &fixture.envSecret))
	require.NoError(t, json.Unmarshal([]byte(fileJSON), &fixture.fileSecret))

	fixture.plainRef = decodeRef(t, plainJSON)
	fixture.envRef = decodeRef(t, envJSON)
	fixture.fileRef = decodeRef(t, fileJSON)
	require.NoError(t, fixture.envRef.Resolve())
	require.NoError(t, fixture.fileRef.Resolve())

	fixture.values = []string{plainValue, envValue, fileValue}
	fixture.references = []string{envVariable, path, filepath.Base(path), fileKey}

	require.Equal(t, plainValue, fixture.plainSecret.Read())
	require.Equal(t, envValue, fixture.envSecret.Read())
	require.Equal(t, fileValue, fixture.fileSecret.Read())
	require.Equal(t, plainValue, fixture.plainRef.Read())
	require.Equal(t, envValue, fixture.envRef.Read())
	require.Equal(t, fileValue, fixture.fileRef.Read())
	return fixture
}

// withHex returns texts followed by their hexadecimal encodings, in lower and upper case, which is
// how the %x and %X verbs print a string.
func withHex(texts []string) []string {
	all := append([]string{}, texts...)
	for _, text := range texts {
		encoded := hex.EncodeToString([]byte(text))
		all = append(all, encoded, strings.ToUpper(encoded))
	}
	return all
}

func TestRedactionPrintsOnlyRedacted(t *testing.T) {
	fixture := newRedactionFixture(t)

	tests := []struct {
		name  string
		value any
	}{
		{name: "plain secret", value: fixture.plainSecret},
		{name: "env secret", value: fixture.envSecret},
		{name: "file secret", value: fixture.fileSecret},
		{name: "zero secret", value: Secret{}},
		{name: "plain secret pointer", value: &fixture.plainSecret},
		{name: "env secret pointer", value: &fixture.envSecret},
		{name: "file secret pointer", value: &fixture.fileSecret},
		{name: "plain ref", value: fixture.plainRef},
		{name: "env ref", value: fixture.envRef},
		{name: "file ref", value: fixture.fileRef},
		{name: "zero ref", value: Ref{}},
		{name: "plain ref pointer", value: &fixture.plainRef},
		{name: "env ref pointer", value: &fixture.envRef},
		{name: "file ref pointer", value: &fixture.fileRef},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, verb := range printVerbs {
				expected := redacted
				if verb == "%q" {
					expected = `"` + redacted + `"`
				}
				require.Equal(t, expected, fmt.Sprintf(verb, test.value), verb)
			}
			require.Equal(t, redacted, fmt.Sprint(test.value))
			require.Equal(t, redacted+"\n", fmt.Sprintln(test.value))
		})
	}

	for _, secret := range []Secret{fixture.plainSecret, fixture.envSecret, fixture.fileSecret, {}} {
		require.Equal(t, redacted, secret.String())
		require.Equal(t, redacted, secret.GoString())
	}
	for _, ref := range []Ref{fixture.plainRef, fixture.envRef, fixture.fileRef, {}} {
		require.Equal(t, redacted, ref.String())
		require.Equal(t, redacted, ref.GoString())
	}
}

func TestRedactionInContainers(t *testing.T) {
	fixture := newRedactionFixture(t)

	type exportedSecrets struct {
		Plain, Env, File, Zero Secret
	}
	type exportedRefs struct {
		Plain, Env, File, Zero Ref
	}
	type pointerFields struct {
		Plain, Env, File          *Secret
		PlainRef, EnvRef, FileRef *Ref
	}

	secrets := exportedSecrets{Plain: fixture.plainSecret, Env: fixture.envSecret, File: fixture.fileSecret}
	refs := exportedRefs{Plain: fixture.plainRef, Env: fixture.envRef, File: fixture.fileRef}
	pointers := pointerFields{
		Plain: &fixture.plainSecret, Env: &fixture.envSecret, File: &fixture.fileSecret,
		PlainRef: &fixture.plainRef, EnvRef: &fixture.envRef, FileRef: &fixture.fileRef,
	}
	secretMap := map[string]Secret{"plain": fixture.plainSecret, "env": fixture.envSecret, "file": fixture.fileSecret}
	refMap := map[string]Ref{"plain": fixture.plainRef, "env": fixture.envRef, "file": fixture.fileRef}

	tests := []struct {
		name  string
		value any
	}{
		{name: "secrets in exported fields", value: secrets},
		{name: "pointer to secrets in exported fields", value: &secrets},
		{name: "refs in exported fields", value: refs},
		{name: "pointer to refs in exported fields", value: &refs},
		{name: "exported pointer fields", value: pointers},
		{name: "secret map", value: secretMap},
		{name: "ref map", value: refMap},
		{name: "slice", value: []any{fixture.plainSecret, fixture.envSecret, fixture.plainRef, &fixture.fileRef}},
	}

	hidden := withHex(append(append([]string{}, fixture.values...), fixture.references...))
	for _, test := range tests {
		for _, verb := range printVerbs {
			t.Run(test.name+" "+verb, func(t *testing.T) {
				printed := fmt.Sprintf(verb, test.value)
				require.Contains(t, printed, redacted)
				for _, text := range hidden {
					require.NotContains(t, printed, text)
				}
			})
		}
	}
}

// fmt prints unexported struct fields by reflection, without calling their methods: the exported
// fields of a Ref, its reference, are printed there, but its value is not.
func TestRefInUnexportedFieldPrintsNoValue(t *testing.T) {
	fixture := newRedactionFixture(t)

	type holder struct {
		plain, env, file Ref
		pointer          *Ref
	}
	refs := holder{plain: fixture.plainRef, env: fixture.envRef, file: fixture.fileRef, pointer: &fixture.envRef}

	for _, value := range []any{refs, &refs, map[string]holder{"refs": refs}} {
		for _, verb := range printVerbs {
			printed := fmt.Sprintf(verb, value)
			for _, text := range withHex(fixture.values) {
				require.NotContains(t, printed, text, verb)
			}
		}
	}

	printed := fmt.Sprintf("%+v", refs)
	require.Contains(t, printed, envVariable, "the reference of an unexported Ref is printed")
}

// fmt does not call Format in these cases, which are the documented limits of the redaction.
func TestRedactionVerbExceptions(t *testing.T) {
	fixture := newRedactionFixture(t)

	t.Run("type", func(t *testing.T) {
		require.Equal(t, "secret.Secret", fmt.Sprintf("%T", fixture.plainSecret))
		require.Equal(t, "secret.Ref", fmt.Sprintf("%T", fixture.plainRef))
	})

	t.Run("nil pointer", func(t *testing.T) {
		var (
			secret *Secret
			ref    *Ref
		)
		require.Equal(t, "<nil>", fmt.Sprint(secret))
		require.Equal(t, "<nil>", fmt.Sprint(ref))
	})

	t.Run("width and flags are ignored", func(t *testing.T) {
		for _, format := range []string{"%20v", "%-20s", "%+v", "%020d", "% x"} {
			require.Equal(t, redacted, fmt.Sprintf(format, fixture.plainSecret), format)
			require.Equal(t, redacted, fmt.Sprintf(format, fixture.envRef), format)
		}
	})

	t.Run("pointer verb on a pointer prints an address", func(t *testing.T) {
		for _, value := range []any{&fixture.plainSecret, &fixture.envSecret, &fixture.plainRef, &fixture.fileRef} {
			printed := fmt.Sprintf("%p", value)
			require.True(t, strings.HasPrefix(printed, "0x"), printed)
		}
	})

	t.Run("pointer verb on a value prints its fields by reflection, without the value", func(t *testing.T) {
		values := []any{
			fixture.plainSecret, fixture.envSecret, fixture.fileSecret,
			fixture.plainRef, fixture.envRef, fixture.fileRef,
		}
		for _, value := range values {
			printed := fmt.Sprintf("%p", value)
			require.True(t, strings.HasPrefix(printed, "%!p("), printed)
			for _, text := range withHex(fixture.values) {
				require.NotContains(t, printed, text)
			}
		}

		require.Contains(t, fmt.Sprintf("%p", fixture.envSecret), envVariable, "the reference of a Secret is printed")
		require.Contains(t, fmt.Sprintf("%p", fixture.envRef), envVariable, "the reference of a Ref is printed")
	})
}

// fmt prints unexported struct fields by reflection, without calling their methods: the exported
// fields of a Secret, its reference, are printed there, but its value is not.
func TestSecretInUnexportedFieldPrintsNoValue(t *testing.T) {
	fixture := newRedactionFixture(t)

	type holder struct {
		plain, env, file Secret
		pointer          *Secret
	}
	secrets := holder{
		plain: fixture.plainSecret, env: fixture.envSecret, file: fixture.fileSecret, pointer: &fixture.envSecret,
	}

	for _, value := range []any{secrets, &secrets, map[string]holder{"secrets": secrets}} {
		for _, verb := range printVerbs {
			printed := fmt.Sprintf(verb, value)
			for _, text := range withHex(fixture.values) {
				require.NotContains(t, printed, text, verb)
			}
		}
	}

	printed := fmt.Sprintf("%+v", secrets)
	require.Contains(t, printed, envVariable, "the reference of an unexported Secret is printed")
	require.Contains(t, printed, fileKey, "the reference of an unexported Secret is printed")
}

// When fmt reaches a secret through a pointer nested in the value being printed, and the verb is
// one a pointer does not support, fmt reports a bad verb and prints the pointed-to value by
// reflection without calling any method: the reference is shown, the value is not. %v and %+v print
// only the address of the nested pointer. If this test fails because fmt changed, the sentence that
// documents this case in docs/documentation.md and README.md can be removed.
func TestRedactionNestedPointerBadVerb(t *testing.T) {
	fixture := newRedactionFixture(t)

	type secretConnection struct {
		Token Secret
	}
	type refConnection struct {
		Token Ref
	}
	type secretSettings struct {
		Name string
		Conn *secretConnection
	}
	type refSettings struct {
		Name string
		Conn *refConnection
	}

	const orgName = "my-org"
	path := fixture.fileSecret.Path
	tests := []struct {
		name       string
		value      any
		references []string
	}{
		{
			name:       "env secret",
			value:      secretSettings{Name: orgName, Conn: &secretConnection{Token: fixture.envSecret}},
			references: []string{envVariable},
		},
		{
			name:       "file secret",
			value:      secretSettings{Name: orgName, Conn: &secretConnection{Token: fixture.fileSecret}},
			references: []string{path, fileKey},
		},
		{
			name:       "env ref",
			value:      refSettings{Name: orgName, Conn: &refConnection{Token: fixture.envRef}},
			references: []string{envVariable},
		},
		{
			name:       "file ref",
			value:      refSettings{Name: orgName, Conn: &refConnection{Token: fixture.fileRef}},
			references: []string{path, fileKey},
		},
	}

	// The verbs come from slices, so that go vet does not report the calls as having arguments of
	// the wrong type, which it does for a constant format string.
	badVerbs := []string{"%s", "%q"}
	addressVerbs := []string{"%v", "%+v"}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, verb := range badVerbs {
				printed := fmt.Sprintf(verb, test.value)
				require.Contains(t, printed, "%!"+verb[1:]+"(", verb)
				for _, text := range test.references {
					require.Contains(t, printed, text, verb)
				}
				for _, text := range withHex(fixture.values) {
					require.NotContains(t, printed, text, verb)
				}
			}

			for _, verb := range addressVerbs {
				printed := fmt.Sprintf(verb, test.value)
				require.Contains(t, printed, "0x", verb)
				for _, text := range withHex(append(append([]string{}, fixture.values...), test.references...)) {
					require.NotContains(t, printed, text, verb)
				}
			}
		})
	}
}
