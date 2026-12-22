// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reachableStrings returns every string reachable from value by reflection, as a printer or a
// diff tool that walks unexported fields and follows pointers would find them. Functions are
// skipped: reflection cannot see the variables a closure captures.
func reachableStrings(value any) []string {
	var (
		found []string
		seen  = map[uintptr]bool{}
		walk  func(reflect.Value)
	)

	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			found = append(found, v.String())
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			walk(v.Elem())
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for i := range v.NumField() {
				walk(v.Field(i))
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				walk(v.Index(i))
			}
		case reflect.Map:
			iter := v.MapRange()
			for iter.Next() {
				walk(iter.Key())
				walk(iter.Value())
			}
		default:
		}
	}

	walk(reflect.ValueOf(value))
	return found
}

func containsAny(texts []string, value string) bool {
	return strings.Contains(strings.Join(texts, "\x00"), value)
}

func TestReachableStrings(t *testing.T) {
	type inner struct{ hidden string }
	text := "pointed"
	value := struct {
		exported string
		pointer  *string
		any      any
		list     []inner
		array    [1]string
		table    map[string]inner
	}{
		exported: "field",
		pointer:  &text,
		any:      inner{hidden: "in-interface"},
		list:     []inner{{hidden: "in-slice"}},
		array:    [1]string{"in-array"},
		table:    map[string]inner{"map-key": {hidden: "in-map"}},
	}

	require.ElementsMatch(t,
		[]string{"field", "pointed", "in-interface", "in-slice", "in-array", "map-key", "in-map"},
		reachableStrings(value),
	)
}

// TestRefValueNotReachableByReflection guards against keeping the reference or the value of a Ref
// in a field that is not a function, such as a string, a byte slice or a pointer to one. The
// walker skips functions by construction, so this test cannot tell what a real tool does with the
// closure: TestRefInUnexportedFieldPrintsNoValueOrReference checks that with the fmt package, and
// TestFailureDiffShowsNoValueOrReference with the diff of an assertion library.
func TestRefValueNotReachableByReflection(t *testing.T) {
	fixture := newRedactionFixture(t)

	type holder struct {
		plain, env, file Ref
		pointer          *Ref
		list             []Ref
		table            map[string]Ref
	}

	tests := []struct {
		name   string
		ref    Ref
		hidden []string
	}{
		{name: "plain", ref: fixture.plainRef, hidden: []string{plainValue, string(SecretTypePlain)}},
		{name: "env", ref: fixture.envRef, hidden: []string{envValue, string(SecretTypeEnv), envVariable}},
		{name: "file", ref: fixture.fileRef, hidden: []string{fileValue, string(SecretTypeFile), fileKey}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.hidden[0], test.ref.Read())

			ref := test.ref
			unexported := holder{
				plain: ref, env: ref, file: ref, pointer: &ref,
				list: []Ref{ref}, table: map[string]Ref{"token": ref},
			}
			for _, value := range []any{ref, &ref, unexported, &unexported} {
				reachable := reachableStrings(value)
				for _, text := range test.hidden {
					require.False(t, containsAny(reachable, text), text)
				}
			}
		})
	}
}

// TestSecretValueNotReachableByReflection guards against keeping the reference or the value of a
// Secret in a field that is not a function, as TestRefValueNotReachableByReflection does for a
// Ref, with the same limit: the checks with real tools are
// TestSecretInUnexportedFieldPrintsNoValueOrReference and TestFailureDiffShowsNoValueOrReference.
func TestSecretValueNotReachableByReflection(t *testing.T) {
	fixture := newRedactionFixture(t)

	type holder struct {
		plain, env, file Secret
		pointer          *Secret
		list             []Secret
		table            map[string]Secret
	}

	tests := []struct {
		name   string
		secret Secret
		hidden []string
	}{
		{name: "plain", secret: fixture.plainSecret, hidden: []string{plainValue, string(SecretTypePlain)}},
		{name: "env", secret: fixture.envSecret, hidden: []string{envValue, string(SecretTypeEnv), envVariable}},
		{name: "file", secret: fixture.fileSecret, hidden: []string{fileValue, string(SecretTypeFile), fileKey}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			secret := test.secret
			require.Equal(t, test.hidden[0], secret.Read())

			unexported := holder{
				plain: secret, env: secret, file: secret, pointer: &secret,
				list: []Secret{secret}, table: map[string]Secret{"token": secret},
			}
			for _, value := range []any{secret, &secret, unexported, &unexported} {
				reachable := reachableStrings(value)
				for _, text := range test.hidden {
					require.False(t, containsAny(reachable, text), text)
				}
			}
		})
	}
}

// failureRecorder is the test double that receives the failure messages of the assert package.
type failureRecorder struct {
	messages []string
}

func (r *failureRecorder) Errorf(format string, args ...any) {
	r.messages = append(r.messages, fmt.Sprintf(format, args...))
}

// The diff that the assert package prints for two values that differ dumps every field by
// reflection, without calling any method. It finds only functions in a Secret or a Ref, so it shows
// neither references nor values.
func TestFailureDiffShowsNoValueOrReference(t *testing.T) {
	fixture := newRedactionFixture(t)

	type config struct {
		Plain, Env, File          Secret
		PlainRef, EnvRef, FileRef Ref
		hidden                    Secret
		pointer                   *Ref
	}
	actual := config{
		Plain: fixture.plainSecret, Env: fixture.envSecret, File: fixture.fileSecret,
		PlainRef: fixture.plainRef, EnvRef: fixture.envRef, FileRef: fixture.fileRef,
		hidden: fixture.plainSecret, pointer: &fixture.fileRef,
	}

	var recorder failureRecorder
	require.False(t, assert.Equal(&recorder, config{}, actual))
	require.False(t, assert.Equal(&recorder, &config{}, &actual))
	require.False(t, assert.Equal(&recorder, []Secret{}, []Secret{fixture.plainSecret, fixture.envSecret}))
	require.Len(t, recorder.messages, 3)

	output := strings.Join(recorder.messages, "\n")
	require.Contains(t, output, "PlainRef", "the diff is expected to dump the fields")
	for _, text := range withHex(append(append([]string{}, fixture.values...), fixture.references...)) {
		require.NotContains(t, output, text)
	}
}

func TestSecretCopyKeepsValueWhenOriginalIsDecodedAgain(t *testing.T) {
	var secret Secret
	require.NoError(t, json.Unmarshal([]byte(`"first"`), &secret))

	copied := secret
	require.NoError(t, json.Unmarshal([]byte(`"second"`), &secret))
	require.Equal(t, "second", secret.Read())
	require.Equal(t, "first", copied.Read(), "decoding replaces the value of its Secret only")
}

func TestRefCopyKeepsValueWhenOriginalIsResolvedAgain(t *testing.T) {
	path := writeTestFile(t, "token.txt", "first")
	ref := decodeRef(t, `{"type":"file","path":"`+path+`"}`)
	require.NoError(t, ref.Resolve())

	copied := ref
	require.Equal(t, "first", copied.Read())

	require.NoError(t, os.WriteFile(path, []byte("second"), 0o600))
	require.NoError(t, ref.Resolve())
	require.Equal(t, "second", ref.Read())
	require.Equal(t, "first", copied.Read(), "Resolve replaces the value of its Ref only")
}
