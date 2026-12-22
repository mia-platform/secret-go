// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

var nullJSON = []byte("null")

// Ref is a secret whose value is read on demand, instead of while it is decoded.
//
// It accepts the same JSON shapes as Secret: a plain string, which is the value itself, or an env
// or file reference object. Decoding a Ref only checks the shape: it never reads an environment
// variable or a file, so a configuration can be decoded and validated before the referenced
// values exist. Resolve reads the value of an env or file Ref, with the same rules as Secret.
//
// Unlike Secret, a Ref rejects unknown keys in a reference object, so a misspelled key such as
// "pth" is an error instead of being ignored.
//
// NewEnvRef and NewFileRef build an env or file Ref in code, unresolved like a decoded one. Type,
// Key, Path and Encoding return its reference.
//
// The zero Ref has no type: it is what an optional field that is omitted, or set to null, decodes
// to. IsZero reports it, so that a caller can skip an optional secret instead of resolving it.
//
// IsResolved reports whether the value is available. Resolve has a pointer receiver and changes
// the Ref it is called on, so resolving a copy leaves the original unresolved. In particular
//
//	for _, ref := range refs {
//		ref.Resolve() // resolves the loop variable, a copy
//	}
//
// resolves nothing in refs: resolve through the index (refs[i].Resolve()) or through pointers.
//
// Printing a Ref with the fmt package gives "[REDACTED]". Neither its reference nor its value is
// reachable by reflection-based printers and diff tools; both are still in the memory of the
// process, so this does not protect them from the unsafe package, debuggers or memory dumps.
// MarshalJSON writes the reference of an env or file Ref, and fails for a plain Ref rather than
// writing its value.
//
// A Ref is not comparable with ==, and reflect.DeepEqual reports two Refs as different unless both
// are zero: compare the results of Type, Key, Path, Encoding and Read instead. A Ref has no
// synchronisation: Resolve must not be called on a Ref that other goroutines are reading. To pick
// up a changed value in a running program, resolve a new Ref (or a new configuration holding it)
// and publish it with the caller's own synchronisation.
type Ref struct {
	// reference returns where the secret is stored (its type, key, path and encoding), and is nil
	// for a zero Ref. It is a closure for the same reason as value: a reflection-based printer or
	// diff tool that reaches a Ref without calling its methods sees neither the reference nor the
	// value. UnmarshalJSON replaces it instead of changing what it returns.
	reference func() reference

	// value returns the secret value once known, and is nil before. The value is captured by a
	// closure because reflection cannot reach the variables a closure captures: printers and diff
	// tools that walk unexported fields and follow pointers (fmt does so for a Ref in an
	// unexported field, without calling Format) never see it. Copies of a Ref share the closure;
	// Resolve and UnmarshalJSON replace it instead of changing what it returns.
	value func() string
}

// valueOf returns a closure that holds value, out of reach of reflection.
func valueOf(value string) func() string {
	return func() string { return value }
}

// ResolveOption changes how Resolve reads the value of a Ref.
type ResolveOption func(*resolveOptions)

type resolveOptions struct {
	trimNewline bool
	maxFileSize int64
}

// TrimNewline removes exactly one trailing "\n" or "\r\n" from the content of a file Ref read as a
// whole (without a key), before any decoding. Files written by editors and by many tools end with
// a newline that is not part of the secret. It has no effect on env, plain, or file-with-key Refs.
func TrimNewline() ResolveOption {
	return func(o *resolveOptions) {
		o.trimNewline = true
	}
}

// MaxFileSize sets the largest content, in bytes, that Resolve reads from the file of a file Ref,
// in place of DefaultMaxFileSize. A longer file fails with ErrFileTooLarge. The limit applies to
// the content of the file, before a key is extracted from it or it is decoded. A value of zero or
// less is ignored. It has no effect on env and plain Refs.
func MaxFileSize(n int64) ResolveOption {
	return func(o *resolveOptions) {
		if n > 0 {
			o.maxFileSize = n
		}
	}
}

// Read returns the value of the Ref: the plain string, or the value read by the last successful
// Resolve. It returns the empty string for an env or file Ref that has not been resolved.
func (r Ref) Read() string {
	if r.value == nil {
		return ""
	}
	return r.value()
}

// IsLiteral reports whether the Ref was given as a plain string, so its value is in the
// configuration itself rather than in an environment variable or a file.
func (r Ref) IsLiteral() bool {
	return r.Type() == SecretTypePlain
}

// IsZero reports whether the Ref has no type, as a Ref that was never decoded: an optional field
// that is omitted or null. Resolve fails for such a Ref.
func (r Ref) IsZero() bool {
	return r.Type() == ""
}

// IsResolved reports whether Read returns the value of the Ref: always for a plain Ref, and after
// a successful Resolve for an env or file Ref. It is false for a zero Ref.
func (r Ref) IsResolved() bool {
	switch r.Type() {
	case SecretTypePlain:
		return true
	case SecretTypeEnv, SecretTypeFile:
		return r.value != nil
	default:
		return false
	}
}

// Resolve reads the value of an env or file Ref, with the same rules and errors as decoding a
// Secret: a variable that is not set is an error, a key is extracted from JSON or INI files, and
// base64 content is decoded. Each call reads the value again. On error the Ref keeps the value it
// had. Resolve does nothing for a plain Ref, and fails with ErrInvalidSecretType for a zero Ref.
//
// Resolve changes the Ref it is called on: call it on the Ref that is read afterwards, not on a
// copy, and not while other goroutines read that Ref.
func (r *Ref) Resolve(opts ...ResolveOption) error {
	options := resolveOptions{maxFileSize: DefaultMaxFileSize}
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}

	var (
		value string
		err   error
	)

	ref := load(r.reference)
	switch ref.secretType {
	case SecretTypePlain:
		return nil
	case SecretTypeEnv:
		value, err = readEnv(ref.key, ref.encoding)
	case SecretTypeFile:
		value, err = readFile(ref.path, ref.key, ref.encoding, fileOptions{
			trimNewline: options.trimNewline,
			maxSize:     options.maxFileSize,
		})
	case "":
		return fmt.Errorf("%w: the Ref is empty", ErrInvalidSecretType)
	default:
		return fmt.Errorf("%w: %s", ErrInvalidSecretType, ref.secretType)
	}
	if err != nil {
		return err
	}

	r.value = valueOf(value)
	return nil
}

// MarshalJSON implements json.Marshaler. An env or file Ref is written as its reference object,
// and a zero Ref as null. A plain Ref fails with ErrMarshalLiteral: writing its value would leak
// it, and writing a placeholder would give output that decodes to a different secret.
func (r Ref) MarshalJSON() ([]byte, error) {
	ref := load(r.reference)
	switch ref.secretType {
	case "":
		return nullJSON, nil
	case SecretTypePlain:
		return nil, ErrMarshalLiteral
	default:
		return marshalReference(ref)
	}
}

// UnmarshalJSON implements json.Unmarshaler. It checks the shape of the reference and never reads
// an environment variable or a file. A JSON null leaves the Ref unchanged, so an optional field set
// to null stays a zero Ref (a Secret decodes null as an empty plain secret instead). Inside a
// reference object null is not accepted: an optional field, "key" or "encoding", is either a string
// or absent. On error the Ref is left unchanged.
func (r *Ref) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), nullJSON) {
		return nil
	}

	var plain string
	if err := json.Unmarshal(data, &plain); err == nil {
		*r = Ref{reference: referenceOf(reference{secretType: SecretTypePlain}), value: valueOf(plain)}
		return nil
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%w: %w", ErrUnmarshallSecret, err)
	}

	ref, err := parseRefObject(raw)
	if err != nil {
		return err
	}

	*r = Ref{reference: referenceOf(ref)}
	return nil
}

// parseRefObject checks a reference object and returns the reference it describes.
func parseRefObject(raw map[string]json.RawMessage) (reference, error) {
	typeVal, present, err := stringField(raw, fieldType)
	if err != nil {
		return reference{}, fmt.Errorf("%w: %w", ErrInvalidSecretType, err)
	}
	if !present {
		return reference{}, ErrInvalidSecretType
	}

	ref := reference{secretType: SecretType(typeVal)}

	switch ref.secretType {
	case SecretTypeEnv:
		if err := ref.parseEnvObject(raw); err != nil {
			return reference{}, fmt.Errorf("%w: %w", ErrUnmarshallEnv, err)
		}
	case SecretTypeFile:
		if err := ref.parseFileObject(raw); err != nil {
			return reference{}, fmt.Errorf("%w: %w", ErrUnmarshallFile, err)
		}
	default:
		return reference{}, fmt.Errorf("%w: %s", ErrInvalidSecretType, ref.secretType)
	}

	return ref, nil
}

// parseEnvObject reads the fields of an env reference: a required key and an optional encoding.
func (ref *reference) parseEnvObject(raw map[string]json.RawMessage) error {
	if err := checkFields(raw, fieldType, fieldKey, fieldEncoding); err != nil {
		return err
	}

	key, _, err := stringField(raw, fieldKey)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidKeyPath, err)
	}
	if key == "" {
		return fmt.Errorf("%w: missing %q", ErrInvalidKeyPath, fieldKey)
	}
	ref.key = key

	ref.encoding, err = parseEncoding(raw)
	return err
}

// parseFileObject reads the fields of a file reference: a required path, an optional key and an
// optional encoding.
func (ref *reference) parseFileObject(raw map[string]json.RawMessage) error {
	if err := checkFields(raw, fieldType, fieldPath, fieldKey, fieldEncoding); err != nil {
		return err
	}

	path, _, err := stringField(raw, fieldPath)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidKeyPath, err)
	}
	if path == "" {
		return fmt.Errorf("%w: missing %q", ErrInvalidKeyPath, fieldPath)
	}
	ref.path = path

	key, _, err := stringField(raw, fieldKey)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidKeyPath, err)
	}
	ref.key = key

	ref.encoding, err = parseEncoding(raw)
	return err
}

// parseEncoding reads the optional encoding field, which only accepts "base64".
func parseEncoding(raw map[string]json.RawMessage) (*Encoding, error) {
	value, present, err := stringField(raw, fieldEncoding)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedEncoding, err)
	}
	if !present {
		return nil, nil
	}

	encoding := Encoding(value)
	if encoding != EncodingBase64 {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedEncoding, encoding)
	}
	return &encoding, nil
}

// checkFields returns an error naming every key of raw that is not in allowed.
func checkFields(raw map[string]json.RawMessage, allowed ...string) error {
	var unknown []string
	for _, name := range slices.Sorted(maps.Keys(raw)) {
		if !slices.Contains(allowed, name) {
			unknown = append(unknown, strconv.Quote(name))
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("unknown field %s", strings.Join(unknown, ", "))
	}
	return nil
}

// stringField returns the string value of the field name, and whether it is present. A field that
// is present with any other JSON type, null included, is an error.
func stringField(raw map[string]json.RawMessage, name string) (string, bool, error) {
	data, ok := raw[name]
	if !ok {
		return "", false, nil
	}

	var value string
	if bytes.Equal(bytes.TrimSpace(data), nullJSON) || json.Unmarshal(data, &value) != nil {
		return "", true, fmt.Errorf("field %q must be a string", name)
	}
	return value, true, nil
}
