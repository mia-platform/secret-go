// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/ini.v1"
)

// Encoding represents the encoding type for a secret
type Encoding string

var (
	ErrDecodeFailed        = errors.New("failed to decode secret content")
	ErrExtractKeyFailed    = errors.New("failed to extract key from file")
	ErrFileTooLarge        = errors.New("secret file is too large")
	ErrInvalidEnv          = errors.New("invalid environment variable for secret")
	ErrInvalidKeyPath      = errors.New("invalid key path")
	ErrInvalidSecretType   = errors.New("missing or invalid secret type")
	ErrMarshalLiteral      = errors.New("a plain secret value is not written as JSON")
	ErrNotRegularFile      = errors.New("secret file is not a regular file")
	ErrUnmarshallEnv       = errors.New("failed to unmarshal env secret")
	ErrUnmarshallFile      = errors.New("failed to unmarshal file secret")
	ErrUnmarshallSecret    = errors.New("failed to unmarshal secret")
	ErrUnsupportedEncoding = errors.New("unsupported encoding type")
)

const (
	EncodingBase64 Encoding = "base64"
)

// SecretType represents the type of secret
type SecretType string

const (
	SecretTypeEnv   SecretType = "env"
	SecretTypeFile  SecretType = "file"
	SecretTypePlain SecretType = "plain"
)

// Secret represents a secret that can be loaded from various sources. Its value is read while it
// is decoded from JSON.
//
// Printing a Secret with the fmt package gives "[REDACTED]". The value is not reachable by
// reflection-based printers and diff tools; it is still in the memory of the process, so this does
// not protect it from the unsafe package, debuggers or memory dumps. A Secret is not comparable
// with ==, and reflect.DeepEqual reports two Secrets that hold a value as different: compare the
// exported fields and the result of Read instead.
type Secret struct {
	// Type indicates how the secret is stored
	Type SecretType `json:"type,omitempty"`

	// Key is the environment variable name (for Env) or the key within a file (for File)
	Key string `json:"key,omitempty"`

	// Path is the file path (for File type)
	Path string `json:"path,omitempty"`

	// Encoding specifies how the secret is encoded
	Encoding *Encoding `json:"encoding,omitempty"`

	// value returns the secret value, and is nil for an empty one. The value is captured by a
	// closure because reflection cannot reach the variables a closure captures: printers and diff
	// tools that walk unexported fields and follow pointers (fmt does so for a Secret in an
	// unexported field, without calling Format) never see it. Copies of a Secret share the
	// closure; UnmarshalJSON replaces it instead of changing what it returns.
	value func() string
}

// Read returns the secret content
func (s *Secret) Read() string {
	if s.value == nil {
		return ""
	}
	return s.value()
}

// MarshalJSON implements json.Marshaler. A plain secret is written as its value; an env or file
// secret is written as its reference object, without the value.
func (s *Secret) MarshalJSON() ([]byte, error) {
	switch s.Type {
	case SecretTypePlain, "":
		return json.Marshal(s.Read())
	case SecretTypeEnv, SecretTypeFile:
		return marshalReference(s.Type, s.Key, s.Path, s.Encoding)
	default:
		return nil, fmt.Errorf("%w: %s", ErrInvalidSecretType, s.Type)
	}
}

// UnmarshalJSON implements json.Unmarshaler. The Secret is replaced as a whole, so nothing of a
// value decoded into it before is kept; on error it is left unchanged.
func (s *Secret) UnmarshalJSON(data []byte) error {
	decoded, err := decodeSecret(data)
	if err != nil {
		return err
	}

	*s = decoded
	return nil
}

// decodeSecret decodes a plain string or a reference object, and reads the value of a reference.
func decodeSecret(data []byte) (Secret, error) {
	// Try to unmarshal as a plain string first
	var plain string
	if err := json.Unmarshal(data, &plain); err == nil {
		return Secret{Type: SecretTypePlain, value: valueOf(plain)}, nil
	}

	// Otherwise, unmarshal as an object
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return Secret{}, fmt.Errorf("%w: %s", ErrUnmarshallSecret, err.Error())
	}

	// Determine the type
	typeVal, ok := raw[fieldType].(string)
	if !ok {
		return Secret{}, ErrInvalidSecretType
	}

	decoded := Secret{Type: SecretType(typeVal)}

	// Parse encoding if present
	if encodingVal, ok := raw[fieldEncoding].(string); ok {
		enc := Encoding(encodingVal)
		decoded.Encoding = &enc
	}

	var err error
	switch decoded.Type {
	case SecretTypeEnv:
		err = decoded.unmarshalEnv(raw)
	case SecretTypeFile:
		err = decoded.unmarshalFile(raw)
	default:
		err = fmt.Errorf("%w: %s", ErrInvalidSecretType, decoded.Type)
	}
	if err != nil {
		return Secret{}, err
	}

	return decoded, nil
}

// unmarshalEnv loads a secret from the environment based on the provided raw JSON object.
func (s *Secret) unmarshalEnv(raw map[string]any) error {
	key, ok := raw[fieldKey].(string)
	if !ok {
		return fmt.Errorf("%w: %w", ErrUnmarshallEnv, ErrInvalidKeyPath)
	}
	s.Key = key

	content, err := readEnv(key, s.Encoding)
	if err != nil {
		return err
	}

	s.value = valueOf(content)
	return nil
}

// unmarshalFile loads a secret from a file based on the provided raw JSON object.
func (s *Secret) unmarshalFile(raw map[string]any) error {
	path, ok := raw[fieldPath].(string)
	if !ok {
		return fmt.Errorf("%w: %w", ErrUnmarshallFile, ErrInvalidKeyPath)
	}
	s.Path = path

	// Optional key field
	if keyVal, ok := raw[fieldKey].(string); ok {
		s.Key = keyVal
	}

	content, err := readFile(s.Path, s.Key, s.Encoding, fileOptions{maxSize: DefaultMaxFileSize})
	if err != nil {
		return err
	}

	s.value = valueOf(content)
	return nil
}

// decode decodes the content based on the encoding
func decode(content string, encoding *Encoding) (string, error) {
	if encoding == nil {
		return content, nil
	}

	switch *encoding {
	case EncodingBase64:
		decoded, err := base64.StdEncoding.DecodeString(content)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrDecodeFailed, err)
		}
		return string(decoded), nil
	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedEncoding, *encoding)
	}
}

// getKeyFromFile extracts a key from a file (supports ini and json formats)
func getKeyFromFile(path, content, key string) (string, error) {
	ext := strings.ToLower(filepath.Ext(path))

	switch ext {
	case ".json":
		return getKeyFromJSON(content, key)
	default:
		// Treat as INI format by default
		return getKeyFromINI(content, key)
	}
}

// iniLoadOptions makes the parser return a value as it is written after the delimiter, apart from
// the surrounding white space: "#" and ";" inside a value are part of it, surrounding quotes are
// kept, and a trailing backslash does not join the next line.
var iniLoadOptions = ini.LoadOptions{
	IgnoreInlineComment:     true,
	PreserveSurroundedQuote: true,
	IgnoreContinuation:      true,
}

// getKeyFromINI extracts a key from an INI formatted string
func getKeyFromINI(content, key string) (string, error) {
	cfg, err := ini.LoadSources(iniLoadOptions, []byte(content))
	if err != nil {
		return "", fmt.Errorf("failed to parse as INI: %w", err)
	}

	// Try to get from default section
	section := cfg.Section("")
	if !section.HasKey(key) {
		return "", fmt.Errorf("key '%s' not found in INI file", key)
	}

	// Value returns the text of the file, while String would expand "%(name)s" from other keys.
	return section.Key(key).Value(), nil
}

// getKeyFromJSON extracts a key from a JSON string using a path like "key1.[0].key2"
func getKeyFromJSON(content, keyPath string) (string, error) {
	var data any
	if err := json.Unmarshal([]byte(content), &data); err != nil {
		return "", fmt.Errorf("failed to parse as JSON: %w", err)
	}

	// Parse the key path
	parts := parseKeyPath(keyPath)

	// Traverse the JSON structure
	current := data
	for _, part := range parts {
		switch v := current.(type) {
		case map[string]any:
			// Object access
			if part.isIndex {
				return "", fmt.Errorf("expected object but got index accessor at '%s'", part.value)
			}
			next, ok := v[part.value]
			if !ok {
				return "", fmt.Errorf("key '%s' not found in object", part.value)
			}
			current = next

		case []any:
			// Array access
			if !part.isIndex {
				return "", fmt.Errorf("expected array index but got string accessor at '%s'", part.value)
			}
			idx, err := strconv.Atoi(part.value)
			if err != nil {
				return "", fmt.Errorf("invalid array index '%s': %w", part.value, err)
			}
			if idx < 0 || idx >= len(v) {
				return "", fmt.Errorf("array index %d out of bounds (length: %d)", idx, len(v))
			}
			current = v[idx]

		default:
			return "", errors.New("cannot traverse non-object/non-array type")
		}
	}

	// The final value should be a string
	if str, ok := current.(string); ok {
		return str, nil
	}

	return "", errors.New("final value is not a string")
}

// keyPathPart represents a part of a JSON key path
type keyPathPart struct {
	value   string
	isIndex bool
}

// parseKeyPath parses a key path like "key1.[0].key2" into parts
func parseKeyPath(path string) []keyPathPart {
	parts := strings.Split(path, ".")
	result := make([]keyPathPart, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)

		// Check if it's an array index like "[0]" or "['key']"
		if strings.HasPrefix(part, "[") && strings.HasSuffix(part, "]") {
			inner := part[1 : len(part)-1]
			inner = strings.TrimSpace(inner)

			// Remove quotes if present
			inner = strings.Trim(inner, "'\"")

			// Check if it's a numeric index
			if _, err := strconv.Atoi(inner); err == nil {
				result = append(result, keyPathPart{value: inner, isIndex: true})
			} else {
				result = append(result, keyPathPart{value: inner, isIndex: false})
			}
		} else {
			result = append(result, keyPathPart{value: part, isIndex: false})
		}
	}

	return result
}
