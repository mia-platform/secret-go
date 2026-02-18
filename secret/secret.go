package secret

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
	ErrInvalidEnv          = errors.New("invalid environment variable for secret")
	ErrInvalidKeyPath      = errors.New("invalid key path")
	ErrInvalidSecretType   = errors.New("missing or invalid secret type")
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

// Secret represents a secret that can be loaded from various sources
type Secret struct {
	// Type indicates how the secret is stored
	Type SecretType `json:"type,omitempty"`

	// Key is the environment variable name (for Env) or the key within a file (for File)
	Key string `json:"key,omitempty"`

	// Path is the file path (for File type)
	Path string `json:"path,omitempty"`

	// Encoding specifies how the secret is encoded
	Encoding *Encoding `json:"encoding,omitempty"`

	// content holds the actual secret value (not exported)
	content string
}

// Read returns the secret content
func (s *Secret) Read() string {
	return s.content
}

// String implements fmt.Stringer, returning a redacted representation
func (s *Secret) String() string {
	switch s.Type {
	case SecretTypePlain:
		return "[REDACTED]"
	case SecretTypeEnv:
		return fmt.Sprintf(`type: "env", key: "%s"`, s.Key)
	case SecretTypeFile:
		return fmt.Sprintf(`type: "file", path: "%s", key: "%s"`, s.Path, s.Key)
	default:
		return "[REDACTED]"
	}
}

// MarshalJSON implements json.Marshaler
func (s *Secret) MarshalJSON() ([]byte, error) {
	switch s.Type {
	case SecretTypePlain, "":
		return json.Marshal(s.content)
	case SecretTypeEnv:
		m := map[string]any{
			"type": "env",
			"key":  s.Key,
		}
		if s.Encoding != nil {
			m["encoding"] = *s.Encoding
		}
		return json.Marshal(m)
	case SecretTypeFile:
		m := map[string]any{
			"type": "file",
			"path": s.Path,
		}
		if s.Key != "" {
			m["key"] = s.Key
		}
		if s.Encoding != nil {
			m["encoding"] = *s.Encoding
		}
		return json.Marshal(m)
	default:
		return nil, fmt.Errorf("%w: %s", ErrInvalidSecretType, s.Type)
	}
}

// UnmarshalJSON implements json.Unmarshaler
func (s *Secret) UnmarshalJSON(data []byte) error {
	// Try to unmarshal as a plain string first
	var plain string
	if err := json.Unmarshal(data, &plain); err == nil {
		s.Type = SecretTypePlain
		s.content = plain
		return nil
	}

	// Otherwise, unmarshal as an object
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%w: %s", ErrUnmarshallSecret, err.Error())
	}

	// Determine the type
	typeVal, ok := raw["type"].(string)
	if !ok {
		return ErrInvalidSecretType
	}

	s.Type = SecretType(typeVal)

	// Parse encoding if present
	if encodingVal, ok := raw["encoding"].(string); ok {
		enc := Encoding(encodingVal)
		s.Encoding = &enc
	}

	switch s.Type {
	case SecretTypeEnv:
		return s.unmarshalEnv(raw)
	case SecretTypeFile:
		return s.unmarshalFile(raw)
	default:
		return fmt.Errorf("%w: %s", ErrInvalidSecretType, s.Type)
	}
}

// unmarshalEnv loads a secret from the environment based on the provided raw JSON object.
func (s *Secret) unmarshalEnv(raw map[string]any) error {
	key, ok := raw["key"].(string)
	if !ok {
		return fmt.Errorf("%w: %w", ErrUnmarshallEnv, ErrInvalidKeyPath)
	}
	s.Key = key

	// Read from environment variable
	content, exists := os.LookupEnv(key)
	if !exists {
		return fmt.Errorf("%w: %w key %s", ErrUnmarshallEnv, ErrInvalidEnv, key)
	}

	// Decode if necessary
	decoded, err := decode(content, s.Encoding)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnmarshallEnv, err)
	}

	s.content = decoded
	return nil
}

// unmarshalFile loads a secret from a file based on the provided raw JSON object.
func (s *Secret) unmarshalFile(raw map[string]any) error {
	path, ok := raw["path"].(string)
	if !ok {
		return fmt.Errorf("%w: %w", ErrUnmarshallFile, ErrInvalidKeyPath)
	}
	s.Path = path

	// Optional key field
	if keyVal, ok := raw["key"].(string); ok {
		s.Key = keyVal
	}

	// Read file content
	content, err := os.ReadFile(s.Path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnmarshallFile, err)
	}

	contentStr := string(content)

	// If key is specified, extract it from the file
	if s.Key != "" {
		extracted, err := getKeyFromFile(s.Path, contentStr, s.Key)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrUnmarshallFile, ErrExtractKeyFailed)
		}
		contentStr = extracted
	}

	// Decode if necessary
	decoded, err := decode(contentStr, s.Encoding)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnmarshallFile, err)
	}

	s.content = decoded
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

// getKeyFromINI extracts a key from an INI formatted string
func getKeyFromINI(content, key string) (string, error) {
	cfg, err := ini.Load([]byte(content))
	if err != nil {
		return "", fmt.Errorf("failed to parse as INI: %w", err)
	}

	// Try to get from default section
	section := cfg.Section("")
	if !section.HasKey(key) {
		return "", fmt.Errorf("key '%s' not found in INI file", key)
	}

	return section.Key(key).String(), nil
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
