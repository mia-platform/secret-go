// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
)

// DefaultMaxFileSize is the largest file content, in bytes, that a file secret is read from unless
// MaxFileSize sets another limit: 1 MiB.
const DefaultMaxFileSize int64 = 1 << 20

// JSON field names of a secret reference object.
const (
	fieldType     = "type"
	fieldKey      = "key"
	fieldPath     = "path"
	fieldEncoding = "encoding"
)

// readEnv reads the environment variable key and decodes its value. A variable that is not set is
// an error, while a variable set to the empty string is a valid empty value.
func readEnv(key string, encoding *Encoding) (string, error) {
	content, exists := os.LookupEnv(key)
	if !exists {
		return "", fmt.Errorf("%w: %w key %s", ErrUnmarshallEnv, ErrInvalidEnv, key)
	}

	decoded, err := decode(content, encoding)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnmarshallEnv, err)
	}

	return decoded, nil
}

// fileOptions changes how readFile reads a file.
type fileOptions struct {
	// trimNewline removes one trailing line ending from a file used as a whole.
	trimNewline bool
	// maxSize is the largest content accepted, in bytes.
	maxSize int64
}

// readFile reads the file at path and returns either its whole content or, when key is not empty,
// the value of key in it (JSON or INI, chosen by the file extension), then decodes the result.
// When options.trimNewline is set and the whole content is used, one trailing line ending is
// removed before decoding. Errors name the path, never the content.
func readFile(path, key string, encoding *Encoding, options fileOptions) (string, error) {
	content, err := readRegularFile(path, options.maxSize)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnmarshallFile, err)
	}

	contentStr := string(content)

	if key != "" {
		// The extraction error may quote the file content, so only the sentinel is returned.
		extracted, err := getKeyFromFile(path, contentStr, key)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrUnmarshallFile, ErrExtractKeyFailed)
		}
		contentStr = extracted
	} else if options.trimNewline {
		contentStr = trimOneNewline(contentStr)
	}

	decoded, err := decode(contentStr, encoding)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnmarshallFile, err)
	}

	return decoded, nil
}

// readRegularFile returns the content of the regular file at path, which must not be longer than
// maxSize bytes. Symbolic links are followed.
//
// The path is checked before it is opened because opening a named pipe blocks until another
// process writes to it, and again on the open file because the path may have been replaced in
// between. The content is read through a limit rather than trusting the size the file system
// reports, which can be zero for files that produce content when read.
func readRegularFile(path string, maxSize int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotRegularFile, path)
	}

	// One byte more than the limit is enough to know that the content is too long.
	readLimit := maxSize
	if readLimit < math.MaxInt64 {
		readLimit++
	}

	content, err := io.ReadAll(io.LimitReader(file, readLimit))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > maxSize {
		return nil, fmt.Errorf("%w: %s is longer than %d bytes", ErrFileTooLarge, path, maxSize)
	}

	return content, nil
}

// trimOneNewline removes exactly one trailing "\n" or "\r\n" from content.
func trimOneNewline(content string) string {
	if trimmed, ok := strings.CutSuffix(content, "\r\n"); ok {
		return trimmed
	}
	return strings.TrimSuffix(content, "\n")
}

// marshalReference writes the JSON object of an env or file reference: never the value.
func marshalReference(secretType SecretType, key, path string, encoding *Encoding) ([]byte, error) {
	m := map[string]any{fieldType: string(secretType)}

	switch secretType {
	case SecretTypeEnv:
		m[fieldKey] = key
	case SecretTypeFile:
		m[fieldPath] = path
		if key != "" {
			m[fieldKey] = key
		}
	default:
		return nil, fmt.Errorf("%w: %s", ErrInvalidSecretType, secretType)
	}

	if encoding != nil {
		m[fieldEncoding] = *encoding
	}
	return json.Marshal(m)
}
