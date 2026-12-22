// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

// Package secret provides utilities for managing and handling secrets
// from various sources such as environment variables and files.
//
// This package supports different encoding formats for secrets, including
// plain text and base64 encoding. It provides functions to read, decode,
// and manage secrets securely within an application.
//
// Secret reads the referenced value while it is decoded from JSON. Ref accepts
// the same JSON formats but only checks the reference while it is decoded, and
// reads the value later, when Resolve is called.
//
// Both types keep their reference (type, variable name, file path, key and
// encoding) and their value out of reach of reflection, and return them only
// through methods: Type, Key, Path, Encoding and Read. NewEnvRef and NewFileRef
// build a Ref in code.
//
// Both types print as "[REDACTED]" with the fmt package. Where fmt or another
// tool dumps a secret by reflection instead, it shows neither the reference
// nor the value. JSON output is not redacted: MarshalJSON writes the reference
// of an env or file secret. See the documentation of the repository for what
// is and is not redacted.
package secret
