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
// Both types print as "[REDACTED]" with the fmt package. Unexported struct
// fields, a nested pointer printed with a verb that pointers do not support
// (such as %s) and tools that dump values by reflection show the reference of
// a secret, but not its value, and JSON output is not redacted: see the
// documentation of the repository for what is and is not redacted.
package secret
