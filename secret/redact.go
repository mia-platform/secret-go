// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"fmt"
	"io"
	"strconv"
)

// redacted is printed in place of a value.
const redacted = "[REDACTED]"

var (
	_ fmt.Stringer   = Secret{}
	_ fmt.GoStringer = Secret{}
	_ fmt.Formatter  = Secret{}
	_ fmt.Stringer   = Ref{}
	_ fmt.GoStringer = Ref{}
	_ fmt.Formatter  = Ref{}
)

// String implements fmt.Stringer. It returns "[REDACTED]" for every kind of secret: neither the
// value nor the reference (variable name, file path, key) is printed, because a reference tells a
// reader of the logs where the secret is.
func (s Secret) String() string {
	return redacted
}

// GoString implements fmt.GoStringer, returning "[REDACTED]" as String does.
func (s Secret) GoString() string {
	return redacted
}

// Format implements fmt.Formatter, so that the verbs fmt passes to it (%v, %+v, %#v, %s, %x,
// %d...) print "[REDACTED]", quoted for %q, also when the Secret is held by value in an exported
// field of a struct. Width and flags are ignored. fmt does not call Format for %T and %p, for a
// nil pointer, which it prints as "<nil>", for unexported struct fields, or when it reaches the
// secret through a pointer nested in the value being printed with a verb that pointers do not
// support, such as %s or %q. It then prints the Secret by reflection, which reaches neither the
// reference nor the value: only the addresses of the functions that hold them.
func (s Secret) Format(f fmt.State, verb rune) {
	writeRedacted(f, verb)
}

// String implements fmt.Stringer. It returns "[REDACTED]" for every kind of Ref, as Secret.String
// does.
func (r Ref) String() string {
	return redacted
}

// GoString implements fmt.GoStringer, returning "[REDACTED]" as String does.
func (r Ref) GoString() string {
	return redacted
}

// Format implements fmt.Formatter, so that the verbs fmt passes to it (%v, %+v, %#v, %s, %x,
// %d...) print "[REDACTED]", quoted for %q, also when the Ref is held by value in an exported
// field of a struct. Width and flags are ignored. fmt does not call Format for %T and %p, for a
// nil pointer, which it prints as "<nil>", for unexported struct fields, or when it reaches the
// secret through a pointer nested in the value being printed with a verb that pointers do not
// support, such as %s or %q. It then prints the Ref by reflection, which reaches neither the
// reference nor the value: only the addresses of the functions that hold them.
func (r Ref) Format(f fmt.State, verb rune) {
	writeRedacted(f, verb)
}

// writeRedacted writes "[REDACTED]" for any verb, quoted for %q, without width or flags.
func writeRedacted(f fmt.State, verb rune) {
	text := redacted
	if verb == 'q' {
		text = strconv.Quote(text)
	}
	// fmt.State buffers the output and has no way to report a write error to the caller.
	_, _ = io.WriteString(f, text)
}
