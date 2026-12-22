# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog (but simplified), and this project aims to follow Semantic Versioning once it is published.

## 0.3.0

- **Breaking change:** `Secret` and `Ref` hold their reference (type, variable name, file path, key and
  encoding) in a function, as they do for their value, so that printers and diff tools that work by reflection
  reach neither: `fmt` with a secret in an unexported struct field, with a secret reached through a nested
  pointer and a verb that pointers do not support (such as `%s` or `%q`), or with `%p` on a secret passed by
  value, and the failure diffs of test libraries, show only the addresses of functions. The exported fields
  `Type`, `Key`, `Path` and `Encoding` are replaced by methods of the same names; `Encoding()` returns a copy,
  or `nil` when there is none.
- **Breaking change:** a `Ref` can no longer be built with a struct literal. Add `NewEnvRef` and `NewFileRef`,
  which build an unresolved env or file `Ref` that behaves as a decoded one, with the `WithKey` (file only) and
  `WithEncoding` options. The zero `Ref{}` is still the `Ref` of an omitted optional field.
- **Breaking change:** `reflect.DeepEqual`, and the equality assertions of test libraries, report two secrets
  as different unless both are zero, also for env and file `Ref`s that are not resolved: compare the results of
  `Type`, `Key`, `Path`, `Encoding` and `Read`.
- **Behaviour change:** a `Secret` that `encoding/json` cannot take the address of (passed by value, or held
  in a map or in a field of a struct passed by value) is written as `{}`, since it has no exported fields.
  Before, its exported fields were written. `MarshalJSON` itself writes the same output as before.
- To migrate, replace `s.Type`, `s.Key`, `s.Path` and `s.Encoding` with `s.Type()`, `s.Key()`, `s.Path()` and
  `s.Encoding()`, and `secret.Ref{Type: secret.SecretTypeFile, Path: p, Key: k}` with
  `secret.NewFileRef(p, secret.WithKey(k))` (`secret.NewEnvRef(name)` for an env `Ref`). Marshal a
  configuration that holds a `Secret` through a pointer to keep its references in the output. Check the calls
  that take any value, such as `assert.Equal(t, secret.SecretTypeEnv, s.Type)`: they still compile with the
  method value instead of its result, and fail only when they run.

## 0.2.1

- Document that a `Secret` or a `Ref` reached through a pointer nested in the value being printed, with a
  verb that pointers do not support (such as `%s` or `%q`), is printed by `fmt` by reflection: the reference
  is shown, the value is not. `go vet` reports these calls when the format string is a constant.

## 0.2.0

- Add `Ref`, a secret that accepts the same JSON formats as `Secret` but only checks the shape while it is
  decoded, rejecting unknown keys; `Resolve` reads the environment variable or the file later, with the same
  rules and errors as `Secret`, and `IsLiteral` reports a plain string value.
- `Ref.MarshalJSON` writes an env or file `Ref` as its reference object and a zero `Ref` as `null`. For a
  plain `Ref` it returns an error wrapping `ErrMarshalLiteral`: neither its value nor a placeholder, which
  would decode to a different secret, is written.
- Add `Ref.IsResolved`, which reports whether the value of a `Ref` is available, and `Ref.IsZero`, which
  reports a `Ref` without a type, such as an optional field that was omitted or `null`.
- Add the `TrimNewline` option of `Ref.Resolve`, which removes one trailing line ending from a file read as a
  whole before it is decoded.
- Add `DefaultMaxFileSize` (1 MiB), the `MaxFileSize` option of `Ref.Resolve`, and the `ErrFileTooLarge` and
  `ErrNotRegularFile` errors.
- **Behaviour change:** `Secret` only reads regular files (symbolic links are followed), and at most
  `DefaultMaxFileSize` bytes of content. A directory, a named pipe, a device or a socket fails with
  `ErrNotRegularFile` without being read, and a longer file fails with `ErrFileTooLarge`; both errors also
  wrap `ErrUnmarshallFile`. Before, a `Secret` read a file of any size, blocked on a named pipe and failed
  for a directory with the error of the operating system. `Ref` reads files the same way, and `Ref.Resolve`
  accepts another limit with `MaxFileSize`.
- **Behaviour change:** `Secret` reads the value of a key in an INI file as it is written. Before, a `#` or a
  `;` inside the value cut it, quotes around it were removed, a trailing `\` joined the next line, and
  `%(name)s` was replaced with the value of the key `name`. `Ref` reads INI values the same way.
- **Breaking change:** `Secret` holds its value in a function instead of a string field, so that printers and
  diff tools that work by reflection do not reach it: `fmt` with a `Secret` in an unexported struct field or
  with `%p` on a `Secret` passed by value, and the failure diffs of test libraries, show the reference
  without the value. As a consequence a `Secret`, and a struct that holds one, can no longer be compared with
  `==` or used as a map key (a compile error), and `reflect.DeepEqual` and equality assertions built on it
  report two secrets that hold a value as different. Compare the exported fields and the result of `Read`.
- **Behaviour change:** decoding into a `Secret` that was decoded before replaces it as a whole, and leaves it
  unchanged when decoding fails. Before, the `Key`, `Path` and `Encoding` of the previous secret were kept when
  the new one did not set them, so a previous `base64` encoding was applied to the new value, and a failed
  decode left a mix of the two.
- Add `GoString` and `Format` to `Secret` and `Ref`, and make `Secret.String` a value-receiver method, so a
  secret held by value in an exported field of a struct is printed redacted by the `fmt` verbs. The
  documentation lists what redaction does not cover: `%T` and `%p`, unexported struct fields, JSON output and
  tools that print values by reflection.
- **Behaviour change:** `Secret.String` returns `[REDACTED]` for env and file secrets too, instead of their
  variable name, path and key: a reference tells a reader of the logs where the secret is, so it is kept out of
  printed output. `Ref` prints the same way.
- Add `docs/secret.schema.json`, a JSON Schema of the accepted formats.
- **Breaking change:** the module requires Go 1.27. Update `gopkg.in/ini.v1` to v1.68.0 and, for the tests,
  `github.com/stretchr/testify` to v1.12.1.

## 0.1.0

- Initial public release.
