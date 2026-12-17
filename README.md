# Secret-Go

Go library for deserializing secrets from various sources (plain text, environment variables, or files) with support for multiple encodings.

## Features

- **Plain text secrets**: Direct string values
- **Environment variable secrets**: Read from environment with optional encoding
- **File-based secrets**: Read from files with support for:
  - Full file content
  - INI format with key extraction
  - JSON format with path-based key extraction (e.g., `key1.[0].nested`)
- **Base64 encoding support**: Automatically decode base64-encoded secrets
- **Automatic JSON deserialization**: Works seamlessly with `encoding/json`
- **Deferred reading**: `secret.Ref` checks the reference while decoding and reads the value later, on demand
- **Redaction in `fmt`**: the `fmt` package prints `[REDACTED]` for a secret, without its value or its reference
  (variable name, file path, key), when it is a value, a pointer, an exported struct field or an element of a map
  or a slice (see [What Redaction Covers](#what-redaction-covers) for the limits)
- **Bounded file reads**: only regular files are read, up to 1 MiB unless a `Ref` is resolved with another limit
- **JSON Schema**: [`docs/secret.schema.json`](docs/secret.schema.json) describes the accepted shapes

## Installation

```bash
go get github.com/mia-platform/secret-go
```

## Documentation & Examples

- For detailed documentation, including the accepted formats and API details, see [Documentation](docs/documentation.md).
- The accepted formats are described by the JSON Schema in [`docs/secret.schema.json`](docs/secret.schema.json).
- For comprehensive usage examples, see [Examples](docs/examples/examples.md).

## Quick Start

Here is a simple example of how to use `secret-go` with a plain text secret:

```go
package main

import (
    "encoding/json"
    "fmt"

    "github.com/mia-platform/secret-go/secret"
)

type Config struct {
    APIKey secret.Secret `json:"api_key"`
}

func main() {
    jsonData := `{"api_key": "my-secret-value"}`
    var config Config
    if err := json.Unmarshal([]byte(jsonData), &config); err != nil {
        panic(err)
    }

    fmt.Println(config.APIKey.Read()) // "my-secret-value"
}
```

## Decode Now, Resolve Later

`secret.Secret` reads the environment variable or the file while it is decoded. `secret.Ref` accepts the same
formats, but decoding only checks the shape (and rejects unknown keys); the value is read when `Resolve` is
called. This lets a program decode and validate its whole configuration first, and read the referenced values
later:

```go
type Config struct {
    APIKey secret.Ref `json:"api_key"`
}

var config Config
if err := json.Unmarshal([]byte(`{"api_key": {"type": "file", "path": "/run/secrets/example-token"}}`), &config); err != nil {
    panic(err) // a malformed reference; the file has not been opened yet
}

// TrimNewline drops the trailing newline that most files end with.
if err := config.APIKey.Resolve(secret.TrimNewline()); err != nil {
    panic(err)
}
fmt.Println(config.APIKey.Read())
```

A plain string is the value itself: it is available right after decoding, and `Resolve` does nothing for it.

`Resolve` changes the `Ref` it is called on, and a `Ref` has no synchronisation:

- Resolve the `Ref` that is read afterwards, not a copy. `for _, ref := range refs { ref.Resolve() }` resolves
  copies; use `refs[i].Resolve()` or pointers. `IsResolved` reports whether a `Ref` has its value.
- An optional field that is omitted or `null` stays a zero `Ref`, for which `Resolve` fails: check `IsZero`
  first.
- Never call `Resolve` on a `Ref` that other goroutines are reading. To pick up a changed file or variable,
  decode and resolve a new configuration, then publish it with your own synchronisation (for example an
  `atomic.Pointer` to the configuration).

See the [Documentation](docs/documentation.md#ref) for the details.

## What Redaction Covers

Redaction covers the `fmt` package: values, pointers, exported struct fields, maps and slices print
`[REDACTED]`. It does not cover:

- **Unexported struct fields**: `fmt` reads them by reflection, without calling any method. A `Secret` or a
  `Ref` there is printed with its reference (variable name, file path, key), but without its value.
- **Nested pointers with a verb pointers do not support**: when `fmt` reaches a secret through a pointer
  nested in the value being printed, with a verb such as `%s` or `%q`, it reports a bad verb and prints the
  pointed-to value by reflection, with the reference of the secret but without its value. `go vet` reports
  these calls when the format string is a constant.
- **JSON output**: `Secret.MarshalJSON` writes the value of a plain secret when it is called through a pointer,
  and both types write the reference of an env or file secret. Marshalling a plain `Ref` is an error.
- **Dump tools that bypass methods**, for example the diff testify prints when an assertion fails: they show
  the reference of a secret, but not its value.

Keep configurations that hold secrets out of JSON loggers and dump tools. The value of a `Secret` or a `Ref` is
not reachable by reflection-based printers and diff tools, but nothing here protects a value from the `unsafe`
package, debuggers or memory dumps. See [Redaction](docs/documentation.md#redaction).

Because the value is held by a function, a `Secret` or a `Ref` cannot be compared with `==` or used as a map
key, and `reflect.DeepEqual` reports two secrets that hold a value as different: compare the result of `Read`.

## License

`secret-go` is licensed under [AGPL-3.0-only](./LICENSE). For Commercial and other exceptions please read
[LICENSING.md](./LICENSING.md)
