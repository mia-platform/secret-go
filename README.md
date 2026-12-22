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
- **Deferred reading**: `secret.Ref` checks the reference while decoding and reads the value later, on demand;
  `NewEnvRef` and `NewFileRef` build one in code
- **Redaction in `fmt`**: the `fmt` package prints `[REDACTED]` for a secret, without its value or its reference
  (variable name, file path, key), when it is a value, a pointer, an exported struct field or an element of a map
  or a slice; printers and diff tools that work by reflection reach neither (see
  [What Redaction Covers](#what-redaction-covers) for the limits)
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

A `Ref` can also be built in code, unresolved like a decoded one:

```go
token := secret.NewFileRef("/run/secrets/credentials.json", secret.WithKey("api.token"))
if err := token.Resolve(); err != nil {
    panic(err)
}
```

`Type`, `Key`, `Path` and `Encoding` return the reference of a `Secret` or a `Ref`; they have no exported
fields.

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
`[REDACTED]`. Where `fmt` or another tool prints a secret by reflection instead of calling its methods (an
unexported struct field, a nested pointer printed with a verb such as `%s`, the diff testify prints when an
assertion fails), it finds only functions: the reference and the value are held by closures, which reflection
cannot reach. Redaction does not cover:

- **JSON output**: `Secret.MarshalJSON` writes the value of a plain secret when it is called through a pointer,
  and both types write the reference of an env or file secret. Marshalling a plain `Ref` is an error.
- **Memory**: nothing here protects a reference or a value from the `unsafe` package, debuggers or memory
  dumps.

Keep configurations that hold secrets out of JSON loggers. See [Redaction](docs/documentation.md#redaction).

Because the reference and the value are held by functions, a `Secret` or a `Ref` cannot be compared with `==`
or used as a map key, and `reflect.DeepEqual` reports two secrets as different unless both are zero: compare
the results of `Type`, `Key`, `Path`, `Encoding` and `Read`.

## License

`secret-go` is licensed under [AGPL-3.0-only](./LICENSE). For Commercial and other exceptions please read
[LICENSING.md](./LICENSING.md)
