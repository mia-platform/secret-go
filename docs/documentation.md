# Documentation

## Accepted Formats

The `Secret` and `Ref` types accept the following formats. They are described by the JSON Schema in
[`secret.schema.json`](./secret.schema.json) (draft 2020-12), which can be referenced from the schema of a
configuration file that holds secrets.

### Plain String

```json
"my-secret-value"
```

### Environment Variable

```json
{
    "type": "env",
    "key": "ENV_VAR_NAME",
    "encoding": "base64"
}
```

`encoding` is optional. The variable must be set when the secret is read; a variable set to the empty string is a valid empty value.

### File

```json
{
    "type": "file",
    "path": "/path/to/file",
    "key": "database.credentials.[0].password",
    "encoding": "base64"
}
```

`key` and `encoding` are optional.

Without `key`, the value is the whole content of the file, trailing newline included (see
[`TrimNewline`](#resolve-options) for `Ref`). With `key`, a file with the `.json` extension is read as JSON and
`key` is a path such as `database.credentials.[0].password`; any other file is read as INI and `key` is looked
up in its default section. The value found must be a string.

`encoding` is applied last, to the value read. The only supported encoding is `base64`.

#### File Limits

The path must be a regular file, or a symbolic link to one (as in a Kubernetes secret volume). A directory, a
named pipe, a device or a socket is rejected with `ErrNotRegularFile`, without being read: opening a named
pipe would block, and a device may never end.

The content of the file must not be longer than `DefaultMaxFileSize`, 1 MiB; a longer file is rejected with
`ErrFileTooLarge`. The limit applies to the whole file, also when only one `key` is read from it. `Ref` can
change it with the [`MaxFileSize`](#resolve-options) option; `Secret` always uses the default.

#### INI Values

The value of an INI key is the text written after the `=` or `:` delimiter, without the white space around it.
Nothing inside the value is interpreted:

| Line in the file | Value |
| --- | --- |
| `token = ab#cd;ef` | `ab#cd;ef` |
| `token = "quoted"` | `"quoted"`, quotes included |
| `token = a%(other)sb` | `a%(other)sb`, without replacing `%(other)s` with the value of `other` |
| `token = abc\` | `abc\`; the next line is a line of its own |

Lines that start with `#` or `;` are comments and are ignored. One form is still interpreted by the INI
parser: a value that starts with a backtick or with three double quotes is read up to the matching closing
mark, without the marks, and may span several lines. Store such a value in a file of its own, or in a JSON
file.

### Null

The two types treat a JSON `null` differently:

| Input | `Secret` | `Ref` |
| --- | --- | --- |
| `null` in place of the secret | An empty plain secret | Left unchanged: a zero `Ref` in a new configuration, for which `IsZero` returns true |
| `null` for an optional field of a reference object (the `key` of a file reference, `encoding`) | Treated as if the field was absent | An error: an optional field is either a string or absent |

### Unknown Keys

`Secret` ignores keys it does not know in a reference object. `Ref` rejects them, so a misspelled key such as
`"pth"` is reported while decoding. The JSON Schema describes the closed objects that `Ref` accepts.

## API

### Secret

`Secret` reads the value while it is decoded: decoding fails if the environment variable is not set, the file
cannot be read, the key is missing or the value cannot be decoded.

A `Secret` holding a value is built only by decoding JSON. It has no exported fields: its reference and its
value are returned by methods.

- `Read() string` - Returns the secret content
- `Type() SecretType` - Returns how the secret is stored: `SecretTypePlain`, `SecretTypeEnv` or
  `SecretTypeFile`, or the empty string for a zero `Secret`
- `Key() string` - Returns the environment variable name of an env secret, or the key within the file of a file
  secret (empty when the file is read as a whole)
- `Path() string` - Returns the file path of a file secret
- `Encoding() *Encoding` - Returns the encoding, or `nil` when there is none. The result is a new copy:
  changing it does not change the secret
- `String() string`, `GoString() string`, `Format(fmt.State, rune)` - Return a redacted representation (see
  [Redaction](#redaction))
- `MarshalJSON() ([]byte, error)` - Writes an env or file secret as its reference object, without the value.
  A plain secret is written as its value
- `UnmarshalJSON([]byte) error` - Decodes the secret and reads its content. The `Secret` is replaced as a
  whole: nothing of a secret decoded into the same variable before is kept. On error it is left unchanged

A `Secret` is not comparable with `==` and cannot be a map key (it holds functions), and `reflect.DeepEqual`,
which the equality assertions of test libraries use, reports two secrets as different unless both are zero.
Compare the results of `Type`, `Key`, `Path`, `Encoding` and `Read` instead. A copy of a `Secret` keeps its
value when the original is decoded again.

### Ref

`Ref` is a secret whose value is read later, on demand. It accepts the same formats as `Secret`, and has the
same methods to return its reference: `Type`, `Key`, `Path` and `Encoding`. It has no exported fields.

- `UnmarshalJSON([]byte) error` - Checks the shape only: it never reads an environment variable or a file. It
  fails on a missing or unknown `type`, an env reference without `key`, a file reference without `path`, an
  unsupported `encoding`, a field of the wrong JSON type and an unknown key; on error the `Ref` is left
  unchanged. A plain string is the value itself, available right after decoding. A JSON `null` leaves the
  `Ref` unchanged (see [Null](#null))
- `Resolve(opts ...ResolveOption) error` - Reads the value of an env or file `Ref` with the same rules and
  errors as `Secret`. Each call reads the value again; when it fails the `Ref` keeps the value it had. It does
  nothing for a plain `Ref`, and fails with `ErrInvalidSecretType` for a zero `Ref`. It changes the `Ref` it is
  called on (see [Resolving Copies](#resolving-copies) and [Changed Values](#changed-values))
- `Read() string` - Returns the value: the plain string, or the value read by the last successful `Resolve`.
  It returns the empty string for an env or file `Ref` that has not been resolved
- `IsResolved() bool` - Reports whether `Read` returns the value: always for a plain `Ref`, and after a
  successful `Resolve` for an env or file `Ref`. It is false for a zero `Ref`
- `IsZero() bool` - Reports whether the `Ref` has no type: an optional field that was omitted or `null`
- `IsLiteral() bool` - Reports whether the `Ref` was given as a plain string, so the value is written in the
  configuration itself
- `String() string`, `GoString() string`, `Format(fmt.State, rune)` - Return a redacted representation (see
  [Redaction](#redaction))
- `MarshalJSON() ([]byte, error)` - Writes an env or file `Ref` as its reference object and a zero `Ref` as
  `null`. A plain `Ref` fails with `ErrMarshalLiteral`: its value is never written, and no placeholder is
  written in its place, so a configuration that is written and read back cannot end up with a different secret

A `Ref` is not comparable with `==` (it holds functions), and `reflect.DeepEqual` reports two `Ref`s as
different unless both are zero: compare the results of `Type`, `Key`, `Path`, `Encoding` and `Read`. A copy of
a `Ref` has the value the original had when it was copied, and keeps it when the original is resolved or
decoded again.

```go
type Config struct {
    APIKey secret.Ref `json:"api_key"`
}

var config Config
if err := json.Unmarshal(data, &config); err != nil {
    return err // the shape is wrong: nothing has been read yet
}
if err := config.APIKey.Resolve(secret.TrimNewline()); err != nil {
    return err // the variable is not set, the file cannot be read...
}
token := config.APIKey.Read()
```

#### Building a Ref in Code

`NewEnvRef` and `NewFileRef` build an env or a file `Ref` without decoding JSON. The `Ref` they return is
unresolved and behaves as a decoded one: `Resolve`, `Read`, `IsResolved`, `IsZero`, `IsLiteral` and
`MarshalJSON` give the same results.

- `NewEnvRef(key string, opts ...RefOption) Ref` - A `Ref` to the environment variable `key`, as
  `{"type":"env","key":key}`
- `NewFileRef(path string, opts ...RefOption) Ref` - A `Ref` to the file at `path`, as
  `{"type":"file","path":path}`
- `WithKey(key string) RefOption` - The key to read within the file (see [File](#file)). Only `NewFileRef`
  uses it: the key of an env `Ref` is the variable name, given as the first argument, so `NewEnvRef` ignores
  this option
- `WithEncoding(encoding Encoding) RefOption` - The encoding of the content, such as `EncodingBase64`

```go
token := secret.NewFileRef("/run/secrets/credentials.json",
    secret.WithKey("api.token"),
    secret.WithEncoding(secret.EncodingBase64),
)
if err := token.Resolve(); err != nil {
    return err
}
```

The arguments are not checked: an empty variable name or path, or an unsupported encoding, makes `Resolve`
fail with the errors of a decoded `Ref` that cannot be read, and `MarshalJSON` writes them as they are. A plain
`Ref` is built by decoding a JSON string.

#### Optional Secrets

A field that is omitted from the configuration, or set to `null`, stays a zero `Ref`. `Resolve` fails for it,
so check `IsZero` first when the secret is optional:

```go
if !config.APIKey.IsZero() {
    if err := config.APIKey.Resolve(); err != nil {
        return err
    }
}
```

#### Resolving Copies

`Resolve` has a pointer receiver and stores the value in the `Ref` it is called on. Called on a copy, it
leaves the original unresolved, and `Read` on the original keeps returning the empty string. The usual way to
get this wrong is a `range` loop, whose variable is a copy of each element:

```go
for _, ref := range refs {
    ref.Resolve() // resolves the copy: refs is unchanged
}

for i := range refs {
    if err := refs[i].Resolve(); err != nil { // resolves the element
        return err
    }
}
```

Resolve through the index, as above, or keep pointers (`[]*secret.Ref`, `map[string]*secret.Ref`): the
elements of a `map[string]secret.Ref` cannot be resolved in place. `IsResolved` tells whether a `Ref` has its
value, which is a cheap check to make before using a configuration.

#### Changed Values

A `Ref` has no synchronisation. `Resolve` writes to the `Ref`, so it must not be called on a `Ref` that other
goroutines are reading: that is a data race. To pick up a file or a variable that changed while the program
runs, build a new value and publish it with the program's own synchronisation, for example an
`atomic.Pointer` to the configuration:

```go
var current atomic.Pointer[Config]

func reload(data []byte) error {
    var next Config
    if err := json.Unmarshal(data, &next); err != nil {
        return err
    }
    if err := next.APIKey.Resolve(secret.TrimNewline()); err != nil {
        return err // the configuration in use is untouched
    }
    current.Store(&next)
    return nil
}

func apiKey() string {
    return current.Load().APIKey.Read()
}
```

#### Resolve Options

- `TrimNewline() ResolveOption` - For a file `Ref` read as a whole (without `key`), removes exactly one
  trailing `\n` or `\r\n` from the file content before it is decoded: `"a\n"` gives `"a"`, `"a\n\n"` gives
  `"a\n"`. It has no effect on env, plain and file-with-key references
- `MaxFileSize(n int64) ResolveOption` - For a file `Ref`, accepts a file content of up to `n` bytes instead
  of `DefaultMaxFileSize` (see [File Limits](#file-limits)). A value of zero or less is ignored. It has no
  effect on env and plain references

### Constants

- `DefaultMaxFileSize` (`int64`, 1 MiB) - The longest file content that `Secret`, and `Ref.Resolve` without
  `MaxFileSize`, read

### Errors

Errors wrap these sentinels, to be checked with `errors.Is`. `Ref.UnmarshalJSON` and `Ref.Resolve` use the
same sentinels as `Secret.UnmarshalJSON`; `ErrMarshalLiteral` is returned by `Ref.MarshalJSON` only.

| Sentinel | Meaning |
| --- | --- |
| `ErrUnmarshallSecret` | The JSON is neither a string nor an object |
| `ErrInvalidSecretType` | The `type` is missing, not a string or not supported |
| `ErrUnmarshallEnv` | An env reference is malformed or its value cannot be read |
| `ErrUnmarshallFile` | A file reference is malformed or its value cannot be read |
| `ErrInvalidKeyPath` | The `key` of an env reference or the `path` of a file reference is missing or invalid |
| `ErrInvalidEnv` | The environment variable is not set |
| `ErrNotRegularFile` | The `path` is not a regular file or a symbolic link to one |
| `ErrFileTooLarge` | The content of the file is longer than the limit |
| `ErrExtractKeyFailed` | The `key` cannot be read from the file |
| `ErrUnsupportedEncoding` | The `encoding` is not supported |
| `ErrDecodeFailed` | The value is not valid for its `encoding` |
| `ErrMarshalLiteral` | A plain `Ref` was marshalled to JSON |

## Redaction

Redaction covers the `fmt` package, where a secret prints as `[REDACTED]`. Where methods are not called (an
unexported struct field, a nested pointer printed with a verb that pointers do not support, tools that dump
values by reflection), neither the reference nor the value of a secret is printed: both are held by closures,
which reflection cannot reach. JSON output is not redacted. Keep configurations that hold secrets out of JSON
loggers; the sections below say what each case prints.

### Printing

`Secret` and `Ref` implement `fmt.Stringer`, `fmt.GoStringer` and `fmt.Formatter` with value receivers. The
`fmt` verbs `%v`, `%+v`, `%#v`, `%s`, `%x`, `%X`, `%d` and the others that `fmt` passes to `Format` print
exactly `[REDACTED]`, and `%q` prints it quoted, for every kind of secret: plain, env, file and the zero value.
This holds when the secret is printed directly, through a pointer, as an exported field of a struct held by
value or by pointer, and in a slice or a map such as `map[string]Secret`.

The exceptions, where `fmt` does not call `Format`:

- `%T` prints the type name, `secret.Secret` or `secret.Ref`
- `%p` prints the address of a pointer. Given a `Secret` or a `Ref` by value, which is a mistake that
  `go vet` does not report for these types, `fmt` prints the fields by reflection, as for an unexported field
  (see [Unexported Fields and Reflection](#unexported-fields-and-reflection)): neither the reference nor the
  value is shown
- A nil `*Secret` or `*Ref` prints `<nil>`
- Width and flags are ignored: `%20v` and `%-20s` print `[REDACTED]` without padding
- A secret in an unexported struct field is printed by reflection (see
  [Unexported Fields and Reflection](#unexported-fields-and-reflection))
- A secret reached through a pointer nested in the value being printed, with a verb that pointers do not
  support (such as `%s` or `%q`), is printed by reflection too: `fmt` reports a bad verb and prints the
  pointed-to value, showing the addresses of the functions of the secret

Neither the value nor the reference is printed in any of these cases: a variable name, a file path or a key
tells a reader of the logs where the secret is, so it is kept out of printed output too. To show which
reference a setting uses, print the results of `Type`, `Key` and `Path` on purpose.

### Unexported Fields and Reflection

The `fmt` package prints the unexported fields of a struct by reflection, without calling their methods.
Other tools do the same for every field, exported or not: dump and diff tools that walk a value and follow
its pointers, such as the diff that testify prints when an assertion fails. `Secret` and `Ref` behave alike
there: their only fields are functions, which hold the reference (type, variable name, file path, key and
encoding) and the value in closures. Reflection-based printers and diff tools cannot reach the variables a
closure captures, so they print the addresses of the functions, never the reference or the value.

The closures keep the reference and the value away from code that only uses the `reflect` package. They do
not protect them from the `unsafe` package, a debugger or a memory dump: they are ordinary strings in the
memory of the process.

### JSON

JSON output is not redacted. `MarshalJSON` writes an env or file secret as its reference object (variable
name, file path, key), which is what a program that generates configuration needs, and what a JSON logger
given a configuration will write:

| Type | Plain | Env or file |
| --- | --- | --- |
| `Secret` | The value, when `encoding/json` can call the pointer method: through a `*Secret`, in a slice, or in a field of a struct passed by pointer. Otherwise `{}`, because a `Secret` has no exported fields | The reference where `encoding/json` can call the pointer method; `{}` elsewhere |
| `Ref` | The error `ErrMarshalLiteral`, which fails the whole `json.Marshal` call | The reference |

A zero `Ref` is written as `null`.

### Error Messages

Error messages may name the environment variable, the file path, the key, the encoding or an unknown field,
never the value. A program that treats references as sensitive should log its own message, such as the name
of the setting and the category of the error checked with `errors.Is`, instead of the error text:

```go
if err := config.APIKey.Resolve(); err != nil {
    switch {
    case errors.Is(err, fs.ErrNotExist):
        logger.Error("api key file not found", "setting", "api_key")
    case errors.Is(err, secret.ErrInvalidEnv):
        logger.Error("api key variable not set", "setting", "api_key")
    default:
        logger.Error("api key cannot be read", "setting", "api_key")
    }
}
```

After `Resolve`, a caller can match these errors with `errors.Is`:

| Error | When |
| --- | --- |
| `ErrInvalidSecretType` | The `Ref` has no type (a zero `Ref`, see [Optional Secrets](#optional-secrets)) |
| `ErrUnmarshallEnv` | Any failure of an env `Ref`, together with one of the next three |
| `ErrInvalidEnv` | The environment variable is not set |
| `ErrDecodeFailed` | The value is not valid for its `encoding` (env or file) |
| `ErrUnsupportedEncoding` | The encoding given to `WithEncoding` is not supported (env or file) |
| `ErrUnmarshallFile` | Any failure of a file `Ref`, together with one of the next ones or a file system error |
| `ErrExtractKeyFailed` | The file cannot be parsed, or the `key` is not found in it or is not a string |
| `ErrNotRegularFile` | The path is a directory, a named pipe, a device or a socket |
| `ErrFileTooLarge` | The content of the file is longer than `DefaultMaxFileSize`, or than the `MaxFileSize` option |
| `fs.ErrNotExist` | The file does not exist, or is a symbolic link to a file that does not exist |
| `fs.ErrPermission` | The file cannot be read by the process |

Other file system errors wrap `ErrUnmarshallFile` and the `*fs.PathError` returned by the `os` package, which
`errors.As` can extract. The same errors are returned by `Secret.UnmarshalJSON` for an env or file secret.

## Security Notes

- Neither the secret content nor its reference is exported: `Read` returns the value, and `Type`, `Key`, `Path`
  and `Encoding` return the reference
- The `fmt` package prints `[REDACTED]` for a secret, without its value or reference, when it is a value, a
  pointer, an exported struct field or an element of a map or a slice. Where it prints a secret by reflection
  instead (an unexported struct field, a nested pointer printed with a verb that pointers do not support), it
  shows neither the value nor the reference (see [Redaction](#redaction))
- JSON output is not redacted: references are written for both types, and `Secret.MarshalJSON` writes the
  value of a plain secret. `Ref.MarshalJSON` never writes a value
- Tools that print values without calling their methods, such as dump tools and the diffs of test libraries,
  show neither the reference nor the value of a secret
- Keep configurations that hold secrets out of JSON loggers
- The reference and the value of a `Secret` or a `Ref` are not reachable by reflection-based printers and diff
  tools; this is no protection against the `unsafe` package, debuggers or memory dumps
- Values cannot be wiped from memory: they are immutable Go strings, and copies of them exist in the buffers
  they were read through (the file content, the decoded JSON, the environment of the process), which this
  library and the caller do not control
- Files are only read when they are regular files and not longer than a limit (see [File Limits](#file-limits))
- Error messages may contain variable names, file paths and keys, never values (see [Error Messages](#error-messages))
