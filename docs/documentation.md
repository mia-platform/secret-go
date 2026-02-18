# Documentation

## JSON Schema

The `Secret` type accepts the following formats:

### Plain String

```json
"my-secret-value"
```

### Environment Variable

```json
{
    "type": "env",
    "key": "ENV_VAR_NAME",
    "encoding": "base64"  // optional
}
```

### File

```json
{
    "type": "file",
    "path": "/path/to/file",
    "key": "optional.json.path",  // optional
    "encoding": "base64"           // optional
}
```

## API

### Secret Type

```go
type Secret struct {
    Type     SecretType
    Key      string
    Path     string
    Encoding *Encoding
}
```

### Methods

- `Read() string` - Returns the secret content
- `String() string` - Returns a redacted representation (safe for logging)
- `MarshalJSON() ([]byte, error)` - Serializes the secret metadata (not the content)
- `UnmarshalJSON([]byte) error` - Deserializes and loads the secret content

## Security Notes

- The actual secret content is stored in a private field and not exported
- The `String()` method returns `[REDACTED]` for plain secrets to prevent accidental logging
- Consider implementing zeroization in your application when disposing of secrets
