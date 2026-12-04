# Examples

## Plain Text Secret

```go
package main

import (
    "encoding/base64"
    "encoding/json"
    "fmt"
    "os"

    "github.com/mia-platform/secret-go/secret"
)

type Config struct {
    APIKey secret.Secret `json:"api_key"`
}

jsonData := `{"api_key": "my-secret-value"}`
var config Config
json.Unmarshal([]byte(jsonData), &config)

fmt.Println(config.APIKey.Read()) // "my-secret-value"
```

## Environment Variable Secret

```go
// Set environment variable
os.Setenv("MY_SECRET", "secret-from-env")

jsonData := `{
    "api_key": {
        "type": "env",
        "key": "MY_SECRET"
    }
}`

var config Config
json.Unmarshal([]byte(jsonData), &config)

fmt.Println(config.APIKey.Read()) // "secret-from-env"
```

## Environment Variable with Base64 Encoding

```go
// Set base64-encoded environment variable
os.Setenv("MY_ENCODED_SECRET", base64.StdEncoding.EncodeToString([]byte("decoded-value")))

jsonData := `{
    "api_key": {
        "type": "env",
        "key": "MY_ENCODED_SECRET",
        "encoding": "base64"
    }
}`

var config Config
json.Unmarshal([]byte(jsonData), &config)

fmt.Println(config.APIKey.Read()) // "decoded-value"
```

## File-Based Secret (Full Content)

```go
// File: /path/to/secret.txt
// Content: my-file-secret

jsonData := `{
    "api_key": {
        "type": "file",
        "path": "/path/to/secret.txt"
    }
}`

var config Config
json.Unmarshal([]byte(jsonData), &config)

fmt.Println(config.APIKey.Read()) // "my-file-secret"
```

## File-Based Secret (INI Format with Key)

```go
// File: /path/to/secrets.ini
// Content:
// MY_SECRET=hello_there

jsonData := `{
    "api_key": {
        "type": "file",
        "path": "/path/to/secrets.ini",
        "key": "MY_SECRET"
    }
}`

var config Config
json.Unmarshal([]byte(jsonData), &config)

fmt.Println(config.APIKey.Read()) // "hello_there"
```

## File-Based Secret (JSON Format with Path)

```go
// File: /path/to/secrets.json
// Content: {"database":{"credentials":[{"password":"db-pass"}]}}

jsonData := `{
    "api_key": {
        "type": "file",
        "path": "/path/to/secrets.json",
        "key": "database.credentials.[0].password"
    }
}`

var config Config
json.Unmarshal([]byte(jsonData), &config)

fmt.Println(config.APIKey.Read()) // "db-pass"
```

## Reference Resolved Later

```go
type LazyConfig struct {
    APIKey secret.Ref `json:"api_key"`
}

// File: /run/secrets/example-token
// Content: my-file-secret followed by a newline

jsonData := `{
    "api_key": {
        "type": "file",
        "path": "/run/secrets/example-token"
    }
}`

var config LazyConfig
json.Unmarshal([]byte(jsonData), &config) // checks the shape only, the file is not opened

fmt.Println(config.APIKey.Read()) // "" (not resolved yet)

config.APIKey.Resolve(secret.TrimNewline())
fmt.Println(config.APIKey.Read()) // "my-file-secret"
fmt.Println(config.APIKey)        // [REDACTED]
```
