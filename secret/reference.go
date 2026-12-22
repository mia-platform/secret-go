// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

// reference is where a secret is stored: its type, the environment variable name or the key
// within a file, the file path and the encoding. A Ref and a Secret keep it in a closure, for the
// same reason they keep their value in one: reflection cannot reach the variables a closure
// captures.
type reference struct {
	secretType SecretType
	key        string
	path       string
	// encoding is nil when the reference has none. It is never handed out: the Encoding methods
	// return a copy, so a caller cannot change the reference through it.
	encoding *Encoding
}

// referenceOf returns a closure that holds ref, out of reach of reflection.
func referenceOf(ref reference) func() reference {
	return func() reference { return ref }
}

// load returns the reference held by get, or the zero reference when get is nil.
func load(get func() reference) reference {
	if get == nil {
		return reference{}
	}
	return get()
}

// copyEncoding returns a new pointer to the encoding, or nil when there is none.
func copyEncoding(encoding *Encoding) *Encoding {
	if encoding == nil {
		return nil
	}
	copied := *encoding
	return &copied
}

// RefOption sets an optional part of the reference of a Ref built by NewEnvRef or NewFileRef.
type RefOption func(*refOptions)

type refOptions struct {
	key      string
	encoding *Encoding
}

// WithKey sets the key to read within the file of a Ref built by NewFileRef: a dotted path in a
// JSON file, or a key of the default section of any other file, read as INI. NewEnvRef ignores it,
// because the key of an env Ref is the name of the variable, its required argument.
func WithKey(key string) RefOption {
	return func(o *refOptions) {
		o.key = key
	}
}

// WithEncoding sets how the content read by a Ref is encoded. EncodingBase64 is the only encoding
// that Resolve supports.
func WithEncoding(encoding Encoding) RefOption {
	return func(o *refOptions) {
		o.encoding = &encoding
	}
}

// applyRefOptions returns the options set by opts, skipping nil ones.
func applyRefOptions(opts []RefOption) refOptions {
	var options refOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	return options
}

// NewEnvRef returns an unresolved Ref to the environment variable key, as decoding
// {"type":"env","key":key} gives. WithEncoding sets its encoding; WithKey has no effect.
//
// The arguments are not checked: an empty key or an unsupported encoding makes Resolve fail, as it
// does for a variable that is not set, and MarshalJSON writes them as they are.
func NewEnvRef(key string, opts ...RefOption) Ref {
	options := applyRefOptions(opts)
	return Ref{reference: referenceOf(reference{
		secretType: SecretTypeEnv,
		key:        key,
		encoding:   options.encoding,
	})}
}

// NewFileRef returns an unresolved Ref to the file at path, as decoding
// {"type":"file","path":path} gives. WithKey sets the key to read within the file, and
// WithEncoding its encoding.
//
// The arguments are not checked: an empty path or an unsupported encoding makes Resolve fail, as
// it does for a missing file, and MarshalJSON writes them as they are.
func NewFileRef(path string, opts ...RefOption) Ref {
	options := applyRefOptions(opts)
	return Ref{reference: referenceOf(reference{
		secretType: SecretTypeFile,
		key:        options.key,
		path:       path,
		encoding:   options.encoding,
	})}
}

// Type returns how the Ref is stored: SecretTypePlain, SecretTypeEnv or SecretTypeFile, or the
// empty string for a zero Ref.
func (r Ref) Type() SecretType {
	return load(r.reference).secretType
}

// Key returns the name of the environment variable of an env Ref, or the key within the file of
// a file Ref; it is empty for a file Ref read as a whole, and for plain and zero Refs.
func (r Ref) Key() string {
	return load(r.reference).key
}

// Path returns the file path of a file Ref, and the empty string for the other kinds.
func (r Ref) Path() string {
	return load(r.reference).path
}

// Encoding returns the encoding of the content of an env or file Ref, or nil when it has none.
// The result is a new copy: changing it does not change the Ref.
func (r Ref) Encoding() *Encoding {
	return copyEncoding(load(r.reference).encoding)
}

// Type returns how the Secret is stored: SecretTypePlain, SecretTypeEnv or SecretTypeFile, or the
// empty string for a zero Secret.
func (s Secret) Type() SecretType {
	return load(s.reference).secretType
}

// Key returns the name of the environment variable of an env Secret, or the key within the file of
// a file Secret; it is empty for a file Secret read as a whole, and for plain and zero Secrets.
func (s Secret) Key() string {
	return load(s.reference).key
}

// Path returns the file path of a file Secret, and the empty string for the other kinds.
func (s Secret) Path() string {
	return load(s.reference).path
}

// Encoding returns the encoding of the content of an env or file Secret, or nil when it has none.
// The result is a new copy: changing it does not change the Secret.
func (s Secret) Encoding() *Encoding {
	return copyEncoding(load(s.reference).encoding)
}
