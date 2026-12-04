// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

//go:build unix

package secret

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// readTimeout is how long a read of a path that is not a regular file may take before the test
// fails: such a path must be rejected without being opened.
const readTimeout = 5 * time.Second

// Opening a named pipe for reading blocks until a writer opens it, so the read runs in its own
// goroutine and the test fails, instead of hanging, when it does not return.
func TestNamedPipeIsRejectedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token.fifo")
	require.NoError(t, syscall.Mkfifo(path, 0o600))

	tests := []struct {
		name string
		read func() error
	}{
		{name: "secret", read: func() error {
			_, err := decodeFileSecret(path, "")
			return err
		}},
		{name: "ref", read: func() error {
			ref := Ref{Type: SecretTypeFile, Path: path}
			return ref.Resolve()
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := make(chan error, 1)
			go func() { result <- test.read() }()

			select {
			case err := <-result:
				require.ErrorIs(t, err, ErrUnmarshallFile)
				require.ErrorIs(t, err, ErrNotRegularFile)
			case <-time.After(readTimeout):
				// Opening the other end lets the blocked reader see the end of the file and return.
				if writer, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					writer.Close()
					<-result
				}
				t.Fatal("reading a named pipe blocked")
			}
		})
	}
}

func TestDeviceIsRejected(t *testing.T) {
	info, err := os.Stat(os.DevNull)
	if err != nil || info.Mode()&os.ModeDevice == 0 {
		t.Skipf("%s is not a device here", os.DevNull)
	}

	_, err = decodeFileSecret(os.DevNull, "")
	require.ErrorIs(t, err, ErrUnmarshallFile)
	require.ErrorIs(t, err, ErrNotRegularFile)

	ref := Ref{Type: SecretTypeFile, Path: os.DevNull}
	require.ErrorIs(t, ref.Resolve(), ErrNotRegularFile)
}
