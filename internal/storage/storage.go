package storage

import (
	"errors"
	"io"
)

// Stores owns the backends for one server instance.
type Stores struct {
	Secrets SecretStore
	Files   FileStore
}

// Close releases backends that hold long-lived resources: the SQLite handle
// and its janitor, the Firestore client, the GCS client.
func (s Stores) Close() error {
	var errs []error
	for _, store := range []any{s.Secrets, s.Files} {
		if closer, ok := store.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
