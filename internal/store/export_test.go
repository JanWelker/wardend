package store

import "context"

// ExecForTest runs a statement through the Store's own path (writer gate
// outside a transaction).
func (s *Store) ExecForTest(ctx context.Context, query string, args ...any) error {
	_, err := s.exec(ctx, query, args...)
	return err
}

// QueryIntForTest reads one integer through the Store's own path.
func (s *Store) QueryIntForTest(ctx context.Context, query string, out *int, args ...any) error {
	return s.q.QueryRowContext(ctx, query, args...).Scan(out)
}
