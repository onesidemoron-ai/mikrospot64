package authlog

import "context"

// Flusher forces pending auth and session logs to ClickHouse.
type Flusher struct {
	auth     *Exporter
	sessions *SessionExporter
}

// NewFlusher combines both exporters. Either side may be nil.
func NewFlusher(auth *Exporter, sessions *SessionExporter) *Flusher {
	return &Flusher{auth: auth, sessions: sessions}
}

// Flush exports all pending rows and returns the counts.
func (f *Flusher) Flush(ctx context.Context) (authRows, sessionRows int, err error) {
	if f.auth != nil {
		authRows, err = f.auth.Flush(ctx)
		if err != nil {
			return authRows, 0, err
		}
	}
	if f.sessions != nil {
		sessionRows, err = f.sessions.Flush(ctx)
	}
	return authRows, sessionRows, err
}
