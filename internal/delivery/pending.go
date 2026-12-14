// Package delivery collects post-commit work while a write transaction is open.
package delivery

import "context"

// Mutation is used only by built-in modules that need an atomic operation.
type Mutation struct {
	Apply       func(context.Context) error
	SeedSubject string
}

// Pending is a single-scope, serializable batch of post-commit work.
// The event type is supplied by core to keep this package independent.
type Pending[E any] struct {
	Tenant   string
	Epoch    bool
	Global   bool
	Subjects []string
	Events   []E
}

type key struct{}

func Attach[E any](ctx context.Context, p *Pending[E]) context.Context {
	return context.WithValue(ctx, key{}, p)
}

func From[E any](ctx context.Context) *Pending[E] {
	p, _ := ctx.Value(key{}).(*Pending[E])
	return p
}
