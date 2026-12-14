package repository

import (
	"context"

	"gorm.io/gorm"
)

type txKey struct{}

// WithTransaction 绑定本次授权变更的外层事务。调用者负责提交或回滚。
func WithTransaction(ctx context.Context, tx *gorm.DB) context.Context {
	return context.WithValue(ctx, txKey{}, tx.Session(&gorm.Session{DisableNestedTransaction: true}))
}

// Writer 在事务内始终复用同一连接。事务外保留仓储原有行为。
func Writer(ctx context.Context, db *gorm.DB) *gorm.DB {
	if tx, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return tx.WithContext(ctx)
	}
	return db.WithContext(ctx)
}

// RetryWrite 遇死锁时必须重试整个事务，不能只重试已经回滚的内层写操作。
func RetryWrite(ctx context.Context, fn func() error) error {
	if ctx.Value(txKey{}) != nil {
		return fn()
	}
	return DeadlockRetry(fn)
}
