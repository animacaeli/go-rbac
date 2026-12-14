package rbac

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/animacaeli/go-rbac/core"
	"github.com/animacaeli/go-rbac/internal/delivery"
	"github.com/animacaeli/go-rbac/internal/repository"
	"gorm.io/gorm"
)

// WithOutbox 将核心写操作的审计事件和缓存同步任务与授权数据同事务保存。
// 提交后立即尝试投递。调用方需定期调用 ProcessOutbox 恢复中断或失败的任务。
// 需要严格审计模块或按 Event.ID 去重的自定义 EventSink。
func WithOutbox() Option { return func(c *config) { c.outbox = true } }

// OutboxEnabled 返回事务投递配置。
func (a *App) OutboxEnabled() bool { return a.cfg.outbox }

// ErrOutboxPending 表示授权已提交，尚未确认任务完成。请重试投递，不要重放业务写入。
var ErrOutboxPending = errors.New("rbac: outbox delivery not confirmed after commit")

type pending = delivery.Pending[core.Event]

type outboxRow struct {
	ID       string
	Payload  string
	Attempts uint64
}

func (a *App) mutate(ctx context.Context, fn func(context.Context) error) error {
	if !a.cfg.outbox || delivery.From[core.Event](ctx) != nil {
		return fn(ctx)
	}
	return a.ApplyMutation(ctx, delivery.Mutation{Apply: fn})
}

// ApplyMutation 仅用于内置模块。复用同一事务收集缓存同步和审计任务。
// 即便未启用 Outbox，组合操作也会先整体提交，再向外部投递。
func (a *App) ApplyMutation(ctx context.Context, op delivery.Mutation) error {
	tenant, _ := core.TenantFromContext(ctx)
	var work pending
	var task outboxRow
	err := repository.DeadlockRetry(func() error {
		work = pending{Tenant: tenant}
		task = outboxRow{}
		return a.cfg.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			inner := delivery.Attach(repository.WithTransaction(ctx, tx), &work)
			if err := op.Apply(inner); err != nil {
				return err
			}
			if !a.cfg.outbox {
				return nil
			}
			if op.SeedSubject != "" {
				work.Events = append(work.Events, core.NewEvent(core.EventAdminSeeded, core.AuthorizationContext{TenantID: tenant}, op.SeedSubject, nil))
			}
			if len(work.Events) == 0 && !work.Epoch && !work.Global && len(work.Subjects) == 0 {
				return nil
			}
			data, err := json.Marshal(&work)
			if err != nil {
				return err
			}
			task = outboxRow{ID: rand.Text(), Attempts: 1, Payload: string(data)}
			// 预留首次投递的租约。提交后进程退出时，其他实例可在租约到期后接手。
			return tx.Exec("INSERT INTO rbac_outbox (id,channel,payload,attempts,ready_at,created_at) VALUES (?,?,?,1,UTC_TIMESTAMP(3)+INTERVAL 30 SECOND,UTC_TIMESTAMP(3))", task.ID, a.channel, task.Payload).Error
		})
	})
	if err != nil {
		return err
	}
	if task.ID == "" {
		return a.deliver(ctx, work)
	}
	return a.finish(ctx, task, work)
}

func (a *App) deliver(ctx context.Context, work pending) error {
	ctx = core.ContextWithTenant(ctx, work.Tenant)
	var failures []error
	syncErr := a.authorizer.SyncSubjectVersions(ctx, work.Subjects)
	if work.Epoch {
		syncErr = errors.Join(syncErr, a.authorizer.SyncEpoch(ctx))
	}
	if work.Global {
		syncErr = errors.Join(syncErr, a.authorizer.SyncGlobalEpoch(ctx))
	}
	if syncErr != nil {
		failures = append(failures, fmt.Errorf("%w: %w", ErrInvalidationFailedAfterCommit, syncErr))
	}
	for _, event := range work.Events {
		deliver := a.events.Record
		if a.cfg.outbox {
			deliver = a.events.DeliverRequired
		}
		if err := deliver(ctx, event); err != nil {
			failures = append(failures, fmt.Errorf("%w: %w", ErrAuditFailedAfterCommit, err))
		}
	}
	return errors.Join(failures...)
}

// finish 不持有数据库锁执行外部 IO。attempts 是租约代次，旧工作者不能确认新租约。
func (a *App) finish(ctx context.Context, t outboxRow, work pending) error {
	err := a.deliver(ctx, work)
	db := a.cfg.db.WithContext(ctx)
	if err != nil {
		backoff := 1 << min(t.Attempts-1, 6)
		res := db.Exec("UPDATE rbac_outbox SET ready_at=UTC_TIMESTAMP(3)+INTERVAL ? SECOND WHERE id=? AND attempts=?", backoff, t.ID, t.Attempts)
		return errors.Join(ErrOutboxPending, err, res.Error)
	}
	res := db.Exec("DELETE FROM rbac_outbox WHERE id=? AND attempts=?", t.ID, t.Attempts)
	if res.Error != nil || res.RowsAffected != 1 {
		return errors.Join(ErrOutboxPending, res.Error)
	}
	return nil
}

// ProcessOutbox 处理当前缓存配置的到期任务，返回确认数和合并错误。
// 可并发运行，每次最多 1000 个。按至少一次投递，审计消费端必须支持幂等。
func (a *App) ProcessOutbox(ctx context.Context, limit int) (int, error) {
	if !a.cfg.outbox || limit < 1 || limit > 1000 {
		return 0, ErrInvalidOption
	}
	if t, _ := core.TenantFromContext(ctx); t != "" {
		return 0, ErrPlatformRequired
	}
	db := a.cfg.db.WithContext(ctx)
	var rows []outboxRow
	if err := db.Raw("SELECT id,attempts,payload FROM rbac_outbox WHERE channel=? AND ready_at<=UTC_TIMESTAMP(3) ORDER BY ready_at,id LIMIT ?", a.channel, limit).Scan(&rows).Error; err != nil {
		return 0, err
	}
	count := 0
	var failures []error
	for _, row := range rows {
		res := db.Exec("UPDATE rbac_outbox SET attempts=attempts+1,ready_at=UTC_TIMESTAMP(3)+INTERVAL 30 SECOND WHERE id=? AND attempts=? AND ready_at<=UTC_TIMESTAMP(3)", row.ID, row.Attempts)
		if res.Error != nil {
			failures = append(failures, res.Error)
			break
		}
		if res.RowsAffected != 1 {
			continue
		}
		row.Attempts++
		var work pending
		if err := json.Unmarshal([]byte(row.Payload), &work); err != nil {
			failures = append(failures, fmt.Errorf("rbac: decode task %s: %w", row.ID, err))
			continue
		}
		if err := a.finish(ctx, row, work); err != nil {
			failures = append(failures, fmt.Errorf("rbac: task %s: %w", row.ID, err))
			continue
		}
		count++
	}
	return count, errors.Join(failures...)
}

// OutboxStats 是当前投递通道的积压快照。
type OutboxStats struct {
	Pending     int64
	Ready       int64
	Oldest      *time.Time
	MaxAttempts uint64
}

// OutboxStatus 查询积压数量、到期任务数、最早创建时间和最大尝试次数。
func (a *App) OutboxStatus(ctx context.Context) (OutboxStats, error) {
	var stats OutboxStats
	if !a.cfg.outbox {
		return stats, ErrInvalidOption
	}
	if t, _ := core.TenantFromContext(ctx); t != "" {
		return stats, ErrPlatformRequired
	}
	err := a.cfg.db.WithContext(ctx).Raw("SELECT COUNT(*) AS pending, COUNT(IF(ready_at<=UTC_TIMESTAMP(3),1,NULL)) AS ready, MIN(created_at) AS oldest, COALESCE(MAX(attempts),0) AS max_attempts FROM rbac_outbox WHERE channel=?", a.channel).Scan(&stats).Error
	return stats, err
}
