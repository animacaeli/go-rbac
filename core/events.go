package core

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/animacaeli/go-rbac/internal/delivery"
)

// EventType 是授权体系变更事件类型（§2.10）。审计模块是这些历史的唯一归属。
type EventType string

const (
	EventAdminSeeded            EventType = "admin.seeded"
	EventRoleCreated            EventType = "role.created"
	EventRoleUpdated            EventType = "role.updated"
	EventRoleDeleted            EventType = "role.deleted"
	EventRoleStatusChanged      EventType = "role.status_changed"
	EventRolePermissionsChanged EventType = "role.permissions_changed"
	EventUserRoleAssigned       EventType = "user_role.assigned"
	EventUserRoleRevoked        EventType = "user_role.revoked"
	EventUserGranted            EventType = "grant.created"
	EventGrantRevoked           EventType = "grant.revoked"
	EventPermissionsSynced      EventType = "permission.synced"
	EventPermissionStatusSet    EventType = "permission.status_set"
)

// Event 描述一次授权体系变更：操作人、目标对象、变更内容、时间（§2.10）。
// ID 是跨进程随机标识，Outbox 重投保留原值，
// 供审计消费端做幂等去重（同一重试产生不同 ID——重试产生新的历史记录
// 是文档化语义，见各服务方法注释）。
type Event struct {
	ID       string `json:"id"`
	Type     EventType
	Operator SubjectID
	TenantID string
	// Target 目标对象标识（角色 code、subject_id 等）。
	Target string
	// Detail 变更内容摘要（如权限码清单、状态前后值）。
	Detail map[string]string
	At     time.Time
}

// NewEvent 构造事件并填充时间与唯一 ID。
func NewEvent(t EventType, operator AuthorizationContext, target string, detail map[string]string) Event {
	return Event{
		ID:       rand.Text(),
		Type:     t,
		Operator: operator.SubjectID,
		TenantID: operator.TenantID,
		Target:   target,
		Detail:   detail,
		At:       time.Now().UTC(),
	}
}

// EventSink 消费授权变更事件（Audit 模块实现；业务项目也可自行注入）。
type EventSink interface {
	RecordEvent(ctx context.Context, e Event) error
}

// NoopEventSink 丢弃全部事件（未配置审计时的默认形态）。
type NoopEventSink struct{}

// RecordEvent 无操作。
func (NoopEventSink) RecordEvent(context.Context, Event) error { return nil }

// EventBus 分发授权变更。开启事务收集时，事件与缓存同步在提交后分别执行。
// Audit 模块在注册时通过 rbac.App.SetEventSink 注入实现。
//
// 投递失败会向上传播。只有启用 Outbox 时，未确认的任务才会持久保留。
type EventBus struct {
	mu   sync.RWMutex
	sink EventSink
}

// NewEventBus 创建未配置 sink 的事件总线（事件被丢弃）。
func NewEventBus() *EventBus {
	return &EventBus{sink: NoopEventSink{}}
}

// SetSink 替换事件实现。
func (b *EventBus) SetSink(sink EventSink) {
	if sink == nil {
		sink = NoopEventSink{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sink = sink
}

// Configured 判断是否有可接收持久化事件的消费者。
func (b *EventBus) Configured() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	switch b.sink.(type) {
	case nil, NoopEventSink, *NoopEventSink:
		return false
	}
	return true
}

// DeliverRequired 以同一份消费者快照检查并发送，避免运行期切换为空消费者时误确认。
func (b *EventBus) DeliverRequired(ctx context.Context, e Event) error {
	b.mu.RLock()
	sink := b.sink
	b.mu.RUnlock()
	switch sink.(type) {
	case nil, NoopEventSink, *NoopEventSink:
		return errors.New("rbac: missing event sink")
	}
	return sink.RecordEvent(ctx, e)
}

// Record 分发事件。
func (b *EventBus) Record(ctx context.Context, e Event) error {
	if pending := delivery.From[Event](ctx); pending != nil {
		pending.Events = append(pending.Events, e)
		return nil
	}
	b.mu.RLock()
	sink := b.sink
	b.mu.RUnlock()
	return sink.RecordEvent(ctx, e)
}
