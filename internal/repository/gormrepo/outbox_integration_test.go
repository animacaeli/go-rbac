package gormrepo_test

import (
	"errors"
	"fmt"
	"sync"

	"github.com/animacaeli/go-rbac"
	"github.com/animacaeli/go-rbac/core"
	"github.com/animacaeli/go-rbac/model"
	"github.com/animacaeli/go-rbac/modules/audit"
	"github.com/animacaeli/go-rbac/test/mocks/cache"
	"github.com/animacaeli/go-rbac/test/mocks/core"
	"github.com/stretchr/testify/mock"
)

func (s *IntegrationSuite) outboxApp(opts ...rbac.Option) *rbac.App {
	a, err := rbac.New(append([]rbac.Option{rbac.WithDB(s.db), rbac.WithOutbox()}, opts...)...)
	s.Require().NoError(err)
	s.Require().NoError(a.Migrate(s.ctx))
	s.T().Cleanup(func() {
		s.NoError(s.db.Exec("DROP TABLE IF EXISTS rbac_outbox").Error)
		s.NoError(s.db.Exec("DELETE FROM schema_migrations WHERE module='outbox'").Error)
	})
	return a
}

func (s *IntegrationSuite) TestOutbox_RejectsMissingOrLossySink() {
	// Arrange
	for _, opts := range [][]rbac.Option{nil, {rbac.WithModules(audit.New(audit.WithLogOnly()))}} {
		// Act
		_, err := rbac.New(append([]rbac.Option{rbac.WithDB(s.db), rbac.WithOutbox()}, opts...)...)
		// Assert
		s.ErrorIs(err, rbac.ErrInvalidOption)
	}
}

func (s *IntegrationSuite) TestOutbox_InsertFailureRollsBackAuthorizationAndVersion() {
	// Arrange
	a := s.outboxApp(rbac.WithModules(audit.New()))
	admin := core.AuthorizationContext{SubjectID: "root-admin"}
	role, err := a.Roles().Create(s.ctx, admin, "atomic_write", "Atomic", "")
	s.Require().NoError(err)
	s.Require().NoError(s.db.Exec("DROP TABLE rbac_outbox").Error)
	// Act
	err = a.UserRoles().Assign(s.ctx, admin, "rolled-back", role.ID)
	// Assert
	s.Require().Error(err)
	s.NotErrorIs(err, rbac.ErrOutboxPending)
	roles, err := a.UserRoles().ListRoles(s.ctx, "rolled-back")
	s.NoError(err)
	s.Empty(roles)
	v, err := s.repos.Counters.Get(s.ctx, "default:subject:rolled-back:version")
	s.NoError(err)
	s.Zero(v)
}

func (s *IntegrationSuite) TestOutbox_RestartAndConcurrentWorkers() {
	// Arrange
	sink := coremocks.NewMockEventSink(s.T())
	var eventID string
	sink.On("RecordEvent", mock.Anything, mock.Anything).Run(func(args mock.Arguments) { eventID = args.Get(1).(core.Event).ID }).Return(errors.New("audit unavailable")).Once()
	a := s.outboxApp(rbac.WithEventSink(sink))
	_, err := a.Roles().Create(s.ctx, core.AuthorizationContext{SubjectID: "root-admin"}, "worker_retry", "Retry", "")
	s.Require().ErrorIs(err, rbac.ErrAuditFailedAfterCommit)
	s.Require().ErrorIs(err, rbac.ErrOutboxPending)
	s.NotEmpty(eventID)
	stats, err := a.OutboxStatus(s.ctx)
	s.Require().NoError(err)
	s.Equal(int64(1), stats.Pending)
	s.NotNil(stats.Oldest)
	s.Equal(uint64(1), stats.MaxAttempts)
	s.ErrorIs(s.app.CheckSchema(s.ctx), rbac.ErrSchemaMismatch)
	drifted, err := rbac.New(rbac.WithDB(s.db), rbac.WithCacheNamespace("other"), rbac.WithOutbox(), rbac.WithModules(audit.New()))
	s.Require().NoError(err)
	s.ErrorIs(drifted.CheckSchema(s.ctx), rbac.ErrSchemaMismatch)
	m := audit.New()
	restarted := s.outboxApp(rbac.WithModules(m))
	s.Require().NoError(s.db.Exec("UPDATE rbac_outbox SET ready_at=UTC_TIMESTAMP(3)").Error)
	// Act
	var counts [4]int
	var errs [4]error
	var wg sync.WaitGroup
	for i := range counts {
		wg.Go(func() { counts[i], errs[i] = restarted.ProcessOutbox(s.ctx, 10) })
	}
	wg.Wait()
	// Assert
	total := 0
	for i, n := range counts {
		s.NoError(errs[i])
		total += n
	}
	s.Equal(1, total)
	logs, err := audit.NewQuery(m).List(s.ctx, audit.Filter{Subject: "worker_retry"})
	s.Require().NoError(err)
	s.Require().Len(logs, 1)
	s.Equal(&eventID, logs[0].EventID)
	stats, err = restarted.OutboxStatus(s.ctx)
	s.NoError(err)
	s.Zero(stats.Pending)
}

func (s *IntegrationSuite) TestOutbox_PartialDeliveryResyncDoesNotDuplicateAudit() {
	// Arrange
	c := cachemocks.NewMockPermissionCache(s.T())
	c.On("SetIntMax", mock.Anything, "rbac:default:epoch", mock.Anything).Return(errors.New("redis down")).Once()
	c.On("Delete", mock.Anything, "rbac:default:epoch").Return(errors.New("redis down")).Once()
	c.On("SetIntMax", mock.Anything, "rbac:default:epoch", mock.Anything).Return(nil).Once()
	m := audit.New()
	a := s.outboxApp(rbac.WithCache(c), rbac.WithModules(m))
	admin := core.AuthorizationContext{SubjectID: "root-admin"}
	role, err := a.Roles().Create(s.ctx, admin, "resync_once", "Resync", "")
	s.Require().NoError(err)
	// Act
	err = a.Roles().SetStatus(s.ctx, admin, role.ID, model.RoleStatusDisabled)
	s.Require().ErrorIs(err, rbac.ErrInvalidationFailedAfterCommit)
	s.Require().ErrorIs(err, rbac.ErrOutboxPending)
	s.Require().NoError(s.db.Exec("UPDATE rbac_outbox SET ready_at=UTC_TIMESTAMP(3)").Error)
	n, err := a.ProcessOutbox(s.ctx, 10)
	// Assert
	s.Require().NoError(err)
	s.Equal(1, n)
	logs, err := audit.NewQuery(m).List(s.ctx, audit.Filter{Subject: role.Code, Type: string(core.EventRoleStatusChanged)})
	s.NoError(err)
	s.Len(logs, 1)
}

func (s *IntegrationSuite) TestBatchAssignment_ChunksOnlyBumpNewSubjects() {
	// Arrange
	admin := core.AuthorizationContext{SubjectID: "root-admin"}
	role, err := s.app.Roles().Create(s.ctx, admin, "batch_chunks", "Batch", "")
	s.Require().NoError(err)
	ids := []string{"Batch", "batch", "Batch"}
	for i := range 501 {
		ids = append(ids, fmt.Sprintf("chunk-%04d", i))
	}
	// Act
	for range 2 {
		s.Require().NoError(s.app.UserRoles().AssignRoleToSubjects(s.ctx, admin, role.ID, ids))
	}
	// Assert
	actual, err := s.app.UserRoles().ListSubjects(s.ctx, role.ID)
	s.NoError(err)
	s.Len(actual, 503)
	for _, id := range []string{"Batch", "batch", "chunk-0250", "chunk-0500"} {
		v, err := s.repos.Counters.Get(s.ctx, "default:subject:"+id+":version")
		s.NoError(err)
		s.Equal(int64(1), v)
	}
}
