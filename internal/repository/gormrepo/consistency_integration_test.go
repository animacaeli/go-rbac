package gormrepo_test

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/animacaeli/go-rbac"
	"github.com/animacaeli/go-rbac/core"
	"github.com/animacaeli/go-rbac/model"
	"github.com/animacaeli/go-rbac/modules/audit"
	"github.com/animacaeli/go-rbac/modules/menu"
	"github.com/animacaeli/go-rbac/test/mocks/cache"
	"github.com/stretchr/testify/mock"
	"gorm.io/gorm"
)

func (s *IntegrationSuite) TestRegressionReplace_ConcurrentEdits_OneCompleteSet() {
	// Arrange
	admin := core.AuthorizationContext{SubjectID: "root-admin"}
	role, err := s.app.Roles().Create(s.ctx, admin, "review_replace", "Review", "")
	s.Require().NoError(err)
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	var reads atomic.Int32
	ready := make(chan struct{})
	const hook = "review:readbarrier"
	query := s.db.Callback().Query()
	s.Require().NoError(query.After("gorm:query").Register(hook, func(tx *gorm.DB) {
		if tx.Statement.Table != "rbac_role_permissions" {
			return
		}
		if reads.Add(1) == 2 {
			close(ready)
		}
		select {
		case <-ready:
		case <-time.After(250 * time.Millisecond):
		}
	}))
	defer query.Remove(hook)
	done := make(chan error, 2)
	// Act
	for _, code := range []string{"user:list", "order:export"} {
		go func() { done <- s.app.Roles().SetPermissions(ctx, admin, role.ID, []string{code}) }()
	}
	first, second := <-done, <-done
	// Assert
	s.Require().NoError(first)
	s.Require().NoError(second)
	s.Require().GreaterOrEqual(reads.Load(), int32(2))
	perms, err := s.app.Roles().PermissionsOfRole(ctx, role.ID)
	s.Require().NoError(err)
	s.T().Logf("two complete replacements each of size 1 committed, final row count %d", len(perms))
	s.Len(perms, 1)
}

func (s *IntegrationSuite) TestRegressionGrant_DisabledPermission_RevocationRecorded() {
	// Arrange
	admin := core.AuthorizationContext{SubjectID: "root-admin"}
	const code = "user:delete"
	const id = "review-grant"
	s.Require().NoError(s.app.Grants().Grant(s.ctx, admin, id, code, nil, "review"))
	s.Require().NoError(s.app.Permissions().SetStatus(s.ctx, admin, code, model.PermissionStatusDisabled))
	defer s.app.Permissions().SetStatus(s.ctx, admin, code, model.PermissionStatusEnabled)
	// Act
	revokeErr := s.app.Grants().Revoke(s.ctx, admin, id, code)
	history, err := s.app.Grants().List(s.ctx, id)
	// Assert
	s.Require().NoError(err)
	s.Require().Len(history, 1)
	s.T().Logf("revoke=%v, revoked_at recorded=%v", revokeErr, history[0].RevokedAt != nil)
	s.NoError(revokeErr)
	s.NotNil(history[0].RevokedAt)
}

func (s *IntegrationSuite) TestRegressionMenu_SingleConnection_Declares() {
	// Arrange
	db, err := s.db.DB()
	s.Require().NoError(err)
	before := db.Stats()
	db.SetMaxOpenConns(1)
	defer db.SetMaxOpenConns(before.MaxOpenConnections)
	ctx, cancel := context.WithTimeout(s.ctx, time.Second)
	defer cancel()
	it := menu.Item{Code: "review", Name: "Review", Type: menu.TypePage, Permissions: []string{"user:list"}}
	// Act
	err = s.menuM.Declare(ctx, it)
	// Assert
	s.T().Logf("single connection: err=%v, waits=%d", err, db.Stats().WaitCount-before.WaitCount)
	s.NoError(err)
}

func (s *IntegrationSuite) TestRegressionStatus_SyncFailure_RetryCompletesSyncAndAudit() {
	// Arrange
	admin := core.AuthorizationContext{SubjectID: "root-admin"}
	c := cachemocks.NewMockPermissionCache(s.T())
	c.On("SetIntMax", mock.Anything, mock.Anything, mock.Anything).Return(errors.New("sync unavailable")).Once()
	c.On("Delete", mock.Anything, mock.Anything).Return(errors.New("sync unavailable")).Once()
	var retried bool
	c.On("SetIntMax", mock.Anything, mock.Anything, mock.Anything).Run(func(mock.Arguments) { retried = true }).Return(nil).Maybe()
	m := audit.New()
	a, err := rbac.New(rbac.WithDB(s.db), rbac.WithCache(c), rbac.WithModules(m))
	s.Require().NoError(err)
	role, err := a.Roles().Create(s.ctx, admin, "review_status", "Review", "")
	s.Require().NoError(err)
	// Act
	err1 := a.Roles().SetStatus(s.ctx, admin, role.ID, model.RoleStatusDisabled)
	err2 := a.Roles().SetStatus(s.ctx, admin, role.ID, model.RoleStatusDisabled)
	updated, err := a.Roles().Get(s.ctx, role.ID)
	// Assert
	s.Require().NoError(err)
	s.Require().ErrorIs(err1, core.ErrInvalidationFailedAfterCommit)
	s.Require().NoError(err2)
	s.Require().Equal(model.RoleStatusDisabled, updated.Status)
	filter := audit.Filter{Subject: role.Code, Type: string(core.EventRoleStatusChanged)}
	events, err := audit.NewQuery(m).List(s.ctx, filter)
	s.Require().NoError(err)
	s.T().Logf("status committed, retry error=%v, retried sync=%v, status events=%d", err2, retried, len(events))
	s.True(retried)
	s.Len(events, 1)
}
