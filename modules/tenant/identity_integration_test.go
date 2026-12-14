package tenant_test

import (
	"github.com/animacaeli/go-rbac"
	rediscache "github.com/animacaeli/go-rbac/cache/redis"
	"github.com/animacaeli/go-rbac/model"
	"github.com/animacaeli/go-rbac/modules/audit"
	"github.com/animacaeli/go-rbac/modules/tenant"
	"github.com/redis/go-redis/v9"
)

func (s *IsolationSuite) TestRegressionAssignment_NormalizedTenant_UsesSameDomain() {
	// Arrange
	ctx := s.tenantCtx("acme")
	admin := s.ac("acme", "acme-admin")
	role, err := s.app.Roles().Create(ctx, admin, "review_case", "Review", "")
	s.Require().NoError(err)
	sameDomain := s.ac("ACME", "acme-admin")
	altCtx := s.tenantCtx(sameDomain.TenantID)
	_, err = s.app.Roles().Get(altCtx, role.ID)
	s.Require().NoError(err)
	s.Require().Equal(admin.Scope(), sameDomain.Scope())
	// Act
	err = s.app.UserRoles().Assign(altCtx, sameDomain, "review-user", role.ID)
	// Assert
	s.T().Logf("case-normalized role lookup succeeded, assignment error=%v", err)
	s.NoError(err)
}

func (s *MigrationContractSuite) TestCheckSchema_ModeAndActualIndex() {
	// Arrange
	plain, multi := s.newApp(false), s.newApp(true)
	s.Require().NoError(plain.Migrate(s.ctx))
	s.ErrorIs(multi.CheckSchema(s.ctx), rbac.ErrSchemaMismatch)
	// Act
	s.Require().NoError(multi.Migrate(s.ctx))
	// Assert
	s.ErrorIs(plain.CheckSchema(s.ctx), rbac.ErrSchemaMismatch)
	s.ErrorIs(plain.Migrate(s.ctx), rbac.ErrSchemaMismatch)
	s.Require().NoError(s.db.Exec("ALTER TABLE rbac_roles DROP INDEX uk_tenant_code").Error)
	s.ErrorIs(multi.CheckSchema(s.ctx), rbac.ErrSchemaMismatch)
}

func (s *IsolationSuite) TestLocalIDs_IsolatePreviouslyCachedPlatformIdentity() {
	// Arrange
	ac := s.ac("acme", "platform-admin")
	ok, err := s.app.Authorizer().HasPermission(s.ctx, ac, "user:list")
	s.Require().NoError(err)
	s.Require().True(ok)
	client := s.rdb
	if client == nil {
		client = redis.NewClient(&redis.Options{Addr: s.mr.Addr()})
		defer client.Close()
	}
	local, err := rbac.New(rbac.WithDB(s.app.DB()), rbac.WithCache(rediscache.New(client)), rbac.WithModules(tenant.New()))
	s.Require().NoError(err)
	// Act
	ok, err = local.Authorizer().HasPermission(s.ctx, ac, "user:list")
	// Assert
	s.NoError(err)
	s.False(ok)
	s.ErrorIs(local.SeedSuperAdmin(s.ctx, "platform-admin"), rbac.ErrPlatformRequired)
	s.ErrorIs(local.Permissions().SetStatus(s.ctx, ac, "order:export", model.PermissionStatusDisabled), rbac.ErrPlatformRequired)
}

func (s *IsolationSuite) TestGlobalAdministration_EnforcesIdentityAndRefreshesEveryTenant() {
	// Arrange
	ctx := s.tenantCtx("acme")
	local := s.ac("acme", "acme-admin")
	for _, t := range []string{"acme", "beta"} {
		ok, err := s.app.Authorizer().HasPermission(s.ctx, s.ac(t, "new-platform"), "user:list")
		s.Require().NoError(err)
		s.Require().False(ok)
	}
	// Act
	s.ErrorIs(s.app.Permissions().SetStatus(ctx, local, "user:list", model.PermissionStatusDisabled), rbac.ErrPlatformRequired)
	_, err := s.app.SyncPermissions(ctx)
	s.ErrorIs(err, rbac.ErrPlatformRequired)
	s.ErrorIs(s.app.SeedSuperAdmin(ctx, "new-platform"), rbac.ErrPlatformRequired)
	s.Require().NoError(s.app.SeedSuperAdmin(s.ctx, "new-platform"))
	// Assert
	for _, t := range []string{"acme", "beta"} {
		ok, err := s.app.Authorizer().HasPermission(s.ctx, s.ac(t, "new-platform"), "user:list")
		s.NoError(err)
		s.True(ok)
	}
}

func (s *IsolationSuite) TestNamespacedCache_DoesNotShareKeys() {
	// Arrange
	client := s.rdb
	if client == nil {
		client = redis.NewClient(&redis.Options{Addr: s.mr.Addr()})
		defer client.Close()
	}
	makeApp := func(name string) *rbac.App {
		a, err := rbac.New(rbac.WithDB(s.app.DB()), rbac.WithCache(rediscache.New(client)), rbac.WithCacheNamespace(name), rbac.WithModules(tenant.New()))
		s.Require().NoError(err)
		return a
	}
	a, b := makeApp("env-a"), makeApp("env-b")
	ac := s.ac("acme", "ns-check")
	// Act
	_, err := a.Authorizer().HasPermission(s.ctx, ac, "user:list")
	s.Require().NoError(err)
	d, err := b.CacheDiagnostics(s.ctx, ac)
	// Assert
	s.NoError(err)
	s.False(d.GlobalEpochExists)
	s.NotEmpty(s.cacheKeys("app:env-a:tenant-local:rbac:acme:subject:ns-check:perm:"))
}

func (s *IsolationSuite) TestTenantOutbox_BatchIsolationAndRollback() {
	// Arrange
	m := tenant.New()
	sink := audit.New()
	app, err := rbac.New(rbac.WithDB(s.db), rbac.WithModules(m, sink), rbac.WithOutbox())
	s.Require().NoError(err)
	s.Require().NoError(app.Migrate(s.ctx))
	s.T().Cleanup(func() {
		s.NoError(s.db.Exec("DROP TABLE IF EXISTS rbac_outbox").Error)
		s.NoError(s.db.Exec("DELETE FROM schema_migrations WHERE module='outbox'").Error)
	})
	ctx := s.tenantCtx("acme")
	admin := s.ac("acme", "acme-admin")
	role, err := app.Roles().Create(ctx, admin, "tenant_batch", "Batch", "")
	s.Require().NoError(err)
	// Act
	for range 2 {
		s.Require().NoError(app.UserRoles().AssignRoleToSubjects(ctx, admin, role.ID, []string{"tx-A", "tx-B", "tx-A"}))
	}
	// Assert
	actual, err := app.UserRoles().ListSubjects(ctx, role.ID)
	s.Require().NoError(err)
	s.ElementsMatch([]string{"tx-A", "tx-B"}, actual)
	logs, err := audit.NewQuery(sink).List(ctx, audit.Filter{Subject: role.Code})
	s.Require().NoError(err)
	s.Len(logs, 3)
	s.Require().NoError(s.db.Exec("DROP TABLE rbac_outbox").Error)
	s.Error(app.UserRoles().Assign(ctx, admin, "tx-C", role.ID))
	roles, err := app.UserRoles().ListRoles(ctx, "tx-C")
	s.NoError(err)
	s.Empty(roles)
	s.Error(m.SeedSuperAdminInTenant(s.ctx, "acme", "tx-C"))
	isAdmin, err := app.Authorizer().IsSuperAdministrator(ctx, s.ac("acme", "tx-C"))
	s.NoError(err)
	s.False(isAdmin)
}

func (s *IsolationSuite) TestMemberPaging_RestrictsRoleToTenant() {
	// Arrange
	ctx := s.tenantCtx("acme")
	admin := s.ac("acme", "acme-admin")
	role, err := s.app.Roles().Create(ctx, admin, "paged_team", "Team", "")
	s.Require().NoError(err)
	s.Require().NoError(s.app.UserRoles().AssignRoleToSubjects(ctx, admin, role.ID, []string{"page-2", "page-1"}))
	// Act
	first, err := s.app.UserRoles().ListSubjectsPage(ctx, role.ID, rbac.PageRequest{Limit: 1})
	s.Require().NoError(err)
	other, err := s.app.UserRoles().ListSubjectsPage(s.tenantCtx("beta"), role.ID, rbac.PageRequest{Limit: 1})
	// Assert
	s.NoError(err)
	s.True(first.HasMore)
	s.Equal([]string{"page-1"}, first.Items)
	s.Empty(other.Items)
	s.False(other.HasMore)
}

func (s *IsolationSuite) TestExplicitEmptyTenant_DeniesPlatformReads() {
	// Arrange
	empty := s.tenantCtx("")
	invalid := s.tenantCtx("!global")
	// Act
	_, err := s.app.Roles().List(empty, rbac.RoleFilter{})
	_, bad := s.app.UserRoles().ListRoles(invalid, "platform-admin")
	// Assert
	s.ErrorIs(err, rbac.ErrTenantRequired)
	s.ErrorIs(bad, rbac.ErrInvalidTenantID)
}
