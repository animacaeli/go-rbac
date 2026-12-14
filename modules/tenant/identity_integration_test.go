package tenant_test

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
