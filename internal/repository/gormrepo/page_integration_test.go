package gormrepo_test

import (
	"fmt"
	"slices"

	"github.com/animacaeli/go-rbac"
	"github.com/animacaeli/go-rbac/core"
)

func (s *IntegrationSuite) TestMemberPages_CrossThousandBoundary() {
	// Arrange
	admin := core.AuthorizationContext{SubjectID: "root-admin"}
	role, err := s.app.Roles().Create(s.ctx, admin, "paged_members", "Members", "")
	s.Require().NoError(err)
	ids := make([]string, 1003)
	for i := range ids {
		ids[i] = fmt.Sprintf("page-%04d", i)
	}
	slices.Reverse(ids)
	s.Require().NoError(s.app.UserRoles().AssignRoleToSubjects(s.ctx, admin, role.ID, ids))
	// Act
	first, err := s.app.UserRoles().ListSubjectsPage(s.ctx, role.ID, rbac.PageRequest{Limit: 1000})
	s.Require().NoError(err)
	second, err := s.app.UserRoles().ListSubjectsPage(s.ctx, role.ID, rbac.PageRequest{Offset: first.NextOffset})
	s.Require().NoError(err)
	// Assert
	s.True(first.HasMore)
	s.Equal(1000, first.NextOffset)
	s.False(second.HasMore)
	s.Len(second.Items, 3)
	slices.Sort(ids)
	s.Equal(ids, append(first.Items, second.Items...))
	rolePage, err := s.app.UserRoles().ListRolesPage(s.ctx, ids[0], rbac.PageRequest{})
	s.Require().NoError(err)
	s.Require().Len(rolePage.Items, 1)
	s.Equal(role.ID, rolePage.Items[0].ID)
}

func (s *IntegrationSuite) TestGrantPages_DistinguishHistoryAndActive() {
	// Arrange
	admin := core.AuthorizationContext{SubjectID: "root-admin"}
	const target = "paged-grants"
	s.Require().NoError(s.app.Grants().Grant(s.ctx, admin, target, "user:list", nil, "first"))
	s.Require().NoError(s.app.Grants().Grant(s.ctx, admin, target, "order:export", nil, "second"))
	s.Require().NoError(s.app.Grants().Revoke(s.ctx, admin, target, "user:list"))
	// Act
	p, err := s.app.Grants().ListPage(s.ctx, target, rbac.PageRequest{Limit: 1})
	s.Require().NoError(err)
	next, err := s.app.Grants().ListPage(s.ctx, target, rbac.PageRequest{Limit: 1, Offset: p.NextOffset})
	s.Require().NoError(err)
	active, err := s.app.Grants().ListActivePage(s.ctx, target, rbac.PageRequest{})
	// Assert
	s.Require().NoError(err)
	s.True(p.HasMore)
	s.False(next.HasMore)
	s.Require().Len(active.Items, 1)
	s.Require().Len(p.Items, 1)
	s.Require().Len(next.Items, 1)
	s.Equal(p.Items[0].ID, active.Items[0].ID)
	s.Greater(p.Items[0].ID, next.Items[0].ID)
}
