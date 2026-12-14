package core

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/animacaeli/go-rbac/internal/repository"
	"github.com/animacaeli/go-rbac/model"
)

const maxPageSize = 1000

// ErrInvalidPage 表示页大小或偏移量超出允许范围。
var ErrInvalidPage = errors.New("rbac: invalid page size or offset")

// PageRequest 从 Offset 开始读取，Limit 为 0 时默认 100，最大 1000。
type PageRequest struct{ Offset, Limit int }

// Page 返回当前页和下一页位置。只有 HasMore 为真时才应继续查询。
// 各页独立读取，分页期间修改数据可能改变后续页的位置。
type Page[T any] struct {
	Items      []T
	HasMore    bool
	NextOffset int
}

func readPage[T any](p PageRequest, read func(repository.Window) ([]T, error)) (Page[T], error) {
	if p.Limit == 0 {
		p.Limit = 100
	}
	if p.Limit < 1 || p.Limit > maxPageSize || p.Offset < 0 || p.Offset > math.MaxInt-p.Limit {
		return Page[T]{}, ErrInvalidPage
	}
	items, err := read(repository.Window{Offset: p.Offset, Limit: p.Limit + 1})
	if err != nil {
		return Page[T]{}, err
	}
	if len(items) > p.Limit {
		return Page[T]{Items: items[:p.Limit:p.Limit], HasMore: true, NextOffset: p.Offset + p.Limit}, nil
	}
	return Page[T]{Items: items}, nil
}

// ListRolesPage 按角色 ID 升序分页查询主体角色，含停用角色。
func (s *UserRoleService) ListRolesPage(ctx context.Context, subjectID string, p PageRequest) (Page[model.Role], error) {
	if err := validateSubject(subjectID); err != nil {
		return Page[model.Role]{}, err
	}
	return readPage(p, func(w repository.Window) ([]model.Role, error) {
		return s.deps.UserRoles.ListRolesBySubject(ctx, subjectID, w)
	})
}

// ListSubjectsPage 按主体 ID 的二进制顺序分页查询角色成员。
func (s *UserRoleService) ListSubjectsPage(ctx context.Context, roleID uint64, p PageRequest) (Page[string], error) {
	return readPage(p, func(w repository.Window) ([]string, error) {
		return s.deps.UserRoles.SubjectIDsOfRole(ctx, roleID, w)
	})
}

// ListPage 按 ID 降序分页查询额外授权历史。
func (s *GrantService) ListPage(ctx context.Context, subjectID string, p PageRequest) (Page[model.UserGrant], error) {
	if err := validateSubject(subjectID); err != nil {
		return Page[model.UserGrant]{}, err
	}
	return readPage(p, func(w repository.Window) ([]model.UserGrant, error) {
		return s.deps.Grants.ListBySubject(ctx, subjectID, w)
	})
}

// ListActivePage 按 ID 降序分页查询未撤销且未过期的额外授权。
func (s *GrantService) ListActivePage(ctx context.Context, subjectID string, p PageRequest) (Page[model.UserGrant], error) {
	if err := validateSubject(subjectID); err != nil {
		return Page[model.UserGrant]{}, err
	}
	return readPage(p, func(w repository.Window) ([]model.UserGrant, error) {
		return s.deps.Grants.ListActiveBySubject(ctx, subjectID, time.Now().UTC(), w)
	})
}
