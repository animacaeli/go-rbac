package gormrepo

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/animacaeli/go-rbac/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AssignSubjectsTx 按角色串行化，分块读取已绑定主体。仅新绑定递增版本。
// 每块至多一次读取、一次关联写入和一次计数器写入，共享调用者的事务。
func AssignSubjectsTx(ctx context.Context, tx *gorm.DB, roleID uint64, subjectIDs []string, tenant *string) error {
	if err := LockRoles(tx, []uint64{roleID}, tenant); err != nil {
		return err
	}
	ids := slices.Clone(subjectIDs)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for chunk := range slices.Chunk(ids, 250) {
		q := tx.Model(&model.UserRole{}).Where("role_id = ? AND subject_id IN ?", roleID, chunk).Clauses(clause.Locking{Strength: "UPDATE"})
		if tenant != nil {
			q = q.Where("tenant_id = ?", *tenant)
		}
		var existing []string
		if err := q.Pluck("subject_id", &existing).Error; err != nil {
			return err
		}
		seen := make(map[string]bool, len(existing))
		for _, id := range existing {
			seen[id] = true
		}
		now := time.Now().UTC()
		columns, values := "subject_id,role_id,created_at", "(?,?,?),"
		if tenant != nil {
			columns += ",tenant_id"
			values = "(?,?,?,?),"
		}
		rows := make([]any, 0, 4*len(chunk))
		counters := make([]any, 0, len(chunk))
		for _, id := range chunk {
			if seen[id] {
				continue
			}
			rows = append(rows, id, roleID, now)
			if tenant != nil {
				rows = append(rows, *tenant)
			}
			counters = append(counters, subjectVersionKey(ctx, id))
		}
		n := len(counters)
		if n == 0 {
			continue
		}
		data := strings.TrimSuffix(strings.Repeat(values, n), ",")
		if err := tx.Exec("INSERT INTO rbac_user_roles ("+columns+") VALUES "+data, rows...).Error; err != nil {
			return err
		}
		data = strings.TrimSuffix(strings.Repeat("(?,1,UTC_TIMESTAMP(3)),", n), ",")
		if err := tx.Exec("INSERT INTO rbac_counters (k,v,updated_at) VALUES "+data+" ON DUPLICATE KEY UPDATE v=v+1,updated_at=UTC_TIMESTAMP(3)", counters...).Error; err != nil {
			return err
		}
	}
	return nil
}
