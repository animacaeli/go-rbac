package rbac

import (
	"context"
	"errors"
	"fmt"

	"github.com/animacaeli/go-rbac/migrations"
)

// ErrSchemaMismatch 表示应用模块、迁移记录或隔离约束不一致。启动时应拒绝就绪。
var ErrSchemaMismatch = errors.New("rbac: incompatible database schema")

// CheckSchema 只读验证已配置模块的迁移及租户隔离依赖的实际结构。
// 生产环境集中执行迁移时，每个服务实例应在接流量前调用。
func (a *App) CheckSchema(ctx context.Context) error {
	db := a.cfg.db.WithContext(ctx)
	var applied []string
	if err := db.Raw("SELECT CONCAT(module, '/', version) FROM schema_migrations").Scan(&applied).Error; err != nil {
		return fmt.Errorf("rbac: read migrations: %w", err)
	}
	seen := make(map[string]bool, len(applied))
	for _, id := range applied {
		seen[id] = true
	}
	for _, m := range append(migrations.Core(), a.migrations...) {
		if !seen[m.ID()] {
			return fmt.Errorf("%w: missing %s", ErrSchemaMismatch, m.ID())
		}
	}
	if seen["outbox/0001"] {
		var incompatible bool
		if err := db.Raw("SELECT EXISTS(SELECT 1 FROM rbac_outbox WHERE channel <> ? OR ? = 0)", a.channel, a.cfg.outbox).Scan(&incompatible).Error; err != nil {
			return fmt.Errorf("%w: check outbox: %w", ErrSchemaMismatch, err)
		}
		if incompatible {
			return fmt.Errorf("%w: drain pending outbox work with the previous configuration", ErrSchemaMismatch)
		}
	}
	if seen["audit/0002"] {
		var valid int
		if err := db.Raw("SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name='rbac_audit_logs' AND index_name='uk_event_id' AND column_name='event_id' AND non_unique=0 AND sub_part IS NULL").Scan(&valid).Error; err != nil {
			return err
		}
		if valid != 1 {
			return fmt.Errorf("%w: missing audit event identity", ErrSchemaMismatch)
		}
	}
	_, tenantRepo := a.repos.Authorization.(interface{ GlobalSubjectIDs() bool })
	if seen["tenant/0001"] != a.tenantScope || tenantRepo != a.tenantScope {
		return fmt.Errorf("%w: tenant module and database mode disagree", ErrSchemaMismatch)
	}
	keys := map[string]string{"rbac_roles": "code", "rbac_user_roles": "subject_id,role_id", "rbac_user_grants": "subject_id,permission_id,active_flag"}
	tables := []string{"rbac_roles", "rbac_user_roles", "rbac_user_grants"}
	var columns []struct {
		TableName, ColumnName, CollationName, IsNullable string
		Width                                            int
	}
	if err := db.Raw("SELECT table_name,column_name,collation_name,is_nullable,character_maximum_length AS width FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name IN ? AND column_name IN ('tenant_id','subject_id')", tables).Scan(&columns).Error; err != nil {
		return err
	}
	var tenants, subjects int
	for _, c := range columns {
		if c.ColumnName == "tenant_id" {
			tenants++
			if c.Width != 64 || c.IsNullable != "NO" || c.CollationName != "utf8mb4_0900_ai_ci" {
				return fmt.Errorf("%w: %s.tenant_id", ErrSchemaMismatch, c.TableName)
			}
		} else if c.TableName != "rbac_roles" {
			subjects++
			if c.CollationName != "utf8mb4_0900_bin" || c.IsNullable != "NO" {
				return fmt.Errorf("%w: %s.subject_id", ErrSchemaMismatch, c.TableName)
			}
		}
	}
	if subjects != 2 || (a.tenantScope && tenants != len(tables)) || (!a.tenantScope && tenants != 0) {
		return fmt.Errorf("%w: identity columns", ErrSchemaMismatch)
	}
	var indexes []struct{ TableName, KeyColumns string }
	if err := db.Raw("SELECT table_name,GROUP_CONCAT(column_name ORDER BY seq_in_index) AS key_columns FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name IN ? AND non_unique=0 GROUP BY table_name,index_name HAVING COUNT(sub_part)=0", tables).Scan(&indexes).Error; err != nil {
		return err
	}
	for table, cols := range keys {
		found := false
		for _, idx := range indexes {
			if idx.TableName != table {
				continue
			}
			if a.tenantScope && idx.KeyColumns == cols {
				return fmt.Errorf("%w: legacy unique key on %s", ErrSchemaMismatch, table)
			}
			expected := cols
			if a.tenantScope {
				expected = "tenant_id," + cols
			}
			if idx.KeyColumns == expected {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%w: missing unique key on %s", ErrSchemaMismatch, table)
		}
	}
	return nil
}
