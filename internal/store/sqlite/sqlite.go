// Package sqlite 是 powguard 的持久层（modernc.org/sqlite 纯 Go 驱动，CGO-free）。
package sqlite

import (
	"database/sql"
	"embed"
	"fmt"
	"net/url"

	_ "modernc.org/sqlite" // 纯 Go 驱动注册 "sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Open 仅供服务初始化使用，可以建库并执行迁移。
func Open(path string) (*sql.DB, error) {
	return open(path, "rwc", migrate)
}

// OpenExisting 只允许在已有的 powguard 库上执行写操作，不自动迁移。
func OpenExisting(path string) (*sql.DB, error) {
	return open(path, "rw", validateSchema)
}

// OpenExistingReadOnly 用于在线备份与校验，保留 WAL 中已提交的数据。
func OpenExistingReadOnly(path string) (*sql.DB, error) {
	return open(path, "ro", validateSchema)
}

func open(path, mode string, initialize func(*sql.DB) error) (*sql.DB, error) {
	dsn := "file:" + url.PathEscape(path) + "?mode=" + mode +
		"&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	if mode == "rwc" {
		dsn += "&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(4)
	if err := initialize(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: %s: %w", path, err)
	}
	return db, nil
}

// 运维命令支持 0001 和 0002。检查完整迁移前缀和业务表，拒绝空文件、
// 其他应用的数据库及未知的未来版本。无业务数据的已初始化库仍然有效。
func validateSchema(db *sql.DB) error {
	var versions string
	if err := db.QueryRow(`SELECT coalesce(group_concat(version), '') FROM
		(SELECT version FROM schema_migrations ORDER BY version)`).Scan(&versions); err != nil {
		return fmt.Errorf("读取迁移记录失败: %w", err)
	}
	if versions != "1" && versions != "1,2" {
		return fmt.Errorf("不支持的迁移记录 %q", versions)
	}
	columns := "sites.id, sites.slug, sites.deleted, site_secrets.site_id, site_secrets.field, site_secrets.ciphertext, admin_sessions.token_hash, events.ts, settings.key"
	if versions == "1,2" {
		columns += ", sites.protocol"
	}
	rows, err := db.Query(`SELECT ` + columns + ` FROM sites, site_secrets, admin_sessions, events, settings LIMIT 0`)
	if err != nil {
		return fmt.Errorf("powguard 表结构不完整: %w", err)
	}
	return rows.Close()
}
