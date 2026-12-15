package sqlite

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sseaan/powguard/internal/security/secretbox"
	"github.com/sseaan/powguard/internal/store/model"
)

// Backup 用 VACUUM INTO 生成一致性快照。只发布已完成的文件，不覆盖已有备份。
func Backup(db *sql.DB, destPath string) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("sqlite: 创建备份目录：%w", err)
	}
	f, err := os.CreateTemp(dir, ".powguard-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := db.Exec("VACUUM INTO ?", f.Name()); err != nil {
		return fmt.Errorf("sqlite: VACUUM INTO 失败：%w", err)
	}
	// 同目录硬链接原子发布，目标已存在时 Link 会失败。
	if err := os.Link(f.Name(), destPath); err != nil {
		return fmt.Errorf("sqlite: 发布备份失败：%w", err)
	}
	return nil
}

// RotationResult 描述 master key 轮换结果。
type RotationResult struct {
	Sites   int // 处理的站点数
	Secrets int // 重新加密的密文条数
}

type encryptedField struct {
	siteID                  int64
	slug, field, ciphertext string
}

// 仅使用自 0001 起就存在的列，含软删除站点。孤立密文的 NULL slug 必须让 Scan 失败。
func readFields(q interface {
	Query(string, ...any) (*sql.Rows, error)
}) ([]encryptedField, error) {
	rows, err := q.Query(`SELECT k.site_id, s.slug, k.field, k.ciphertext
		FROM site_secrets k LEFT JOIN sites s ON s.id=k.site_id ORDER BY k.site_id,k.field`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var fields []encryptedField
	for rows.Next() {
		var f encryptedField
		if err := rows.Scan(&f.siteID, &f.slug, &f.field, &f.ciphertext); err != nil {
			return nil, err
		}
		fields = append(fields, f)
	}
	return fields, rows.Err()
}

// RotateMasterKey 必须停服后执行，读取和更新全部在同一事务内完成。
func RotateMasterKey(db *sql.DB, oldBox, newBox *secretbox.Box) (RotationResult, error) {
	var res RotationResult
	tx, err := db.Begin()
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	fields, err := readFields(tx)
	if err != nil {
		return res, err
	}
	touched := map[int64]bool{}
	for _, f := range fields {
		ct, err := secretbox.Reencrypt(oldBox, newBox, f.ciphertext, f.slug, f.field)
		if err != nil {
			return res, fmt.Errorf("sqlite: 站点 %s 字段 %s 重新加密失败: %w", f.slug, f.field, err)
		}
		result, err := tx.Exec(`UPDATE site_secrets SET ciphertext=?, rotated_at=? WHERE site_id=? AND field=?`, ct, model.NowMs(), f.siteID, f.field)
		if err != nil {
			return res, err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return res, fmt.Errorf("sqlite: 站点 %s 字段 %s 更新失败", f.slug, f.field)
		}
		touched[f.siteID] = true
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	return RotationResult{Sites: len(touched), Secrets: len(fields)}, nil
}

// VerifyAllSecrets 校验全部已有密文，包括软删除站点。
func VerifyAllSecrets(db *sql.DB, box *secretbox.Box) error {
	fields, err := readFields(db)
	if err != nil {
		return err
	}
	for _, f := range fields {
		if _, err := box.Open(f.ciphertext, f.slug, f.field); err != nil {
			return fmt.Errorf("sqlite: 站点 %s 字段 %s 无法解密：%w", f.slug, f.field, err)
		}
	}
	return nil
}
