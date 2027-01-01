package storage

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Column struct {
	Table    string `json:"table"`
	Name     string `json:"name"`
	DataType string `json:"data_type"`
	Nullable bool   `json:"nullable"`
	Default  string `json:"default,omitempty"`
}

type Index struct {
	Table      string `json:"table"`
	Name       string `json:"name"`
	Definition string `json:"definition"`
}

type SchemaReport struct {
	Database string   `json:"database"`
	Columns  []Column `json:"columns"`
	Indexes  []Index  `json:"indexes"`
}

func loadSchema(ctx context.Context, pool *pgxpool.Pool) (SchemaReport, error) {
	var report SchemaReport
	if err := pool.QueryRow(ctx, `SELECT current_database()`).Scan(&report.Database); err != nil {
		return SchemaReport{}, fmt.Errorf("read database name: %w", err)
	}

	rows, err := pool.Query(ctx, `
		SELECT table_name, column_name, data_type, is_nullable = 'YES', COALESCE(column_default, '(none)')
		FROM information_schema.columns
		WHERE table_schema = 'public'
		  AND table_name IN ('users', 'sessions', 'password_recovery_codes', 'projects', 'project_members', 'project_environments', 'project_environment_members', 'project_secrets', 'project_secret_history', 'project_secret_authorities', 'project_secret_devices', 'project_secret_device_packages', 'project_secret_read_nonces', 'secret_encryption_check', 'schema_migrations')
		ORDER BY table_name, ordinal_position`)
	if err != nil {
		return SchemaReport{}, fmt.Errorf("query columns: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var column Column
		if err := rows.Scan(&column.Table, &column.Name, &column.DataType, &column.Nullable, &column.Default); err != nil {
			return SchemaReport{}, fmt.Errorf("scan column: %w", err)
		}
		report.Columns = append(report.Columns, column)
	}
	if err := rows.Err(); err != nil {
		return SchemaReport{}, fmt.Errorf("iterate columns: %w", err)
	}
	rows.Close()

	indexRows, err := pool.Query(ctx, `
		SELECT tablename, indexname, indexdef
		FROM pg_indexes
		WHERE schemaname = 'public'
		  AND tablename IN ('users', 'sessions', 'password_recovery_codes', 'projects', 'project_members', 'project_environments', 'project_environment_members', 'project_secrets', 'project_secret_history', 'project_secret_authorities', 'project_secret_devices', 'project_secret_device_packages', 'project_secret_read_nonces', 'secret_encryption_check', 'schema_migrations')
		ORDER BY tablename, indexname`)
	if err != nil {
		return SchemaReport{}, fmt.Errorf("query indexes: %w", err)
	}
	defer indexRows.Close()

	for indexRows.Next() {
		var index Index
		if err := indexRows.Scan(&index.Table, &index.Name, &index.Definition); err != nil {
			return SchemaReport{}, fmt.Errorf("scan index: %w", err)
		}
		report.Indexes = append(report.Indexes, index)
	}
	if err := indexRows.Err(); err != nil {
		return SchemaReport{}, fmt.Errorf("iterate indexes: %w", err)
	}

	return report, nil
}
