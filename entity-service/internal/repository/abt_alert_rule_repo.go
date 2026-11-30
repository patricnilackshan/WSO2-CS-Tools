// Copyright (c) 2026 WSO2 LLC. (https://www.wso2.com).
//
// WSO2 LLC. licenses this file to you under the Apache License,
// Version 2.0 (the "License"); you may not use this file except
// in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wso2-open-operations/cs-tools/entity-service/internal/domain"
)

// ABTAlertRuleRepository stores ABT case alert spaces (migration 0311). It
// checks nothing about who may do what: ABTAlertRuleService does.
type ABTAlertRuleRepository interface {
	// ABTTeams are the CRE ABTs (teams of type cre-abt) that have a key.
	ABTTeams(ctx context.Context) ([]domain.ABTAlertTeam, error)
	ListRules(ctx context.Context) ([]ABTAlertRuleRow, error)
	GetRule(ctx context.Context, id string) (*ABTAlertRuleRow, error)
	// CreateRule saves a space with its webhook in one transaction and
	// returns its id.
	CreateRule(ctx context.Context, actor string, w ABTAlertRuleWrite, webhookURL, hint string) (string, error)
	// UpdateRule replaces the space's fields, and its webhook URL when one is
	// given, in one transaction; found is false when there is no such space.
	UpdateRule(ctx context.Context, actor, id string, w ABTAlertRuleWrite, webhookURL, hint string) (found bool, err error)
	DeleteRule(ctx context.Context, actor, id string) (found bool, err error)
	// Webhook is the space's URL, "" when it has none.
	Webhook(ctx context.Context, id string) (string, error)
	// Webhooks are every space's URL by id.
	Webhooks(ctx context.Context) (map[string]string, error)
	// ClaimTest marks a test as sent at `at` unless one was sent after
	// notBefore; one statement decides, so two clicks cannot both pass.
	ClaimTest(ctx context.Context, actor, id string, at, notBefore time.Time) (bool, error)
	RecordTest(ctx context.Context, actor, id, status string, at time.Time) error
}

// ABTAlertRuleRow is a stored space. Nullable columns are pointers.
type ABTAlertRuleRow struct {
	ID             string
	TeamKey        string // "" for every ABT
	TeamName       string
	Options        []domain.ABTAlertOption
	WebhookHint    *string
	WebhookSetAt   *time.Time
	WebhookSetBy   *string
	LastTestAt     *time.Time
	LastTestStatus *string
	UpdatedBy      string
	UpdatedOn      time.Time
}

// ABTAlertRuleWrite is a space's settable fields, already validated.
type ABTAlertRuleWrite struct {
	TeamKey string // "" for every ABT
	Options []domain.ABTAlertOption
}

type abtAlertRuleRepository struct{ db *pgxpool.Pool }

// NewABTAlertRuleRepository constructs an ABTAlertRuleRepository over the pool.
func NewABTAlertRuleRepository(db *pgxpool.Pool) ABTAlertRuleRepository {
	return &abtAlertRuleRepository{db: db}
}

// inTx runs fn in one transaction that names the person for both audit logs,
// app.audit_actor for the field-level log (0295) and app.actor for the Team
// Schedule's.
func (r *abtAlertRuleRepository) inTx(ctx context.Context, actor string, fn func(pgx.Tx) error) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin abt alert rule change: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.audit_actor', $1, true), set_config('app.actor', $1, true)`, actor); err != nil {
		return fmt.Errorf("name the actor for the audit log: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit abt alert rule change: %w", err)
	}
	return nil
}

func (r *abtAlertRuleRepository) ABTTeams(ctx context.Context) ([]domain.ABTAlertTeam, error) {
	rows, err := r.db.Query(ctx, `
		SELECT key, COALESCE(NULLIF(btrim(name), ''), key)
		  FROM team
		 WHERE key IS NOT NULL AND lower(type) = 'cre-abt'
		 ORDER BY lower(COALESCE(NULLIF(btrim(name), ''), key)), key`)
	if err != nil {
		return nil, fmt.Errorf("list cre abts: %w", err)
	}
	defer rows.Close()
	var out []domain.ABTAlertTeam
	for rows.Next() {
		var t domain.ABTAlertTeam
		if err := rows.Scan(&t.Key, &t.Name); err != nil {
			return nil, fmt.Errorf("scan cre abt: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// abtAlertRuleSelect reads a space with its ABT's name and its options as a
// JSON array in domain.ABTAlertKinds order ($1 in every query that uses it).
const abtAlertRuleSelect = `
	SELECT r.id::text, COALESCE(r.team_key, ''),
	       COALESCE(NULLIF(btrim(t.name), ''), r.team_key, ''),
	       COALESCE((SELECT json_agg(json_build_object('kind', o.kind, 'severities', o.severities, 'slaLevels', o.sla_levels)
	                                 ORDER BY array_position($1::text[], o.kind))
	                   FROM abt_alert_rule_option o WHERE o.rule_id = r.id), '[]'),
	       r.webhook_hint, r.webhook_set_at, r.webhook_set_by,
	       r.last_test_at, r.last_test_status, r.updated_by, r.updated_on
	  FROM abt_alert_rule r
	  LEFT JOIN team t ON t.key = r.team_key`

func scanABTAlertRule(row pgx.Row) (ABTAlertRuleRow, error) {
	var v ABTAlertRuleRow
	var options []byte
	if err := row.Scan(&v.ID, &v.TeamKey, &v.TeamName, &options, &v.WebhookHint, &v.WebhookSetAt, &v.WebhookSetBy,
		&v.LastTestAt, &v.LastTestStatus, &v.UpdatedBy, &v.UpdatedOn); err != nil {
		return v, err
	}
	if err := json.Unmarshal(options, &v.Options); err != nil {
		return v, fmt.Errorf("decode abt alert rule options: %w", err)
	}
	return v, nil
}

// replaceABTAlertOptions makes the space's options exactly opts. Unchanged
// options are not rewritten, so the audit log records only real changes.
func replaceABTAlertOptions(ctx context.Context, tx pgx.Tx, id string, opts []domain.ABTAlertOption) error {
	kinds := make([]string, 0, len(opts))
	for _, o := range opts {
		kinds = append(kinds, o.Kind)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM abt_alert_rule_option WHERE rule_id = $1::uuid AND NOT (kind = ANY($2::text[]))`, id, kinds); err != nil {
		return fmt.Errorf("remove abt alert rule options: %w", err)
	}
	for _, o := range opts {
		if _, err := tx.Exec(ctx, `
			INSERT INTO abt_alert_rule_option (rule_id, kind, severities, sla_levels)
			VALUES ($1::uuid, $2, $3, $4)
			ON CONFLICT (rule_id, kind) DO UPDATE
			   SET severities = EXCLUDED.severities, sla_levels = EXCLUDED.sla_levels
			 WHERE (abt_alert_rule_option.severities, abt_alert_rule_option.sla_levels)
			       IS DISTINCT FROM (EXCLUDED.severities, EXCLUDED.sla_levels)`,
			id, o.Kind, nonNil(o.Severities), nonNilInts(o.SLALevels)); err != nil {
			return fmt.Errorf("save abt alert rule option: %w", err)
		}
	}
	return nil
}

func nonNilInts(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}

func (r *abtAlertRuleRepository) ListRules(ctx context.Context) ([]ABTAlertRuleRow, error) {
	rows, err := r.db.Query(ctx, abtAlertRuleSelect+` ORDER BY r.team_key IS NOT NULL, lower(COALESCE(t.name, r.team_key, '')), r.created_on, r.id`, domain.ABTAlertKinds)
	if err != nil {
		return nil, fmt.Errorf("list abt alert rules: %w", err)
	}
	defer rows.Close()
	var out []ABTAlertRuleRow
	for rows.Next() {
		v, err := scanABTAlertRule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan abt alert rule: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (r *abtAlertRuleRepository) GetRule(ctx context.Context, id string) (*ABTAlertRuleRow, error) {
	v, err := scanABTAlertRule(r.db.QueryRow(ctx, abtAlertRuleSelect+` WHERE r.id = $2::uuid`, domain.ABTAlertKinds, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get abt alert rule: %w", err)
	}
	return &v, nil
}

func (r *abtAlertRuleRepository) CreateRule(ctx context.Context, actor string, w ABTAlertRuleWrite, webhookURL, hint string) (string, error) {
	var id string
	err := r.inTx(ctx, actor, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO abt_alert_rule (created_by, updated_by, team_key, webhook_hint, webhook_set_at, webhook_set_by)
			VALUES ($1, $1, NULLIF($2, ''), $3, now(), $1)
			RETURNING id::text`, actor, w.TeamKey, hint).Scan(&id); err != nil {
			return fmt.Errorf("create abt alert rule: %w", err)
		}
		if err := replaceABTAlertOptions(ctx, tx, id, w.Options); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO abt_alert_rule_webhook (rule_id, webhook_url, set_at, set_by)
			VALUES ($1::uuid, $2, now(), $3)`, id, webhookURL, actor); err != nil {
			return fmt.Errorf("store abt alert rule webhook: %w", err)
		}
		return nil
	})
	return id, err
}

func (r *abtAlertRuleRepository) UpdateRule(ctx context.Context, actor, id string, w ABTAlertRuleWrite, webhookURL, hint string) (bool, error) {
	found := false
	err := r.inTx(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE abt_alert_rule
			   SET team_key = NULLIF($2, ''), updated_by = $3, updated_on = now()
			 WHERE id = $1::uuid`, id, w.TeamKey, actor)
		if err != nil {
			return fmt.Errorf("update abt alert rule: %w", err)
		}
		if found = tag.RowsAffected() > 0; !found {
			return nil
		}
		if err := replaceABTAlertOptions(ctx, tx, id, w.Options); err != nil {
			return err
		}
		if webhookURL == "" {
			return nil
		}
		// A new URL clears the last test, which was of the old one.
		if _, err := tx.Exec(ctx, `
			UPDATE abt_alert_rule
			   SET webhook_hint = $2, webhook_set_at = now(), webhook_set_by = $3,
			       last_test_at = NULL, last_test_status = NULL
			 WHERE id = $1::uuid`, id, hint, actor); err != nil {
			return fmt.Errorf("mark abt alert rule webhook set: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO abt_alert_rule_webhook (rule_id, webhook_url, set_at, set_by)
			VALUES ($1::uuid, $2, now(), $3)
			ON CONFLICT (rule_id) DO UPDATE
			   SET webhook_url = EXCLUDED.webhook_url, set_at = EXCLUDED.set_at, set_by = EXCLUDED.set_by`,
			id, webhookURL, actor); err != nil {
			return fmt.Errorf("store abt alert rule webhook: %w", err)
		}
		return nil
	})
	return found, err
}

func (r *abtAlertRuleRepository) DeleteRule(ctx context.Context, actor, id string) (bool, error) {
	found := false
	err := r.inTx(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM abt_alert_rule WHERE id = $1::uuid`, id)
		if err != nil {
			return fmt.Errorf("delete abt alert rule: %w", err)
		}
		found = tag.RowsAffected() > 0
		return nil
	})
	return found, err
}

func (r *abtAlertRuleRepository) Webhook(ctx context.Context, id string) (string, error) {
	var url string
	err := r.db.QueryRow(ctx, `SELECT webhook_url FROM abt_alert_rule_webhook WHERE rule_id = $1::uuid`, id).Scan(&url)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get abt alert rule webhook: %w", err)
	}
	return url, nil
}

func (r *abtAlertRuleRepository) Webhooks(ctx context.Context) (map[string]string, error) {
	rows, err := r.db.Query(ctx, `SELECT rule_id::text, webhook_url FROM abt_alert_rule_webhook`)
	if err != nil {
		return nil, fmt.Errorf("list abt alert rule webhooks: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, url string
		if err := rows.Scan(&id, &url); err != nil {
			return nil, fmt.Errorf("scan abt alert rule webhook: %w", err)
		}
		out[id] = url
	}
	return out, rows.Err()
}

func (r *abtAlertRuleRepository) ClaimTest(ctx context.Context, actor, id string, at, notBefore time.Time) (bool, error) {
	claimed := false
	err := r.inTx(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE abt_alert_rule SET last_test_at = $3
			 WHERE id = $1::uuid AND (last_test_at IS NULL OR last_test_at <= $2)`, id, notBefore, at)
		if err != nil {
			return fmt.Errorf("claim abt alert rule test card: %w", err)
		}
		claimed = tag.RowsAffected() > 0
		return nil
	})
	return claimed, err
}

func (r *abtAlertRuleRepository) RecordTest(ctx context.Context, actor, id, status string, at time.Time) error {
	return r.inTx(ctx, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE abt_alert_rule SET last_test_status = $2, last_test_at = $3 WHERE id = $1::uuid`, id, status, at); err != nil {
			return fmt.Errorf("record abt alert rule test card: %w", err)
		}
		return nil
	})
}
