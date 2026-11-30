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
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wso2-open-operations/cs-tools/entity-service/internal/domain"
)

const (
	abtFixtureActor   = "abt.rules.admin@example.test"
	abtFixtureWebhook = "https://chat.googleapis.com/v1/spaces/FIXTURE/messages?key=fixture-key&token=fixture-token-9z"
)

// newABTAlertIntegrationRepo connects to ENTITY_TEST_DATABASE_URL (migrated
// through 0311) and adds three CRE fixture teams, two of them ABTs. When the
// test ends it deletes the spaces it created and those teams, so a run
// against a database people use leaves their spaces and teams as they were.
func newABTAlertIntegrationRepo(t *testing.T) (ABTAlertRuleRepository, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("ENTITY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ENTITY_TEST_DATABASE_URL is not set; skipping the live-database tests")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	for _, team := range []struct{ id, key, name, typ string }{
		{"abc00000-0000-4000-8000-000000000001", "abtfixdraco", "Abtfix Draco", "cre-abt"},
		{"abc00000-0000-4000-8000-000000000002", "abtfixvega", "Abtfix Vega", "cre-abt"},
		{"abc00000-0000-4000-8000-000000000003", "abtfixamericas", "Abtfix Americas", "cre"},
	} {
		mustExec(t, pool, `
			INSERT INTO team (id, created_on, updated_on, created_by, updated_by, name, key, type)
			VALUES ($1, NOW(), NOW(), 'fixture', 'fixture', $3, $2, $4)
			ON CONFLICT (id) DO NOTHING`, team.id, team.key, team.name, team.typ)
	}
	t.Cleanup(func() {
		mustExec(t, pool, `DELETE FROM abt_alert_rule WHERE created_by = $1`, abtFixtureActor)
		mustExec(t, pool, `DELETE FROM team WHERE key IN ('abtfixdraco', 'abtfixvega', 'abtfixamericas')`)
	})
	return NewABTAlertRuleRepository(pool), pool
}

func TestABTAlertRuleRepo_Integration(t *testing.T) {
	repo, pool := newABTAlertIntegrationRepo(t)
	ctx := context.Background()

	// Only the ABTs: a CRE team that is not one is never offered.
	teams, err := repo.ABTTeams(ctx)
	if err != nil {
		t.Fatalf("ABTTeams: %v", err)
	}
	var keys []string
	for _, tm := range teams {
		keys = append(keys, tm.Key)
	}
	for _, want := range []string{"abtfixdraco", "abtfixvega"} {
		if !slices.Contains(keys, want) {
			t.Fatalf("ABTTeams lacks %s: %v", want, keys)
		}
	}
	if slices.Contains(keys, "abtfixamericas") {
		t.Errorf("ABTTeams offers a CRE team that is not an ABT: %v", keys)
	}

	options := []domain.ABTAlertOption{
		{Kind: "case_new", Severities: []string{"S0", "S1"}},
		{Kind: "case_sla", Severities: []string{"S0"}, SLALevels: []int{75, 100}},
		{Kind: "escalation"},
	}
	id, err := repo.CreateRule(ctx, abtFixtureActor, ABTAlertRuleWrite{TeamKey: "abtfixvega", Options: options},
		abtFixtureWebhook, "spaces/FIXTURE · …9z")
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	got, err := repo.GetRule(ctx, id)
	if err != nil || got == nil {
		t.Fatalf("GetRule: %v, %v", got, err)
	}
	if got.TeamKey != "abtfixvega" || got.TeamName != "Abtfix Vega" {
		t.Errorf("space = %+v, want Abtfix Vega", got)
	}
	if len(got.Options) != 3 || got.Options[0].Kind != "case_new" || got.Options[1].Kind != "case_sla" ||
		!slices.Equal(got.Options[1].SLALevels, []int{75, 100}) || got.Options[2].Kind != "escalation" ||
		len(got.Options[2].Severities) != 0 {
		t.Errorf("options = %+v, want case_new, case_sla (75, 100), escalation in that order", got.Options)
	}
	if got.WebhookHint == nil || got.WebhookSetBy == nil || *got.WebhookSetBy != abtFixtureActor || got.LastTestAt != nil {
		t.Errorf("webhook fields = %v %v, last test %v", got.WebhookHint, got.WebhookSetBy, got.LastTestAt)
	}
	if url, err := repo.Webhook(ctx, id); err != nil || url != abtFixtureWebhook {
		t.Errorf("Webhook = %q, %v", url, err)
	}

	// Saving the same options again writes no option row, so the audit log
	// records only real changes.
	optionAudits := func() int {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM csm_audit_log WHERE table_name = 'abt_alert_rule_option'`).Scan(&n); err != nil {
			t.Fatalf("count option audit rows: %v", err)
		}
		return n
	}
	before := optionAudits()
	if found, err := repo.UpdateRule(ctx, abtFixtureActor, id, ABTAlertRuleWrite{TeamKey: "abtfixvega", Options: options}, "", ""); err != nil || !found {
		t.Fatalf("UpdateRule unchanged: %v, %v", found, err)
	}
	if after := optionAudits(); after != before {
		t.Errorf("an unchanged save wrote %d option audit rows, want 0", after-before)
	}

	// An option records who added it, and a change stamps who changed it
	// (0304's columns); an unchanged option is left unstamped.
	changed := slices.Clone(options)
	changed[0] = domain.ABTAlertOption{Kind: "case_new", Severities: []string{"S0"}}
	if found, err := repo.UpdateRule(ctx, abtFixtureActor, id, ABTAlertRuleWrite{TeamKey: "abtfixvega", Options: changed}, "", ""); err != nil || !found {
		t.Fatalf("UpdateRule one option: %v, %v", found, err)
	}
	stamps := map[string][2]*string{}
	rows, err := pool.Query(ctx, `SELECT kind, created_by, updated_by FROM abt_alert_rule_option WHERE rule_id = $1::uuid`, id)
	if err != nil {
		t.Fatalf("read option stamps: %v", err)
	}
	for rows.Next() {
		var kind string
		var createdBy, updatedBy *string
		if err := rows.Scan(&kind, &createdBy, &updatedBy); err != nil {
			t.Fatalf("scan option stamps: %v", err)
		}
		stamps[kind] = [2]*string{createdBy, updatedBy}
	}
	rows.Close()
	for kind, st := range stamps {
		if st[0] == nil || *st[0] != abtFixtureActor {
			t.Errorf("%s created_by = %v, want %s", kind, st[0], abtFixtureActor)
		}
		wantUpdated := kind == "case_new"
		if got := st[1] != nil && *st[1] == abtFixtureActor; got != wantUpdated {
			t.Errorf("%s updated_by = %v, want stamped only on the changed option", kind, st[1])
		}
	}

	// Update replaces the fields and options; every ABT is stored as NULL.
	found, err := repo.UpdateRule(ctx, abtFixtureActor, id, ABTAlertRuleWrite{
		TeamKey: "", Options: []domain.ABTAlertOption{{Kind: "security_report_sla", SLALevels: []int{100}}},
	}, "", "")
	if err != nil || !found {
		t.Fatalf("UpdateRule: %v, %v", found, err)
	}
	got, _ = repo.GetRule(ctx, id)
	if got.TeamKey != "" || got.TeamName != "" || len(got.Options) != 1 || got.Options[0].Kind != "security_report_sla" {
		t.Errorf("after update = %+v", got)
	}
	var stored *string
	if err := pool.QueryRow(ctx, `SELECT team_key FROM abt_alert_rule WHERE id = $1::uuid`, id).Scan(&stored); err != nil || stored != nil {
		t.Errorf("team_key = %v, %v; want NULL for every ABT", stored, err)
	}

	// A second space for the same choice is fine, and every-ABT spaces list first.
	second, err := repo.CreateRule(ctx, abtFixtureActor, ABTAlertRuleWrite{
		TeamKey: "abtfixdraco", Options: []domain.ABTAlertOption{{Kind: "case_wow"}},
	}, abtFixtureWebhook, "h")
	if err != nil {
		t.Fatalf("CreateRule second: %v", err)
	}
	list, err := repo.ListRules(ctx)
	var ours []string
	for _, r := range list {
		if r.ID == id || r.ID == second {
			ours = append(ours, r.ID)
		}
	}
	if err != nil || !slices.Equal(ours, []string{id, second}) {
		t.Errorf("ListRules = %+v, %v; want the every-ABT space, then Draco's", list, err)
	}

	// Test-card cooldown: one statement decides.
	now := time.Now().UTC().Truncate(time.Second)
	if ok, err := repo.ClaimTest(ctx, abtFixtureActor, id, now, now.Add(-2*time.Minute)); err != nil || !ok {
		t.Fatalf("first ClaimTest: %v, %v", ok, err)
	}
	if ok, _ := repo.ClaimTest(ctx, abtFixtureActor, id, now.Add(time.Second), now.Add(-2*time.Minute)); ok {
		t.Error("a second test within the cooldown was claimed")
	}
	if err := repo.RecordTest(ctx, abtFixtureActor, id, "delivered", now); err != nil {
		t.Fatalf("RecordTest: %v", err)
	}

	// A new URL replaces the old and clears the last test.
	other := "https://chat.googleapis.com/v1/spaces/OTHER/messages?key=k&token=t"
	cur, _ := repo.GetRule(ctx, id)
	if found, err := repo.UpdateRule(ctx, abtFixtureActor, id, ABTAlertRuleWrite{TeamKey: cur.TeamKey, Options: cur.Options}, other, "spaces/OTHER · …t"); err != nil || !found {
		t.Fatalf("UpdateRule with a new webhook: %v, %v", found, err)
	}
	got, _ = repo.GetRule(ctx, id)
	if got.LastTestAt != nil || got.LastTestStatus != nil {
		t.Error("a new webhook kept the old URL's test result")
	}
	hooks, _ := repo.Webhooks(ctx)
	if hooks[id] != other {
		t.Errorf("Webhooks[%s] = %q, want the new URL", id, hooks[id])
	}

	// The webhook URL never reaches the audit log; the space is audited and
	// names the person.
	var leaked, audited int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE coalesce(old_value::text, '') LIKE '%fixture-token%' OR coalesce(new_value::text, '') LIKE '%fixture-token%'
		                           OR coalesce(old_value::text, '') LIKE '%token=t%' OR coalesce(new_value::text, '') LIKE '%token=t%'),
		       count(*) FILTER (WHERE table_name = 'abt_alert_rule' AND created_by = $1)
		  FROM csm_audit_log WHERE table_name LIKE 'abt_alert_rule%'`, abtFixtureActor).Scan(&leaked, &audited); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if leaked != 0 {
		t.Errorf("%d audit rows carry the webhook URL", leaked)
	}
	if audited == 0 {
		t.Error("no audit row for the space names the person")
	}

	// Deleting a space takes its webhook with it.
	if found, err := repo.DeleteRule(ctx, abtFixtureActor, id); err != nil || !found {
		t.Fatalf("DeleteRule: %v, %v", found, err)
	}
	var left int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM abt_alert_rule_webhook WHERE rule_id = $1::uuid`, id).Scan(&left); err != nil {
		t.Fatalf("count: %v", err)
	}
	if left != 0 {
		t.Errorf("%d webhook rows left after deleting the space", left)
	}
	if found, _ := repo.DeleteRule(ctx, abtFixtureActor, id); found {
		t.Error("deleting a missing space reported found")
	}
}

// The database refuses what the service would never send.
func TestABTAlertRuleRepo_Integration_Constraints(t *testing.T) {
	repo, _ := newABTAlertIntegrationRepo(t)
	ctx := context.Background()
	for name, opt := range map[string]domain.ABTAlertOption{
		"unknown kind":                     {Kind: "incident"},
		"unknown severity":                 {Kind: "case_wow", Severities: []string{"P1"}},
		"a severity on a security report":  {Kind: "security_report_new", Severities: []string{"S1"}},
		"an SLA alert with no level":       {Kind: "case_sla"},
		"an SLA level that is not tracked": {Kind: "case_sla", SLALevels: []int{60}},
		"SLA levels on a new-case alert":   {Kind: "case_new", SLALevels: []int{50}},
	} {
		w := ABTAlertRuleWrite{TeamKey: "abtfixdraco", Options: []domain.ABTAlertOption{opt}}
		if _, err := repo.CreateRule(ctx, abtFixtureActor, w, abtFixtureWebhook, "h"); err == nil {
			t.Errorf("%s: saved, want the database to refuse it", name)
		}
	}
	w := ABTAlertRuleWrite{TeamKey: "no-such-team", Options: []domain.ABTAlertOption{{Kind: "case_wow"}}}
	if _, err := repo.CreateRule(ctx, abtFixtureActor, w, abtFixtureWebhook, "h"); err == nil {
		t.Error("unknown team: saved, want the database to refuse it")
	}
}
