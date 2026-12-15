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
	"maps"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/wso2-open-operations/cs-tools/entity-service/internal/domain"
)

// Notification hours (0396) are saved, read back, cleared and logged like the
// rest of the space; the CHECK keeps the three columns set or NULL together.
func TestABTAlertRuleRepo_Integration_NotifyHours(t *testing.T) {
	repo, pool, fx := newABTAlertIntegrationRepo(t)
	ctx := context.Background()
	options := []domain.ABTAlertOption{{Kind: "case_new"}, {Kind: domain.ABTAlertKindFrustration}}
	lk := &domain.ABTAlertNotifyHours{From: "06:00", Until: "21:00", TimeZone: "Asia/Colombo"}

	created, err := repo.CreateRule(ctx, fx.actor,
		ABTAlertRuleWrite{TeamKey: fx.draco.key, Options: options, NotifyHours: lk}, abtFixtureWebhook, "h")
	if err != nil {
		t.Fatalf("CreateRule with hours: %v", err)
	}
	if created.NotifyHours == nil || *created.NotifyHours != *lk {
		t.Errorf("created hours = %+v, want %+v", created.NotifyHours, lk)
	}
	if kinds := []string{created.Options[0].Kind, created.Options[1].Kind}; !slices.Equal(kinds,
		[]string{"case_new", "frustration"}) {
		t.Errorf("options = %+v, want case_new and frustration", created.Options)
	}
	anyTime, err := repo.CreateRule(ctx, fx.actor, ABTAlertRuleWrite{Options: options}, abtFixtureWebhook, "h")
	if err != nil || anyTime.NotifyHours != nil {
		t.Fatalf("CreateRule any time: %+v, %v", anyTime, err)
	}

	// The runtime snapshot carries them.
	snap, err := repo.RuntimeSnapshot(ctx)
	if err != nil {
		t.Fatalf("RuntimeSnapshot: %v", err)
	}
	for _, r := range snap.Rules {
		switch r.ID {
		case created.ID:
			if r.NotifyHours == nil || *r.NotifyHours != *lk {
				t.Errorf("snapshot hours = %+v, want %+v", r.NotifyHours, lk)
			}
		case anyTime.ID:
			if r.NotifyHours != nil {
				t.Errorf("snapshot hours = %+v, want any time", r.NotifyHours)
			}
		}
	}

	// Wrapping past midnight, then any time. Each is a change of the space.
	wrap := &domain.ABTAlertNotifyHours{From: "21:00", Until: "06:00", TimeZone: "America/New_York"}
	saved, err := repo.UpdateRule(ctx, fx.actor, created.ID,
		setABTRule(ABTAlertRuleWrite{TeamKey: fx.draco.key, Options: options, NotifyHours: wrap}), "", "")
	if err != nil || saved == nil || saved.NotifyHours == nil || *saved.NotifyHours != *wrap {
		t.Fatalf("to 21:00-06:00: %+v, %v", saved, err)
	}
	if !saved.UpdatedOn.After(created.UpdatedOn) {
		t.Errorf("updatedOn %v, want after %v", saved.UpdatedOn, created.UpdatedOn)
	}
	saved, err = repo.UpdateRule(ctx, fx.actor, created.ID,
		setABTRule(ABTAlertRuleWrite{TeamKey: fx.draco.key, Options: options}), "", "")
	if err != nil || saved == nil || saved.NotifyHours != nil {
		t.Fatalf("to any time: %+v, %v", saved, err)
	}
	// Logged like no_abt: set at create is not logged (0304), the two changes are.
	var logged int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM csm_audit_log
		 WHERE table_name = 'abt_alert_rule' AND field_name = 'notify_time_zone' AND created_by = $1`, fx.actor).
		Scan(&logged); err != nil {
		t.Fatalf("count notify_time_zone audit rows: %v", err)
	}
	if logged != 2 {
		t.Errorf("notify_time_zone audit rows = %d, want 2", logged)
	}

	// The CHECK: all three or none, and from and until differ.
	for name, set := range map[string]string{
		"from only":         `notify_from = '06:00'`,
		"no zone":           `notify_from = '06:00', notify_until = '21:00'`,
		"a blank zone":      `notify_from = '06:00', notify_until = '21:00', notify_time_zone = ' '`,
		"from equals until": `notify_from = '06:00', notify_until = '06:00', notify_time_zone = 'UTC'`,
	} {
		if _, err := pool.Exec(ctx, `UPDATE abt_alert_rule SET `+set+` WHERE id = $1::uuid`, created.ID); err == nil {
			t.Errorf("%s: saved, want the database to refuse it", name)
		}
	}
	if _, err := repo.CreateRule(ctx, fx.actor, ABTAlertRuleWrite{TeamKey: fx.draco.key, Options: options,
		NotifyHours: &domain.ABTAlertNotifyHours{From: "06:00", Until: "06:00", TimeZone: "UTC"}}, abtFixtureWebhook, "h"); err == nil {
		t.Error("CreateRule with from equal to until: saved, want the database to refuse it")
	}
}

// 0397 removes the SLA levels outside 50, 75, 80, 85, 90, 95 and 100, gives an
// SLA alert left with none 75, and then allows only those. The rows are put
// back to before it (0391's CHECK, old levels) and the file is run twice.
func TestABTAlertRuleRepo_Integration_SLALevelsFrom75Migration(t *testing.T) {
	repo, pool, fx := newABTAlertIntegrationRepo(t)
	ctx := context.Background()
	migration, err := os.ReadFile("../../migrations/0397_abt_alert_rule_sla_levels_from_75.sql")
	if err != nil {
		t.Fatalf("read 0397: %v", err)
	}
	// Registered after the fixture, so it runs before the spaces are removed:
	// whatever happens below, the table ends with 0397's CHECK.
	t.Cleanup(func() { mustExec(t, pool, string(migration)) })

	mixed, err := repo.CreateRule(ctx, fx.actor, ABTAlertRuleWrite{TeamKey: fx.draco.key, Options: []domain.ABTAlertOption{
		{Kind: "case_new", Severities: []string{"S1"}}, {Kind: "case_sla", SLALevels: []int{75}},
		{Kind: "security_report_sla", SLALevels: []int{50}}, {Kind: "escalation"},
	}}, abtFixtureWebhook, "h")
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	emptied, err := repo.CreateRule(ctx, fx.actor, ABTAlertRuleWrite{TeamKey: fx.vega.key, Options: []domain.ABTAlertOption{
		{Kind: "case_sla", SLALevels: []int{75}}, {Kind: "security_report_sla", SLALevels: []int{100}},
	}}, abtFixtureWebhook, "h")
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}

	// Before 0397: 0391's CHECK, and levels it allowed that 0397 removes.
	mustExec(t, pool, `ALTER TABLE abt_alert_rule_option DROP CONSTRAINT abt_alert_rule_option_sla_levels_check`)
	mustExec(t, pool, `ALTER TABLE abt_alert_rule_option ADD CONSTRAINT abt_alert_rule_option_sla_levels_check CHECK (
		sla_levels <@ ARRAY[10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 65, 70, 75, 80, 85, 90, 95, 100]
		AND cardinality(sla_levels) <= 3
		AND (kind LIKE '%\_sla') = (cardinality(sla_levels) > 0))`)
	setLevels := func(id, kind string, levels []int) {
		mustExec(t, pool, `UPDATE abt_alert_rule_option SET sla_levels = $3 WHERE rule_id = $1::uuid AND kind = $2`,
			id, kind, levels)
	}
	setLevels(mixed.ID, "case_sla", []int{10, 60, 90})
	setLevels(mixed.ID, "security_report_sla", []int{100, 50, 55})
	setLevels(emptied.ID, "case_sla", []int{10, 45})
	setLevels(emptied.ID, "security_report_sla", []int{100})

	levels := func(id string) map[string][]int {
		got, err := repo.GetRule(ctx, id)
		if err != nil || got == nil {
			t.Fatalf("GetRule %s: %+v, %v", id, got, err)
		}
		out := map[string][]int{}
		for _, o := range got.Options {
			out[o.Kind] = o.SLALevels
		}
		return out
	}
	stamps := func() map[string]time.Time {
		rows, err := pool.Query(ctx, `
			SELECT rule_id::text || '/' || kind, COALESCE(updated_on, created_on)
			  FROM abt_alert_rule_option WHERE rule_id = ANY($1::uuid[])`, []string{mixed.ID, emptied.ID})
		if err != nil {
			t.Fatalf("read option stamps: %v", err)
		}
		defer rows.Close()
		out := map[string]time.Time{}
		for rows.Next() {
			var k string
			var at time.Time
			if err := rows.Scan(&k, &at); err != nil {
				t.Fatalf("scan option stamp: %v", err)
			}
			out[k] = at
		}
		return out
	}

	mustExec(t, pool, string(migration))
	want := map[string]map[string][]int{
		mixed.ID: {"case_new": {}, "case_sla": {90}, "security_report_sla": {50, 100}, "escalation": {}},
		// Only 10 and 45: left with none, it gets 75. An allowed level is untouched.
		emptied.ID: {"case_sla": {75}, "security_report_sla": {100}},
	}
	for id, w := range want {
		got := levels(id)
		for kind, wl := range w {
			if !slices.Equal(got[kind], wl) {
				t.Errorf("%s %s = %v, want %v", id, kind, got[kind], wl)
			}
		}
	}
	var by string
	if err := pool.QueryRow(ctx, `
		SELECT updated_by FROM abt_alert_rule_option WHERE rule_id = $1::uuid AND kind = 'case_sla'`, mixed.ID).
		Scan(&by); err != nil || by != "migration-0397-abt-alert-sla-levels" {
		t.Errorf("updated_by = %q (%v), want the migration's name", by, err)
	}
	// The severities of a case alert are not touched.
	if got, _ := repo.GetRule(ctx, mixed.ID); got == nil || !slices.Equal(got.Options[0].Severities, []string{"S1"}) {
		t.Errorf("case_new severities changed: %+v", got)
	}

	// A re-run changes nothing.
	before := stamps()
	mustExec(t, pool, string(migration))
	if after := stamps(); !maps.EqualFunc(before, after, time.Time.Equal) {
		t.Errorf("a re-run rewrote options: %v, then %v", before, after)
	}

	// Only the new set is allowed now.
	for _, bad := range [][]int{{10}, {60}, {45, 100}} {
		if _, err := pool.Exec(ctx, `
			UPDATE abt_alert_rule_option SET sla_levels = $2 WHERE rule_id = $1::uuid AND kind = 'case_sla'`,
			mixed.ID, bad); err == nil {
			t.Errorf("%v: saved, want the database to refuse it", bad)
		}
	}
	if _, err := pool.Exec(ctx, `
		UPDATE abt_alert_rule_option SET sla_levels = '{80,85,95}' WHERE rule_id = $1::uuid AND kind = 'case_sla'`,
		mixed.ID); err != nil {
		t.Errorf("80, 85, 95: %v, want allowed", err)
	}
}
