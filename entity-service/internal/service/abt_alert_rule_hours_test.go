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

package service

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wso2-open-operations/cs-tools/entity-service/internal/apierror"
	"github.com/wso2-open-operations/cs-tools/entity-service/internal/domain"
)

func lkHours() *domain.ABTAlertNotifyHours {
	return &domain.ABTAlertNotifyHours{From: "06:00", Until: "21:00", TimeZone: "Asia/Colombo"}
}

func TestNormalizeNotifyHours(t *testing.T) {
	for name, tc := range map[string]struct {
		in   domain.ABTAlertNotifyHours
		want domain.ABTAlertNotifyHours
	}{
		"a day window":              {*lkHours(), *lkHours()},
		"wraps past midnight":       {domain.ABTAlertNotifyHours{From: "21:00", Until: "06:00", TimeZone: "Asia/Colombo"}, domain.ABTAlertNotifyHours{From: "21:00", Until: "06:00", TimeZone: "Asia/Colombo"}},
		"the edges of the day":      {domain.ABTAlertNotifyHours{From: "00:00", Until: "23:59", TimeZone: "UTC"}, domain.ABTAlertNotifyHours{From: "00:00", Until: "23:59", TimeZone: "UTC"}},
		"trimmed":                   {domain.ABTAlertNotifyHours{From: " 06:00", Until: "21:00 ", TimeZone: " America/Los_Angeles "}, domain.ABTAlertNotifyHours{From: "06:00", Until: "21:00", TimeZone: "America/Los_Angeles"}},
		"another zone, US Eastern":  {domain.ABTAlertNotifyHours{From: "09:30", Until: "17:30", TimeZone: "America/New_York"}, domain.ABTAlertNotifyHours{From: "09:30", Until: "17:30", TimeZone: "America/New_York"}},
		"another zone, the UK time": {domain.ABTAlertNotifyHours{From: "09:00", Until: "17:00", TimeZone: "Europe/London"}, domain.ABTAlertNotifyHours{From: "09:00", Until: "17:00", TimeZone: "Europe/London"}},
	} {
		got, err := normalizeNotifyHours(tc.in)
		if err != nil || got == nil || *got != tc.want {
			t.Errorf("%s: %+v, %v; want %+v", name, got, err, tc.want)
		}
	}
	for name, in := range map[string]domain.ABTAlertNotifyHours{
		"one-digit hour":    {From: "6:00", Until: "21:00", TimeZone: "Asia/Colombo"},
		"24:00":             {From: "06:00", Until: "24:00", TimeZone: "Asia/Colombo"},
		"minute 60":         {From: "06:60", Until: "21:00", TimeZone: "Asia/Colombo"},
		"seconds":           {From: "06:00:00", Until: "21:00", TimeZone: "Asia/Colombo"},
		"not a time":        {From: "ab:cd", Until: "21:00", TimeZone: "Asia/Colombo"},
		"12-hour":           {From: "06:00 AM", Until: "09:00 PM", TimeZone: "Asia/Colombo"},
		"empty from":        {Until: "21:00", TimeZone: "Asia/Colombo"},
		"from equals until": {From: "06:00", Until: "06:00", TimeZone: "Asia/Colombo"},
		"no zone":           {From: "06:00", Until: "21:00"},
		"the server's zone": {From: "06:00", Until: "21:00", TimeZone: "Local"},
		"unknown zone":      {From: "06:00", Until: "21:00", TimeZone: "Mars/Olympus_Mons"},
		"an abbreviation":   {From: "06:00", Until: "21:00", TimeZone: "IST"},
		"a path":            {From: "06:00", Until: "21:00", TimeZone: "../../etc/passwd"},
		"too long":          {From: "06:00", Until: "21:00", TimeZone: "America/" + strings.Repeat("X", 60)},
	} {
		_, err := normalizeNotifyHours(in)
		wantAPIError[*apierror.ValidationError](t, err, name)
	}
}

func TestCheckNotifyRequest(t *testing.T) {
	if h, err := checkNotifyRequest(domain.SaveABTAlertRuleRequest{}); h != nil || err != nil {
		t.Errorf("neither: %+v, %v; want nothing", h, err)
	}
	if h, err := checkNotifyRequest(domain.SaveABTAlertRuleRequest{NotifyAnyTime: boolPtr(true)}); h != nil || err != nil {
		t.Errorf("any time: %+v, %v; want nothing", h, err)
	}
	if h, err := checkNotifyRequest(domain.SaveABTAlertRuleRequest{NotifyHours: lkHours()}); err != nil || *h != *lkHours() {
		t.Errorf("hours: %+v, %v", h, err)
	}
	_, err := checkNotifyRequest(domain.SaveABTAlertRuleRequest{NotifyHours: lkHours(), NotifyAnyTime: boolPtr(true)})
	wantAPIError[*apierror.ValidationError](t, err, "both")
	_, err = checkNotifyRequest(domain.SaveABTAlertRuleRequest{NotifyHours: lkHours(), NotifyAnyTime: boolPtr(false)})
	wantAPIError[*apierror.ValidationError](t, err, "both, any time false")
	_, err = checkNotifyRequest(domain.SaveABTAlertRuleRequest{NotifyAnyTime: boolPtr(false)})
	wantAPIError[*apierror.ValidationError](t, err, "any time false")
}

// Only 50, 75, 80, 85, 90, 95 and 100 are checkpoints (migration 0397).
func TestNormalizeOption_SLALevelSet(t *testing.T) {
	for level := 0; level <= 110; level += 5 {
		_, err := normalizeOption("case_sla", domain.ABTAlertOption{SLALevels: []int{level}})
		if slices.Contains([]int{50, 75, 80, 85, 90, 95, 100}, level) {
			if err != nil {
				t.Errorf("%d%%: %v, want allowed", level, err)
			}
			continue
		}
		wantAPIError[*apierror.ValidationError](t, err, "level")
		if err != nil && err.Error() != "SLA checkpoints can be 50, 75, 80, 85, 90, 95 or 100%" {
			t.Errorf("%d%%: message %q", level, err.Error())
		}
	}
}

// Customer frustration takes no severities and no SLA levels, as escalation.
func TestNormalizeOption_Frustration(t *testing.T) {
	got, err := normalizeOption("frustration", domain.ABTAlertOption{})
	if err != nil || got.Severities == nil || len(got.Severities) != 0 || got.SLALevels == nil || len(got.SLALevels) != 0 {
		t.Errorf("frustration: %+v, %v; want empty (not null) lists", got, err)
	}
	_, err = normalizeOption("frustration", domain.ABTAlertOption{Severities: []string{"S0"}})
	wantAPIError[*apierror.ValidationError](t, err, "severities")
	_, err = normalizeOption("frustration", domain.ABTAlertOption{SLALevels: []int{75}})
	wantAPIError[*apierror.ValidationError](t, err, "SLA levels")
	// The other case alerts still take severities.
	if got, err := normalizeOption("case_wow", domain.ABTAlertOption{Severities: []string{"S1"}}); err != nil ||
		!slices.Equal(got.Severities, []string{"S1"}) {
		t.Errorf("case_wow: %+v, %v", got, err)
	}
}

func TestABTAlertRules_CreateFrustration(t *testing.T) {
	repo := newFakeABTRepo()
	svc, _ := newABTRules(repo)
	rule, err := svc.Create(asPerson("cre.rota@example.com"), domain.SaveABTAlertRuleRequest{
		TeamKey: strp("draco"),
		Options: opts(domain.ABTAlertOption{Kind: "escalation"}, domain.ABTAlertOption{Kind: "FRUSTRATION"},
			domain.ABTAlertOption{Kind: "case_new"}),
		WebhookURL: strp(testChatWebhook),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := kindsOf(rule.Options); !slices.Equal(got, []string{"case_new", "escalation", "frustration"}) {
		t.Errorf("kinds %v, want customer frustration after the other case alerts", got)
	}
}

func TestABTAlertRules_CreateNotifyHours(t *testing.T) {
	repo := newFakeABTRepo()
	svc, _ := newABTRules(repo)
	rule, err := svc.Create(asPerson("cre.rota@example.com"), domain.SaveABTAlertRuleRequest{
		TeamKey: strp(""), Options: opts(domain.ABTAlertOption{Kind: "case_new"}), WebhookURL: strp(testChatWebhook),
		NotifyHours: &domain.ABTAlertNotifyHours{From: "21:00", Until: "06:00", TimeZone: " Asia/Colombo"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	want := domain.ABTAlertNotifyHours{From: "21:00", Until: "06:00", TimeZone: "Asia/Colombo"}
	if rule.NotifyHours == nil || *rule.NotifyHours != want || *repo.rules[rule.ID].NotifyHours != want {
		t.Errorf("hours %+v, saved %+v; want %+v", rule.NotifyHours, repo.rules[rule.ID].NotifyHours, want)
	}
	raw, _ := json.Marshal(rule)
	if !strings.Contains(string(raw), `"notifyHours":{"from":"21:00","until":"06:00","timeZone":"Asia/Colombo"}`) {
		t.Errorf("JSON %s, want notifyHours", raw)
	}

	// Without hours, any time, and the field is absent.
	rule, err = svc.Create(asPerson("cre.rota@example.com"), domain.SaveABTAlertRuleRequest{
		TeamKey: strp("vega"), Options: opts(domain.ABTAlertOption{Kind: "case_new"}), WebhookURL: strp(testChatWebhook),
		NotifyAnyTime: boolPtr(true),
	})
	if err != nil || rule.NotifyHours != nil {
		t.Fatalf("Create any time: %+v, %v", rule, err)
	}
	if raw, _ := json.Marshal(rule); strings.Contains(string(raw), "notifyHours") {
		t.Errorf("JSON %s, want no notifyHours for any time", raw)
	}

	// The runtime read carries the hours.
	rt, err := svc.Runtime(asService("csm-notification-service"))
	if err != nil {
		t.Fatalf("Runtime: %v", err)
	}
	var withHours int
	for _, r := range rt.Rules {
		if r.NotifyHours != nil {
			withHours++
			if *r.NotifyHours != want {
				t.Errorf("runtime hours %+v, want %+v", r.NotifyHours, want)
			}
		}
	}
	if withHours != 1 {
		t.Errorf("runtime spaces with hours = %d, want 1", withHours)
	}
	raw, _ = json.Marshal(rt)
	if !strings.Contains(string(raw), `"notifyHours":{"from":"21:00","until":"06:00","timeZone":"Asia/Colombo"}`) {
		t.Errorf("runtime JSON %s, want notifyHours", raw)
	}
}

func TestABTAlertRules_UpdateNotifyHours(t *testing.T) {
	repo := newFakeABTRepo()
	svc, _ := newABTRules(repo)
	update := func(who, id string, req domain.SaveABTAlertRuleRequest) (domain.ABTAlertRule, error) {
		return svc.Update(asPerson(who), id, req)
	}

	rule, err := update("cre.rota@example.com", spaceDraco, domain.SaveABTAlertRuleRequest{NotifyHours: lkHours()})
	if err != nil || rule.NotifyHours == nil || *rule.NotifyHours != *lkHours() {
		t.Fatalf("set hours alone: %+v, %v", rule, err)
	}
	// Absent keeps them, through another change.
	rule, err = update("cre.rota@example.com", spaceDraco,
		domain.SaveABTAlertRuleRequest{Options: opts(domain.ABTAlertOption{Kind: "frustration"})})
	if err != nil || rule.NotifyHours == nil || *rule.NotifyHours != *lkHours() {
		t.Fatalf("options only: %+v, %v; want the hours kept", rule, err)
	}
	// Both, or any time false, are refused and write nothing.
	before := *repo.rules[spaceDraco]
	_, err = update("cre.rota@example.com", spaceDraco,
		domain.SaveABTAlertRuleRequest{NotifyHours: lkHours(), NotifyAnyTime: boolPtr(true)})
	wantAPIError[*apierror.ValidationError](t, err, "both")
	_, err = update("cre.rota@example.com", spaceDraco, domain.SaveABTAlertRuleRequest{NotifyAnyTime: boolPtr(false)})
	wantAPIError[*apierror.ValidationError](t, err, "any time false")
	_, err = update("cre.rota@example.com", spaceDraco,
		domain.SaveABTAlertRuleRequest{NotifyHours: &domain.ABTAlertNotifyHours{From: "06:00", Until: "21:00", TimeZone: "Nowhere/Here"}})
	wantAPIError[*apierror.ValidationError](t, err, "unknown zone")
	if got := repo.rules[spaceDraco]; !got.UpdatedOn.Equal(before.UpdatedOn) || *got.NotifyHours != *lkHours() {
		t.Errorf("a refused change was written: %+v", got)
	}
	// A stale editor's hours are refused (409) and nothing is written.
	stale := before.UpdatedOn.Add(-time.Second)
	_, err = update("cre.rota@example.com", spaceDraco, domain.SaveABTAlertRuleRequest{
		NotifyAnyTime: boolPtr(true), ExpectedUpdatedOn: &stale})
	wantAPIError[*apierror.ConflictError](t, err, "stale")
	if repo.rules[spaceDraco].NotifyHours == nil {
		t.Error("a stale change cleared the hours")
	}
	// Any time alone is a change: it clears them and stamps the space.
	rule, err = update("cre.rota@example.com", spaceDraco, domain.SaveABTAlertRuleRequest{NotifyAnyTime: boolPtr(true)})
	if err != nil || rule.NotifyHours != nil || repo.rules[spaceDraco].NotifyHours != nil {
		t.Fatalf("any time: %+v, %v", rule, err)
	}
	if !repo.rules[spaceDraco].UpdatedOn.After(before.UpdatedOn) {
		t.Error("clearing the hours did not change updatedOn")
	}

	// An ABT's Team lead sets their own ABT's hours, not an every-ABT space's.
	if _, err := update("draco.lead@example.com", spaceDraco,
		domain.SaveABTAlertRuleRequest{NotifyHours: lkHours()}); err != nil {
		t.Errorf("Draco's lead on Draco's space: %v", err)
	}
	_, err = update("draco.lead@example.com", spaceAmerica, domain.SaveABTAlertRuleRequest{NotifyHours: lkHours()})
	wantAPIError[*apierror.ForbiddenError](t, err, "Draco's lead on an every-ABT space")
	if repo.rules[spaceAmerica].NotifyHours != nil {
		t.Error("a refused lead set an every-ABT space's hours")
	}
}
