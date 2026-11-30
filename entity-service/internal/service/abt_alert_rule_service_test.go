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
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wso2-open-operations/cs-tools/entity-service/internal/apierror"
	"github.com/wso2-open-operations/cs-tools/entity-service/internal/domain"
	"github.com/wso2-open-operations/cs-tools/entity-service/internal/repository"
)

const (
	spaceDraco   = "aaaaaaaa-0000-0000-0000-000000000001"
	spaceAmerica = "aaaaaaaa-0000-0000-0000-000000000002" // every ABT
	spaceWeekend = "aaaaaaaa-0000-0000-0000-000000000003" // every ABT
)

var testABTs = []string{"atlas", "castor", "draco", "phoenix", "rigel", "sirius", "vega"}

// fakeABTRepo keeps spaces in memory.
type fakeABTRepo struct {
	rules    map[string]*repository.ABTAlertRuleRow
	order    []string
	webhooks map[string]string
	actor    string
	nextID   int
}

func abtTeamName(key string) string { return strings.ToUpper(key[:1]) + key[1:] }

func newFakeABTRepo() *fakeABTRepo {
	f := &fakeABTRepo{rules: map[string]*repository.ABTAlertRuleRow{}, webhooks: map[string]string{}}
	f.put(spaceAmerica, "")
	f.put(spaceWeekend, "")
	f.put(spaceDraco, "draco")
	return f
}

func (f *fakeABTRepo) put(id, teamKey string) {
	r := &repository.ABTAlertRuleRow{ID: id, Options: []domain.ABTAlertOption{{Kind: "case_new"}, {Kind: "case_wow"}}}
	f.setTeam(r, teamKey)
	hint := "spaces/X · …abcd"
	r.WebhookHint = &hint
	f.rules[id] = r
	f.order = append(f.order, id)
	f.webhooks[id] = testChatWebhook
}

func (f *fakeABTRepo) setTeam(r *repository.ABTAlertRuleRow, key string) {
	r.TeamKey, r.TeamName = key, ""
	if key != "" {
		r.TeamName = abtTeamName(key)
	}
}

func (f *fakeABTRepo) ABTTeams(context.Context) ([]domain.ABTAlertTeam, error) {
	out := []domain.ABTAlertTeam{}
	for _, k := range testABTs {
		out = append(out, domain.ABTAlertTeam{Key: k, Name: abtTeamName(k)})
	}
	return out, nil
}

func (f *fakeABTRepo) ListRules(context.Context) ([]repository.ABTAlertRuleRow, error) {
	out := []repository.ABTAlertRuleRow{}
	for _, id := range f.order {
		if r, ok := f.rules[id]; ok {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (f *fakeABTRepo) GetRule(_ context.Context, id string) (*repository.ABTAlertRuleRow, error) {
	r, ok := f.rules[id]
	if !ok {
		return nil, nil
	}
	c := *r
	return &c, nil
}

func (f *fakeABTRepo) CreateRule(_ context.Context, actor string, w repository.ABTAlertRuleWrite, url, hint string) (string, error) {
	f.actor = actor
	f.nextID++
	id := "bbbbbbbb-0000-0000-0000-00000000000" + string(rune('0'+f.nextID))
	r := &repository.ABTAlertRuleRow{ID: id, Options: w.Options, WebhookHint: &hint}
	f.setTeam(r, w.TeamKey)
	f.rules[id] = r
	f.order = append(f.order, id)
	f.webhooks[id] = url
	return id, nil
}

func (f *fakeABTRepo) UpdateRule(_ context.Context, actor, id string, w repository.ABTAlertRuleWrite, url, hint string) (bool, error) {
	f.actor = actor
	r, ok := f.rules[id]
	if !ok {
		return false, nil
	}
	r.Options = w.Options
	f.setTeam(r, w.TeamKey)
	if url != "" {
		r.WebhookHint, r.LastTestAt, r.LastTestStatus = &hint, nil, nil
		f.webhooks[id] = url
	}
	return true, nil
}

func (f *fakeABTRepo) DeleteRule(_ context.Context, actor, id string) (bool, error) {
	f.actor = actor
	_, ok := f.rules[id]
	delete(f.rules, id)
	delete(f.webhooks, id)
	return ok, nil
}

func (f *fakeABTRepo) Webhook(_ context.Context, id string) (string, error) {
	return f.webhooks[id], nil
}

func (f *fakeABTRepo) Webhooks(context.Context) (map[string]string, error) { return f.webhooks, nil }

func (f *fakeABTRepo) ClaimTest(_ context.Context, _ string, id string, at, notBefore time.Time) (bool, error) {
	r := f.rules[id]
	if r.LastTestAt != nil && r.LastTestAt.After(notBefore) {
		return false, nil
	}
	r.LastTestAt = &at
	return true, nil
}

func (f *fakeABTRepo) RecordTest(_ context.Context, _ string, id, status string, at time.Time) error {
	r := f.rules[id]
	r.LastTestStatus, r.LastTestAt = &status, &at
	return nil
}

func abtPeople() *stubPagingRepo {
	return &stubPagingRepo{callers: map[string]repository.PagingCaller{
		"portal@example.com":      {GlobalRoles: []string{"admin"}},
		"cre.rota@example.com":    {GlobalRoles: []string{"cre_rota_admin"}},
		"sre.rota@example.com":    {GlobalRoles: []string{"sre_rota_admin"}},
		"crehead@example.com":     {Memberships: []repository.PagingCallerMembership{{TeamKey: "cre-leadership", Role: "cre_head"}}},
		"cshead@example.com":      {Memberships: []repository.PagingCallerMembership{{TeamKey: "cre-leadership", Role: "cs_head"}}},
		"draco.lead@example.com":  {Memberships: []repository.PagingCallerMembership{{TeamKey: "draco", Role: "lead"}}},
		"draco.sub@example.com":   {Memberships: []repository.PagingCallerMembership{{TeamKey: "draco", Role: "sub_lead"}}},
		"america@example.com":     {Memberships: []repository.PagingCallerMembership{{TeamKey: "americas", Role: "americas_team_lead"}}},
		"apollo.lead@example.com": {Memberships: []repository.PagingCallerMembership{{TeamKey: "apollo", Role: "lead"}}},
		"draco.eng@example.com":   {Memberships: []repository.PagingCallerMembership{{TeamKey: "draco", Role: "engineer"}}},
	}}
}

func newABTRules(repo *fakeABTRepo) (*abtAlertRuleService, *fakeChatPoster) {
	svc := NewABTAlertRuleService(repo, abtPeople(), alwaysUnrestrictedAccess{}, ABTAlertRuleConfig{
		AdminRoles: []string{"cs_admin"}, RuntimeClientIDs: []string{"csm-notification-service"},
	}).(*abtAlertRuleService)
	poster := &fakeChatPoster{}
	svc.poster = poster
	return svc, poster
}

// opts builds a request's options.
func opts(o ...domain.ABTAlertOption) *[]domain.ABTAlertOption { return &o }

func kindsOf(o []domain.ABTAlertOption) []string {
	var out []string
	for _, x := range o {
		out = append(out, x.Kind)
	}
	return out
}

// The people who manage CRE's alert settings see and change every space.
func TestABTAlertRules_WhoManages(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"CSM admin by token role": asPerson("someone@example.com", "cs_admin"),
		"portal admin":            asPerson("portal@example.com"),
		"CRE rota admin":          asPerson("cre.rota@example.com"),
		"CRE head":                asPerson("crehead@example.com"),
		"CS head":                 asPerson("cshead@example.com"),
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := newABTRules(newFakeABTRepo())
			resp, err := svc.List(ctx)
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(resp.Rules) != 3 {
				t.Errorf("saw %d spaces, want all 3", len(resp.Rules))
			}
			if len(resp.ABTTeams) != 7 {
				t.Errorf("ABT teams = %d, want the 7 CRE ABTs", len(resp.ABTTeams))
			}
			if err := svc.Delete(ctx, spaceDraco); err != nil {
				t.Fatalf("Delete: %v", err)
			}
		})
	}
}

// Team leads, engineers, SRE and service credentials are refused everywhere.
func TestABTAlertRules_RefusedCallers(t *testing.T) {
	cases := []struct {
		name string
		ctx  context.Context
	}{
		{"Draco lead", asPerson("draco.lead@example.com")},
		{"Draco sub lead", asPerson("draco.sub@example.com")},
		{"America Team lead", asPerson("america@example.com")},
		{"engineer", asPerson("draco.eng@example.com")},
		{"SRE rota admin", asPerson("sre.rota@example.com")},
		{"SRE lead", asPerson("apollo.lead@example.com")},
		{"unknown person", asPerson("nobody@example.com")},
		{"service credential", asService("csm-notification-service")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeABTRepo()
			svc, poster := newABTRules(repo)
			_, err := svc.List(tc.ctx)
			wantAPIError[*apierror.ForbiddenError](t, err, "List")
			_, err = svc.Create(tc.ctx, domain.SaveABTAlertRuleRequest{TeamKey: strp("draco"), Options: opts(domain.ABTAlertOption{Kind: "case_new"}), WebhookURL: strp(testChatWebhook)})
			wantAPIError[*apierror.ForbiddenError](t, err, "Create")
			_, err = svc.Update(tc.ctx, spaceDraco, domain.SaveABTAlertRuleRequest{Options: opts(domain.ABTAlertOption{Kind: "escalation"})})
			wantAPIError[*apierror.ForbiddenError](t, err, "Update")
			wantAPIError[*apierror.ForbiddenError](t, svc.Delete(tc.ctx, spaceDraco), "Delete")
			_, err = svc.SendTestCard(tc.ctx, spaceDraco)
			wantAPIError[*apierror.ForbiddenError](t, err, "SendTestCard")
			if len(repo.rules) != 3 || len(repo.rules[spaceDraco].Options) != 2 || poster.posts != 0 {
				t.Error("a refused caller changed or tested a space")
			}
		})
	}
	t.Run("customer", func(t *testing.T) {
		repo := newFakeABTRepo()
		svc := NewABTAlertRuleService(repo, abtPeople(), customerAccess{}, ABTAlertRuleConfig{})
		if _, err := svc.List(asPerson("customer@example.com")); err == nil {
			t.Fatal("a customer saw the spaces")
		}
	})
}

func TestABTAlertRules_Create(t *testing.T) {
	t.Run("one ABT", func(t *testing.T) {
		repo := newFakeABTRepo()
		svc, _ := newABTRules(repo)
		rule, err := svc.Create(asPerson("cre.rota@example.com"), domain.SaveABTAlertRuleRequest{
			TeamKey: strp(" vega "),
			Options: opts(
				domain.ABTAlertOption{Kind: "escalation"},
				domain.ABTAlertOption{Kind: "CASE_SLA", Severities: []string{"s1", "S0"}, SLALevels: []int{100, 75, 100}},
				domain.ABTAlertOption{Kind: "case_new", Severities: []string{"s2", "S0", "S1"}},
				domain.ABTAlertOption{Kind: "security_report_sla", SLALevels: []int{50}},
			),
			WebhookURL: strp(testChatWebhook),
		})
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if rule.Team == nil || rule.Team.Key != "vega" || rule.Team.Name != "Vega" {
			t.Errorf("team = %+v, want Vega", rule.Team)
		}
		if got := kindsOf(rule.Options); !slices.Equal(got, []string{"case_new", "case_sla", "security_report_sla", "escalation"}) {
			t.Errorf("kinds %v, want normalized and in the dialog's order", got)
		}
		if o := rule.Options[0]; !slices.Equal(o.Severities, []string{"S0", "S1", "S2"}) || len(o.SLALevels) != 0 {
			t.Errorf("case_new = %+v, want severities S0-S2 and no SLA levels", o)
		}
		if o := rule.Options[1]; !slices.Equal(o.Severities, []string{"S0", "S1"}) || !slices.Equal(o.SLALevels, []int{75, 100}) {
			t.Errorf("case_sla = %+v, want S0, S1 at 75 and 100", o)
		}
		if o := rule.Options[3]; o.Severities == nil || len(o.Severities) != 0 || o.SLALevels == nil {
			t.Errorf("escalation = %+v, want empty (not null) lists", o)
		}
		if !rule.HasWebhook || rule.WebhookHint == "" || repo.actor != "cre.rota@example.com" {
			t.Errorf("webhook hint %q, actor %q", rule.WebhookHint, repo.actor)
		}
		raw, _ := json.Marshal(rule)
		if strings.Contains(string(raw), "fake-token") {
			t.Fatalf("the space as returned carries the webhook URL: %s", raw)
		}
	})
	t.Run("every ABT, and another space for the same choice", func(t *testing.T) {
		repo := newFakeABTRepo()
		svc, _ := newABTRules(repo)
		for range 2 {
			rule, err := svc.Create(asPerson("portal@example.com"), domain.SaveABTAlertRuleRequest{
				TeamKey: strp(""), Options: opts(domain.ABTAlertOption{Kind: "case_new"}), WebhookURL: strp(testChatWebhook),
			})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if rule.Team != nil {
				t.Errorf("team = %+v, want nil (every ABT)", rule.Team)
			}
		}
		if len(repo.rules) != 5 {
			t.Errorf("spaces = %d, want 5: a choice may have any number of spaces", len(repo.rules))
		}
	})
}

func TestABTAlertRules_CreateRefused(t *testing.T) {
	ok := func() domain.SaveABTAlertRuleRequest {
		return domain.SaveABTAlertRuleRequest{TeamKey: strp("draco"), Options: opts(domain.ABTAlertOption{Kind: "case_new"}), WebhookURL: strp(testChatWebhook)}
	}
	cases := []struct {
		name   string
		change func(*domain.SaveABTAlertRuleRequest)
	}{
		{"a CRE team that is not an ABT", func(r *domain.SaveABTAlertRuleRequest) { r.TeamKey = strp("americas") }},
		{"an SRE team", func(r *domain.SaveABTAlertRuleRequest) { r.TeamKey = strp("apollo") }},
		{"no alert", func(r *domain.SaveABTAlertRuleRequest) { r.Options = opts() }},
		{"unknown kind", func(r *domain.SaveABTAlertRuleRequest) {
			r.Options = opts(domain.ABTAlertOption{Kind: "case_new"}, domain.ABTAlertOption{Kind: "incident"})
		}},
		{"a kind twice", func(r *domain.SaveABTAlertRuleRequest) {
			r.Options = opts(domain.ABTAlertOption{Kind: "case_new"}, domain.ABTAlertOption{Kind: "CASE_NEW"})
		}},
		{"unknown severity", func(r *domain.SaveABTAlertRuleRequest) {
			r.Options = opts(domain.ABTAlertOption{Kind: "case_new", Severities: []string{"P1"}})
		}},
		{"a severity on a security report", func(r *domain.SaveABTAlertRuleRequest) {
			r.Options = opts(domain.ABTAlertOption{Kind: "security_report_new", Severities: []string{"S1"}})
		}},
		{"a severity on an escalation", func(r *domain.SaveABTAlertRuleRequest) {
			r.Options = opts(domain.ABTAlertOption{Kind: "escalation", Severities: []string{"S1"}})
		}},
		{"an SLA alert with no level", func(r *domain.SaveABTAlertRuleRequest) {
			r.Options = opts(domain.ABTAlertOption{Kind: "case_sla"})
		}},
		{"an SLA level the engine does not track", func(r *domain.SaveABTAlertRuleRequest) {
			r.Options = opts(domain.ABTAlertOption{Kind: "security_report_sla", SLALevels: []int{60}})
		}},
		{"SLA levels on a new-case alert", func(r *domain.SaveABTAlertRuleRequest) {
			r.Options = opts(domain.ABTAlertOption{Kind: "case_new", SLALevels: []int{50}})
		}},
		{"no webhook", func(r *domain.SaveABTAlertRuleRequest) { r.WebhookURL = nil }},
		{"no team, not even every ABT", func(r *domain.SaveABTAlertRuleRequest) { r.TeamKey = nil }},
		{"a webhook elsewhere", func(r *domain.SaveABTAlertRuleRequest) {
			r.WebhookURL = strp("https://evil.example/v1/spaces/A/messages?key=k&token=t")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeABTRepo()
			svc, _ := newABTRules(repo)
			req := ok()
			tc.change(&req)
			_, err := svc.Create(asPerson("portal@example.com"), req)
			wantAPIError[*apierror.ValidationError](t, err, "Create")
			if len(repo.rules) != 3 {
				t.Errorf("a refused space was saved")
			}
			if err != nil && strings.Contains(err.Error(), "fake-token") {
				t.Errorf("error quotes the webhook: %v", err)
			}
		})
	}
}

func TestABTAlertRules_Update(t *testing.T) {
	t.Run("an empty change is refused and stamps nothing", func(t *testing.T) {
		repo := newFakeABTRepo()
		svc, _ := newABTRules(repo)
		before := *repo.rules[spaceDraco]
		_, err := svc.Update(asPerson("cre.rota@example.com"), spaceDraco, domain.SaveABTAlertRuleRequest{WebhookURL: strp(" ")})
		wantAPIError[*apierror.ValidationError](t, err, "Update")
		if got := *repo.rules[spaceDraco]; got.UpdatedBy != before.UpdatedBy || !got.UpdatedOn.Equal(before.UpdatedOn) {
			t.Errorf("an empty change stamped the space: %+v", got)
		}
	})
	t.Run("absent fields and a blank webhook keep their values", func(t *testing.T) {
		repo := newFakeABTRepo()
		svc, _ := newABTRules(repo)
		rule, err := svc.Update(asPerson("cre.rota@example.com"), spaceDraco, domain.SaveABTAlertRuleRequest{
			Options: opts(domain.ABTAlertOption{Kind: "case_wow", Severities: []string{"S0", "S1"}}), WebhookURL: strp(" "),
		})
		if err != nil {
			t.Fatalf("Update: %v", err)
		}
		if rule.Team == nil || rule.Team.Key != "draco" || len(rule.Options) != 1 || !slices.Equal(rule.Options[0].Severities, []string{"S0", "S1"}) {
			t.Errorf("space = %+v", rule)
		}
		if repo.webhooks[spaceDraco] != testChatWebhook {
			t.Error("a blank webhook replaced the saved URL")
		}
	})
	t.Run("moves a space to every ABT and back", func(t *testing.T) {
		svc, _ := newABTRules(newFakeABTRepo())
		rule, err := svc.Update(asPerson("cre.rota@example.com"), spaceDraco, domain.SaveABTAlertRuleRequest{TeamKey: strp("")})
		if err != nil || rule.Team != nil {
			t.Fatalf("to every ABT: %+v, %v", rule, err)
		}
		rule, err = svc.Update(asPerson("cre.rota@example.com"), spaceDraco, domain.SaveABTAlertRuleRequest{TeamKey: strp("rigel")})
		if err != nil || rule.Team == nil || rule.Team.Key != "rigel" {
			t.Fatalf("to Rigel: %+v, %v", rule, err)
		}
		_, err = svc.Update(asPerson("cre.rota@example.com"), spaceDraco, domain.SaveABTAlertRuleRequest{TeamKey: strp("americas")})
		wantAPIError[*apierror.ValidationError](t, err, "to a team that is not an ABT")
	})
	t.Run("a space whose team is no longer an ABT can still be edited, not moved to another non-ABT", func(t *testing.T) {
		repo := newFakeABTRepo()
		repo.put("019a0000-0000-7000-8000-0000000000aa", "legacy")
		svc, _ := newABTRules(repo)
		rule, err := svc.Update(asPerson("cre.rota@example.com"), "019a0000-0000-7000-8000-0000000000aa", domain.SaveABTAlertRuleRequest{
			TeamKey: strp("legacy"), Options: opts(domain.ABTAlertOption{Kind: "escalation"}),
		})
		if err != nil || len(rule.Options) != 1 {
			t.Fatalf("edit: %+v, %v", rule, err)
		}
		_, err = svc.Update(asPerson("cre.rota@example.com"), "019a0000-0000-7000-8000-0000000000aa", domain.SaveABTAlertRuleRequest{TeamKey: strp("americas")})
		wantAPIError[*apierror.ValidationError](t, err, "to another team that is not an ABT")
	})
	t.Run("a new webhook replaces the URL and clears the last test", func(t *testing.T) {
		repo := newFakeABTRepo()
		at := time.Now()
		repo.rules[spaceDraco].LastTestAt = &at
		svc, _ := newABTRules(repo)
		other := strings.Replace(testChatWebhook, "AAAAtest01", "BBBBtest02", 1)
		if _, err := svc.Update(asPerson("cre.rota@example.com"), spaceDraco, domain.SaveABTAlertRuleRequest{WebhookURL: strp(other)}); err != nil {
			t.Fatalf("Update: %v", err)
		}
		if repo.webhooks[spaceDraco] != other || repo.rules[spaceDraco].LastTestAt != nil {
			t.Error("webhook not replaced, or last test kept")
		}
	})
	t.Run("no such space, and a malformed id", func(t *testing.T) {
		svc, _ := newABTRules(newFakeABTRepo())
		_, err := svc.Update(asPerson("portal@example.com"), "aaaaaaaa-0000-0000-0000-00000000ffff", domain.SaveABTAlertRuleRequest{})
		wantAPIError[*apierror.NotFoundError](t, err, "Update unknown")
		_, err = svc.Update(asPerson("portal@example.com"), "not-a-uuid", domain.SaveABTAlertRuleRequest{})
		wantAPIError[*apierror.ValidationError](t, err, "Update malformed id")
	})
}

func TestABTAlertRules_Delete(t *testing.T) {
	repo := newFakeABTRepo()
	svc, _ := newABTRules(repo)
	if err := svc.Delete(asPerson("crehead@example.com"), spaceWeekend); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, ok := repo.rules[spaceWeekend]; ok || repo.actor != "crehead@example.com" {
		t.Error("space not deleted, or the actor not recorded")
	}
	wantAPIError[*apierror.NotFoundError](t, svc.Delete(asPerson("crehead@example.com"), spaceWeekend), "Delete twice")
}

func TestABTAlertRules_SendTestCard(t *testing.T) {
	repo := newFakeABTRepo()
	svc, poster := newABTRules(repo)
	now := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	resp, err := svc.SendTestCard(asPerson("cre.rota@example.com"), spaceDraco)
	if err != nil || resp.LastTestStatus != "delivered" {
		t.Fatalf("SendTestCard = %+v, %v", resp, err)
	}
	if poster.posts != 1 || poster.webhook != testChatWebhook || !strings.Contains(poster.text, "Draco") {
		t.Errorf("posted %d to the wrong place or text %q", poster.posts, poster.text)
	}
	_, err = svc.SendTestCard(asPerson("cre.rota@example.com"), spaceDraco)
	wantAPIError[*apierror.TooManyRequestsError](t, err, "second test within two minutes")

	if _, err := svc.SendTestCard(asPerson("cre.rota@example.com"), spaceAmerica); err != nil {
		t.Fatalf("SendTestCard every ABT: %v", err)
	}
	if !strings.Contains(poster.text, "All ABT teams") {
		t.Errorf("text %q, want it to name All ABT teams", poster.text)
	}

	now = now.Add(3 * time.Minute)
	poster.fail = errors.New("the webhook answered 404")
	resp, err = svc.SendTestCard(asPerson("cre.rota@example.com"), spaceDraco)
	if err != nil || resp.LastTestStatus != "failed" {
		t.Fatalf("a failed post is recorded, not an error: %+v, %v", resp, err)
	}
}

func TestABTAlertRules_Runtime(t *testing.T) {
	repo := newFakeABTRepo()
	// A space left with no URL is never handed out.
	repo.put("aaaaaaaa-0000-0000-0000-000000000009", "vega")
	delete(repo.webhooks, "aaaaaaaa-0000-0000-0000-000000000009")
	svc, _ := newABTRules(repo)

	got, err := svc.Runtime(asService("csm-notification-service"))
	if err != nil {
		t.Fatalf("Runtime: %v", err)
	}
	if len(got.Rules) != 3 {
		t.Fatalf("spaces = %d, want 3 (the one with no URL left out)", len(got.Rules))
	}
	byID := map[string]domain.ABTAlertRuntimeRule{}
	for _, r := range got.Rules {
		if r.WebhookURL != testChatWebhook {
			t.Errorf("space %s: want its URL", r.ID)
		}
		byID[r.ID] = r
	}
	if d := byID[spaceDraco]; d.Name != "Draco" || !slices.Equal(d.Teams, []string{"Draco"}) ||
		!slices.Equal(kindsOf(d.Options), []string{"case_new", "case_wow"}) {
		t.Errorf("Draco space = %+v, want its one ABT by name", d)
	}
	all := byID[spaceAmerica]
	if all.Name != "All ABT teams" || len(all.Teams) != 7 || all.Teams[0] != "Atlas" {
		t.Errorf("every-ABT space = %+v, want every ABT's name", all)
	}

	_, err = svc.Runtime(asPerson("portal@example.com"))
	wantAPIError[*apierror.ForbiddenError](t, err, "a person")
	_, err = svc.Runtime(asService("some-other-client"))
	wantAPIError[*apierror.ForbiddenError](t, err, "a client not on the list")
}
