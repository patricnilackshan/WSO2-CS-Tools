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

package slaengine

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/abtalerts"
	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/chataudience"
	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/notifications"
)

// fakeABTCards records the ABT cards sendBreachAlert posts, which arrive at
// once (abtalerts.PostAll).
type fakeABTCards struct {
	mu    sync.Mutex
	calls []fakeABTCard
}

type fakeABTCard struct {
	audience string
	alert    notifications.ABTCaseAlert
}

func (f *fakeABTCards) SendABTCaseAlert(_ context.Context, audience string, a notifications.ABTCaseAlert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakeABTCard{audience, a})
	return nil
}

// weekdayNoonIST is a Wednesday, 11:30 IST: outside the Americas and weekend
// windows, so today's audiences are the team's space or the fallback.
var weekdayNoonIST = time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC)

// slaABTRules: a rule over Draco and Vega that wants case SLA alerts at S0-S2
// at 50% and 100%, one that wants them at 100% only, one that wants security
// report SLA alerts at 50%, and a Draco rule that asks for no SLA alerts.
func slaABTRules() *abtalerts.Store {
	var st abtalerts.Store
	st.Replace(abtalerts.NewSet([]abtalerts.Rule{
		{ID: "america", Teams: []string{"Draco", "Vega"}, WebhookURL: "https://chat.example/america",
			Options: []abtalerts.Option{{Kind: "case_sla", Severities: []string{"S0", "S1", "S2"}, SLALevels: []int{50, 100}}}},
		{ID: "late", Teams: []string{"Draco"}, WebhookURL: "https://chat.example/late",
			Options: []abtalerts.Option{{Kind: "case_sla", SLALevels: []int{100}}}},
		{ID: "reports", Teams: []string{"Draco"}, WebhookURL: "https://chat.example/reports",
			Options: []abtalerts.Option{{Kind: "security_report_sla", SLALevels: []int{50}}}},
		{ID: "draco", Teams: []string{"Draco"}, WebhookURL: "https://chat.example/draco",
			Options: []abtalerts.Option{{Kind: "case_new"}, {Kind: "case_wow"}}},
	}))
	return &st
}

// runOneBreach ticks one due 50% response tier for meta and returns the
// audiences the SLA card went to, sorted. Only Draco has a space of its own.
func runOneBreach(t *testing.T, meta ClockMeta, rules abtAlertMatcher) []string {
	t.Helper()
	got, _ := runOneBreachCards(t, meta, rules)
	return got
}

// runOneBreachCards is runOneBreach that also returns the ABT cards.
func runOneBreachCards(t *testing.T, meta ClockMeta, rules abtAlertMatcher) ([]string, []fakeABTCard) {
	t.Helper()
	st := newFakeStore()
	chat := &fakeChat{spaces: map[string]bool{"Draco": true}}
	cards := &fakeABTCards{}
	e := newTestEngine(st, chat, &fakePublisher{})
	e.now = func() time.Time { return weekdayNoonIST }
	if rules != nil {
		e.WithABTAlerts(rules, cards)
	}
	past := time.Now().Add(-time.Minute)
	e.entity = &fakeEntityClockStatus{states: map[string]clockState{
		"case-1|response": {Found: true, IsActive: true, Stage: "IN_PROGRESS", StartedOn: &past, BusinessElapsedPercent: 50},
	}}
	meta.CaseNumber, meta.StartedAt = "CS0001", past
	st.clocks["case-1|response"] = meta
	st.wake[wakeMember("case-1", "response", 50)] = past
	if err := e.Tick(context.Background(), time.Now()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	var got []string
	for _, c := range chat.calls {
		got = append(got, c.audience)
	}
	for _, c := range cards.calls {
		got = append(got, c.audience)
	}
	slices.Sort(got)
	return got, cards.calls
}

// An ABT rule gets the ABT card, not the shared SLA card: "Response SLA at
// Risk · 50%" in orange, with the team, severity and product, and a security
// report's heading names it.
func TestTick_SLABreach_ABTRuleGetsTheABTCard(t *testing.T) {
	_, cards := runOneBreachCards(t, ClockMeta{Team: "Draco", Priority: "CRITICAL", CaseType: "CASE", Product: "API Manager 4.3.0", WSO2CaseID: "WSO2-1", CaseTitle: "Down"}, slaABTRules())
	if len(cards) != 1 {
		t.Fatalf("ABT cards = %d, want 1", len(cards))
	}
	a := cards[0].alert
	if a.Heading != "Response SLA at Risk" || a.HeadingColor != "#EA580C" || a.Detail != "50%" || a.Team != "Draco" ||
		a.SeverityLabel != "Critical (P1)" || a.ProductName != "API Manager 4.3.0" || a.CaseNumber != "CS0001" ||
		a.WSO2CaseID != "WSO2-1" || a.CaseTitle != "Down" || a.CaseLink == "" {
		t.Errorf("card = %+v", a)
	}
	_, cards = runOneBreachCards(t, ClockMeta{Team: "Draco", CaseType: "SECURITY_REPORT_ANALYSIS"}, slaABTRules())
	if len(cards) != 1 || cards[0].alert.Heading != "Security Report · Response SLA at Risk" || cards[0].alert.SeverityLabel != "" {
		t.Errorf("security report cards = %+v, want one named heading and no severity", cards)
	}
}

func TestTick_SLABreach_ABTRules(t *testing.T) {
	america := abtalerts.AudienceFor("https://chat.example/america")
	reports := abtalerts.AudienceFor("https://chat.example/reports")
	tests := []struct {
		name string
		meta ClockMeta
		want []string
	}{
		// The team's own space as today, plus the rule that takes 50%; the
		// 100%-only rule and the rule with no SLA alerts get nothing.
		{"S1 Draco breach at 50%", ClockMeta{Team: "Draco", Priority: "CRITICAL", CaseType: "CASE"}, []string{"Draco", america}},
		{"security report breach at 50%", ClockMeta{Team: "Draco", CaseType: "SECURITY_REPORT_ANALYSIS"}, []string{"Draco", reports}},
		{"outside the rule's severity filter", ClockMeta{Team: "Draco", Priority: "MEDIUM", CaseType: "CASE"}, []string{"Draco"}},
		// Vega has no space of its own: today's SLA default fallback stays.
		{"team without a space keeps its fallback", ClockMeta{Team: "Vega", Priority: "HIGH", CaseType: "CASE"}, []string{america, chataudience.SLADefault}},
		{"team no rule covers", ClockMeta{Team: "Atlas", Priority: "CRITICAL", CaseType: "CASE"}, []string{chataudience.SLADefault}},
		{"service request stays UI-only", ClockMeta{Team: "Draco", Priority: "CRITICAL", CaseType: "SERVICE_REQUEST"}, nil},
		// An engagement keeps today's card but is not a case for the rules.
		{"engagement is not a case", ClockMeta{Team: "Draco", Priority: "CRITICAL", CaseType: "ENGAGEMENT"}, []string{"Draco"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := slices.Clone(tt.want)
			slices.Sort(want)
			if got := runOneBreach(t, tt.meta, slaABTRules()); !slices.Equal(got, want) {
				t.Errorf("audiences = %v, want %v", got, want)
			}
		})
	}
}

func TestTick_SLABreach_NoABTRulesUnchanged(t *testing.T) {
	if got, want := runOneBreach(t, ClockMeta{Team: "Draco", Priority: "CRITICAL", CaseType: "CASE"}, nil), []string{"Draco"}; !slices.Equal(got, want) {
		t.Errorf("audiences = %v, want only today's %v", got, want)
	}
}

// emailsSeenABTCards records how many breach emails had gone out when each
// ABT card was posted.
type emailsSeenABTCards struct {
	email *fakeEmail
	seen  []int
}

func (f *emailsSeenABTCards) SendABTCaseAlert(context.Context, string, notifications.ABTCaseAlert) error {
	f.seen = append(f.seen, len(f.email.calls))
	return nil
}

// The breach emails go out before the ABT cards, so a slow ABT space never
// holds them up.
func TestTick_SLABreach_EmailsBeforeABTCards(t *testing.T) {
	st := newFakeStore()
	email := &fakeEmail{}
	cards := &emailsSeenABTCards{email: email}
	e := newTestEngine(st, &fakeChat{spaces: map[string]bool{"Draco": true}}, &fakePublisher{})
	e.now = func() time.Time { return weekdayNoonIST }
	e.email = email
	e.WithABTAlerts(slaABTRules(), cards)
	past := time.Now().Add(-time.Minute)
	e.entity = &fakeEntityClockStatus{states: map[string]clockState{
		"case-1|response": {Found: true, IsActive: true, Stage: "IN_PROGRESS", StartedOn: &past, BusinessElapsedPercent: 50, AssigneeEmail: "assignee@example.com"},
	}}
	st.clocks["case-1|response"] = ClockMeta{CaseNumber: "CS0001", Team: "Draco", Priority: "CRITICAL", CaseType: "CASE", StartedAt: past}
	st.wake[wakeMember("case-1", "response", 50)] = past
	if err := e.Tick(context.Background(), time.Now()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if len(email.calls) == 0 || len(cards.seen) == 0 {
		t.Fatalf("emails = %d, ABT cards = %d; want both", len(email.calls), len(cards.seen))
	}
	for _, n := range cards.seen {
		if n != len(email.calls) {
			t.Errorf("an ABT card went out with %d of %d emails sent, want after all of them", n, len(email.calls))
		}
	}
}
