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

package abtalerts

import (
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	dracoURL   = "https://chat.googleapis.com/v1/spaces/DRACO/messages?key=k&token=draco"
	americaURL = "https://chat.googleapis.com/v1/spaces/AMERICA/messages?key=k&token=america"
	weekendURL = "https://chat.googleapis.com/v1/spaces/WEEKEND/messages?key=k&token=weekend"
)

var allABTs = []string{"Atlas", "Castor", "Draco", "Phoenix", "Rigel", "Sirius", "Vega"}

// every is each alert, the case ones filtered to sevs, SLA alerts at levels.
func every(sevs []string, levels ...int) []Option {
	return []Option{
		{Kind: "case_new", Severities: sevs}, {Kind: "case_wow", Severities: sevs},
		{Kind: "case_severity_changed", Severities: sevs}, {Kind: "case_sla", Severities: sevs, SLALevels: levels},
		{Kind: "security_report_new"}, {Kind: "security_report_wow"},
		{Kind: "security_report_sla", SLALevels: levels}, {Kind: "escalation"},
	}
}

func exampleRules() []Rule {
	return []Rule{
		{ID: "r-draco", Teams: []string{"Draco"}, WebhookURL: dracoURL, Options: []Option{
			{Kind: "case_new"}, {Kind: "case_wow"}, {Kind: "security_report_new"},
		}},
		{ID: "r-america", Teams: allABTs, Options: every([]string{"S0", "S1", "S2"}, 75, 100), WebhookURL: americaURL},
		{ID: "r-weekend", Teams: allABTs, Options: every(nil, 50, 75, 100), WebhookURL: weekendURL},
	}
}

func TestSetMatch(t *testing.T) {
	set := NewSet(exampleRules())
	var (
		draco   = AudienceFor(dracoURL)
		america = AudienceFor(americaURL)
		weekend = AudienceFor(weekendURL)
	)
	tests := []struct {
		name  string
		alert Alert
		want  []string
	}{
		{"new S1 Draco case reaches all three", Alert{Team: "Draco", Kind: KindCaseNew, Severity: "S1"}, []string{america, draco, weekend}},
		{"new S4 Draco case skips America's S0-S2 filter", Alert{Team: "Draco", Kind: KindCaseNew, Severity: "LOW"}, []string{draco, weekend}},
		{"team matched case-insensitively", Alert{Team: "  draco ", Kind: KindCaseNew, Severity: "S4"}, []string{draco, weekend}},
		{"another ABT reaches only the all-ABT rules", Alert{Team: "Vega", Kind: KindCaseWoW, Severity: "S2"}, []string{america, weekend}},
		{"WoW honours the severity filter", Alert{Team: "Vega", Kind: KindCaseWoW, Severity: "S3"}, []string{weekend}},
		{"unknown severity is not filtered out", Alert{Team: "Vega", Kind: KindCaseNew}, []string{america, weekend}},
		{"severity change matches on the new severity", Alert{Team: "Rigel", Kind: KindCaseSeverityChanged, OldSeverity: "S4", Severity: "S1"}, []string{america, weekend}},
		{"severity change matches on the old severity", Alert{Team: "Rigel", Kind: KindCaseSeverityChanged, OldSeverity: "S1", Severity: "S4"}, []string{america, weekend}},
		{"severity change with neither in the filter", Alert{Team: "Rigel", Kind: KindCaseSeverityChanged, OldSeverity: "S3", Severity: "S4"}, []string{weekend}},
		{"case SLA at a level and severity America takes", Alert{Team: "Vega", Kind: KindCaseSLA, Severity: "S1", SLALevel: 75}, []string{america, weekend}},
		{"case SLA at a level America does not take", Alert{Team: "Vega", Kind: KindCaseSLA, Severity: "S1", SLALevel: 50}, []string{weekend}},
		{"case SLA outside America's severities", Alert{Team: "Vega", Kind: KindCaseSLA, Severity: "S3", SLALevel: 100}, []string{weekend}},
		{"security report SLA ignores severities", Alert{Team: "Vega", Kind: KindSecurityReportSLA, Severity: "S4", SLALevel: 100}, []string{america, weekend}},
		{"security report SLA at a level America does not take", Alert{Team: "Vega", Kind: KindSecurityReportSLA, SLALevel: 50}, []string{weekend}},
		{"new security report", Alert{Team: "Draco", Kind: KindSecurityReportNew}, []string{america, draco, weekend}},
		{"security report WoW is its own option", Alert{Team: "Draco", Kind: KindSecurityReportWoW}, []string{america, weekend}},
		{"escalation at any severity", Alert{Team: "Draco", Kind: KindEscalation, Severity: "S4"}, []string{america, weekend}},
		{"an option the rule did not pick", Alert{Team: "Draco", Kind: KindCaseSLA, Severity: "S1", SLALevel: 100}, []string{america, weekend}},
		{"team no rule covers", Alert{Team: "Americas", Kind: KindCaseNew, Severity: "S1"}, nil},
		{"no team", Alert{Kind: KindCaseNew, Severity: "S1"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := slices.Clone(tt.want)
			slices.Sort(want)
			if got := set.Match(tt.alert); !slices.Equal(got, want) {
				t.Errorf("Match(%+v) = %v, want %v", tt.alert, got, tt.want)
			}
		})
	}
}

// A space keeps its audience when a rule pointing at it is deleted, so a
// retry in flight finds the claim it made before the refresh; a different
// webhook is a different space.
func TestNewSet_AudienceFollowsTheWebhookNotTheRule(t *testing.T) {
	a := Rule{ID: "a", Teams: []string{"Draco"}, Options: []Option{{Kind: "case_new"}}, WebhookURL: dracoURL}
	b := Rule{ID: "b", Teams: []string{"Vega"}, Options: []Option{{Kind: "case_new"}}, WebhookURL: dracoURL}
	both, onlyB := NewSet([]Rule{a, b}), NewSet([]Rule{b})
	before := both.Match(Alert{Team: "Vega", Kind: KindCaseNew})
	after := onlyB.Match(Alert{Team: "Vega", Kind: KindCaseNew})
	if len(before) != 1 || !slices.Equal(before, after) {
		t.Errorf("audience before = %v, after deleting rule a = %v, want the same one", before, after)
	}
	if AudienceFor(dracoURL) == AudienceFor(americaURL) {
		t.Error("two webhooks share an audience")
	}
	if strings.Contains(AudienceFor(dracoURL), "token") {
		t.Errorf("audience %q carries part of the URL", AudienceFor(dracoURL))
	}
}

// One Chat space is one audience however its webhook is written: another key
// and token, or the query in another order. Another space is another audience.
func TestAudienceFor_IsTheChatSpace(t *testing.T) {
	space := AudienceFor("https://chat.googleapis.com/v1/spaces/AAA/messages?key=k1&token=t1")
	for _, same := range []string{
		"https://chat.googleapis.com/v1/spaces/AAA/messages?token=t1&key=k1",
		"https://chat.googleapis.com/v1/spaces/AAA/messages?key=k2&token=t2",
		" https://CHAT.googleapis.com/v1/spaces/AAA/messages?key=k1&token=t1 ",
	} {
		if got := AudienceFor(same); got != space {
			t.Errorf("AudienceFor(%q) = %s, want the same space %s", same, got, space)
		}
	}
	if AudienceFor("https://chat.googleapis.com/v1/spaces/BBB/messages?key=k1&token=t1") == space {
		t.Error("two spaces share an audience")
	}
}

// A space keeps every webhook it is saved with, in rule id order, so a card
// can fall back when one is revoked.
func TestNewSet_KeepsEveryWebhookOfASpace(t *testing.T) {
	second := "https://chat.googleapis.com/v1/spaces/DRACO/messages?key=k2&token=t2"
	set := NewSet([]Rule{
		{ID: "b", Teams: []string{"Vega"}, Options: []Option{{Kind: "case_new"}}, WebhookURL: second},
		{ID: "a", Teams: []string{"Draco"}, Options: []Option{{Kind: "case_new"}}, WebhookURL: dracoURL},
		{ID: "c", Teams: []string{"Rigel"}, Options: []Option{{Kind: "case_new"}}, WebhookURL: dracoURL},
	})
	if got, want := set.Spaces()[AudienceFor(dracoURL)], []string{dracoURL, second}; !slices.Equal(got, want) {
		t.Errorf("webhooks = %d, want both, each once, in rule id order", len(got))
	}
}

func TestNewSet_SameWebhookSharesOneAudience(t *testing.T) {
	set := NewSet([]Rule{
		{ID: "b", Teams: []string{"Draco"}, Options: []Option{{Kind: "case_new"}}, WebhookURL: dracoURL},
		{ID: "a", Teams: []string{"Draco"}, Options: []Option{{Kind: "case_wow"}, {Kind: "case_new"}}, WebhookURL: " " + dracoURL + " "},
	})
	if got, want := set.Match(Alert{Team: "Draco", Kind: KindCaseNew, Severity: "S1"}), []string{AudienceFor(dracoURL)}; !slices.Equal(got, want) {
		t.Errorf("Match = %v, want one post to the shared space %v", got, want)
	}
	if spaces := set.Spaces(); len(spaces) != 1 || !slices.Equal(spaces[AudienceFor(dracoURL)], []string{dracoURL}) {
		t.Errorf("Spaces has %d entries, want exactly the shared one under its webhook's audience", len(spaces))
	}
}

func TestNewSet_SkipsRulesThatCanNeverPost(t *testing.T) {
	set := NewSet([]Rule{
		{ID: "", Teams: []string{"Draco"}, Options: []Option{{Kind: "case_new"}}, WebhookURL: dracoURL},
		{ID: "no-url", Teams: []string{"Draco"}, Options: []Option{{Kind: "case_new"}}},
		{ID: "no-team", Teams: []string{" "}, Options: []Option{{Kind: "case_new"}}, WebhookURL: americaURL},
		{ID: "no-kind", Teams: []string{"Draco"}, Options: []Option{{Kind: "not_a_kind"}}, WebhookURL: weekendURL},
		{ID: "sla-no-level", Teams: []string{"Draco"}, Options: []Option{{Kind: "case_sla"}}, WebhookURL: weekendURL},
	})
	if got := set.Match(Alert{Team: "Draco", Kind: KindCaseNew, Severity: "S1"}); got != nil {
		t.Errorf("Match = %v, want nil", got)
	}
	if n := len(set.Spaces()); n != 0 {
		t.Errorf("Spaces has %d entries, want 0", n)
	}
}

func TestNewSet_IgnoresUnknownSeverities(t *testing.T) {
	set := NewSet([]Rule{{ID: "r", Teams: []string{"Draco"}, Options: []Option{{Kind: "case_new", Severities: []string{"P1", "s2"}}}, WebhookURL: dracoURL}})
	if got := set.Match(Alert{Team: "Draco", Kind: KindCaseNew, Severity: "S2"}); len(got) != 1 {
		t.Errorf("S2 should pass the lower-cased s2 filter, got %v", got)
	}
	if got := set.Match(Alert{Team: "Draco", Kind: KindCaseNew, Severity: "S1"}); got != nil {
		t.Errorf("S1 should not pass (P1 is not a severity code), got %v", got)
	}
}

func TestNotACase(t *testing.T) {
	for caseType, want := range map[string]bool{
		"ENGAGEMENT": true, "SERVICE_REQUEST": true, "ANNOUNCEMENT": true,
		"CASE": false, "SECURITY_REPORT_ANALYSIS": false, "": false,
	} {
		if got := NotACase(caseType); got != want {
			t.Errorf("NotACase(%q) = %v, want %v", caseType, got, want)
		}
	}
}

func TestSeverityCode(t *testing.T) {
	tests := map[string]string{
		"CATASTROPHIC": "S0", "critical": "S1", " High ": "S2", "MEDIUM": "S3", "LOW": "S4",
		"S3": "S3", "s1": "S1", "S5": "", "P1": "", "": "", "Unknown": "",
	}
	for in, want := range tests {
		if got := SeverityCode(in); got != want {
			t.Errorf("SeverityCode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStore_NilAndConcurrentUse(t *testing.T) {
	var nilStore *Store
	if got := nilStore.Match(Alert{Team: "Draco", Kind: KindCaseNew}); got != nil {
		t.Errorf("nil store Match = %v, want nil", got)
	}
	var st Store
	if got := st.Match(Alert{Team: "Draco", Kind: KindCaseNew}); got != nil {
		t.Errorf("empty store Match = %v, want nil", got)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(2)
		go func() { defer wg.Done(); st.Replace(NewSet(exampleRules()[i%3 : i%3+1])) }()
		go func() { defer wg.Done(); _ = st.Match(Alert{Team: "Draco", Kind: KindCaseNew}) }()
	}
	wg.Wait()
	st.Replace(nil)
	if got := st.Match(Alert{Team: "Draco", Kind: KindCaseNew}); got != nil {
		t.Errorf("after Replace(nil) Match = %v, want nil", got)
	}
}
