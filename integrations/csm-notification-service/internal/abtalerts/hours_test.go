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
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

const lkURL = "https://chat.googleapis.com/v1/spaces/LK/messages?key=k&token=lk"

// hoursRule is a Draco space taking new cases, limited to hours (nil: any
// time).
func hoursRule(id, webhook string, hours *NotifyHours) Rule {
	return Rule{ID: id, Teams: []string{"Draco"}, WebhookURL: webhook,
		Options:     []Option{{Kind: "case_new"}, {Kind: "frustration"}, {Kind: "case_sla", SLALevels: []int{75}}},
		NotifyHours: hours}
}

func mustZone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatalf("LoadLocation(%q): %v", name, err)
	}
	return loc
}

// The example setup: LK spaces 06:00 to 21:00 IST, the America space 21:00 to
// 06:00 IST. From is included and until is not, so every minute of the day
// goes to exactly one of them, including both boundaries and the wrap past
// midnight.
func TestSetMatch_NotifyHours(t *testing.T) {
	ist := mustZone(t, "Asia/Colombo")
	set := NewSet([]Rule{
		hoursRule("r-lk", lkURL, &NotifyHours{From: "06:00", Until: "21:00", TimeZone: "Asia/Colombo"}),
		hoursRule("r-america", americaURL, &NotifyHours{From: "21:00", Until: "06:00", TimeZone: "Asia/Colombo"}),
		hoursRule("r-any", weekendURL, nil),
	})
	lk, america, anyTime := AudienceFor(lkURL), AudienceFor(americaURL), AudienceFor(weekendURL)
	at := func(h, m, s int) time.Time { return time.Date(2026, 12, 15, h, m, s, 0, ist) }
	tests := []struct {
		name string
		at   time.Time
		want []string
	}{
		{"inside the day window", at(12, 0, 0), []string{lk}},
		{"exactly at from", at(6, 0, 0), []string{lk}},
		{"last second before until", at(20, 59, 59), []string{lk}},
		{"exactly at until goes to the night space", at(21, 0, 0), []string{america}},
		{"just before midnight (wrapped window)", at(23, 59, 0), []string{america}},
		{"midnight (wrapped window)", at(0, 0, 0), []string{america}},
		{"last minute of the wrapped window", at(5, 59, 59), []string{america}},
		// The same instant given in UTC is read in the rule's zone.
		{"another zone's clock is converted", at(12, 0, 0).UTC(), []string{lk}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := set.Match(Alert{Team: "Draco", Kind: KindCaseNew, At: tt.at})
			want := append(slices.Clone(tt.want), anyTime)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("Match at %s = %v, want %v", tt.at.Format(time.RFC3339), got, want)
			}
		})
	}
	// Every kind is limited, SLA and frustration included.
	night := at(22, 0, 0)
	for _, a := range []Alert{
		{Team: "Draco", Kind: KindCaseSLA, SLALevel: 75, At: night},
		{Team: "Draco", Kind: KindFrustration, At: night},
	} {
		if got := set.Match(a); slices.Contains(got, lk) {
			t.Errorf("Match(%s at 22:00 IST) = %v, reached the 06:00-21:00 space", a.Kind, got)
		}
	}
}

// A zone with daylight saving is read at each date's own offset: 09:00 to
// 17:00 in Los Angeles is 17:00 UTC in winter (PST, -8) but 16:00 UTC in
// summer (PDT, -7).
func TestSetMatch_NotifyHoursFollowDST(t *testing.T) {
	set := NewSet([]Rule{hoursRule("r-pt", americaURL,
		&NotifyHours{From: "09:00", Until: "17:00", TimeZone: "America/Los_Angeles"})})
	pt := AudienceFor(americaURL)
	tests := []struct {
		at   time.Time
		want bool
	}{
		{time.Date(2026, 1, 15, 17, 0, 0, 0, time.UTC), true},   // 09:00 PST
		{time.Date(2026, 1, 15, 16, 59, 0, 0, time.UTC), false}, // 08:59 PST
		{time.Date(2026, 7, 15, 16, 0, 0, 0, time.UTC), true},   // 09:00 PDT
		{time.Date(2026, 7, 15, 15, 59, 0, 0, time.UTC), false}, // 08:59 PDT
		{time.Date(2026, 7, 16, 0, 0, 0, 0, time.UTC), false},   // 17:00 PDT
		{time.Date(2026, 1, 16, 0, 59, 0, 0, time.UTC), true},   // 16:59 PST
	}
	for _, tt := range tests {
		got := slices.Contains(set.Match(Alert{Team: "Draco", Kind: KindCaseNew, At: tt.at}), pt)
		if got != tt.want {
			t.Errorf("Match at %s matched = %v, want %v", tt.at.Format(time.RFC3339), got, tt.want)
		}
	}
}

// A zero At is now: a window that holds now matches and one that does not
// is left out.
func TestSetMatch_ZeroAtIsNow(t *testing.T) {
	now := time.Now().UTC()
	hhmm := func(t time.Time) string { return t.Format("15:04") }
	set := NewSet([]Rule{
		hoursRule("r-in", lkURL, &NotifyHours{From: hhmm(now.Add(-time.Hour)), Until: hhmm(now.Add(time.Hour)), TimeZone: "UTC"}),
		hoursRule("r-out", americaURL, &NotifyHours{From: hhmm(now.Add(2 * time.Hour)), Until: hhmm(now.Add(3 * time.Hour)), TimeZone: "UTC"}),
	})
	got := set.Match(Alert{Team: "Draco", Kind: KindCaseNew})
	if !slices.Equal(got, []string{AudienceFor(lkURL)}) {
		t.Errorf("Match with zero At = %v, want only the space whose hours hold now", got)
	}
}

// Hours that cannot be used (bad time, equal ends, unknown or empty zone, or
// "Local") keep the space at any time, never drop it, and are listed once
// for the load's warning.
func TestNewSet_UnusableHoursMeanAnyTime(t *testing.T) {
	bad := []*NotifyHours{
		{From: "6:00", Until: "21:00", TimeZone: "Asia/Colombo"},
		{From: "06:00", Until: "24:00", TimeZone: "Asia/Colombo"},
		{From: "06:60", Until: "21:00", TimeZone: "Asia/Colombo"},
		{From: "+6:00", Until: "21:00", TimeZone: "Asia/Colombo"},
		{From: "06:00", Until: "06:00", TimeZone: "Asia/Colombo"},
		{From: "06:00", Until: "21:00", TimeZone: "Mars/Olympus"},
		{From: "06:00", Until: "21:00", TimeZone: ""},
		{From: "06:00", Until: "21:00", TimeZone: "Local"},
		{},
	}
	for _, h := range bad {
		set := NewSet([]Rule{hoursRule("r1", lkURL, h)})
		kept, _, _, skipped := set.LoadSummary()
		if kept != 1 || len(skipped) != 0 {
			t.Errorf("hours %+v: kept %d, skipped %v; want the rule kept", *h, kept, skipped)
		}
		if got := set.HoursIgnored(); len(got) != 1 || !strings.HasPrefix(got[0], "r1: ") {
			t.Errorf("hours %+v: HoursIgnored = %v, want one entry for r1", *h, got)
		}
		for _, hour := range []int{0, 5, 12, 21, 23} {
			at := time.Date(2026, 12, 15, hour, 30, 0, 0, time.UTC)
			if got := set.Match(Alert{Team: "Draco", Kind: KindCaseNew, At: at}); len(got) != 1 {
				t.Errorf("hours %+v at %02d:30: Match = %v, want the space (any time)", *h, hour, got)
			}
		}
	}
	good := NewSet([]Rule{hoursRule("r1", lkURL, &NotifyHours{From: "06:00", Until: "21:00", TimeZone: "UTC"})})
	if got := good.HoursIgnored(); len(got) != 0 {
		t.Errorf("usable hours listed as ignored: %v", got)
	}
}

// The load warns about unusable hours once, not on every refresh.
func TestLoader_WarnsOnceAboutUnusableHours(t *testing.T) {
	logs := captureLogs(t)
	var st Store
	rule := hoursRule("r1", lkURL, &NotifyHours{From: "06:00", Until: "21:00", TimeZone: "Mars/Olympus"})
	l := &Loader{Store: &st, Fetch: func(context.Context) ([]Rule, error) { return []Rule{rule}, nil }}
	for range 3 {
		if err := l.Load(context.Background()); err != nil {
			t.Fatalf("Load: %v", err)
		}
	}
	if n := strings.Count(logs(), "notify hours ignored"); n != 1 {
		t.Errorf("unusable hours warned %d times over 3 loads, want 1", n)
	}
}

// Two rules for one space: the space gets the card when either takes it, so
// an any-time rule keeps it on duty outside the other's hours.
func TestSetMatch_SharedSpaceTakesEitherRulesHours(t *testing.T) {
	set := NewSet([]Rule{
		hoursRule("r1", lkURL, &NotifyHours{From: "06:00", Until: "21:00", TimeZone: "UTC"}),
		{ID: "r2", Teams: []string{"Draco"}, WebhookURL: lkURL, Options: []Option{{Kind: "case_new"}}},
	})
	at := time.Date(2026, 12, 15, 23, 0, 0, 0, time.UTC)
	if got := set.Match(Alert{Team: "Draco", Kind: KindCaseNew, At: at}); len(got) != 1 {
		t.Errorf("Match = %v, want the space through the any-time rule", got)
	}
}

// frustration is a known kind with no severity filter.
func TestSetMatch_CaseFrustration(t *testing.T) {
	set := NewSet([]Rule{
		{ID: "r1", Teams: []string{"Draco"}, WebhookURL: lkURL,
			Options: []Option{{Kind: "frustration", Severities: []string{"S0"}}}},
		{ID: "r2", Teams: []string{"Draco"}, WebhookURL: dracoURL, Options: []Option{{Kind: "case_new"}}},
	})
	if got := set.Match(Alert{Team: "Draco", Kind: KindFrustration, Severity: "S3"}); !slices.Equal(got, []string{AudienceFor(lkURL)}) {
		t.Errorf("Match(frustration) = %v, want only the space that took it, any severity", got)
	}
	if got := set.Match(Alert{Team: "Vega", Kind: KindFrustration}); got != nil {
		t.Errorf("Match(frustration, other ABT) = %v, want none", got)
	}
}
