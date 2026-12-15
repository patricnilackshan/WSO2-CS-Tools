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
	"slices"
	"testing"
	"time"

	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/abtalerts"
)

var (
	istDayHours   = &abtalerts.NotifyHours{From: "06:00", Until: "21:00", TimeZone: "Asia/Colombo"}
	istNightHours = &abtalerts.NotifyHours{From: "21:00", Until: "06:00", TimeZone: "Asia/Colombo"}
)

// The engine's 50/75/100 ABT cards match against its own clock: at 11:30 IST
// (weekdayNoonIST) the 06:00-21:00 IST space gets the card and the
// 21:00-06:00 IST space does not, whatever the wall clock running the test
// says.
func TestTick_SLABreach_ABTNotifyHours(t *testing.T) {
	const dayURL = "https://chat.googleapis.com/v1/spaces/day"
	const nightURL = "https://chat.googleapis.com/v1/spaces/night"
	sla := []abtalerts.Option{{Kind: "case_sla", SLALevels: []int{50}}}
	var rules abtalerts.Store
	rules.Replace(abtalerts.NewSet([]abtalerts.Rule{
		{ID: "day", Teams: []string{"Draco"}, WebhookURL: dayURL, Options: sla, NotifyHours: istDayHours},
		{ID: "night", Teams: []string{"Draco"}, WebhookURL: nightURL, Options: sla, NotifyHours: istNightHours},
	}))
	_, cards := runOneBreachCards(t, ClockMeta{Team: "Draco", Priority: "CRITICAL", CaseType: "CASE"}, &rules)
	var got []string
	for _, c := range cards {
		got = append(got, c.audience)
	}
	if want := []string{abtalerts.AudienceFor(dayURL)}; !slices.Equal(got, want) {
		t.Errorf("ABT cards = %v, want only the space on duty at 11:30 IST %v", got, want)
	}
}

// The custom-level checker matches at its own clock too: at 11:30 IST the
// 90% card goes only to the space on duty, and the level counts as handled
// (the off-duty space never gets it later).
func TestABTLevelChecker_NotifyHours(t *testing.T) {
	meta := levelClock(9*time.Hour + 6*time.Minute)
	h := newLevelHarness(map[string]ClockMeta{"CASE-1|response": meta})
	var rules abtalerts.Store
	rules.Replace(abtalerts.NewSet([]abtalerts.Rule{
		{ID: "ninety", Teams: []string{"Draco"}, WebhookURL: levelSpace90, NotifyHours: istDayHours,
			Options: []abtalerts.Option{{Kind: "case_sla", SLALevels: []int{90}}}},
		{ID: "thirty", Teams: []string{"Draco"}, WebhookURL: levelSpace30, NotifyHours: istNightHours,
			Options: []abtalerts.Option{{Kind: "case_sla", SLALevels: []int{90}}}},
	}))
	h.checker = NewABTLevelChecker(h.store, h.entity, &rules, h.cards, fakeLinks{}, true, 5*time.Minute, 0)
	h.checker.now = func() time.Time { return levelNow } // 11:30 IST
	h.entity.statesBySLAID["sla-1"] = liveState(meta, 91)

	h.check(t)
	if got, want := h.posted(), []string{audienceAt(levelSpace90, "90%")}; !slices.Equal(got, want) {
		t.Fatalf("posted %v, want only the space on duty %v", got, want)
	}
	// Later, inside the night space's hours: the level was handled, so
	// nothing is held back for it.
	h.checker.now = func() time.Time { return levelNow.Add(11 * time.Hour) }
	h.checkAt(t, levelNow.Add(11*time.Hour))
	if n := len(h.posted()); n != 1 {
		t.Errorf("posted %d cards after the night space came on duty, want still 1", n)
	}
}
