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

// Package abtalerts decides which ABT case alert rules an alert matches.
//
// A rule, saved in CSM Portal and stored by entity-service, names ABT teams,
// the alerts it takes (each with its own severities and SLA levels) and one
// Google Chat webhook. Each matching alert posts one extra card to the rule's
// space.
//
// This package only matches. Its webhook URLs go to
// notifications.GoogleChatClient, so routing stays in webhookURLFor.
package abtalerts

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
)

// AudiencePrefix namespaces a rule's Chat audience, so it can never collide
// with a GOOGLE_CHAT_SPACES audience or a team's own space of the same name.
const AudiencePrefix = "abt-alert/"

// Kind is an alert a rule can take. The values are the ones entity-service
// stores and returns.
type Kind string

const (
	KindCaseNew             Kind = "case_new"
	KindCaseWoW             Kind = "case_wow"
	KindCaseSeverityChanged Kind = "case_severity_changed"
	KindCaseSLA             Kind = "case_sla"
	KindSecurityReportNew   Kind = "security_report_new"
	KindSecurityReportWoW   Kind = "security_report_wow"
	KindSecurityReportSLA   Kind = "security_report_sla"
	KindEscalation          Kind = "escalation"
)

var knownKinds = map[Kind]bool{
	KindCaseNew: true, KindCaseWoW: true, KindCaseSeverityChanged: true, KindCaseSLA: true,
	KindSecurityReportNew: true, KindSecurityReportWoW: true, KindSecurityReportSLA: true,
	KindEscalation: true,
}

// hasSeverity reports whether a rule's severities filter kind: case alerts
// only. Security reports carry no severity, and escalations post at any.
func hasSeverity(kind Kind) bool { return strings.HasPrefix(string(kind), "case_") }

func isSLA(kind Kind) bool { return kind == KindCaseSLA || kind == KindSecurityReportSLA }

// Option is one alert a rule takes. Severities (empty is every severity)
// apply to case alerts; SLALevels to SLA alerts.
type Option struct {
	Kind       string
	Severities []string
	SLALevels  []int
}

// Rule is one saved rule, as entity-service's runtime endpoint returns it.
type Rule struct {
	ID         string
	Teams      []string
	Options    []Option
	WebhookURL string
}

// Alert is what happened, for matching. Severity and OldSeverity are raw
// ("HIGH") or S0..S4 codes, "" when unknown; OldSeverity is set for a severity
// change only. SLALevel (50, 75, 100) is set for an SLA alert only.
type Alert struct {
	Team        string
	Kind        Kind
	Severity    string
	OldSeverity string
	SLALevel    int
}

type compiledOption struct {
	severities map[string]bool
	levels     map[int]bool
}

type compiledRule struct {
	audience string
	teams    map[string]bool
	options  map[Kind]compiledOption
}

// Set is an immutable, matchable set of rules. Build one with NewSet.
type Set struct {
	rules  []compiledRule
	spaces map[string][]string
}

// AudienceFor is the audience of the Chat space webhookURL posts to: a
// fingerprint of its host and path (".../spaces/<space>/messages"), so it
// stays the same whichever rules point there (a rule-based name changed when
// that rule was deleted, and a retry in flight lost its claim with it), and
// two webhooks of one space, or one saved with its key and token in another
// order, are one space. The fingerprint cannot be turned back into the URL,
// so it is safe to log.
func AudienceFor(webhookURL string) string {
	key := strings.TrimSpace(webhookURL)
	if u, err := url.Parse(key); err == nil && u.Host != "" {
		key = strings.ToLower(u.Host) + u.EscapedPath()
	}
	sum := sha256.Sum256([]byte(key))
	return AudiencePrefix + hex.EncodeToString(sum[:6])
}

// NewSet compiles rules for matching. A rule with no id, webhook, team or
// known option can never post and is skipped, as is an SLA option with no
// level. Rules sharing a webhook share its audience (AudienceFor), so a space
// gets one card per alert.
func NewSet(rules []Rule) *Set {
	sorted := slices.Clone(rules)
	slices.SortFunc(sorted, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })

	set := &Set{spaces: map[string][]string{}}
	for _, r := range sorted {
		id := strings.TrimSpace(r.ID)
		url := strings.TrimSpace(r.WebhookURL)
		if id == "" || url == "" {
			continue
		}
		cr := compiledRule{teams: map[string]bool{}, options: map[Kind]compiledOption{}}
		for _, t := range r.Teams {
			if t = normalizeTeam(t); t != "" {
				cr.teams[t] = true
			}
		}
		for _, o := range r.Options {
			kind := Kind(strings.ToLower(strings.TrimSpace(o.Kind)))
			if !knownKinds[kind] {
				continue
			}
			co := compiledOption{severities: map[string]bool{}, levels: map[int]bool{}}
			for _, sev := range o.Severities {
				if sev = strings.ToUpper(strings.TrimSpace(sev)); isSeverityCode(sev) {
					co.severities[sev] = true
				}
			}
			for _, l := range o.SLALevels {
				co.levels[l] = true
			}
			if isSLA(kind) && len(co.levels) == 0 {
				continue
			}
			cr.options[kind] = co
		}
		if len(cr.teams) == 0 || len(cr.options) == 0 {
			continue
		}
		cr.audience = AudienceFor(url)
		// Every webhook of a space, in rule id order: a card goes through
		// the first and falls back to the next when one is revoked.
		if !slices.Contains(set.spaces[cr.audience], url) {
			set.spaces[cr.audience] = append(set.spaces[cr.audience], url)
		}
		set.rules = append(set.rules, cr)
	}
	return set
}

// Spaces returns each audience's webhook URLs, the first to try first, for
// notifications.GoogleChatClient.SetABTAlertSpaces. The URLs are credentials:
// never log the map.
func (s *Set) Spaces() map[string][]string {
	if s == nil {
		return map[string][]string{}
	}
	return s.spaces
}

// Match returns the sorted, distinct audiences of the rules that take a, or
// nil. An unknown severity passes any filter, so an alert is never dropped for
// a value the publisher did not send. A severity change passes when its old or
// its new severity is in the filter.
func (s *Set) Match(a Alert) []string {
	if s == nil {
		return nil
	}
	team := normalizeTeam(a.Team)
	if team == "" {
		return nil
	}
	sev, old := SeverityCode(a.Severity), SeverityCode(a.OldSeverity)
	var audiences []string
	for _, r := range s.rules {
		o, ok := r.options[a.Kind]
		if !r.teams[team] || !ok {
			continue
		}
		if hasSeverity(a.Kind) && len(o.severities) > 0 && !severityPasses(o.severities, a.Kind, sev, old) {
			continue
		}
		if isSLA(a.Kind) && !o.levels[a.SLALevel] {
			continue
		}
		if !slices.Contains(audiences, r.audience) {
			audiences = append(audiences, r.audience)
		}
	}
	slices.Sort(audiences)
	return audiences
}

func severityPasses(filter map[string]bool, kind Kind, sev, old string) bool {
	if kind == KindCaseSeverityChanged {
		return (sev == "" && old == "") || filter[sev] || filter[old]
	}
	return sev == "" || filter[sev]
}

// Store holds the current Set; the refresh loop replaces it while handlers
// match against it.
type Store struct {
	set atomic.Pointer[Set]
}

// Replace swaps in set. A nil set clears every rule.
func (st *Store) Replace(set *Set) {
	st.set.Store(set)
}

// Match matches against the current Set; nil before the first Replace.
func (st *Store) Match(a Alert) []string {
	if st == nil {
		return nil
	}
	return st.set.Load().Match(a)
}

// severityCodes maps the raw severities case.* events and SLA clocks carry to
// the S0..S4 codes a rule stores.
var severityCodes = map[string]string{
	"CATASTROPHIC": "S0",
	"CRITICAL":     "S1",
	"HIGH":         "S2",
	"MEDIUM":       "S3",
	"LOW":          "S4",
}

// NotACase reports whether caseType (raw uppercase, as on case events) is an
// engagement, service request or announcement, which no rule takes. An empty
// type, from an older publisher, counts as a case.
func NotACase(caseType string) bool {
	return slices.Contains(NonCaseTypes(), caseType)
}

// NonCaseTypes lists the types NotACase refuses. dispatch's Incident Monitor
// list must hold the same ones; a test checks that they agree.
func NonCaseTypes() []string {
	return []string{"ENGAGEMENT", "SERVICE_REQUEST", "ANNOUNCEMENT"}
}

// SeverityCode returns the S0..S4 code for a raw severity (case-insensitive),
// passes an S0..S4 code through, and returns "" for anything else.
func SeverityCode(raw string) string {
	raw = strings.ToUpper(strings.TrimSpace(raw))
	if code, ok := severityCodes[raw]; ok {
		return code
	}
	if isSeverityCode(raw) {
		return raw
	}
	return ""
}

func isSeverityCode(s string) bool {
	return len(s) == 2 && s[0] == 'S' && s[1] >= '0' && s[1] <= '4'
}

func normalizeTeam(team string) string {
	return strings.ToLower(strings.TrimSpace(team))
}
