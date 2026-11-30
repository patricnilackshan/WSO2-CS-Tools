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

package notifications

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/abtalerts"
	"github.com/wso2-open-operations/cs-tools/integrations/csm-notification-service/internal/apierror"
)

// SetABTAlertSpaces replaces the ABT case alert spaces with the full current
// set: each audience's webhook URLs, the first to try first. Only audiences
// under abtalerts.AudiencePrefix with a non-blank URL are kept; nil clears
// them.
func (c *GoogleChatClient) SetABTAlertSpaces(spaces map[string][]string) {
	kept := make(map[string][]string, len(spaces))
	for audience, urls := range spaces {
		audience = strings.TrimSpace(audience)
		if !strings.HasPrefix(audience, abtalerts.AudiencePrefix) {
			continue
		}
		for _, url := range urls {
			if strings.TrimSpace(url) != "" {
				kept[audience] = append(kept[audience], url)
			}
		}
	}
	c.mu.Lock()
	c.abtAlertSpaces = kept
	c.mu.Unlock()
}

// abtWebhooks returns an ABT space's webhook URLs, the first to try first.
func (c *GoogleChatClient) abtWebhooks(audience string) []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.abtAlertSpaces[strings.TrimSpace(audience)]
}

// sendToABTSpace posts msg through the space's first webhook, and through the
// next only when one rejects it for good (a revoked webhook of a space that
// has another): a timeout or 5xx is returned for the event to retry, since
// the card may have landed. Logs like sendCardToAudience, never a URL.
func (c *GoogleChatClient) sendToABTSpace(ctx context.Context, audience, number string, msg chatCardMessage) error {
	urls := c.abtWebhooks(audience)
	if len(urls) == 0 {
		slog.WarnContext(ctx, "notifications: no google chat space configured for audience; alert was not posted to it", "audience", audience, "number", number, "alertType", "abt-case-alert")
		return nil
	}
	var err error
	for i, url := range urls {
		if err = c.postCard(ctx, url, msg); err == nil {
			slog.InfoContext(ctx, "notifications: google chat alert sent", "audience", audience, "number", number, "alertType", "abt-case-alert", "webhook", i+1)
			return nil
		}
		if !apierror.Permanent(err) || i == len(urls)-1 {
			break
		}
		slog.WarnContext(ctx, "notifications: abt space webhook rejected the card, trying the space's next webhook", "audience", audience, "number", number, "webhook", i+1, "err", apierror.StatusSummary(err))
	}
	slog.ErrorContext(ctx, "notifications: google chat alert failed to send", "audience", audience, "number", number, "alertType", "abt-case-alert", "err", apierror.StatusSummary(err))
	return err
}

// ABTCaseAlert is one card for an ABT case alert rule's space. Heading and
// CaseNumber are required; any other empty field leaves its line out. Detail
// follows the heading ("was Awaiting Info"); with OldSeverityLabel set too,
// the severity line shows old → new.
type ABTCaseAlert struct {
	Heading          string
	HeadingColor     string
	Detail           string
	Team             string
	SeverityLabel    string
	SeverityColor    string
	OldSeverityLabel string
	OldSeverityColor string
	ProductName      string
	ProjectName      string
	CaseNumber       string
	WSO2CaseID       string
	CaseTitle        string
	CaseLink         string
}

// SendABTCaseAlert posts a to a rule audience, in SendCaseCreatedAlert's
// layout led by the heading. The team is shown because one space can mix
// several ABTs. No thread key, so each alert stands out as its own message.
func (c *GoogleChatClient) SendABTCaseAlert(ctx context.Context, audience string, a ABTCaseAlert) error {
	if a.CaseNumber == "" || a.Heading == "" {
		return fmt.Errorf("notifications: caseNumber and heading are required")
	}
	heading := caseAlertLine(`<b>%s</b>`, a.Heading)
	if a.HeadingColor != "" {
		heading = caseAlertLine(`<font color="%s"><b>%s</b></font>`, a.HeadingColor, a.Heading)
	}
	if a.Detail != "" {
		heading += caseAlertLine(` · %s`, a.Detail)
	}
	top := []string{heading}
	if a.Team != "" {
		top = append(top, teamPart(a.Team))
	}
	switch {
	case a.OldSeverityLabel != "" && a.SeverityLabel != "":
		top = append(top, caseAlertLine(`<font color="%s"><b>%s</b></font> → <font color="%s"><b>%s</b></font>`, a.OldSeverityColor, a.OldSeverityLabel, a.SeverityColor, a.SeverityLabel))
	case a.SeverityLabel != "":
		top = append(top, caseAlertLine(`<font color="%s"><b>%s</b></font>`, a.SeverityColor, a.SeverityLabel))
	}
	var about []string
	if a.ProductName != "" {
		about = append(about, caseAlertLine(`<b>%s</b>`, a.ProductName))
	}
	if a.ProjectName != "" {
		about = append(about, caseAlertLine(`%s`, a.ProjectName))
	}
	if len(about) > 0 {
		top = append(top, strings.Join(about, " · "))
	}
	// Only an absolute link: Google Chat draws a card holding a relative
	// "/cases/<id>" (CSM_PORTAL_WEB_BASE_URL unset) blank, and caseRefWidget
	// shows the bold reference without one.
	link := a.CaseLink
	if !isAbsoluteHTTPURL(link) {
		link = ""
	}
	ref := caseRefWidget(a.CaseNumber, a.WSO2CaseID, a.CaseTitle, link)
	msg := chatCardMessage{
		CardsV2: []chatCardWrapper{
			{
				CardID: "abt-case-alert",
				Card: chatCard{
					Sections: []chatCardSection{{Widgets: caseCardWidgets(top, ref)}},
				},
			},
		},
	}
	return c.sendToABTSpace(ctx, audience, a.CaseNumber, msg)
}

// ABTSLAAlert is the ABT card for an SLA tier: "<Clock> SLA at Risk" in
// orange at 50% and 75%, "<Clock> SLA Violated" in red at 100% (the SLA
// card's colours), led by "Security Report · " for a security report. The
// SLA clock keeps no project, and its product is the deployed product's
// display name, so the card shows that product and no project.
func ABTSLAAlert(clockType, tier string, securityReport bool, severity, team, product, caseNumber, wso2CaseID, caseTitle, caseLink string) ABTCaseAlert {
	heading := slaClockTypeLabel(clockType) + " SLA at Risk"
	if tier == "100" {
		heading = slaClockTypeLabel(clockType) + " SLA Violated"
	}
	if securityReport {
		heading = "Security Report · " + heading
	}
	a := ABTCaseAlert{
		Heading: heading, HeadingColor: slaBreachColor(tier), Detail: tier + "%",
		Team: team, ProductName: product, CaseNumber: caseNumber, WSO2CaseID: wso2CaseID,
		CaseTitle: truncateSLACardTitle(caseTitle), CaseLink: caseLink,
	}
	if severity != "" {
		a.SeverityLabel, a.SeverityColor = slaSeverityLabelAndColor(severity)
	}
	return a
}
