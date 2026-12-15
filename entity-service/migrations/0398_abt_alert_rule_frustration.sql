-- Copyright (c) 2026 WSO2 LLC. (https://www.wso2.com).
--
-- WSO2 LLC. licenses this file to you under the Apache License,
-- Version 2.0 (the "License"); you may not use this file except
-- in compliance with the License.
-- You may obtain a copy of the License at
--
-- http://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing,
-- software distributed under the License is distributed on an
-- "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
-- KIND, either express or implied.  See the License for the
-- specific language governing permissions and limitations
-- under the License.

-- A new alert for ABT case alert spaces: frustration, a customer comment
-- that csm-notification-service's frustration detection flags, on a case or
-- a security report. Like escalation it is not a case_* kind, so the
-- severities and SLA levels CHECKs already keep both empty. Saved rows already
-- fit. Safe to re-run.

BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER TABLE abt_alert_rule_option DROP CONSTRAINT IF EXISTS abt_alert_rule_option_kind_check;
ALTER TABLE abt_alert_rule_option
    ADD CONSTRAINT abt_alert_rule_option_kind_check CHECK (kind IN (
        'case_new', 'case_wow', 'case_severity_changed', 'case_sla', 'frustration',
        'security_report_new', 'security_report_wow', 'security_report_sla',
        'escalation'));

COMMIT;
