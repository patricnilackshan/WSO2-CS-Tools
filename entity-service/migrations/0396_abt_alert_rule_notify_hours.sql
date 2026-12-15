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

-- Notification hours for ABT case alert spaces: a space with hours gets cards
-- only between notify_from and notify_until in notify_time_zone (an IANA name);
-- outside them the card is not sent to that space, never held. notify_until
-- before notify_from wraps past midnight (21:00 to 06:00). All three NULL is
-- any time, which every saved space keeps. csm-notification-service applies
-- the hours when it matches a card to spaces.
--
-- abt_alert_rule is audited (0390, register_audit): its trigger logs every
-- column not stored as a key, excluded or masked one, so these are logged with
-- no re-registration, as no_abt (0393) is. Safe to re-run.

BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER TABLE abt_alert_rule ADD COLUMN IF NOT EXISTS notify_from      TIME        NULL;
ALTER TABLE abt_alert_rule ADD COLUMN IF NOT EXISTS notify_until     TIME        NULL;
ALTER TABLE abt_alert_rule ADD COLUMN IF NOT EXISTS notify_time_zone VARCHAR(64) NULL;
COMMENT ON COLUMN abt_alert_rule.notify_from IS
    'Start of the space''s notification hours, in notify_time_zone; NULL with the other two is any time.';
COMMENT ON COLUMN abt_alert_rule.notify_until IS
    'End of the space''s notification hours; before notify_from, the hours wrap past midnight.';
COMMENT ON COLUMN abt_alert_rule.notify_time_zone IS
    'IANA time zone of the space''s notification hours (Asia/Colombo).';

ALTER TABLE abt_alert_rule DROP CONSTRAINT IF EXISTS abt_alert_rule_notify_hours_check;
ALTER TABLE abt_alert_rule
    ADD CONSTRAINT abt_alert_rule_notify_hours_check CHECK (
        (notify_from IS NULL AND notify_until IS NULL AND notify_time_zone IS NULL)
        OR (notify_from IS NOT NULL AND notify_until IS NOT NULL AND notify_time_zone IS NOT NULL
            AND notify_from <> notify_until AND btrim(notify_time_zone) <> ''));

COMMIT;
