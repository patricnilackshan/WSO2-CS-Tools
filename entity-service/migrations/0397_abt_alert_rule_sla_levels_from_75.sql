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

-- SLA checkpoints of ABT case alert spaces are now 50, 75, 80, 85, 90, 95 or
-- 100 percent (1-3 per alert, as 0391). Saved levels outside that set are
-- removed; an SLA alert left with none gets 75. Its other levels stay, in
-- ascending order. Then the CHECK allows only that set. The change is logged
-- like any other (abt_alert_rule_option is audited), under this migration's
-- name. Safe to re-run: the second run finds nothing to change.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL app.audit_actor = 'migration-0397-abt-alert-sla-levels';

UPDATE abt_alert_rule_option
   SET sla_levels = COALESCE(
           NULLIF(ARRAY(SELECT DISTINCT l FROM unnest(sla_levels) AS l
                         WHERE l = ANY (ARRAY[50, 75, 80, 85, 90, 95, 100])
                         ORDER BY l), '{}'),
           ARRAY[75])
 WHERE NOT (sla_levels <@ ARRAY[50, 75, 80, 85, 90, 95, 100]);

ALTER TABLE abt_alert_rule_option
    DROP CONSTRAINT IF EXISTS abt_alert_rule_option_sla_levels_check;
ALTER TABLE abt_alert_rule_option
    ADD CONSTRAINT abt_alert_rule_option_sla_levels_check CHECK (
        sla_levels <@ ARRAY[50, 75, 80, 85, 90, 95, 100]
        AND cardinality(sla_levels) <= 3
        AND (kind LIKE '%\_sla') = (cardinality(sla_levels) > 0));

COMMENT ON COLUMN abt_alert_rule_option.sla_levels IS
    'Up to three percents of an SLA clock an SLA alert posts at: 50, 75, 80, 85, 90, 95 or 100.';

COMMIT;
