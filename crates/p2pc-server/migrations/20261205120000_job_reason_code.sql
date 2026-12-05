-- SPDX-License-Identifier: AGPL-3.0-only
--
-- T2-19: why a queued job waits, as a stable code (`Job.reason_code`, beside the free-text `reason`), so the apps can
-- tell "your GPU PC is off" from "your GPU is busy" without reading the text. Set by placement on a queued job it
-- cannot place, cleared when the job is offered and by every transition. Additive only; forward-only.

ALTER TABLE jobs ADD COLUMN reason_code TEXT CHECK (reason_code IS NULL OR length(reason_code) BETWEEN 1 AND 64);
