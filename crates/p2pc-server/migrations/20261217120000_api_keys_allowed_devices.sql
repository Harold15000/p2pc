-- SPDX-License-Identifier: AGPL-3.0-only
--
-- Job devices (H2 §11.6, H1 §5): the devices a key may ask for in `resources.devices`, as a JSON array of names from
-- the closed list (only `kvm` for now). Every existing key gets `[]`: none. A key with the `admin` scope may ask for
-- every device and always stores `[]` (the API refuses a list on it), so the last-admin-key rule reads no new column.
-- Devices (the `devices` table) have no such column: a device principal never asks for a job device.
-- Additive only; forward-only.

ALTER TABLE api_keys ADD COLUMN allowed_devices TEXT NOT NULL DEFAULT '[]'
    CHECK (json_valid(allowed_devices) AND json_type(allowed_devices) = 'array');
