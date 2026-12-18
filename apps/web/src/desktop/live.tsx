// SPDX-License-Identifier: Apache-2.0
//
// The two switches of live capacity (H2 §8.10, §8.2 step 3): "Only use memory this PC is not using" and "Share on
// battery". First run, the share of "This PC" and Settings show them, only when the node's agent has live capacity (an
// older agent takes neither flag). What the app answers is what is in force: the pages never guess it.

import type { JSX } from "preact";

import {
  MEMORY_AVAILABLE_LABEL,
  MEMORY_AVAILABLE_NOTE,
  MEMORY_CAP_LABEL,
  MEMORY_FIXED_LABEL,
  ON_BATTERY_LABEL,
  ON_BATTERY_NOTE,
} from "./messages";

/** The RAM control's words: the cap ("At most") while the memory switch is on. */
export function memoryLabel(available: boolean): string {
  return available ? MEMORY_CAP_LABEL : MEMORY_FIXED_LABEL;
}

export function MemorySwitch(props: { checked: boolean; disabled?: boolean; onChange(on: boolean): void }): JSX.Element {
  return (
    <>
      <p>
        <label class="pc-check">
          <input
            type="checkbox"
            checked={props.checked}
            disabled={props.disabled === true}
            onChange={(event) => props.onChange(event.currentTarget.checked)}
          />{" "}
          {MEMORY_AVAILABLE_LABEL}
        </label>
      </p>
      {props.checked && <p class="muted">{MEMORY_AVAILABLE_NOTE}</p>}
    </>
  );
}

export function BatterySwitch(props: { checked: boolean; disabled?: boolean; onChange(on: boolean): void }): JSX.Element {
  return (
    <>
      <p>
        <label class="pc-check">
          <input
            type="checkbox"
            checked={props.checked}
            disabled={props.disabled === true}
            onChange={(event) => props.onChange(event.currentTarget.checked)}
          />{" "}
          {ON_BATTERY_LABEL}
        </label>
      </p>
      <p class="muted">{ON_BATTERY_NOTE}</p>
    </>
  );
}
