// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { holdPendingInvite, takePendingInvite } from "./pending";

const INVITE = "p2pc_inv_made_up"; // gitleaks:allow

describe("the invite taken out of the address at start", () => {
  it("is given once, to the first that asks", () => {
    holdPendingInvite(INVITE);
    expect(takePendingInvite()).toBe(INVITE);
    expect(takePendingInvite()).toBeNull();
  });

  it("is nothing when the address had none", () => {
    holdPendingInvite(null);
    expect(takePendingInvite()).toBeNull();
  });

  it("is the last one held", () => {
    holdPendingInvite(INVITE);
    holdPendingInvite(`${INVITE}_2`);
    expect(takePendingInvite()).toBe(`${INVITE}_2`);
    expect(takePendingInvite()).toBeNull();
  });
});
