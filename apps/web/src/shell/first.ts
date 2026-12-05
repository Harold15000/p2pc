// SPDX-License-Identifier: Apache-2.0
//
// main.tsx imports this module before any other, so that the pairing ticket leaves the address bar and the history
// before the rest of the app runs (H2 §5.2). So does the invite of a PC that wants to join (§5.4 step 2), which the
// invite page then takes.

import { holdPendingInvite } from "../invite/pending";
import { takeInviteFromAddress, takeTicketFromAddress } from "./address";

holdPendingInvite(takeInviteFromAddress(window));

export const pendingTicket: string | null = takeTicketFromAddress(window);
