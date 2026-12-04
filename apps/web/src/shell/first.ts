// SPDX-License-Identifier: Apache-2.0
//
// main.tsx imports this module before any other, so that the pairing ticket leaves the address bar and the history
// before the rest of the app runs (H2 §5.2).

import { takeTicketFromAddress } from "./address";

export const pendingTicket: string | null = takeTicketFromAddress(window);
