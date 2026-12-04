// SPDX-License-Identifier: Apache-2.0
//
// `/` (H2 §9.2). The shell's placeholder: the hub's name and state. T2-32 makes the home page.

import type { JSX } from "preact";

import { serverOf } from "../hub/session";
import type { PageDef, PageProps } from "../shell/pages";
import { stateLabel } from "../ui/messages";

function HomePage({ app }: PageProps): JSX.Element {
  const hubName = serverOf(app.state)?.hubName ?? app.device?.paired?.hubName ?? "";
  return (
    <section>
      <h1>{hubName}</h1>
      <p>{stateLabel(app.state)}</p>
    </section>
  );
}

export const page: PageDef = { path: "/", title: "Home", nav: 0, component: HomePage };
