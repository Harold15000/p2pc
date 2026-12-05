// SPDX-License-Identifier: Apache-2.0
//
// "Join my cloud" (H2 §5.4 PC side, §8.2 step 4): the join flow is T2-44's, which replaces this page. Until then the
// route exists, so that first run's step 4 and §8.8's "Join another cloud" have somewhere to go.

import type { JSX } from "preact";

import type { DesktopPageDef, DesktopPageProps } from "../context";
import { JOIN_COMING_SOON } from "../messages";

export const page: DesktopPageDef = { path: "/join", title: "Join my cloud", duringSetup: true, component: Join };

function Join({ desktop }: DesktopPageProps): JSX.Element {
  return (
    <section>
      <h1>Join my cloud</h1>
      <p>{JOIN_COMING_SOON}</p>
      <p class="row">
        <button type="button" onClick={() => desktop.router.navigate("/")}>
          Back
        </button>
      </p>
    </section>
  );
}
