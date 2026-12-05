// SPDX-License-Identifier: Apache-2.0
//
// Finding things on a page under test (happy-dom) and waiting for them without timers: a wait is a bounded number of
// zero-delay turns of the event loop, so a test that waits for something that never comes fails at once, with the
// page's text in the error.

/** Runs zero-delay turns until `check` holds, at most 500; throws with `root`'s text if it never does. */
export async function until(check: () => boolean, what: string, root: ParentNode = document.body): Promise<void> {
  for (let turn = 0; turn < 500; turn++) {
    if (check()) return;
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  throw new Error(`never happened: ${what}\n${root.textContent ?? ""}`);
}

/** Lets pending renders and promise chains run: `turns` zero-delay turns. */
export async function settle(turns = 10): Promise<void> {
  for (let turn = 0; turn < turns; turn++) await new Promise((resolve) => setTimeout(resolve, 0));
}

/** The buttons in `root` whose text is `label`. */
export function buttonsIn(root: ParentNode, label: string): HTMLButtonElement[] {
  return [...root.querySelectorAll("button")].filter((b) => b.textContent?.trim() === label);
}

/** The one button in `root` whose text is `label`; throws with the page's text if there is none, or more than one. */
export function buttonIn(root: ParentNode, label: string): HTMLButtonElement {
  const found = buttonsIn(root, label);
  if (found.length !== 1) throw new Error(`${found.length} buttons "${label}" in: ${root.textContent ?? ""}`);
  return found[0] as HTMLButtonElement;
}
