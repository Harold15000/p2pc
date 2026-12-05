// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { visibleAnswer } from "./think";

describe("a leading reasoning block (templates/private-chat.toml)", () => {
  it("is left out of the answer shown", () => {
    expect(visibleAnswer("<think>\nThe user greets me.\n</think>\n\nHello!", true)).toEqual({
      text: "Hello!",
      thinking: false,
    });
    expect(visibleAnswer(" \n<think></think>Hi", true)).toEqual({ text: "Hi", thinking: false });
  });

  it("hides the answer while the model is still reasoning, even before the tag is complete", () => {
    expect(visibleAnswer("<think>Let me", false)).toEqual({ text: "", thinking: true });
    expect(visibleAnswer("<thi", false)).toEqual({ text: "", thinking: true });
    expect(visibleAnswer("\n", false)).toEqual({ text: "", thinking: false });
  });

  it("shows everything when a block never closes or a partial tag is all there is at the end", () => {
    expect(visibleAnswer("<think>only reasoning", true)).toEqual({ text: "<think>only reasoning", thinking: false });
    expect(visibleAnswer("<thi", true)).toEqual({ text: "<thi", thinking: false });
  });

  it("leaves an answer without a leading block as it is", () => {
    expect(visibleAnswer("Hello", false)).toEqual({ text: "Hello", thinking: false });
    expect(visibleAnswer("Use <think> tags like <think>this</think>.", true).text).toBe(
      "Use <think> tags like <think>this</think>.",
    );
    expect(visibleAnswer("<THINK>x</THINK>y", true).text).toBe("<THINK>x</THINK>y");
  });

  it("strips the first block only", () => {
    expect(visibleAnswer("<think>a</think><think>b</think>c", true).text).toBe("<think>b</think>c");
  });
});
