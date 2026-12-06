// Lexes Markdown for the preview off the main thread (docs/SPEC.md §10). marked is quadratic
// on some inputs (a long run of "_a" takes seconds), so the viewer runs it here and
// terminates the worker when it takes too long, showing the source instead. Built as its own
// bundle (scripts/build.ts), loaded under script-src 'self'.
import { Lexer } from "marked";
import { LEX_OPTIONS } from "./markdown";

self.onmessage = (e: MessageEvent<unknown>) => {
  let reply: { tokens?: unknown; error?: true };
  try {
    reply = typeof e.data === "string" ? { tokens: Lexer.lex(e.data, LEX_OPTIONS) } : { error: true };
  } catch {
    reply = { error: true };
  }
  self.postMessage(reply);
};
