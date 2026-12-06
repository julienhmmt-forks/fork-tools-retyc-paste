import { expect, test } from "bun:test";

function lex(data: unknown): Promise<{ tokens?: { type: string }[]; error?: true }> {
  const w = new Worker(new URL("../src/ts/md-worker.ts", import.meta.url).href);
  return new Promise((resolve) => {
    w.onmessage = (e) => {
      w.terminate();
      resolve(e.data);
    };
    w.postMessage(data);
  });
}

test("md-worker lexes Markdown into plain tokens", async () => {
  const r = await lex("# Hi\n\ntext");
  expect(r.tokens?.map((t) => t.type)).toEqual(["heading", "space", "paragraph"]);
});

test("md-worker rejects anything but a string", async () => {
  expect(await lex({ src: "# Hi" })).toEqual({ error: true });
});
