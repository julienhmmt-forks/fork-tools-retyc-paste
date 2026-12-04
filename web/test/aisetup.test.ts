import { expect, test } from "bun:test";
import { mcpURL, TABS } from "../src/ts/aisetup";

test("MCP URL comes from the serving origin", () => {
  expect(mcpURL("https://paste.retyc.com")).toBe("https://paste.retyc.com/mcp");
  expect(mcpURL("http://127.0.0.1:8080/")).toBe("http://127.0.0.1:8080/mcp");
});

test("every tab has a panel in the dialog partial", async () => {
  const html = await Bun.file(new URL("../src/partials/ai-dialog.html", import.meta.url)).text();
  for (const t of TABS) {
    expect(html).toContain(`id="panel-${t}"`);
    expect(html).toContain(`data-tab="${t}"`);
  }
});
