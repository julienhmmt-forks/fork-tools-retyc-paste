import { encode } from "uqr";

const NS = "http://www.w3.org/2000/svg";
/** Quiet zone, in modules, required around the symbol for reliable scanning. */
const QUIET = 4;

/**
 * SVG path of a QR code: one unit per module, a run of dark modules per row
 * segment, quiet zone included in `size`. Encoded locally: a share link carries
 * its key in the fragment and must never reach a third-party QR service.
 */
export function qrPath(text: string): { size: number; d: string } {
  const { data, size } = encode(text, { ecc: "M", border: QUIET });
  let d = "";
  data.forEach((row, y) => {
    for (let x = 0; x < size; x++) {
      if (!row[x]) continue;
      const start = x;
      while (x + 1 < size && row[x + 1]) x++;
      d += `M${start} ${y}h${x - start + 1}v1h${start - x - 1}z`;
    }
  });
  return { size, d };
}

/**
 * Renders `text` as a QR code SVG inside `host`, built with DOM calls only
 * (strict CSP: no innerHTML, no inline style). Dark on white whatever the theme:
 * many scanners do not read inverted codes.
 */
export function renderQR(host: Element, text: string, label: string): void {
  const { size, d } = qrPath(text);
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${size} ${size}`);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  svg.setAttribute("class", "block size-full");
  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("width", String(size));
  bg.setAttribute("height", String(size));
  bg.setAttribute("fill", "#fff");
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#000");
  svg.append(bg, path);
  host.replaceChildren(svg);
}

/** Removes a rendered QR code (the link it encodes holds the decryption key). */
export function clearQR(host: Element | null | undefined): void {
  host?.replaceChildren();
}

/**
 * Shows `text` as a QR code in the shared #qr-dialog (partials/qr-dialog.html).
 * The native modal traps focus and closes on Esc; the code is removed on close.
 */
export function openQRDialog(text: string, label: string): void {
  const dialog = document.getElementById("qr-dialog") as HTMLDialogElement | null;
  const host = document.getElementById("qr-code");
  if (!dialog || !host) return;
  if (!dialog.dataset.ready) {
    dialog.dataset.ready = "1";
    dialog.addEventListener("close", () => clearQR(host));
    dialog.addEventListener("click", (e) => {
      // A click on the backdrop targets the <dialog> itself, not its content.
      if (e.target === dialog || (e.target as Element).closest("[data-qr-close]")) {
        dialog.close();
        clearQR(host);
      }
    });
  }
  renderQR(host, text, label);
  dialog.showModal();
}
