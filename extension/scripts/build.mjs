import { build, context } from "esbuild";
import { cp, mkdir, rm, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { deflateSync } from "node:zlib";

const extensionRoot = resolve(import.meta.dirname, "..");
const outdir = resolve(extensionRoot, "dist");
const watch = process.argv.includes("--watch");

const crcTable = Array.from({ length: 256 }, (_, index) => {
  let value = index;
  for (let bit = 0; bit < 8; bit += 1) value = (value & 1) ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  return value >>> 0;
});

function pngChunk(type, data) {
  const name = Buffer.from(type, "ascii");
  const payload = Buffer.concat([name, data]);
  let crc = 0xffffffff;
  for (const byte of payload) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  const header = Buffer.alloc(4);
  const checksum = Buffer.alloc(4);
  header.writeUInt32BE(data.length);
  checksum.writeUInt32BE((crc ^ 0xffffffff) >>> 0);
  return Buffer.concat([header, payload, checksum]);
}

function distanceToSegment(x, y, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const amount = Math.max(0, Math.min(1, ((x - x1) * dx + (y - y1) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(x - (x1 + amount * dx), y - (y1 + amount * dy));
}

function createIconPng(size) {
  const samples = 4;
  const rows = Buffer.alloc((size * 4 + 1) * size);
  for (let py = 0; py < size; py += 1) {
    const row = py * (size * 4 + 1);
    for (let px = 0; px < size; px += 1) {
      const totals = [0, 0, 0, 0];
      for (let sy = 0; sy < samples; sy += 1) {
        for (let sx = 0; sx < samples; sx += 1) {
          const x = (px + (sx + 0.5) / samples) / size;
          const y = (py + (sy + 0.5) / samples) / size;
          const qx = Math.abs(x - 0.5) - 0.23;
          const qy = Math.abs(y - 0.5) - 0.23;
          const roundedDistance = Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - 0.27;
          if (roundedDistance <= 0) {
            const ring = Math.abs(Math.hypot(x - 0.42, y - 0.41) - 0.19) <= 0.052;
            const handle = distanceToSegment(x, y, 0.55, 0.55, 0.75, 0.75) <= 0.06;
            const color = ring || handle ? [200, 244, 93, 255] : [16, 42, 42, 255];
            for (let channel = 0; channel < 4; channel += 1) totals[channel] += color[channel];
          }
        }
      }
      const offset = row + 1 + px * 4;
      for (let channel = 0; channel < 3; channel += 1) {
        rows[offset + channel] = totals[3] ? Math.round((totals[channel] * 255) / totals[3]) : 0;
      }
      rows[offset + 3] = Math.round(totals[3] / (samples * samples));
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr.set([8, 6, 0, 0, 0], 8);
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", deflateSync(rows)),
    pngChunk("IEND", Buffer.alloc(0))
  ]);
}

async function generateIcons() {
  await Promise.all([16, 32, 48, 128].map((size) =>
    writeFile(resolve(outdir, `assets/icon-${size}.png`), createIconPng(size))
  ));
}

const copyStatic = async () => {
  await mkdir(outdir, { recursive: true });
  await Promise.all([
    cp(resolve(extensionRoot, "manifest.json"), resolve(outdir, "manifest.json")),
    cp(resolve(extensionRoot, "src/popup/popup.html"), resolve(outdir, "popup.html")),
    cp(resolve(extensionRoot, "src/popup/popup.css"), resolve(outdir, "popup.css")),
    cp(resolve(extensionRoot, "src/report/report.html"), resolve(outdir, "report.html")),
    cp(resolve(extensionRoot, "src/report/report.css"), resolve(outdir, "report.css")),
    cp(resolve(extensionRoot, "src/options/options.html"), resolve(outdir, "options.html")),
    cp(resolve(extensionRoot, "src/options/options.css"), resolve(outdir, "options.css")),
    cp(resolve(extensionRoot, "src/history/history.html"), resolve(outdir, "history.html")),
    cp(resolve(extensionRoot, "src/history/history.css"), resolve(outdir, "history.css")),
    cp(resolve(extensionRoot, "src/blocked/blocked.html"), resolve(outdir, "blocked.html")),
    cp(resolve(extensionRoot, "src/blocked/blocked.css"), resolve(outdir, "blocked.css")),
    cp(resolve(extensionRoot, "rules"), resolve(outdir, "rules"), { recursive: true }),
    cp(resolve(extensionRoot, "assets"), resolve(outdir, "assets"), { recursive: true })
  ]);
};

const config = {
  entryPoints: {
    background: resolve(extensionRoot, "src/background.ts"),
    content: resolve(extensionRoot, "src/content.ts"),
    "deep-monitor": resolve(extensionRoot, "src/deep-scan/page-monitor.ts"),
    popup: resolve(extensionRoot, "src/popup/popup.ts"),
    report: resolve(extensionRoot, "src/report/report.ts"),
    options: resolve(extensionRoot, "src/options/options.ts"),
    history: resolve(extensionRoot, "src/history/history.ts"),
    blocked: resolve(extensionRoot, "src/blocked/blocked.ts")
  },
  bundle: true,
  outdir,
  format: "iife",
  target: ["chrome109", "firefox115"],
  sourcemap: true,
  minify: false,
  logLevel: "info"
};

await rm(outdir, { recursive: true, force: true });
await copyStatic();
await generateIcons();

if (watch) {
  const buildContext = await context(config);
  await buildContext.watch();
  console.log("PhishLens is watching extension sources…");
} else {
  await build(config);
  console.log(`Built extension at ${outdir}`);
}
