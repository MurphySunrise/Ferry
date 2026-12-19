// Draws Ferry's app icon and tray icon and writes them as PNG files.
// Plain Node, no dependencies:  node gui/dev/make-icons.mjs
// Then (macOS) build the .icns:  iconutil -c icns gui/src-tauri/icons/icon.iconset -o gui/src-tauri/icons/icon.icns
import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const out = join(dirname(fileURLToPath(import.meta.url)), '..', 'src-tauri', 'icons');

const crcTable = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}
function png(size, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

function inPolygon(px, py, pts) {
  let inside = false;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const [xi, yi] = pts[i];
    const [xj, yj] = pts[j];
    if (yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}
function inRoundRect(px, py, x0, y0, x1, y1, r) {
  if (px < x0 || px > x1 || py < y0 || py > y1) return false;
  const cx = Math.min(Math.max(px, x0 + r), x1 - r);
  const cy = Math.min(Math.max(py, y0 + r), y1 - r);
  return (px - cx) ** 2 + (py - cy) ** 2 <= r * r;
}

// The glyph in unit coordinates (0..1): a small boat with one sail and a wave.
const hull = [[0.2, 0.6], [0.8, 0.6], [0.69, 0.74], [0.31, 0.74]];
const sailMain = [[0.47, 0.2], [0.47, 0.54], [0.24, 0.54]];
const sailJib = [[0.53, 0.3], [0.74, 0.54], [0.53, 0.54]];
function inGlyph(u, v) {
  if (inPolygon(u, v, hull) || inPolygon(u, v, sailMain) || inPolygon(u, v, sailJib)) return true;
  // wave: a thin sine band under the hull
  const wave = 0.815 + 0.018 * Math.sin((u - 0.2) * Math.PI * 6);
  return u > 0.2 && u < 0.8 && Math.abs(v - wave) < 0.02;
}

function render(size, pixel) {
  const ss = 4;
  const rgba = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const c = pixel((x + (sx + 0.5) / ss) / size, (y + (sy + 0.5) / ss) / size);
          r += c[0] * c[3]; g += c[1] * c[3]; b += c[2] * c[3]; a += c[3];
        }
      }
      const i = (y * size + x) * 4;
      if (a > 0) {
        rgba[i] = Math.round(r / a);
        rgba[i + 1] = Math.round(g / a);
        rgba[i + 2] = Math.round(b / a);
      }
      rgba[i + 3] = Math.round((a / (ss * ss)) * 255);
    }
  }
  return png(size, rgba);
}

// App icon: muted steel-blue rounded square (macOS proportions) with a white glyph.
function appPixel(u, v) {
  const m = 0.1; // margin around the plate
  if (!inRoundRect(u, v, m, m, 1 - m, 1 - m, 0.18)) return [0, 0, 0, 0];
  const gu = (u - m) / (1 - 2 * m);
  const gv = (v - m) / (1 - 2 * m);
  if (inGlyph(gu, gv + 0.02)) return [246, 248, 250, 1];
  const t = gv;
  return [Math.round(118 - 34 * t), Math.round(143 - 34 * t), Math.round(166 - 32 * t), 1];
}
// Tray icon: black glyph on transparent, used as a macOS template image.
function trayPixel(u, v) {
  const s = 1.24; // enlarge the glyph to fill the menu-bar slot
  const gu = (u - 0.5) / s + 0.5;
  const gv = (v - 0.5) / s + 0.52;
  return inGlyph(gu, gv) ? [0, 0, 0, 1] : [0, 0, 0, 0];
}

mkdirSync(join(out, 'icon.iconset'), { recursive: true });
const write = (name, buf) => writeFileSync(join(out, name), buf);
write('icon.png', render(512, appPixel));
write('32x32.png', render(32, appPixel));
write('128x128.png', render(128, appPixel));
write('128x128@2x.png', render(256, appPixel));
write('tray.png', render(44, trayPixel));
for (const [name, size] of [
  ['icon_16x16.png', 16], ['icon_16x16@2x.png', 32], ['icon_32x32.png', 32], ['icon_32x32@2x.png', 64],
  ['icon_128x128.png', 128], ['icon_128x128@2x.png', 256], ['icon_256x256.png', 256],
  ['icon_256x256@2x.png', 512], ['icon_512x512.png', 512], ['icon_512x512@2x.png', 1024],
]) {
  write(join('icon.iconset', name), render(size, appPixel));
}
console.log('icons written to', out);
