// Minimal strict RLP codec. Items are Uint8Array (string) or Array (list).

export function decode(input) {
  const [item, end] = decodeAt(input, 0);
  if (end !== input.length) throw new Error(`RLP: ${input.length - end} trailing bytes`);
  return item;
}

export function encode(item) {
  if (item instanceof Uint8Array) {
    if (item.length === 1 && item[0] < 0x80) return item;
    return concat([header(0x80, item.length), item]);
  }
  const body = concat(item.map(encode));
  return concat([header(0xc0, body.length), body]);
}

function decodeAt(buf, pos) {
  const b = buf[pos];
  if (b === undefined) throw new Error('RLP: unexpected end');
  if (b < 0x80) return [buf.subarray(pos, pos + 1), pos + 1];
  if (b < 0xb8) return string(buf, pos + 1, b - 0x80, b === 0x81);
  if (b < 0xc0) {
    const [len, start] = longLength(buf, pos, b - 0xb7);
    return string(buf, start, len, false);
  }
  const [len, start] = b < 0xf8 ? [b - 0xc0, pos + 1] : longLength(buf, pos, b - 0xf7);
  const end = start + len;
  if (end > buf.length) throw new Error('RLP: list overruns input');
  const items = [];
  let p = start;
  while (p < end) {
    const [item, next] = decodeAt(buf, p);
    items.push(item);
    p = next;
  }
  if (p !== end) throw new Error('RLP: list length mismatch');
  return [items, end];
}

function string(buf, start, len, singleByte) {
  const end = start + len;
  if (end > buf.length) throw new Error('RLP: string overruns input');
  if (singleByte && buf[start] < 0x80) throw new Error('RLP: non-canonical single byte');
  return [buf.subarray(start, end), end];
}

function longLength(buf, pos, lenOfLen) {
  if (buf[pos + 1] === 0) throw new Error('RLP: non-canonical length');
  let len = 0;
  for (let i = 1; i <= lenOfLen; i++) len = len * 256 + buf[pos + i];
  if (len < 56) throw new Error('RLP: non-canonical long length');
  return [len, pos + 1 + lenOfLen];
}

function header(offset, len) {
  if (len < 56) return Uint8Array.of(offset + len);
  const bytes = [];
  for (let n = len; n > 0; n = Math.floor(n / 256)) bytes.unshift(n % 256);
  return Uint8Array.of(offset + 55 + bytes.length, ...bytes);
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
