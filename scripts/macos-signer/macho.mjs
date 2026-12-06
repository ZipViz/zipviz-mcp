// Structural validation only. This cannot establish a native host's behavior.
const CPUS = new Map([[0x0100000c, 'arm64'], [0x01000007, 'x86_64']]);
export function inspectMachO(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 32 || bytes.length > 128 * 1024 * 1024)
    throw new Error('Invalid Mach-O executable');
  const inspectSlice = (start, length) => {
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(length) || length < 32 || start < 0 || start + length > bytes.length)
      throw new Error('Invalid Mach-O slice');
    const b = bytes.subarray(start, start + length);
    if (b.readUInt32LE(0) !== 0xfeedfacf || b.readUInt32LE(12) !== 2)
      throw new Error('Expected a 64-bit Mach-O executable');
    const cpu = b.readUInt32LE(4), arch = CPUS.get(cpu), subtype = b.readUInt32LE(8) & 0xffffff;
    if (!arch || (arch === 'arm64' ? subtype !== 0 : subtype !== 3))
      throw new Error('Unsupported Mach-O architecture');
    const commands = b.readUInt32LE(16), size = b.readUInt32LE(20);
    if (commands > 4096 || size > length - 32)
      throw new Error('Invalid Mach-O load commands');
    let offset = 32, signaturePresent = false;
    for (let i = 0; i < commands; i++) {
      if (offset + 8 > 32 + size)
        throw new Error('Truncated Mach-O command');
      const command = b.readUInt32LE(offset), commandSize = b.readUInt32LE(offset + 4);
      if (commandSize < 8 || commandSize % 4 || offset + commandSize > 32 + size)
        throw new Error('Invalid Mach-O command size');
      if (command === 0x1d)
        signaturePresent = true;
      if (command === 0x27)
        throw new Error('Embedded loader environment is forbidden');
      offset += commandSize;
    }
    if (offset !== 32 + size)
      throw new Error('Inconsistent Mach-O command table');
    return { arch, signaturePresent };
  };
  const magic = bytes.readUInt32BE(0), slices = [];
  if (magic === 0xcafebabe || magic === 0xcafebabf) {
    const count = bytes.readUInt32BE(4), wide = magic === 0xcafebabf, stride = wide ? 32 : 20;
    if (count < 1 || count > 2 || 8 + count * stride > bytes.length)
      throw new Error('Invalid universal Mach-O header');
    const spans = [];
    for (let i = 0; i < count; i++) {
      const offset = 8 + i * stride;
      const start = wide ? Number(bytes.readBigUInt64BE(offset + 8)) : bytes.readUInt32BE(offset + 8);
      const length = wide ? Number(bytes.readBigUInt64BE(offset + 16)) : bytes.readUInt32BE(offset + 12);
      if (start < 8 + count * stride || spans.some(([s, n]) => start < s + n && s < start + length))
        throw new Error('Overlapping Mach-O slices');
      const slice = inspectSlice(start, length);
      if (CPUS.get(bytes.readUInt32BE(offset)) !== slice.arch || slices.some(s => s.arch === slice.arch))
        throw new Error('Mismatched universal architecture');
      spans.push([start, length]);
      slices.push(slice);
    }
  }
  else
    slices.push(inspectSlice(0, bytes.length));
  return { architectures: slices.map(s => s.arch).sort(), signaturePresent: slices.some(s => s.signaturePresent) };
}
