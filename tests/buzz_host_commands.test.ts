import { describe, expect, it } from 'vitest';
import { validateBuzzV1HostCommands as validate } from './fixtures/buzz-v1-host-commands.js';
const command = { id: 'example.command', program: 'codesign', args: [] as string[], maxOutputBytes: 128 };
describe('released Buzz v1.0.11 HostCommand validation contract', () => {
  it.each(['test', 'codesign', 'uname', 'A_0.-z', '.', '..', 'x'.repeat(80)])('accepts valid_program %s', program => {
    expect(() => validate([{ ...command, program }])).not.toThrow();
  });
  it.each(['/usr/bin/test','/usr/bin/codesign','bin/codesign','bin\\codesign','', 'x'.repeat(81),'códesign','codesign\n','code sign','code\0sign'])('rejects invalid_program %#', program => {
    expect(() => validate([{ ...command, program }])).toThrow('Invalid host command declaration');
  });
  it.each(['','A','has_underscore','-prefix','suffix-','two..parts','two--parts','two.-parts','é','x'.repeat(81)])('rejects invalid command IDs %#', id => {
    expect(() => validate([{ ...command, id }])).toThrow('Invalid identifier');
  });
  it('rejects duplicate IDs even when programs differ', () => {
    expect(() => validate([command, { ...command, program: 'test' }])).toThrow('Invalid host command declaration');
  });
  it('bounds command declarations independently of argument count', () => {
    expect(() => validate(Array.from({length:16},(_,i)=>({...command,id:'command-'+i})))).not.toThrow();
    expect(() => validate(Array.from({length:17},(_,i)=>({...command,id:'command-'+i})))).toThrow('Too many host declarations');
  });
  it('accepts the exact UTF-8 argument and declaration limits', () => {
    expect(() => validate([{ ...command, args: Array(16).fill('🦊'.repeat(256)), maxInputBytes: 65536, maxOutputBytes: 1048576 }])).not.toThrow();
    expect(() => validate([{ ...command, args: ['line\nbreak', ''], maxInputBytes: 1, maxOutputBytes: 1 }])).not.toThrow();
    expect(() => validate([{ id:'without.limits',program:'test',args:[] }])).not.toThrow();
  });
  it.each([
    { args: Array(17).fill('a') }, { args: ['x'.repeat(1025)] }, { args: ['🦊'.repeat(257)] }, { args: ['a\0b'] },
    { args: [1] }, { args: undefined }, { maxOutputBytes: 0 }, { maxOutputBytes: 1048577 },
    { maxOutputBytes: 1.5 }, { maxOutputBytes: true }, { maxInputBytes: 0 }, { maxInputBytes: 65537 },
    { maxInputBytes: -1 }, { extra: true },
  ])('rejects malformed or out-of-bounds declarations %#', changed => {
    expect(() => validate([{ ...command, ...changed }])).toThrow('Invalid host command declaration');
  });
});
