// Independent released Buzz v1.0.11 HostCommand/Manifest validation contract.
// Source: block/buzz-app 142816e6 crates/plugin-manager/src/lib.rs:
// HostCommand :137-158, valid_program :225-235, Manifest::validate :275-361,
// valid_id :390-403. The same rules, unchanged, are in v1.0.22 (3076796f:
// HostCommand :172-191, valid_artifact :265, valid_program :325, valid_id :609).
// Keep this fixture independent of ZipViz's generator.
type Row = Record<string, unknown>;
const row = (value: unknown): value is Row => !!value && typeof value === 'object' && !Array.isArray(value);
const bytes = (value: string) => new TextEncoder().encode(value).byteLength;
const validId = (id: unknown) => typeof id === 'string' && id.length >= 1 && id.length <= 80 && /^[a-z]/.test(id) && !/[^a-z0-9.-]/.test(id) &&
  id.split(/[.-]/).every(segment => segment.length > 0);
const validHash = (value: unknown) => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
function validArtifact(value: unknown): boolean {
  if (!row(value) || Object.keys(value).some(key => !['path','sha256','siblings'].includes(key)) ||
      typeof value.path !== 'string' || !(value.path.startsWith('/') || value.path.startsWith('~/')) ||
      bytes(value.path) > 4096 || value.path.includes('\0') || !validHash(value.sha256)) return false;
  const siblings = value.siblings === undefined ? [] : value.siblings;
  if (!Array.isArray(siblings) || siblings.length > 16) return false;
  const names = new Set();
  return siblings.every(sibling => row(sibling) && Object.keys(sibling).every(key => ['name','sha256'].includes(key)) &&
    typeof sibling.name === 'string' && sibling.name.length >= 1 && sibling.name.length <= 80 && !/[^A-Za-z0-9._-]/.test(sibling.name) &&
    sibling.name !== '.' && sibling.name !== '..' && validHash(sibling.sha256) && !names.has(sibling.name) && !!names.add(sibling.name));
}
export function validateBuzzV1HostCommands(commands: unknown): void {
  if (!Array.isArray(commands)) throw new Error('Invalid host command declaration');
  if (commands.length > 16) throw new Error('Too many host declarations');
  const ids = new Set<string>();
  for (const command of commands) {
    if (!row(command) || Object.keys(command).some(key => !['id','program','args','maxInputBytes','maxOutputBytes','artifact'].includes(key)))
      throw new Error('Invalid host command declaration');
    if (!validId(command.id)) throw new Error('Invalid identifier (use lowercase letters, digits, dots or hyphens)');
    const id = command.id as string;
    const limit = (value: unknown, max: number) => value === undefined || value === null ||
      typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 && value <= max;
    if (ids.has(id) || typeof command.program !== 'string' || command.program.length < 1 || command.program.length > 80 || /[^A-Za-z0-9._-]/.test(command.program) ||
        !Array.isArray(command.args) || command.args.length > 16 ||
        !command.args.every(arg => typeof arg === 'string' && bytes(arg) <= 1024 && !arg.includes('\0')) ||
        !limit(command.maxInputBytes, 65536) || !limit(command.maxOutputBytes, 1048576) ||
        command.artifact !== undefined && command.artifact !== null && !validArtifact(command.artifact))
      throw new Error('Invalid host command declaration');
    ids.add(id);
  }
}
