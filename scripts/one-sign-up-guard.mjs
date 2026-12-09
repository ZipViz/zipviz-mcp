// Structural rules for contracts/one-sign-up.json. The generator refuses to
// write, and CI's --check fails, when any rule breaks. Exported so the tests
// can prove each rule trips on a deliberately broken copy.

const OWNER_SETUP_ACTIONS = ['link', 'register', 'choose'];
const SUBJECT_PLATFORM_ID = /^[a-z][a-z0-9.-]{0,31}$/;

function* properties(node, path) {
  if (!node || typeof node !== 'object') return;
  if (node.properties && typeof node.properties === 'object') {
    for (const [name, child] of Object.entries(node.properties)) {
      yield [path + '.' + name, name, child];
      yield* properties(child, path + '.' + name);
    }
  }
  if (node.items) yield* properties(node.items, path + '[]');
}

const sameSet = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

export function checkOneSignUpContract(source) {
  const problems = [];
  const meta = source['x-zipviz'];
  const defs = source.$defs;
  const forbidden = new RegExp(meta.privateMaterial.forbiddenFieldPattern, 'i');
  for (const [defName, def] of Object.entries(defs)) {
    if (def.type === 'object' && def.additionalProperties !== false) problems.push(defName + ' is not closed');
    for (const [path, name, child] of properties(def, defName)) {
      if (forbidden.test(name)) problems.push(path + ' looks like private material or a file path');
      if (child.type === 'object' && child.additionalProperties !== false) problems.push(path + ' is not closed');
      if (child.type === 'string' && !child.pattern) problems.push(path + ' is a string without a pattern');
      if (child.type === 'string' && child.pattern) {
        const re = new RegExp(child.pattern);
        for (const probe of meta.privateMaterial.pathProbes) {
          if (re.exec(probe)?.[0] === probe) problems.push(path + ' accepts a file path: ' + probe);
        }
      }
      if (child.type === 'array' || child.additionalProperties === true) problems.push(path + ' is open-ended');
    }
  }
  for (const [kind, rule] of Object.entries(meta.refKinds)) {
    const re = new RegExp(rule.pattern);
    for (const probe of meta.privateMaterial.pathProbes) {
      if (re.exec(probe)?.[0] === probe) problems.push('refKinds.' + kind + ' accepts a file path: ' + probe);
    }
  }
  const platforms = Object.keys(meta.platforms);
  for (const def of ['StartHint', 'AskFields']) {
    if (!sameSet(defs[def].properties.platform.enum, platforms)) problems.push(def + '.platform differs from x-zipviz.platforms');
  }
  const platformId = new RegExp(meta.platformIdPattern);
  for (const [id, rule] of Object.entries(meta.platforms)) {
    if (platformId.exec(id)?.[0] !== id || !SUBJECT_PLATFORM_ID.test(id)) problems.push('platform id ' + id + ' breaks the id rule');
    if (!Array.isArray(rule.actions) || !rule.actions.length || rule.actions.some(a => !OWNER_SETUP_ACTIONS.includes(a)))
      problems.push('platform ' + id + ' has a bad actions list');
    if (!['required', 'optional', 'none'].includes(rule.agentRef)) problems.push('platform ' + id + ' has no agentRef rule');
    if ((rule.agentRef === 'none') !== (rule.agentRefKinds.length === 0)) problems.push('platform ' + id + ' agentRef and agentRefKinds disagree');
    for (const kind of [...rule.agentRefKinds, ...rule.ownerRefKinds]) {
      if (kind === 'signer-label') problems.push('platform ' + id + ' lets a hint set a signer-label');
      if (!meta.refKinds[kind]) problems.push('platform ' + id + ' uses unknown ref kind ' + kind);
    }
  }
  const labels = Object.keys(meta.custody.labels);
  for (const def of [['KeyMade', 'custody'], ['AskFields', 'custody_reported']]) {
    if (!sameSet(defs[def[0]].properties[def[1]].enum, labels)) problems.push(def.join('.') + ' differs from custody labels');
  }
  if (!sameSet(defs.StartHint.properties.action.enum, OWNER_SETUP_ACTIONS)) problems.push('StartHint.action differs from owner-setup actions');
  if (JSON.stringify(meta.platforms.ans?.actions) !== '["link"]') problems.push('ANS is link only (decision 7)');
  for (const decision of meta.decisions ?? []) {
    if (decision.status !== 'decided' || !decision.source) problems.push('decision ' + decision.id + ' is not recorded as decided');
  }
  for (const [label, rule] of Object.entries(meta.custody.labels)) {
    if (!/\(reported\)$/.test(rule.card ?? '')) problems.push('custody label ' + label + ' must show as reported');
  }
  if (meta.refKinds['signer-label'].writer !== 'signer only') problems.push('signer-label must be written by the signer only');
  for (const field of ['agent_ref', 'owner_ref', 'platform', 'action', 'wanted_name', 'v', 'type']) {
    if (meta.hint.authorityFields.includes(field)) problems.push('authority list blocks hint field ' + field);
  }
  return problems;
}
