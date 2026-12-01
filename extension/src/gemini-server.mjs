export const DEFAULT_DECISION_PORT = 18001;
// All supported services now share the port already stored by earlier installs.
const storageKey = 'geminiDecisionServer';

export function isDecisionPort(port) {
  return Number.isInteger(port) && port >= 1024 && port <= 65535;
}

export async function readDecisionServer(storage) {
  const setting = (await storage.get(storageKey))[storageKey];
  if (setting === undefined) return {port:DEFAULT_DECISION_PORT, revision:null};
  if (!isDecisionPort(setting?.port) || typeof setting.revision !== 'string' || !setting.revision) {
    throw new Error('invalid_decision_server_setting');
  }
  return setting;
}

export async function saveDecisionPort(storage, port) {
  if (!isDecisionPort(port)) throw new Error('invalid_decision_port');
  // A change away and back must still invalidate a verdict from the earlier configuration.
  const setting = {port, revision:crypto.randomUUID()};
  await storage.set({[storageKey]:setting});
  return setting;
}
