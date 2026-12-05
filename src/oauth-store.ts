import {
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { ensureDirs, SSS_DIR } from './config.js';

export type OAuthClient = {
  client_id: string;
  client_name?: string;
  redirect_uris: string[];
  token_endpoint_auth_method: 'none' | 'client_secret_post';
  client_secret?: string;
};

type PersistedOAuthState = {
  version: 1;
  clients: Record<string, OAuthClient>;
  used_codes: Record<string, number>;
};

const OAUTH_STATE_FILE = () => join(SSS_DIR(), 'oauth-state.json');

function validClient(value: unknown): value is OAuthClient {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const client = value as Partial<OAuthClient>;
  return typeof client.client_id === 'string'
    && Array.isArray(client.redirect_uris)
    && client.redirect_uris.every(uri => typeof uri === 'string')
    && (client.token_endpoint_auth_method === 'none' || client.token_endpoint_auth_method === 'client_secret_post')
    && (client.client_name === undefined || typeof client.client_name === 'string')
    && (client.client_secret === undefined || typeof client.client_secret === 'string');
}

function readState(): PersistedOAuthState {
  const path = OAUTH_STATE_FILE();
  if (!existsSync(path)) return { version: 1, clients: {}, used_codes: {} };
  const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Expected an object in ${path}`);
  }
  const state = parsed as Partial<PersistedOAuthState>;
  if (state.version !== 1 || !state.clients || typeof state.clients !== 'object' || Array.isArray(state.clients)
      || !state.used_codes || typeof state.used_codes !== 'object' || Array.isArray(state.used_codes)) {
    throw new Error(`Unsupported OAuth state in ${path}`);
  }
  const clients: Record<string, OAuthClient> = Object.create(null);
  for (const [clientId, client] of Object.entries(state.clients)) {
    if (clientId === '__proto__' || !validClient(client) || client.client_id !== clientId) {
      throw new Error(`Invalid OAuth client in ${path}`);
    }
    clients[clientId] = client;
  }
  const usedCodes: Record<string, number> = Object.create(null);
  for (const [jti, expiresAt] of Object.entries(state.used_codes)) {
    if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) {
      throw new Error(`Invalid OAuth code state in ${path}`);
    }
    usedCodes[jti] = expiresAt;
  }
  return { version: 1, clients, used_codes: usedCodes };
}

function writeState(state: PersistedOAuthState): void {
  const path = OAUTH_STATE_FILE();
  const dir = dirname(path);
  const temp = join(dir, `.${randomUUID()}.tmp`);
  let fd: number | undefined;
  try {
    fd = openSync(temp, 'wx', 0o600);
    writeFileSync(fd, JSON.stringify(state, null, 2) + '\n', 'utf8');
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(temp, path);
    const dirFd = openSync(dir, 'r');
    try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
  } catch (error) {
    if (fd !== undefined) closeSync(fd);
    if (existsSync(temp)) unlinkSync(temp);
    throw error;
  }
}

export class OAuthStateStore {
  private clients: Map<string, OAuthClient>;
  private usedCodes: Map<string, number>;

  constructor() {
    ensureDirs();
    const state = readState();
    this.clients = new Map(Object.entries(state.clients));
    this.usedCodes = new Map(Object.entries(state.used_codes));
    this.prune();
  }

  getClient(clientId: string): OAuthClient | undefined {
    return this.clients.get(clientId);
  }

  registerClient(client: OAuthClient): void {
    const clients = new Map(this.clients);
    clients.set(client.client_id, client);
    this.persist(clients, this.usedCodes);
    this.clients = clients;
  }

  hasUsedCode(jti: string): boolean {
    return this.usedCodes.has(jti);
  }

  markCodeUsed(jti: string, expiresAt: number): void {
    const usedCodes = new Map(this.usedCodes);
    usedCodes.set(jti, expiresAt);
    this.persist(this.clients, usedCodes);
    this.usedCodes = usedCodes;
  }

  prune(): void {
    const now = Date.now();
    const usedCodes = new Map([...this.usedCodes].filter(([, expiresAt]) => expiresAt > now));
    if (usedCodes.size !== this.usedCodes.size) {
      this.persist(this.clients, usedCodes);
      this.usedCodes = usedCodes;
    }
  }

  private persist(clients: Map<string, OAuthClient>, usedCodes: Map<string, number>): void {
    const state: PersistedOAuthState = {
      version: 1,
      clients: Object.fromEntries(clients),
      used_codes: Object.fromEntries(usedCodes),
    };
    writeState(state);
  }
}
