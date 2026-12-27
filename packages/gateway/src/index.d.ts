type Jwk = Record<string, any>;
export type Budget = Record<'req' | 'tin' | 'tout' | 'cost' | 'conc' | 'depth' | 'wid', number>;
export type Usage = Partial<Record<'req' | 'tin' | 'tout' | 'cost', number>>;
export interface Human { sub: string; idpIssuer: string; attestation: string; amr: string[] }
export interface Policy {
  id: string; v: number; maxDepth: number; maxTtlSec: number; revocation?: 'strict' | 'bounded';
  capabilities: Record<string, { methods: string[]; pathPrefixes: string[]; profiles?: string[] }>;
}
export interface RevocationManifest {
  v: number; iat: number; exp: number;
  keys: string[]; sessions: string[]; attestations: string[]; tenants: string[]; signature: string;
}
export interface AuditEntry { seq: number; prev: string; hash: string; ts: number; event: string; [k: string]: any }
export interface Checkpoint { iat: number; size: number; root: string; head: string; tid?: string }
export interface ProvenanceBundle {
  v: 1; attestation: string;
  chain: { passport: string; key: Jwk; authorization?: string }[];
  checkpoint?: string; receipts?: { entry: AuditEntry; proof: string[] }[];
}
export interface ProvenanceReport {
  ok: true; level: '2'; human: Human; tenant: string; audience: string[]; depth: number;
  agents: { session: string; spid: string; name: string; key: string; caps: string[]; budget: Budget; nbf: number; exp: number }[];
  receipts: AuditEntry[]; checkpoint?: Checkpoint;
}
export interface Verification {
  claims: any; seal: string; keyThumbprint: string; jwk: Jwk; human: Human; level: '1D' | '1P';
  approvedBy?: string; policy: Policy; capability?: string; degradedRevocation: boolean; remaining?: Required<Usage>;
}

export declare const PASSPORT_TYP: string;
export declare const ATTESTATION_TYP: string;
export declare const SPAWN_TYP: string;
export declare const POP_TYP: string;
export declare const APPROVAL_TYP: string;
export declare const CHECKPOINT_TYP: string;

export declare class RevocationStore {
  constructor(caKeys: Jwk[], minVersion?: number);
  version: number;
  apply(manifest: RevocationManifest, now?: number): void;
}
export declare function signRevocation(privateJwk: Jwk, body: Partial<RevocationManifest> & { v: number; iat: number; exp: number }): RevocationManifest;

export declare class AuditLog {
  constructor(o?: { file?: string; store?: { load(): AuditEntry[]; append(entry: AuditEntry): void }; signingKey?: Jwk; tenant?: string });
  entries: AuditEntry[];
  append(event: Record<string, unknown>): AuditEntry;
  checkpoint(now?: number): string;
}
export declare function verifyEntries(entries: AuditEntry[]): { entries: number; head: string };
export declare function verifyCheckpoint(jws: string, publicKeys: Jwk[], entries?: AuditEntry[]): Checkpoint;

export interface GatewayOptions {
  tenant: string; audience: string; idpKeys: Jwk[]; policies: Policy[]; revocation: RevocationStore;
  /** Require the root agent's signature on every delegated request. Default true. */
  rootApproval?: boolean;
  audit?: AuditLog; requiredAmr?: string[]; maxRevocationStalenessSec?: number; clock?: () => number;
}
export declare class Gateway {
  constructor(o: GatewayOptions);
  registerAttestation(jws: string): string;
  /** Put an approval back after a restart, with what was already used. */
  restoreAttestation(jws: string, used?: Usage): string | undefined;
  registerRoot(jws: string, key: Jwk): string;
  registerSpawn(o: { parent: string; passport: string; authorization: string; key: Jwk }): string;
  verify(jws: string, o: { method: string; path: string; tlsCertJkt?: string; popJws?: string; approvalJws?: string }): Verification;
  charge(session: string, usage: Usage): { remaining?: Required<Usage>; over: string[] };
  applyRevocation(manifest: RevocationManifest): void;
  exportProvenance(session: string): ProvenanceBundle;
  prune(now?: number): number;
  middleware(o?: { certThumbprint?: (req: any) => string | undefined; onError?: (e: unknown) => void }): (req: any, res: any, next: (e?: any) => void) => void;
}
export declare function verifyProvenance(bundle: ProvenanceBundle, trust: { idpKeys: Jwk[]; auditKeys?: Jwk[]; tenant?: string }): ProvenanceReport;
export declare function verifyLineage(jws: string, ctx: any, opts?: any): Verification;

interface PassportOptions {
  agentKey: Jwk; profile: string; budget: Budget; caps?: string[]; spid?: string; name?: string;
  audience?: string | string[]; bindKey?: Jwk; id?: string; sqn?: number; ttl?: number; now?: number;
}
export declare function issueAttestation(o: {
  idpKey: Jwk; issuer: string; human: string; audience: string | string[]; tenant: string; agentKey: Jwk; spid: string;
  name?: string; caps: string[]; policy: { id: string; v: number }; budget: Budget; amr: string[]; id?: string; ttl?: number; now?: number;
}): string;
export declare function issueRootPassport(o: PassportOptions & { attestation: string }): string;
export declare function spawnPassport(o: PassportOptions & { parent: string; parentKey: Jwk }): { passport: string; authorization: string };
export declare function approveRequest(o: { rootKey: Jwk; passport: string; method: string; path: string; now?: number }): string;
export declare function provePossession(o: { key: Jwk; passport: string; method: string; path: string; now?: number }): string;
