// Role workspaces: each role gets its own desk, navigation and actions.
// The server enforces the same rules (who may register evidence or record extractions).
import type { User } from '../api';

export type RoleKey = 'officer' | 'analyst' | 'storekeeper' | 'court' | 'admin';
export type NavKey = 'home' | 'items' | 'intake' | 'committee' | 'users' | 'verify' | 'trace' | 'log';

export function roleKey(u: User | null): RoleKey {
  if (!u) return 'officer';
  if (u.is_admin || u.role === 'Lab administrator') return 'admin';
  switch (u.role) {
    case 'Forensic analyst': return 'analyst';
    case 'Evidence-room officer': return 'storekeeper';
    case 'Court expert': return 'court';
    default: return 'officer';
  }
}

export const DESK: Record<RoleKey, { desk: string; tagline: string; nav: NavKey[]; locker: string }> = {
  officer: {
    desk: 'Field desk',
    tagline: 'Register what you seize and hand it to the lab. Every step you sign is sealed by the committee.',
    nav: ['home', 'intake', 'items', 'verify'],
    locker: 'My seizures & evidence',
  },
  analyst: {
    desk: 'Examination desk',
    tagline: 'Your examination queue, extractions and handovers. Every record carries your post-quantum signature.',
    nav: ['home', 'items', 'intake', 'verify', 'trace', 'log'],
    locker: 'Evidence locker',
  },
  storekeeper: {
    desk: 'Evidence room',
    tagline: 'Storage register for everything in the evidence room: check items in, release them against a signed handover.',
    nav: ['home', 'items', 'log'],
    locker: 'Storage register',
  },
  court: {
    desk: 'Court desk',
    tagline: 'Review cases, verify chains of custody and print reports. Read-only: you cannot register or alter evidence.',
    nav: ['home', 'items', 'verify', 'trace'],
    locker: 'Case evidence',
  },
  admin: {
    desk: 'Lab overview',
    tagline: 'The whole laboratory at a glance: evidence, people, the attestation committee and its keys.',
    nav: ['home', 'items', 'intake', 'committee', 'users', 'verify', 'trace', 'log'],
    locker: 'Evidence locker',
  },
};

export const canRegister = (u: User | null) => ['officer', 'analyst', 'admin'].includes(roleKey(u));
export const canExtract = (u: User | null) => ['analyst', 'admin'].includes(roleKey(u));
export const canTrace = (u: User | null) => ['analyst', 'admin', 'court'].includes(roleKey(u));
export const isImageName = (name: string | undefined) => /\.(png|jpe?g|bmp|tiff?|gif|webp)$/i.test(name ?? '');

/** The roles a person can pick on the welcome screen, with the desk each one opens. */
export const ROLE_CARDS: { role: string; key: RoleKey; slug: string; blurb: string }[] = [
  { role: 'Lab administrator', key: 'admin', slug: 'admin', blurb: 'Sets up the lab, manages people and the attestation committee.' },
  { role: 'Seizing officer', key: 'officer', slug: 'officer', blurb: 'Registers evidence seized at a scene and hands it to the lab.' },
  { role: 'Forensic analyst', key: 'analyst', slug: 'analyst', blurb: 'Takes custody, examines evidence and records extractions.' },
  { role: 'Evidence-room officer', key: 'storekeeper', slug: 'storekeeper', blurb: 'Checks items into storage and releases them against a signed handover.' },
  { role: 'Court expert', key: 'court', slug: 'court', blurb: 'Reviews cases, verifies chains of custody and prints reports.' },
];

export const roleBySlug = (slug: string | null) => ROLE_CARDS.find((r) => r.slug === slug) ?? null;
