// Small line-icon set (24px grid, stroke = currentColor).
import type { ReactNode } from 'react';

const I = ({ children, title }: { children: ReactNode; title?: string }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden={title ? undefined : true} role={title ? 'img' : undefined}>
    {title && <title>{title}</title>}
    {children}
  </svg>
);

export const IconHome = () => <I><path d="M3 11l9-7 9 7" /><path d="M5 10v10h14V10" /><path d="M10 20v-6h4v6" /></I>;
export const IconBox = () => <I><path d="M3 7l9-4 9 4-9 4-9-4z" /><path d="M3 7v10l9 4 9-4V7" /><path d="M12 11v10" /></I>;
export const IconPlus = () => <I><rect x="3" y="3" width="18" height="18" rx="3" /><path d="M12 8v8M8 12h8" /></I>;
export const IconShield = () => <I><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z" /><path d="M9 12l2 2 4-4" /></I>;
export const IconScale = () => <I><path d="M12 3v18M7 21h10" /><path d="M5 7h14" /><path d="M5 7l-3 6a3 3 0 006 0L5 7zM19 7l-3 6a3 3 0 006 0l-3-6z" /></I>;
export const IconList = () => <I><path d="M8 6h13M8 12h13M8 18h13" /><path d="M3 6h.01M3 12h.01M3 18h.01" /></I>;
export const IconPhone = () => <I><rect x="6" y="2" width="12" height="20" rx="2.5" /><path d="M11 18h2" /></I>;
export const IconDisk = () => <I><rect x="3" y="5" width="18" height="14" rx="2" /><circle cx="12" cy="12" r="3.5" /><path d="M12 12l3.5-2" /><path d="M6 8h.01" /></I>;
export const IconChip = () => <I><rect x="6" y="6" width="12" height="12" rx="1.5" /><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" /></I>;
export const IconUsb = () => <I><rect x="7" y="9" width="10" height="13" rx="2" /><path d="M9 9V3h6v6" /><path d="M11 5h.01M13 5h.01" /></I>;
export const IconVideo = () => <I><rect x="2" y="6" width="14" height="12" rx="2" /><path d="M16 10l6-3v10l-6-3" /></I>;
export const IconNetwork = () => <I><path d="M7 18a4 4 0 01-.5-8 6 6 0 0111.4-1.5A4.5 4.5 0 0118 18H7z" /></I>;
export const IconDoc = () => <I><path d="M14 3H6v18h12V7l-4-4z" /><path d="M14 3v4h4M9 13h6M9 17h6" /></I>;
export const IconFile = () => <I><path d="M14 3H6v18h12V7l-4-4z" /><path d="M14 3v4h4" /></I>;
export const IconExtract = () => <I><path d="M14 3H6v18h12V7l-4-4z" /><path d="M12 10v7M9 14l3 3 3-3" /></I>;
export const IconLock = () => <I><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 018 0v4" /></I>;
export const IconLink = () => <I><path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1" /><path d="M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1" /></I>;
export const IconFingerprint = () => <I><path d="M12 11v3a8 8 0 01-1.5 4.5" /><path d="M8 13a4 4 0 018 0v1a12 12 0 01-.9 4.5" /><path d="M5 15a7 7 0 0114 -3.5" /><path d="M5.5 7.5A9 9 0 0121 12v1" /></I>;
export const IconCheck = () => <I><circle cx="12" cy="12" r="9" /><path d="M8 12l3 3 5-6" /></I>;
export const IconX = () => <I><circle cx="12" cy="12" r="9" /><path d="M9 9l6 6M15 9l-6 6" /></I>;
export const IconDownload = () => <I><path d="M12 3v12M7 10l5 5 5-5" /><path d="M4 21h16" /></I>;
export const IconPrint = () => <I><path d="M6 9V3h12v6" /><rect x="3" y="9" width="18" height="8" rx="2" /><path d="M6 14h12v7H6z" /></I>;
export const IconSearch = () => <I><circle cx="11" cy="11" r="7" /><path d="M20 20l-4-4" /></I>;
export const IconOut = () => <I><path d="M15 4h4v16h-4" /><path d="M10 8l-4 4 4 4M6 12h10" /></I>;
export const IconKey = () => <I><circle cx="8" cy="15" r="4" /><path d="M11 12l9-9M17 6l3 3" /></I>;
export const IconHandover = () => <I><path d="M4 12h12M12 7l5 5-5 5" /><path d="M20 4v16" /></I>;
export const IconPeople = () => <I><circle cx="9" cy="8" r="3.5" /><path d="M2.5 20a6.5 6.5 0 0113 0" /><circle cx="17" cy="9" r="2.5" /><path d="M15.5 14.2A5 5 0 0121.5 19" /></I>;
export const IconSun = () => <I><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></I>;
export const IconInbox = () => <I><path d="M3 13l3-8h12l3 8" /><path d="M3 13v6h18v-6h-5l-1 2h-6l-1-2H3z" /></I>;
export const IconGavel = () => <I><path d="M14 4l6 6M11 7l6 6M9.5 8.5l6 6" /><path d="M12.5 11.5L4 20" /><path d="M3 21h8" /></I>;
export const IconMotion = () => <I><path d="M3 12c2.5-5 5.5-5 8 0s5.5 5 8 0" /><circle cx="21" cy="12" r="1" /><path d="M3 7h3M3 17h5" /></I>;
export const IconTrace = () => <I><rect x="3" y="4" width="13" height="11" rx="1.5" /><path d="M3 12l3.5-3 3 2.5 2-1.5 4.5 4" /><circle cx="16.5" cy="16.5" r="3.5" /><path d="M19 19l2.5 2.5" /></I>;
export const IconStego = () => <I><rect x="3" y="3" width="18" height="18" rx="2" /><path d="M3 9h18M3 15h18M9 3v18M15 3v18" opacity=".45" /><rect x="9" y="9" width="6" height="6" fill="currentColor" stroke="none" opacity=".8" /></I>;
export const IconChart = () => <I><path d="M4 20V4M4 20h16" /><path d="M8 16l4-5 3 3 5-7" /></I>;
export const IconEye = () => <I><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></I>;

export function EvidenceIcon({ type }: { type: string }) {
  switch (type) {
    case 'Mobile phone': return <IconPhone />;
    case 'Computer disk image': return <IconDisk />;
    case 'Memory dump': return <IconChip />;
    case 'Removable media': return <IconUsb />;
    case 'CCTV / video': return <IconVideo />;
    case 'Network or cloud capture': return <IconNetwork />;
    case 'Document or export': return <IconDoc />;
    case 'Extracted file': return <IconExtract />;
    default: return <IconFile />;
  }
}

export function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 34 34" aria-hidden="true">
      <rect x="1" y="1" width="32" height="32" rx="6" fill="#121a24" stroke="#f2b33d" strokeWidth="1.5" />
      <path d="M17 6l9 3.4v6.4c0 5.5-3.8 9.3-9 10.6-5.2-1.3-9-5.1-9-10.6V9.4L17 6z" fill="none" stroke="#f2b33d" strokeWidth="1.6" />
      <path d="M13 16.5a4 4 0 018 0v1.2c0 1.8-.4 3.3-1 4.6M17 16.5v1.5c0 1.6-.4 3-1.1 4.2M15 13.2a4.2 4.2 0 016.2 1.4" fill="none" stroke="#34d39e" strokeWidth="1.3" strokeLinecap="round" />
    </svg>
  );
}
