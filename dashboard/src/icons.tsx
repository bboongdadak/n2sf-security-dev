import type { CSSProperties } from 'react';

export type IconName = 'grid' | 'list' | 'activity' | 'shield' | 'refresh' | 'search' | 'chevron' | 'close' | 'check' | 'clock' | 'sliders' | 'database' | 'alert' | 'file' | 'layers' | 'arrow' | 'download';
const paths: Record<IconName, string[]> = {
  grid: ['M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z'],
  list: ['M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01'],
  activity: ['M3 12h4l3-8 4 16 3-8h4'],
  shield: ['M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6z', 'm8 12 3 3 5-6'],
  refresh: ['M20 7v5h-5', 'M20 12a8 8 0 1 0-2.2 5.5', 'M20 7l-2.7-2.2'],
  search: ['M21 21l-5-5', 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0'],
  chevron: ['m9 5 7 7-7 7'],
  close: ['m6 6 12 12M6 18 18 6'],
  check: ['m5 12 4 4L19 6'],
  clock: ['M12 8v5l3 2', 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0'],
  sliders: ['M4 7h9m4 0h3M4 17h3m4 0h9', 'M13 4v6M7 14v6'],
  database: ['M20 6c0 2-3.6 3-8 3S4 8 4 6s3.6-3 8-3 8 1 8 3Z', 'M4 6v12c0 2 3.6 3 8 3s8-1 8-3V6M4 12c0 2 3.6 3 8 3s8-1 8-3'],
  alert: ['m12 3 10 18H2z', 'M12 9v5M12 17h.01'],
  file: ['M14 2H5v20h14V7zM14 2v5h5M8 12h8M8 16h6'],
  layers: ['m12 3 10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5'],
  arrow: ['M4 12h16m-6-6 6 6-6 6'],
  download: ['M12 3v12m-4-4 4 4 4-4M4 16v5h16v-5'],
};
export function Icon({ name, size = 20, className = '', style }: { name: IconName; size?: number; className?: string; style?: CSSProperties }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className} style={style}>{paths[name].map((d, i) => <path key={i} d={d} />)}</svg>;
}
