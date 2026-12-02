export type CheckinDetectionState = 'matched' | 'ambiguous' | 'unknown' | 'needs_login' | 'blocked' | 'temporary_failure';
export type CheckinDetection = {
  detectedAt: string;
  accountId: number | null;
} & (
  | { state: 'matched'; presetId: string }
  | { state: 'ambiguous'; candidates: string[] }
  | { state: 'unknown' | 'needs_login' | 'blocked' | 'temporary_failure' }
);

export declare const checkinDetectionLabels: Record<CheckinDetectionState, string>;
