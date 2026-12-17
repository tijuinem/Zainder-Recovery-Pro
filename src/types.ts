import {t} from './i18n.ts';

export type {
  AuditLogEntry,
  CarvedFileEntry,
  CarvedSignatureType,
  DeepScanResult,
  DeviceRole,
  DiskDevice,
  DiskEntropySegment,
  DiskImageRecord,
  DiskPartitionInfo,
  EngineProgressEvent,
  FileCategory,
  IntegrityVerification,
  LabReferralRecord,
  LostPartitionCandidate,
  PartitionInfo,
  RawSearchMatch,
  RecommendedRoute,
  RecoveredFileEntry,
  RecoveryConfidence,
  RecoveryExportRecord,
  RiskLevel,
  SectorHexDump,
  SectorMapRun,
  SectorRunStatus,
  SessionDetail,
  SessionSummary,
  SmartAttribute,
  SmartTelemetry,
  SystemVolumeInfo,
  TriageAdvisory,
  TriageReport,
} from '../shared/contract.ts';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, exp);
  return `${val >= 100 || exp === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[exp]}`;
}

export function formatIsoShort(iso: string | null): string {
  if (!iso) return '—';
  return iso.replace('T', ' ').slice(0, 19) + ' UTC';
}

export function routeLabel(route: string): string {
  switch (route) {
    case 'LEVEL_1_LOGICAL':
      return t('route.level1');
    case 'LEVEL_2_FAST_IMAGE':
      return t('route.level2');
    case 'LEVEL_3_DEEP_IMAGE':
      return t('route.level3');
    case 'LEVEL_5_LAB_REFERRAL':
      return t('route.level5');
    default:
      return route;
  }
}
