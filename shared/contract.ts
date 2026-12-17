export const CONTRACT_VERSION = '1.0.0' as const;

export type DeviceInterfaceType = 'NVME' | 'SATA_HDD' | 'SATA_SSD' | 'USB_FLASH' | 'SD_CARD' | 'RAW_IMAGE';

/**
 * Rol de un origen para agrupar la interfaz: disco del sistema operativo,
 * disco de datos, externo, o imagen/muestra cargada.
 */
export type DeviceRole = 'os' | 'data' | 'external' | 'image' | 'sample';

export type RecommendedRoute =
  | 'LEVEL_1_LOGICAL'
  | 'LEVEL_2_FAST_IMAGE'
  | 'LEVEL_3_DEEP_IMAGE'
  | 'LEVEL_5_LAB_REFERRAL';

export type RiskLevel = 'NOMINAL' | 'PRECAUCION' | 'CRITICO';

export type FilesystemType = 'NTFS' | 'FAT32' | 'EXFAT' | 'BITLOCKER' | 'RAW' | 'UNKNOWN';

export type PartitionScheme = 'GPT' | 'MBR' | 'SUPERFLOPPY';

export type EngineOperationName =
  | 'EnumerateDevices'
  | 'RunTriage'
  | 'AnalyzePartitions'
  | 'AnalyzeFilesystem'
  | 'ReadSectorHex'
  | 'PreviewFile'
  | 'ExtractFileToDestination'
  | 'ExtractBundleToZip'
  | 'VerifySourceIntegrity'
  | 'CancelOperation'
  | 'AcquireSectorImage'
  | 'DeepRetryImagePass'
  | 'CarveUnallocatedSpace'
  | 'ScanLostPartitionsAndDeepMft'
  | 'SearchRawDisk'
  | 'ComputeDiskEntropy';

export type EngineErrorCode =
  | 'READ_ONLY_VIOLATION'
  | 'DEVICE_NOT_FOUND'
  | 'DEVICE_UNSTABLE'
  | 'BITLOCKER_LOCKED'
  | 'CORRUPT_STRUCTURE'
  | 'BOUNDS_EXCEEDED'
  | 'CANCELLED'
  | 'DESTINATION_SAME_AS_SOURCE'
  | 'IO_TIMEOUT'
  | 'PROTOCOL_VERSION_MISMATCH'
  | 'INTERNAL_ERROR';

export interface EngineRequest<T = unknown> {
  requestId: string;
  contractVersion: typeof CONTRACT_VERSION;
  operation: EngineOperationName;
  payload: T;
  timestamp: string;
}

export interface EngineError {
  code: EngineErrorCode;
  message: string;
  recoverable: boolean;
  details?: string;
}

export interface EngineResponse<T = unknown> {
  requestId: string;
  contractVersion: typeof CONTRACT_VERSION;
  ok: boolean;
  result?: T;
  error?: EngineError;
  durationMs: number;
  timestamp: string;
}

export interface EngineProgressEvent {
  operationId: string;
  sessionId: string;
  level: 0 | 1 | 2 | 3 | 4 | 5;
  stage: string;
  percent: number;
  bytesProcessed: number;
  currentLba: number;
  message: string;
  timestamp: string;
}

export interface SmartAttribute {
  id: number;
  name: string;
  rawValue: number;
  normalized: number;
  threshold: number;
  status: RiskLevel;
  unit?: string;
}

export interface SmartTelemetry {
  smartSupported: boolean;
  temperatureC: number | null;
  powerOnHours: number | null;
  reallocatedSectors: number;
  pendingSectors: number;
  uncorrectableSectors: number;
  readLatencyMsP95: number;
  ioTimeoutsObserved: number;
  trimEnabledLikely: boolean;
  mechanicalSymptoms: boolean;
  attributes: SmartAttribute[];
}

export interface DiskDevice {
  deviceId: string;
  displayName: string;
  model: string;
  serialNumber: string;
  interfaceType: DeviceInterfaceType;
  capacityBytes: number;
  sectorSize: number;
  totalSectors: number;
  sourcePath: string;
  isSampleLabImage: boolean;
  isReadOnlyVerified: boolean;
  isSystemBlockDevice?: boolean;
  deviceRole?: DeviceRole;
  mountPoint?: string;
  readOnlyAccessNote?: string;
  sourceSha256?: string;
  description: string;
}

export interface DiskPartitionInfo {
  diskNumber: number;
  partitionNumber: number;
  driveLetter?: string;
  partitionType: string;
  sizeBytes: number;
  isSystem: boolean;
  isBoot: boolean;
  /** Partición sin letra de unidad (EFI, MSR, recuperación…). */
  isHidden: boolean;
}

export interface SystemVolumeInfo {
  id: string;
  filesystem: string;
  mountPoint: string;
  capacityBytes: number;
  usedBytes: number;
  availableBytes: number;
  rawDevicePath?: string;
  rawReadable: boolean;
  note: string;
}

export interface TriageAdvisory {
  code: string;
  severity: RiskLevel;
  title: string;
  explanation: string;
}

export interface TriageReport {
  sessionId: string;
  deviceId: string;
  evaluatedAt: string;
  overallRisk: RiskLevel;
  recommendedRoute: RecommendedRoute;
  /**
   * Código estable de la recomendación (`LOGICAL_OK`, `LAB_STOP`,
   * `DEEP_IMAGE_*`, `FAST_IMAGE*`). Permite traducir el texto en la UI; si
   * falta (sesiones antiguas), se usa `recommendationHeadline`/`Detail`.
   */
  recommendationCode?: string;
  recommendationHeadline: string;
  recommendationDetail: string;
  allowDirectLogicalAnalysis: boolean;
  requiresExplicitRiskAck: boolean;
  bitlockerDetected: boolean;
  bitlockerPartitionOffsets: number[];
  trimLikely: boolean;
  mechanicalSymptoms: boolean;
  stabilitySummary: string;
  smart: SmartTelemetry;
  advisories: TriageAdvisory[];
}

export interface VolumeGeometry {
  bytesPerSector: number;
  sectorsPerCluster: number;
  bytesPerCluster: number;
  metadataStartLba?: number;
  metadataLabel?: string;
}

export interface PartitionInfo {
  id?: number;
  partitionIndex: number;
  scheme: PartitionScheme;
  startLba: number;
  sectorCount: number;
  sizeBytes: number;
  typeCode: string;
  typeDescription: string;
  filesystemType: FilesystemType;
  volumeLabel: string;
  isBootable: boolean;
  isEncrypted: boolean;
  parseWarnings: string[];
  volumeGeometry?: VolumeGeometry;
}

export interface DataRunExtent {
  lcn: number;
  clusterCount: number;
  byteOffset: number;
  byteLength: number;
  /** Hueco lógico NTFS (sparse): se reconstruye como ceros. */
  isSparse?: boolean;
  /** `$DATA` NTFS comprimido con LZNT1 (unidades de 16 clústeres). */
  isCompressed?: boolean;
}

export type RecoveryConfidence = 'ALTA' | 'MEDIA' | 'BAJA' | 'NULA';

export type FileCategory =
  | 'DOCUMENTO'
  | 'IMAGEN'
  | 'AUDIO_VIDEO'
  | 'COMPRIMIDO'
  | 'BASE_DATOS'
  | 'SISTEMA'
  | 'OTRO';

export interface RecoveredFileEntry {
  id?: number;
  partitionIndex: number;
  filesystemType: FilesystemType;
  recordId: string;
  parentRecordId: string;
  name: string;
  fullPath: string;
  isDirectory: boolean;
  isDeleted: boolean;
  sizeBytes: number;
  createdUtc: string | null;
  modifiedUtc: string | null;
  recoveryConfidence: RecoveryConfidence;
  confidenceReason: string;
  isResident: boolean;
  dataRuns: DataRunExtent[];
  residentBase64?: string;
  warnings: string[];
  category?: FileCategory;
  detectedSignatureMismatch?: string;
}

export interface AuditLogEntry {
  id?: number;
  sessionId: string;
  timestamp: string;
  level: number;
  operation: string;
  targetDevice: string;
  offsetLba: number;
  lengthBytes: number;
  status: 'OK' | 'WARN' | 'BLOCKED' | 'ERROR';
  detail: string;
}

export interface SectorHexDump {
  lba: number;
  sectorSize: number;
  byteOffset: number;
  bytesRead: number;
  hexLines: Array<{
    offsetHex: string;
    bytesHex: string;
    ascii: string;
  }>;
  detectedSignatures: string[];
}

export interface RecoveryExportRecord {
  id?: number;
  sessionId: string;
  fileEntryId: number;
  fileName: string;
  destinationPath: string;
  bytesWritten: number;
  sha256: string;
  status: 'COMPLETADO' | 'ERROR';
  createdAt: string;
  downloadUrl: string;
}

export type SectorRunStatus = 'RECOVERED' | 'PENDING' | 'BAD_SECTOR' | 'TRIM_ZERO';

export interface SectorMapRun {
  startLba: number;
  sectorCount: number;
  status: SectorRunStatus;
  attempts: number;
  lastError?: string;
}

export interface DiskImageRecord {
  sessionId: string;
  mode: 'LEVEL_2_FAST' | 'LEVEL_3_DEEP';
  sourceDeviceId: string;
  sourceFingerprint?: string;
  imagePath: string;
  imageFileName: string;
  mapFileName: string;
  totalSectors: number;
  sectorSize: number;
  blockSizeSectors: number;
  recoveredSectors: number;
  pendingSectors: number;
  badSectors: number;
  trimZeroSectors: number;
  passesCompleted: string[];
  sourceSha256: string;
  imageSha256: string;
  sha256Match: boolean;
  durationMs: number;
  createdAt: string;
  updatedAt: string;
  imageDownloadUrl: string;
  mapDownloadUrl: string;
  runs: SectorMapRun[];
}

export type CarvedSignatureType =
  | 'PNG'
  | 'JPEG'
  | 'GIF'
  | 'PDF'
  | 'ZIP'
  | 'DOCX'
  | 'XLSX'
  | 'PPTX'
  | 'SQLITE'
  | 'WAV'
  | 'AVI'
  | 'MP4'
  | 'HEIC'
  | 'AVIF'
  | 'MP3'
  | 'EXE'
  | 'ELF';

export interface CarvedFileEntry {
  id?: number;
  sessionId: string;
  signatureId: CarvedSignatureType;
  extension: string;
  fileName: string;
  startLba: number;
  byteOffset: number;
  sizeBytes: number;
  hasValidFooter: boolean;
  sourceKind: 'CLONE_IMAGE' | 'SOURCE_READ_ONLY';
  confidence: RecoveryConfidence;
  sha256: string;
  headerPreviewHex: string;
  recoveredPath: string;
  downloadUrl: string;
}

export interface LostPartitionCandidate {
  startLba: number;
  estimatedSectors: number;
  sizeBytes: number;
  filesystemType: FilesystemType;
  volumeLabel: string;
  isBackupBootSector: boolean;
  alreadyMapped: boolean;
  confidence: RecoveryConfidence;
  detail: string;
}

export interface DeepScanResult {
  lostPartitions: LostPartitionCandidate[];
  orphanMftCount: number;
  importedPartitionsCount: number;
  importedFilesCount: number;
  warnings: string[];
}

export interface RawSearchMatch {
  matchIndex: number;
  lba: number;
  byteOffset: number;
  encoding: 'ASCII' | 'UTF16LE' | 'HEX';
  snippetAscii: string;
  snippetHex: string;
}

export interface DiskEntropySegment {
  segmentIndex: number;
  startLba: number;
  endLba: number;
  shannonEntropy: number;
  zeroRatio: number;
  classification: 'ZERO_TRIM' | 'LOW_STRUCTURED' | 'BINARY_MEDIA' | 'ENCRYPTED_COMPRESSED';
}

export interface LabReferralRecord {
  sessionId: string;
  ticketCode: string;
  targetLab: string;
  operatorNote: string;
  escalatedAt: string;
  reason: string;
}

export interface SessionSummary {
  id: string;
  deviceId: string;
  deviceName: string;
  interfaceType: DeviceInterfaceType;
  capacityBytes: number;
  createdAt: string;
  status:
    | 'TRIAJE_COMPLETADO'
    | 'ANALISIS_COMPLETADO'
    | 'IMAGEN_EN_PROGRESO'
    | 'IMAGEN_COMPLETADA'
    | 'CARVING_COMPLETADO'
    | 'CANCELADO'
    | 'DERIVADO_IMAGEN'
    | 'DERIVADO_LAB';
  recommendedRoute: RecommendedRoute;
  currentLevel: number;
  partitionsFound: number;
  filesFound: number;
  deletedFilesFound: number;
  imageRecoveredPct?: number;
  carvedFilesFound?: number;
}

export interface IntegrityVerification {
  sessionId: string;
  hashKind: string;
  sourceSha256: string;
  imageSha256: string;
  sourceBytes: number;
  imageBytes: number;
  intact: boolean;
  sizesMatch: boolean;
  imageComplete: boolean;
  sourceComplete: boolean;
  resumed: boolean;
  verifiedAt: string;
}

export interface SessionDetail {
  session: SessionSummary;
  device: DiskDevice | null;
  triage: TriageReport | null;
  partitions: PartitionInfo[];
  files: RecoveredFileEntry[];
  auditLogs: AuditLogEntry[];
  exports: RecoveryExportRecord[];
  diskImage: DiskImageRecord | null;
  integrityVerification: IntegrityVerification | null;
  carvedFiles: CarvedFileEntry[];
  labReferral: LabReferralRecord | null;
}
