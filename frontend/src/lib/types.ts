export interface DBHealthStatus {
  ok: boolean;
  driver: string;
  journalMode: string;
  foreignKeys: boolean;
  schemaVersion: number;
}

export interface HealthResponse {
  status: string;
  service: string;
  protocolVersion: string;
  milestone: string;
  demoMode: boolean;
  timestamp: string;
  db: DBHealthStatus;
  nonceDbOk: boolean;
}
