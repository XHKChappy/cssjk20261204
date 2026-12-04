export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  APP_NAME?: string;
  SESSION_TTL_SECONDS?: string;
  MAX_BACKUP_BYTES?: string;
  BOOTSTRAP_TOKEN?: string;
  SESSION_SECRET?: string;
  APP_SECRET?: string;
  TURNSTILE_SECRET?: string;
  TURNSTILE_SITE_KEY?: string;
  [key: string]: unknown;
}

export type DriveType = 'data' | 'replica' | 'backup';

export interface DriveRow {
  id: string;
  name: string;
  drive_type: DriveType;
  domains_json: string;
  api_secret_enc: string;
  sync_secret_enc: string;
  priority: number;
  enabled: number;
  last_health_json: string | null;
  last_checked_at: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface Session {
  username: string;
  exp: number;
  purpose?: string;
}
