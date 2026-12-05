export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  APP_NAME?: string;
  SESSION_TTL_SECONDS?: string;
  MAX_BACKUP_BYTES?: string;
  // Optional legacy overrides; fresh installs generate independent runtime keys in D1.
  BOOTSTRAP_TOKEN?: string;
  SESSION_SECRET?: string;
  APP_SECRET?: string;
  TURNSTILE_SECRET?: string;
  TURNSTILE_SITE_KEY?: string;
}
export type DriveType = 'data'|'replica'|'backup';
export interface DriveRow { id:string; name:string; drive_type:DriveType; domains_json:string; api_secret_enc:string; sync_secret_enc:string; priority:number; enabled:number; last_health_json:string|null; last_checked_at:string|null; }
export interface Session { username:string; exp:number; }
