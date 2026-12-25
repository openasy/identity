// The audit log (ADR 0013): who signed in where, who was refused, and who changed what. Kept 400 days in the
// database for the Audit page, and written to the JSON log as it happens, for a SIEM.
import type { DatabaseSync } from "node:sqlite";
import { log } from "./log.ts";

const KEEP_DAYS = 400;

export interface AuditEvent {
  type: string;
  /** Who did it: a person's id, when known. */
  actor?: string;
  /** Whom or what it was done to. */
  target?: string;
  /** The application someone signed in to, or was refused. */
  application?: string;
  method?: string;
  ip?: string;
  detail?: string;
}

export interface AuditEntry extends AuditEvent {
  id: number;
  at: string;
  actorName: string | null;
  applicationName: string | null;
}

/** Sign-ins and refusals: failures among them show as warnings in the log. */
const WARN = new Set(["sign-in-failed", "session-ended", "app-sign-in-refused", "refused"]);

export function createAudit(db: DatabaseSync) {
  function record(e: AuditEvent) {
    const at = new Date().toISOString();
    db.prepare("INSERT INTO audit (at, type, actor, target, application, method, ip, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").run(
      at,
      e.type,
      e.actor ?? null,
      e.target ?? null,
      e.application ?? null,
      e.method ?? null,
      e.ip ?? null,
      e.detail ?? null,
    );
    log(WARN.has(e.type) ? "warn" : "info", "audit", { event: e });
  }

  /** A request refused to someone who is signed in, at most 60 times an hour each, so a script does not fill the disk. */
  function refused(actor: string, method: string, path: string, ip?: string) {
    const hour = new Date(Date.now() - 3_600_000).toISOString();
    const { n } = db.prepare("SELECT COUNT(*) AS n FROM audit WHERE type = 'refused' AND actor = ? AND at >= ?").get(actor, hour) as { n: number };
    if (n < 60) record({ type: "refused", actor, target: path, ip, detail: `${method} ${path}` });
  }

  /** The newest first; `type` narrows to one kind, `since` to events after a time. */
  function list({ limit = 200, type, since }: { limit?: number; type?: string; since?: string } = {}): AuditEntry[] {
    const rows = db
      .prepare(
        `SELECT a.*, u.name AS actor_name, p.name AS application_name FROM audit a
         LEFT JOIN auth_users u ON u.id = a.actor LEFT JOIN applications p ON p.id = a.application
         WHERE (? IS NULL OR a.type = ?) AND (? IS NULL OR a.at >= ?) ORDER BY a.id DESC LIMIT ?`,
      )
      .all(type ?? null, type ?? null, since ?? null, since ?? null, Math.min(Math.max(limit, 1), 1000)) as Array<Record<string, string | number | null>>;
    return rows.map((r) => ({
      id: r.id as number,
      at: r.at as string,
      type: r.type as string,
      actor: (r.actor as string | null) ?? undefined,
      actorName: r.actor_name as string | null,
      target: (r.target as string | null) ?? undefined,
      application: (r.application as string | null) ?? undefined,
      applicationName: r.application_name as string | null,
      method: (r.method as string | null) ?? undefined,
      ip: (r.ip as string | null) ?? undefined,
      detail: (r.detail as string | null) ?? undefined,
    }));
  }

  const count = (type: string, since: string) => (db.prepare("SELECT COUNT(*) AS n FROM audit WHERE type = ? AND at >= ?").get(type, since) as { n: number }).n;

  /**
   * Events of each type per hour, for the last `hours` hours up to and with the current one. `hours` holds the start
   * of each hour; every series has one count per hour, oldest first.
   */
  function hourly(types: string[], hours = 24, now = Date.now()) {
    const current = Math.floor(now / 3_600_000) * 3_600_000;
    const starts = Array.from({ length: hours }, (_, i) => new Date(current - (hours - 1 - i) * 3_600_000).toISOString());
    const index = new Map(starts.map((s, i) => [s.slice(0, 13), i]));
    const series = Object.fromEntries(types.map((t) => [t, Array.from({ length: hours }, () => 0)]));
    const rows = db
      .prepare(
        `SELECT type, substr(at, 1, 13) AS hour, COUNT(*) AS n FROM audit WHERE at >= ? AND type IN (${types.map(() => "?").join(", ")}) GROUP BY type, hour`,
      )
      .all(starts[0]!, ...types) as Array<{ type: string; hour: string; n: number }>;
    for (const r of rows) {
      const i = index.get(r.hour);
      if (i !== undefined) series[r.type]![i] = r.n;
    }
    return { hours: starts, series };
  }

  /** The applications people signed in to most since a time, with how often. */
  const byApplication = (since: string, limit = 7) =>
    db
      .prepare(
        `SELECT a.application AS id, p.name AS name, COUNT(*) AS signIns FROM audit a LEFT JOIN applications p ON p.id = a.application
         WHERE a.type = 'app-sign-in' AND a.at >= ? AND a.application IS NOT NULL GROUP BY a.application ORDER BY signIns DESC, name LIMIT ?`,
      )
      .all(since, limit) as Array<{ id: string; name: string | null; signIns: number }>;

  function purge() {
    db.prepare("DELETE FROM audit WHERE at < ?").run(new Date(Date.now() - KEEP_DAYS * 86_400_000).toISOString());
  }

  return { record, refused, list, count, hourly, byApplication, purge };
}

export type Audit = ReturnType<typeof createAudit>;
