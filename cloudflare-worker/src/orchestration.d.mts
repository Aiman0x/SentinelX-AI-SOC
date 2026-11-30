export function eventRetryDelay(attempts: number): number;
export function stableTriageCaseId(recordId: string): string;
export function isExpiredLease(status: string, updatedAt: string, now?: number, leaseMs?: number): boolean;
export function canRetryTriage(status: string, attempts: number, maxAttempts?: number): boolean;
