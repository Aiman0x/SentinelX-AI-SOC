export type PasswordSprayFinding = { distinctAccountCount: number; severity: "high" | "critical"; confidence: 88 | 94 };
export function passwordSprayFinding(distinctAccountCount: number): PasswordSprayFinding | null;
export function isPrivilegedGroupName(value: unknown): boolean;
