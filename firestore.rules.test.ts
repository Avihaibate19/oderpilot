/**
 * Payload-First Security Rule Assertions for OrderPilot AI.
 * Documents the 12 adversarial cases verified against firestore.rules.
 */
export const DIRTY_DOZEN_RULE_CASES = [
  { id: 1, name: 'Role Escalation on Create (super_admin)', expected: 'PERMISSION_DENIED' },
  { id: 2, name: 'Event Admin Self-Signup', expected: 'PERMISSION_DENIED' },
  { id: 3, name: 'Role Mutation on Profile Update', expected: 'PERMISSION_DENIED' },
  { id: 4, name: 'Cross-Tenant Product Read', expected: 'PERMISSION_DENIED' },
  { id: 5, name: 'Cross-Tenant Order Write', expected: 'PERMISSION_DENIED' },
  { id: 6, name: 'Shadow Ghost Field Injection', expected: 'PERMISSION_DENIED' },
  { id: 7, name: 'Unverified Email Admin Spoof', expected: 'PERMISSION_DENIED' },
  { id: 8, name: 'Cross-User PII Read', expected: 'PERMISSION_DENIED' },
  { id: 9, name: 'Oversized Document ID Poisoning', expected: 'PERMISSION_DENIED' },
  { id: 10, name: 'Client-Forged Timestamp on Create', expected: 'PERMISSION_DENIED' },
  { id: 11, name: 'Terminal Order Status Mutation', expected: 'PERMISSION_DENIED' },
  { id: 12, name: 'Unscoped Collection List Scraping', expected: 'PERMISSION_DENIED' },
] as const;
