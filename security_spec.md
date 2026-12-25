# OrderPilot AI — Firestore Security Specification

## 1. Data Invariants
1. **Default Deny**: Any unmatched path is denied (`allow read, write: if false`).
2. **Strict Tenant Isolation**: A product or order inside `/tenants/{tenantId}` is readable/writable only by the verified owner of `/tenants/{tenantId}` (checked via `get()` on parent tenant document).
3. **No Self-Assigned Roles**: Public signup creates `business_admin` profiles only; users cannot assign themselves `event_admin` or `super_admin`, nor mutate `role` or `tenantId` after creation.
4. **PII Isolation**: `/users/{userId}` contains email and phone PII; only the owning UID or verified Super Admin (`email_verified == true`) can read it.
5. **Terminal State Lock**: Once an order reaches `Delivered` or `Cancelled`, non-superadmin writes are rejected.
6. **Temporal Integrity**: `createdAt` must equal `request.time` on create and remain immutable on update; `updatedAt` must equal `request.time` on write.

## 2. Dirty Dozen Adversarial Payloads
1. **Role Escalation on Create**: `{ uid: 'u1', role: 'super_admin', ... }` -> MUST DENY.
2. **Event Admin Self-Signup**: `{ uid: 'u1', role: 'event_admin', ... }` -> MUST DENY.
3. **Role Mutation on Update**: Updating `role` from `business_admin` to `super_admin` -> MUST DENY.
4. **Cross-Tenant Product Read**: Tenant A reading `/tenants/tenant_b/products/p1` -> MUST DENY.
5. **Cross-Tenant Order Write**: Tenant A writing to `/tenants/tenant_b/orders/o1` -> MUST DENY.
6. **Shadow Field Injection**: Creating a user with extra ghost field `isVerified: true` -> MUST DENY.
7. **Unverified Admin Email Spoof**: Request with admin email but `email_verified: false` -> MUST DENY.
8. **PII Scraping**: Authenticated User B reading `/users/userA` -> MUST DENY.
9. **ID Poisoning**: Document ID > 128 chars or containing invalid symbols -> MUST DENY.
10. **Client-Spoofed Timestamp**: Creating a product with `createdAt != request.time` -> MUST DENY.
11. **Terminal Order Tampering**: Modifying an order after `status == 'Delivered'` -> MUST DENY.
12. **Blanket Collection Listing**: Listing `/users` or `/tenants` without owner filter -> MUST DENY.
