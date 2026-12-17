import json
import logging
import os

import boto3
import psycopg2
from psycopg2.extras import execute_values

logger = logging.getLogger(__name__)

# Mapped-compliance-framework names (findings.framework values written by the
# framework mapper Lambdas). Excluded here for the same reason they're
# excluded from the dashboard's headline score and severity cards
# (get-dashboard-data/lambda_function.py): each real misconfiguration gets
# one row per framework that also cites it, so counting every row here would
# report a client's total/passed/failed and by-severity numbers inflated by
# roughly the number of frameworks that happen to cite each check — this is
# what the monthly report emails and the dashboard's compliance_snapshots
# trend data are built from, so getting this wrong here means every scan
# snapshot and every emailed report carries the same inflated numbers.
MAPPED_FRAMEWORK_NAMES = (
    'ISO 27001:2022', 'NIST CSF v2.0', 'GDPR', 'SOC2', 'PCI DSS v4.0', 'NIS2', 'HIPAA',
    'NIST 800-53 Rev 5', 'BSI-C5', 'CSA CCM 4.0', 'FedRAMP Moderate Rev 4', 'ISO 42001',
    'ISO 27017', 'AWS FTR', 'MVSP', 'TISAX', 'HITRUST CSF', 'DORA', 'CRI Profile',
    'EU AI Act', 'NIST AI RMF', 'ISO 27701', 'ISO 27018', 'Microsoft SSPA',
    'CIS Controls v8.1', '23 NYCRR 500 (NYDFS)', 'NIST Privacy Framework',
)


def _get_credentials() -> dict:
    secret_name = os.environ.get("DB_SECRET_NAME", "cspm/database/credentials")
    sm   = boto3.client("secretsmanager")
    resp = sm.get_secret_value(SecretId=secret_name)
    return json.loads(resp["SecretString"])


class Database:

    def __init__(self):
        creds = _get_credentials()
        self.conn = psycopg2.connect(
            host            = creds["host"],
            dbname          = creds["database"],
            user            = creds["username"],
            password        = creds["password"],
            connect_timeout = 10,
        )
        self.conn.autocommit = False
        logger.info("Database: connected")

    # ── resources ─────────────────────────────────────────────────

    def upsert_resources(self, cloud_account_id: str, resources: list) -> dict:
        if not resources:
            return {}

        with self.conn.cursor() as cur:
            rows = execute_values(cur, """
                INSERT INTO resources
                    (cloud_account_id, resource_type, resource_id,
                     resource_name, region, config, last_scanned_at)
                VALUES %s
                ON CONFLICT (cloud_account_id, resource_id)
                DO UPDATE SET
                    resource_name   = EXCLUDED.resource_name,
                    region          = EXCLUDED.region,
                    config          = EXCLUDED.config,
                    last_scanned_at = clock_timestamp()
                RETURNING resource_id, id
            """, [(
                cloud_account_id,
                r["resource_type"],
                r["resource_id"],
                r.get("resource_name"),
                r.get("region"),
                json.dumps(r.get("config", {})),
            ) for r in resources],
            template="(%s, %s, %s, %s, %s, %s, clock_timestamp())", fetch=True)

        self.conn.commit()
        logger.info(f"Database: upserted {len(rows)} resources")
        return {row[0]: row[1] for row in rows}

    def current_timestamp(self):
        """Database clock (UTC, timestamp without time zone, like resources.last_scanned_at)."""
        with self.conn.cursor() as cur:
            cur.execute("SELECT clock_timestamp()::timestamp")
            now = cur.fetchone()[0]
        self.conn.rollback()  # end the read-only transaction; it must not stay open during the scan
        return now

    def prune_resources(self, cloud_account_id: str, resource_type: str, existing_ids, regions=None,
                        scan_started_at=None) -> list:
        """Deletes this account's resources of one type that AWS no longer lists.
        Findings go with them (findings.resource_id ON DELETE CASCADE). Only called by
        Scanner.run for a collector whose listing was complete and non-empty.
        regions: the regions that listing covered (None = global listing). A stored region
        may also be an availability zone of a covered region (older RDS rows: 'eu-west-1a').
        scan_started_at: only rows last seen BEFORE this scan began are pruned, so a resource
        that an overlapping scan inserted or refreshed meanwhile is never deleted."""
        if scan_started_at is None:
            raise ValueError("scan_started_at is required for pruning")
        with self.conn.cursor() as cur:
            cur.execute("""
                DELETE FROM resources
                WHERE cloud_account_id = %s AND resource_type = %s
                  AND NOT (resource_id = ANY(%s))
                  AND (%s::text[] IS NULL
                       OR region = ANY(%s::text[])
                       OR (region ~ '^[a-z]{2}(-[a-z]+)+-[0-9][a-z]$'
                           AND left(region, length(region) - 1) = ANY(%s::text[])))
                  AND last_scanned_at IS NOT NULL AND last_scanned_at < %s
                RETURNING resource_id, resource_name
            """, (cloud_account_id, resource_type, list(existing_ids),
                  None if regions is None else sorted(regions),
                  None if regions is None else sorted(regions),
                  None if regions is None else sorted(regions),
                  scan_started_at))
            rows = cur.fetchall()
        self.conn.commit()
        for resource_id, name in rows:
            logger.info(f"Database: pruned {resource_type} {name} ({resource_id}) — no longer listed by AWS")
        return [{"resource_id": r[0], "resource_name": r[1]} for r in rows]

    # ── findings ──────────────────────────────────────────────────

    def upsert_findings(self, findings: list):
        if not findings:
            return

        with self.conn.cursor() as cur:
            execute_values(cur, """
                INSERT INTO findings
                    (resource_id, check_id, framework, title,
                     remediation, severity, status, result, details)
                VALUES %s
                ON CONFLICT (resource_id, check_id)
                DO UPDATE SET
                    title       = EXCLUDED.title,
                    remediation = COALESCE(EXCLUDED.remediation, findings.remediation),
                    status      = EXCLUDED.status,
                    result      = EXCLUDED.result,
                    severity    = EXCLUDED.severity,
                    details     = EXCLUDED.details,
                    detected_at = NOW()
            """, [(
                f["resource_id"],
                f["check_id"],
                f.get("framework"),
                f["title"],
                f.get("remediation"),
                str(f["severity"]),
                "open" if f["result"] == "FAIL" else "pass",
                f["result"],
                json.dumps(f.get("details", {})),
            ) for f in findings])

        self.conn.commit()
        logger.info(f"Database: upserted {len(findings)} findings")

    # ── compliance score ───────────────────────────────────────────

    def update_compliance_score(self, cloud_account_id: str, score: dict):
        with self.conn.cursor() as cur:
            cur.execute("""
                UPDATE cloud_accounts
                SET compliance_score = %s,
                    last_scan_at     = NOW()
                WHERE id = %s
            """, (json.dumps(score), cloud_account_id))
        self.conn.commit()
        logger.info(f"Database: compliance score updated — {score}")

    # ── account connectivity (issue #269, acceptance criterion #4) ──
    # "Given a cloud credential is revoked or expired, when detection
    #  occurs, then ingestion is paused and admin is notified."

    def mark_account_disconnected(self, cloud_account_id: str, reason: str):
        """
        Flips a cloud_accounts row to status='disconnected' so that
        get_active_accounts() (WHERE status = 'active') stops picking it
        up — this is what "pauses ingestion" for the account.
        """
        with self.conn.cursor() as cur:
            cur.execute(
                "UPDATE cloud_accounts SET status = 'disconnected' WHERE id = %s",
                (cloud_account_id,),
            )
        self.conn.commit()
        logger.warning(
            f"Database: marked cloud_account_id={cloud_account_id} as disconnected — {reason}"
        )

    def get_account_contact(self, cloud_account_id: str) -> dict | None:
        """
        Returns {"owner_email": ..., "aws_account_id": ...} for notification
        purposes, or None if the account no longer exists.

        Note: uses cloud_accounts.owner_email directly, matching the column
        actually queried by get-dashboard-data/lambda_function.py in
        production — not the users.id join described in aws_rds.md, which
        appears to be out of date. Worth reconciling the docs separately.
        """
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT owner_email, account_id FROM cloud_accounts WHERE id = %s",
                (cloud_account_id,),
            )
            row = cur.fetchone()
        if not row:
            return None
        return {"owner_email": row[0], "aws_account_id": row[1]}

    # ── orchestrator ───────────────────────────────────────────────

    def get_active_accounts(self) -> list:
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT id, role_arn, external_id, COALESCE(region, 'eu-west-1')
                FROM cloud_accounts
                WHERE status = 'active'
            """)
            rows = cur.fetchall()
        return [
            {"id": str(r[0]), "role_arn": r[1], "external_id": r[2], "region": r[3]}
            for r in rows
        ]

    def get_enabled_scanners(self) -> list:
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT function_name, resource_type, description
                FROM scanners
                WHERE enabled = true
            """)
            rows = cur.fetchall()
        return [
            {"function_name": r[0], "resource_type": r[1], "description": r[2]}
            for r in rows
        ]

    def record_scanner_triggered(self, function_name: str):
        with self.conn.cursor() as cur:
            cur.execute("""
                UPDATE scanners
                SET last_triggered_at = NOW(),
                    last_status       = 'triggered',
                    total_runs        = total_runs + 1
                WHERE function_name = %s
            """, (function_name,))
        self.conn.commit()

    def record_scanner_failed(self, function_name: str, error: str):
        with self.conn.cursor() as cur:
            cur.execute("""
                UPDATE scanners
                SET last_triggered_at = NOW(),
                    last_status       = 'failed',
                    last_error        = %s,
                    total_runs        = total_runs + 1,
                    total_failures    = total_failures + 1
                WHERE function_name = %s
            """, (error, function_name))
        self.conn.commit()

    def record_scanner_completed(self, function_name: str):
        with self.conn.cursor() as cur:
            cur.execute("""
                UPDATE scanners
                SET last_completed_at = NOW(),
                    last_status       = 'completed',
                    last_error        = NULL
                WHERE function_name = %s
            """, (function_name,))
        self.conn.commit()

    def touch_scan_at(self, cloud_account_id: str):
        with self.conn.cursor() as cur:
            cur.execute(
                "UPDATE cloud_accounts SET last_scan_at = NOW() WHERE id = %s",
                (cloud_account_id,),
            )
        self.conn.commit()
        logger.info(f"Database: last_scan_at updated for {cloud_account_id}")

    def record_compliance_snapshot(self, cloud_account_id: str):
        """
        Records one 'scan' snapshot per completed orchestrator cycle — the
        full current pass/fail state, by severity, plus the exact set of
        currently-failing (check_id, resource_id) pairs. This is what lets
        the monthly report see everything that happened across the month
        (lowest point, highest point, mid-month regressions that got fixed
        again) instead of only comparing two single points a month apart.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT f.check_id, f.result, f.severity, f.title, r.id, r.resource_name
                FROM findings f
                JOIN resources r ON r.id = f.resource_id
                WHERE r.cloud_account_id = %s
                  AND (f.framework IS NULL OR f.framework NOT IN %s)
            """, (cloud_account_id, MAPPED_FRAMEWORK_NAMES))
            rows = cur.fetchall()

            total = len(rows)
            passed = sum(1 for r in rows if r[1] == "PASS")
            failed = total - passed

            by_severity = {}
            failing = []
            for check_id, result, severity, title, resource_id, resource_name in rows:
                sev = severity or "MEDIUM"
                by_severity.setdefault(sev, {"passed": 0, "failed": 0})
                by_severity[sev]["passed" if result == "PASS" else "failed"] += 1
                if result == "FAIL":
                    failing.append({
                        "check_id": check_id, "resource_id": str(resource_id),
                        "resource_name": resource_name, "severity": sev, "title": title,
                    })

            cur.execute("""
                INSERT INTO compliance_snapshots
                    (cloud_account_id, total_checks, passed, failed, by_severity, failing_keys, snapshot_type)
                VALUES (%s, %s, %s, %s, %s, %s, 'scan')
            """, (cloud_account_id, total, passed, failed, json.dumps(by_severity), json.dumps(failing)))

        self.conn.commit()
        logger.info(f"Database: compliance snapshot recorded for {cloud_account_id} ({passed}/{total})")

    # ── team (issue #265, "Invite Team") ─────────────────────────────

    def get_user_by_email(self, email: str) -> dict | None:
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT id, email, full_name, organization_id, role, status
                FROM users
                WHERE email = %s
            """, (email,))
            row = cur.fetchone()
        if not row:
            return None
        return {
            "id": str(row[0]), "email": row[1], "full_name": row[2],
            "organization_id": str(row[3]), "role": row[4], "status": row[5],
        }

    def get_organization(self, organization_id: str) -> dict | None:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT id, name, mfa_required FROM organizations WHERE id = %s",
                (organization_id,),
            )
            row = cur.fetchone()
        if not row:
            return None
        return {"id": str(row[0]), "name": row[1], "mfa_required": row[2]}

    def set_organization_mfa_policy(self, organization_id: str, required: bool) -> bool:
        """Issue #265, acceptance criterion #3 — the policy half."""
        with self.conn.cursor() as cur:
            cur.execute(
                "UPDATE organizations SET mfa_required = %s WHERE id = %s",
                (required, organization_id),
            )
            updated = cur.rowcount
        self.conn.commit()
        return updated > 0

    def get_organization_members(self, organization_id: str) -> list:
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT u.id, u.email, u.full_name, u.role, u.status, u.created_at, p.first_name, p.last_name
                FROM users u
                LEFT JOIN user_profiles p ON lower(p.email) = lower(u.email)
                WHERE u.organization_id = %s
                ORDER BY u.created_at
            """, (organization_id,))
            rows = cur.fetchall()
        return [
            {
                "id": str(r[0]), "email": r[1], "full_name": r[2],
                "role": r[3], "status": r[4], "created_at": str(r[5]),
                "first_name": r[6], "last_name": r[7],
            }
            for r in rows
        ]

    def get_user_names(self, email: str) -> dict:
        """First and last name from the person's profile ({} values are None when not filled in yet)."""
        with self.conn.cursor() as cur:
            cur.execute("SELECT first_name, last_name FROM user_profiles WHERE lower(email) = lower(%s)", (email,))
            row = cur.fetchone()
        return {"first_name": row[0] if row else None, "last_name": row[1] if row else None}

    def set_user_names(self, email: str, first_name: str, last_name: str, only_if_missing: bool = False) -> None:
        """Store first + last name on the profile and keep the existing full_name columns in step ("first last")."""
        full = f"{first_name} {last_name}"
        with self.conn.cursor() as cur:
            cur.execute("SELECT id, first_name, last_name FROM user_profiles WHERE lower(email) = lower(%s)", (email,))
            row = cur.fetchone()
            if row and only_if_missing and row[1] and row[2]:
                return
            if row:
                cur.execute("""UPDATE user_profiles SET first_name = %s, last_name = %s, full_name = %s, updated_at = NOW()
                               WHERE id = %s""", (first_name, last_name, full, row[0]))
            else:
                cur.execute("""INSERT INTO user_profiles (email, first_name, last_name, full_name) VALUES (%s, %s, %s, %s)""",
                            (email, first_name, last_name, full))
            cur.execute("UPDATE users SET full_name = %s WHERE lower(email) = lower(%s)", (full, email))
        self.conn.commit()

    def create_team_invite(self, organization_id: str, email: str, role: str, invited_by: str,
                           first_name: str | None = None, last_name: str | None = None) -> str:
        """
        Raises psycopg2.errors.UniqueViolation (caller's responsibility to
        catch) if `email` already has a pending/accepted invite for this
        organization — team_invites(organization_id, email) is UNIQUE.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                INSERT INTO team_invites (organization_id, email, role, invited_by, first_name, last_name)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (organization_id, email, role, invited_by, first_name, last_name))
            invite_id = cur.fetchone()[0]
        self.conn.commit()
        logger.info(f"Database: created team invite {invite_id} for {email} (role={role})")
        return str(invite_id)

    def list_pending_invites(self, organization_id: str) -> list:
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT id, email, role, created_at, first_name, last_name
                FROM team_invites
                WHERE organization_id = %s AND status = 'pending'
                ORDER BY created_at
            """, (organization_id,))
            rows = cur.fetchall()
        return [
            {"id": str(r[0]), "email": r[1], "role": r[2], "created_at": str(r[3]),
             "first_name": r[4], "last_name": r[5]}
            for r in rows
        ]

    def revoke_team_invite(self, invite_id: str, organization_id: str) -> str | None:
        """
        Scoped to organization_id so one org can't revoke another org's
        invite by guessing/enumerating an invite id.

        Returns the invited email on success (needed by the caller to log
        an invite_revoked audit event — issue #265 AC6) or None if there
        was no matching pending invite.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                UPDATE team_invites
                SET status = 'revoked'
                WHERE id = %s AND organization_id = %s AND status = 'pending'
                RETURNING email
            """, (invite_id, organization_id))
            row = cur.fetchone()
        self.conn.commit()
        return row[0] if row else None

    def accept_pending_invite(self, user_id: str, email: str) -> dict | None:
        """
        Issue #265, acceptance criterion #1: "Given an administrator
        invites a new user, when the invitation is accepted, then the
        user is provisioned with the assigned role and team."

        Called once after a user's first login (see useRequireAuth.ts).
        The user already exists by then (Cognito's own, untouched
        post-confirmation flow created them, landing them in their own
        auto-created solo organization — see the trigger in
        002_organizations_and_team.sql). This looks for a pending invite
        matching their email and, if found, moves them into that invite's
        organization/role and marks it accepted.

        Returns the new {"organization_id", "role"}, or None if there was
        no pending invite (the normal case for anyone who signed up
        without being invited — a harmless no-op, not an error).
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT id, organization_id, role, first_name, last_name FROM team_invites
                WHERE email = %s AND status = 'pending'
                ORDER BY created_at
                LIMIT 1
            """, (email,))
            invite = cur.fetchone()
            if not invite:
                return None
            invite_id, organization_id, role, first_name, last_name = invite

            cur.execute(
                "UPDATE users SET organization_id = %s, role = %s WHERE id = %s",
                (organization_id, role, user_id),
            )
            cur.execute(
                "UPDATE team_invites SET status = 'accepted', accepted_at = NOW() WHERE id = %s",
                (invite_id,),
            )
        self.conn.commit()
        if first_name and last_name:
            # The name the admin entered becomes the person's name, unless they already filled in their own.
            self.set_user_names(email, first_name, last_name, only_if_missing=True)
        logger.info(f"Database: user {user_id} accepted invite {invite_id} into organization {organization_id}")
        return {"organization_id": str(organization_id), "role": role}

    def update_user_role(self, user_id: str, organization_id: str, new_role: str) -> bool:
        """Issue #265, acceptance criterion #2, the 'updated immediately' half."""
        with self.conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET role = %s WHERE id = %s AND organization_id = %s",
                (new_role, user_id, organization_id),
            )
            updated = cur.rowcount
        self.conn.commit()
        return updated > 0

    def log_audit_event(
        self, organization_id: str, actor_user_id: str, action: str,
        target_user_id: str | None = None, details: dict | None = None,
    ):
        """
        Issue #265, acceptance criterion #2, the 'and logged' half (and the
        groundwork for criterion #6's broader audit log). Generic on
        purpose — see the comment in 003_role_changes_audit_log.sql for why
        `action` is free text rather than one column per event type.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                INSERT INTO team_audit_log
                    (organization_id, actor_user_id, action, target_user_id, details)
                VALUES (%s, %s, %s, %s, %s)
            """, (organization_id, actor_user_id, action, target_user_id, json.dumps(details or {})))
        self.conn.commit()

    def get_user_by_id(self, user_id: str, organization_id: str) -> dict | None:
        """
        Scoped to organization_id — same cross-tenant protection as every
        other team_handler.py query, so one company can't look up another
        company's user by guessing/enumerating a user_id.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT id, email, cognito_sub, role, status FROM users
                WHERE id = %s AND organization_id = %s
            """, (user_id, organization_id))
            row = cur.fetchone()
        if not row:
            return None
        return {"id": str(row[0]), "email": row[1], "cognito_sub": row[2], "role": row[3], "status": row[4]}

    def reassign_owned_cloud_accounts(self, from_email: str, to_email: str) -> int:
        """
        Issue #265, acceptance criterion #4, the 'owned resources are
        reassigned' half. Only covers cloud_accounts — the PVA's broader
        'Shared Resources' list (dashboards, reports, API keys, ...) is a
        much bigger, separate feature area that's out of scope here.
        Returns how many accounts were moved.
        """
        with self.conn.cursor() as cur:
            cur.execute(
                "UPDATE cloud_accounts SET owner_email = %s WHERE owner_email = %s",
                (to_email, from_email),
            )
            count = cur.rowcount
        self.conn.commit()
        return count

    def deactivate_user(self, user_id: str, organization_id: str) -> bool:
        """
        Soft-remove: flips status rather than deleting the row, so past
        findings/audit entries tied to this user_id stay intact. Scoped to
        organization_id for the same reason as revoke_team_invite.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                UPDATE users
                SET status = 'deactivated'
                WHERE id = %s AND organization_id = %s
            """, (user_id, organization_id))
            updated = cur.rowcount
        self.conn.commit()
        logger.warning(f"Database: deactivated user {user_id} in organization {organization_id}")
        return updated > 0

    # ── onboarding progress (DV2; the anchor DV4 and DV5 need) ────────

    def record_step_completion(self, organization_id: str, step: str) -> None:
        """
        Records the moment a step was first completed. Does nothing if it is
        already recorded — the wizard reports the same state on every page
        load, so this has to be safe to call repeatedly.

        Only the first completion is kept. A step that is undone and redone
        keeps its original moment, because what the intelligence layer and
        the analytics dashboard ask is how long a customer took to get here,
        not when it was last true.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                INSERT INTO onboarding_step_completions (organization_id, step)
                VALUES (%s, %s)
                ON CONFLICT (organization_id, step) DO NOTHING
            """, (organization_id, step))
        self.conn.commit()

    def get_step_completions(self, organization_id: str) -> dict:
        """Step -> when it was first completed, for this organization."""
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT step, completed_at
                FROM onboarding_step_completions
                WHERE organization_id = %s
            """, (organization_id,))
            rows = cur.fetchall()
        return {r[0]: str(r[1]) for r in rows}

    def count_organization_members(self, organization_id: str) -> int:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) FROM users WHERE organization_id = %s AND status = 'active'",
                (organization_id,),
            )
            return cur.fetchone()[0]

    def count_pending_invites(self, organization_id: str) -> int:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) FROM team_invites WHERE organization_id = %s AND status = 'pending'",
                (organization_id,),
            )
            return cur.fetchone()[0]

    def count_organization_engagements(self, organization_id: str) -> int:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) FROM audit_engagements WHERE organization_id = %s",
                (organization_id,),
            )
            return cur.fetchone()[0]

    def count_organization_integrations(self, organization_id: str) -> int:
        """
        Workspace integrations anywhere in this organization (issue #268,
        step 4 of the onboarding).

        workspace_integrations hangs off a cloud account rather than an
        organization, because what an integration carries across are that
        account's findings. Reaching the organization therefore takes the
        same detour as list_organization_cloud_accounts: owner_email ->
        users -> organization_id. Following the existing path rather than
        inventing a second one keeps both answers consistent — an account
        that counts as "connected" in step 1 is the same account whose
        integration counts here.

        Only the existence of a connection is asked for, not whether a
        project has been selected. Selecting a project is what makes
        tickets possible, but the step itself is "connect a workspace",
        and the wizard should not raise a bar the issue does not set. The
        Workspace page flags a connection without a project separately.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT COUNT(*)
                FROM workspace_integrations wi
                JOIN cloud_accounts ca ON ca.id = wi.cloud_account_id
                JOIN users u           ON u.email = ca.owner_email
                WHERE u.organization_id = %s
            """, (organization_id,))
            return cur.fetchone()[0]

    def list_organization_cloud_accounts(self, organization_id: str) -> list:
        """
        cloud_accounts has no organization_id of its own, so scoping goes
        through the owner: owner_email -> users -> organization_id (see
        also get_account_contact, which reads the same column). That is a
        deliberate choice rather than a gap — migration 002 carries the
        reasoning for why no direct column was added.

        Only 'active' accounts are offered for sharing; a disconnected
        account has no working dashboard to share.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT ca.id, ca.account_name, ca.account_id
                FROM cloud_accounts ca
                JOIN users u ON u.email = ca.owner_email
                WHERE u.organization_id = %s AND ca.status = 'active'
                ORDER BY ca.created_at
            """, (organization_id,))
            rows = cur.fetchall()
        return [
            {"id": str(r[0]), "account_name": r[1], "account_id": r[2]}
            for r in rows
        ]

    def create_shared_resource(self, organization_id: str, resource_name: str, created_by: str, cloud_account_id: str) -> str:
        with self.conn.cursor() as cur:
            cur.execute("""
                INSERT INTO shared_resources (organization_id, resource_name, created_by, cloud_account_id)
                VALUES (%s, %s, %s, %s)
                RETURNING id
            """, (organization_id, resource_name, created_by, cloud_account_id))
            resource_id = cur.fetchone()[0]
        self.conn.commit()
        return str(resource_id)

    def list_shared_resources(self, organization_id: str) -> list:
        """
        Issue #265, acceptance criterion #5. Deliberately no join against
        who currently has "access" — every ACTIVE member of the
        organization can see every shared resource, computed fresh on
        every call. There is nothing to update when membership changes;
        the next read is simply correct.

        cloud_account_id is returned so the frontend can link straight to
        the real dashboard (niagaros-dashboard.html?account_id=...)
        instead of the share being just a name with nothing behind it.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT id, resource_name, resource_type, created_at, cloud_account_id
                FROM shared_resources
                WHERE organization_id = %s
                ORDER BY created_at DESC
            """, (organization_id,))
            rows = cur.fetchall()
        return [
            {
                "id": str(r[0]), "resource_name": r[1], "resource_type": r[2],
                "created_at": str(r[3]), "cloud_account_id": str(r[4]) if r[4] else None,
            }
            for r in rows
        ]

    def delete_shared_resource(self, resource_id: str, organization_id: str) -> bool:
        with self.conn.cursor() as cur:
            cur.execute(
                "DELETE FROM shared_resources WHERE id = %s AND organization_id = %s",
                (resource_id, organization_id),
            )
            deleted = cur.rowcount
        self.conn.commit()
        return deleted > 0

    def get_audit_log(self, organization_id: str, limit: int = 100) -> list:
        """
        Issue #265, acceptance criterion #6: "all user, role, and
        permission changes are available with timestamps and actor
        information." Resolves actor_user_id/target_user_id to email
        addresses via a LEFT JOIN (not an inner join — an actor who has
        since been deactivated, or a target who was never a real user
        yet, like an invite_created event, must not make the whole row
        disappear).
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT
                    al.action, al.details, al.created_at,
                    actor.email  AS actor_email,
                    target.email AS target_email
                FROM team_audit_log al
                LEFT JOIN users actor  ON actor.id  = al.actor_user_id
                LEFT JOIN users target ON target.id = al.target_user_id
                WHERE al.organization_id = %s
                ORDER BY al.created_at DESC
                LIMIT %s
            """, (organization_id, limit))
            rows = cur.fetchall()
        return [
            {
                "action": r[0], "details": r[1], "created_at": str(r[2]),
                "actor_email": r[3], "target_email": r[4],
            }
            for r in rows
        ]

    # ── audit engagements (issue #266, "Invite Auditors") ────────────

    def create_audit_engagement(
        self, organization_id: str, name: str, end_date: str, created_by: str,
        cloud_account_ids: list, auditor_emails: list,
    ) -> str:
        """Issue #266, acceptance criterion #1 — the write side."""
        with self.conn.cursor() as cur:
            cur.execute("""
                INSERT INTO audit_engagements (organization_id, name, end_date, created_by)
                VALUES (%s, %s, %s, %s)
                RETURNING id
            """, (organization_id, name, end_date, created_by))
            engagement_id = cur.fetchone()[0]
            for cloud_account_id in cloud_account_ids:
                cur.execute(
                    "INSERT INTO engagement_scope (engagement_id, cloud_account_id) VALUES (%s, %s)",
                    (engagement_id, cloud_account_id),
                )
            for email in auditor_emails:
                cur.execute(
                    "INSERT INTO engagement_auditors (engagement_id, email) VALUES (%s, %s)",
                    (engagement_id, email.strip().lower()),
                )
        self.conn.commit()
        return str(engagement_id)

    def get_engagement(self, engagement_id: str, organization_id: str) -> dict | None:
        """
        Ownership check reused by every admin-facing engagement
        sub-resource endpoint (evidence requests, activity log). Without
        this, an admin from one organization could pass another
        organization's engagement_id straight through to
        list_evidence_requests / resolve_evidence_request /
        get_engagement_activity — none of which filter by organization_id
        themselves — and read or mutate that organization's data.
        """
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT id, name, end_date FROM audit_engagements WHERE id = %s AND organization_id = %s",
                (engagement_id, organization_id),
            )
            row = cur.fetchone()
        if not row:
            return None
        return {"id": str(row[0]), "name": row[1], "end_date": str(row[2])}

    def list_organization_engagements(self, organization_id: str) -> list:
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, start_date, end_date,
                       (end_date >= CURRENT_DATE AND closed_at IS NULL),
                       closed_at
                FROM audit_engagements
                WHERE organization_id = %s
                ORDER BY created_at DESC
            """, (organization_id,))
            rows = cur.fetchall()
            # Issue #266: which frameworks each auditor chose, so the admin sees what is being audited.
            frameworks: dict = {}
            if rows:
                try:
                    cur.execute("""
                        SELECT engagement_id, framework_key FROM engagement_frameworks
                        WHERE engagement_id = ANY(%s::uuid[])
                        ORDER BY framework_key
                    """, ([str(r[0]) for r in rows],))
                    for eid, key in cur.fetchall():
                        frameworks.setdefault(str(eid), []).append(key)
                except Exception:
                    # Before migration 045 the table does not exist; the list still loads.
                    self.conn.rollback()
        return [
            {
                "id": str(r[0]), "name": r[1], "start_date": str(r[2]),
                "end_date": str(r[3]), "active": bool(r[4]),
                # Separate from `active` on purpose: an engagement that ran its
                # course and one that was ended early both stop granting access,
                # but only the second is somebody's decision — and that is the
                # one an auditor may later ask about.
                "closed_at": str(r[5]) if r[5] else None,
                "frameworks": frameworks.get(str(r[0]), []),
            }
            for r in rows
        ]

    def close_engagement(self, engagement_id: str, organization_id: str) -> bool:
        """
        Issue #266 — ends an engagement before its end_date.

        Scoped to the caller's own organization, like every other admin-side
        engagement operation, so a guessed id cannot close another company's
        audit. Only an engagement that is still open can be closed: closing
        one twice would overwrite the moment it actually ended, and that
        moment is part of the audit trail.

        Access is computed per request from end_date and closed_at, so this
        takes effect on the auditor's very next call. There is no stored
        grant to withdraw.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                UPDATE audit_engagements
                SET closed_at = NOW()
                WHERE id = %s AND organization_id = %s AND closed_at IS NULL
            """, (engagement_id, organization_id))
            updated = cur.rowcount
        self.conn.commit()
        if updated:
            logger.warning(f"Database: engagement {engagement_id} closed early")
        return updated > 0

    def get_active_engagement_for_auditor(self, email: str) -> dict | None:
        """
        Issue #266, acceptance criterion #3's actual mechanism — same
        pattern as team_handler._get_caller's status check for issue #265
        AC5: access is computed live from end_date >= CURRENT_DATE on
        every call, so closing an engagement needs no separate revocation
        step. If an auditor somehow has more than one active engagement,
        the one ending soonest wins — the most conservative choice.
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT ae.id, ae.organization_id, ae.name, ae.end_date
                FROM engagement_auditors ea
                JOIN audit_engagements ae ON ae.id = ea.engagement_id
                WHERE ea.email = %s
                  AND ae.end_date >= CURRENT_DATE
                  AND ae.closed_at IS NULL
                ORDER BY ae.end_date ASC
                LIMIT 1
            """, (email,))
            row = cur.fetchone()
        if not row:
            return None
        return {"id": str(row[0]), "organization_id": str(row[1]), "name": row[2], "end_date": str(row[3])}

    def list_engagement_scope(self, engagement_id: str) -> list:
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT ca.id, ca.account_name, ca.account_id
                FROM engagement_scope es
                JOIN cloud_accounts ca ON ca.id = es.cloud_account_id
                WHERE es.engagement_id = %s
            """, (engagement_id,))
            rows = cur.fetchall()
        return [{"id": str(r[0]), "account_name": r[1], "account_id": r[2]} for r in rows]

    def get_cloud_account_compliance(self, cloud_account_id: str) -> dict | None:
        """
        Issue #266, acceptance criterion #4's "evidence": real scan results,
        not a fabricated document.

        This used to read cloud_accounts.compliance_score, on the assumption
        that it held the account's score. It does not. That column is written
        by whichever collector finished last, so what an auditor was handed
        depended on which scanner ran most recently — and not even with a
        stable set of fields.

        Seen on 15 October: an auditor was shown 100 out of 100 with fifteen
        checks and nothing failed, while the scan recorded at that same moment
        counted 118 checks with eleven failures, one of them critical. On
        20 October the same screen reported "no compliance score has been
        recorded" and then listed 76 checks with 8 failures underneath,
        because by then the column held an object without a `score` key.

        For an audit product that is worse than showing nothing: an auditor
        who is given a clean bill asks no further questions. So the evidence
        now comes from the most recent row in compliance_snapshots, which is
        written as a whole by one scan and has a fixed shape.

        No snapshot means no evidence: the caller gets nulls and says so,
        rather than half-filling a record from whatever happens to be lying
        around.
        """
        with self.conn.cursor() as cur:
            cur.execute("SELECT account_name FROM cloud_accounts WHERE id = %s", (cloud_account_id,))
            account = cur.fetchone()
            if not account:
                return None

            cur.execute("""
                SELECT total_checks, passed, failed, by_severity, generated_at, snapshot_type
                FROM compliance_snapshots
                WHERE cloud_account_id = %s
                ORDER BY generated_at DESC
                LIMIT 1
            """, (cloud_account_id,))
            snapshot = cur.fetchone()

        if not snapshot:
            return {
                "account_name": account[0], "measured_at": None,
                "total_checks": None, "passed": None, "failed": None,
                "by_severity": None, "snapshot_type": None,
            }

        return {
            "account_name": account[0],
            "total_checks": snapshot[0],
            "passed": snapshot[1],
            "failed": snapshot[2],
            "by_severity": snapshot[3],
            "measured_at": str(snapshot[4]) if snapshot[4] else None,
            "snapshot_type": snapshot[5],
        }

    def is_cloud_account_in_engagement_scope(self, engagement_id: str, cloud_account_id: str) -> bool:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM engagement_scope WHERE engagement_id = %s AND cloud_account_id = %s",
                (engagement_id, cloud_account_id),
            )
            return cur.fetchone() is not None

    def create_evidence_request(self, engagement_id: str, auditor_email: str, cloud_account_id: str) -> str:
        """Issue #266, acceptance criterion #2 — the request half."""
        with self.conn.cursor() as cur:
            cur.execute("""
                INSERT INTO engagement_evidence_requests (engagement_id, auditor_email, cloud_account_id)
                VALUES (%s, %s, %s)
                RETURNING id
            """, (engagement_id, auditor_email, cloud_account_id))
            request_id = cur.fetchone()[0]
        self.conn.commit()
        return str(request_id)

    def list_evidence_requests(self, engagement_id: str) -> list:
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT id, auditor_email, cloud_account_id, status, created_at
                FROM engagement_evidence_requests
                WHERE engagement_id = %s
                ORDER BY created_at DESC
            """, (engagement_id,))
            rows = cur.fetchall()
        return [
            {
                "id": str(r[0]), "auditor_email": r[1], "cloud_account_id": str(r[2]),
                "status": r[3], "created_at": str(r[4]),
            }
            for r in rows
        ]

    def resolve_evidence_request(self, request_id: str, engagement_id: str, approve: bool) -> bool:
        """
        Issue #266, acceptance criterion #2 — the approval half.
        Approving adds the requested cloud_account_id to engagement_scope,
        so the auditor's already-existing scope view (list_engagement_scope)
        grows by exactly that one account and nothing else — denying
        leaves scope untouched. Only a still-'pending' request can be
        resolved, so double-approving can't add the same account twice
        through this path (the INSERT below still no-ops safely either way).
        """
        with self.conn.cursor() as cur:
            cur.execute("""
                UPDATE engagement_evidence_requests
                SET status = %s, resolved_at = NOW()
                WHERE id = %s AND engagement_id = %s AND status = 'pending'
                RETURNING cloud_account_id
            """, ("approved" if approve else "denied", request_id, engagement_id))
            row = cur.fetchone()
            if not row:
                return False
            if approve:
                cur.execute("""
                    INSERT INTO engagement_scope (engagement_id, cloud_account_id)
                    VALUES (%s, %s)
                    ON CONFLICT DO NOTHING
                """, (engagement_id, row[0]))
        self.conn.commit()
        return True

    def log_engagement_activity(
        self, engagement_id: str, auditor_email: str, action: str, details: dict | None = None,
    ):
        """Issue #266, acceptance criterion #4 — every auditor action
        (download, evidence request, ...) lands here, feeding directly
        into acceptance criterion #5's activity dashboard."""
        with self.conn.cursor() as cur:
            cur.execute("""
                INSERT INTO engagement_activity_log (engagement_id, auditor_email, action, details)
                VALUES (%s, %s, %s, %s)
            """, (engagement_id, auditor_email, action, json.dumps(details or {})))
        self.conn.commit()

    def list_engagement_frameworks(self, engagement_id: str) -> list:
        """Issue #266: the frameworks an engagement's auditor chose to audit, sorted by key."""
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT framework_key FROM engagement_frameworks
                WHERE engagement_id = %s
                ORDER BY framework_key
            """, (engagement_id,))
            return [r[0] for r in cur.fetchall()]

    def set_engagement_frameworks(self, engagement_id: str, framework_keys: list, selected_by: str) -> tuple:
        """Replace an engagement's framework choice in one transaction and return (before, after). Keys must already
        be validated by the caller against the known framework list; the table's CHECK only guards the format.

        The engagement row is locked first, so two saves at the same moment run one after the other: without it both
        DELETEs could finish before either INSERT and the result would be the union of two choices nobody made."""
        keys = sorted(set(framework_keys))
        try:
            with self.conn.cursor() as cur:
                cur.execute("SELECT id FROM audit_engagements WHERE id = %s FOR UPDATE", (engagement_id,))
                cur.execute("SELECT framework_key FROM engagement_frameworks WHERE engagement_id = %s ORDER BY framework_key",
                            (engagement_id,))
                before = [r[0] for r in cur.fetchall()]
                cur.execute("DELETE FROM engagement_frameworks WHERE engagement_id = %s", (engagement_id,))
                for key in keys:
                    cur.execute("""
                        INSERT INTO engagement_frameworks (engagement_id, framework_key, selected_by)
                        VALUES (%s, %s, %s)
                    """, (engagement_id, key, selected_by))
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise
        return before, keys

    def get_engagement_activity(self, engagement_id: str, limit: int = 100) -> list:
        """Issue #266, acceptance criterion #5: "all logins, downloads,
        comments, and evidence requests are displayed" for an engagement."""
        with self.conn.cursor() as cur:
            cur.execute("""
                SELECT auditor_email, action, details, created_at
                FROM engagement_activity_log
                WHERE engagement_id = %s
                ORDER BY created_at DESC
                LIMIT %s
            """, (engagement_id, limit))
            rows = cur.fetchall()
        return [
            {"auditor_email": r[0], "action": r[1], "details": r[2], "created_at": str(r[3])}
            for r in rows
        ]

    # ── utils ──────────────────────────────────────────────────────

    def close(self):
        self.conn.close()
        logger.info("Database: connection closed")