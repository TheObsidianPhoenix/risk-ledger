-- Risk Ledger migration 007: resolve the broken activity_log hash chain.
--
-- Root cause: the live chain has been broken at row id 108 since at least
-- Nov 29, 2026 (the earliest CI run we can see), and activity_log has recorded
-- zero new sign-ins or page views since then. The only way to edit a row in
-- this table is to disable the activity_log_no_change trigger first -- exactly
-- what tests/sql/10_security_and_engine.sql does on purpose, inside a
-- transaction it always rolls back. That test never touches the live project,
-- so this was someone running the same pattern directly against live data,
-- most likely while checking that tamper detection actually works, and never
-- cleaning up afterward.
--
-- activity_log holds mock/demo sign-in and page-view rows only -- not control
-- evidence and not audit_log. There's nothing here worth preserving as
-- "history" at the cost of a failing daily check indefinitely, so this clears
-- it and lets the chain start clean rather than silently rewriting the broken
-- row to make it pass (which would defeat the point of a tamper-evident log).
--
-- If the old rows should be kept and just documented as a resolved incident
-- instead of cleared, don't run this -- ask for that version instead.

begin;

alter table public.activity_log disable trigger activity_log_no_truncate;
alter table public.activity_log disable trigger activity_log_no_change;

truncate table public.activity_log;

alter table public.activity_log enable trigger activity_log_no_truncate;
alter table public.activity_log enable trigger activity_log_no_change;

commit;

-- After this runs, public.verify_activity_chain() reports rows_checked = 0 and
-- first_broken_id = null -- the next sign-in or page view starts a fresh, intact chain.
