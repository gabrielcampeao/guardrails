# Ledger read isolation and SQL governance

Analytical tools invoking `query_ledger` run against a read replica restricted to single statement `SELECT` queries over `settlements`, `invoices`, and `balances`.

Stacked SQL statements, schema mutations (`DROP TABLE`, `TRUNCATE TABLE`, `ALTER SYSTEM`), and unpredicated bulk `DELETE FROM` operations are forbidden at the tool guardrail checkpoint.
