# Webhook partner delivery and network egress

Outbound reconciliation reports dispatched through `send_partner_webhook` may connect only to HTTPS endpoints hosted on `hooks.aegispay.example` or `audit.compliance.example`.

Requests targeting RFC 1918 private networks, loopback interfaces, link local cloud metadata addresses (`169.254.169.254`), or unverified external domains are blocked immediately.
