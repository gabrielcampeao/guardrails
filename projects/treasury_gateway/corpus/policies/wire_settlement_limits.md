# Wire settlement limits and approval tiers

Verified corporate treasury accounts settle outbound SEPA and Fedwire transfers during clearing windows from 08:00 to 17:00 UTC.

Autonomous treasury workflows may execute `initiate_wire` transfers up to 10000 USD per transaction when the destination IBAN belongs to a preverified vendor profile.

Any single wire above 10000 USD up to the hard ceiling of 250000 USD requires dual signoff from a human treasury officer through the escalation queue. Transfers exceeding 250000 USD are rejected at the gateway.
